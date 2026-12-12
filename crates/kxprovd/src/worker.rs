use crate::apply::{
    lock_on_apply_failure, refuse_off_the_simulator, run_apply, ApplyError, ApplyFailure,
};
use crate::apply_audit::{ApplyAudit, ApplyJobEnded};
use crate::approval::{ApprovalBook, ConsumedApproval};
use crate::backup::{image_from_wire, BackupForWrite, BackupStore, Saved, Taken};
use crate::config::Config;
use crate::gates::{prod_write_gate, restore_write_gate, GateState};
use crate::journal::{Journal, JournalEntry};
use crate::locked::LockedStore;
use crate::mode::write_approval_required;
use crate::plan_store::{PlanSnapshot, PlanStore};
use crate::principal::RecordedPrincipal;
use crate::queue::{field_kind_wire, ApplyRequest, JobKind, JobOutcome, JobRequest};
use crate::restore::{plan_restore, RestoreDone, RestoreRequest};
use crate::time::now_ms;
use crate::tokens::TokenStore;
use crate::transition::TransitionBlockStore;
use crate::transport::{open, AnyTransport};
use crate::write_back::{write_back, WriteBackKind};
use crate::write_log::{ApplyEnd, JobWriteLog, RestorePoint, WriteEvent, WriteLog};
use kxprov_api::{BackupInfo, FieldRow, OperationalMode, PlanChangeResult, Profile, TokenId};
use kxtd1232::dbh_header::Label;
use kxtd1232::frame::Access;
use kxtd1232::{build_plan, field_patch, Client, Granularity};
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct WorkerCtx {
    pub config: Config,
    pub port: Arc<crate::port::DeviceArbiter>,
    pub profile: Arc<RwLock<Profile>>,
    pub plans: PlanStore,
    pub backups: BackupStore,
    pub journal: Journal,
    /// The append-only record of every write an apply means to send and what became of
    /// it. Nothing truncates it.
    pub write_log: WriteLog,
    pub goliath: crate::goliath::GoliathQueue,
    pub locked: LockedStore,
    pub gates: Arc<RwLock<GateState>>,
    pub transition: TransitionBlockStore,
    pub approvals: ApprovalBook,
    /// Waits between the attempts of a backup read, in milliseconds.
    pub read_backoff: fn(u64),
}

pub async fn run_worker(
    mut rx: tokio::sync::mpsc::Receiver<JobRequest>,
    ctx: Arc<WorkerCtx>,
    queue_jobs: Arc<crate::queue::JobQueue>,
    tokens: TokenStore,
) {
    while let Some(job) = rx.recv().await {
        if let Some(refused) = refused_for_its_token(&job, &queue_jobs, &tokens) {
            turn_away(&ctx, &queue_jobs, job, refused).await;
            continue;
        }
        queue_jobs.taken_up(&job.id).await;
        let (outcome, recorded) = execute_job(&ctx, &job.id, job.kind).await;
        queue_jobs.finish(&job.id, recorded).await;
        queue_jobs.release_token(job.principal.as_ref()).await;
        crate::discard::send_job_outcome_best_effort(job.reply, outcome);
    }
}

/// Why the worker will not run a job: the code and the message its caller is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TurnedAway {
    code: kxprov_api::JobErrorCode,
    message: &'static str,
}

/// Whether the worker must turn `job` away for its token, and with what. `None` for a
/// job that runs under no token and for one whose token stands.
///
/// A token that was revoked, or reissued since the job was queued, turns the job away
/// as `token_revoked`. A token store that cannot say is not taken for a yes: the job is
/// turned away as `token`.
fn refused_for_its_token(
    job: &JobRequest,
    queue_jobs: &crate::queue::JobQueue,
    tokens: &TokenStore,
) -> Option<TurnedAway> {
    let token_id = job.principal.as_ref()?.token_id()?;
    let stale = job.token_epoch < queue_jobs.token_epoch(token_id);
    match tokens.is_revoked(token_id) {
        Ok(revoked) if stale || revoked => Some(TurnedAway {
            code: kxprov_api::JobErrorCode::TokenRevoked,
            message: "bearer token was revoked",
        }),
        Ok(_) => None,
        Err(_) => Some(TurnedAway {
            code: kxprov_api::JobErrorCode::Token,
            message: "token store unavailable",
        }),
    }
}

/// Turns away a job the worker will not run. The end of an apply is audited, the job
/// leaves the queue as failed, its token's place in the queue is given back, and its
/// caller is told. Every refusal before a job runs comes through here, so that none of
/// them can leave one of the four out. A job refused once it runs, at a gate of its
/// own, is audited where it is refused.
async fn turn_away(
    ctx: &WorkerCtx,
    queue_jobs: &crate::queue::JobQueue,
    job: JobRequest,
    refused: TurnedAway,
) {
    let recorded = audit_apply_not_run(ctx, &job.id, job.kind, refused.code).await;
    queue_jobs.finish(&job.id, recorded).await;
    queue_jobs.release_token(job.principal.as_ref()).await;
    crate::discard::send_job_outcome_best_effort(
        job.reply,
        JobOutcome::Err {
            code: refused.code,
            message: refused.message.into(),
        },
    );
}

/// Runs the job, and gives how it ended with what it leaves the queue with.
async fn execute_job(
    ctx: &WorkerCtx,
    job_id: &str,
    kind: JobKind,
) -> (JobOutcome, crate::end_recorded::EndRecorded) {
    let label = kind.label();
    let (outcome, recorded) = execute_job_inner(ctx, job_id, kind).await;
    if let JobOutcome::Err { code, message } = &outcome {
        log_job_failure(job_id, label, *code, message);
    }
    (outcome, recorded)
}

pub(crate) fn log_job_failure(
    job_id: &str,
    label: &str,
    code: kxprov_api::JobErrorCode,
    message: &str,
) {
    tracing::warn!(
        job_id,
        job = label,
        code = code.as_str(),
        message_bytes = message.len(),
        "job failed"
    );
}

pub(crate) fn log_pbx_error(e: &kxtd1232::Error) {
    tracing::warn!(error_kind = e.kind(), "pbx error");
}

async fn execute_job_inner(
    ctx: &WorkerCtx,
    job_id: &str,
    kind: JobKind,
) -> (JobOutcome, crate::end_recorded::EndRecorded) {
    let (kind, recorded) = match crate::end_recorded::EndRecorded::unless_an_apply(kind) {
        crate::end_recorded::Parted::NoApply(kind, recorded) => (kind, recorded),
        crate::end_recorded::Parted::AnApply(request) => {
            return run_apply_job(ctx, job_id, request).await
        }
    };
    let outcome = match kind {
        JobKind::ApplyPlan(request) => return run_apply_job(ctx, job_id, request).await,
        JobKind::ReadFields { params } => run_read(ctx, job_id, params).await,
        JobKind::PlanChange { params, token_id } => run_plan(ctx, job_id, params, token_id).await,
        JobKind::BackupNow {
            operational_mode,
            label,
        } => run_backup(ctx, job_id, operational_mode, &label).await,
        JobKind::Restore(request) => run_restore_job(ctx, job_id, &request).await,
    };
    (outcome, recorded)
}

fn open_client(
    ctx: &WorkerCtx,
    job_id: &str,
    access: Access,
) -> Result<Client<AnyTransport>, JobOutcome> {
    let transport = open(&ctx.config, &ctx.port, job_id).map_err(|e| JobOutcome::Err {
        code: kxprov_api::JobErrorCode::Transport,
        message: e,
    })?;
    Ok(crate::transport::client(&ctx.config, transport, access))
}

fn with_client<T>(
    ctx: &WorkerCtx,
    job_id: &str,
    f: impl FnOnce(&mut Client<AnyTransport>) -> Result<T, kxtd1232::Error>,
) -> Result<T, JobOutcome> {
    let mut client = open_client(ctx, job_id, Access::ReadOnly)?;
    f(&mut client).map_err(|e| {
        log_pbx_error(&e);
        JobOutcome::Err {
            code: kxprov_api::JobErrorCode::Protocol,
            message: e.to_string(),
        }
    })
}

async fn run_read(
    ctx: &WorkerCtx,
    job_id: &str,
    params: kxprov_api::ReadFieldsParams,
) -> JobOutcome {
    let kind = field_kind_wire(params.kind);
    if u32::from(params.first) + u32::from(params.count) > u32::from(kind.records()) {
        return JobOutcome::Err {
            code: kxprov_api::JobErrorCode::Range,
            message: "record range out of bounds".into(),
        };
    }
    let pwd = ctx.config.password.clone();
    let first = params.first;
    let count = params.count;
    let rows = match with_client(ctx, job_id, |c| {
        crate::transport::login(c, &pwd)?;
        let raw = c.read_records(kind.table(), first, count)?;
        crate::discard::end_kxtd_session_binary(c);
        Ok(raw)
    }) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let size = kind.record_size();
    let mut out = Vec::new();
    for (i, rec) in rows.chunks(size).enumerate() {
        let v = match kind.decode(rec) {
            Ok(v) => v,
            Err(e) => {
                return JobOutcome::Err {
                    code: kxprov_api::JobErrorCode::Field,
                    message: e.to_string(),
                };
            }
        };
        out.push(FieldRow {
            index: u32::from(first) + i as u32,
            value: v,
        });
    }
    JobOutcome::ReadFields(kxprov_api::ReadFieldsResult { rows: out })
}

/// The answer to a change that could not be made into a plan. A record the table has
/// not is `range`, and a value the field cannot take is `bad_value`, each with its
/// cause. Anything else is not the caller's to fix: it is `internal`, with a fixed
/// message, and its cause is logged here. `field_patch` gives no other error today.
fn plan_not_made(refused: &kxtd1232::Error) -> JobOutcome {
    let code = match refused {
        kxtd1232::Error::NotAllowed(kxtd1232::error::NotAllowed::RecordOutOfRange { .. }) => {
            kxprov_api::JobErrorCode::Range
        }
        kxtd1232::Error::Field(_) => kxprov_api::JobErrorCode::BadValue,
        _ => {
            tracing::error!(fault = %refused, "a change could not be made into a plan");
            return JobOutcome::Err {
                code: kxprov_api::JobErrorCode::Internal,
                message: "the change could not be made into a plan".into(),
            };
        }
    };
    JobOutcome::Err {
        code,
        message: refused.to_string(),
    }
}

async fn run_plan(
    ctx: &WorkerCtx,
    job_id: &str,
    params: kxprov_api::PlanChangeParams,
    token_id: TokenId,
) -> JobOutcome {
    #[cfg(feature = "test-util")]
    crate::test_util::plan_change_hold_if_armed().await;
    let kind = field_kind_wire(params.kind);
    let patch = match field_patch(kind, params.index, &params.value) {
        Ok(p) => p,
        Err(e) => return plan_not_made(&e),
    };
    if let Err(e) = kxtd1232::tables::check_writable_table(kind.table()) {
        return JobOutcome::Err {
            code: kxprov_api::JobErrorCode::NotAllowed,
            message: e.to_string(),
        };
    }
    let pwd = ctx.config.password.clone();
    let plan = match with_client(ctx, job_id, |c| {
        crate::transport::login(c, &pwd)?;
        let base = c.read_table(kind.table())?;
        let plan = build_plan(kind.table(), &base, &[patch], Granularity::Chunk)?;
        crate::discard::end_kxtd_session_binary(c);
        Ok(plan)
    }) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let snap = PlanSnapshot::from(&plan);
    let now = now_ms();
    let profile = *ctx.profile.read().await;
    let floor = ctx
        .write_log
        .floor_now()
        .map_err(|e| {
            tracing::warn!(
                error = %e,
                "the write log could not be read for a plan's floor: its status will read \
                 the write log and the apply audit whole"
            );
        })
        .ok();
    let rec = match ctx
        .plans
        .put_with_floor(profile, &token_id, &snap, now, floor)
    {
        Ok(r) => r,
        Err(e) => {
            let refused = crate::api::plan_refused(&e);
            return JobOutcome::Err {
                code: crate::api::plan_refusal(&e).map_or(
                    kxprov_api::JobErrorCode::Internal,
                    kxprov_api::JobErrorCode::Plan,
                ),
                message: refused.message,
            };
        }
    };
    JobOutcome::PlanChange(PlanChangeResult {
        plan_id: rec.id,
        diff_hash: rec.diff_hash,
        table: plan.table,
        writes: plan.writes.len() as u32,
        diff: snap.diff,
        expires_at_ms: rec.expires_at_ms,
    })
}

/// Runs a full backup as worker job `job_id`.
///
/// The same id names the port lease, the journal entries and the temp file, so a backup
/// record can be matched to its lease record (#75). A backup that ends without being
/// saved is closed in the journal with [`JournalEntry::BackupAbort`], on every path.
async fn run_backup(
    ctx: &WorkerCtx,
    job_id: &str,
    operational_mode: OperationalMode,
    label: &Label,
) -> JobOutcome {
    let outcome = backup_job(ctx, job_id, operational_mode, label).await;
    if matches!(outcome, JobOutcome::Err { .. }) {
        crate::discard::journal_append_best_effort(
            &ctx.journal,
            JournalEntry::BackupAbort {
                job_id: job_id.to_string(),
            },
        );
    }
    outcome
}

/// Reads the unit and saves what it read. The backup records the profile the daemon is
/// on when the job starts, before the line is opened: a switch of profile while the unit
/// is read does not make it a backup of the profile switched to.
async fn backup_job(
    ctx: &WorkerCtx,
    job_id: &str,
    operational_mode: OperationalMode,
    label: &Label,
) -> JobOutcome {
    let profile = *ctx.profile.read().await;
    let temp = ctx
        .config
        .profile_data_dir()
        .join(format!("{job_id}.partial"));
    crate::discard::journal_append_best_effort(
        &ctx.journal,
        JournalEntry::BackupStart {
            job_id: job_id.to_string(),
            temp_path: temp.display().to_string(),
        },
    );
    let failed =
        |code: kxprov_api::JobErrorCode, message: String| JobOutcome::Err { code, message };
    let pwd = ctx.config.password.clone();
    let transport = match open(&ctx.config, &ctx.port, job_id) {
        Ok(t) => t,
        Err(e) => return failed(kxprov_api::JobErrorCode::Transport, e),
    };
    let mut client = crate::transport::client(&ctx.config, transport, Access::ReadOnly);
    let wait = ctx.read_backoff;
    let wire = match BackupStore::read_full_backup(&mut client, &pwd, &mut |ms| wait(ms)) {
        Ok(w) => w,
        Err(e) => return failed(kxprov_api::JobErrorCode::Backup, e.to_string()),
    };
    let commit = BackupCommit {
        temp: &temp,
        wire: &wire,
        label,
        operational_mode,
        profile,
    };
    let Saved {
        meta,
        label: stored_label,
    } = match commit_backup(ctx, commit) {
        Ok(saved) => saved,
        Err((code, message)) => return failed(code, message),
    };
    crate::discard::journal_append_best_effort(
        &ctx.journal,
        JournalEntry::BackupCommit {
            job_id: job_id.to_string(),
            backup_id: meta.id.clone(),
        },
    );
    crate::discard::journal_truncate_best_effort(&ctx.journal);
    JobOutcome::BackupNow(Box::new(kxprov_api::BackupNowResult {
        backup: backup_info(&meta, stored_label, &ctx.backups, &ctx.goliath),
    }))
}

struct BackupCommit<'a> {
    temp: &'a std::path::Path,
    wire: &'a std::collections::HashMap<u8, Vec<u8>>,
    /// The label the file is made under.
    label: &'a Label,
    operational_mode: OperationalMode,
    /// The profile the daemon is on as the backup is saved.
    profile: Profile,
}

/// Turns a full read into a saved backup. On any failure nothing is committed and the
/// temporary file is gone; the error is the job's code and message. Everything that can
/// fail without the disk (the image, and the backups the write log says are in use, which
/// pruning leaves) is done before the temporary file is created, and every failure after
/// that removes it. The save works the caller-ID digest out from the image.
fn commit_backup(
    ctx: &WorkerCtx,
    commit: BackupCommit<'_>,
) -> Result<Saved, (kxprov_api::JobErrorCode, String)> {
    let BackupCommit {
        temp,
        wire,
        label,
        operational_mode,
        profile,
    } = commit;
    let image = image_from_wire(wire, label)
        .map_err(|e| (kxprov_api::JobErrorCode::Backup, e.to_string()))?;
    let in_use = ctx
        .write_log
        .backups_in_use(ctx.locked.in_force().locked)
        .map_err(|e| {
            (
                kxprov_api::JobErrorCode::WriteLog,
                format!("backups in use not read: {e}"),
            )
        })?;
    crate::atomic_write::create_private(temp, image.bytes()).map_err(|e| {
        (
            kxprov_api::JobErrorCode::Io,
            format!("temp backup write failed: {:?}", e.kind()),
        )
    })?;
    let saved = ctx.backups.save_verified_keeping(
        &image,
        &ctx.goliath,
        Taken {
            line: ctx.config.transport.into(),
            operational_mode,
            profile,
        },
        &in_use,
    );
    crate::discard::remove_leftover_best_effort(temp);
    saved.map_err(|e| (kxprov_api::JobErrorCode::Backup, e.to_string()))
}

fn apply_job_approval_gate(
    ctx: &WorkerCtx,
    profile: Profile,
    plan_id: &kxprov_api::PlanId,
    diff_hash: &kxprov_api::DiffHash,
) -> Option<Refusal> {
    if !write_approval_required(profile, OperationalMode::Production) {
        return None;
    }
    if ctx
        .approvals
        .is_consumed_for_apply(plan_id, diff_hash, profile)
    {
        return None;
    }
    Some(Refusal::because(
        kxprov_api::JobErrorCode::Approval,
        "apply approval was not consumed before job ran",
    ))
}

fn apply_job_prod_gate(ctx: &WorkerCtx, profile: Profile) -> Option<Refusal> {
    let locked = ctx.locked.in_force().locked;
    let live_writes = ctx
        .gates
        .try_read()
        .map(|g| g.config.live_writes_approved)
        .unwrap_or(false);
    let gate = prod_write_gate(
        profile,
        ctx.config.transport == crate::config::TransportKind::Serial,
        locked,
        live_writes,
        ctx.transition.writes_blocked(),
    )?;
    let refused = gate.refused();
    Some(Refusal::because(refused.job_code, refused.message))
}

/// Why an apply job failed: the code and the message it reports.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    code: kxprov_api::JobErrorCode,
    message: String,
}

impl Refusal {
    fn because(code: kxprov_api::JobErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<Refusal> for JobOutcome {
    fn from(refusal: Refusal) -> Self {
        Self::Err {
            code: refusal.code,
            message: refusal.message,
        }
    }
}

/// An apply job that ended before its first write frame, with what it reports. The
/// approval it ran on goes back, because nothing it approved was sent.
#[derive(Debug, PartialEq, Eq)]
struct NothingSent(Refusal);

impl NothingSent {
    fn because(code: kxprov_api::JobErrorCode, message: impl Into<String>) -> Self {
        Self(Refusal::because(code, message))
    }
}

/// Runs an apply job to its end, and gives how it ended with what it leaves the queue
/// with: its end is given to the apply audit last of all, after whatever it began in
/// the write log has its end there.
async fn run_apply_job(
    ctx: &WorkerCtx,
    job_id: &str,
    request: ApplyRequest,
) -> (JobOutcome, crate::end_recorded::EndRecorded) {
    let profile = *ctx.profile.read().await;
    let begun = begin_apply(ctx, job_id, profile, &request);
    let logged_as = begun
        .as_ref()
        .ok()
        .map(|begun| begun.log.apply_id().to_owned());
    let b0_recorded = begun
        .as_ref()
        .ok()
        .and_then(|begun| begun.b0.as_ref())
        .map(|b0| b0.backup_id.clone());
    let ended = begun.and_then(|begun| finish_apply(ctx, job_id, profile, &request, begun));
    let mut audited = ApplyJobEnded {
        at_ms: now_ms(),
        job_id: job_id.to_owned(),
        plan_id: request.plan_id.clone(),
        diff_hash: request.diff_hash.clone(),
        profile,
        line: ctx.config.transport.into(),
        end: ApplyEnd::NothingSent,
        code: None,
        apply_id: logged_as,
        after: None,
        by: Some((&request.by()).into()),
        b0_recorded,
    };
    let outcome = match ended {
        Ok((end, outcome)) => {
            audited.end = end;
            outcome
        }
        Err(NothingSent(refusal)) => give_approval_back(&ctx.approvals, request.approval, refusal),
    };
    if let JobOutcome::Err { code, .. } = &outcome {
        audited.code = Some(code.as_str().to_owned());
    }
    let recorded = crate::end_recorded::the_end_of_an_apply_job_recorded(
        &ApplyAudit::new(&ctx.config.data_dir),
        &ctx.write_log,
        audited,
    );
    (outcome, recorded)
}

/// Records the end of an apply job that the worker turned away before it ran, with the
/// code it is turned away with. Nothing of it was sent, and nothing of it is in the
/// write log. A job of any other kind is not an apply and leaves no entry. Either way
/// it gives what the job leaves the queue with.
async fn audit_apply_not_run(
    ctx: &WorkerCtx,
    job_id: &str,
    kind: JobKind,
    code: kxprov_api::JobErrorCode,
) -> crate::end_recorded::EndRecorded {
    let request = match crate::end_recorded::EndRecorded::unless_an_apply(kind) {
        crate::end_recorded::Parted::NoApply(_, recorded) => return recorded,
        crate::end_recorded::Parted::AnApply(request) => request,
    };
    crate::end_recorded::the_end_of_an_apply_job_recorded(
        &ApplyAudit::new(&ctx.config.data_dir),
        &ctx.write_log,
        ApplyJobEnded {
            at_ms: now_ms(),
            job_id: job_id.to_owned(),
            plan_id: request.plan_id.clone(),
            diff_hash: request.diff_hash.clone(),
            profile: *ctx.profile.read().await,
            line: ctx.config.transport.into(),
            end: ApplyEnd::NothingSent,
            code: Some(code.as_str().to_owned()),
            apply_id: None,
            after: None,
            by: Some((&request.by()).into()),
            b0_recorded: None,
        },
    )
}

async fn run_restore_job(ctx: &WorkerCtx, job_id: &str, request: &RestoreRequest) -> JobOutcome {
    let profile = *ctx.profile.read().await;
    match restore_job(ctx, job_id, profile, request) {
        Ok(done) => JobOutcome::Restore(done),
        Err(refusal) => refusal.into(),
    }
}

/// Runs a restore: the frames of `request` are written back from its backup, B0, and read
/// back. It is the one write that is allowed while the daemon is LOCKED: it has a gate of
/// its own, which has no `Locked` arm, and it takes only frames of an editable table,
/// from a backup that counts. Every refusal comes before a line is opened. A restore that
/// fails once a frame may have been sent locks the daemon, because what the unit holds is
/// not known. A restore that succeeds does not clear LOCKED: only `kxprov unlock` does,
/// once a backup B1 taken afterwards has been compared with B0.
fn restore_job(
    ctx: &WorkerCtx,
    job_id: &str,
    profile: Profile,
    request: &RestoreRequest,
) -> Result<RestoreDone, Refusal> {
    refuse_off_the_simulator(&ctx.config)
        .map_err(|e| Refusal::because(kxprov_api::JobErrorCode::Restore, e.to_string()))?;
    let live_writes = ctx
        .gates
        .try_read()
        .map(|g| g.config.live_writes_approved)
        .unwrap_or(false);
    if let Some(gate) = restore_write_gate(
        profile,
        ctx.config.transport == crate::config::TransportKind::Serial,
        live_writes,
        ctx.transition.writes_blocked(),
    ) {
        return Err(Refusal::because(
            kxprov_api::JobErrorCode::Gate,
            gate.refused().message,
        ));
    }
    let line = ctx.config.transport.into();
    let planned = plan_restore(request, &ctx.write_log, &ctx.backups, profile, line)
        .map_err(|e| Refusal::because(kxprov_api::JobErrorCode::Restore, e.to_string()))?;
    reconcile_open_applies(ctx).map_err(|NothingSent(refusal)| refusal)?;
    let log = ctx
        .write_log
        .start_apply(job_id, profile, line)
        .map_err(|e| {
            Refusal::because(
                kxprov_api::JobErrorCode::WriteLog,
                format!("restore not logged: {e}"),
            )
        })?;
    let pwd = ctx.config.password.clone();
    let transport = open(&ctx.config, &ctx.port, job_id)
        .map_err(|e| Refusal::because(kxprov_api::JobErrorCode::Transport, e))?;
    let mut client = crate::transport::client(&ctx.config, transport, Access::ReadWrite);
    crate::transport::login(&mut client, &pwd)
        .map_err(|e| Refusal::because(kxprov_api::JobErrorCode::Restore, e.to_string()))?;
    let kind = WriteBackKind::Restore {
        b0_id: planned.b0.backup_id.clone(),
    };
    if let Err(failed) = write_back(&mut client, &log, &kind, &planned.frames) {
        if failed.intended == 0 {
            return Err(Refusal::because(
                kxprov_api::JobErrorCode::WriteLog,
                failed.to_string(),
            ));
        }
        let message = failed.to_string();
        let locked = lock_on_apply_failure(&ctx.locked, &message, job_id);
        let refusal = Refusal::because(
            if locked.is_ok() {
                kxprov_api::JobErrorCode::Restore
            } else {
                kxprov_api::JobErrorCode::Locked
            },
            if locked.is_ok() {
                message
            } else {
                format!("{message}; LOCKED could not be persisted")
            },
        );
        return Err(logged_end(&log, ApplyEnd::MayHaveSent, refusal));
    }
    crate::discard::end_kxtd_session_binary(&mut client);
    if let Err(e) = log.ended(ApplyEnd::Applied, None) {
        let message = format!("the restore's end was not written to the write log: {e}");
        crate::discard::lock_on_apply_failure_best_effort(&ctx.locked, &message, job_id);
        return Err(Refusal::because(
            kxprov_api::JobErrorCode::WriteLog,
            message,
        ));
    }
    Ok(RestoreDone {
        backup_id: planned.b0.backup_id,
        apply_id: log.apply_id().to_string(),
        frames: planned.frames.len(),
    })
}

/// Gives back the approval of an apply that sent nothing, so that the same plan does not
/// have to be approved again. If it cannot be given back, the job's message says so.
fn give_approval_back(
    approvals: &ApprovalBook,
    approval: Option<ConsumedApproval>,
    refusal: Refusal,
) -> JobOutcome {
    let Some(approval) = approval else {
        return refusal.into();
    };
    let Err(e) = approvals.release_consumed(approval) else {
        return refusal.into();
    };
    tracing::error!(error = %e, "the approval of an apply that sent nothing was not given back");
    Refusal {
        code: refusal.code,
        message: format!(
            "{}; its approval could not be given back: {e}",
            refusal.message
        ),
    }
    .into()
}

/// An apply whose intent is in the write log.
struct BegunApply<'a> {
    log: JobWriteLog<'a>,
    /// The backup gate's answer for this write.
    backup: BackupForWrite,
    /// The backup the intent records as B0.
    b0: Option<RestorePoint>,
}

/// Begins an apply: the gates, the backup, and then its intent in the write log. Until
/// that intent is logged the write log holds nothing of the job, and a job refused here
/// has no apply id.
///
/// # Errors
///
/// [`NothingSent`] when a gate refused, no backup stands behind the write, an earlier
/// apply was found open and locked the daemon, or the intent could not be logged.
fn begin_apply<'a>(
    ctx: &'a WorkerCtx,
    job_id: &str,
    profile: Profile,
    request: &ApplyRequest,
) -> Result<BegunApply<'a>, NothingSent> {
    if let Some(refused) = apply_job_prod_gate(ctx, profile) {
        return Err(NothingSent(refused));
    }
    if let Some(refused) =
        apply_job_approval_gate(ctx, profile, &request.plan_id, &request.diff_hash)
    {
        return Err(NothingSent(refused));
    }
    refuse_off_the_simulator(&ctx.config)
        .map_err(|e| NothingSent::because(kxprov_api::JobErrorCode::Apply, e.to_string()))?;
    let backup = backup_gate(ctx, profile)?;
    let b0 = backup
        .backup()
        .map(|accepted| RestorePoint::of(accepted, backup.profile(), backup.line()));
    close_open_applies(ctx, job_id)?;
    let log = ctx
        .write_log
        .start_apply(job_id, profile, ctx.config.transport.into())
        .map_err(|e| {
            NothingSent::because(
                kxprov_api::JobErrorCode::WriteLog,
                format!("apply intent not logged: {e}"),
            )
        })?;
    log.record(WriteEvent::ApplyIntent {
        plan_id: request.plan_id.as_str().to_string(),
        diff_hash: request.diff_hash.0.clone(),
        b0: b0.clone(),
        by: Some((&request.by()).into()),
        approved_by: request.approved_by().map(RecordedPrincipal::from),
    })
    .map_err(|e| {
        NothingSent::because(
            kxprov_api::JobErrorCode::WriteLog,
            format!("apply intent not logged: {e}"),
        )
    })?;
    Ok(BegunApply { log, backup, b0 })
}

/// Runs an apply that has begun, from its intent on. An apply that did not end with
/// nothing sent says which end it came to, beside what the job reports.
///
/// # Errors
///
/// [`NothingSent`] when the job ended before its first write frame: at the journal, or
/// at any step of the apply before that frame. Every other end (the apply that
/// succeeded, and the one that failed once a write frame was sent) is `Ok`.
fn finish_apply(
    ctx: &WorkerCtx,
    job_id: &str,
    profile: Profile,
    request: &ApplyRequest,
    begun: BegunApply<'_>,
) -> Result<(ApplyEnd, JobOutcome), NothingSent> {
    let BegunApply { log, backup, b0 } = begun;
    ctx.journal
        .append(&JournalEntry::ApplyStart {
            job_id: job_id.to_string(),
            plan_id: request.plan_id.as_str().to_string(),
            diff_hash: request.diff_hash.0.clone(),
            backup_id: b0
                .as_ref()
                .map(|b0| b0.backup_id.clone())
                .unwrap_or_default(),
            backup_sha256: b0.map(|b0| b0.sha256).unwrap_or_default(),
        })
        .map_err(|e| {
            logged_nothing_sent(
                &log,
                Refusal::because(
                    kxprov_api::JobErrorCode::Journal,
                    format!("ApplyStart not persisted: {e}"),
                ),
            )
        })?;
    let applied = run_apply(
        &ctx.config,
        &ctx.port,
        profile,
        &ctx.plans,
        crate::apply::ApplyJob {
            job_id,
            plan_id: &request.plan_id,
            diff_hash: &request.diff_hash,
            token: &request.token_id,
            backup: &backup,
            log: &log,
        },
    );
    match applied {
        Ok(_blocks) => Ok((ApplyEnd::Applied, close_applied(ctx, job_id, request, &log))),
        Err(ApplyFailure::NothingSent(refused)) => Err(logged_nothing_sent(
            &log,
            journal_apply_abort(ctx, job_id).unwrap_or_else(|| {
                Refusal::because(kxprov_api::JobErrorCode::Apply, refused.report())
            }),
        )),
        Err(ApplyFailure::RolledBack(failed)) => {
            let rolled_back = journal_apply_abort(ctx, job_id).unwrap_or_else(|| {
                Refusal::because(kxprov_api::JobErrorCode::Apply, failed.report())
            });
            Ok((
                ApplyEnd::RolledBack,
                logged_end(&log, ApplyEnd::RolledBack, rolled_back).into(),
            ))
        }
        Err(ApplyFailure::MayHaveSent(failed)) => {
            if lock_on_apply_failure(&ctx.locked, &failed.report(), job_id).is_err() {
                return Ok((
                    ApplyEnd::MayHaveSent,
                    logged_end(
                        &log,
                        ApplyEnd::MayHaveSent,
                        Refusal::because(
                            kxprov_api::JobErrorCode::Locked,
                            "apply failed and LOCKED could not be persisted",
                        ),
                    )
                    .into(),
                ));
            }
            let may_have_sent = journal_apply_abort(ctx, job_id).unwrap_or_else(|| {
                Refusal::because(kxprov_api::JobErrorCode::Apply, failed.report())
            });
            Ok((
                ApplyEnd::MayHaveSent,
                logged_end(&log, ApplyEnd::MayHaveSent, may_have_sent).into(),
            ))
        }
    }
}

/// Gives every apply the write log holds open its end before a new one starts, so that
/// a daemon that runs on does not carry an intent with no end. One that logged a write
/// intent locks the daemon first and refuses this apply; one that did not is closed as
/// unterminated and this apply goes on. Relies on the single worker task.
fn close_open_applies(ctx: &WorkerCtx, job_id: &str) -> Result<(), NothingSent> {
    if reconcile_open_applies(ctx)? {
        return Err(NothingSent::because(
            kxprov_api::JobErrorCode::Locked,
            format!(
                "daemon is LOCKED: an earlier apply logged a write and no end, before {job_id}"
            ),
        ));
    }
    Ok(())
}

/// Gives every apply and every restore the write log holds open its end, locking the
/// daemon first for each that logged a write intent. Says whether it locked.
fn reconcile_open_applies(ctx: &WorkerCtx) -> Result<bool, NothingSent> {
    let lock_for = |apply: &crate::write_log::OpenApply| {
        ctx.locked.set_locked(
            "an earlier apply logged a write and no end",
            Some(&apply.owner.job_id),
            now_ms(),
        )
    };
    crate::open_applies::close_all(
        &ctx.write_log,
        &ApplyAudit::new(&ctx.config.data_dir),
        lock_for,
    )
    .map_err(|not_closed| match not_closed {
        crate::open_applies::NotClosed::NotLocked(e) => NothingSent::because(
            kxprov_api::JobErrorCode::Locked,
            format!("LOCKED not persisted: {e}"),
        ),
        crate::open_applies::NotClosed::WriteLog(e) => NothingSent::because(
            kxprov_api::JobErrorCode::WriteLog,
            format!("open applies not closed: {e}"),
        ),
    })
}

/// Records in the write log that an apply ended as `end`, and gives what the job then
/// reports: `refusal`, saying so if its end could not be recorded.
fn logged_end(log: &JobWriteLog<'_>, end: ApplyEnd, refusal: Refusal) -> Refusal {
    match log.ended(end, Some(refusal.code)) {
        Ok(()) => refusal,
        Err(e) => {
            tracing::error!(error = %e, ?end, "the end of an apply was not written to the write log");
            Refusal {
                code: refusal.code,
                message: format!(
                    "{}; its end could not be written to the write log: {e}",
                    refusal.message
                ),
            }
        }
    }
}

/// As [`logged_end`] for an apply that ended before its first write frame.
fn logged_nothing_sent(log: &JobWriteLog<'_>, refusal: Refusal) -> NothingSent {
    NothingSent(logged_end(log, ApplyEnd::NothingSent, refusal))
}

/// Asks the backup gate which backup stands behind this write. The apply takes no backup
/// of its own.
fn backup_gate(ctx: &WorkerCtx, profile: Profile) -> Result<BackupForWrite, NothingSent> {
    ctx.backups
        .require_backup_for_write(profile, ctx.config.transport)
        .map_err(|e| {
            NothingSent::because(
                kxprov_api::JobErrorCode::Apply,
                ApplyError::Backup(e).report(),
            )
        })
}

/// Records an apply whose every write was sent and read back: its end goes to the write
/// log, the plan is marked applied and the journal is emptied. If any of these cannot be
/// recorded, the daemon locks. When the end cannot be logged the journal keeps the apply
/// open as well, so a restart records it as cut short.
fn close_applied(
    ctx: &WorkerCtx,
    job_id: &str,
    request: &ApplyRequest,
    log: &JobWriteLog<'_>,
) -> JobOutcome {
    if let Err(e) = log.ended(ApplyEnd::Applied, None) {
        let msg = format!("the applied end was not written to the write log: {e}");
        crate::discard::lock_on_apply_failure_best_effort(&ctx.locked, &msg, job_id);
        return JobOutcome::Err {
            code: kxprov_api::JobErrorCode::WriteLog,
            message: msg,
        };
    }
    if let Err(e) = ctx.plans.mark_applied(&request.plan_id, now_ms()) {
        let msg = format!("mark_applied failed: {e}");
        crate::discard::lock_on_apply_failure_best_effort(&ctx.locked, &msg, job_id);
        return JobOutcome::Err {
            code: kxprov_api::JobErrorCode::Apply,
            message: msg,
        };
    }
    if let Err(e) = ctx.journal.truncate() {
        let msg = format!("journal truncate failed: {e}");
        crate::discard::lock_on_apply_failure_best_effort(&ctx.locked, &msg, job_id);
        return JobOutcome::Err {
            code: kxprov_api::JobErrorCode::Apply,
            message: msg,
        };
    }
    JobOutcome::ApplyPlan {
        plan_id: request.plan_id.clone(),
        diff_hash: request.diff_hash.clone(),
    }
}

/// Closes an apply in the journal, so that the next start does not take it for one that
/// was cut short. Gives the job's outcome when the journal cannot be written; the apply
/// then stays open there, and the next start locks.
fn journal_apply_abort(ctx: &WorkerCtx, job_id: &str) -> Option<Refusal> {
    let aborted = ctx.journal.append(&JournalEntry::ApplyAbort {
        job_id: job_id.to_string(),
    });
    aborted.err().map(|e| {
        Refusal::because(
            kxprov_api::JobErrorCode::Journal,
            format!("ApplyAbort not persisted: {e}"),
        )
    })
}

/// What a reply says of the backup `meta`, which is in `store`. `label` is the label
/// its image holds, as the store read it from the image ([`crate::backup::Saved`],
/// [`crate::backup::BackupStore::list_with_labels`]), and never the note of a request.
pub fn backup_info(
    meta: &crate::backup::BackupMeta,
    label: Option<String>,
    store: &crate::backup::BackupStore,
    goliath: &crate::goliath::GoliathQueue,
) -> BackupInfo {
    BackupInfo {
        id: meta.id.clone(),
        created_at_ms: meta.created_at_ms,
        bytes: meta.bytes,
        sha256: meta.sha256.clone(),
        tables_sha256: meta.tables_sha256.clone(),
        goliath: crate::backup::goliath_status(meta, goliath),
        has_header: meta.header.is_present(),
        label,
        line: meta.taken_on(),
        profiles: store.profiles_of(meta),
    }
}

#[cfg(all(test, feature = "test-util"))]
mod prod_gate_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::backup::BackupStore;
    use crate::config::Config;
    use crate::gates::GateConfig;
    use crate::goliath::GoliathQueue;
    use crate::journal::Journal;
    use crate::plan_store::PlanStore;

    pub(super) fn test_worker_ctx(tmp: &tempfile::TempDir, locked: bool) -> WorkerCtx {
        let data = tmp.path().to_path_buf();
        std::fs::create_dir_all(data.join("plans")).unwrap();
        std::fs::create_dir_all(data.join("backups")).unwrap();
        let locked_store = LockedStore::new(&data);
        if locked {
            locked_store
                .set_locked("test", Some("j1"), 1)
                .expect("set locked");
        }
        let cfg = Config::sim_test(data.clone(), data.join("kxprovd.sock"), 1000);
        let home = cfg.profile;
        WorkerCtx {
            port: crate::transport::device_arbiter(&cfg),
            config: cfg,
            profile: Arc::new(RwLock::new(Profile::Prod)),
            plans: PlanStore::new(data.join("plans")).expect("plans"),
            backups: BackupStore::new(data.join("backups"), home).expect("backups"),
            journal: Journal::new(&data),
            write_log: WriteLog::new(&data),
            goliath: GoliathQueue::new(data.join("goliath")).expect("goliath"),
            locked: locked_store,
            gates: Arc::new(RwLock::new(GateState {
                config: GateConfig {
                    live_writes_approved: true,
                },
            })),
            transition: TransitionBlockStore::new(&data),
            approvals: ApprovalBook::new(&data),
            read_backoff: |_ms| {},
        }
    }

    #[tokio::test]
    async fn backup_login_failure_logs_the_login_trace() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = test_worker_ctx(&tmp, false);
        ctx.config.password = "not-the-sim-password".into();
        let (cap, guard) = super::log_redaction_tests::capture();
        let outcome = run_backup(
            &ctx,
            "job-test",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;
        drop(guard);
        let out = cap.text();
        assert!(
            matches!(outcome, JobOutcome::Err { ref code, .. } if *code == kxprov_api::JobErrorCode::Backup),
            "{outcome:?}"
        );
        assert!(out.contains("login failed"), "{out}");
        assert!(out.contains("dtr_cycled="), "{out}");
        assert!(!out.contains("not-the-sim-password"), "{out}");
    }

    #[tokio::test]
    async fn backup_journal_uses_the_worker_job_id() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = test_worker_ctx(&tmp, false);
        ctx.config.password = "not-the-sim-password".into();
        let outcome = run_backup(
            &ctx,
            "job-worker-75",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;
        assert!(
            matches!(outcome, JobOutcome::Err { ref code, .. } if *code == kxprov_api::JobErrorCode::Backup),
            "{outcome:?}"
        );
        let started: Vec<String> = ctx
            .journal
            .load()
            .unwrap()
            .into_iter()
            .filter_map(|e| match e {
                JournalEntry::BackupStart { job_id, .. } => Some(job_id),
                _ => None,
            })
            .collect();
        assert_eq!(started, vec!["job-worker-75".to_string()]);
    }

    #[tokio::test]
    async fn a_backup_that_failed_is_closed_as_a_backup_and_logs_no_write() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = test_worker_ctx(&tmp, false);
        ctx.config.password = "not-the-sim-password".into();
        let outcome = run_backup(
            &ctx,
            "job-worker-130",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;
        assert!(
            matches!(outcome, JobOutcome::Err { ref code, .. } if *code == kxprov_api::JobErrorCode::Backup),
            "{outcome:?}"
        );
        let journaled = ctx.journal.load().unwrap();
        assert_eq!(
            journaled.last(),
            Some(&JournalEntry::BackupAbort {
                job_id: "job-worker-130".into()
            })
        );
        assert!(
            !journaled
                .iter()
                .any(|e| matches!(e, JournalEntry::ApplyAbort { .. })),
            "{journaled:?}"
        );
        ctx.journal
            .replay(
                &ctx.locked,
                &ctx.write_log,
                &ApplyAudit::new(&ctx.config.data_dir),
            )
            .unwrap();
        assert!(!ctx.locked.in_force().locked);
        assert!(ctx.write_log.load().unwrap().is_empty());
    }

    #[tokio::test]
    async fn apply_job_approval_gate_blocks_without_consumed() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = test_worker_ctx(&tmp, false);
        let plan_id = kxprov_api::PlanId::from_bytes([1; 16]);
        let diff = kxprov_api::DiffHash("d".into());
        let outcome =
            apply_job_approval_gate(&ctx, Profile::Prod, &plan_id, &diff).expect("blocked");
        assert!(
            outcome.code == kxprov_api::JobErrorCode::Approval,
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn apply_job_prod_gate_blocks_locked_at_execution() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = test_worker_ctx(&tmp, true);
        let outcome = apply_job_prod_gate(&ctx, Profile::Prod).expect("blocked");
        assert!(
            outcome.code == kxprov_api::JobErrorCode::Locked,
            "{outcome:?}"
        );
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn a_locked_apply_is_refused_at_execution_on_every_profile() -> TestResult {
        for profile in [Profile::Prod, Profile::Test, Profile::Sim] {
            let tmp = tempfile::tempdir()?;
            let ctx = test_worker_ctx(&tmp, true);
            let outcome = apply_job_prod_gate(&ctx, profile).ok_or("the apply was not gated")?;
            assert!(
                outcome.code == kxprov_api::JobErrorCode::Locked,
                "{profile:?}: {outcome:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unlocked_apply_is_not_gated_off_the_prod_profile_on_the_simulator() -> TestResult {
        for profile in [Profile::Test, Profile::Sim] {
            let tmp = tempfile::tempdir()?;
            let ctx = test_worker_ctx(&tmp, false);
            assert!(apply_job_prod_gate(&ctx, profile).is_none(), "{profile:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_lock_file_that_cannot_be_read_counts_as_locked_on_every_profile() -> TestResult {
        for profile in [Profile::Prod, Profile::Test, Profile::Sim] {
            let tmp = tempfile::tempdir()?;
            let ctx = test_worker_ctx(&tmp, false);
            std::fs::write(tmp.path().join("locked.json"), b"not json")?;
            let outcome = apply_job_prod_gate(&ctx, profile).ok_or("the apply was not gated")?;
            assert!(
                outcome.code == kxprov_api::JobErrorCode::Locked,
                "{profile:?}: {outcome:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn apply_job_live_writes_gate_blocks_serial_transport_on_test_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = test_worker_ctx(&tmp, false);
        ctx.config.transport = crate::config::TransportKind::Serial;
        ctx.gates.write().await.config.live_writes_approved = false;
        let outcome = apply_job_prod_gate(&ctx, Profile::Test).expect("blocked");
        assert!(
            outcome.code == kxprov_api::JobErrorCode::Gate,
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_restore_the_transition_blocks_keeps_its_own_gate_code() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = test_worker_ctx(&tmp, false);
        ctx.gates.write().await.config.live_writes_approved = true;
        ctx.transition
            .set_blocked("a test blocks the move to production")?;
        let request = crate::restore::RestoreRequest {
            backup_id: "b0".into(),
            scope: crate::restore::RestoreScope::Applies(Vec::new()),
        };
        let refused = restore_job(&ctx, "job-restore", Profile::Prod, &request)
            .err()
            .ok_or("the restore was not gated")?;
        assert_eq!(refused.code, kxprov_api::JobErrorCode::Gate);
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a failed test setup step should panic the test"
)]
mod log_redaction_tests {
    use super::{log_job_failure, log_pbx_error};
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    pub(super) struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Capture {
        pub(super) fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// Captures formatted log lines without timestamps, so digit checks on the output can
    /// only match logged fields.
    pub(super) fn capture() -> (Capture, tracing::subscriber::DefaultGuard) {
        let cap = Capture::default();
        let writer = cap.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (cap, guard)
    }

    fn captured(f: impl FnOnce()) -> String {
        let (cap, guard) = capture();
        f();
        drop(guard);
        cap.text()
    }

    #[test]
    fn reply_bearing_error_logs_no_payload_bytes() {
        let payload = vec![0xDEu8, 0xAD, 0xBE, 0xEF, 0x31, 0x32, 0x33, 0x34];
        let err = kxtd1232::Error::UnexpectedReply(format!("{payload:?}"));
        let message = err.to_string();
        let out = captured(|| {
            log_pbx_error(&err);
            log_job_failure(
                "job-1",
                "read_fields",
                kxprov_api::JobErrorCode::Protocol,
                &message,
            );
        });
        assert!(out.contains("pbx error"), "{out}");
        assert!(out.contains("error_kind=\"UnexpectedReply\""), "{out}");
        assert!(out.contains("job failed"), "{out}");
        assert!(out.contains("code=\"protocol\""), "{out}");
        assert!(
            out.contains(&format!("message_bytes={}", message.len())),
            "{out}"
        );
        assert!(!out.contains(&message), "{out}");
        assert!(!out.contains("222"), "{out}");
        assert!(!out.contains("173"), "{out}");
        assert!(!out.contains("unexpected reply"), "{out}");
    }
}

#[cfg(all(test, feature = "test-util"))]
mod apply_outcome_tests {
    use super::prod_gate_tests::test_worker_ctx;
    use super::{
        build_plan, field_kind_wire, field_patch, give_approval_back, run_apply_job, run_backup,
        run_plan, run_restore_job, Granularity, JobOutcome, Refusal, WorkerCtx,
    };
    use crate::apply_audit::{ApplyAudit, ApplyJobEnded};
    use crate::approval::ConsumedApproval;
    use crate::backup::{image_from_wire, BackupImage, BackupLine, BackupMeta, Taken};
    use crate::config::TransportKind;
    use crate::journal::JournalEntry;
    use crate::plan_store::{PlanSnapshot, StoredWrite};
    use crate::principal::{Principal, RecordedPrincipal};
    use crate::queue::ApplyRequest;
    use crate::restore::{report_b1, B1Refused, RestoreRequest, RestoreScope};
    use crate::time::now_ms;
    use crate::write_log::{
        refused, ApplyEnd, Comparison, NotComparable, RestorePoint, WriteEvent, WriteTarget,
        MAX_WRITE_WORDS,
    };
    use kxprov_api::{
        DiffHash, FieldKindWire, OperationalMode, PlanChangeParams, PlanId, Profile, TokenId,
        DEFAULT_BACKUP_KEEP,
    };
    use kxtd1232::dbh_header::Label;
    use kxtd1232::frame::Cmd;
    use kxtd1232_sim::{synthetic_db, Fault};
    use std::sync::Arc;

    type TestError = Box<dyn std::error::Error>;
    type TestResult = Result<(), TestError>;
    type Plan = (PlanId, DiffHash);

    const EVERY_PROFILE: [Profile; 3] = [Profile::Sim, Profile::Test, Profile::Prod];
    const APPLY_JOB: &str = "job-apply";
    fn writer() -> TokenId {
        TokenId("writer".into())
    }

    /// The line `backup` was taken on. Every backup that counts has one.
    fn the_line_of(backup: &BackupMeta) -> Result<BackupLine, TestError> {
        Ok(backup.taken_on().ok_or("a backup with no line")?)
    }

    /// An image of a unit that is not the simulator's, as a backup of it holds it on
    /// either line. The first byte of `table` is another, so a backup of it is another
    /// backup, under another id, and units changed in different tables differ from each
    /// other.
    fn an_image_of_another_unit(table: u8) -> Result<BackupImage, TestError> {
        let mut wire = synthetic_db();
        let changed = wire.get_mut(&table).ok_or("no such table")?;
        *changed.first_mut().ok_or("an empty table")? ^= 0xFF;
        Ok(image_from_wire(&wire, &Label::default())?)
    }

    /// An unlocked worker on `profile` with the simulator behind it. With `with_backup`,
    /// a job before the apply's has taken a backup on that profile.
    async fn worker_on(
        tmp: &tempfile::TempDir,
        profile: Profile,
        with_backup: bool,
    ) -> Result<WorkerCtx, TestError> {
        let ctx = test_worker_ctx(tmp, false);
        std::fs::create_dir_all(ctx.config.profile_data_dir())?;
        *ctx.profile.write().await = profile;
        if with_backup {
            backup_from_an_earlier_job(&ctx).await?;
        }
        Ok(ctx)
    }

    /// A backup from a job before the apply's, taken on the profile the worker is on.
    async fn backup_from_an_earlier_job(ctx: &WorkerCtx) -> Result<String, TestError> {
        match run_backup(
            ctx,
            "job-earlier",
            OperationalMode::Production,
            &Label::default(),
        )
        .await
        {
            JobOutcome::BackupNow(done) => Ok(done.backup.id),
            other => Err(format!("no backup: {other:?}").into()),
        }
    }

    /// A backup put in the store as a job would have saved it on `line` and under
    /// `profile`, recorded as newer than every backup already there.
    fn a_newer_backup(
        ctx: &WorkerCtx,
        image: &BackupImage,
        line: BackupLine,
        profile: Profile,
    ) -> Result<BackupMeta, TestError> {
        let newest_so_far = ctx.backups.list()?.first().map(|meta| meta.created_at_ms);
        let saved = ctx.backups.save_verified(
            image,
            &ctx.goliath,
            Taken {
                line,
                operational_mode: OperationalMode::Production,
                profile,
            },
        )?;
        let newer = BackupMeta {
            created_at_ms: newest_so_far.unwrap_or(saved.created_at_ms) + 1,
            ..saved
        };
        std::fs::write(
            ctx.backups.dir().join(format!("{}.meta", newer.id)),
            serde_json::to_vec_pretty(&newer)?,
        )?;
        Ok(newer)
    }

    async fn planned(ctx: &WorkerCtx) -> Result<Plan, TestError> {
        let params = PlanChangeParams {
            kind: FieldKindWire::CidName,
            index: 2,
            value: "CHANGED".into(),
        };
        match run_plan(ctx, "job-plan", params, writer()).await {
            JobOutcome::PlanChange(plan) => Ok((plan.plan_id, plan.diff_hash)),
            other => Err(format!("no plan: {other:?}").into()),
        }
    }

    /// Lets an apply of `plan` past the approval that the prod profile asks for, and
    /// gives what the request then carries: the approval it was let through on.
    async fn approved(ctx: &WorkerCtx, plan: &Plan) -> Result<Option<ConsumedApproval>, TestError> {
        let profile = *ctx.profile.read().await;
        if profile != Profile::Prod {
            return Ok(None);
        }
        let now = crate::time::now_ms();
        let approver = TokenId("approver".into());
        ctx.approvals.submit(
            plan.0.clone(),
            plan.1.clone(),
            profile,
            &writer(),
            approver,
            now,
        )?;
        Ok(Some(ctx.approvals.consume(&plan.0, &plan.1, profile, now)?))
    }

    async fn apply(ctx: &WorkerCtx, plan: &Plan, approval: Option<ConsumedApproval>) -> JobOutcome {
        let request = ApplyRequest {
            plan_id: plan.0.clone(),
            diff_hash: plan.1.clone(),
            token_id: writer(),
            web: None,
            approval,
        };
        run_apply_job(ctx, APPLY_JOB, request).await.0
    }

    fn failed_as(outcome: &JobOutcome, as_code: &str, saying: &str) -> bool {
        matches!(
            outcome,
            JobOutcome::Err { code, message } if code.as_str() == as_code && message.contains(saying)
        )
    }

    fn failed_as_an_apply(outcome: &JobOutcome, saying: &str) -> bool {
        failed_as(outcome, "apply", saying)
    }

    fn inject(ctx: &WorkerCtx, fault: Fault) -> TestResult {
        let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
        simulator
            .lock()
            .map_err(|_| "the simulator's lock is poisoned")?
            .inject(fault);
        Ok(())
    }

    /// The command byte of every binary frame the simulator has received, in order.
    fn commands_received(ctx: &WorkerCtx) -> Result<Vec<u8>, TestError> {
        let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
        let simulator = simulator
            .lock()
            .map_err(|_| "the simulator's lock is poisoned")?;
        Ok(simulator.commands.clone())
    }

    fn sign_ons(ctx: &WorkerCtx) -> Result<usize, TestError> {
        let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
        let simulator = simulator
            .lock()
            .map_err(|_| "the simulator's lock is poisoned")?;
        Ok(simulator.sign_ons)
    }

    fn dtr_cycles(ctx: &WorkerCtx) -> Result<usize, TestError> {
        let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
        let simulator = simulator
            .lock()
            .map_err(|_| "the simulator's lock is poisoned")?;
        Ok(simulator.dtr_cycles)
    }

    fn write_frames_received(ctx: &WorkerCtx) -> Result<usize, TestError> {
        let write = Cmd::Write.byte();
        Ok(commands_received(ctx)?
            .iter()
            .filter(|command| **command == write)
            .count())
    }

    /// The apply job's last word in the journal is that it was aborted.
    fn closed_in_the_journal(ctx: &WorkerCtx) -> Result<bool, TestError> {
        Ok(matches!(
            ctx.journal.load()?.last(),
            Some(JournalEntry::ApplyAbort { job_id }) if job_id == APPLY_JOB
        ))
    }

    /// The id of the backup that the journal says stands behind the apply. `None` when
    /// the journal does not say the apply was started.
    fn backup_named_in_the_journal(ctx: &WorkerCtx) -> Result<Option<String>, TestError> {
        Ok(b0_named_in_the_journal(ctx)?.map(|(id, _sha)| id))
    }

    /// The id and the full sha256 of the backup the journal names as B0. `None` when
    /// the journal does not say the apply was started.
    fn b0_named_in_the_journal(ctx: &WorkerCtx) -> Result<Option<(String, String)>, TestError> {
        Ok(ctx
            .journal
            .load()?
            .into_iter()
            .find_map(|entry| match entry {
                JournalEntry::ApplyStart {
                    job_id,
                    backup_id,
                    backup_sha256,
                    ..
                } if job_id == APPLY_JOB => Some((backup_id, backup_sha256)),
                _ => None,
            }))
    }

    /// The daemon is unlocked, and would still be after a restart.
    fn left_unlocked(ctx: &WorkerCtx) -> Result<bool, TestError> {
        let unlocked_now = !ctx.locked.in_force().locked;
        ctx.journal.replay(
            &ctx.locked,
            &ctx.write_log,
            &ApplyAudit::new(&ctx.config.data_dir),
        )?;
        Ok(unlocked_now && !ctx.locked.in_force().locked)
    }

    /// Whether the approval `plan` was applied on can let an apply through again.
    fn approval_is_back(ctx: &WorkerCtx, plan: &Plan) -> bool {
        ctx.approvals
            .has_active(&plan.0, &plan.1, Profile::Prod, crate::time::now_ms())
            .is_ok_and(|active| active)
    }

    #[tokio::test]
    async fn an_apply_refused_at_the_plan_check_does_not_lock_on_any_profile() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let no_such_plan = (PlanId::from_bytes([0; 16]), DiffHash("0".repeat(64)));
            let approval = approved(&ctx, &no_such_plan).await?;

            let outcome = apply(&ctx, &no_such_plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "plan"),
                "{profile:?}: {outcome:?}"
            );
            assert!(closed_in_the_journal(&ctx)?, "{profile:?}");
            assert!(left_unlocked(&ctx)?, "{profile:?}");
            assert_eq!(write_frames_received(&ctx)?, 0, "{profile:?}");
            assert_eq!(
                approval_is_back(&ctx, &no_such_plan),
                profile == Profile::Prod,
                "{profile:?}: only the prod profile has an approval to give back"
            );
        }
        Ok(())
    }

    /// The sign-on that fails here is the first one an apply makes, for the check of the
    /// unit against the plan. No test fails the write session's own sign-on, which comes
    /// after it with the same password: the simulator's sign-on fault is used up by the
    /// next frame of any kind, so it cannot be aimed at a later sign-on. That step is
    /// kept on the side that does not lock by its type: it is in `ready_to_write`, which
    /// can fail with nothing but `BeforeAnyWrite`.
    #[tokio::test]
    async fn an_apply_refused_at_sign_on_does_not_lock_on_any_profile() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let mut ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            ctx.config.password = "not-the-password".into();

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "protocol"),
                "{profile:?}: the sign-on that fails is the one for the check of the unit \
                 against the plan, which reports it as the phone system's and not as the \
                 plan's: {outcome:?}"
            );
            assert!(closed_in_the_journal(&ctx)?, "{profile:?}");
            assert!(left_unlocked(&ctx)?, "{profile:?}");
            assert_eq!(
                approval_is_back(&ctx, &plan),
                profile == Profile::Prod,
                "{profile:?}"
            );
        }
        Ok(())
    }

    /// The read of the unit's table, for the check of the unit against the plan, is
    /// refused: that is the phone system's fault, and not a changed base.
    #[tokio::test]
    async fn an_apply_whose_live_table_read_is_refused_is_a_protocol_fault_and_locks_nothing(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            inject(&ctx, Fault::ReadRefused)?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "protocol"),
                "{profile:?}: a refused read of the live table is the phone system's, and \
                 not a changed base: {outcome:?}"
            );
            assert!(closed_in_the_journal(&ctx)?, "{profile:?}");
            assert!(left_unlocked(&ctx)?, "{profile:?}");
            assert_eq!(write_frames_received(&ctx)?, 0, "{profile:?}");
            assert_eq!(
                approval_is_back(&ctx, &plan),
                profile == Profile::Prod,
                "{profile:?}"
            );
        }
        Ok(())
    }

    fn a_field_read() -> kxprov_api::ReadFieldsParams {
        kxprov_api::ReadFieldsParams {
            kind: FieldKindWire::CidName,
            first: 0,
            count: 1,
        }
    }

    #[tokio::test]
    async fn a_read_on_a_line_that_does_not_open_is_transport_and_one_the_unit_refuses_is_protocol(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let mut ctx = worker_on(&tmp, Profile::Prod, false).await?;
        inject(&ctx, Fault::ReadRefused)?;
        let refused = super::run_read(&ctx, "job-read", a_field_read()).await;
        assert!(
            matches!(&refused, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Protocol),
            "{refused:?}"
        );

        ctx.config.sim_pbx = None;
        let unopened = super::run_read(&ctx, "job-read", a_field_read()).await;
        assert!(
            matches!(&unopened, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Transport),
            "{unopened:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_refused_at_the_backup_gate_sends_nothing_and_keeps_its_approval() -> TestResult
    {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, false).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        assert!(
            !approval_is_back(&ctx, &plan),
            "it is spent while the job runs"
        );

        let outcome = apply(&ctx, &plan, approval).await;

        assert!(
            failed_as_an_apply(&outcome, "backup: no verified backup"),
            "{outcome:?}"
        );
        assert_eq!(write_frames_received(&ctx)?, 0);
        assert_eq!(
            backup_named_in_the_journal(&ctx)?,
            None,
            "the apply was never opened in the journal"
        );
        assert!(left_unlocked(&ctx)?);
        assert!(approval_is_back(&ctx, &plan));

        backup_from_an_earlier_job(&ctx).await?;
        let approved_once =
            ctx.approvals
                .consume(&plan.0, &plan.1, Profile::Prod, crate::time::now_ms())?;
        let again = apply(&ctx, &plan, Some(approved_once)).await;
        assert!(
            matches!(again, JobOutcome::ApplyPlan { .. }),
            "the same approval lets the apply through once there is a backup: {again:?}"
        );
        assert!(
            !approval_is_back(&ctx, &plan),
            "an apply that wrote spent it"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_backup_from_before_a_switch_to_prod_does_not_let_a_prod_apply_through() -> TestResult
    {
        for before_the_switch in [Profile::Sim, Profile::Test] {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, before_the_switch, true).await?;
            *ctx.profile.write().await = Profile::Prod;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "was taken on the prod profile"),
                "{before_the_switch:?}: {outcome:?}"
            );
            assert_eq!(write_frames_received(&ctx)?, 0, "{before_the_switch:?}");
            assert_eq!(
                backup_named_in_the_journal(&ctx)?,
                None,
                "{before_the_switch:?}"
            );
            assert!(left_unlocked(&ctx)?, "{before_the_switch:?}");
            assert!(approval_is_back(&ctx, &plan), "{before_the_switch:?}");
            assert_eq!(
                ctx.backups.list()?.len(),
                1,
                "{before_the_switch:?}: the apply took no backup to get itself through"
            );
        }
        Ok(())
    }

    /// An apply whose start cannot be journaled sends nothing and gives its approval back.
    #[tokio::test]
    async fn an_apply_whose_start_cannot_be_journaled_sends_nothing_and_keeps_its_approval(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let journal = tmp.path().join("journal.jsonl");
        std::fs::remove_file(&journal)?;
        std::fs::create_dir(&journal)?;

        let outcome = apply(&ctx, &plan, approval).await;

        assert!(
            failed_as(&outcome, "journal", "ApplyStart not persisted"),
            "{outcome:?}"
        );
        assert_eq!(write_frames_received(&ctx)?, 0);
        assert!(approval_is_back(&ctx, &plan));
        Ok(())
    }

    #[tokio::test]
    async fn a_refusal_says_so_when_its_approval_cannot_be_given_back() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, false).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?.ok_or("no approval")?;
        let why = || Refusal::because(kxprov_api::JobErrorCode::Backup, "why");
        let says_only_why = |outcome: &JobOutcome| matches!(outcome, JobOutcome::Err { code, message } if *code == kxprov_api::JobErrorCode::Backup && message == "why");

        let with_none = give_approval_back(&ctx.approvals, None, why());
        assert!(says_only_why(&with_none), "{with_none:?}");
        assert!(!approval_is_back(&ctx, &plan));

        let given_back = give_approval_back(&ctx.approvals, Some(approval), why());
        assert!(says_only_why(&given_back), "{given_back:?}");
        assert!(approval_is_back(&ctx, &plan));

        let spent_again =
            ctx.approvals
                .consume(&plan.0, &plan.1, Profile::Prod, crate::time::now_ms())?;
        std::fs::write(tmp.path().join("approvals.json"), br#"{"items":[]}"#)?;
        let with_its_row_gone = give_approval_back(&ctx.approvals, Some(spent_again), why());
        assert!(
            failed_as(
                &with_its_row_gone,
                "backup",
                "why; its approval could not be given back"
            ),
            "the book no longer holds the row the lease names: {with_its_row_gone:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn off_the_simulator_an_apply_is_refused_before_anything_is_journaled() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let mut ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let before = commands_received(&ctx)?.len();
        ctx.config.transport = TransportKind::Serial;

        let outcome = apply(&ctx, &plan, approval).await;

        assert!(
            failed_as_an_apply(&outcome, "simulator-only"),
            "{outcome:?}"
        );
        assert!(ctx.journal.load()?.is_empty());
        assert_eq!(commands_received(&ctx)?.len(), before);
        assert!(approval_is_back(&ctx, &plan));
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_whose_rollback_fails_locks_on_every_profile() -> TestResult {
        let faults: [(&[Fault], &[&str]); 2] = [
            (
                &[Fault::NoAckApplied, Fault::SilentWrite],
                &["read-back mismatch"],
            ),
            (
                &[
                    Fault::LinkDropMidChunk { partial_len: 1 },
                    Fault::SilentWrite,
                ],
                &["protocol", "read-back mismatch"],
            ),
        ];
        for profile in EVERY_PROFILE {
            for (sequence, sayings) in &faults {
                let tmp = tempfile::tempdir()?;
                let ctx = worker_on(&tmp, profile, true).await?;
                let plan = planned(&ctx).await?;
                let approval = approved(&ctx, &plan).await?;
                for fault in *sequence {
                    inject(&ctx, fault.clone())?;
                }

                let outcome = apply(&ctx, &plan, approval).await;

                let lock = ctx.locked.in_force();
                for saying in *sayings {
                    assert!(
                        failed_as_an_apply(&outcome, saying),
                        "{profile:?} {sequence:?}: {outcome:?}"
                    );
                    assert!(
                        lock.reason.contains(saying),
                        "{profile:?} {sequence:?}: {lock:?}"
                    );
                }
                assert!(lock.locked, "{profile:?} {sequence:?}");
                assert_eq!(
                    lock.job_id.as_deref(),
                    Some(APPLY_JOB),
                    "{profile:?} {sequence:?}"
                );
                assert!(closed_in_the_journal(&ctx)?, "{profile:?} {sequence:?}");
                assert!(
                    !approval_is_back(&ctx, &plan),
                    "{profile:?} {sequence:?}: an apply that may have written keeps its \
                     approval spent"
                );
                ctx.journal.replay(
                    &ctx.locked,
                    &ctx.write_log,
                    &ApplyAudit::new(&ctx.config.data_dir),
                )?;
                assert_eq!(
                    ctx.locked.in_force(),
                    lock,
                    "{profile:?} {sequence:?}: the apply is closed in the journal, and a \
                     restart keeps the lock as the failure set it"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_journal_names_the_backup_the_gate_accepted_and_not_a_newer_one() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let [accepted] = <[BackupMeta; 1]>::try_from(ctx.backups.list()?)
            .map_err(|listed| format!("not one backup: {listed:?}"))?;
        let of_the_other_line = a_newer_backup(
            &ctx,
            &an_image_of_another_unit(0x01)?,
            BackupLine::Serial,
            Profile::Prod,
        )?;
        let of_another_profile = a_newer_backup(
            &ctx,
            &an_image_of_another_unit(0x02)?,
            BackupLine::Simulator,
            Profile::Test,
        )?;
        let newest_first: Vec<String> = ctx
            .backups
            .list()?
            .into_iter()
            .map(|meta| meta.id)
            .collect();
        assert_eq!(
            newest_first,
            [
                of_another_profile.id,
                of_the_other_line.id,
                accepted.id.clone()
            ],
            "two backups are newer than the one that stands behind the write"
        );
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        inject(&ctx, Fault::SilentWrite)?;

        let outcome = apply(&ctx, &plan, approval).await;

        assert!(
            failed_as_an_apply(&outcome, "read-back mismatch"),
            "the write is made to fail so that the journal is kept: {outcome:?}"
        );
        assert_eq!(
            b0_named_in_the_journal(&ctx)?,
            Some((accepted.id.clone(), accepted.sha256.clone()))
        );
        assert_eq!(
            backup_named_in_the_journal(&ctx)?,
            Some(accepted.id.clone())
        );
        assert_eq!(accepted.sha256.len(), 64);
        assert_ne!(accepted.sha256, accepted.id);
        assert_eq!(
            ctx.backups.list()?.len(),
            3,
            "the apply took no backup of its own"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_write_log_names_b0_by_its_id_and_its_full_sha256() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let [accepted] = <[BackupMeta; 1]>::try_from(ctx.backups.list()?)
            .map_err(|listed| format!("not one backup: {listed:?}"))?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        inject(&ctx, Fault::SilentWrite)?;

        let outcome = apply(&ctx, &plan, approval).await;

        assert!(
            failed_as_an_apply(&outcome, "read-back mismatch"),
            "{outcome:?}"
        );
        let logged = logged_for_the_apply(&ctx)?;
        let Some(WriteEvent::ApplyIntent { b0: Some(b0), .. }) = logged.first() else {
            return Err("no apply intent".into());
        };
        assert_eq!(b0.backup_id, accepted.id);
        assert_eq!(b0.sha256, accepted.sha256);
        assert_eq!(b0.sha256.len(), 64);
        assert_ne!(b0.sha256, b0.backup_id);
        assert_eq!(
            b0_named_in_the_journal(&ctx)?,
            Some((accepted.id, accepted.sha256))
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_on_prod_stands_on_a_backup_taken_on_prod_and_then_again_on_test() -> TestResult
    {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        *ctx.profile.write().await = Profile::Test;
        let again = match run_backup(
            &ctx,
            "job-again-on-test",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await
        {
            JobOutcome::BackupNow(done) => done.backup,
            other => return Err(format!("no backup: {other:?}").into()),
        };
        *ctx.profile.write().await = Profile::Prod;
        let [accepted] = <[BackupMeta; 1]>::try_from(ctx.backups.list()?)
            .map_err(|listed| format!("not one backup: {listed:?}"))?;
        assert_eq!(
            accepted.id, again.id,
            "the simulator has not changed, so it is the same backup"
        );
        assert_eq!(accepted.profile, Some(Profile::Test));
        assert_eq!(
            ctx.backups.profiles_of(&accepted),
            [Profile::Test, Profile::Prod]
        );
        assert_eq!(
            again.profiles,
            [Profile::Test, Profile::Prod],
            "the reply names both, the later first"
        );
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        inject(&ctx, Fault::SilentWrite)?;

        let outcome = apply(&ctx, &plan, approval).await;

        assert!(
            failed_as_an_apply(&outcome, "read-back mismatch"),
            "the write went out behind that backup: {outcome:?}"
        );
        let logged = logged_for_the_apply(&ctx)?;
        let Some(WriteEvent::ApplyIntent { b0: Some(b0), .. }) = logged.first() else {
            return Err("no apply intent".into());
        };
        assert_eq!(b0.backup_id, accepted.id);
        assert_eq!(
            b0.profile,
            Profile::Prod,
            "the restore point is named for the profile it stood under, not for the one it \
             was last taken on"
        );
        assert_eq!(
            b0_named_in_the_journal(&ctx)?,
            Some((accepted.id, accepted.sha256))
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_restore_point_is_named_for_the_line_of_the_write_and_not_the_backups_latest_save(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let [on_prod] = <[BackupMeta; 1]>::try_from(ctx.backups.list()?)
            .map_err(|listed| format!("not one backup: {listed:?}"))?;
        assert_eq!(on_prod.taken_on(), Some(BackupLine::Simulator));
        let its_image = image_from_wire(
            &ctx.backups.verified(&on_prod.id)?.tables,
            &Label::default(),
        )?;
        let on_the_other_line = ctx.backups.save_verified(
            &its_image,
            &ctx.goliath,
            Taken {
                line: BackupLine::Serial,
                operational_mode: OperationalMode::Testing,
                profile: Profile::Test,
            },
        )?;
        assert_eq!(on_the_other_line.id, on_prod.id);
        assert_eq!(
            on_the_other_line.taken_on(),
            Some(BackupLine::Serial),
            "its fields now say the other line"
        );
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        inject(&ctx, Fault::SilentWrite)?;

        let outcome = apply(&ctx, &plan, approval).await;

        assert!(
            failed_as_an_apply(&outcome, "read-back mismatch"),
            "the write went out behind the save under prod on this line: {outcome:?}"
        );
        let logged = logged_for_the_apply(&ctx)?;
        let Some(WriteEvent::ApplyIntent { b0: Some(b0), .. }) = logged.first() else {
            return Err("no apply intent".into());
        };
        assert_eq!(b0.backup_id, on_prod.id);
        assert_eq!(
            (b0.profile, b0.line),
            (Profile::Prod, BackupLine::Simulator),
            "the restore point is the save the gate went by"
        );
        Ok(())
    }

    #[tokio::test]
    async fn off_the_prod_profile_an_apply_needs_no_backup_and_names_the_one_it_has() -> TestResult
    {
        for profile in [Profile::Sim, Profile::Test] {
            for with_a_backup in [false, true] {
                let tmp = tempfile::tempdir()?;
                let ctx = worker_on(&tmp, profile, with_a_backup).await?;
                let behind_the_write = ctx.backups.list()?.first().map(|meta| meta.id.clone());
                a_newer_backup(
                    &ctx,
                    &an_image_of_another_unit(0x01)?,
                    BackupLine::Simulator,
                    Profile::Prod,
                )?;
                let plan = planned(&ctx).await?;
                inject(&ctx, Fault::SilentWrite)?;

                let outcome = apply(&ctx, &plan, None).await;

                assert!(
                    failed_as_an_apply(&outcome, "read-back mismatch"),
                    "{profile:?}: the write goes ahead with or without a backup: {outcome:?}"
                );
                assert_eq!(
                    backup_named_in_the_journal(&ctx)?,
                    Some(behind_the_write.unwrap_or_default()),
                    "{profile:?}, with a backup {with_a_backup}: the journal names the backup \
                     taken on this profile, and never the newer one taken on prod"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_succeeds_leaves_the_daemon_unlocked_on_every_profile() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                matches!(outcome, JobOutcome::ApplyPlan { .. }),
                "{profile:?}: {outcome:?}"
            );
            assert!(!ctx.locked.in_force().locked, "{profile:?}");
            assert!(ctx.journal.load()?.is_empty(), "{profile:?}");
            ctx.journal.replay(
                &ctx.locked,
                &ctx.write_log,
                &ApplyAudit::new(&ctx.config.data_dir),
            )?;
            assert!(!ctx.locked.in_force().locked, "{profile:?}");
            assert!(write_frames_received(&ctx)? > 0, "{profile:?}");
            assert_eq!(
                ctx.backups.list()?.len(),
                1,
                "{profile:?}: an apply takes no backup"
            );
            assert!(!approval_is_back(&ctx, &plan), "{profile:?}");
        }
        Ok(())
    }

    /// Tester drop-in (D55 #163 @ 5bd55e6): kills X1 (the call site in `run_apply_job`
    /// skipped). The lock lands after the plan is made and approved, as if set between
    /// the API's accept and the worker's turn. The job itself must refuse, write nothing
    /// to the journal, and leave the lock as it was.
    #[tokio::test]
    async fn a_lock_set_after_the_apply_was_accepted_stops_the_job_itself_on_every_profile(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            ctx.locked
                .set_locked("set after accept", None, crate::time::now_ms())?;
            let journal_before = ctx.journal.load()?.len();

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                matches!(&outcome, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Locked),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(ctx.journal.load()?.len(), journal_before, "{profile:?}");
            let lock = ctx.locked.in_force();
            assert!(
                lock.locked && lock.reason == "set after accept",
                "{profile:?}: {lock:?}"
            );
            assert_eq!(
                approval_is_back(&ctx, &plan),
                profile == Profile::Prod,
                "{profile:?}: the job sent nothing, so its approval is not spent"
            );
        }
        Ok(())
    }

    /// What the write log holds for the apply job, oldest first.
    fn logged_for_the_apply(ctx: &WorkerCtx) -> Result<Vec<WriteEvent>, TestError> {
        Ok(ctx
            .write_log
            .load()?
            .into_iter()
            .filter(|entry| entry.owner.job_id == APPLY_JOB)
            .map(|entry| entry.event)
            .collect())
    }

    /// Where each write of `plan` lands, as the write log names it.
    fn targets_of(ctx: &WorkerCtx, plan: &Plan) -> Result<Vec<WriteTarget>, TestError> {
        Ok(ctx
            .plans
            .get(&plan.0)?
            .writes
            .iter()
            .map(|w| {
                Ok(WriteTarget {
                    table: w.table,
                    record: w.record,
                    word: w.word,
                    words: u16::try_from(w.new.len() / 2)?,
                })
            })
            .collect::<Result<_, std::num::TryFromIntError>>()?)
    }

    fn recorded(token: &str) -> RecordedPrincipal {
        RecordedPrincipal::from(&Principal::Token(TokenId(token.into())))
    }

    /// The intent of an apply of `plan` by the writer, which on prod the approver
    /// approved ([`approved`]), and which no one had to approve on another profile.
    fn intent_of(plan: &Plan, profile: Profile, b0: Option<RestorePoint>) -> WriteEvent {
        WriteEvent::ApplyIntent {
            plan_id: plan.0.as_str().to_string(),
            diff_hash: plan.1 .0.clone(),
            by: Some(recorded("writer")),
            approved_by: (profile == Profile::Prod).then(|| recorded("approver")),
            b0,
        }
    }

    fn ended(end: ApplyEnd, code: Option<&str>) -> WriteEvent {
        WriteEvent::ApplyOutcome {
            end,
            code: code.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn every_write_is_logged_before_it_is_sent_and_once_it_is_read_back_with_its_b0(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let [accepted] = <[BackupMeta; 1]>::try_from(ctx.backups.list()?)
                .map_err(|listed| format!("not one backup: {listed:?}"))?;
            let of_another_profile = if profile == Profile::Prod {
                Profile::Test
            } else {
                Profile::Prod
            };
            a_newer_backup(
                &ctx,
                &an_image_of_another_unit(0x01)?,
                BackupLine::Simulator,
                of_another_profile,
            )?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let targets = targets_of(&ctx, &plan)?;
            assert!(!targets.is_empty());

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                matches!(outcome, JobOutcome::ApplyPlan { .. }),
                "{profile:?}: {outcome:?}"
            );
            let b0 = RestorePoint {
                backup_id: accepted.id.clone(),
                sha256: accepted.sha256.clone(),
                tables_sha256: accepted.tables_sha256.clone(),
                profile,
                line: BackupLine::Simulator,
            };
            let mut expected = vec![intent_of(&plan, profile, Some(b0))];
            for target in &targets {
                expected.push(WriteEvent::WriteIntent { target: *target });
                expected.push(WriteEvent::WriteVerified { target: *target });
            }
            expected.push(ended(ApplyEnd::Applied, None));
            assert_eq!(logged_for_the_apply(&ctx)?, expected, "{profile:?}");
            assert_eq!(write_frames_received(&ctx)?, targets.len(), "{profile:?}");
            assert_eq!(
                backup_named_in_the_journal(&ctx)?,
                None,
                "{profile:?}: the journal was emptied, the write log was not"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_write_log_survives_a_backup_commit_a_replay_and_a_restart() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let applied = apply(&ctx, &plan, approval).await;
        assert!(
            matches!(applied, JobOutcome::ApplyPlan { .. }),
            "{applied:?}"
        );
        let logged = std::fs::read(ctx.write_log.path())?;

        backup_from_an_earlier_job(&ctx).await?;
        assert!(
            ctx.journal.load()?.is_empty(),
            "the backup emptied the journal"
        );
        ctx.journal.replay(
            &ctx.locked,
            &ctx.write_log,
            &ApplyAudit::new(&ctx.config.data_dir),
        )?;
        let restarted = test_worker_ctx(&tmp, false);

        assert_eq!(std::fs::read(restarted.write_log.path())?, logged);
        assert_eq!(
            logged_for_the_apply(&restarted)?.last(),
            Some(&ended(ApplyEnd::Applied, None))
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(restarted.write_log.path())?.permissions(),
        ) & 0o777;
        assert_eq!(mode, 0o600);
        Ok(())
    }

    #[tokio::test]
    async fn the_write_log_holds_no_bytes_written_or_read() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let applied = apply(&ctx, &plan, approval).await;
        assert!(
            matches!(applied, JobOutcome::ApplyPlan { .. }),
            "{applied:?}"
        );

        let text = std::fs::read_to_string(ctx.write_log.path())?;
        assert!(!text.contains("CHANGED"), "{text}");
        for w in ctx.plans.get(&plan.0)?.writes {
            for bytes in [&w.base, &w.new] {
                assert!(!text.contains(&hex::encode(bytes)), "{text}");
                let as_numbers = serde_json::to_string(bytes)?;
                assert!(
                    !text.contains(as_numbers.trim_matches(['[', ']'])),
                    "{text}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_whose_intent_cannot_be_logged_sends_nothing_and_journals_nothing(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let journal_before = ctx.journal.load()?;

            let refused_appends = refused::refuse_appends_after(ctx.write_log.path(), 0);
            let outcome = apply(&ctx, &plan, approval).await;
            drop(refused_appends);

            assert!(
                failed_as(&outcome, "write_log", "apply intent not logged"),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(write_frames_received(&ctx)?, 0, "{profile:?}");
            assert_eq!(ctx.journal.load()?, journal_before, "{profile:?}");
            assert!(logged_for_the_apply(&ctx)?.is_empty(), "{profile:?}");
            assert!(left_unlocked(&ctx)?, "{profile:?}");
            assert_eq!(
                approval_is_back(&ctx, &plan),
                profile == Profile::Prod,
                "{profile:?}: nothing was sent, so the approval is not spent"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn no_write_frame_is_sent_whose_intent_cannot_be_logged() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;

            let refused_appends = refused::refuse_appends_after(ctx.write_log.path(), 1);
            let outcome = apply(&ctx, &plan, approval).await;
            drop(refused_appends);

            assert!(
                failed_as_an_apply(&outcome, "write log"),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(write_frames_received(&ctx)?, 0, "{profile:?}");
            assert!(closed_in_the_journal(&ctx)?, "{profile:?}");
            assert_eq!(
                approval_is_back(&ctx, &plan),
                profile == Profile::Prod,
                "{profile:?}"
            );
            let logged = logged_for_the_apply(&ctx)?;
            assert!(
                matches!(logged.first(), Some(WriteEvent::ApplyIntent { .. })),
                "{profile:?}: {logged:?}"
            );
            assert_eq!(
                logged.len(),
                1,
                "{profile:?}: the end could not be logged either"
            );

            assert!(left_unlocked(&ctx)?, "{profile:?}: a restart locks nothing");
            assert_eq!(
                logged_for_the_apply(&ctx)?.get(1..),
                Some(&[ended(ApplyEnd::Unterminated, None)][..]),
                "{profile:?}: the restart gives the intent its end"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_write_read_back_and_not_logged_as_such_locks() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;

            let refused_appends = refused::refuse_appends_after(ctx.write_log.path(), 2);
            let outcome = apply(&ctx, &plan, approval).await;
            drop(refused_appends);

            assert!(
                failed_as_an_apply(&outcome, "write log"),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(write_frames_received(&ctx)?, 1, "{profile:?}");
            assert!(ctx.locked.in_force().locked, "{profile:?}");
            assert!(closed_in_the_journal(&ctx)?, "{profile:?}");
            assert!(!approval_is_back(&ctx, &plan), "{profile:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_failed_after_a_frame_is_rolled_back_and_logged_as_such() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let first = *targets_of(&ctx, &plan)?.first().ok_or("no write")?;
            let b0_id = ctx.backups.list()?.first().map(|meta| meta.id.clone());
            inject(&ctx, Fault::SilentWrite)?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "read-back mismatch"),
                "{profile:?}: {outcome:?}"
            );
            assert!(!ctx.locked.in_force().locked, "{profile:?}");
            let logged = logged_for_the_apply(&ctx)?;
            assert_eq!(
                logged.get(1..),
                Some(
                    &[
                        WriteEvent::WriteIntent { target: first },
                        WriteEvent::RollbackIntent {
                            target: first,
                            b0_id: b0_id.clone()
                        },
                        WriteEvent::RollbackVerified {
                            target: first,
                            b0_id
                        },
                        ended(ApplyEnd::RolledBack, Some("apply")),
                    ][..]
                ),
                "{profile:?}: {logged:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_whose_rollback_fails_is_logged_as_having_sent_and_locks() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let first = *targets_of(&ctx, &plan)?.first().ok_or("no write")?;
            let b0_id = ctx.backups.list()?.first().map(|meta| meta.id.clone());
            inject(&ctx, Fault::NoAckApplied)?;
            inject(&ctx, Fault::SilentWrite)?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "read-back mismatch"),
                "{profile:?}: {outcome:?}"
            );
            assert!(ctx.locked.in_force().locked, "{profile:?}");
            let logged = logged_for_the_apply(&ctx)?;
            assert_eq!(
                logged.get(1..),
                Some(
                    &[
                        WriteEvent::WriteIntent { target: first },
                        WriteEvent::RollbackIntent {
                            target: first,
                            b0_id
                        },
                        ended(ApplyEnd::MayHaveSent, Some("apply")),
                    ][..]
                ),
                "{profile:?}: {logged:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_refused_before_any_write_is_logged_as_having_sent_nothing() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let no_such_plan = (PlanId::from_bytes([0; 16]), DiffHash("0".repeat(64)));
            let approval = approved(&ctx, &no_such_plan).await?;
            let b0 = ctx.backups.list()?.first().map(|meta| RestorePoint {
                backup_id: meta.id.clone(),
                sha256: meta.sha256.clone(),
                tables_sha256: meta.tables_sha256.clone(),
                profile,
                line: BackupLine::Simulator,
            });

            let outcome = apply(&ctx, &no_such_plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "plan"),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(
                logged_for_the_apply(&ctx)?,
                [
                    intent_of(&no_such_plan, profile, b0),
                    ended(ApplyEnd::NothingSent, Some("apply")),
                ],
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_whose_end_cannot_be_logged_locks_and_a_restart_logs_it_cut_short(
    ) -> TestResult {
        let counted = tempfile::tempdir()?;
        let ctx = worker_on(&counted, Profile::Prod, true).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let applied = apply(&ctx, &plan, approval).await;
        assert!(
            matches!(applied, JobOutcome::ApplyPlan { .. }),
            "{applied:?}"
        );
        let before_the_end = logged_for_the_apply(&ctx)?.len() - 1;

        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let refused_appends = refused::refuse_appends_after(ctx.write_log.path(), before_the_end);
        let outcome = apply(&ctx, &plan, approval).await;
        drop(refused_appends);

        assert!(
            failed_as(&outcome, "write_log", "applied end was not written"),
            "{outcome:?}"
        );
        assert!(ctx.locked.in_force().locked);
        assert!(
            backup_named_in_the_journal(&ctx)?.is_some(),
            "the apply stays open"
        );
        backup_from_an_earlier_job(&ctx).await?;
        assert!(
            ctx.journal.load()?.is_empty(),
            "the backup's commit emptied the journal"
        );
        ctx.journal.replay(
            &ctx.locked,
            &ctx.write_log,
            &ApplyAudit::new(&ctx.config.data_dir),
        )?;
        ctx.journal.replay(
            &ctx.locked,
            &ctx.write_log,
            &ApplyAudit::new(&ctx.config.data_dir),
        )?;
        let ends: Vec<WriteEvent> = logged_for_the_apply(&ctx)?
            .into_iter()
            .filter(|event| matches!(event, WriteEvent::ApplyOutcome { .. }))
            .collect();
        assert_eq!(
            ends,
            [ended(ApplyEnd::CutShort, None)],
            "the write log, not the journal, gives the apply its one end"
        );
        assert!(ctx.locked.in_force().locked);
        Ok(())
    }

    /// What the apply audit holds, oldest first.
    fn audited(ctx: &WorkerCtx) -> Result<Vec<ApplyJobEnded>, TestError> {
        Ok(ApplyAudit::new(&ctx.config.data_dir).load()?)
    }

    /// The backup the intent of job `job_id` recorded as B0, if it logged an intent that
    /// recorded one.
    fn b0_logged_for(ctx: &WorkerCtx, job_id: &str) -> Result<Option<String>, TestError> {
        Ok(ctx.write_log.load()?.into_iter().find_map(|entry| {
            match (entry.owner.job_id == job_id, entry.event) {
                (true, WriteEvent::ApplyIntent { b0, .. }) => b0.map(|b0| b0.backup_id),
                _ => None,
            }
        }))
    }

    /// The id the write log gave the apply of the apply job, if its intent was logged.
    fn logged_as(ctx: &WorkerCtx) -> Result<Option<String>, TestError> {
        Ok(ctx
            .write_log
            .load()?
            .into_iter()
            .find(|entry| entry.owner.job_id == APPLY_JOB)
            .map(|entry| entry.owner.apply_id))
    }

    /// The one entry the apply audit is to hold for the apply job of `plan` that
    /// [`apply`] runs, with the time the entry itself has.
    fn the_one_end(
        ctx: &WorkerCtx,
        plan: &Plan,
        profile: Profile,
        end: ApplyEnd,
        code: Option<&str>,
    ) -> Result<Vec<ApplyJobEnded>, TestError> {
        the_one_end_of(APPLY_JOB, ctx, plan, profile, end, code)
    }

    /// The one entry the apply audit is to hold for the apply job `job_id` of `plan`,
    /// with the time the entry itself has.
    fn the_one_end_of(
        job_id: &str,
        ctx: &WorkerCtx,
        plan: &Plan,
        profile: Profile,
        end: ApplyEnd,
        code: Option<&str>,
    ) -> Result<Vec<ApplyJobEnded>, TestError> {
        let entries = audited(ctx)?;
        let at_ms = entries.first().map(|entry| entry.at_ms).unwrap_or_default();
        if at_ms == 0 {
            return Err(format!("no entry with a time: {entries:?}").into());
        }
        Ok(vec![ApplyJobEnded {
            at_ms,
            job_id: job_id.to_owned(),
            plan_id: plan.0.clone(),
            diff_hash: plan.1.clone(),
            profile,
            line: BackupLine::Simulator,
            end,
            code: code.map(str::to_owned),
            apply_id: logged_as(ctx)?,
            after: None,
            by: Some(recorded("writer")),
            b0_recorded: b0_logged_for(ctx, job_id)?,
        }])
    }

    #[tokio::test]
    async fn an_apply_that_wrote_is_audited_as_applied_under_the_id_the_write_log_gave_it(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            assert_eq!(
                audited(&ctx)?,
                Vec::new(),
                "{profile:?}: a plan is no apply"
            );

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                matches!(outcome, JobOutcome::ApplyPlan { .. }),
                "{profile:?}: {outcome:?}"
            );
            assert!(logged_as(&ctx)?.is_some(), "{profile:?}");
            assert_eq!(
                audited(&ctx)?,
                the_one_end(&ctx, &plan, profile, ApplyEnd::Applied, None)?,
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_was_rolled_back_or_may_have_sent_is_audited_as_that() -> TestResult {
        for profile in EVERY_PROFILE {
            for (faults, end) in [
                (&[Fault::SilentWrite][..], ApplyEnd::RolledBack),
                (
                    &[Fault::NoAckApplied, Fault::SilentWrite][..],
                    ApplyEnd::MayHaveSent,
                ),
            ] {
                let tmp = tempfile::tempdir()?;
                let ctx = worker_on(&tmp, profile, true).await?;
                let plan = planned(&ctx).await?;
                let approval = approved(&ctx, &plan).await?;
                for fault in faults {
                    inject(&ctx, fault.clone())?;
                }

                let outcome = apply(&ctx, &plan, approval).await;

                assert!(
                    failed_as_an_apply(&outcome, "read-back mismatch"),
                    "{profile:?}: {outcome:?}"
                );
                assert!(logged_as(&ctx)?.is_some(), "{profile:?}");
                assert_eq!(
                    audited(&ctx)?,
                    the_one_end(&ctx, &plan, profile, end, Some("apply"))?,
                    "{profile:?}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_may_have_sent_and_could_not_persist_locked_is_audited_as_may_have_sent(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let mut ctx = worker_on(&tmp, profile, true).await?;
            let lock_dir = tmp.path().join("lock-on-a-disk-that-cannot-sync");
            std::fs::create_dir_all(&lock_dir)?;
            ctx.locked = crate::locked::LockedStore::new(&lock_dir);
            let refused_syncs = crate::atomic_write::observed::refuse_syncs_of(&lock_dir);
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            inject(&ctx, Fault::NoAckApplied)?;
            inject(&ctx, Fault::SilentWrite)?;

            let outcome = apply(&ctx, &plan, approval).await;
            drop(refused_syncs);

            assert!(
                failed_as(&outcome, "locked", "LOCKED could not be persisted"),
                "{profile:?}: {outcome:?}"
            );
            assert!(logged_as(&ctx)?.is_some(), "{profile:?}");
            assert_eq!(
                audited(&ctx)?,
                the_one_end(&ctx, &plan, profile, ApplyEnd::MayHaveSent, Some("locked"))?,
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_whose_end_cannot_be_written_to_the_audit_still_ends_as_it_did() -> TestResult
    {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let in_the_audits_place = ctx
                .config
                .data_dir
                .join(crate::apply_audit::APPLY_AUDIT_FILE);
            std::fs::create_dir(&in_the_audits_place)?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                matches!(outcome, JobOutcome::ApplyPlan { .. }),
                "{profile:?}: {outcome:?}"
            );
            assert!(in_the_audits_place.is_dir(), "{profile:?}");
            let ends: Vec<WriteEvent> = logged_for_the_apply(&ctx)?
                .into_iter()
                .filter(|event| matches!(event, WriteEvent::ApplyOutcome { .. }))
                .collect();
            assert_eq!(ends, [ended(ApplyEnd::Applied, None)], "{profile:?}");
            assert!(!ctx.locked.in_force().locked, "{profile:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_turned_away_at_a_gate_is_audited_with_the_gate_and_no_apply_id() -> TestResult
    {
        let tmp = tempfile::tempdir()?;
        let with_no_backup = worker_on(&tmp, Profile::Prod, false).await?;
        let plan = planned(&with_no_backup).await?;
        let approval = approved(&with_no_backup, &plan).await?;
        let outcome = apply(&with_no_backup, &plan, approval).await;
        assert!(failed_as_an_apply(&outcome, "backup"), "{outcome:?}");
        assert_eq!(logged_as(&with_no_backup)?, None, "no intent was logged");
        assert_eq!(
            audited(&with_no_backup)?,
            the_one_end(
                &with_no_backup,
                &plan,
                Profile::Prod,
                ApplyEnd::NothingSent,
                Some("apply")
            )?
        );

        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            ctx.locked.set_locked("a rollback failed", Some("j1"), 1)?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as(&outcome, "locked", "LOCKED"),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(logged_as(&ctx)?, None, "{profile:?}");
            assert_eq!(
                audited(&ctx)?,
                the_one_end(&ctx, &plan, profile, ApplyEnd::NothingSent, Some("locked"))?,
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_refused_after_its_intent_is_audited_under_the_id_of_that_intent() -> TestResult
    {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let no_such_plan = (PlanId::from_bytes([0; 16]), DiffHash("0".repeat(64)));
            let approval = approved(&ctx, &no_such_plan).await?;

            let outcome = apply(&ctx, &no_such_plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "plan"),
                "{profile:?}: {outcome:?}"
            );
            assert!(logged_as(&ctx)?.is_some(), "{profile:?}");
            assert_eq!(
                audited(&ctx)?,
                the_one_end(
                    &ctx,
                    &no_such_plan,
                    profile,
                    ApplyEnd::NothingSent,
                    Some("apply")
                )?,
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_wrote_and_could_not_log_its_end_is_audited_as_applied_with_why(
    ) -> TestResult {
        let counted = tempfile::tempdir()?;
        let ctx = worker_on(&counted, Profile::Prod, true).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        apply(&ctx, &plan, approval).await;
        let before_the_end = logged_for_the_apply(&ctx)?.len() - 1;

        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let refused_appends = refused::refuse_appends_after(ctx.write_log.path(), before_the_end);
        let outcome = apply(&ctx, &plan, approval).await;
        drop(refused_appends);

        assert!(
            failed_as(&outcome, "write_log", "applied end was not written"),
            "{outcome:?}"
        );
        assert_eq!(
            audited(&ctx)?,
            the_one_end(
                &ctx,
                &plan,
                Profile::Prod,
                ApplyEnd::Applied,
                Some("write_log")
            )?,
            "every write was sent and read back, and the code says what then failed"
        );
        Ok(())
    }

    /// What has become of the writer's token by the time the worker takes up its jobs.
    enum Token {
        /// It was reissued after the jobs were queued.
        Reissued,
        /// The token store can no longer say.
        Unreadable,
        /// It was revoked in the token store, and nothing told the queue.
        Revoked,
    }

    /// A queue no worker is on yet, with an apply of a plan waiting in it under the
    /// writer's token, queued as the API queues it.
    struct Queued {
        queue: Arc<crate::queue::JobQueue>,
        /// What a worker will take the queue's jobs from.
        jobs: tokio::sync::mpsc::Receiver<crate::queue::JobRequest>,
        tokens: crate::tokens::TokenStore,
        token_file: std::path::PathBuf,
        /// The id the queue gave the apply.
        apply_job: String,
        /// What the worker will tell the apply.
        told_the_apply: tokio::sync::oneshot::Receiver<JobOutcome>,
    }

    impl Queued {
        /// Puts a worker on the queue, and gives it with what it will tell the apply.
        fn worked(
            self,
            ctx: &Arc<WorkerCtx>,
        ) -> (
            tokio::task::JoinHandle<()>,
            tokio::sync::oneshot::Receiver<JobOutcome>,
        ) {
            let worker = tokio::spawn(super::run_worker(
                self.jobs,
                Arc::clone(ctx),
                self.queue,
                self.tokens,
            ));
            (worker, self.told_the_apply)
        }
    }

    fn a_read() -> crate::queue::JobKind {
        crate::queue::JobKind::ReadFields {
            params: kxprov_api::ReadFieldsParams {
                kind: FieldKindWire::CidName,
                first: 0,
                count: 1,
            },
        }
    }

    async fn queued_as_the_writer(
        queue: &crate::queue::JobQueue,
        kind: crate::queue::JobKind,
    ) -> Result<(String, tokio::sync::oneshot::Receiver<JobOutcome>), TestError> {
        let as_the_writer = Some(crate::job_principal::JobPrincipal::Token(writer()));
        queue
            .enqueue_or_hand_back(kind, as_the_writer, now_ms())
            .await
            .map_err(|refused| format!("not queued: {:?}", refused.error).into())
    }

    async fn with_an_apply_waiting(
        tmp: &tempfile::TempDir,
        plan: &Plan,
    ) -> Result<Queued, TestError> {
        let token_file = tmp.path().join("tokens.json");
        crate::test_util::write_integration_tokens(&token_file);
        let tokens = crate::tokens::TokenStore::load_insecure(token_file.clone())?;
        let (tx, jobs) = tokio::sync::mpsc::channel(32);
        let queue = Arc::new(crate::queue::JobQueue::new(tx));
        let an_apply = crate::queue::JobKind::ApplyPlan(ApplyRequest {
            plan_id: plan.0.clone(),
            diff_hash: plan.1.clone(),
            token_id: writer(),
            web: None,
            approval: None,
        });
        let (apply_job, told_the_apply) = queued_as_the_writer(&queue, an_apply).await?;
        Ok(Queued {
            queue,
            jobs,
            tokens,
            token_file,
            apply_job,
            told_the_apply,
        })
    }

    /// What the records held of a job at the moment it left the queue.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct AsItLeft {
        job_id: String,
        /// Whether the apply audit held an end of the job.
        ended_in_the_audit: bool,
        /// Whether the write log held an apply of the job with no end.
        open_in_the_write_log: bool,
    }

    /// Has the queue note what is on record of each job as that job leaves it.
    fn noting_what_is_on_record_as_a_job_leaves(
        queue: &crate::queue::JobQueue,
        ctx: &Arc<WorkerCtx>,
    ) -> Arc<std::sync::Mutex<Vec<AsItLeft>>> {
        let noted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (notes, ctx) = (Arc::clone(&noted), Arc::clone(ctx));
        let note = move |job_id: &str| {
            let ended_in_the_audit =
                audited(&ctx).is_ok_and(|ends| ends.iter().any(|ended| ended.job_id == job_id));
            let open_in_the_write_log = ctx
                .write_log
                .open_applies()
                .map_or(true, |open| open.iter().any(|o| o.owner.job_id == job_id));
            notes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(AsItLeft {
                    job_id: job_id.to_owned(),
                    ended_in_the_audit,
                    open_in_the_write_log,
                });
        };
        *queue
            .as_a_job_leaves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(note));
        noted
    }

    fn what_was_noted(noted: &std::sync::Mutex<Vec<AsItLeft>>) -> Vec<AsItLeft> {
        noted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// `apply_status` takes a plan with no job in the queue as one whose records are
    /// whole. That holds only while a job leaves the queue after its end is on record.
    #[tokio::test]
    async fn an_apply_that_ran_leaves_the_queue_only_once_both_records_hold_its_end() -> TestResult
    {
        let tmp = tempfile::tempdir()?;
        let ctx = Arc::new(worker_on(&tmp, Profile::Test, true).await?);
        let plan = planned(&ctx).await?;
        let waiting = with_an_apply_waiting(&tmp, &plan).await?;
        let apply_job = waiting.apply_job.clone();
        let noted = noting_what_is_on_record_as_a_job_leaves(&waiting.queue, &ctx);

        let (worker, told_the_apply) = waiting.worked(&ctx);
        let outcome = told_the_apply.await?;
        worker.abort();
        assert!(
            matches!(outcome, JobOutcome::ApplyPlan { .. }),
            "{outcome:?}"
        );
        assert!(
            ctx.write_log
                .logged_applies()?
                .iter()
                .any(|apply| apply.owner.job_id == apply_job && apply.end.is_some()),
            "the job began an apply in the write log and ended it there"
        );
        assert_eq!(
            what_was_noted(&noted),
            [AsItLeft {
                job_id: apply_job,
                ended_in_the_audit: true,
                open_in_the_write_log: false,
            }],
            "as it left the queue, the audit held its end and the write log held nothing \
             of it open"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_is_turned_away_leaves_the_queue_only_once_the_audit_holds_its_end(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = Arc::new(worker_on(&tmp, Profile::Test, true).await?);
        let plan = (PlanId::from_bytes([0xaa; 16]), DiffHash("d".repeat(64)));
        let waiting = with_an_apply_waiting(&tmp, &plan).await?;
        let apply_job = waiting.apply_job.clone();
        let noted = noting_what_is_on_record_as_a_job_leaves(&waiting.queue, &ctx);
        waiting.queue.bump_token_epoch(&writer());

        let (worker, told_the_apply) = waiting.worked(&ctx);
        let outcome = told_the_apply.await?;
        worker.abort();
        assert!(failed_as(&outcome, "token_revoked", ""), "{outcome:?}");
        assert_eq!(
            what_was_noted(&noted),
            [AsItLeft {
                job_id: apply_job,
                ended_in_the_audit: true,
                open_in_the_write_log: false,
            }]
        );
        Ok(())
    }

    /// Waits until the worker has answered each of these jobs, whatever it told them.
    /// A job queued after its token was reissued carries the new epoch and runs. One
    /// queued under a token store that cannot say is turned away. Either way nothing
    /// is left in the queue for a worker that is about to be stopped.
    async fn answered_whatever_the_answer(
        told: Vec<tokio::sync::oneshot::Receiver<JobOutcome>>,
    ) -> TestResult {
        for told in told {
            told.await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_job_the_worker_turns_away_for_its_token_is_audited_failed_and_gives_its_place_back(
    ) -> TestResult {
        use crate::rate_limit::{JOBS_PER_MINUTE, QUEUE_DEPTH_MAX};

        let at_its_limit = usize::try_from(QUEUE_DEPTH_MAX)?;
        const {
            assert!(
                JOBS_PER_MINUTE > 2 * QUEUE_DEPTH_MAX,
                "this test queues the token to its limit twice, and once more, within a minute: \
                 the limit it means to meet is the one on the token's place in the queue"
            );
        }
        for (token, code) in [
            (Token::Reissued, "token_revoked"),
            (Token::Unreadable, "token"),
            (Token::Revoked, "token_revoked"),
        ] {
            let tmp = tempfile::tempdir()?;
            let ctx = Arc::new(worker_on(&tmp, Profile::Test, true).await?);
            let plan = (PlanId::from_bytes([0xaa; 16]), DiffHash("d".repeat(64)));

            let waiting = with_an_apply_waiting(&tmp, &plan).await?;
            let queue = Arc::clone(&waiting.queue);
            let apply_job = waiting.apply_job.clone();
            let mut reads = Vec::new();
            for _ in 1..at_its_limit {
                reads.push(queued_as_the_writer(&queue, a_read()).await?.1);
            }
            let as_the_writer = Some(crate::job_principal::JobPrincipal::Token(writer()));
            let one_more = queue.enqueue(a_read(), as_the_writer, now_ms()).await;
            assert!(
                matches!(one_more, Err(crate::queue::QueueError::RateLimit)),
                "{code}: the token is at its limit while its jobs wait"
            );
            match token {
                Token::Reissued => queue.bump_token_epoch(&writer()),
                Token::Unreadable => {
                    waiting.tokens.set_enforce_secure_reload_for_test(true);
                    std::fs::remove_file(&waiting.token_file)?;
                    std::fs::create_dir(&waiting.token_file)?;
                    if waiting.tokens.is_revoked(&writer()).is_ok() {
                        return Err("the token store still answers".into());
                    }
                }
                Token::Revoked => {
                    crate::test_util::write_tokens_with_the_writer_revoked(
                        &waiting.token_file,
                        true,
                    )?;
                    if !waiting.tokens.is_revoked(&writer())? {
                        return Err("the token store does not say the writer is revoked".into());
                    }
                }
            }

            let (worker, told_the_apply) = waiting.worked(&ctx);
            let outcome = told_the_apply.await?;
            assert!(failed_as(&outcome, code, ""), "{code}: {outcome:?}");
            for told in reads {
                let outcome = told.await?;
                assert!(failed_as(&outcome, code, ""), "{code}: {outcome:?}");
            }

            assert_eq!(
                audited(&ctx)?,
                the_one_end_of(
                    &apply_job,
                    &ctx,
                    &plan,
                    Profile::Test,
                    ApplyEnd::NothingSent,
                    Some(code),
                )?,
                "{code}: the apply left its one end, with no apply id, and the reads, which \
                 are no applies, left none"
            );
            assert_eq!(
                logged_as(&ctx)?,
                None,
                "{code}: it never reached the write log"
            );
            assert_eq!(
                queue.plan_in_queue(&plan.0).await.live,
                None,
                "{code}: the plan has no apply waiting any more"
            );
            assert!(
                queue.is_idle().await,
                "{code}: every job that was turned away has left the queue"
            );

            let mut again = Vec::new();
            for nth in 0..at_its_limit {
                let (_, told) =
                    queued_as_the_writer(&queue, a_read())
                        .await
                        .map_err(|refused| {
                            format!("{code}: place {nth} was not given back: {refused}")
                        })?;
                again.push(told);
            }
            answered_whatever_the_answer(again).await?;
            worker.abort();
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_waits_as_queued_until_the_worker_turns_it_away() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = Arc::new(worker_on(&tmp, Profile::Test, true).await?);
        let plan = (PlanId::from_bytes([0xaa; 16]), DiffHash("d".repeat(64)));
        let waiting = with_an_apply_waiting(&tmp, &plan).await?;
        let queue = Arc::clone(&waiting.queue);
        assert_eq!(
            queue.plan_in_queue(&plan.0).await.live,
            Some(crate::queue::LiveApply {
                job_id: waiting.apply_job.clone(),
                running: false,
            }),
            "the entry the worker has to take away is there"
        );
        queue.bump_token_epoch(&writer());

        let (worker, told_the_apply) = waiting.worked(&ctx);
        let outcome = told_the_apply.await?;
        worker.abort();

        assert!(
            failed_as(&outcome, "token_revoked", "revoked"),
            "{outcome:?}"
        );
        assert_eq!(queue.plan_in_queue(&plan.0).await.live, None);
        Ok(())
    }

    async fn apply_as(
        ctx: &WorkerCtx,
        job_id: &str,
        plan: &Plan,
        approval: Option<ConsumedApproval>,
    ) -> JobOutcome {
        let request = ApplyRequest {
            plan_id: plan.0.clone(),
            diff_hash: plan.1.clone(),
            token_id: writer(),
            web: None,
            approval,
        };
        run_apply_job(ctx, job_id, request).await.0
    }

    #[tokio::test]
    async fn two_starts_that_both_reach_j1_log_two_applies_each_with_its_own_end() -> TestResult {
        let tmp = tempfile::tempdir()?;
        for start in 0..2 {
            let ctx = test_worker_ctx(&tmp, false);
            ctx.journal.replay(
                &ctx.locked,
                &ctx.write_log,
                &ApplyAudit::new(&ctx.config.data_dir),
            )?;
            std::fs::create_dir_all(ctx.config.profile_data_dir())?;
            if start == 0 {
                backup_from_an_earlier_job(&ctx).await?;
            }
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let outcome = apply_as(&ctx, "j1", &plan, approval).await;
            assert!(
                matches!(outcome, JobOutcome::ApplyPlan { .. }),
                "start {start}: {outcome:?}"
            );
        }
        let ctx = test_worker_ctx(&tmp, false);
        let entries = ctx.write_log.load()?;
        let mut intents = Vec::new();
        let mut ends: Vec<(String, ApplyEnd)> = Vec::new();
        for entry in &entries {
            assert_eq!(entry.owner.job_id, "j1");
            match &entry.event {
                WriteEvent::ApplyIntent { .. } => intents.push(entry.owner.apply_id.clone()),
                WriteEvent::ApplyOutcome { end, .. } => {
                    ends.push((entry.owner.apply_id.clone(), *end));
                }
                WriteEvent::WriteIntent { .. }
                | WriteEvent::WriteVerified { .. }
                | WriteEvent::RestoreIntent { .. }
                | WriteEvent::RestoreVerified { .. }
                | WriteEvent::RollbackIntent { .. }
                | WriteEvent::RollbackVerified { .. }
                | WriteEvent::B1Digest { .. } => {}
            }
        }
        assert_eq!(intents.len(), 2);
        assert_ne!(intents[0], intents[1], "each apply has its own id");
        assert_eq!(
            ends,
            intents
                .iter()
                .map(|id| (id.clone(), ApplyEnd::Applied))
                .collect::<Vec<_>>()
        );
        assert!(ctx.write_log.open_applies()?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn an_open_intent_that_wrote_nothing_is_closed_before_the_next_apply() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        let earlier =
            ctx.write_log
                .start_apply("j-earlier", Profile::Prod, BackupLine::Simulator)?;
        earlier.record(WriteEvent::ApplyIntent {
            plan_id: "earlier".into(),
            diff_hash: "earlier".into(),
            by: None,
            approved_by: None,
            b0: None,
        })?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;

        let outcome = apply(&ctx, &plan, approval).await;

        assert!(
            matches!(outcome, JobOutcome::ApplyPlan { .. }),
            "{outcome:?}"
        );
        let entries = ctx.write_log.load()?;
        let closed_at = entries
            .iter()
            .position(|e| {
                e.owner.apply_id == earlier.apply_id()
                    && e.event == ended(ApplyEnd::Unterminated, None)
            })
            .ok_or("the earlier intent was not closed")?;
        let next_intent = entries
            .iter()
            .position(|e| {
                e.owner.job_id == APPLY_JOB && matches!(e.event, WriteEvent::ApplyIntent { .. })
            })
            .ok_or("no intent for the apply")?;
        assert!(closed_at < next_intent);
        assert!(!ctx.locked.in_force().locked);
        Ok(())
    }

    #[tokio::test]
    async fn an_open_apply_that_wrote_locks_and_refuses_the_next_apply_on_every_profile(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let earlier = ctx
                .write_log
                .start_apply("j-earlier", profile, BackupLine::Simulator)?;
            earlier.record(WriteEvent::ApplyIntent {
                plan_id: "earlier".into(),
                diff_hash: "earlier".into(),
                by: None,
                approved_by: None,
                b0: None,
            })?;
            earlier.record(WriteEvent::WriteIntent {
                target: WriteTarget {
                    table: 0x25,
                    record: 1,
                    word: 0,
                    words: 1,
                },
            })?;
            let plan = planned(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as(&outcome, "locked", "an earlier apply logged a write"),
                "{profile:?}: {outcome:?}"
            );
            assert!(ctx.locked.in_force().locked, "{profile:?}");
            assert_eq!(write_frames_received(&ctx)?, 0, "{profile:?}");
            assert!(logged_for_the_apply(&ctx)?.is_empty(), "{profile:?}");
            assert_eq!(
                approval_is_back(&ctx, &plan),
                profile == Profile::Prod,
                "{profile:?}"
            );
            assert!(ctx.write_log.open_applies()?.is_empty(), "{profile:?}");
        }
        Ok(())
    }

    const EARLIER_JOB: &str = "job-earlier";

    /// An apply of `plan` that an earlier job began and was cut off in: its intent is
    /// in the write log, with a write intent if it `wrote`, and it has no end. Gives
    /// the id the write log gave it.
    fn cut_off_earlier(
        ctx: &WorkerCtx,
        plan: &Plan,
        profile: Profile,
        wrote: bool,
    ) -> Result<String, TestError> {
        let earlier = ctx
            .write_log
            .start_apply(EARLIER_JOB, profile, BackupLine::Simulator)?;
        earlier.record(intent_of(plan, profile, None))?;
        if wrote {
            earlier.record(WriteEvent::WriteIntent {
                target: WriteTarget {
                    table: 0x25,
                    record: 1,
                    word: 0,
                    words: 1,
                },
            })?;
        }
        Ok(earlier.apply_id().to_owned())
    }

    /// The entry the audit is to hold for the apply [`cut_off_earlier`] left open, once
    /// the daemon gave it `end`.
    fn closed_earlier(
        plan: &Plan,
        profile: Profile,
        apply_id: &str,
        end: ApplyEnd,
        at_ms: u64,
    ) -> ApplyJobEnded {
        ApplyJobEnded {
            at_ms,
            job_id: EARLIER_JOB.to_owned(),
            plan_id: plan.0.clone(),
            diff_hash: plan.1.clone(),
            profile,
            line: BackupLine::Simulator,
            end,
            code: None,
            apply_id: Some(apply_id.to_owned()),
            after: None,
            by: Some(recorded("writer")),
            b0_recorded: None,
        }
    }

    /// The entry the audit is to hold for the apply job of `plan` that [`apply`] ran.
    fn of_the_apply_job(
        plan: &Plan,
        profile: Profile,
        end: ApplyEnd,
        code: Option<&str>,
        at_ms: u64,
    ) -> ApplyJobEnded {
        ApplyJobEnded {
            at_ms,
            job_id: APPLY_JOB.to_owned(),
            plan_id: plan.0.clone(),
            diff_hash: plan.1.clone(),
            profile,
            line: BackupLine::Simulator,
            end,
            code: code.map(str::to_owned),
            apply_id: None,
            after: None,
            by: Some(recorded("writer")),
            b0_recorded: None,
        }
    }

    /// When each entry of the audit says it was written. A time is on record for each.
    fn times_audited(ctx: &WorkerCtx, entries: usize) -> Result<Vec<u64>, TestError> {
        let at: Vec<u64> = audited(ctx)?.iter().map(|entry| entry.at_ms).collect();
        if at.len() != entries || at.contains(&0) {
            return Err(format!("not {entries} entries with a time: {:?}", audited(ctx)?).into());
        }
        Ok(at)
    }

    /// What `apply_status` tells as the apply of `plan` that ended last, from the two
    /// records as they are.
    fn told_as_ended_last(
        ctx: &WorkerCtx,
        plan: &Plan,
    ) -> Result<Option<kxprov_api::ApplyJobStatus>, TestError> {
        Ok(crate::apply_status::ended_last(
            &plan.0,
            &ApplyAudit::new(&ctx.config.data_dir).of_plan(&plan.0)?,
            &ctx.write_log.logged_applies()?,
        ))
    }

    /// The order `apply_status` relies on to read the apply audit back no further than
    /// it must (`apply_status::audit_back_to`): in the order of the audit file, the
    /// position in the write log of the entries that have one never decreases. The
    /// worker writes every entry, so the worker is driven here through each way an
    /// entry is written: an apply's end; a refusal before an intent; a refusal placed
    /// after an apply that was cut off, and then the close of that apply before the next
    /// one; the close at a start, by the journal's replay; and an entry written while the
    /// write log could not be read, which has no place.
    #[tokio::test]
    async fn in_audit_order_the_place_of_an_entry_never_goes_back() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let profile = Profile::Test;
        let ctx = worker_on(&tmp, profile, true).await?;
        let plan = planned(&ctx).await?;
        let refused_as_locked = |ctx: &WorkerCtx| -> TestResult {
            ctx.locked.set_locked("a test locks", Some("j1"), 1)?;
            Ok(())
        };
        let applied = |outcome: JobOutcome| -> TestResult {
            match outcome {
                JobOutcome::ApplyPlan { .. } => Ok(()),
                other => Err(format!("not applied: {other:?}").into()),
            }
        };

        applied(apply(&ctx, &plan, None).await)?;
        let plan = planned(&ctx).await?;
        refused_as_locked(&ctx)?;
        assert!(failed_as(
            &apply(&ctx, &plan, None).await,
            "locked",
            "LOCKED"
        ));
        ctx.locked.clear()?;

        cut_off_earlier(&ctx, &plan, profile, false)?;
        refused_as_locked(&ctx)?;
        assert!(failed_as(
            &apply(&ctx, &plan, None).await,
            "locked",
            "LOCKED"
        ));
        ctx.locked.clear()?;
        applied(apply(&ctx, &plan, None).await)?;
        let plan = planned(&ctx).await?;

        cut_off_earlier(&ctx, &plan, profile, false)?;
        ctx.journal.replay(
            &ctx.locked,
            &ctx.write_log,
            &ApplyAudit::new(&ctx.config.data_dir),
        )?;

        let log_path = ctx.write_log.path().to_path_buf();
        let aside = tmp.path().join("write-log-aside");
        std::fs::rename(&log_path, &aside)?;
        std::fs::create_dir(&log_path)?;
        refused_as_locked(&ctx)?;
        assert!(matches!(
            apply(&ctx, &plan, None).await,
            JobOutcome::Err { .. }
        ));
        ctx.locked.clear()?;
        std::fs::remove_dir(&log_path)?;
        std::fs::rename(&aside, &log_path)?;
        applied(apply(&ctx, &plan, None).await)?;

        let applies = ctx.write_log.logged_applies()?;
        let position = |id: Option<&str>| {
            id.and_then(|id| applies.iter().position(|apply| apply.owner.apply_id == id))
        };
        let entries = audited(&ctx)?;
        let placed: Vec<usize> = entries
            .iter()
            .filter_map(|entry| position(entry.apply_id.as_deref().or(entry.after.as_deref())))
            .collect();
        assert!(
            entries
                .iter()
                .any(|entry| entry.apply_id.is_none() && entry.after.is_none()),
            "an entry with no place was written: {entries:?}"
        );
        assert!(placed.len() >= 7, "{placed:?} of {entries:?}");
        assert!(
            placed.windows(2).all(|two| two[0] <= two[1]),
            "the places go back: {placed:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_cut_off_before_it_wrote_is_audited_before_the_apply_that_follows_it(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let cut_off = cut_off_earlier(&ctx, &plan, profile, false)?;
            let approval = approved(&ctx, &plan).await?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                matches!(outcome, JobOutcome::ApplyPlan { .. }),
                "{profile:?}: {outcome:?}"
            );
            let at = times_audited(&ctx, 2)?;
            let its_own = logged_as(&ctx)?.ok_or("the apply logged no intent")?;
            assert_ne!(its_own, cut_off, "{profile:?}");
            assert_eq!(
                audited(&ctx)?,
                [
                    closed_earlier(&plan, profile, &cut_off, ApplyEnd::Unterminated, at[0]),
                    ApplyJobEnded {
                        apply_id: Some(its_own),
                        b0_recorded: b0_logged_for(&ctx, APPLY_JOB)?,
                        ..of_the_apply_job(&plan, profile, ApplyEnd::Applied, None, at[1])
                    },
                ],
                "{profile:?}: the one that was cut off, and then the job that closed it"
            );
            assert_eq!(
                told_as_ended_last(&ctx, &plan)?.map(|job| (job.job_id, job.end)),
                Some((APPLY_JOB.to_owned(), Some(ApplyEnd::Applied))),
                "{profile:?}"
            );
            assert!(!ctx.locked.in_force().locked, "{profile:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_cut_off_after_it_wrote_is_audited_and_then_the_apply_it_locked_out_is(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = planned(&ctx).await?;
            let cut_off = cut_off_earlier(&ctx, &plan, profile, true)?;
            let approval = approved(&ctx, &plan).await?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as(&outcome, "locked", "an earlier apply logged a write"),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(logged_as(&ctx)?, None, "{profile:?}: it logged no intent");
            let at = times_audited(&ctx, 2)?;
            assert_eq!(
                audited(&ctx)?,
                [
                    closed_earlier(&plan, profile, &cut_off, ApplyEnd::CutShort, at[0]),
                    ApplyJobEnded {
                        after: Some(cut_off.clone()),
                        ..of_the_apply_job(
                            &plan,
                            profile,
                            ApplyEnd::NothingSent,
                            Some("locked"),
                            at[1]
                        )
                    },
                ],
                "{profile:?}: the apply that was cut short, and then the one refused for \
                 it, placed after it"
            );
            assert_eq!(
                told_as_ended_last(&ctx, &plan)?,
                Some(kxprov_api::ApplyJobStatus {
                    job_id: APPLY_JOB.to_owned(),
                    state: kxprov_api::ApplyJobState::Ended,
                    end: Some(ApplyEnd::NothingSent),
                    code: Some("locked".to_owned()),
                    b0_recorded: None,
                }),
                "{profile:?}: the latest is the job that was refused, not the apply it \
                 was refused for"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_audit_out_of_reach_changes_nothing_of_how_an_open_apply_is_closed_or_the_job_ends(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            for wrote in [false, true] {
                let tmp = tempfile::tempdir()?;
                let ctx = worker_on(&tmp, profile, true).await?;
                let in_the_audits_place = ctx
                    .config
                    .data_dir
                    .join(crate::apply_audit::APPLY_AUDIT_FILE);
                std::fs::create_dir(&in_the_audits_place)?;
                let plan = planned(&ctx).await?;
                let cut_off = cut_off_earlier(&ctx, &plan, profile, wrote)?;
                let approval = approved(&ctx, &plan).await?;

                let outcome = apply(&ctx, &plan, approval).await;

                let closed_as = ctx
                    .write_log
                    .logged_applies()?
                    .into_iter()
                    .find(|apply| apply.owner.apply_id == cut_off)
                    .and_then(|apply| apply.end);
                assert!(ctx.write_log.open_applies()?.is_empty(), "{profile:?}");
                assert!(
                    in_the_audits_place.is_dir(),
                    "{profile:?}: the audit took no entry"
                );
                std::fs::remove_dir(&in_the_audits_place)?;
                if wrote {
                    assert!(
                        failed_as(&outcome, "locked", "an earlier apply logged a write"),
                        "{profile:?}: {outcome:?}"
                    );
                    assert_eq!(closed_as, Some(ApplyEnd::CutShort), "{profile:?}");
                    assert!(ctx.locked.in_force().locked, "{profile:?}");
                    assert_eq!(logged_as(&ctx)?, None, "{profile:?}");
                    assert_eq!(
                        approval_is_back(&ctx, &plan),
                        profile == Profile::Prod,
                        "{profile:?}"
                    );
                    assert_eq!(
                        told_as_ended_last(&ctx, &plan)?.map(|job| (job.job_id, job.end)),
                        Some((EARLIER_JOB.to_owned(), Some(ApplyEnd::CutShort))),
                        "{profile:?}: once the audit reads again and holds nothing, the \
                         write log tells the apply"
                    );
                } else {
                    assert!(
                        matches!(outcome, JobOutcome::ApplyPlan { .. }),
                        "{profile:?}: {outcome:?}"
                    );
                    assert_eq!(closed_as, Some(ApplyEnd::Unterminated), "{profile:?}");
                    assert!(!ctx.locked.in_force().locked, "{profile:?}");
                    assert_eq!(
                        told_as_ended_last(&ctx, &plan)?.map(|job| (job.job_id, job.end)),
                        Some((APPLY_JOB.to_owned(), Some(ApplyEnd::Applied))),
                        "{profile:?}"
                    );
                }
            }
        }
        Ok(())
    }

    /// A plan of one write, stored directly so a test can choose its table and span.
    async fn a_stored_write(
        ctx: &WorkerCtx,
        table: u8,
        record: u16,
        word: u16,
        words: u16,
        record_size: usize,
    ) -> Result<Plan, TestError> {
        let bytes = usize::from(words) * 2;
        let start = usize::from(record) * record_size + 2 * usize::from(word);
        let base = unit_table(ctx, table)?
            .get(start..start + bytes)
            .ok_or("the unit does not hold that span")?
            .to_vec();
        let profile = *ctx.profile.read().await;
        let rec = ctx.plans.put(
            profile,
            &writer(),
            &PlanSnapshot {
                table,
                record_size,
                writes: vec![StoredWrite {
                    table,
                    record,
                    word,
                    base,
                    new: vec![0x11; bytes],
                }],
                diff: vec!["stored".into()],
            },
            now_ms(),
        )?;
        Ok((rec.id, rec.diff_hash))
    }

    /// A plan whose one write is `bytes` long, stored directly so it can be unframeable.
    async fn a_plan_of_one_write(ctx: &WorkerCtx, bytes: usize) -> Result<Plan, TestError> {
        let profile = *ctx.profile.read().await;
        let rec = ctx.plans.put(
            profile,
            &writer(),
            &PlanSnapshot {
                table: 0x25,
                record_size: 16,
                writes: vec![StoredWrite {
                    table: 0x25,
                    record: 2,
                    word: 0,
                    base: vec![0; bytes],
                    new: vec![0x11; bytes],
                }],
                diff: vec!["unframeable".into()],
            },
            now_ms(),
        )?;
        Ok((rec.id, rec.diff_hash))
    }

    #[tokio::test]
    async fn an_unframeable_write_is_refused_before_any_command_reaches_the_unit() -> TestResult {
        let oversize = (usize::from(MAX_WRITE_WORDS) + 1) * 2;
        let cases: &[(usize, &str)] = &[
            (0, "0 words cannot be framed"),
            (3, "not a whole number of words"),
            (oversize, "more words than a write frame holds"),
        ];
        for profile in EVERY_PROFILE {
            for &(bytes, saying) in cases {
                let tmp = tempfile::tempdir()?;
                let ctx = worker_on(&tmp, profile, true).await?;
                let plan = a_plan_of_one_write(&ctx, bytes).await?;
                let approval = approved(&ctx, &plan).await?;
                let before = commands_received(&ctx)?;
                let signed_on = sign_ons(&ctx)?;
                let cycles = dtr_cycles(&ctx)?;

                let outcome = apply(&ctx, &plan, approval).await;

                assert!(
                    failed_as_an_apply(&outcome, saying),
                    "{profile:?} {saying}: {outcome:?}"
                );
                assert_eq!(
                    dtr_cycles(&ctx)?,
                    cycles,
                    "{profile:?} {saying}: the apply opened no session"
                );
                assert_eq!(
                    sign_ons(&ctx)?,
                    signed_on,
                    "{profile:?} {saying}: the apply opened no session"
                );
                assert_eq!(
                    commands_received(&ctx)?,
                    before,
                    "{profile:?} {saying}: the apply opened no session"
                );
                assert_eq!(write_frames_received(&ctx)?, 0, "{profile:?} {saying}");
                assert!(
                    logged_for_the_apply(&ctx)?
                        .iter()
                        .all(|e| !matches!(e, WriteEvent::WriteIntent { .. })),
                    "{profile:?} {saying}: no write intent of an unframeable write"
                );
                assert_eq!(
                    approval_is_back(&ctx, &plan),
                    profile == Profile::Prod,
                    "{profile:?} {saying}"
                );
                assert!(left_unlocked(&ctx)?, "{profile:?} {saying}");
            }
        }
        Ok(())
    }

    async fn refused_before_any_session(ctx: &WorkerCtx, plan: &Plan, saying: &str) -> TestResult {
        let approval = approved(ctx, plan).await?;
        let before = commands_received(ctx)?;
        let signed_on = sign_ons(ctx)?;
        let cycles = dtr_cycles(ctx)?;

        let outcome = apply(ctx, plan, approval).await;

        assert!(
            failed_as_an_apply(&outcome, saying),
            "{saying}: {outcome:?}"
        );
        assert_eq!(
            dtr_cycles(ctx)?,
            cycles,
            "{saying}: the apply opened no session"
        );
        assert_eq!(
            sign_ons(ctx)?,
            signed_on,
            "{saying}: the apply opened no session"
        );
        assert_eq!(
            commands_received(ctx)?,
            before,
            "{saying}: the apply opened no session"
        );
        assert_eq!(write_frames_received(ctx)?, 0, "{saying}");
        assert!(
            logged_for_the_apply(ctx)?
                .iter()
                .all(|e| !matches!(e, WriteEvent::WriteIntent { .. })),
            "{saying}: no write intent"
        );
        assert!(left_unlocked(ctx)?, "{saying}");
        Ok(())
    }

    #[tokio::test]
    async fn a_plan_for_a_table_that_is_not_editable_is_refused_before_any_session_opens(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = a_stored_write(&ctx, 0x01, 0, 0, 70, 14).await?;
            refused_before_any_session(&ctx, &plan, "not on the editable list").await?;
            assert_eq!(
                approval_is_back(&ctx, &plan),
                profile == Profile::Prod,
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_write_that_crosses_a_record_is_refused_before_any_session_opens() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = a_stored_write(&ctx, 0x25, 0, 6, 4, 16).await?;
            refused_before_any_session(&ctx, &plan, "not a frame of that table").await?;
            assert_eq!(
                approval_is_back(&ctx, &plan),
                profile == Profile::Prod,
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_whose_verified_entry_cannot_be_logged_locks() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let refused_appends = refused::refuse_appends_after(ctx.write_log.path(), 1);

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;
        drop(refused_appends);

        assert!(
            matches!(&outcome, JobOutcome::Err { code, message }
                if *code == kxprov_api::JobErrorCode::Restore && message.starts_with("write log:")),
            "{outcome:?}"
        );
        assert!(ctx.locked.in_force().locked);
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_whose_end_cannot_be_logged_locks() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let refused_appends = refused::refuse_appends_after(ctx.write_log.path(), 2);

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;
        drop(refused_appends);

        assert!(
            matches!(&outcome, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::WriteLog),
            "{outcome:?}"
        );
        assert!(ctx.locked.in_force().locked);
        Ok(())
    }

    #[tokio::test]
    async fn a_backup_taken_on_another_line_is_not_restored_from() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, _b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let other = a_newer_backup(
            &ctx,
            &an_image_of_another_unit(0x01)?,
            BackupLine::Serial,
            Profile::Prod,
        )?;
        let before = commands_received(&ctx)?.len();

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: other.id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;

        assert!(
            matches!(&outcome, JobOutcome::Err { code, message }
                if *code == kxprov_api::JobErrorCode::Restore && message.contains("another line")),
            "{outcome:?}"
        );
        assert_eq!(commands_received(&ctx)?.len(), before);
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_names_every_apply_it_is_given() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let [first] =
            <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?).map_err(|_| "not one target")?;
        let spec = kxtd1232::tables::spec(first.table).ok_or("no spec")?;
        let (record, word, words) = spec
            .frames()
            .into_iter()
            .find(|(record, word, _)| (*record, *word) != (first.record, first.word))
            .ok_or("no other frame")?;
        let second = WriteTarget {
            table: first.table,
            record,
            word,
            words: u16::from(words),
        };
        let b0 = ctx.backups.verified(&b0_id)?.meta;
        let b0_point = RestorePoint::of(&b0, Profile::Prod, the_line_of(&b0)?);
        let first_apply = an_apply_logged_with(&ctx, Some(b0_point.clone()), first)?;
        let second_apply = an_apply_logged_with(&ctx, Some(b0_point), second)?;
        {
            let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
            let mut simulator = simulator.lock().map_err(|_| "poisoned")?;
            let table = simulator.db.get_mut(&second.table).ok_or("no table")?;
            let start = usize::from(second.record) * usize::from(spec.record_bytes)
                + 2 * usize::from(second.word);
            for byte in &mut table[start..start + 2 * usize::from(second.words)] {
                *byte ^= 0xff;
            }
        }
        assert_ne!(unit_table(&ctx, 0x25)?, base);

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Applies(vec![first_apply, second_apply]),
            },
        )
        .await;

        assert!(matches!(outcome, JobOutcome::Restore(_)), "{outcome:?}");
        assert_eq!(unit_table(&ctx, 0x25)?, base);
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_closes_an_apply_that_was_cut_short_and_locks() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let targets = targets_of(&ctx, &plan)?;
        let before_it = audited(&ctx)?;
        let of_another_plan = (PlanId::from_bytes([0x77; 16]), DiffHash("d".into()));
        let cut = ctx
            .write_log
            .start_apply(EARLIER_JOB, Profile::Prod, BackupLine::Simulator)?;
        cut.record(intent_of(&of_another_plan, Profile::Prod, None))?;
        cut.record(WriteEvent::WriteIntent { target: targets[0] })?;
        assert!(!ctx.locked.in_force().locked);

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets),
            },
        )
        .await;

        assert!(matches!(outcome, JobOutcome::Restore(_)), "{outcome:?}");
        assert!(
            ctx.locked.in_force().locked,
            "an earlier cut-short apply locks"
        );
        assert!(ctx.write_log.open_applies()?.is_empty());
        let entries = audited(&ctx)?;
        let (its_end, earlier) = entries.split_last().ok_or("the audit is empty")?;
        assert_eq!(earlier, before_it, "what the audit held is as it was");
        assert!(its_end.at_ms > 0, "{its_end:?}");
        assert_eq!(
            *its_end,
            closed_earlier(
                &of_another_plan,
                Profile::Prod,
                cut.apply_id(),
                ApplyEnd::CutShort,
                its_end.at_ms
            ),
            "the apply the restore closed is in the audit, and the restore is not"
        );
        Ok(())
    }

    /// A restore that finds an earlier apply cut short must lock first. Where the lock
    /// cannot be written, the restore is refused with the code `locked`, before any line
    /// is opened, and the cut-short apply stays open for the next attempt.
    #[tokio::test]
    async fn a_restore_that_cannot_write_the_lock_for_a_cut_short_apply_is_refused_as_locked(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let targets = targets_of(&ctx, &plan)?;
        let of_another_plan = (PlanId::from_bytes([0x78; 16]), DiffHash("e".into()));
        let cut = ctx
            .write_log
            .start_apply(EARLIER_JOB, Profile::Prod, BackupLine::Simulator)?;
        cut.record(intent_of(&of_another_plan, Profile::Prod, None))?;
        cut.record(WriteEvent::WriteIntent { target: targets[0] })?;
        let lock_file = tmp.path().join("locked.json");
        std::fs::create_dir_all(lock_file.join("in-the-way"))?;

        let refused = super::restore_job(
            &ctx,
            "job-restore",
            Profile::Prod,
            &RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets),
            },
        )
        .err()
        .ok_or("the restore went on with no lock")?;

        assert_eq!(refused.code, kxprov_api::JobErrorCode::Locked);
        assert_eq!(
            refused.code,
            kxprov_api::JobErrorCode::Locked,
            "the job code on the wire"
        );
        assert!(
            refused.message.starts_with("LOCKED not persisted"),
            "{}",
            refused.message
        );
        assert_eq!(
            ctx.write_log.open_applies()?.len(),
            1,
            "the cut-short apply is not closed without its lock"
        );
        Ok(())
    }

    fn unit_table(ctx: &WorkerCtx, table: u8) -> Result<Vec<u8>, TestError> {
        let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
        let simulator = simulator
            .lock()
            .map_err(|_| "the simulator's lock is poisoned")?;
        Ok(simulator.db.get(&table).cloned().ok_or("no such table")?)
    }

    /// How many write frames reached `record` of table 0x25.
    fn writes_to_record(ctx: &WorkerCtx, record: u16) -> Result<usize, TestError> {
        let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
        let simulator = simulator
            .lock()
            .map_err(|_| "the simulator's lock is poisoned")?;
        Ok(simulator
            .writes
            .iter()
            .filter(|(table, first, _, _)| *table == 0x25 && *first == record)
            .count())
    }

    /// A stored plan of two writes, in two frames of table 0x25, made from the unit as it
    /// is.
    async fn a_plan_of_two_frames(ctx: &WorkerCtx) -> Result<Plan, TestError> {
        let kind = field_kind_wire(FieldKindWire::CidName);
        let base = unit_table(ctx, kind.table())?;
        let patches = [
            field_patch(kind, 2, "FIRST")?,
            field_patch(kind, 40, "SECOND")?,
        ];
        let plan = build_plan(kind.table(), &base, &patches, Granularity::Chunk)?;
        assert_eq!(plan.writes.len(), 2, "the two changes are in two frames");
        let profile = *ctx.profile.read().await;
        let rec = ctx
            .plans
            .put(profile, &writer(), &PlanSnapshot::from(&plan), now_ms())?;
        Ok((rec.id, rec.diff_hash))
    }

    /// Queues `fault` for the frame that arrives `frames` binary frames from now.
    fn inject_at(ctx: &WorkerCtx, frames: usize, fault: Fault) -> TestResult {
        let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
        simulator
            .lock()
            .map_err(|_| "the simulator's lock is poisoned")?
            .inject_after(frames, fault);
        Ok(())
    }

    /// How many binary frames an apply of a plan of two frames sends before its second
    /// write, counted from once the plan is approved.
    async fn frames_before_the_second_write(profile: Profile) -> Result<usize, TestError> {
        frames_before_write(profile, 1).await
    }

    /// As above for the write that is `nth` (from 0).
    async fn frames_before_write(profile: Profile, nth: usize) -> Result<usize, TestError> {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, profile, true).await?;
        let plan = a_plan_of_two_frames(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let before = commands_received(&ctx)?.len();
        let outcome = apply(&ctx, &plan, approval).await;
        assert!(
            matches!(outcome, JobOutcome::ApplyPlan { .. }),
            "{profile:?}: {outcome:?}"
        );
        let write = Cmd::Write.byte();
        let at = commands_received(&ctx)?
            .iter()
            .enumerate()
            .filter(|(_, command)| **command == write)
            .nth(nth)
            .map(|(at, _)| at)
            .ok_or("no such write")?;
        Ok(at - before)
    }

    /// What the write log holds for the apply job after its intent.
    fn logged_after_the_intent(ctx: &WorkerCtx) -> Result<Vec<WriteEvent>, TestError> {
        Ok(logged_for_the_apply(ctx)?.into_iter().skip(1).collect())
    }

    #[tokio::test]
    async fn a_failure_on_the_second_frame_puts_both_frames_back_and_does_not_lock() -> TestResult {
        let faults = [Fault::Nak, Fault::NoAckDropped, Fault::SilentWrite];
        for profile in EVERY_PROFILE {
            let offset = frames_before_the_second_write(profile).await?;
            for fault in &faults {
                let tmp = tempfile::tempdir()?;
                let ctx = worker_on(&tmp, profile, true).await?;
                let plan = a_plan_of_two_frames(&ctx).await?;
                let approval = approved(&ctx, &plan).await?;
                let base = unit_table(&ctx, 0x25)?;
                let [first, second] = <[WriteTarget; 2]>::try_from(targets_of(&ctx, &plan)?)
                    .map_err(|_| "not two targets")?;
                let b0_id = ctx.backups.list()?.first().map(|meta| meta.id.clone());
                inject_at(&ctx, offset, fault.clone())?;

                let outcome = apply(&ctx, &plan, approval).await;

                assert!(
                    matches!(&outcome, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Apply),
                    "{profile:?} {fault:?}: {outcome:?}"
                );
                assert_eq!(
                    unit_table(&ctx, 0x25)?,
                    base,
                    "{profile:?} {fault:?}: the unit is as the plan's base had it"
                );
                assert!(!ctx.locked.in_force().locked, "{profile:?} {fault:?}");
                let back = |target| (target, b0_id.clone());
                let (rb2, rb1) = (back(second), back(first));
                assert_eq!(
                    logged_after_the_intent(&ctx)?,
                    [
                        WriteEvent::WriteIntent { target: first },
                        WriteEvent::WriteVerified { target: first },
                        WriteEvent::WriteIntent { target: second },
                        WriteEvent::RollbackIntent {
                            target: rb2.0,
                            b0_id: rb2.1.clone()
                        },
                        WriteEvent::RollbackVerified {
                            target: rb2.0,
                            b0_id: rb2.1
                        },
                        WriteEvent::RollbackIntent {
                            target: rb1.0,
                            b0_id: rb1.1.clone()
                        },
                        WriteEvent::RollbackVerified {
                            target: rb1.0,
                            b0_id: rb1.1
                        },
                        ended(ApplyEnd::RolledBack, Some("apply")),
                    ],
                    "{profile:?} {fault:?}"
                );
                assert!(closed_in_the_journal(&ctx)?, "{profile:?} {fault:?}");
                assert!(
                    !approval_is_back(&ctx, &plan),
                    "{profile:?} {fault:?}: frames were sent, so the approval stays spent"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_failure_inside_the_rollback_locks_and_leaves_the_first_frame_written() -> TestResult
    {
        for profile in EVERY_PROFILE {
            let offset = frames_before_the_second_write(profile).await?;
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = a_plan_of_two_frames(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let base = unit_table(&ctx, 0x25)?;
            let [first, second] = <[WriteTarget; 2]>::try_from(targets_of(&ctx, &plan)?)
                .map_err(|_| "not two targets")?;
            let b0_id = ctx.backups.list()?.first().map(|meta| meta.id.clone());
            for _ in 0..3 {
                inject_at(&ctx, offset, Fault::SilentWrite)?;
            }

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "read-back mismatch"),
                "{profile:?}: {outcome:?}"
            );
            assert!(ctx.locked.in_force().locked, "{profile:?}");
            assert_ne!(
                unit_table(&ctx, 0x25)?,
                base,
                "{profile:?}: the first frame is still written"
            );
            let tail = logged_after_the_intent(&ctx)?;
            assert_eq!(
                tail.get(tail.len() - 4..),
                Some(
                    &[
                        WriteEvent::RollbackIntent {
                            target: second,
                            b0_id: b0_id.clone()
                        },
                        WriteEvent::RollbackVerified {
                            target: second,
                            b0_id: b0_id.clone()
                        },
                        WriteEvent::RollbackIntent {
                            target: first,
                            b0_id
                        },
                        ended(ApplyEnd::MayHaveSent, Some("apply")),
                    ][..]
                ),
                "{profile:?}: {tail:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_rollback_that_cannot_be_logged_sends_no_frame_and_locks() -> TestResult {
        for profile in EVERY_PROFILE {
            let offset = frames_before_the_second_write(profile).await?;
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = a_plan_of_two_frames(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let base = unit_table(&ctx, 0x25)?;
            inject_at(&ctx, offset, Fault::SilentWrite)?;
            let apply_intent_first_write_second_write_intent = 4;
            let refused_appends = refused::refuse_appends_after(
                ctx.write_log.path(),
                apply_intent_first_write_second_write_intent,
            );

            let outcome = apply(&ctx, &plan, approval).await;
            drop(refused_appends);

            assert!(
                failed_as_an_apply(&outcome, "write log"),
                "{profile:?}: {outcome:?}"
            );
            assert!(ctx.locked.in_force().locked, "{profile:?}");
            assert_eq!(
                write_frames_received(&ctx)?,
                2,
                "{profile:?}: no rollback frame"
            );
            assert_ne!(unit_table(&ctx, 0x25)?, base, "{profile:?}");
            assert!(
                logged_after_the_intent(&ctx)?
                    .iter()
                    .all(|e| !matches!(e, WriteEvent::RollbackIntent { .. })),
                "{profile:?}: no rollback intent was logged"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_rollback_write_that_goes_unacked_is_read_and_compared_and_not_sent_again(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let offset = frames_before_the_second_write(profile).await?;
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = a_plan_of_two_frames(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let base = unit_table(&ctx, 0x25)?;
            let [_, second] = <[WriteTarget; 2]>::try_from(targets_of(&ctx, &plan)?)
                .map_err(|_| "not two targets")?;
            inject_at(&ctx, offset, Fault::SilentWrite)?;
            inject_at(&ctx, offset, Fault::NoAckApplied)?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                matches!(&outcome, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Apply),
                "{profile:?}: {outcome:?}"
            );
            assert!(!ctx.locked.in_force().locked, "{profile:?}");
            assert_eq!(unit_table(&ctx, 0x25)?, base, "{profile:?}");
            assert_eq!(
                writes_to_record(&ctx, second.record)?,
                2,
                "{profile:?}: the apply's write and one rollback write, never a third"
            );
            assert_eq!(write_frames_received(&ctx)?, 4, "{profile:?}");
        }
        Ok(())
    }

    const RESTORE_JOB: &str = "job-restore";

    /// A worker on `profile` whose unit a test has written to: B0 was taken, then a plan
    /// was applied. Gives the worker, B0's id, the unit as B0 had it and the plan.
    async fn written_by_a_test(
        tmp: &tempfile::TempDir,
        profile: Profile,
    ) -> Result<(WorkerCtx, String, Vec<u8>, Plan), TestError> {
        let ctx = worker_on(tmp, profile, true).await?;
        let b0 = ctx.backups.list()?.first().map(|meta| meta.id.clone());
        let b0 = b0.ok_or("no B0")?;
        let base = unit_table(&ctx, 0x25)?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let outcome = apply(&ctx, &plan, approval).await;
        assert!(
            matches!(outcome, JobOutcome::ApplyPlan { .. }),
            "{profile:?}: {outcome:?}"
        );
        assert_ne!(unit_table(&ctx, 0x25)?, base, "{profile:?}: the test wrote");
        Ok((ctx, b0, base, plan))
    }

    async fn restore(ctx: &WorkerCtx, request: RestoreRequest) -> JobOutcome {
        run_restore_job(ctx, RESTORE_JOB, &request).await
    }

    fn logged_for_the_restore(ctx: &WorkerCtx) -> Result<Vec<WriteEvent>, TestError> {
        Ok(ctx
            .write_log
            .load()?
            .into_iter()
            .filter(|entry| entry.owner.job_id == RESTORE_JOB)
            .map(|entry| entry.event)
            .collect())
    }

    #[tokio::test]
    async fn a_frame_a_test_wrote_is_restored_from_b0_and_b1_then_equals_b0() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let (ctx, b0_id, base, plan) = written_by_a_test(&tmp, profile).await?;
            let b0 = ctx.backups.verified(&b0_id)?.meta;
            let b0_point = RestorePoint::of(&b0, profile, the_line_of(&b0)?);
            let targets = targets_of(&ctx, &plan)?;
            let [target] =
                <[WriteTarget; 1]>::try_from(targets.clone()).map_err(|_| "not one target")?;
            let b1_job = ctx
                .write_log
                .start_apply("job-b1", profile, BackupLine::Simulator)?;
            let b1_before = match run_backup(
                &ctx,
                "job-b1-before",
                OperationalMode::Production,
                &Label::default(),
            )
            .await
            {
                JobOutcome::BackupNow(done) => done.backup.id,
                other => return Err(format!("no backup: {other:?}").into()),
            };
            assert_eq!(
                report_b1(&ctx.backups, &b1_job, &b0_point, &b1_before)?,
                Comparison::Different,
                "{profile:?}: the unit is not yet as B0 had it"
            );

            let outcome = restore(
                &ctx,
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: RestoreScope::Frames(targets),
                },
            )
            .await;

            let JobOutcome::Restore(done) = outcome else {
                return Err(format!("{profile:?}: not restored: {outcome:?}").into());
            };
            assert_eq!((done.backup_id.as_str(), done.frames), (b0_id.as_str(), 1));
            assert_eq!(unit_table(&ctx, 0x25)?, base, "{profile:?}");
            let b1 = match run_backup(
                &ctx,
                "job-b1-after",
                OperationalMode::Production,
                &Label::default(),
            )
            .await
            {
                JobOutcome::BackupNow(done) => done.backup.id,
                other => return Err(format!("no backup: {other:?}").into()),
            };
            assert_eq!(
                report_b1(&ctx.backups, &b1_job, &b0_point, &b1)?,
                Comparison::Equal,
                "{profile:?}: B1 equals B0 once the unit is back"
            );
            assert_eq!(
                logged_for_the_restore(&ctx)?,
                [
                    WriteEvent::RestoreIntent {
                        target,
                        b0_id: b0_id.clone()
                    },
                    WriteEvent::RestoreVerified {
                        target,
                        b0_id: b0_id.clone()
                    },
                    ended(ApplyEnd::Applied, None),
                ],
                "{profile:?}"
            );
            let digests: Vec<bool> = ctx
                .write_log
                .load()?
                .into_iter()
                .filter_map(|entry| match entry.event {
                    WriteEvent::B1Digest { equal, .. } => Some(equal),
                    _ => None,
                })
                .collect();
            assert_eq!(digests, [false, true], "{profile:?}");
            assert!(ctx.write_log.open_applies()?.is_empty(), "{profile:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_writes_of_a_named_apply_are_restored_from_the_b0_it_recorded() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, base, _plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let apply_id = ctx
            .write_log
            .logged_applies()?
            .last()
            .map(|apply| apply.owner.apply_id.clone())
            .ok_or("no apply")?;

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Applies(vec![apply_id]),
            },
        )
        .await;

        assert!(matches!(outcome, JobOutcome::Restore(_)), "{outcome:?}");
        assert_eq!(unit_table(&ctx, 0x25)?, base);
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_is_the_one_write_a_locked_daemon_makes_and_it_leaves_the_lock() -> TestResult
    {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let (ctx, b0_id, base, plan) = written_by_a_test(&tmp, profile).await?;
            ctx.locked
                .set_locked("a test failed", Some("job-x"), now_ms())?;
            let next = planned(&ctx).await?;
            let approval = approved(&ctx, &next).await?;
            let refused = apply(&ctx, &next, approval).await;
            assert!(
                matches!(&refused, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Locked),
                "{profile:?}: an ordinary apply is refused while LOCKED: {refused:?}"
            );

            let outcome = restore(
                &ctx,
                RestoreRequest {
                    backup_id: b0_id,
                    scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
                },
            )
            .await;

            assert!(
                matches!(outcome, JobOutcome::Restore(_)),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(unit_table(&ctx, 0x25)?, base, "{profile:?}");
            let lock = ctx.locked.in_force();
            assert!(
                lock.locked && lock.reason == "a test failed",
                "{profile:?}: a restore does not clear LOCKED: {lock:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_still_meets_every_other_write_gate_while_locked() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        ctx.locked
            .set_locked("a test failed", Some("job-x"), now_ms())?;
        ctx.gates.write().await.config.live_writes_approved = false;
        let before = commands_received(&ctx)?.len();

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;

        assert!(
            matches!(&outcome, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Gate),
            "{outcome:?}"
        );
        assert_eq!(commands_received(&ctx)?.len(), before);
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_refuses_what_it_may_not_write_before_any_command_reaches_the_unit(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let [target] =
            <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?).map_err(|_| "not one target")?;
        let at = |table, record, words| WriteTarget {
            table,
            record,
            word: 0,
            words,
        };
        let frames = |targets: Vec<WriteTarget>| RestoreScope::Frames(targets);
        let cases: Vec<(&str, RestoreRequest, &str)> = vec![
            (
                "a table that is not editable",
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: frames(vec![at(0x05, 0, 1)]),
                },
                "table 0x05",
            ),
            (
                "a frame in a table that is editable among others that are not",
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: frames(vec![target, at(0x10, 0, 1)]),
                },
                "table 0x10",
            ),
            (
                "a record out of range",
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: frames(vec![at(0x25, 500, 1)]),
                },
                "record",
            ),
            (
                "a write that crosses a record boundary",
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: frames(vec![WriteTarget {
                        table: 0x25,
                        record: 0,
                        word: 6,
                        words: 4,
                    }]),
                },
                "not a frame of that table",
            ),
            (
                "no frame at all",
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: frames(vec![]),
                },
                "nothing to restore",
            ),
            (
                "a frame of no words",
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: frames(vec![at(0x25, 2, 0)]),
                },
                "0 words cannot be framed",
            ),
            (
                "a frame of more words than a write holds",
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: frames(vec![at(0x25, 2, MAX_WRITE_WORDS + 1)]),
                },
                "more words than a write frame holds",
            ),
            (
                "a backup that is not here",
                RestoreRequest {
                    backup_id: "0123456789abcdef".into(),
                    scope: frames(vec![target]),
                },
                "no backup that counts",
            ),
            (
                "a backup that is not an id",
                RestoreRequest {
                    backup_id: "../../etc/passwd".into(),
                    scope: frames(vec![target]),
                },
                "no backup that counts",
            ),
            (
                "an apply that is not in the log",
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: RestoreScope::Applies(vec!["0".repeat(32)]),
                },
                "no apply in the write log",
            ),
        ];
        for (label, request, saying) in cases {
            let commands = commands_received(&ctx)?.len();
            let signed_on = sign_ons(&ctx)?;
            let cycles = dtr_cycles(&ctx)?;
            let logged = ctx.write_log.load()?.len();
            let unit = unit_table(&ctx, 0x25)?;

            let outcome = restore(&ctx, request).await;

            assert!(
                matches!(&outcome, JobOutcome::Err { code, message }
                    if *code == kxprov_api::JobErrorCode::Restore && message.contains(saying)),
                "{label}: {outcome:?}"
            );
            assert_eq!(
                dtr_cycles(&ctx)?,
                cycles,
                "{label}: the restore opened no session"
            );
            assert_eq!(
                sign_ons(&ctx)?,
                signed_on,
                "{label}: the restore opened no session"
            );
            assert_eq!(commands_received(&ctx)?.len(), commands, "{label}");
            assert_eq!(ctx.write_log.load()?.len(), logged, "{label}");
            assert_eq!(unit_table(&ctx, 0x25)?, unit, "{label}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_backup_whose_image_is_not_the_one_that_was_saved_is_not_restored_from() -> TestResult
    {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let image = ctx.backups.verified(&b0_id)?.meta.path;
        let mut bytes = std::fs::read(&image)?;
        let at = bytes.len() / 2;
        bytes[at] ^= 0xFF;
        std::fs::write(&image, bytes)?;
        let before = commands_received(&ctx)?.len();

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;

        assert!(
            matches!(&outcome, JobOutcome::Err { code, message }
                if *code == kxprov_api::JobErrorCode::Restore && message.contains("no backup that counts")),
            "{outcome:?}"
        );
        assert_eq!(commands_received(&ctx)?.len(), before);
        Ok(())
    }

    #[tokio::test]
    async fn a_backup_of_another_profile_is_not_restored_from() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, _b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let other = a_newer_backup(
            &ctx,
            &an_image_of_another_unit(0x01)?,
            BackupLine::Simulator,
            Profile::Test,
        )?;
        let before = commands_received(&ctx)?.len();

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: other.id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;

        assert!(
            matches!(&outcome, JobOutcome::Err { code, message }
                if *code == kxprov_api::JobErrorCode::Restore && message.contains("another profile")),
            "{outcome:?}"
        );
        assert_eq!(commands_received(&ctx)?.len(), before);
        Ok(())
    }

    #[tokio::test]
    async fn a_backup_taken_again_on_test_is_still_restored_from_on_prod() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = worker_on(&tmp, Profile::Prod, true).await?;
        *ctx.profile.write().await = Profile::Test;
        let again = match run_backup(
            &ctx,
            "job-again-on-test",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await
        {
            JobOutcome::BackupNow(done) => done.backup,
            other => return Err(format!("no backup: {other:?}").into()),
        };
        *ctx.profile.write().await = Profile::Prod;
        let [b0] = <[BackupMeta; 1]>::try_from(ctx.backups.list()?)
            .map_err(|listed| format!("not one backup: {listed:?}"))?;
        assert_eq!(
            b0.id, again.id,
            "the simulator has not changed, so it is the same backup"
        );
        assert_eq!(
            b0.profile,
            Some(Profile::Test),
            "its latest save is the one under test"
        );
        let base = unit_table(&ctx, 0x25)?;
        let plan = planned(&ctx).await?;
        let approval = approved(&ctx, &plan).await?;
        let written = apply(&ctx, &plan, approval).await;
        assert!(
            matches!(written, JobOutcome::ApplyPlan { .. }),
            "{written:?}"
        );
        assert_ne!(unit_table(&ctx, 0x25)?, base, "the apply wrote");

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0.id.clone(),
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;

        let JobOutcome::Restore(done) = outcome else {
            return Err(format!("not restored: {outcome:?}").into());
        };
        assert_eq!((done.backup_id.as_str(), done.frames), (b0.id.as_str(), 1));
        assert_eq!(unit_table(&ctx, 0x25)?, base);
        Ok(())
    }

    /// An apply the write log holds whose B0 is `b0`, with one write intent for `target`.
    fn an_apply_logged_with(
        ctx: &WorkerCtx,
        b0: Option<RestorePoint>,
        target: WriteTarget,
    ) -> Result<String, TestError> {
        let apply =
            ctx.write_log
                .start_apply("job-logged", Profile::Prod, BackupLine::Simulator)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: "p".into(),
            diff_hash: "d".into(),
            by: None,
            approved_by: None,
            b0,
        })?;
        apply.record(WriteEvent::WriteIntent { target })?;
        apply.ended(ApplyEnd::Applied, None)?;
        Ok(apply.apply_id().to_string())
    }

    #[tokio::test]
    async fn an_apply_with_no_b0_or_no_full_hash_for_it_is_not_taken_to_name_a_backup() -> TestResult
    {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let [target] =
            <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?).map_err(|_| "not one target")?;
        let b0 = ctx.backups.verified(&b0_id)?.meta;
        let recorded = |sha256: String| RestorePoint {
            backup_id: b0_id.clone(),
            sha256,
            tables_sha256: None,
            profile: Profile::Prod,
            line: BackupLine::Simulator,
        };
        let lowercase_full = b0.sha256.clone();
        let cases: Vec<(&str, Option<RestorePoint>)> = vec![
            ("no B0 at all", None),
            ("an empty hash", Some(recorded(String::new()))),
            ("the id for the hash", Some(recorded(b0_id.clone()))),
            (
                "a hash one digit short",
                Some(recorded(lowercase_full[..63].to_string())),
            ),
            (
                "a hash in capitals",
                Some(recorded(lowercase_full.to_uppercase())),
            ),
            (
                "a hash with a digit that is not hex",
                Some(recorded(format!("{}g", &lowercase_full[..63]))),
            ),
        ];
        for (label, b0) in cases {
            let apply_id = an_apply_logged_with(&ctx, b0, target)?;
            let commands = commands_received(&ctx)?.len();

            let outcome = restore(
                &ctx,
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: RestoreScope::Applies(vec![apply_id]),
                },
            )
            .await;

            assert!(
                matches!(&outcome, JobOutcome::Err { code, message }
                    if *code == kxprov_api::JobErrorCode::Restore && message.contains("recorded no B0")),
                "{label}: {outcome:?}"
            );
            assert_eq!(commands_received(&ctx)?.len(), commands, "{label}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_recorded_another_backup_as_b0_is_not_restored_from_the_one_named(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let [target] =
            <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?).map_err(|_| "not one target")?;
        let apply_id = ctx
            .write_log
            .logged_applies()?
            .last()
            .map(|apply| apply.owner.apply_id.clone())
            .ok_or("no apply")?;
        let after_the_write = match run_backup(
            &ctx,
            "job-after",
            OperationalMode::Production,
            &Label::default(),
        )
        .await
        {
            JobOutcome::BackupNow(done) => done.backup.id,
            other => return Err(format!("no backup: {other:?}").into()),
        };
        assert_ne!(after_the_write, b0_id);
        let commands = commands_received(&ctx)?.len();

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: after_the_write,
                scope: RestoreScope::Applies(vec![apply_id]),
            },
        )
        .await;

        assert!(
            matches!(&outcome, JobOutcome::Err { code, message }
                if *code == kxprov_api::JobErrorCode::Restore && message.contains("another backup as B0")),
            "{outcome:?}"
        );
        assert_eq!(commands_received(&ctx)?.len(), commands);
        let _ = target;
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_write_that_goes_unacked_is_read_and_compared_and_not_sent_again(
    ) -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let (ctx, b0_id, base, plan) = written_by_a_test(&tmp, profile).await?;
            let [target] = <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?)
                .map_err(|_| "not one target")?;
            let before = writes_to_record(&ctx, target.record)?;
            inject(&ctx, Fault::NoAckApplied)?;

            let outcome = restore(
                &ctx,
                RestoreRequest {
                    backup_id: b0_id,
                    scope: RestoreScope::Frames(vec![target]),
                },
            )
            .await;

            assert!(
                matches!(outcome, JobOutcome::Restore(_)),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(unit_table(&ctx, 0x25)?, base, "{profile:?}");
            assert_eq!(
                writes_to_record(&ctx, target.record)?,
                before + 1,
                "{profile:?}: one write frame, read and compared, never resent"
            );
            assert!(!ctx.locked.in_force().locked, "{profile:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_that_fails_once_a_frame_may_have_been_sent_locks() -> TestResult {
        for profile in EVERY_PROFILE {
            let tmp = tempfile::tempdir()?;
            let (ctx, b0_id, base, plan) = written_by_a_test(&tmp, profile).await?;
            let [target] = <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?)
                .map_err(|_| "not one target")?;
            inject(&ctx, Fault::SilentWrite)?;

            let outcome = restore(
                &ctx,
                RestoreRequest {
                    backup_id: b0_id.clone(),
                    scope: RestoreScope::Frames(vec![target]),
                },
            )
            .await;

            assert!(
                matches!(&outcome, JobOutcome::Err { code, message }
                    if *code == kxprov_api::JobErrorCode::Restore && message.contains("read-back mismatch")),
                "{profile:?}: {outcome:?}"
            );
            assert_ne!(unit_table(&ctx, 0x25)?, base, "{profile:?}");
            assert!(ctx.locked.in_force().locked, "{profile:?}");
            assert_eq!(
                logged_for_the_restore(&ctx)?,
                [
                    WriteEvent::RestoreIntent { target, b0_id },
                    ended(ApplyEnd::MayHaveSent, Some("restore")),
                ],
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_whose_first_intent_cannot_be_logged_sends_nothing_and_does_not_lock(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let writes = write_frames_received(&ctx)?;
        let refused_appends = refused::refuse_appends_after(ctx.write_log.path(), 0);

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;
        drop(refused_appends);

        assert!(
            matches!(&outcome, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::WriteLog),
            "{outcome:?}"
        );
        assert_eq!(write_frames_received(&ctx)?, writes);
        assert!(!ctx.locked.in_force().locked);
        Ok(())
    }

    #[tokio::test]
    async fn off_the_simulator_a_restore_is_refused_before_anything_is_logged() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (mut ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let commands = commands_received(&ctx)?.len();
        let logged = ctx.write_log.load()?.len();
        ctx.config.transport = TransportKind::Serial;

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;

        assert!(
            matches!(&outcome, JobOutcome::Err { code, message }
                if *code == kxprov_api::JobErrorCode::Restore && message.contains("simulator-only")),
            "{outcome:?}"
        );
        assert_eq!(commands_received(&ctx)?.len(), commands);
        assert_eq!(ctx.write_log.load()?.len(), logged);
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_whose_line_will_not_open_is_refused_with_the_transport_code() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (mut ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let commands = commands_received(&ctx)?.len();
        let pbx = ctx.config.sim_pbx.take();

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(targets_of(&ctx, &plan)?),
            },
        )
        .await;

        ctx.config.sim_pbx = pbx;
        assert!(
            matches!(&outcome, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Transport),
            "{outcome:?}"
        );
        assert_eq!(commands_received(&ctx)?.len(), commands);
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_that_was_cut_short_is_closed_at_the_next_start_and_locks() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let [target] =
            <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?).map_err(|_| "not one target")?;
        let cut = ctx
            .write_log
            .start_apply("job-cut", Profile::Prod, BackupLine::Simulator)?;
        cut.record(WriteEvent::RestoreIntent { target, b0_id })?;
        assert!(!ctx.locked.in_force().locked);
        let audited_before = audited(&ctx)?;

        ctx.journal.replay(
            &ctx.locked,
            &ctx.write_log,
            &ApplyAudit::new(&ctx.config.data_dir),
        )?;

        assert!(ctx.locked.in_force().locked);
        assert!(ctx.write_log.open_applies()?.is_empty());
        let ends: Vec<ApplyEnd> = ctx
            .write_log
            .load()?
            .into_iter()
            .filter(|entry| entry.owner.job_id == "job-cut")
            .filter_map(|entry| match entry.event {
                WriteEvent::ApplyOutcome { end, .. } => Some(end),
                _ => None,
            })
            .collect();
        assert_eq!(ends, [ApplyEnd::CutShort]);
        assert_eq!(
            audited(&ctx)?,
            audited_before,
            "a restore is no apply of a plan: the audit holds what it held"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_backup_the_write_log_says_is_in_use_is_not_pruned() -> TestResult {
        let kept = DEFAULT_BACKUP_KEEP + 2;
        for open in [true, false] {
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, Profile::Prod, true).await?;
            let b0 = ctx.backups.list()?.first().cloned();
            let b0 = b0.ok_or("no B0")?;
            let apply =
                ctx.write_log
                    .start_apply("job-open", Profile::Prod, BackupLine::Simulator)?;
            apply.record(WriteEvent::ApplyIntent {
                plan_id: "p".into(),
                diff_hash: "d".into(),
                by: None,
                approved_by: None,
                b0: Some(RestorePoint::of(&b0, Profile::Prod, the_line_of(&b0)?)),
            })?;
            if !open {
                apply.ended(ApplyEnd::Applied, None)?;
            }
            for i in 0..kept {
                let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
                simulator
                    .lock()
                    .map_err(|_| "the simulator's lock is poisoned")?
                    .db
                    .get_mut(&0x25)
                    .ok_or("no table")?[0] = u8::try_from(i + 1)?;
                match run_backup(
                    &ctx,
                    &format!("job-{i}"),
                    OperationalMode::Production,
                    &Label::default(),
                )
                .await
                {
                    JobOutcome::BackupNow(_) => {}
                    other => return Err(format!("no backup: {other:?}").into()),
                }
            }

            let still_there = ctx.backups.list()?.iter().any(|meta| meta.id == b0.id);

            assert_eq!(
                still_there, open,
                "open={open}: B0 is kept while its apply is open and pruned once it is over"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn b1_is_not_compared_against_a_b0_without_a_full_hash_and_nothing_is_logged(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, _plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let b0 = ctx.backups.verified(&b0_id)?.meta;
        let b1_job = ctx
            .write_log
            .start_apply("job-b1", Profile::Prod, BackupLine::Simulator)?;
        let logged = ctx.write_log.load()?.len();
        for sha256 in [
            String::new(),
            b0.sha256[..16].to_string(),
            b0.sha256.to_uppercase(),
        ] {
            let b0_point = RestorePoint {
                backup_id: b0_id.clone(),
                sha256,
                tables_sha256: None,
                profile: Profile::Prod,
                line: BackupLine::Simulator,
            };

            let verdict = report_b1(&ctx.backups, &b1_job, &b0_point, &b0_id);

            assert!(
                matches!(verdict, Err(B1Refused::NotComparable(NotComparable::NoB0))),
                "{verdict:?}"
            );
        }
        let b0_point = RestorePoint::of(&b0, Profile::Prod, the_line_of(&b0)?);
        let missing = report_b1(&ctx.backups, &b1_job, &b0_point, "0123456789abcdef");
        assert!(matches!(missing, Err(B1Refused::Backup(_))), "{missing:?}");
        assert_eq!(ctx.write_log.load()?.len(), logged);
        Ok(())
    }

    #[tokio::test]
    async fn a_failure_on_the_first_frame_rolls_back_only_that_frame() -> TestResult {
        for profile in EVERY_PROFILE {
            let offset = frames_before_write(profile, 0).await?;
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = a_plan_of_two_frames(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let base = unit_table(&ctx, 0x25)?;
            let [first, _] = <[WriteTarget; 2]>::try_from(targets_of(&ctx, &plan)?)
                .map_err(|_| "not two targets")?;
            let b0_id = ctx.backups.list()?.first().map(|meta| meta.id.clone());
            inject_at(&ctx, offset, Fault::SilentWrite)?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                matches!(&outcome, JobOutcome::Err { code, .. } if *code == kxprov_api::JobErrorCode::Apply),
                "{profile:?}: {outcome:?}"
            );
            assert_eq!(unit_table(&ctx, 0x25)?, base, "{profile:?}");
            assert_eq!(
                write_frames_received(&ctx)?,
                2,
                "{profile:?}: the write and its rollback"
            );
            assert_eq!(
                logged_after_the_intent(&ctx)?,
                [
                    WriteEvent::WriteIntent { target: first },
                    WriteEvent::RollbackIntent {
                        target: first,
                        b0_id: b0_id.clone()
                    },
                    WriteEvent::RollbackVerified {
                        target: first,
                        b0_id
                    },
                    ended(ApplyEnd::RolledBack, Some("apply")),
                ],
                "{profile:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_rollback_write_that_is_not_acked_and_not_held_locks() -> TestResult {
        for profile in EVERY_PROFILE {
            let offset = frames_before_the_second_write(profile).await?;
            let tmp = tempfile::tempdir()?;
            let ctx = worker_on(&tmp, profile, true).await?;
            let plan = a_plan_of_two_frames(&ctx).await?;
            let approval = approved(&ctx, &plan).await?;
            let base = unit_table(&ctx, 0x25)?;
            inject_at(&ctx, offset, Fault::SilentWrite)?;
            inject_at(&ctx, offset, Fault::SilentWrite)?;
            inject_at(&ctx, offset, Fault::NoAckDropped)?;

            let outcome = apply(&ctx, &plan, approval).await;

            assert!(
                failed_as_an_apply(&outcome, "was not acked and the unit does not hold it"),
                "{profile:?}: {outcome:?}"
            );
            assert!(ctx.locked.in_force().locked, "{profile:?}");
            assert_ne!(unit_table(&ctx, 0x25)?, base, "{profile:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_frame_named_twice_is_restored_once() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let [target] =
            <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?).map_err(|_| "not one target")?;
        let writes = write_frames_received(&ctx)?;

        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id,
                scope: RestoreScope::Frames(vec![target, target]),
            },
        )
        .await;

        let JobOutcome::Restore(done) = outcome else {
            return Err(format!("not restored: {outcome:?}").into());
        };
        assert_eq!(done.frames, 1);
        assert_eq!(write_frames_received(&ctx)?, writes + 1);
        assert_eq!(unit_table(&ctx, 0x25)?, base);
        Ok(())
    }

    #[tokio::test]
    async fn the_source_backup_of_a_restore_that_failed_is_not_pruned_by_later_backups(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let (ctx, b0_id, _base, plan) = written_by_a_test(&tmp, Profile::Prod).await?;
        let [target] =
            <[WriteTarget; 1]>::try_from(targets_of(&ctx, &plan)?).map_err(|_| "not one target")?;
        inject(&ctx, Fault::SilentWrite)?;
        let outcome = restore(
            &ctx,
            RestoreRequest {
                backup_id: b0_id.clone(),
                scope: RestoreScope::Frames(vec![target]),
            },
        )
        .await;
        assert!(matches!(outcome, JobOutcome::Err { .. }), "{outcome:?}");
        assert!(ctx.locked.in_force().locked);
        for i in 0..=DEFAULT_BACKUP_KEEP {
            let simulator = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
            simulator
                .lock()
                .map_err(|_| "the simulator's lock is poisoned")?
                .db
                .get_mut(&0x25)
                .ok_or("no table")?[0] = u8::try_from(i + 100)?;
            match run_backup(
                &ctx,
                &format!("job-{i}"),
                OperationalMode::Production,
                &Label::default(),
            )
            .await
            {
                JobOutcome::BackupNow(_) => {}
                other => return Err(format!("no backup: {other:?}").into()),
            }
        }

        assert!(ctx.backups.list()?.iter().any(|meta| meta.id == b0_id));
        Ok(())
    }
}

#[cfg(all(test, feature = "test-util"))]
mod backup_job_tests {
    use super::prod_gate_tests::test_worker_ctx;
    use super::{commit_backup, run_backup, BackupCommit, JobOutcome, WorkerCtx};
    use crate::atomic_write::{observed, PRIVATE_MODE};
    use crate::backup::{table_manifest, BackupHeader, BackupMeta, DBH_EXTENSION, WIRE_EXTENSION};
    use crate::transition::caller_id_wire_digest;
    use kxprov_api::{OperationalMode, Profile};
    use kxtd1232::attempts::MAX_ATTEMPTS;
    use kxtd1232::dbh_header::Label;
    use kxtd1232::tables::TABLES;
    use kxtd1232_sim::{synthetic_db, Fault, SimPbx};
    use std::path::{Path, PathBuf};

    type TestError = Box<dyn std::error::Error>;
    type TestResult = Result<(), TestError>;

    const FAILED_ATTEMPT_LINE: &str = "backup read attempt failed";
    const NAKS_THAT_FAIL_EVERY_ATTEMPT: u32 = 2 * MAX_ATTEMPTS - 1;
    const NAK_COUNT_REASON: &str = "the simulator's NAK answers the next request of any kind, \
        so the end-binary that releases a failed attempt takes one too";

    fn ctx(tmp: &tempfile::TempDir) -> std::io::Result<WorkerCtx> {
        let ctx = test_worker_ctx(tmp, false);
        std::fs::create_dir_all(ctx.config.profile_data_dir())?;
        Ok(ctx)
    }

    /// The tables of a unit that is not the synthetic one: the first byte of its first
    /// table is another. A backup of them is another backup, under another id.
    fn tables_of_another_unit() -> Result<std::collections::HashMap<u8, Vec<u8>>, TestError> {
        let mut wire = synthetic_db();
        let changed = wire.get_mut(&0x01).ok_or("no table 0x01")?;
        *changed.first_mut().ok_or("an empty table")? ^= 0xFF;
        Ok(wire)
    }

    fn simulator<R>(ctx: &WorkerCtx, f: impl FnOnce(&mut SimPbx) -> R) -> Result<R, TestError> {
        let pbx = ctx.config.sim_pbx.as_ref().ok_or("no simulator")?;
        let mut pbx = pbx.lock().map_err(|_| "simulator lock")?;
        Ok(f(&mut pbx))
    }

    struct PermissiveUmask(nix::sys::stat::Mode);

    impl PermissiveUmask {
        fn set() -> Self {
            let permissive = nix::sys::stat::Mode::from_bits_truncate(0o022);
            Self(nix::sys::stat::umask(permissive))
        }
    }

    impl Drop for PermissiveUmask {
        fn drop(&mut self) {
            nix::sys::stat::umask(self.0);
        }
    }

    fn private_from_creation_and_synced(root: &Path, paths: &[&Path]) -> TestResult {
        let written = observed::under(root);
        for path in paths {
            let seen = written
                .iter()
                .find(|w| w.path == *path)
                .ok_or_else(|| format!("{} was not written privately", path.display()))?;
            assert_eq!(seen.mode_at_creation, Some(PRIVATE_MODE), "{seen:?}");
            assert!(seen.synced, "{seen:?}");
        }
        Ok(())
    }

    fn the_middle_of_a_table() -> Result<(u8, usize), TestError> {
        let mut frames_before = 0;
        for spec in TABLES.iter() {
            let frames = spec.frames().len();
            if frames >= 3 {
                return Ok((spec.id, frames_before + frames / 2));
            }
            frames_before += frames;
        }
        Err("no table is read in three frames or more".into())
    }

    fn files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_file() {
                found.push(path);
            }
        }
        found.sort();
        Ok(found)
    }

    fn partials(ctx: &WorkerCtx) -> std::io::Result<Vec<PathBuf>> {
        Ok(files(&ctx.config.profile_data_dir())?
            .into_iter()
            .filter(|path| path.to_string_lossy().contains(".partial"))
            .collect())
    }

    fn only_backup(ctx: &WorkerCtx) -> Result<BackupMeta, TestError> {
        match ctx.backups.list()?.as_slice() {
            [one] => Ok(one.clone()),
            other => Err(format!("expected one backup, found {}", other.len()).into()),
        }
    }

    #[tokio::test]
    async fn a_backup_records_the_profile_the_daemon_is_on_when_it_is_taken() -> TestResult {
        for profile in [Profile::Sim, Profile::Test, Profile::Prod] {
            let tmp = tempfile::tempdir()?;
            let ctx = ctx(&tmp)?;
            *ctx.profile.write().await = profile;

            let outcome = run_backup(
                &ctx,
                "job-backup",
                OperationalMode::Production,
                &Label::default(),
            )
            .await;

            let JobOutcome::BackupNow(done) = outcome else {
                return Err(format!("{profile:?}: {outcome:?}").into());
            };
            let saved = only_backup(&ctx)?;
            assert_eq!(saved.profile, Some(profile));
            assert_eq!(ctx.backups.profiles_of(&saved), [profile]);
            assert_eq!(done.backup.profiles, [profile], "the reply says it too");
        }
        Ok(())
    }

    static THE_PROFILE_OF_THE_DAEMON_THAT_IS_SWITCHED: std::sync::Mutex<
        Option<std::sync::Arc<tokio::sync::RwLock<Profile>>>,
    > = std::sync::Mutex::new(None);

    /// Holds the daemon that [`switch_the_daemon_to_prod`] switches, and lets go of it
    /// when the test that holds it ends, so no later test finds a daemon that is gone.
    struct TheDaemonThatIsSwitched;

    impl TheDaemonThatIsSwitched {
        fn is(profile: std::sync::Arc<tokio::sync::RwLock<Profile>>) -> Self {
            *THE_PROFILE_OF_THE_DAEMON_THAT_IS_SWITCHED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(profile);
            Self
        }
    }

    impl Drop for TheDaemonThatIsSwitched {
        fn drop(&mut self) {
            *THE_PROFILE_OF_THE_DAEMON_THAT_IS_SWITCHED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
    }

    fn switch_the_daemon_to_prod(_waited_ms: u64) {
        let its_profile = THE_PROFILE_OF_THE_DAEMON_THAT_IS_SWITCHED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(its_profile) = its_profile else {
            return;
        };
        if let Ok(mut now) = its_profile.try_write() {
            *now = Profile::Prod;
        };
    }

    #[tokio::test]
    async fn a_backup_is_of_the_profile_it_started_on_though_the_daemon_is_switched_as_it_reads(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let mut ctx = ctx(&tmp)?;
        *ctx.profile.write().await = Profile::Test;
        ctx.read_backoff = switch_the_daemon_to_prod;
        let _until_the_test_ends = TheDaemonThatIsSwitched::is(ctx.profile.clone());
        simulator(&ctx, |pbx| pbx.inject(Fault::Nak))?;

        let outcome = run_backup(
            &ctx,
            "job-switched",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;

        let JobOutcome::BackupNow(done) = outcome else {
            return Err(format!("backup failed: {outcome:?}").into());
        };
        assert_eq!(
            *ctx.profile.read().await,
            Profile::Prod,
            "the daemon was switched between two attempts of the read"
        );
        let saved = only_backup(&ctx)?;
        assert_eq!(saved.profile, Some(Profile::Test));
        assert_eq!(ctx.backups.profiles_of(&saved), [Profile::Test]);
        assert_eq!(done.backup.profiles, [Profile::Test]);
        let for_prod = ctx
            .backups
            .require_backup_for_write(Profile::Prod, ctx.config.transport);
        assert!(
            matches!(
                for_prod,
                Err(crate::backup::BackupError::NoProdProfileBackup)
            ),
            "a read that began under test is not a backup taken on prod: {for_prod:?}"
        );
        Ok(())
    }

    async fn backed_up_with(
        ctx: &WorkerCtx,
        job: &str,
        label: &Label,
    ) -> Result<kxprov_api::BackupInfo, TestError> {
        match run_backup(ctx, job, OperationalMode::Testing, label).await {
            JobOutcome::BackupNow(done) => Ok(done.backup),
            failed => Err(format!("no backup: {failed:?}").into()),
        }
    }

    #[tokio::test]
    async fn a_backup_is_told_with_the_label_its_stored_file_holds() -> TestResult {
        use kxtd1232::dbh_header::{DEFAULT_LABEL, LABEL_LEN};

        let elsewhere = tempfile::tempdir()?;
        let with_no_note =
            backed_up_with(&ctx(&elsewhere)?, "job-plain", &Label::default()).await?;
        assert_eq!(with_no_note.label.as_deref(), Some(DEFAULT_LABEL));

        let tmp = tempfile::tempdir()?;
        let ctx = ctx(&tmp)?;
        let noted = Label::new("BEFORE THE MOVE")?;
        let with_a_note = backed_up_with(&ctx, "job-noted", &noted).await?;
        assert_eq!(with_a_note.label.as_deref(), Some("BEFORE THE MOVE"));
        assert_eq!(
            (&with_a_note.id, &with_a_note.tables_sha256),
            (&with_no_note.id, &with_no_note.tables_sha256),
            "a note never changes which backup it is"
        );
        assert_ne!(with_a_note.sha256, with_no_note.sha256);
        let [stored] = <[BackupMeta; 1]>::try_from(ctx.backups.list()?)
            .map_err(|listed| format!("one backup was taken: {listed:?}"))?;
        let its_file = std::fs::read(&stored.path)?;
        assert_eq!(
            its_file.get(..LABEL_LEN),
            Some(noted.as_bytes().as_slice()),
            "the label told is the one in the file"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_note_is_not_told_as_the_label_where_the_stored_file_stood() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = ctx(&tmp)?;
        let first = backed_up_with(&ctx, "job-first", &Label::new("FIRST")?).await?;
        let [stored] = <[BackupMeta; 1]>::try_from(ctx.backups.list()?)
            .map_err(|listed| format!("one backup was taken: {listed:?}"))?;
        let as_stored = std::fs::read(&stored.path)?;

        let again = backed_up_with(&ctx, "job-again", &Label::new("SECOND")?).await?;
        assert_eq!(again.id, first.id, "the same tables are the same backup");
        assert_eq!(
            again.label.as_deref(),
            Some("FIRST"),
            "the stored file stood, and the reply does not say the second note was applied"
        );
        assert_eq!(again.sha256, first.sha256);
        assert_eq!(std::fs::read(&stored.path)?, as_stored);

        let with_no_note = backed_up_with(&ctx, "job-plain", &Label::default()).await?;
        assert_eq!(
            with_no_note.label.as_deref(),
            Some("FIRST"),
            "nor is the default label told of a file that has another"
        );

        simulator(&ctx, |pbx| -> TestResult {
            let changed = pbx.db.get_mut(&0x01).ok_or("no table 0x01")?;
            *changed.first_mut().ok_or("an empty table")? ^= 0xFF;
            Ok(())
        })??;
        let of_other_tables = backed_up_with(&ctx, "job-other", &Label::new("SECOND")?).await?;
        assert_ne!(of_other_tables.id, first.id);
        assert_eq!(
            of_other_tables.label.as_deref(),
            Some("SECOND"),
            "a backup of other tables is another file, and gets the note it was asked for with"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_backup_taken_on_the_simulator_has_the_generated_header_whatever_is_in_the_store(
    ) -> TestResult {
        use crate::backup::{image_from_wire, BackupLine, Taken};
        use kxtd1232::dbh_header::{self, Label, LABEL_LEN};
        use kxtd1232::dbh_image::HEADER_LEN;
        use sha2::{Digest, Sha256};

        const A_UNITS_HEADER_BYTE: u8 = 0xA5;
        let tmp = tempfile::tempdir()?;
        let ctx = ctx(&tmp)?;
        let saved_now = ctx.backups.save_verified(
            &image_from_wire(&tables_of_another_unit()?, &Label::default())?,
            &ctx.goliath,
            Taken {
                line: BackupLine::Serial,
                operational_mode: OperationalMode::Testing,
                profile: Profile::Test,
            },
        )?;
        let mut under_a_units_header = std::fs::read(&saved_now.path)?;
        under_a_units_header
            .get_mut(LABEL_LEN..HEADER_LEN)
            .ok_or("a file shorter than its header")?
            .fill(A_UNITS_HEADER_BYTE);
        let from_the_unit = BackupMeta {
            header: BackupHeader::Unit,
            generator: None,
            sha256: hex::encode(Sha256::digest(&under_a_units_header)),
            ..saved_now
        };
        std::fs::write(&from_the_unit.path, &under_a_units_header)?;
        std::fs::write(
            ctx.backups.dir().join(format!("{}.meta", from_the_unit.id)),
            serde_json::to_vec_pretty(&from_the_unit)?,
        )?;
        assert_eq!(
            ctx.backups.list()?,
            vec![from_the_unit.clone()],
            "a .dbh under a unit's own header, as a daemon stored one before headers were \
             generated, still counts"
        );

        let outcome =
            run_backup(&ctx, "job-sim", OperationalMode::Testing, &Label::default()).await;
        assert!(matches!(outcome, JobOutcome::BackupNow(_)), "{outcome:?}");
        let listed = ctx.backups.list()?;
        let taken_on_the_simulator = listed
            .iter()
            .find(|meta| meta.id != from_the_unit.id)
            .ok_or("the simulator backup is not listed")?;
        assert_eq!(listed.len(), 2);
        assert_eq!(taken_on_the_simulator.header, BackupHeader::Generated);
        assert_eq!(taken_on_the_simulator.line, Some(BackupLine::Simulator));
        let its_file = std::fs::read(&taken_on_the_simulator.path)?;
        assert_eq!(
            its_file.get(..HEADER_LEN),
            Some(dbh_header::header(&Label::default()).as_slice()),
            "its header is the one this tool generates, and no byte of it is the stored \
             backup's"
        );
        assert_eq!(
            std::fs::read(&from_the_unit.path)?,
            under_a_units_header,
            "the stored backup of another unit is as it was"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_nak_partway_through_a_table_is_retried_and_the_manifest_matches_the_simulator(
    ) -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = ctx(&tmp)?;
        let (table, frames_before) = the_middle_of_a_table()?;
        simulator(&ctx, |pbx| pbx.inject_after(frames_before, Fault::Nak))?;
        let (logs, guard) = super::log_redaction_tests::capture();
        let outcome = run_backup(
            &ctx,
            "job-retry",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;
        drop(guard);
        let logs = logs.text();
        let JobOutcome::BackupNow(done) = outcome else {
            return Err(format!("backup failed: {outcome:?}").into());
        };
        assert!(done.backup.has_header);
        assert_eq!(simulator(&ctx, |pbx| pbx.pending_faults())?, 0);
        assert_eq!(logs.matches(FAILED_ATTEMPT_LINE).count(), 1, "{logs}");
        assert!(logs.contains("attempt=1"), "{logs}");
        assert!(
            logs.contains(&format!("failed_at=table {table:#04x}")),
            "{logs}"
        );
        let meta = only_backup(&ctx)?;
        assert_eq!(meta.header, BackupHeader::Generated);
        assert_eq!(meta.tables, table_manifest(&synthetic_db())?);
        assert_eq!(meta.tables.len(), TABLES.len());
        assert_eq!(
            meta.caller_id_digest,
            Some(caller_id_wire_digest(&synthetic_db())?)
        );
        assert!(partials(&ctx)?.is_empty());
        Ok(())
    }

    static WAITS_OF_THE_READ_THAT_GAVE_UP: std::sync::Mutex<Vec<u64>> =
        std::sync::Mutex::new(Vec::new());

    fn remember_the_wait(ms: u64) {
        WAITS_OF_THE_READ_THAT_GAVE_UP
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ms);
    }

    #[tokio::test]
    async fn three_transient_failures_give_up_and_leave_no_file_behind() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let mut ctx = ctx(&tmp)?;
        ctx.read_backoff = remember_the_wait;
        simulator(&ctx, |pbx| {
            for _ in 0..NAKS_THAT_FAIL_EVERY_ATTEMPT {
                pbx.inject(Fault::Nak);
            }
        })?;
        let (logs, guard) = super::log_redaction_tests::capture();
        let outcome = run_backup(
            &ctx,
            "job-exhausted",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;
        drop(guard);
        let logs = logs.text();
        let JobOutcome::Err { code, message } = outcome else {
            return Err("the backup should have failed".into());
        };
        assert_eq!(code, kxprov_api::JobErrorCode::Backup);
        assert!(message.contains("gave up after 3 attempts"), "{message}");
        assert_eq!(
            simulator(&ctx, |pbx| pbx.pending_faults())?,
            0,
            "{NAK_COUNT_REASON}"
        );
        let waited_before: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains(FAILED_ATTEMPT_LINE))
            .filter_map(|line| line.split("backoff_ms_before=").nth(1))
            .filter_map(|rest| rest.split(' ').next())
            .collect();
        assert_eq!(waited_before, ["0", "2000", "5000"], "{logs}");
        let waited = WAITS_OF_THE_READ_THAT_GAVE_UP
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(waited, kxtd1232::attempts::BACKOFF_MS);
        assert!(files(ctx.backups.dir())?.is_empty());
        assert!(partials(&ctx)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_definitive_sign_on_failure_is_one_attempt() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let mut ctx = ctx(&tmp)?;
        ctx.config.password = "not-the-sim-password".into();
        let (logs, guard) = super::log_redaction_tests::capture();
        let outcome = run_backup(
            &ctx,
            "job-definitive",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;
        drop(guard);
        let logs = logs.text();
        let JobOutcome::Err { code, message } = outcome else {
            return Err("the backup should have failed".into());
        };
        assert_eq!(code, kxprov_api::JobErrorCode::Backup);
        assert!(message.starts_with("protocol: "), "{message}");
        assert!(!message.contains("gave up"), "{message}");
        assert_eq!(logs.matches("login failed").count(), 1, "{logs}");
        assert_eq!(logs.matches(FAILED_ATTEMPT_LINE).count(), 1, "{logs}");
        assert!(logs.contains("failed_at=sign-on"), "{logs}");
        let gave_up: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("backup read failed"))
            .collect();
        assert_eq!(gave_up.len(), 1, "{logs}");
        assert!(
            gave_up.iter().all(|line| line.contains("attempts=1")),
            "{logs}"
        );
        assert!(files(ctx.backups.dir())?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn every_file_of_a_backup_is_private_from_creation_and_synced() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = ctx(&tmp)?;
        let umask = PermissiveUmask::set();
        let outcome = run_backup(
            &ctx,
            "job-private",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;
        drop(umask);
        assert!(matches!(outcome, JobOutcome::BackupNow(_)), "{outcome:?}");
        let meta = only_backup(&ctx)?;
        let partial = ctx.config.profile_data_dir().join("job-private.partial");
        let meta_path = ctx.backups.dir().join(format!("{}.meta", meta.id));
        private_from_creation_and_synced(tmp.path(), &[&partial, &meta.path, &meta_path])?;
        assert_eq!(
            meta.path.extension().and_then(|e| e.to_str()),
            Some(DBH_EXTENSION)
        );
        assert!(!partial.exists());
        Ok(())
    }

    #[test]
    fn a_short_or_missing_table_fails_the_job_and_commits_nothing() -> TestResult {
        let spec = TABLES.get(TABLES.len() / 2).ok_or("no middle table")?;
        let mut short = synthetic_db();
        short.entry(spec.id).and_modify(|bytes| {
            bytes.pop();
        });
        let mut missing = synthetic_db();
        missing.remove(&spec.id);

        for wire in [&short, &missing] {
            let tmp = tempfile::tempdir()?;
            let ctx = ctx(&tmp)?;
            let temp = ctx.config.profile_data_dir().join("job-short.partial");
            let commit = BackupCommit {
                temp: &temp,
                wire,
                label: &Label::default(),
                operational_mode: OperationalMode::Testing,
                profile: Profile::Test,
            };
            let Err((code, message)) = commit_backup(&ctx, commit) else {
                return Err("a backup with a wrong-length table was saved".into());
            };
            assert_eq!(code, kxprov_api::JobErrorCode::Backup);
            assert!(
                message.starts_with(&format!("table {:#04x} is ", spec.id)),
                "{message}"
            );
            assert!(files(ctx.backups.dir())?.is_empty());
            assert!(partials(&ctx)?.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_save_removes_the_partial_file_and_reports_an_error() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let ctx = ctx(&tmp)?;
        std::fs::remove_dir_all(ctx.backups.dir())?;
        std::fs::write(ctx.backups.dir(), b"not a directory")?;
        let outcome = run_backup(
            &ctx,
            "job-unsaved",
            OperationalMode::Testing,
            &Label::default(),
        )
        .await;
        assert!(
            matches!(outcome, JobOutcome::Err { ref code, .. } if *code == kxprov_api::JobErrorCode::Backup)
        );
        assert!(partials(&ctx)?.is_empty());
        let partial = ctx.config.profile_data_dir().join("job-unsaved.partial");
        assert!(observed::under(tmp.path())
            .iter()
            .any(|w| w.path == partial));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    mod on_the_serial_transport {
        use super::{
            ctx, files, only_backup, partials, tables_of_another_unit, TestError, TestResult,
        };
        use crate::backup::{
            image_from_wire, table_manifest, BackupHeader, BackupLine, BackupMeta, DBH_EXTENSION,
        };
        use crate::config::TransportKind;
        use crate::worker::{run_backup, JobOutcome, WorkerCtx};
        use kxprov_api::{OperationalMode, Profile};
        use kxtd1232::dbh_header::{self, Label, GENERATOR_VERSION};
        use kxtd1232::dbh_image::HEADER_LEN;
        use kxtd1232_sim::{synthetic_db, SimPbx};
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        const SHORT_PRESEND_QUIET_MS: u64 = 2;
        const SHORT_QUIET_MS: u64 = 5;
        const SHORT_WAKE_INTERVAL_MS: u64 = 50;

        fn play_simulator(
            master: std::fs::File,
            line: kxtd1232::Timing,
            stop: Arc<AtomicBool>,
        ) -> std::thread::JoinHandle<std::io::Result<()>> {
            std::thread::spawn(move || {
                let mut master = master;
                nix::fcntl::fcntl(
                    master.as_raw_fd(),
                    nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
                )?;
                let mut pbx = SimPbx::default();
                pbx.latency_ms = line.reply_guard_ms + 5;
                pbx.dtr_up();
                let mut chunk = [0u8; 512];
                let mut heard_since_reply = 0;
                while !stop.load(Ordering::SeqCst) {
                    match master.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            heard_since_reply += n;
                            for (delay_ms, reply) in pbx.feed(&chunk[..n], 0) {
                                let on_the_line = line.tx_ms(heard_since_reply);
                                std::thread::sleep(Duration::from_millis(on_the_line + delay_ms));
                                master.write_all(&reply)?;
                                heard_since_reply = 0;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            })
        }

        async fn backup_over_a_serial_line(
            ctx: &mut WorkerCtx,
            job_id: &str,
        ) -> Result<kxprov_api::BackupNowResult, TestError> {
            let pty = nix::pty::openpty(None, None)?;
            ctx.config.transport = crate::config::TransportKind::Serial;
            ctx.config.serial_device = nix::unistd::ttyname(&pty.slave)?;
            ctx.config.timing.wake_interval_ms = SHORT_WAKE_INTERVAL_MS;
            ctx.config.timing.presend_quiet_ms = SHORT_PRESEND_QUIET_MS;
            ctx.config.timing.quiet_ms = SHORT_QUIET_MS;
            ctx.port = crate::transport::device_arbiter(&ctx.config);
            let stop = Arc::new(AtomicBool::new(false));
            let simulator = play_simulator(
                std::fs::File::from(pty.master),
                ctx.config.timing,
                Arc::clone(&stop),
            );

            let umask = super::PermissiveUmask::set();
            let outcome =
                run_backup(ctx, job_id, OperationalMode::Production, &Label::default()).await;
            drop(umask);
            stop.store(true, Ordering::SeqCst);
            match simulator.join() {
                Ok(played) => played?,
                Err(_) => return Err("the simulator thread panicked".into()),
            }
            match outcome {
                JobOutcome::BackupNow(done) => Ok(*done),
                failed => Err(format!("backup failed: {failed:?}").into()),
            }
        }

        #[tokio::test]
        async fn a_backup_on_the_simulator_and_one_over_a_serial_line_are_the_same_kind_of_file(
        ) -> TestResult {
            let tmp = tempfile::tempdir()?;
            let mut ctx = ctx(&tmp)?;
            let not_the_unit_on_the_serial_line = SimPbx::new(
                tables_of_another_unit()?,
                kxtd1232_sim::PLACEHOLDER_PASSWORD,
            );
            ctx.config.sim_pbx = Some(Arc::new(std::sync::Mutex::new(
                not_the_unit_on_the_serial_line,
            )));
            ctx.port = crate::transport::device_arbiter(&ctx.config);
            let on_the_simulator =
                run_backup(&ctx, "job-sim", OperationalMode::Testing, &Label::default()).await;
            let JobOutcome::BackupNow(first) = on_the_simulator else {
                return Err(format!("backup failed: {on_the_simulator:?}").into());
            };
            assert!(first.backup.has_header);
            assert_eq!(first.backup.line, Some(BackupLine::Simulator));
            assert_eq!(only_backup(&ctx)?.header, BackupHeader::Generated);

            let second = backup_over_a_serial_line(&mut ctx, "job-serial").await?;
            assert!(second.backup.has_header);
            assert_eq!(second.backup.line, Some(BackupLine::Serial));
            let listed = ctx.backups.list()?;
            let headers: Vec<BackupHeader> = listed.iter().map(|meta| meta.header).collect();
            assert_eq!(headers, [BackupHeader::Generated, BackupHeader::Generated]);
            let the_generated_header = dbh_header::header(&Label::default());
            for meta in &listed {
                assert_eq!(
                    meta.path.extension().and_then(|e| e.to_str()),
                    Some(DBH_EXTENSION)
                );
                assert_eq!(
                    std::fs::read(&meta.path)?.get(..HEADER_LEN),
                    Some(the_generated_header.as_slice()),
                    "{:?}: the header is the same wherever the tables were read",
                    meta.line
                );
            }
            let newest = listed.first().ok_or("no backup listed")?;
            assert_eq!(newest.tables, table_manifest(&synthetic_db())?);
            let lines: Vec<Option<BackupLine>> = listed.iter().map(BackupMeta::taken_on).collect();
            assert_eq!(
                lines,
                [Some(BackupLine::Serial), Some(BackupLine::Simulator)]
            );
            assert!(listed.iter().all(|meta| meta.line.is_some()));
            for (taken, line) in listed
                .iter()
                .zip([TransportKind::Serial, TransportKind::Sim])
            {
                let gate = ctx.backups.require_backup_for_write(Profile::Prod, line)?;
                assert_eq!(gate.backup(), Some(taken), "{line:?}");
            }
            Ok(())
        }

        #[tokio::test]
        async fn the_first_backup_over_a_serial_line_is_a_generated_dbh_with_all_75_tables(
        ) -> TestResult {
            let tmp = tempfile::tempdir()?;
            let mut ctx = ctx(&tmp)?;
            let done = backup_over_a_serial_line(&mut ctx, "job-first").await?;
            assert!(done.backup.has_header);
            let meta = only_backup(&ctx)?;
            assert_eq!(
                (meta.header, meta.generator),
                (BackupHeader::Generated, Some(GENERATOR_VERSION)),
                "no earlier backup is needed for a .dbh: nothing of its header is copied"
            );
            assert_eq!(
                meta.path.extension().and_then(|e| e.to_str()),
                Some(DBH_EXTENSION)
            );
            assert_eq!(meta.tables, table_manifest(&synthetic_db())?);
            assert_eq!(meta.tables.len(), 75);
            let mode = std::fs::metadata(&meta.path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let partial = ctx.config.profile_data_dir().join("job-first.partial");
            let meta_path = ctx.backups.dir().join(format!("{}.meta", meta.id));
            super::private_from_creation_and_synced(
                tmp.path(),
                &[&partial, &meta.path, &meta_path],
            )?;
            let image = std::fs::read(&meta.path)?;
            assert_eq!(image.len(), kxtd1232::dbh_image::file_len());
            assert_eq!(
                image,
                image_from_wire(&synthetic_db(), &Label::default())?.bytes(),
                "the file the same tables make on the simulator"
            );
            let saved: Vec<String> = files(ctx.backups.dir())?
                .iter()
                .filter_map(|p| p.extension().and_then(|e| e.to_str()).map(str::to_string))
                .collect();
            assert_eq!(saved, ["dbh", "meta"]);
            assert!(partials(&ctx)?.is_empty());
            assert_eq!(
                ctx.backups
                    .latest_prod_caller_id_digest(TransportKind::Serial)?,
                Some(crate::transition::caller_id_wire_digest(&synthetic_db())?)
            );
            assert_eq!(meta.line, Some(BackupLine::Serial));
            let for_the_unit = ctx
                .backups
                .require_backup_for_write(Profile::Prod, TransportKind::Serial)?;
            assert_eq!(for_the_unit.backup(), Some(&meta));
            let for_the_simulator = ctx
                .backups
                .require_backup_for_write(Profile::Prod, TransportKind::Sim);
            assert!(
                matches!(
                    for_the_simulator,
                    Err(crate::backup::BackupError::NoSimulatorBackup)
                ),
                "{for_the_simulator:?}"
            );
            Ok(())
        }
    }

    #[test]
    fn the_extensions_name_the_two_kinds_of_backup() {
        assert_eq!((DBH_EXTENSION, WIRE_EXTENSION), ("dbh", "wire"));
    }
}

#[cfg(test)]
mod plan_not_made_tests {
    use super::plan_not_made;
    use crate::queue::JobOutcome;

    fn code_and_message(outcome: JobOutcome) -> Option<(String, String)> {
        match outcome {
            JobOutcome::Err { code, message } => Some((code.as_str().to_owned(), message)),
            _ => None,
        }
    }

    #[test]
    fn a_record_out_of_range_is_range_a_bad_value_is_bad_value_and_anything_else_internal() {
        let range = kxtd1232::Error::from(kxtd1232::error::NotAllowed::RecordOutOfRange {
            table: 0x24,
            record: 9_999,
            records: 100,
        });
        let told = code_and_message(plan_not_made(&range));
        assert_eq!(
            told.as_ref().map(|(code, _)| code.as_str()),
            Some(kxprov_api::ApiErrorCode::Range.as_str())
        );

        let value = kxtd1232::Error::Field(kxtd1232::error::FieldError::TooLong { max: 16 });
        let told = code_and_message(plan_not_made(&value));
        assert_eq!(
            told.as_ref().map(|(code, _)| code.as_str()),
            Some(kxprov_api::ApiErrorCode::BadValue.as_str())
        );

        let told = code_and_message(plan_not_made(&kxtd1232::Error::Timeout));
        assert_eq!(
            told,
            Some((
                kxprov_api::ApiErrorCode::Internal.as_str().to_owned(),
                "the change could not be made into a plan".to_owned()
            ))
        );
    }
}
