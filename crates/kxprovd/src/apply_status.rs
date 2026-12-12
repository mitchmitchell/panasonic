//! `apply_status`: where a plan stands and how its latest apply went.
//!
//! The answer is put together from what the daemon holds: the plan store, the approval
//! book, the queue, the backup directory, the write log and the apply audit. Nothing
//! here opens the line, takes the port, queues a job, or writes, spends or prunes
//! anything. Each gate is asked the way an apply asks it, by the same function, so the
//! answer cannot come to differ from what an apply would meet.
//!
//! The reply holds no bearer, no token id, no session, no byte of a field, no path, no
//! frame and nothing of another plan. An error of this request names no file.

use kxprov_api::{
    ApiErrorBody, ApplyGates, ApplyJobState, ApplyJobStatus, ApplyStatusParams, ApplyStatusResult,
    ApprovalStatus, B0Backup, B0Expected, B0Refusal, GateRefusal, OperationalMode, PlanId,
    PlanStatus, Profile,
};

use crate::api::ApiState;
use crate::apply::refuse_off_the_simulator;
use crate::apply_audit::{ApplyAudit, ApplyJobEnded, AuditBackwards};
use crate::backup::BackupError;
use crate::config::TransportKind;
use crate::gates::{prod_write_gate, ProdWriteGate};
use crate::mode::write_approval_required;
use crate::plan_store::PlanError;
use crate::queue::{LiveApply, PlanInQueue};
use crate::tail_read::Snapshot;
use crate::time::now_ms;
use crate::write_log::{AppliesRead, LoggedApply, WriteLog, WriteLogFloor};

fn refusal(code: kxprov_api::ApiErrorCode, message: &str) -> ApiErrorBody {
    ApiErrorBody::new(code, message)
}

/// Answers `apply_status` for the plan `params` names. `locked` is whether LOCKED is in
/// force, as the request found it.
///
/// # Errors
///
/// `plan_not_found` where the daemon holds no such plan, and `internal` where it holds
/// one that cannot be read. A name that is not a whole plan id never gets here: the request
/// is refused as `invalid_plan_id` where it is read. `internal` where
/// the approval book, the write log or the apply audit cannot be read: a status that left
/// out an approval, or how the latest apply went, would pass for one of a plan that was
/// never approved or never applied. The cause of a failed read is logged and not sent.
/// `apply_status_busy` where apply jobs of the plan kept changing while its records
/// were read ([`the_latest_job`]): nothing is wrong, and the same request may be sent
/// again.
pub(crate) async fn apply_status(
    state: &ApiState,
    params: &ApplyStatusParams,
    locked: bool,
) -> Result<ApplyStatusResult, ApiErrorBody> {
    let profile = *state.profile.read().await;
    let live_writes_approved = state.gates.read().await.config.live_writes_approved;
    let stands = {
        let plans = state.plans.clone();
        let approvals = state.approvals.clone();
        let backups = state.backups.clone();
        let transition = state.transition.clone();
        let transport = state.config.transport;
        let plan_id = params.plan_id.clone();
        let read = move || {
            what_stands(
                &plans,
                &approvals,
                &backups,
                &transition,
                transport,
                &plan_id,
                profile,
            )
        };
        #[cfg(all(test, feature = "test-util"))]
        let read = read_hook::wrap(&state.config.data_dir, "the plan", read);
        off_the_runtime("the plan", read).await??
    };
    let plan = stands.plan;
    Ok(ApplyStatusResult {
        gates: gates_now(
            &state.config,
            profile,
            locked,
            live_writes_approved,
            stands.transition_blocked,
        ),
        approval: ApprovalStatus {
            required: approval_required(profile),
            state: stands.approval,
        },
        b0_expected: stands.b0_expected,
        job: latest_job(state, &plan.id, plan.write_log_floor.clone()).await?,
        plan: PlanStatus {
            plan_id: plan.id,
            diff_hash: plan.diff_hash,
            profile: plan.profile,
            expires_at_ms: plan.expires_at_ms,
            applied_at_ms: plan.applied_at_ms,
        },
    })
}

/// What `apply_status` reads from files other than the two records of applies, once,
/// off the runtime: the plan, its approval, the backup gate's answer and whether the
/// move to production blocks writes.
struct Stands {
    plan: crate::plan_store::PlanRecord,
    approval: kxprov_api::ApprovalState,
    b0_expected: Option<B0Expected>,
    transition_blocked: bool,
}

/// Reads what [`Stands`] holds. It reads files, and runs on a blocking thread
/// ([`off_the_runtime`]).
fn what_stands(
    plans: &crate::plan_store::PlanStore,
    approvals: &crate::approval::ApprovalBook,
    backups: &crate::backup::BackupStore,
    transition: &crate::transition::TransitionBlockStore,
    transport: TransportKind,
    plan_id: &PlanId,
    profile: Profile,
) -> Result<Stands, ApiErrorBody> {
    let plan = plans.get(plan_id).map_err(|e| match e {
        PlanError::NotFound => refusal(kxprov_api::ApiErrorCode::PlanNotFound, "plan not found"),
        unread => {
            tracing::warn!(error = %unread, "apply_status: the plan could not be read");
            refusal(
                kxprov_api::ApiErrorCode::Internal,
                "the plan could not be read",
            )
        }
    })?;
    let approval = approvals
        .state_of(&plan.id, &plan.diff_hash, profile, now_ms())
        .map_err(|e| {
            tracing::warn!(error = %e, "apply_status: the approval book could not be read");
            refusal(
                kxprov_api::ApiErrorCode::Internal,
                "the approval book could not be read",
            )
        })?;
    Ok(Stands {
        approval,
        b0_expected: b0_expected(backups, transport, profile),
        transition_blocked: transition.writes_blocked(),
        plan,
    })
}

/// Runs `read`, which reads files, on a blocking thread, so that a status read never
/// holds the runtime that serves every other request. A task that panicked, or was
/// cancelled, is answered `internal`; what it was is logged and not sent.
async fn off_the_runtime<T: Send + 'static>(
    what: &'static str,
    read: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiErrorBody> {
    tokio::task::spawn_blocking(read).await.map_err(|failed| {
        tracing::warn!(error = %failed, task = what, "apply_status: a read off the runtime failed");
        refusal(
            kxprov_api::ApiErrorCode::Internal,
            "the status could not be read",
        )
    })
}

/// Whether an apply under `profile` needs an approval of its own, by the rule an apply
/// goes by. That rule is given the mode and takes nothing from it, and reading the mode
/// can write to the audit log, so the mode is not read here: the apply job's own gate
/// does the same. A test holds that the rule answers alike for every mode, so that a
/// rule that comes to go by the mode fails here first.
fn approval_required(profile: Profile) -> bool {
    write_approval_required(profile, OperationalMode::Production)
}

/// The gates as they stand under `profile`, and the first that would refuse an apply.
fn gates_now(
    config: &crate::config::Config,
    profile: Profile,
    locked: bool,
    live_writes_approved: bool,
    transition_blocked: bool,
) -> ApplyGates {
    let sim_only = refuse_off_the_simulator(config).is_err();
    ApplyGates {
        profile,
        locked,
        live_writes_approved,
        transition_blocked,
        line: config.transport.into(),
        sim_only,
        refused_by: refused_by(
            prod_write_gate(
                profile,
                config.transport == TransportKind::Serial,
                locked,
                live_writes_approved,
                transition_blocked,
            ),
            sim_only,
        ),
    }
}

/// The first gate that refuses an apply, in the order an apply meets them: the write
/// gate its request is checked by, then the refusal off the simulator its job runs into.
fn refused_by(write_gate: Option<ProdWriteGate>, sim_only: bool) -> Option<GateRefusal> {
    match write_gate {
        Some(ProdWriteGate::Locked) => Some(GateRefusal::Locked),
        Some(ProdWriteGate::LiveWrites) => Some(GateRefusal::LiveWritesNotApproved),
        Some(ProdWriteGate::TransitionMismatch) => Some(GateRefusal::TransitionBlocked),
        None if sim_only => Some(GateRefusal::SimOnly),
        None => None,
    }
}

/// What the backup gate answers now for a write under `profile` on the daemon's line. It
/// is the gate an apply asks, and it takes and prunes nothing.
fn b0_expected(
    backups: &crate::backup::BackupStore,
    transport: TransportKind,
    profile: Profile,
) -> Option<B0Expected> {
    match backups.require_backup_for_write(profile, transport) {
        Ok(accepted) => accepted.backup().map(|backup| {
            B0Expected::Backup(B0Backup {
                backup_id: backup.id.clone(),
                taken_at_ms: backup.created_at_ms,
                label: accepted.label().map(str::to_owned),
            })
        }),
        Err(refused) => {
            let why = why_no_backup(&refused);
            if why == B0Refusal::NotListed {
                tracing::warn!(error = %refused, "apply_status: the backups could not be listed");
            }
            Some(B0Expected::Refused { refused: why })
        }
    }
}

/// The gate's refusal as the reply names it. A failure to list the backups is told as
/// that and no more, because its cause names a path: the caller of this logs the cause.
/// Every error a backup can fail with is named here, so that one added later is given
/// its place on purpose.
fn why_no_backup(refused: &BackupError) -> B0Refusal {
    match refused {
        BackupError::NoBackupForWrite => B0Refusal::NoBackup,
        BackupError::NoSerialBackup => B0Refusal::NoSerialBackup,
        BackupError::NoSimulatorBackup => B0Refusal::NoSimulatorBackup,
        BackupError::NoProdProfileBackup => B0Refusal::NoProdProfileBackup,
        BackupError::Protocol(_)
        | BackupError::Io(_)
        | BackupError::Verify
        | BackupError::Json(_)
        | BackupError::Table(_)
        | BackupError::WireImage(_)
        | BackupError::DbhImage(_)
        | BackupError::NoTablesListed
        | BackupError::NotAVerifiedBackup { .. }
        | BackupError::RetriesExhausted { .. }
        | BackupError::IdInUse { .. }
        | BackupError::SavedBackupUnread { .. }
        | BackupError::SavedBackupUndecodable { .. } => B0Refusal::NotListed,
    }
}

/// How many times the records are read for one answer, at the most.
const READINGS_MAX: usize = 3;

/// The latest apply of the plan, from the three places that know of one: the queue,
/// the apply audit and the write log.
///
/// No two of them can be read at one instant, and a job of the plan may come, begin or
/// end between any two reads. So the queue is asked twice, before the records are read
/// and after, and it says each time how many changes it has seen for the plan
/// ([`PlanInQueue::changes`]). Where the two counts are equal, no apply job of the
/// plan came, began or ended in between: what the queue holds and what the records
/// say are of one moment, and that is told. Where they differ, the records are read
/// again, [`READINGS_MAX`] times at the most.
///
/// At that bound, with the plan's jobs still changing, nothing is told
/// ([`Latest::StillChanging`]). What the last reading has is of no one moment: a job
/// that waited when the audit was read and has ended since would be left out, and the
/// apply before it told as the latest, which was so at no time. The caller is refused
/// and may ask again.
///
/// Within a reading the audit is read before the write log. Every apply an entry of
/// the audit names, by its own id or as the apply it came after, was in the write log
/// before that entry was written, so a write log read after the audit holds every
/// apply the audit names.
///
/// A write log that does not read refuses. What a reading takes of the audit is passed
/// to `told` as it is, so an audit that does not read refuses only where `told` uses it:
/// where no job of the plan waits or runs, since a job that does is told without it.
async fn the_latest_job<A, L, E, T, Q, R>(
    ask_the_queue: impl Fn() -> Q,
    read_the_records: impl Fn() -> R,
    told: impl Fn(Option<LiveApply>, A, L) -> Result<T, E>,
) -> Result<Latest<T>, E>
where
    Q: std::future::Future<Output = PlanInQueue>,
    R: std::future::Future<Output = Result<(A, Result<L, E>), E>>,
{
    for _ in 0..READINGS_MAX {
        let before = ask_the_queue().await;
        let (audited, logged) = read_the_records().await?;
        let logged = logged?;
        let after = ask_the_queue().await;
        if before.changes == after.changes {
            return Ok(Latest::Told(told(after.live, audited, logged)?));
        }
    }
    Ok(Latest::StillChanging)
}

/// What [`the_latest_job`] came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Latest<T = Option<ApplyJobStatus>> {
    /// What a reading of one moment tells: the plan's latest apply, or that it has had
    /// none, or what to read to tell it ([`ToBeTold`]).
    Told(T),
    /// Apply jobs of the plan came, began or ended during every reading, so no reading
    /// was of one moment.
    StillChanging,
}

/// What the caller is told: the latest apply, or the refusal `apply_status_busy` where
/// the plan would not hold still to be read.
fn told_or_refused<T>(latest: Latest<T>) -> Result<T, ApiErrorBody> {
    match latest {
        Latest::Told(job) => Ok(job),
        Latest::StillChanging => Err(refusal(
            kxprov_api::ApiErrorCode::ApplyStatusBusy,
            "the plan's apply changed while its status was read; ask again",
        )),
    }
}

/// The latest apply of the plan: the job that is waiting or running, or else the one
/// that ended last.
///
/// Each reading takes where the apply audit ends, and then where the write log ends,
/// and reads no further than either: every entry of the audit before its end has the
/// intent it names before the write log's end, as the audit is written after the write
/// log. The write log is read back to the plan's floor ([`WriteLogFloor`]). Only where
/// no job of the plan waits or runs is the audit read, back from the end the reading
/// took and as far as [`audit_back_to`] goes, so a poll of a running job reads no audit
/// and a poll reads what was written since the plan was made, not the whole of either
/// file.
async fn latest_job(
    state: &ApiState,
    plan_id: &PlanId,
    floor: Option<WriteLogFloor>,
) -> Result<Option<ApplyJobStatus>, ApiErrorBody> {
    let data_dir = &state.config.data_dir;
    let to_be_told = the_latest_job(
        || state.queue.plan_in_queue(plan_id),
        || {
            let dir = data_dir.clone();
            let floor = floor.clone();
            let read = move || the_records(&dir, floor.as_ref(), crate::tail_read::BLOCK, || ());
            #[cfg(all(test, feature = "test-util"))]
            let read = read_hook::wrap(data_dir, "the records", read);
            off_the_runtime("the records", read)
        },
        to_be_told,
    )
    .await
    .and_then(told_or_refused)?;
    match to_be_told {
        ToBeTold::Now(job) => Ok(job),
        ToBeTold::FromTheAudit { audit, logged } => {
            let plan_id = plan_id.clone();
            let read =
                move || told_from_the_audit(&plan_id, audit, &logged, crate::tail_read::BLOCK);
            #[cfg(all(test, feature = "test-util"))]
            let read = read_hook::wrap(data_dir, "the audit", read);
            off_the_runtime("the audit", read).await?
        }
    }
}

/// One reading of the two records of a plan's applies, as [`the_latest_job`] takes it:
/// the audit's end is taken, then `between` is run, then the write log is read back to
/// the plan's floor, and then `between` is run again. The audit is not read here:
/// [`to_be_told`] says whether it need be. It reads files, and runs on a blocking
/// thread ([`off_the_runtime`]).
///
/// `between` does nothing where the daemon reads. A test writes there, so that the
/// order of the two steps is held by this function itself.
fn the_records(
    data_dir: &std::path::Path,
    floor: Option<&WriteLogFloor>,
    block: usize,
    mut between: impl FnMut(),
) -> (
    Result<Snapshot, crate::apply_audit::ApplyAuditError>,
    Result<AppliesRead, ApiErrorBody>,
) {
    let audit = ApplyAudit::new(data_dir).snapshot();
    between();
    let logged = write_log_back_to(data_dir, floor, block);
    between();
    (audit, logged)
}

/// What a reading of one moment leaves to be done to tell the plan's latest apply.
#[derive(Debug)]
enum ToBeTold {
    /// Nothing: the job that waits or runs, told from the write log alone.
    Now(Option<ApplyJobStatus>),
    /// The audit is to be read, back from the end the reading took
    /// ([`told_from_the_audit`]): no job of the plan waits or runs.
    FromTheAudit {
        audit: Snapshot,
        logged: AppliesRead,
    },
}

/// What a reading tells: the job that waits or runs, from the write log alone, or else
/// that the audit is to be read. An audit whose end could not be taken refuses only
/// here, where it is needed, and is logged only then.
fn to_be_told(
    live: Option<LiveApply>,
    audit: Result<Snapshot, crate::apply_audit::ApplyAuditError>,
    logged: AppliesRead,
) -> Result<ToBeTold, ApiErrorBody> {
    Ok(match live {
        Some(live) => ToBeTold::Now(Some(not_ended(live, &logged.applies))),
        None => ToBeTold::FromTheAudit {
            audit: audit.map_err(audit_unread)?,
            logged,
        },
    })
}

/// The apply of the plan that ended last ([`ended_last`]), from the audit read back from
/// the end a reading took, as far as [`audit_back_to`] goes. It reads a file, and runs
/// on a blocking thread ([`off_the_runtime`]).
fn told_from_the_audit(
    plan_id: &PlanId,
    audit: Snapshot,
    logged: &AppliesRead,
    block: usize,
) -> Result<Option<ApplyJobStatus>, ApiErrorBody> {
    let audited = audit_back_to(audit, block, plan_id, logged).map_err(audit_unread)?;
    Ok(ended_last(plan_id, &audited, &logged.applies))
}

fn audit_unread(e: impl std::fmt::Display) -> ApiErrorBody {
    tracing::warn!(error = %e, "apply_status: the apply audit could not be read");
    refusal(
        kxprov_api::ApiErrorCode::Internal,
        "the apply audit could not be read",
    )
}

fn write_log_unread(e: impl std::fmt::Display) -> ApiErrorBody {
    tracing::warn!(error = %e, "apply_status: the write log could not be read");
    refusal(
        kxprov_api::ApiErrorCode::Internal,
        "the write log could not be read",
    )
}

/// The write log as it is now, and its applies from `floor` to its end: the second
/// thing a reading takes.
fn write_log_back_to(
    data_dir: &std::path::Path,
    floor: Option<&WriteLogFloor>,
    block: usize,
) -> Result<AppliesRead, ApiErrorBody> {
    let snapshot = WriteLog::new(data_dir)
        .snapshot()
        .map_err(write_log_unread)?;
    WriteLog::applies_from(floor, snapshot, block).map_err(write_log_unread)
}

/// The entries of the audit for `plan_id` that may be the latest, oldest first, read
/// back from the end its snapshot took and no further than needed. It relies on one order, held by
/// [`crate::worker`] and pinned by
/// `worker::apply_outcome_tests::in_audit_order_the_place_of_an_entry_never_goes_back`:
/// in the order of the audit file, the position in the write log of the entries that
/// have one never decreases. So, read backwards, the positions never increase, and the
/// reading stops at
///
/// - the first entry, of any plan, placed at an apply the write log read does not
///   hold, where that read stopped at the plan's floor: it stands below the floor, and
///   so does every entry before it; and
/// - the first entry of the plan placed below the best of the plan's entries read so
///   far: no entry before it can stand higher. Entries placed at that best are all
///   read, since their kind and their order in the file decide between them.
///
/// An entry placed nowhere (no apply id and no `after`) stands below every placed one,
/// and is read and passed to [`ended_last`] like the rest, which never takes it over a
/// placed one.
///
/// # Errors
///
/// As [`crate::apply_audit::AuditBackwards::previous`].
pub(crate) fn audit_back_to(
    audit: Snapshot,
    block: usize,
    plan_id: &PlanId,
    logged: &AppliesRead,
) -> Result<Vec<ApplyJobEnded>, crate::apply_audit::ApplyAuditError> {
    let position: std::collections::HashMap<&str, usize> = logged
        .applies
        .iter()
        .enumerate()
        .map(|(at, apply)| (apply.owner.apply_id.as_str(), at))
        .collect();
    let mut back = AuditBackwards::new(audit, block);
    let mut best: Option<usize> = None;
    let mut newest_first = Vec::new();
    while let Some(entry) = back.previous()? {
        let placed_at = entry.apply_id.as_deref().or(entry.after.as_deref());
        let at = placed_at.and_then(|id| position.get(id).copied());
        if logged.stopped_at_the_floor && placed_at.is_some() && at.is_none() {
            break;
        }
        if entry.plan_id != *plan_id {
            continue;
        }
        if let (Some(at), Some(best)) = (at, best) {
            if at < best {
                break;
            }
        }
        if let Some(at) = at {
            best = Some(best.map_or(at, |best| best.max(at)));
        }
        newest_first.push(entry);
    }
    newest_first.reverse();
    Ok(newest_first)
}

/// An apply job that waits or runs. Once it has logged its intent, the backup that
/// intent records is told with it.
///
/// `logged` holds the applies of every plan. The one of this job is the open apply
/// under its job id: what an earlier run of the daemon left open is closed before a
/// job is served, and while the daemon runs a job id is one job's.
fn not_ended(live: LiveApply, logged: &[LoggedApply]) -> ApplyJobStatus {
    let begun = logged
        .iter()
        .rev()
        .find(|apply| apply.owner.job_id == live.job_id && apply.end.is_none());
    ApplyJobStatus {
        b0_recorded: begun.and_then(b0_of),
        job_id: live.job_id,
        state: if live.running {
            ApplyJobState::Running
        } else {
            ApplyJobState::Queued
        },
        end: None,
        code: None,
    }
}

/// One thing that may be the latest apply of a plan.
#[derive(Clone, Copy)]
enum Ended<'a> {
    /// An end the apply audit holds for the plan.
    Audited(&'a ApplyJobEnded),
    /// An apply of the plan in the write log that no entry of the audit is for.
    OnlyLogged(&'a LoggedApply),
}

/// Where an [`Ended`] stands, to be compared: the greatest is the latest.
///
/// 1. Its position among the applies of the write log. `None`, which is before every
///    position, where it names no apply or names one the write log does not hold.
/// 2. Whether it is placed by `after` and not by an apply id of its own. Of two at one
///    position the apply is the earlier: an entry placed after an apply is one that
///    came after that apply's intent, however late the apply's own end was written.
/// 3. Its place in the audit file, which only tells apart two that are equal so far.
type Standing = (Option<usize>, bool, usize);

/// The apply of `plan_id` that ended last, or `None` where none is on record.
///
/// `audited` is what the apply audit holds for the plan, oldest first, and `logged` is
/// every apply in the write log, of every plan, oldest first. What may be the latest
/// is each audited end, and each apply of the plan in the write log that no audited
/// end is for: the audit is written after the write log and a write to it that fails
/// stops nothing, so an apply can be in the one and not in the other.
///
/// The two records share no order of their own, and apply ids are random. What orders
/// them is the write log: an apply stands where its intent is, and an end that has no
/// apply id (a job refused before its intent, or turned away before it ran) stands
/// after the apply its `after` names, which was the newest the write log held when it
/// was written. [`Standing`] says how they compare. An end with no apply id and no
/// `after`, or with one the write log does not hold, counts as older than every apply
/// in it. That is so for an entry written before `after` was recorded, for a write
/// log that held no apply or was moved aside, and for one that could not be read when
/// the entry was written; in each the status tells the apply.
///
/// No time is compared. `at_ms` in either record says when, for whoever reads the
/// file, and decides nothing here.
pub(crate) fn ended_last(
    plan_id: &PlanId,
    audited: &[ApplyJobEnded],
    logged: &[LoggedApply],
) -> Option<ApplyJobStatus> {
    let position_of = |apply_id: Option<&str>| {
        let apply_id = apply_id?;
        logged
            .iter()
            .position(|apply| apply.owner.apply_id == apply_id)
    };
    let in_the_audit = audited.iter().enumerate().map(|(nth, ended)| {
        let standing: Standing = match ended.apply_id.as_deref() {
            Some(its_own) => (position_of(Some(its_own)), false, nth),
            None => (position_of(ended.after.as_deref()), true, nth),
        };
        (standing, Ended::Audited(ended))
    });
    let only_in_the_write_log = logged
        .iter()
        .enumerate()
        .filter(|(_, apply)| apply.plan_id == plan_id.as_str())
        .filter(|(_, apply)| {
            !audited
                .iter()
                .any(|ended| ended.apply_id.as_deref() == Some(&apply.owner.apply_id))
        })
        .map(|(position, apply)| {
            let standing: Standing = (Some(position), false, 0);
            (standing, Ended::OnlyLogged(apply))
        });
    let (_, latest) = in_the_audit
        .chain(only_in_the_write_log)
        .max_by_key(|(standing, _)| *standing)?;
    Some(match latest {
        Ended::OnlyLogged(apply) => as_the_write_log_holds_it(apply),
        Ended::Audited(ended) => {
            let its_intent = ended
                .apply_id
                .as_deref()
                .and_then(|apply_id| logged.iter().find(|apply| apply.owner.apply_id == apply_id));
            ApplyJobStatus {
                job_id: ended.job_id.clone(),
                state: ApplyJobState::Ended,
                end: Some(ended.end),
                code: ended.code.clone(),
                b0_recorded: ended
                    .b0_recorded
                    .clone()
                    .or_else(|| its_intent.and_then(b0_of)),
            }
        }
    })
}

/// An apply the audit holds no end of, told from the write log alone. Its end is absent
/// until the daemon has put one there.
fn as_the_write_log_holds_it(apply: &LoggedApply) -> ApplyJobStatus {
    ApplyJobStatus {
        job_id: apply.owner.job_id.clone(),
        state: ApplyJobState::Ended,
        end: apply.end,
        code: apply.code.clone(),
        b0_recorded: b0_of(apply),
    }
}

/// The id of the backup the apply's intent records as B0.
fn b0_of(apply: &LoggedApply) -> Option<String> {
    apply.b0.as_ref().map(|b0| b0.backup_id.clone())
}

#[cfg(test)]
mod tests {
    use kxprov_api::{ApplyEnd, BackupLine, DiffHash};

    use super::*;
    use crate::write_log::{ApplyOwner, RestorePoint};

    fn the_plan() -> PlanId {
        PlanId::from_bytes([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ])
    }

    fn logged(job_id: &str, apply_id: &str, at_ms: u64, b0: Option<&str>) -> LoggedApply {
        LoggedApply {
            owner: ApplyOwner {
                apply_id: apply_id.to_owned(),
                job_id: job_id.to_owned(),
                profile: Profile::Prod,
                line: BackupLine::Simulator,
            },
            plan_id: the_plan().as_str().to_owned(),
            at_ms,
            b0: b0.map(|backup_id| RestorePoint {
                backup_id: backup_id.to_owned(),
                sha256: "5".repeat(64),
                tables_sha256: None,
                profile: Profile::Prod,
                line: BackupLine::Simulator,
            }),
            frames: Vec::new(),
            end: None,
            code: None,
        }
    }

    fn audited(job_id: &str, at_ms: u64, end: ApplyEnd, apply_id: Option<&str>) -> ApplyJobEnded {
        ApplyJobEnded {
            at_ms,
            job_id: job_id.to_owned(),
            plan_id: the_plan(),
            diff_hash: DiffHash("d".repeat(64)),
            profile: Profile::Prod,
            line: BackupLine::Simulator,
            end,
            code: None,
            apply_id: apply_id.map(str::to_owned),
            after: None,
            by: None,
            b0_recorded: None,
        }
    }

    /// The end of a job that was refused before its intent, written when the newest
    /// apply in the write log was `after`.
    fn refused(job_id: &str, at_ms: u64, after: Option<&str>) -> ApplyJobEnded {
        ApplyJobEnded {
            code: Some("locked".to_owned()),
            after: after.map(str::to_owned),
            ..audited(job_id, at_ms, ApplyEnd::NothingSent, None)
        }
    }

    fn of_another_plan(apply: LoggedApply) -> LoggedApply {
        LoggedApply {
            plan_id: PlanId::from_bytes([0xee; 16]).as_str().to_owned(),
            ..apply
        }
    }

    fn closed(apply: LoggedApply, end: ApplyEnd) -> LoggedApply {
        LoggedApply {
            end: Some(end),
            ..apply
        }
    }

    /// The job that is told as the latest, by its id. It is asked for three times: with
    /// the times the records have, with every time the same, and with the times turned
    /// round so that what was written last has the earliest. The answer has to be one.
    fn latest(audited: &[ApplyJobEnded], logged: &[LoggedApply]) -> Option<String> {
        let told = ended_last(&the_plan(), audited, logged);
        let at_one_time = |_: u64| 1_u64;
        let turned_round = |at_ms: u64| u64::MAX - at_ms;
        for clock in [&at_one_time as &dyn Fn(u64) -> u64, &turned_round] {
            let audited: Vec<ApplyJobEnded> = audited
                .iter()
                .map(|ended| ApplyJobEnded {
                    at_ms: clock(ended.at_ms),
                    ..ended.clone()
                })
                .collect();
            let logged: Vec<LoggedApply> = logged
                .iter()
                .map(|apply| LoggedApply {
                    at_ms: clock(apply.at_ms),
                    ..apply.clone()
                })
                .collect();
            assert_eq!(
                ended_last(&the_plan(), &audited, &logged),
                told,
                "the answer changed with the clock"
            );
        }
        told.map(|job| job.job_id)
    }

    fn live(job_id: &str, running: bool) -> LiveApply {
        LiveApply {
            job_id: job_id.to_owned(),
            running,
        }
    }

    #[test]
    fn the_write_gate_refuses_before_the_refusal_off_the_simulator() {
        for sim_only in [false, true] {
            assert_eq!(
                refused_by(Some(ProdWriteGate::Locked), sim_only),
                Some(GateRefusal::Locked)
            );
            assert_eq!(
                refused_by(Some(ProdWriteGate::LiveWrites), sim_only),
                Some(GateRefusal::LiveWritesNotApproved)
            );
            assert_eq!(
                refused_by(Some(ProdWriteGate::TransitionMismatch), sim_only),
                Some(GateRefusal::TransitionBlocked)
            );
        }
        assert_eq!(refused_by(None, true), Some(GateRefusal::SimOnly));
        assert_eq!(refused_by(None, false), None);
    }

    #[test]
    fn only_the_prod_profile_asks_for_an_approval_whatever_the_mode() {
        assert!(approval_required(Profile::Prod));
        assert!(!approval_required(Profile::Test));
        assert!(!approval_required(Profile::Sim));
        for profile in [Profile::Sim, Profile::Test, Profile::Prod] {
            for mode in [OperationalMode::Production, OperationalMode::Testing] {
                assert_eq!(
                    write_approval_required(profile, mode),
                    approval_required(profile),
                    "{profile:?} in {mode:?}: the status asks the rule without the mode, so \
                     the rule must not go by it"
                );
            }
        }
    }

    #[test]
    fn each_refusal_of_the_backup_gate_has_its_name_and_any_other_failure_names_nothing() {
        assert_eq!(
            why_no_backup(&BackupError::NoBackupForWrite),
            B0Refusal::NoBackup
        );
        assert_eq!(
            why_no_backup(&BackupError::NoSerialBackup),
            B0Refusal::NoSerialBackup
        );
        assert_eq!(
            why_no_backup(&BackupError::NoSimulatorBackup),
            B0Refusal::NoSimulatorBackup
        );
        assert_eq!(
            why_no_backup(&BackupError::NoProdProfileBackup),
            B0Refusal::NoProdProfileBackup
        );
        for unlisted in [
            BackupError::Io(std::io::Error::other("/a/path/of/the/host")),
            BackupError::Verify,
            BackupError::NoTablesListed,
            BackupError::NotAVerifiedBackup {
                id: "0011223344556677".into(),
            },
        ] {
            assert_eq!(why_no_backup(&unlisted), B0Refusal::NotListed, "{unlisted}");
        }
    }

    #[test]
    fn a_job_that_waits_is_queued_and_has_recorded_no_backup() {
        let earlier = LoggedApply {
            end: Some(ApplyEnd::NothingSent),
            ..logged("j7", "a1", 10, Some("b0-of-an-earlier-run"))
        };
        assert_eq!(
            not_ended(live("j7", false), &[earlier]),
            ApplyJobStatus {
                job_id: "j7".to_owned(),
                state: ApplyJobState::Queued,
                end: None,
                code: None,
                b0_recorded: None,
            },
            "an apply that ended under the same job id, in an earlier run of the daemon, \
             is not this job's"
        );
    }

    #[test]
    fn a_job_that_runs_tells_the_backup_its_intent_recorded() {
        let of_another_job = logged("j6", "a1", 10, Some("b0-of-j6"));
        let begun = logged("j7", "a2", 20, Some("b0-of-j7"));
        assert_eq!(
            not_ended(live("j7", true), &[of_another_job, begun]),
            ApplyJobStatus {
                job_id: "j7".to_owned(),
                state: ApplyJobState::Running,
                end: None,
                code: None,
                b0_recorded: Some("b0-of-j7".to_owned()),
            }
        );
        assert_eq!(
            not_ended(live("j7", true), &[]).state,
            ApplyJobState::Running,
            "it runs before it has logged its intent"
        );
    }

    #[test]
    fn with_no_apply_on_record_there_is_no_job() {
        assert_eq!(ended_last(&the_plan(), &[], &[]), None);
        let of_another = of_another_plan(logged("j1", "a1", 10, None));
        assert_eq!(
            ended_last(&the_plan(), &[], &[of_another]),
            None,
            "an apply of another plan is no apply of this one"
        );
    }

    #[test]
    fn a_job_refused_before_its_intent_is_told_from_the_audit_alone() {
        let refused = ApplyJobEnded {
            code: Some("backup".to_owned()),
            ..audited("j3", 50, ApplyEnd::NothingSent, None)
        };
        assert_eq!(
            ended_last(&the_plan(), &[refused], &[]),
            Some(ApplyJobStatus {
                job_id: "j3".to_owned(),
                state: ApplyJobState::Ended,
                end: Some(ApplyEnd::NothingSent),
                code: Some("backup".to_owned()),
                b0_recorded: None,
            })
        );
    }

    #[test]
    fn a_job_that_ended_tells_the_backup_of_its_own_intent_and_of_no_other() {
        let an_earlier_run = closed(
            logged("j1", "a1", 10, Some("b0-then")),
            ApplyEnd::RolledBack,
        );
        let its_own = closed(logged("j4", "a2", 40, Some("b0-now")), ApplyEnd::Applied);
        let both = [an_earlier_run.clone(), its_own];
        let ends = [
            audited("j1", 15, ApplyEnd::RolledBack, Some("a1")),
            audited("j4", 45, ApplyEnd::Applied, Some("a2")),
        ];
        assert_eq!(
            ended_last(&the_plan(), &ends, &both),
            Some(ApplyJobStatus {
                job_id: "j4".to_owned(),
                state: ApplyJobState::Ended,
                end: Some(ApplyEnd::Applied),
                code: None,
                b0_recorded: Some("b0-now".to_owned()),
            })
        );
        let then_one_refused = [
            audited("j1", 15, ApplyEnd::RolledBack, Some("a1")),
            refused("j5", 60, Some("a1")),
        ];
        assert_eq!(
            ended_last(&the_plan(), &then_one_refused, &[an_earlier_run]),
            Some(ApplyJobStatus {
                job_id: "j5".to_owned(),
                state: ApplyJobState::Ended,
                end: Some(ApplyEnd::NothingSent),
                code: Some("locked".to_owned()),
                b0_recorded: None,
            }),
            "a later job that was refused before its intent recorded no backup, whatever \
             an earlier apply of the plan recorded"
        );
    }

    #[test]
    fn an_apply_the_audit_has_no_end_of_is_told_from_the_write_log() {
        let cut_off = logged("j2", "a9", 70, Some("b0-of-the-cut-off"));
        assert_eq!(
            ended_last(&the_plan(), &[], std::slice::from_ref(&cut_off)),
            Some(ApplyJobStatus {
                job_id: "j2".to_owned(),
                state: ApplyJobState::Ended,
                end: None,
                code: None,
                b0_recorded: Some("b0-of-the-cut-off".to_owned()),
            }),
            "its job is gone and the daemon has not yet put an end in the write log"
        );

        let closed_since = LoggedApply {
            code: Some("cut_short".to_owned()),
            ..closed(cut_off, ApplyEnd::CutShort)
        };
        assert_eq!(
            ended_last(&the_plan(), &[], &[closed_since]),
            Some(ApplyJobStatus {
                job_id: "j2".to_owned(),
                state: ApplyJobState::Ended,
                end: Some(ApplyEnd::CutShort),
                code: Some("cut_short".to_owned()),
                b0_recorded: Some("b0-of-the-cut-off".to_owned()),
            })
        );
    }

    #[test]
    fn a_refusal_after_an_apply_the_audit_missed_is_the_latest() {
        let x = closed(logged("x", "ax", 40, None), ApplyEnd::Applied);
        let r = refused("r", 50, Some("ax"));
        assert_eq!(
            latest(std::slice::from_ref(&r), std::slice::from_ref(&x)).as_deref(),
            Some("r"),
            "X ended in the write log and its entry never reached the audit; R was \
             written when X was the newest apply, so it is after X"
        );

        let and_more = [
            r,
            refused("r2", 60, Some("ax")),
            refused("r3", 70, Some("ax")),
        ];
        assert_eq!(
            latest(&and_more, &[x]).as_deref(),
            Some("r3"),
            "of several refusals after one apply, the last in the file"
        );
    }

    /// The three places as they are at one moment.
    #[derive(Clone)]
    struct Moment {
        queue: PlanInQueue,
        audit: Result<Vec<ApplyJobEnded>, &'static str>,
        write_log: Result<Vec<LoggedApply>, &'static str>,
    }

    impl Moment {
        fn of(
            live: Option<LiveApply>,
            changes: u64,
            audit: &[&ApplyJobEnded],
            write_log: &[&LoggedApply],
        ) -> Self {
            Self {
                queue: PlanInQueue { live, changes },
                audit: Ok(audit.iter().copied().cloned().collect()),
                write_log: Ok(write_log.iter().copied().cloned().collect()),
            }
        }
    }

    /// The moments a test lets pass, in order. Each time one of the three places is
    /// asked, it answers with what it holds at the moment that has come, and the next
    /// moment comes. Past the last moment, each goes on answering what it held then.
    struct Moments {
        moments: Vec<Moment>,
        now: std::cell::Cell<usize>,
        asked: std::cell::RefCell<Vec<&'static str>>,
    }

    impl Moments {
        fn of(moments: Vec<Moment>) -> Self {
            Self {
                moments,
                now: std::cell::Cell::new(0),
                asked: std::cell::RefCell::new(Vec::new()),
            }
        }

        /// The same moment, however often it is asked.
        fn still(moment: Moment) -> Self {
            Self::of(vec![moment])
        }

        fn at(&self, who: &'static str) -> Option<&Moment> {
            let now = self.now.get();
            self.now.set(now + 1);
            self.asked.borrow_mut().push(who);
            self.moments.get(now).or(self.moments.last())
        }

        /// What is told, as the caller would have it: `Err(STILL_CHANGING)` where the
        /// plan would not hold still.
        async fn told(&self) -> Result<Option<ApplyJobStatus>, &'static str> {
            match self.latest().await? {
                Latest::Told(job) => Ok(job),
                Latest::StillChanging => Err(STILL_CHANGING),
            }
        }

        async fn latest(&self) -> Result<Latest, &'static str> {
            let nothing = PlanInQueue {
                live: None,
                changes: 0,
            };
            the_latest_job(
                || async {
                    self.at("queue")
                        .map_or(nothing.clone(), |m| m.queue.clone())
                },
                || async {
                    let audited = self.at("audit").map_or(Ok(Vec::new()), |m| m.audit.clone());
                    let logged = self
                        .at("write log")
                        .map_or(Ok(Vec::new()), |m| m.write_log.clone());
                    Ok((audited, logged))
                },
                |live, audited, logged: Vec<LoggedApply>| {
                    told_from_whole_records(&the_plan(), live, audited, &logged)
                },
            )
            .await
        }

        fn asked(&self) -> Vec<&'static str> {
            self.asked.borrow().clone()
        }
    }

    /// W ended long ago and is in both records. X is the job the tests let come and go:
    /// its intent, and its end in the audit.
    fn w_and_x() -> (LoggedApply, ApplyJobEnded, LoggedApply, ApplyJobEnded) {
        (
            closed(logged("w", "aw", 10, None), ApplyEnd::Applied),
            audited("w", 15, ApplyEnd::Applied, Some("aw")),
            logged("x", "ax", 40, Some("backup-x")),
            audited("x", 45, ApplyEnd::Applied, Some("ax")),
        )
    }

    /// What a reading tells from whole records: the job that waits or runs, from the write
    /// log alone, or else the apply that ended last ([`ended_last`]), for which the audit
    /// must have been read.
    fn told_from_whole_records<E>(
        plan_id: &PlanId,
        live: Option<LiveApply>,
        audited: Result<Vec<ApplyJobEnded>, E>,
        logged: &[LoggedApply],
    ) -> Result<Option<ApplyJobStatus>, E> {
        Ok(match live {
            Some(live) => Some(not_ended(live, logged)),
            None => ended_last(plan_id, &audited?, logged),
        })
    }

    const ONE_READING: [&str; 4] = ["queue", "audit", "write log", "queue"];

    const STILL_CHANGING: &str = "the plan would not hold still";

    fn readings(count: usize) -> Vec<&'static str> {
        ONE_READING.repeat(count)
    }

    #[tokio::test]
    async fn with_nothing_changing_the_records_are_read_once_and_told() -> Result<(), String> {
        let (w, w_ended, x, x_ended) = w_and_x();
        let x = closed(x, ApplyEnd::Applied);
        let quiet = Moments::still(Moment::of(None, 6, &[&w_ended, &x_ended], &[&w, &x]));
        let told = quiet.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Ended, Some(ApplyEnd::Applied))
        );
        assert_eq!(quiet.asked(), readings(1));

        let none = Moments::still(Moment::of(None, 0, &[], &[]));
        assert_eq!(none.told().await?, None);
        assert_eq!(none.asked(), readings(1));
        Ok(())
    }

    #[tokio::test]
    async fn a_job_that_waited_when_the_queue_was_first_asked_and_was_gone_when_it_was_asked_again_is_told(
    ) -> Result<(), String> {
        let (w, w_ended, _, _) = w_and_x();
        let x_turned_away = refused("x", 45, Some("aw"));
        let waiting = Moment::of(Some(live("x", false)), 1, &[&w_ended], &[&w]);
        let gone = Moment::of(None, 2, &[&w_ended, &x_turned_away], &[&w]);
        let moments = Moments::of(vec![waiting.clone(), waiting.clone(), waiting, gone]);
        let told = moments.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Ended, Some(ApplyEnd::NothingSent)),
            "X waited while the records were read, so they hold nothing of it, and it was \
             turned away before the queue was asked again. The count moved, so the records \
             are read again. Told from the first reading, the latest would be W."
        );
        assert_eq!(moments.asked(), readings(2));
        Ok(())
    }

    #[tokio::test]
    async fn a_job_whose_whole_life_passed_while_the_records_were_read_is_told(
    ) -> Result<(), String> {
        let (w, w_ended, x, x_ended) = w_and_x();
        let before_x = Moment::of(None, 4, &[&w_ended], &[&w]);
        let after_x = Moment::of(
            None,
            7,
            &[&w_ended, &x_ended],
            &[&w, &closed(x, ApplyEnd::Applied)],
        );
        let moments = Moments::of(vec![before_x.clone(), before_x.clone(), before_x, after_x]);
        let told = moments.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Ended, Some(ApplyEnd::Applied)),
            "the queue held no job of the plan both times it was asked, and still a job \
             came and went between: only the count says so"
        );
        assert_eq!(moments.asked(), readings(2));
        Ok(())
    }

    #[tokio::test]
    async fn a_job_that_came_while_the_records_were_read_is_told_as_it_stands_at_the_next_reading(
    ) -> Result<(), String> {
        let (w, w_ended, x, _) = w_and_x();
        let before_x = Moment::of(None, 4, &[&w_ended], &[&w]);
        let x_runs = Moment::of(Some(live("x", true)), 6, &[&w_ended], &[&w, &x]);
        let moments = Moments::of(vec![before_x.clone(), before_x.clone(), before_x, x_runs]);
        let told = moments.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Running, None)
        );
        assert!(
            told.b0_recorded.is_some(),
            "with the backup its intent recorded, from the write log read while it ran"
        );
        assert_eq!(moments.asked(), readings(2));
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_was_cut_off_and_is_not_yet_closed_is_told_as_ended_with_no_end(
    ) -> Result<(), String> {
        let (w, w_ended, x, _) = w_and_x();
        let cut_off = Moments::still(Moment::of(None, 0, &[&w_ended], &[&w, &x]));
        let told = cut_off.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Ended, None)
        );
        assert_eq!(
            cut_off.asked(),
            readings(1),
            "nothing changed in the queue, so the records are whole as they are"
        );
        Ok(())
    }

    #[tokio::test]
    async fn within_a_reading_the_audit_is_read_before_the_write_log() -> Result<(), String> {
        let (w, w_ended, x, x_ended) = w_and_x();
        let x = closed(x, ApplyEnd::Applied);
        let before_x = Moment::of(None, 4, &[&w_ended], &[&w]);
        let after_x = Moment::of(None, 4, &[&w_ended, &x_ended], &[&w, &x]);
        let moments = Moments::of(vec![before_x.clone(), before_x, after_x]);
        let told = moments.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Ended, Some(ApplyEnd::Applied)),
            "the records gained X between the two reads and the queue counted nothing, \
             as when what an earlier run left open is closed. X is in the write log that \
             was read and not in the audit read before it, so it is told from the write \
             log. Read the other way round, the audit would name an apply the write log \
             read before it does not hold, and W would be told."
        );
        assert_eq!(moments.asked(), readings(1));
        Ok(())
    }

    #[tokio::test]
    async fn where_the_plan_changes_at_every_one_of_three_readings_nothing_is_told(
    ) -> Result<(), String> {
        let (w, w_ended, x, x_ended) = w_and_x();
        let y = logged("y", "ay", 60, None);
        let at = |changes: u64| Moment::of(None, changes, &[&w_ended], &[&w]);
        let mut moments = Vec::new();
        for reading in 0..2 {
            moments.extend([at(reading), at(reading), at(reading), at(reading + 1)]);
        }
        let y_waits = Moment::of(
            Some(live("y", false)),
            9,
            &[&w_ended, &x_ended],
            &[&w, &closed(x.clone(), ApplyEnd::Applied)],
        );
        moments.extend([at(2), at(2), at(2), y_waits]);
        let with_a_job_at_the_end = Moments::of(moments.clone());
        assert_eq!(
            with_a_job_at_the_end.latest().await,
            Ok(Latest::StillChanging),
            "the count moved at each of three readings. The queue held a job when it was \
             last asked, and the records were read before that job came"
        );
        assert_eq!(with_a_job_at_the_end.asked(), readings(3));

        let x_ended_at_the_end = Moment::of(
            None,
            9,
            &[&w_ended, &x_ended],
            &[&w, &closed(x, ApplyEnd::Applied), &y],
        );
        if let Some(last) = moments.last_mut() {
            *last = x_ended_at_the_end;
        }
        let with_none_at_the_end = Moments::of(moments);
        assert_eq!(
            with_none_at_the_end.latest().await,
            Ok(Latest::StillChanging),
            "the queue held no job when it was last asked, and the records were read \
             before X ended. To tell W from them would be to tell what was so at no time"
        );
        assert_eq!(with_none_at_the_end.asked(), readings(3));
        Ok(())
    }

    #[tokio::test]
    async fn a_plan_that_holds_still_at_the_third_reading_is_told() -> Result<(), String> {
        let (w, w_ended, x, x_ended) = w_and_x();
        let at = |changes: u64| Moment::of(None, changes, &[&w_ended], &[&w]);
        let mut moments = Vec::new();
        for reading in 0..2 {
            moments.extend([at(reading), at(reading), at(reading), at(reading + 1)]);
        }
        moments.push(Moment::of(
            None,
            2,
            &[&w_ended, &x_ended],
            &[&w, &closed(x, ApplyEnd::Applied)],
        ));
        let settles_at_the_third = Moments::of(moments);
        let told = settles_at_the_third
            .told()
            .await?
            .ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Ended, Some(ApplyEnd::Applied)),
            "the count moved at the first two readings and held at the third, which is told"
        );
        assert_eq!(settles_at_the_third.asked(), readings(3));
        Ok(())
    }

    #[test]
    fn a_plan_that_would_not_hold_still_is_refused_with_a_code_of_its_own() {
        let (_, w_ended, _, _) = w_and_x();
        assert_eq!(
            told_or_refused(Latest::Told(None::<ApplyJobStatus>)),
            Ok(None)
        );
        let w = ended_last(&the_plan(), &[w_ended], &[]);
        assert!(w.is_some());
        assert_eq!(told_or_refused(Latest::Told(w.clone())), Ok(w));

        let refused = told_or_refused(Latest::<Option<ApplyJobStatus>>::StillChanging);
        assert_eq!(
            refused
                .as_ref()
                .err()
                .map(|e| (e.code.as_str(), e.message.as_str())),
            Some((
                "apply_status_busy",
                "the plan's apply changed while its status was read; ask again"
            ))
        );
        assert_eq!(
            kxprov_api::ApiErrorCode::ApplyStatusBusy.as_str(),
            "apply_status_busy"
        );
    }

    #[tokio::test]
    async fn an_audit_that_does_not_read_refuses_only_where_no_job_waits_or_runs() {
        let (w, _, x, _) = w_and_x();
        let no_audit = "the audit does not read";
        let unread = |live: Option<LiveApply>| Moment {
            queue: PlanInQueue { live, changes: 3 },
            audit: Err(no_audit),
            write_log: Ok(vec![w.clone(), x.clone()]),
        };
        let with_a_job = Moments::still(unread(Some(live("x", false))));
        assert_eq!(
            with_a_job
                .told()
                .await
                .map(|told| told.map(|job| (job.job_id, job.state))),
            Ok(Some(("x".to_owned(), ApplyJobState::Queued))),
            "a job that waits is told without the audit"
        );
        assert_eq!(with_a_job.asked(), readings(1));

        let with_no_job = Moments::still(unread(None));
        assert_eq!(with_no_job.told().await, Err(no_audit));
        assert_eq!(with_no_job.asked(), readings(1));

        let no_write_log = Moments::still(Moment {
            queue: PlanInQueue {
                live: Some(live("x", true)),
                changes: 3,
            },
            audit: Ok(Vec::new()),
            write_log: Err("the write log does not read"),
        });
        assert_eq!(
            no_write_log.told().await,
            Err("the write log does not read"),
            "a write log that does not read refuses, whatever the queue holds"
        );
        assert_eq!(no_write_log.asked(), ["queue", "audit", "write log"]);
    }

    #[test]
    fn an_apply_the_audit_missed_is_the_latest_after_a_refusal_that_came_before_it() {
        let w = closed(logged("w", "aw", 10, None), ApplyEnd::Applied);
        let x = closed(logged("x", "ax", 40, None), ApplyEnd::Applied);
        let both = [w, x];
        let w_ended = audited("w", 15, ApplyEnd::Applied, Some("aw"));

        let after_w = [w_ended.clone(), refused("r", 20, Some("aw"))];
        assert_eq!(latest(&after_w, &both).as_deref(), Some("x"));

        let with_no_place = [w_ended.clone(), refused("r", 20, None)];
        assert_eq!(
            latest(&with_no_place, &both).as_deref(),
            Some("x"),
            "an entry written before places were recorded is older than every apply"
        );

        let after_one_that_is_gone = [w_ended, refused("r", 20, Some("not-in-the-log"))];
        assert_eq!(
            latest(&after_one_that_is_gone, &both).as_deref(),
            Some("x"),
            "an entry placed after an apply the write log does not hold is older too"
        );
    }

    #[test]
    fn of_an_apply_and_a_refusal_that_are_both_audited_the_later_is_the_latest() {
        let w = closed(logged("w", "aw", 10, None), ApplyEnd::Applied);
        let x = closed(logged("x", "ax", 40, None), ApplyEnd::Applied);
        let both = [w, x];

        let x_then_r = [
            audited("x", 45, ApplyEnd::Applied, Some("ax")),
            refused("r", 50, Some("ax")),
        ];
        assert_eq!(latest(&x_then_r, &both).as_deref(), Some("r"));

        let r_then_x = [
            refused("r", 20, Some("aw")),
            audited("x", 45, ApplyEnd::Applied, Some("ax")),
        ];
        assert_eq!(latest(&r_then_x, &both).as_deref(), Some("x"));

        let in_the_file_the_other_way_round = [
            audited("x", 45, ApplyEnd::Applied, Some("ax")),
            refused("r", 20, Some("aw")),
        ];
        assert_eq!(
            latest(&in_the_file_the_other_way_round, &both).as_deref(),
            Some("x"),
            "the place in the write log decides before the place in the audit does"
        );
    }

    #[test]
    fn a_refusal_after_a_cut_off_apply_is_the_latest_though_that_apply_was_closed_after_it() {
        let z = closed(logged("z", "az", 40, None), ApplyEnd::CutShort);
        let in_the_order_they_were_written = [
            refused("r", 50, Some("az")),
            audited("z", 60, ApplyEnd::CutShort, Some("az")),
        ];
        assert_eq!(
            latest(&in_the_order_they_were_written, &[z]).as_deref(),
            Some("r"),
            "Z's intent is older than R, and only the entry of its end is later in the file"
        );
    }

    #[test]
    fn of_two_ends_of_one_apply_the_later_in_the_file_is_told() {
        let z = closed(logged("z", "az", 40, Some("b0")), ApplyEnd::CutShort);
        let its_job_and_then_the_daemon = [
            audited("z", 45, ApplyEnd::Applied, Some("az")),
            audited("z", 60, ApplyEnd::CutShort, Some("az")),
        ];
        assert_eq!(
            ended_last(&the_plan(), &its_job_and_then_the_daemon, &[z]),
            Some(ApplyJobStatus {
                job_id: "z".to_owned(),
                state: ApplyJobState::Ended,
                end: Some(ApplyEnd::CutShort),
                code: None,
                b0_recorded: Some("b0".to_owned()),
            })
        );
    }

    #[test]
    fn an_apply_the_audit_holds_an_end_of_is_told_from_the_audit_and_not_the_write_log() {
        let not_closed_there = logged("x", "ax", 40, Some("b0"));
        let its_end = ApplyJobEnded {
            code: Some("write_log".to_owned()),
            ..audited("x", 45, ApplyEnd::Applied, Some("ax"))
        };
        assert_eq!(
            ended_last(&the_plan(), &[its_end], &[not_closed_there]),
            Some(ApplyJobStatus {
                job_id: "x".to_owned(),
                state: ApplyJobState::Ended,
                end: Some(ApplyEnd::Applied),
                code: Some("write_log".to_owned()),
                b0_recorded: Some("b0".to_owned()),
            }),
            "its job wrote and could not log its end: the audit says how it ended, and \
             the write log, which has no end for it yet, is asked only for the backup"
        );
    }

    #[test]
    fn an_apply_of_another_plan_places_an_entry_and_is_never_told_for_this_plan() {
        let x = closed(logged("x", "ax", 40, None), ApplyEnd::Applied);
        let y = of_another_plan(closed(logged("y", "ay", 50, None), ApplyEnd::Applied));
        let x_and_then_another_plans = [x, y];

        let after_the_other_plans = [
            refused("r", 20, Some("ay")),
            audited("x", 45, ApplyEnd::Applied, Some("ax")),
        ];
        assert_eq!(
            latest(&after_the_other_plans, &x_and_then_another_plans).as_deref(),
            Some("r"),
            "R was written when another plan's apply was the newest, which is after X"
        );

        let x_ended = [audited("x", 45, ApplyEnd::Applied, Some("ax"))];
        assert_eq!(
            latest(&x_ended, &x_and_then_another_plans).as_deref(),
            Some("x"),
            "the other plan's apply has no end in this plan's audit and is not this plan's"
        );
    }
}

/// The bounded reading of a plan's status against the whole one, on histories played
/// as the worker writes them.
#[cfg(test)]
mod bounded_tests {
    use std::io::Write;
    use std::path::Path;

    use kxprov_api::{ApplyEnd, BackupLine, DiffHash, PlanId, Profile};
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    use super::{audit_back_to, ended_last, write_log_back_to};
    use crate::apply_audit::{ApplyAudit, ApplyAuditError, ApplyJobEnded, APPLY_AUDIT_FILE};
    use crate::queue::LiveApply;
    use crate::tail_read::Snapshot;
    use crate::write_log::{
        ApplyOwner, RestorePoint, WriteEvent, WriteLog, WriteLogEntry, WriteLogFloor,
        WRITE_LOG_FILE,
    };

    /// The apply audit as it is now, opened with its end, as a reading takes it first.
    fn audit_snapshot(dir: &Path) -> Result<Snapshot, ApplyAuditError> {
        ApplyAudit::new(dir).snapshot()
    }

    /// What a reading tells from the audit's snapshot and the write log read back to
    /// the floor, by the two steps the daemon takes ([`super::to_be_told`], then
    /// [`super::told_from_the_audit`] where no job is live).
    fn told_from_tails(
        plan_id: &PlanId,
        live: Option<LiveApply>,
        audit: Result<Snapshot, ApplyAuditError>,
        logged: &crate::write_log::AppliesRead,
        block: usize,
    ) -> Result<Option<kxprov_api::ApplyJobStatus>, kxprov_api::ApiErrorBody> {
        match super::to_be_told(live, audit, logged.clone())? {
            super::ToBeTold::Now(job) => Ok(job),
            super::ToBeTold::FromTheAudit { audit, logged } => {
                super::told_from_the_audit(plan_id, audit, &logged, block)
            }
        }
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The records of one data directory as a test writes them: each line as the
    /// daemon would append it.
    struct Records<'a> {
        dir: &'a Path,
        newest_apply: Option<String>,
        next: u64,
    }

    impl<'a> Records<'a> {
        fn new(dir: &'a Path) -> Self {
            Self {
                dir,
                newest_apply: None,
                next: 0,
            }
        }

        fn line(&self, file: &str, line: &str) -> std::io::Result<()> {
            let mut out = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.join(file))?;
            out.write_all(line.as_bytes())?;
            out.write_all(b"\n")
        }

        fn logged(&self, entry: &WriteLogEntry) -> TestResult {
            Ok(self.line(WRITE_LOG_FILE, &serde_json::to_string(entry)?)?)
        }

        fn audited(&self, entry: &ApplyJobEnded) -> TestResult {
            Ok(self.line(APPLY_AUDIT_FILE, &serde_json::to_string(entry)?)?)
        }

        fn id(&mut self, kind: &str) -> String {
            self.next += 1;
            format!("{kind}{:04}", self.next)
        }

        fn floor(&self) -> WriteLogFloor {
            WriteLogFloor {
                newest_apply_id: self.newest_apply.clone(),
            }
        }

        fn owner(apply_id: &str, job_id: &str) -> ApplyOwner {
            ApplyOwner {
                apply_id: apply_id.to_owned(),
                job_id: job_id.to_owned(),
                profile: Profile::Prod,
                line: BackupLine::Simulator,
            }
        }

        /// Logs the intent of a new apply of `plan`, and gives its apply id.
        fn intent(
            &mut self,
            plan: &PlanId,
            job_id: &str,
            at_ms: u64,
            b0: Option<&str>,
        ) -> Result<String, Box<dyn std::error::Error>> {
            let apply_id = self.id("a");
            self.logged(&WriteLogEntry {
                at_ms,
                owner: Self::owner(&apply_id, job_id),
                event: WriteEvent::ApplyIntent {
                    plan_id: plan.as_str().to_owned(),
                    diff_hash: "d".repeat(64),
                    b0: b0.map(|backup_id| RestorePoint {
                        backup_id: backup_id.to_owned(),
                        sha256: "5".repeat(64),
                        tables_sha256: None,
                        profile: Profile::Prod,
                        line: BackupLine::Simulator,
                    }),
                    by: None,
                    approved_by: None,
                },
            })?;
            self.newest_apply = Some(apply_id.clone());
            Ok(apply_id)
        }

        fn outcome(&self, apply_id: &str, job_id: &str, at_ms: u64, end: ApplyEnd) -> TestResult {
            self.logged(&WriteLogEntry {
                at_ms,
                owner: Self::owner(apply_id, job_id),
                event: WriteEvent::ApplyOutcome { end, code: None },
            })
        }

        /// A line of the write log that is no apply's.
        fn other_line(&mut self, at_ms: u64) -> TestResult {
            let id = self.id("r");
            self.logged(&WriteLogEntry {
                at_ms,
                owner: Self::owner(&id, "restore"),
                event: WriteEvent::B1Digest {
                    b0_id: "b0".into(),
                    b1_id: "b1".into(),
                    b0_sha256: "0".repeat(64),
                    b1_sha256: "1".repeat(64),
                    b0_tables_sha256: None,
                    b1_tables_sha256: None,
                    equal: true,
                },
            })
        }

        /// The write log is moved aside: a new one starts empty.
        fn moved_aside(&mut self) -> TestResult {
            let path = self.dir.join(WRITE_LOG_FILE);
            if path.exists() {
                let aside = self.id("aside");
                std::fs::rename(&path, self.dir.join(aside))?;
            }
            self.newest_apply = None;
            Ok(())
        }
    }

    fn entry(
        plan: &PlanId,
        job_id: &str,
        at_ms: u64,
        end: ApplyEnd,
        apply_id: Option<&str>,
        after: Option<&str>,
        b0: Option<&str>,
    ) -> ApplyJobEnded {
        ApplyJobEnded {
            at_ms,
            job_id: job_id.to_owned(),
            plan_id: plan.clone(),
            diff_hash: DiffHash("d".repeat(64)),
            profile: Profile::Prod,
            line: BackupLine::Simulator,
            end,
            code: (end != ApplyEnd::Applied).then(|| "x".to_owned()),
            apply_id: apply_id.map(str::to_owned),
            after: after.map(str::to_owned),
            by: None,
            b0_recorded: b0.map(str::to_owned),
        }
    }

    /// What the status tells of `plan` read whole, as before the floor.
    fn told_whole(
        dir: &Path,
        plan: &PlanId,
    ) -> Result<Option<kxprov_api::ApplyJobStatus>, Box<dyn std::error::Error>> {
        Ok(ended_last(
            plan,
            &ApplyAudit::new(dir).of_plan(plan)?,
            &WriteLog::new(dir).logged_applies()?,
        ))
    }

    /// What the status tells of `plan` read back to its floor, `block` bytes at a time.
    fn told_bounded(
        dir: &Path,
        plan: &PlanId,
        floor: Option<&WriteLogFloor>,
        block: usize,
    ) -> Result<Option<kxprov_api::ApplyJobStatus>, String> {
        let audit = audit_snapshot(dir);
        let logged = write_log_back_to(dir, floor, block).map_err(|e| e.message)?;
        told_from_tails(plan, None, audit, &logged, block).map_err(|e| e.message)
    }

    const ENDS: [ApplyEnd; 4] = [
        ApplyEnd::Applied,
        ApplyEnd::NothingSent,
        ApplyEnd::RolledBack,
        ApplyEnd::MayHaveSent,
    ];

    /// One history of `events` steps from `seed`, checked after every step: for every
    /// plan made so far, the bounded reading tells what the whole one tells.
    fn a_history_agrees(seed: u64, events: usize) -> TestResult {
        let mut rng = StdRng::seed_from_u64(seed);
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let mut plans: Vec<(PlanId, Option<WriteLogFloor>)> = Vec::new();
        let mut cut_off: Vec<(String, String, PlanId)> = Vec::new();
        let at = |rng: &mut StdRng| rng.gen_range(1..1_000_000_u64);
        for step in 0..events {
            let roll = rng.gen_range(0..100);
            if plans.is_empty() || roll < 12 {
                let plan =
                    PlanId::from_bytes([u8::try_from(plans.len() % 250)?.wrapping_add(1); 16]);
                let floor = (rng.gen_range(0..10) > 0).then(|| records.floor());
                if floor.is_none() && rng.gen_bool(0.5) {
                    records.audited(&entry(
                        &plan,
                        "legacy",
                        at(&mut rng),
                        ApplyEnd::NothingSent,
                        None,
                        None,
                        None,
                    ))?;
                }
                plans.push((plan, floor));
            } else if roll < 55 {
                let plan = plans[rng.gen_range(0..plans.len())].0.clone();
                for (apply_id, job_id, its_plan) in std::mem::take(&mut cut_off) {
                    let end = if rng.gen_bool(0.5) {
                        ApplyEnd::CutShort
                    } else {
                        ApplyEnd::Unterminated
                    };
                    records.outcome(&apply_id, &job_id, at(&mut rng), end)?;
                    if rng.gen_range(0..10) > 0 {
                        records.audited(&entry(
                            &its_plan,
                            &job_id,
                            at(&mut rng),
                            end,
                            Some(&apply_id),
                            None,
                            None,
                        ))?;
                    }
                }
                let job_id = records.id("j");
                let b0 = rng.gen_bool(0.7).then(|| records.id("b"));
                let apply_id = records.intent(&plan, &job_id, at(&mut rng), b0.as_deref())?;
                match rng.gen_range(0..10) {
                    0 => cut_off.push((apply_id, job_id, plan)),
                    1 => {
                        let end = ENDS[rng.gen_range(0..ENDS.len())];
                        records.outcome(&apply_id, &job_id, at(&mut rng), end)?;
                    }
                    _ => {
                        let end = ENDS[rng.gen_range(0..ENDS.len())];
                        records.outcome(&apply_id, &job_id, at(&mut rng), end)?;
                        let recorded = if rng.gen_bool(0.5) {
                            b0.as_deref()
                        } else {
                            None
                        };
                        records.audited(&entry(
                            &plan,
                            &job_id,
                            at(&mut rng),
                            end,
                            Some(&apply_id),
                            None,
                            recorded,
                        ))?;
                    }
                }
            } else if roll < 80 {
                let plan = plans[rng.gen_range(0..plans.len())].0.clone();
                let job_id = records.id("j");
                let after = if rng.gen_range(0..10) > 0 {
                    records.newest_apply.clone()
                } else {
                    None
                };
                records.audited(&entry(
                    &plan,
                    &job_id,
                    at(&mut rng),
                    ApplyEnd::NothingSent,
                    None,
                    after.as_deref(),
                    None,
                ))?;
            } else if roll < 97 {
                records.other_line(at(&mut rng))?;
            } else {
                records.moved_aside()?;
                cut_off.clear();
            }
            for (plan, floor) in &plans {
                let whole = told_whole(dir.path(), plan)?;
                let block = rng.gen_range(1..200);
                let bounded = told_bounded(dir.path(), plan, floor.as_ref(), block)?;
                assert_eq!(
                    bounded, whole,
                    "seed {seed}, step {step}, plan {plan:?}, floor {floor:?}, block {block}"
                );
            }
        }
        Ok(())
    }

    /// The bounded reading tells what the whole one tells, on histories with applies
    /// the audit missed, entries with no place, a write log moved aside, other plans
    /// interleaved, and times in no order. The seeds are fixed, and a failure names its
    /// seed.
    #[test]
    fn the_bounded_reading_tells_what_the_whole_one_tells() -> TestResult {
        for seed in 0..60 {
            a_history_agrees(seed, 60)?;
        }
        Ok(())
    }

    /// A plan the tests apply: its floor is where the write log stood when it was made.
    fn the_plan() -> PlanId {
        PlanId::from_bytes([0x5a; 16])
    }

    fn of_another_plan() -> PlanId {
        PlanId::from_bytes([0xee; 16])
    }

    /// An apply of `plan` that ended as `end`, in both records. Gives its job id.
    fn applied(
        records: &mut Records<'_>,
        plan: &PlanId,
        end: ApplyEnd,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let job_id = records.id("j");
        let apply_id = records.intent(plan, &job_id, 10, None)?;
        records.outcome(&apply_id, &job_id, 11, end)?;
        records.audited(&entry(plan, &job_id, 12, end, Some(&apply_id), None, None))?;
        Ok(job_id)
    }

    /// A line no reader can take as an entry, and not one cut short.
    const NOT_AN_ENTRY: &str = r#"{"at_ms":"not a time"}"#;

    #[test]
    fn a_plan_s_status_reads_neither_record_before_its_floor() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        records.line(WRITE_LOG_FILE, NOT_AN_ENTRY)?;
        records.line(APPLY_AUDIT_FILE, NOT_AN_ENTRY)?;
        applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
        applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
        let floor = records.floor();
        assert!(
            told_whole(dir.path(), &the_plan()).is_err(),
            "read whole, the records do not read"
        );

        for block in [1, 7, crate::tail_read::BLOCK] {
            assert_eq!(
                told_bounded(dir.path(), &the_plan(), Some(&floor), block)?,
                None,
                "a fresh plan is told, block {block}"
            );
        }
        let its_job = applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
        let told = told_bounded(dir.path(), &the_plan(), Some(&floor), 5)?
            .ok_or("its apply is not told")?;
        assert_eq!((told.job_id, told.end), (its_job, Some(ApplyEnd::Applied)));
        assert!(
            told_bounded(dir.path(), &the_plan(), None, 5).is_err(),
            "with no floor the records are read whole, and do not read"
        );
        Ok(())
    }

    /// The order of the two steps of a reading is held by [`super::the_records`]
    /// itself: an apply of another plan, logged and audited between them, is in the
    /// write log read and not in the audit's snapshot. Were the write log read first,
    /// that apply's audit entry would be read with no intent for it, below the floor,
    /// and the audit read would stop there, before the plan's own entry and the B0
    /// only it records.
    #[test]
    fn an_apply_logged_between_the_two_ends_a_reading_takes_changes_nothing() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
        applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
        let floor = records.floor();
        let job = records.id("j");
        let apply = records.intent(&the_plan(), &job, 10, None)?;
        records.outcome(&apply, &job, 11, ApplyEnd::Applied)?;
        records.audited(&entry(
            &the_plan(),
            &job,
            12,
            ApplyEnd::Applied,
            Some(&apply),
            None,
            Some("b-the-audit-recorded"),
        ))?;
        let before = told_bounded(dir.path(), &the_plan(), Some(&floor), 9)?;
        assert_eq!(
            before.as_ref().and_then(|told| told.b0_recorded.as_deref()),
            Some("b-the-audit-recorded"),
            "the B0 is told from the audit alone, so the audit entry must be read"
        );

        let mut interleaved: Option<Result<String, String>> = None;
        let (audit, logged) = super::the_records(dir.path(), Some(&floor), 9, || {
            interleaved = Some(
                applied(&mut records, &of_another_plan(), ApplyEnd::Applied)
                    .map_err(|e| e.to_string()),
            );
        });
        let logged = logged.map_err(|e| e.message)?;
        assert!(
            logged.stopped_at_the_floor,
            "the write log read stops at the floor, above an apply of the other plan"
        );
        let told = told_from_tails(&the_plan(), None, audit, &logged, 9).map_err(|e| e.message)?;
        assert_eq!(
            told, before,
            "the reading takes the audit's end before it reads the write log, so the other \
             plan's apply is in the write log read and not in the audit read"
        );
        let job_of_the_other = interleaved.ok_or("no apply was logged between the two ends")??;
        let the_other_is_logged = WriteLog::new(dir.path())
            .logged_applies()?
            .iter()
            .any(|apply| apply.owner.job_id == job_of_the_other);
        assert!(
            the_other_is_logged,
            "the apply between the ends is in the write log"
        );
        Ok(())
    }

    /// An apply of another plan, logged and audited once after each of the two steps of
    /// a reading, is not in what the reading tells: the audit's end is taken before the
    /// write log is read, and the audit's end is not taken after it.
    #[test]
    fn an_apply_logged_after_either_step_of_a_reading_takes_changes_nothing() -> TestResult {
        for after_step in [1_usize, 2] {
            let dir = tempfile::tempdir()?;
            let mut records = Records::new(dir.path());
            applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
            applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
            let floor = records.floor();
            let job = records.id("j");
            let apply = records.intent(&the_plan(), &job, 10, None)?;
            records.outcome(&apply, &job, 11, ApplyEnd::Applied)?;
            records.audited(&entry(
                &the_plan(),
                &job,
                12,
                ApplyEnd::Applied,
                Some(&apply),
                None,
                Some("b-the-audit-recorded"),
            ))?;
            let before = told_bounded(dir.path(), &the_plan(), Some(&floor), 9)?;
            assert_eq!(
                before.as_ref().and_then(|told| told.b0_recorded.as_deref()),
                Some("b-the-audit-recorded"),
                "the B0 is told from the audit alone, so the audit entry must be read"
            );

            let mut steps = 0_usize;
            let mut logged_after: Option<Result<String, String>> = None;
            let (audit, logged) = super::the_records(dir.path(), Some(&floor), 9, || {
                steps += 1;
                if steps == after_step {
                    logged_after = Some(
                        applied(&mut records, &of_another_plan(), ApplyEnd::Applied)
                            .map_err(|e| e.to_string()),
                    );
                }
            });
            assert_eq!(steps, 2, "after step {after_step}");
            logged_after.ok_or(format!("no apply was logged after step {after_step}"))??;
            let logged = logged.map_err(|e| e.message)?;
            let told =
                told_from_tails(&the_plan(), None, audit, &logged, 9).map_err(|e| e.message)?;
            assert_eq!(told, before, "an apply logged after step {after_step}");
        }
        Ok(())
    }

    #[test]
    fn an_audit_longer_than_the_whole_read_allows_is_still_told() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let floor = records.floor();
        applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
        let blank = vec![b'\n'; crate::apply_audit::APPLY_AUDIT_READ_LIMIT];
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join(APPLY_AUDIT_FILE))?
            .write_all(&blank)?;
        assert!(
            ApplyAudit::new(dir.path()).load().is_err(),
            "read whole, the audit is refused as too long"
        );
        let told = told_bounded(
            dir.path(),
            &the_plan(),
            Some(&floor),
            crate::tail_read::BLOCK,
        )?
        .ok_or("nothing is told")?;
        assert_eq!(told.end, Some(ApplyEnd::Applied));
        Ok(())
    }

    #[test]
    fn a_whole_line_within_the_read_that_is_no_entry_refuses_only_where_no_job_waits_or_runs(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let floor = records.floor();
        applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
        records.line(APPLY_AUDIT_FILE, NOT_AN_ENTRY)?;
        let logged = write_log_back_to(dir.path(), Some(&floor), 4).map_err(|e| e.message)?;
        let refused = told_from_tails(&the_plan(), None, audit_snapshot(dir.path()), &logged, 4);
        assert_eq!(
            refused.map_err(|e| e.code),
            Err(kxprov_api::ApiErrorCode::Internal.as_str().to_owned())
        );
        let waits = crate::queue::LiveApply {
            job_id: "j9".into(),
            running: false,
        };
        let told = told_from_tails(
            &the_plan(),
            Some(waits),
            audit_snapshot(dir.path()),
            &logged,
            4,
        )
        .map_err(|e| e.message)?
        .ok_or("the job that waits is not told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state),
            ("j9", kxprov_api::ApplyJobState::Queued)
        );
        Ok(())
    }

    /// An audit whose end could not be taken refuses only where no job of the plan waits
    /// or runs: a job that does is told from the write log alone.
    #[test]
    fn an_audit_that_cannot_be_opened_refuses_only_where_no_job_waits_or_runs() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let floor = records.floor();
        applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
        std::fs::remove_file(dir.path().join(APPLY_AUDIT_FILE))?;
        std::fs::create_dir(dir.path().join(APPLY_AUDIT_FILE))?;
        assert!(
            audit_snapshot(dir.path()).is_err(),
            "a directory at the audit's path is not opened"
        );
        let logged = write_log_back_to(dir.path(), Some(&floor), 4).map_err(|e| e.message)?;
        let refused = told_from_tails(&the_plan(), None, audit_snapshot(dir.path()), &logged, 4);
        assert_eq!(
            refused.map_err(|e| e.code),
            Err(kxprov_api::ApiErrorCode::Internal.as_str().to_owned())
        );
        let waits = crate::queue::LiveApply {
            job_id: "j9".into(),
            running: false,
        };
        let told = told_from_tails(
            &the_plan(),
            Some(waits),
            audit_snapshot(dir.path()),
            &logged,
            4,
        )
        .map_err(|e| e.message)?
        .ok_or("the job that waits is not told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state),
            ("j9", kxprov_api::ApplyJobState::Queued)
        );
        Ok(())
    }

    #[test]
    fn b0_is_told_from_the_entry_and_else_from_the_intent() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let job_id = records.id("j");
        let apply_id = records.intent(&the_plan(), &job_id, 10, Some("b-of-the-intent"))?;
        records.outcome(&apply_id, &job_id, 11, ApplyEnd::Applied)?;
        records.audited(&entry(
            &the_plan(),
            &job_id,
            12,
            ApplyEnd::Applied,
            Some(&apply_id),
            None,
            None,
        ))?;
        let told = told_bounded(dir.path(), &the_plan(), None, 6)?.ok_or("nothing is told")?;
        assert_eq!(
            told.b0_recorded.as_deref(),
            Some("b-of-the-intent"),
            "an entry with no B0 of its own: from the write log, by the apply id"
        );

        let later = records.id("j");
        let its_apply = records.intent(&the_plan(), &later, 20, Some("b-new"))?;
        records.outcome(&its_apply, &later, 21, ApplyEnd::Applied)?;
        records.audited(&entry(
            &the_plan(),
            &later,
            22,
            ApplyEnd::Applied,
            Some(&its_apply),
            None,
            Some("b-new"),
        ))?;
        records.moved_aside()?;
        let told = told_bounded(dir.path(), &the_plan(), None, 6)?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.b0_recorded.as_deref()),
            (later.as_str(), Some("b-new")),
            "with the write log moved aside, from the entry itself"
        );

        let none = serde_json::to_string(&entry(
            &the_plan(),
            "j",
            1,
            ApplyEnd::Applied,
            None,
            None,
            None,
        ))?;
        assert!(!none.contains("b0_recorded"), "{none}");
        Ok(())
    }

    /// m1: an apply of the plan that only the write log holds, newer than every entry
    /// the audit has for the plan, is read and told.
    #[test]
    fn an_apply_the_audit_missed_after_a_refusal_is_told_by_the_bounded_reading() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let floor = records.floor();
        applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
        let newest = records.newest_apply.clone();
        records.audited(&entry(
            &the_plan(),
            "turned",
            5,
            ApplyEnd::NothingSent,
            None,
            newest.as_deref(),
            None,
        ))?;
        let job_id = records.id("j");
        let missed = records.intent(&the_plan(), &job_id, 6, None)?;
        records.outcome(&missed, &job_id, 7, ApplyEnd::MayHaveSent)?;
        let told =
            told_bounded(dir.path(), &the_plan(), Some(&floor), 3)?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id, told.end),
            (job_id, Some(ApplyEnd::MayHaveSent))
        );
        assert_eq!(
            told_bounded(dir.path(), &the_plan(), Some(&floor), 3)?,
            told_whole(dir.path(), &the_plan())?
        );
        Ok(())
    }

    /// m2: a refusal placed after an apply that was cut off, and the close of that apply
    /// written after the refusal, stand at one position: both are read, and the refusal
    /// is told.
    #[test]
    fn entries_at_one_position_are_all_read_and_the_refusal_after_a_cut_off_apply_is_told(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let floor = records.floor();
        let job_id = records.id("j");
        let cut_off = records.intent(&the_plan(), &job_id, 10, None)?;
        records.audited(&entry(
            &the_plan(),
            "refused",
            11,
            ApplyEnd::NothingSent,
            None,
            Some(&cut_off),
            None,
        ))?;
        records.outcome(&cut_off, &job_id, 12, ApplyEnd::Unterminated)?;
        records.audited(&entry(
            &the_plan(),
            &job_id,
            13,
            ApplyEnd::Unterminated,
            Some(&cut_off),
            None,
            None,
        ))?;
        let told =
            told_bounded(dir.path(), &the_plan(), Some(&floor), 4)?.ok_or("nothing is told")?;
        assert_eq!(told.job_id, "refused");
        assert_eq!(Some(told), told_whole(dir.path(), &the_plan())?);
        Ok(())
    }

    /// m3: an entry placed nowhere, the newest in the file, is not told over an apply.
    #[test]
    fn an_entry_placed_nowhere_is_never_told_over_a_placed_one() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let floor = records.floor();
        let its_job = applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
        records.audited(&entry(
            &the_plan(),
            "placed nowhere",
            99,
            ApplyEnd::NothingSent,
            None,
            None,
            None,
        ))?;
        let block_sizes = [1, 3, 64];
        for block in block_sizes {
            let told = told_bounded(dir.path(), &the_plan(), Some(&floor), block)?
                .ok_or("nothing is told")?;
            assert_eq!(
                (told.job_id.as_str(), told.end),
                (its_job.as_str(), Some(ApplyEnd::Applied)),
                "block {block}"
            );
        }
        let logged = write_log_back_to(dir.path(), Some(&floor), 3).map_err(|e| e.message)?;
        let read = audit_back_to(audit_snapshot(dir.path())?, 3, &the_plan(), &logged)?;
        assert_eq!(read.len(), 2, "both are read: {read:?}");
        Ok(())
    }

    /// A line of the audit longer than any entry, within what a reading reads, is
    /// refused and not held, and the status answers `internal` where no job waits or
    /// runs.
    #[test]
    fn a_line_too_long_within_the_read_is_answered_internal() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        let floor = records.floor();
        applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
        let too_long = vec![b'x'; crate::tail_read::MAX_LINE + 1];
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join(APPLY_AUDIT_FILE))?
            .write_all(&too_long)?;
        let (audit, logged) =
            super::the_records(dir.path(), Some(&floor), crate::tail_read::BLOCK, || ());
        let logged = logged.map_err(|e| e.message)?;
        let refused = told_from_tails(&the_plan(), None, audit, &logged, crate::tail_read::BLOCK);
        assert_eq!(
            refused.map_err(|e| (e.code, e.message)),
            Err((
                kxprov_api::ApiErrorCode::Internal.as_str().to_owned(),
                "the apply audit could not be read".to_owned()
            ))
        );
        Ok(())
    }

    /// The job that waits or runs is told from the write log read back to the floor: a
    /// running one with the B0 its intent recorded, a waiting one with none, as it has
    /// logged no intent yet.
    #[test]
    fn a_job_that_runs_is_told_with_its_b0_and_one_that_waits_with_none() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
        let floor = records.floor();
        let runs = records.id("j");
        records.intent(&the_plan(), &runs, 30, Some("b-of-the-running-apply"))?;
        let logged = write_log_back_to(dir.path(), Some(&floor), 5).map_err(|e| e.message)?;
        let told = |live: crate::queue::LiveApply| {
            told_from_tails(
                &the_plan(),
                Some(live),
                audit_snapshot(dir.path()),
                &logged,
                5,
            )
            .map_err(|e| e.message)
        };

        let running = told(crate::queue::LiveApply {
            job_id: runs.clone(),
            running: true,
        })?
        .ok_or("the running job is not told")?;
        assert_eq!(
            (
                running.job_id.as_str(),
                running.state,
                running.b0_recorded.as_deref()
            ),
            (
                runs.as_str(),
                kxprov_api::ApplyJobState::Running,
                Some("b-of-the-running-apply")
            )
        );

        let waiting = told(crate::queue::LiveApply {
            job_id: "j-waits".into(),
            running: false,
        })?
        .ok_or("the waiting job is not told")?;
        assert_eq!(
            (waiting.job_id.as_str(), waiting.state, waiting.b0_recorded),
            ("j-waits", kxprov_api::ApplyJobState::Queued, None)
        );
        Ok(())
    }

    /// The write log is read back to the floor's intent and not one line further: a
    /// line no reader can take, just before that intent, is never read.
    #[test]
    fn the_write_log_is_read_back_to_the_floor_s_intent_and_no_further() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        records.line(WRITE_LOG_FILE, NOT_AN_ENTRY)?;
        applied(&mut records, &of_another_plan(), ApplyEnd::Applied)?;
        let floor = records.floor();
        let its_job = applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
        for block in [1, 7, crate::tail_read::BLOCK] {
            let told = told_bounded(dir.path(), &the_plan(), Some(&floor), block)?
                .ok_or("nothing is told")?;
            assert_eq!(
                (told.job_id.as_str(), told.end),
                (its_job.as_str(), Some(ApplyEnd::Applied)),
                "block {block}"
            );
        }
        Ok(())
    }

    /// The audit is read back to the plan's first entry below the best of its entries
    /// read so far, and not one line further: a line no reader can take, before that
    /// entry, is never read.
    #[test]
    fn the_audit_is_read_no_further_than_the_plan_s_first_entry_below_its_best() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut records = Records::new(dir.path());
        records.line(APPLY_AUDIT_FILE, NOT_AN_ENTRY)?;
        applied(&mut records, &the_plan(), ApplyEnd::RolledBack)?;
        let newest = applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
        assert!(
            told_whole(dir.path(), &the_plan()).is_err(),
            "read whole, the audit does not read"
        );
        for block in [1, 7, crate::tail_read::BLOCK] {
            let told =
                told_bounded(dir.path(), &the_plan(), None, block)?.ok_or("nothing is told")?;
            assert_eq!(
                (told.job_id.as_str(), told.end),
                (newest.as_str(), Some(ApplyEnd::Applied)),
                "block {block}"
            );
        }
        Ok(())
    }

    /// A cut-short line longer than `MAX_LINE` is refused in both records, through the
    /// readers the status uses, and the refusal is the line limit's, not another error.
    #[test]
    fn a_stretch_with_no_newline_past_the_most_is_refused_by_both_readers() -> TestResult {
        let mut garbage = b"{\"cut\":\"".to_vec();
        garbage.resize(
            crate::tail_read::MAX_LINE + 2 * crate::tail_read::BLOCK,
            b'x',
        );
        for file in [APPLY_AUDIT_FILE, WRITE_LOG_FILE] {
            let dir = tempfile::tempdir()?;
            let mut records = Records::new(dir.path());
            let floor = records.floor();
            applied(&mut records, &the_plan(), ApplyEnd::Applied)?;
            std::fs::OpenOptions::new()
                .append(true)
                .open(dir.path().join(file))?
                .write_all(&garbage)?;
            let refused = told_bounded(
                dir.path(),
                &the_plan(),
                Some(&floor),
                crate::tail_read::BLOCK,
            );
            assert!(refused.is_err(), "{file}: {refused:?}");
            let snapshot = crate::tail_read::Snapshot::take(&dir.path().join(file))?;
            let limit = crate::tail_read::MAX_LINE;
            if file == APPLY_AUDIT_FILE {
                let mut audit =
                    crate::apply_audit::AuditBackwards::new(snapshot, crate::tail_read::BLOCK);
                let read = audit.previous();
                assert!(
                    matches!(
                        read,
                        Err(crate::apply_audit::ApplyAuditError::LineTooLong { limit: l })
                            if l == limit
                    ),
                    "{file}: {read:?}"
                );
            } else {
                let read = WriteLog::applies_from(Some(&floor), snapshot, crate::tail_read::BLOCK);
                assert!(
                    matches!(
                        read,
                        Err(crate::write_log::WriteLogError::LineTooLong { limit: l })
                            if l == limit
                    ),
                    "{file}: {:?}",
                    read.map(|r| r.applies.len())
                );
            }
        }
        Ok(())
    }
}

/// A test's hold on the reads [`off_the_runtime`] runs, for one data directory: it can
/// keep a read waiting until the test lets it go, or make it panic.
#[cfg(all(test, feature = "test-util"))]
pub(crate) mod read_hook {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Condvar, Mutex};

    /// What a read in the hooked directory does before it reads.
    #[derive(Clone)]
    pub(crate) enum Hook {
        /// Waits until [`Gate::open`] is called.
        Wait(Arc<Gate>),
        /// Panics.
        Panic,
    }

    #[derive(Default)]
    pub(crate) struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
        waiting: Mutex<usize>,
    }

    impl Gate {
        pub(crate) fn open(&self) {
            if let Ok(mut open) = self.open.lock() {
                *open = true;
                self.opened.notify_all();
            }
        }

        pub(crate) fn is_open(&self) -> bool {
            self.open.lock().is_ok_and(|open| *open)
        }

        /// Whether a read has ever been held at this gate, even one let go since: a
        /// gate is for one read, and is not used again.
        pub(crate) fn holding(&self) -> bool {
            self.waiting.lock().is_ok_and(|waiting| *waiting > 0)
        }

        fn hold(&self) {
            if let Ok(mut waiting) = self.waiting.lock() {
                *waiting += 1;
            }
            let Ok(mut open) = self.open.lock() else {
                return;
            };
            while !*open {
                match self.opened.wait(open) {
                    Ok(next) => open = next,
                    Err(_) => return,
                }
            }
        }
    }

    impl Hook {
        pub(crate) fn run(&self) {
            match self {
                Self::Wait(gate) => gate.hold(),
                Self::Panic => panic!("a test makes this read panic"),
            }
        }
    }

    static HOOKS: Mutex<Vec<(PathBuf, &'static str, Hook)>> = Mutex::new(Vec::new());

    /// Hooks the read `what` off the runtime in `dir`, until [`clear`].
    pub(crate) fn set(dir: &Path, what: &'static str, hook: Hook) {
        if let Ok(mut hooks) = HOOKS.lock() {
            hooks.retain(|(at, of, _)| !(at == dir && *of == what));
            hooks.push((dir.to_path_buf(), what, hook));
        }
    }

    pub(crate) fn clear(dir: &Path) {
        if let Ok(mut hooks) = HOOKS.lock() {
            hooks.retain(|(at, _, _)| at != dir);
        }
    }

    /// `read`, run after the hook set for `what` in `dir`, if one is: what the daemon
    /// passes to [`super::off_the_runtime`] in a test.
    pub(crate) fn wrap<T>(
        dir: &Path,
        what: &'static str,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> impl FnOnce() -> T + Send + 'static {
        let hook = for_read(dir, what);
        move || {
            if let Some(hook) = hook {
                hook.run();
            }
            read()
        }
    }

    pub(crate) fn for_read(dir: &Path, what: &str) -> Option<Hook> {
        HOOKS
            .lock()
            .ok()?
            .iter()
            .find(|(at, of, _)| at == dir && *of == what)
            .map(|(_, _, hook)| hook.clone())
    }
}

/// The status's reads run off the runtime: one held on a file read stalls no other
/// request, and one that panics is answered `internal`. They need the daemon's test
/// tokens, as the API's own tests of a state do.
#[cfg(all(test, feature = "test-util"))]
mod off_runtime_tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use kxprov_api::{ApiErrorBody, ApplyStatusParams, PlanId, Profile, TokenId};
    use tokio::sync::{mpsc, RwLock};

    use super::apply_status;
    use super::read_hook::{self, Gate, Hook};
    use crate::api::ApiState;
    use crate::approval::ApprovalBook;
    use crate::backup::BackupStore;
    use crate::config::Config;
    use crate::gates::GateState;
    use crate::goliath::GoliathQueue;
    use crate::locked::LockedStore;
    use crate::mode::ModeStore;
    use crate::peer::PeerPolicy;
    use crate::plan_store::{PlanSnapshot, PlanStore, StoredWrite};
    use crate::queue::JobQueue;
    use crate::tokens::TokenStore;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The reads a status makes off the runtime: of a plan with no job that waits or
    /// runs, so the audit is read too.
    const READS: [&str; 3] = ["the plan", "the records", "the audit"];

    fn state_in(tmp: &tempfile::TempDir) -> Result<ApiState, Box<dyn std::error::Error>> {
        let data = tmp.path().to_path_buf();
        std::fs::create_dir_all(data.join("plans"))?;
        std::fs::create_dir_all(data.join("backups"))?;
        crate::test_util::write_integration_tokens(&data.join("tokens.json"));
        let cfg = Config::sim_test(data.clone(), data.join("kxprovd.sock"), 1000);
        let (tx, _rx) = mpsc::channel(4);
        Ok(ApiState {
            port: crate::transport::device_arbiter(&cfg),
            smdr: Arc::new(crate::smdr_bus::SmdrLive::new()),
            config: cfg.clone(),
            profile: Arc::new(RwLock::new(Profile::Test)),
            transport_label: "sim".into(),
            gates: Arc::new(RwLock::new(GateState { config: cfg.gates })),
            peer_policy: PeerPolicy::new(1001, 1000),
            tokens: TokenStore::load_insecure(cfg.tokens_path.clone())?,
            queue: Arc::new(JobQueue::new(tx)),
            backups: BackupStore::new(data.join("backups"), Profile::Test)?,
            plans: PlanStore::new(data.join("plans"))?,
            approvals: ApprovalBook::new(&data),
            locked: LockedStore::new(&data),
            goliath: GoliathQueue::new(data.join("goliath"))?,
            mode: ModeStore::new(&data, Profile::Test),
            transition: crate::transition::TransitionBlockStore::new(&data),
            step_up: crate::step_up::StepUp::open(data.join("admin-password.hash"), &data),
        })
    }

    fn a_plan(state: &ApiState) -> Result<PlanId, Box<dyn std::error::Error>> {
        Ok(state
            .plans
            .put(
                Profile::Test,
                &TokenId("writer".into()),
                &PlanSnapshot {
                    table: 0x25,
                    record_size: 16,
                    writes: vec![StoredWrite {
                        table: 0x25,
                        record: 1,
                        word: 0,
                        base: vec![0; 2],
                        new: vec![1; 2],
                    }],
                    diff: vec!["a change".into()],
                },
                1,
            )?
            .id)
    }

    async fn status_of(
        state: &ApiState,
        plan_id: &PlanId,
    ) -> Result<kxprov_api::ApplyStatusResult, ApiErrorBody> {
        apply_status(
            state,
            &ApplyStatusParams {
                plan_id: plan_id.clone(),
            },
            false,
        )
        .await
    }

    /// On a runtime of one thread, a status held on a file read does not stop another
    /// request from being served. A read run on the runtime's thread would hold it, and
    /// the other request would be served only once a watchdog opened the gate.
    #[test]
    fn a_status_held_on_a_file_read_stalls_no_other_request() -> TestResult {
        for what in READS {
            let held_dir = tempfile::tempdir()?;
            let held = state_in(&held_dir)?;
            let held_plan = a_plan(&held)?;
            let other_dir = tempfile::tempdir()?;
            let other = state_in(&other_dir)?;
            let other_plan = a_plan(&other)?;
            let gate = Arc::new(Gate::default());
            read_hook::set(&held.config.data_dir, what, Hook::Wait(Arc::clone(&gate)));

            let watchdog_opened = Arc::new(AtomicBool::new(false));
            let watchdog = {
                let gate = Arc::clone(&gate);
                let opened = Arc::clone(&watchdog_opened);
                std::thread::spawn(move || {
                    for _ in 0..3000 {
                        if gate.is_open() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    opened.store(true, Ordering::SeqCst);
                    gate.open();
                })
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let (held_told, other_served_first) = runtime.block_on(async {
                let other_side = async {
                    while !gate.holding() {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    let served = status_of(&other, &other_plan).await.is_ok();
                    let first = served && !watchdog_opened.load(Ordering::SeqCst);
                    gate.open();
                    first
                };
                tokio::join!(status_of(&held, &held_plan), other_side)
            });
            read_hook::clear(&held.config.data_dir);
            let _ = watchdog.join();
            assert!(
                other_served_first,
                "{what}: the other request waited for the held read"
            );
            assert!(held_told.is_ok(), "{what}: {held_told:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_read_that_panics_is_answered_internal_and_says_nothing_of_why() -> TestResult {
        for what in READS {
            let dir = tempfile::tempdir()?;
            let state = state_in(&dir)?;
            let plan_id = a_plan(&state)?;
            read_hook::set(&state.config.data_dir, what, Hook::Panic);
            let answered = status_of(&state, &plan_id).await;
            read_hook::clear(&state.config.data_dir);
            let refused = answered
                .err()
                .ok_or(format!("{what}: a panicked read was told"))?;
            assert_eq!(
                refused.code,
                kxprov_api::ApiErrorCode::Internal.as_str(),
                "{what}"
            );
            assert_eq!(refused.message, "the status could not be read", "{what}");
            assert!(!refused.message.contains("panic"), "{what}");
            assert!(
                status_of(&state, &plan_id).await.is_ok(),
                "{what}: with no hook it reads"
            );
        }
        Ok(())
    }
}

/// The codes an apply's end is recorded with, on disk, as they have always been spelled,
/// and one no build knows.
#[cfg(test)]
mod job_code_records {
    use kxprov_api::{ApplyEnd, BackupLine, JobErrorCode, PlanId, Profile};

    use crate::apply_audit::{ApplyAudit, APPLY_AUDIT_FILE};
    use crate::write_log::{JobWriteLog, WriteEvent, WriteLog, WRITE_LOG_FILE};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// An apply of the plan of these lines, begun and its intent logged.
    fn an_apply_begun<'a>(
        log: &'a WriteLog,
        job_id: &str,
    ) -> Result<JobWriteLog<'a>, Box<dyn std::error::Error>> {
        let apply = log.start_apply(job_id, Profile::Sim, BackupLine::Simulator)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: PlanId::from_bytes([0x0a; 16]).as_str().to_owned(),
            diff_hash: "d".to_owned(),
            by: None,
            approved_by: None,
            b0: None,
        })?;
        Ok(apply)
    }

    /// Every code an apply or a restore can record its end with, by the spelling on
    /// disk, written out, and the code it reads back as. Traced through the worker at
    /// 2ba3324:
    ///
    /// - the apply audit, an apply job's end (`run_apply_job` and `turn_away`): `gate`,
    ///   `locked` and `transition_blocked` (its gate), `approval`, `apply` (also a
    ///   backup that could not stand behind it), `write_log`, `journal`, and `token`
    ///   and `token_revoked` (turned away);
    /// - the write log, an apply's end (`logged_end` in `finish_apply`): `journal`,
    ///   `apply`, `locked`;
    /// - the write log, a restore's end (`logged_end` in `restore_job`): `restore`,
    ///   `locked`.
    ///
    /// Ten in all. An apply or a restore left open, by a line that did not open after
    /// it began for one, is closed by the next job with no code. `transport`,
    /// `protocol` and `backup`, which the apply page has lines for, are never recorded
    /// with an apply's end; a code that only answers a request (`field`,
    /// `not_allowed`, `range`, `bad_value`, `io`, `internal`, the plan store's) is
    /// never recorded at all.
    const RECORDED: [(&str, JobErrorCode); 10] = [
        ("gate", JobErrorCode::Gate),
        ("write_log", JobErrorCode::WriteLog),
        ("apply", JobErrorCode::Apply),
        ("journal", JobErrorCode::Journal),
        ("restore", JobErrorCode::Restore),
        ("approval", JobErrorCode::Approval),
        ("locked", JobErrorCode::Locked),
        ("transition_blocked", JobErrorCode::TransitionBlocked),
        ("token", JobErrorCode::Token),
        ("token_revoked", JobErrorCode::TokenRevoked),
    ];

    /// A line of the apply audit as it has always been written, with `code`.
    fn an_audit_line(job_id: &str, code: &str) -> String {
        format!(
            concat!(
                r#"{{"at_ms":1,"job_id":"{}","plan_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","#,
                r#""diff_hash":"d","profile":"sim","line":"simulator","end":"nothing_sent","#,
                r#""code":"{}"}}"#,
            ),
            job_id, code
        )
    }

    /// An audit written before C2, line by line, reads back each code by the spelling
    /// it was written with, and each spelling is the code it names.
    #[test]
    fn an_audit_of_every_recorded_code_reads_as_it_was_written() -> TestResult {
        let dir = tempfile::tempdir()?;
        let lines: Vec<String> = RECORDED
            .iter()
            .enumerate()
            .map(|(nth, (spelled, _))| an_audit_line(&format!("j{nth}"), spelled))
            .collect();
        std::fs::write(dir.path().join(APPLY_AUDIT_FILE), lines.join("\n") + "\n")?;
        let read = ApplyAudit::new(dir.path()).load()?;
        assert_eq!(read.len(), RECORDED.len());
        for (ended, (spelled, code)) in read.iter().zip(RECORDED) {
            assert_eq!(ended.code.as_deref(), Some(spelled));
            assert_eq!(JobErrorCode::from_code(spelled), Some(code), "{spelled}");
        }
        Ok(())
    }

    /// The write log records each code's end by the spelling it always had: the line
    /// the writer writes carries it, written out here, and the log reads it back.
    #[test]
    fn the_write_log_records_every_code_by_the_spelling_it_always_had() -> TestResult {
        for (spelled, code) in RECORDED {
            let dir = tempfile::tempdir()?;
            let log = WriteLog::new(dir.path());
            let apply = an_apply_begun(&log, "j1")?;
            apply.ended(ApplyEnd::NothingSent, Some(code))?;
            let text = std::fs::read_to_string(dir.path().join(WRITE_LOG_FILE))?;
            let last = text.lines().last().ok_or("no line")?;
            assert!(
                last.contains(&format!(r#""code":"{spelled}""#)),
                "{spelled}: {last}"
            );
            let applies = log.logged_applies()?;
            let ended = applies.last().ok_or("no apply")?;
            assert_eq!(ended.code.as_deref(), Some(spelled));
        }
        Ok(())
    }

    /// A code no build knows, on disk, still reads, and the status passes its spelling
    /// on as it came: only the page reads it, and shows the generic line.
    #[test]
    fn a_code_no_build_knows_is_read_and_passed_on_as_it_came() -> TestResult {
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join(APPLY_AUDIT_FILE),
            an_audit_line("j1", "from_a_newer_build") + "\n",
        )?;
        let read = ApplyAudit::new(dir.path()).load()?;
        assert_eq!(read[0].code.as_deref(), Some("from_a_newer_build"));
        let plan = PlanId::from_bytes([0x0a; 16]);
        let told = super::ended_last(&plan, &read, &[]).ok_or("no status")?;
        assert_eq!(told.code.as_deref(), Some("from_a_newer_build"));
        assert_eq!(told.code_kind(), Some(Err("from_a_newer_build")));

        let log = WriteLog::new(dir.path());
        let apply = an_apply_begun(&log, "j2")?;
        apply.ended(ApplyEnd::NothingSent, Some(JobErrorCode::Apply))?;
        let text = std::fs::read_to_string(dir.path().join(WRITE_LOG_FILE))?;
        let newer = text
            .trim_end()
            .replace(r#""code":"apply""#, r#""code":"from_a_newer_build""#);
        assert_ne!(newer, text.trim_end(), "the outcome line was not found");
        std::fs::write(dir.path().join(WRITE_LOG_FILE), newer + "\n")?;
        let applies = log.logged_applies()?;
        assert_eq!(
            applies.last().and_then(|apply| apply.code.as_deref()),
            Some("from_a_newer_build")
        );
        Ok(())
    }
}
