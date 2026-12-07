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
use crate::apply_audit::{ApplyAudit, ApplyJobEnded};
use crate::backup::BackupError;
use crate::config::TransportKind;
use crate::gates::{prod_write_gate, ProdWriteGate};
use crate::mode::write_approval_required;
use crate::plan_store::PlanError;
use crate::queue::LiveApply;
use crate::time::now_ms;
use crate::write_log::{LoggedApply, WriteLog};

fn refusal(code: &str, message: &str) -> ApiErrorBody {
    ApiErrorBody {
        code: code.to_owned(),
        message: message.to_owned(),
    }
}

/// Answers `apply_status` for the plan `params` names. `locked` is whether LOCKED is in
/// force, as the request found it.
///
/// # Errors
///
/// `plan_not_found` where the daemon holds no such plan, and `plan` where it holds one
/// that cannot be read. A name that is not a whole plan id never gets here: the request
/// is refused as `invalid_plan_id` where it is read. `approvals`,
/// `write_log` or `apply_audit` where that record cannot be read: a status that left
/// out an approval, or how the latest apply went, would pass for one of a plan that was
/// never approved or never applied. The cause of a failed read is logged and not sent.
pub(crate) async fn apply_status(
    state: &ApiState,
    params: &ApplyStatusParams,
    locked: bool,
) -> Result<ApplyStatusResult, ApiErrorBody> {
    let plan = state.plans.get(&params.plan_id).map_err(|e| match e {
        PlanError::NotFound => refusal(kxprov_api::PLAN_NOT_FOUND, "plan not found"),
        unread => {
            tracing::warn!(error = %unread, "apply_status: the plan could not be read");
            refusal("plan", "the plan could not be read")
        }
    })?;
    let profile = *state.profile.read().await;
    let approval = state
        .approvals
        .state_of(&plan.id, &plan.diff_hash, profile, now_ms())
        .map_err(|e| {
            tracing::warn!(error = %e, "apply_status: the approval book could not be read");
            refusal("approvals", "the approval book could not be read")
        })?;
    Ok(ApplyStatusResult {
        gates: gates_now(state, profile, locked).await,
        approval: ApprovalStatus {
            required: approval_required(profile),
            state: approval,
        },
        b0_expected: b0_expected(state, profile),
        job: latest_job(state, &plan.id).await?,
        plan: PlanStatus {
            plan_id: plan.id,
            diff_hash: plan.diff_hash,
            profile: plan.profile,
            expires_at_ms: plan.expires_at_ms,
            applied_at_ms: plan.applied_at_ms,
        },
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
async fn gates_now(state: &ApiState, profile: Profile, locked: bool) -> ApplyGates {
    let live_writes_approved = state.gates.read().await.config.live_writes_approved;
    let transition_blocked = state.transition.writes_blocked();
    let sim_only = refuse_off_the_simulator(&state.config).is_err();
    ApplyGates {
        profile,
        locked,
        live_writes_approved,
        transition_blocked,
        line: state.config.transport.into(),
        sim_only,
        refused_by: refused_by(
            prod_write_gate(
                profile,
                state.config.transport == TransportKind::Serial,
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
fn b0_expected(state: &ApiState, profile: Profile) -> Option<B0Expected> {
    match state
        .backups
        .require_backup_for_write(profile, state.config.transport)
    {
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
const READINGS_MAX: usize = 2;

/// The latest apply of the plan, from the three places that know of one: the apply
/// audit, the write log and the queue. They are asked in that order, and the order is
/// what keeps the answer right while jobs come and go.
///
/// - **The audit before the write log.** Every apply an entry of the audit names, by
///   its own id or as the apply it came after, was in the write log before that entry
///   was written. So a write log read after the audit holds every apply the audit
///   names. Read the other way round, an apply that began and ended between the reads
///   would be named by the audit and missing from the write log, and its end would be
///   placed before every apply.
/// - **The write log before the queue.** An apply the write log holds open is of a job
///   that was in the queue when it logged its intent, and the queue, asked after,
///   still holds that job unless it has ended since. Asked before, a job that came
///   and logged its intent in between would be an open apply with no job, and would be
///   told as ended, with no end.
/// - **Once more**, where what would be told is an open apply and the queue holds no
///   job of the plan: its job ended after the write log was read, and by now the
///   records hold its end. An apply that stays open, as one does that was cut off and
///   is not yet closed, is told after [`READINGS_MAX`] readings as it is: ended, with
///   no end.
///
/// A write log that does not read refuses. An audit that does not read refuses only
/// where no job of the plan waits or runs, since a job that does is told without it.
async fn the_latest_job<E, Q>(
    plan_id: &PlanId,
    read_the_audit: impl Fn() -> Result<Vec<ApplyJobEnded>, E>,
    read_the_write_log: impl Fn() -> Result<Vec<LoggedApply>, E>,
    ask_the_queue: impl Fn() -> Q,
) -> Result<Option<ApplyJobStatus>, E>
where
    Q: std::future::Future<Output = Option<LiveApply>>,
{
    let mut told = None;
    for _ in 0..READINGS_MAX {
        let audited = read_the_audit();
        let logged = read_the_write_log()?;
        if let Some(live) = ask_the_queue().await {
            return Ok(Some(not_ended(live, &logged)));
        }
        told = ended_last(plan_id, &audited?, &logged);
        let is_an_open_apply = told.as_ref().is_some_and(|job| job.end.is_none());
        if !is_an_open_apply {
            break;
        }
    }
    Ok(told)
}

/// The latest apply of the plan: the job that is waiting or running, or else the one
/// that ended last.
async fn latest_job(
    state: &ApiState,
    plan_id: &PlanId,
) -> Result<Option<ApplyJobStatus>, ApiErrorBody> {
    the_latest_job(
        plan_id,
        || {
            ApplyAudit::new(&state.config.data_dir)
                .of_plan(plan_id)
                .map_err(|e| {
                    tracing::warn!(error = %e, "apply_status: the apply audit could not be read");
                    refusal("apply_audit", "the apply audit could not be read")
                })
        },
        || {
            WriteLog::new(&state.config.data_dir)
                .logged_applies()
                .map_err(|e| {
                    tracing::warn!(error = %e, "apply_status: the write log could not be read");
                    refusal("write_log", "the write log could not be read")
                })
        },
        || state.queue.live_apply_of(plan_id),
    )
    .await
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
                b0_recorded: its_intent.and_then(b0_of),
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

    /// The three places as they are at each moment. Each time one of them is asked is
    /// one moment, and it answers with what it holds at that moment; past the last
    /// moment scripted, each goes on answering what it held at the last.
    struct Moments {
        now: std::cell::Cell<usize>,
        audit: Vec<Result<Vec<ApplyJobEnded>, &'static str>>,
        write_log: Vec<Result<Vec<LoggedApply>, &'static str>>,
        queue: Vec<Option<LiveApply>>,
        asked: std::cell::RefCell<Vec<&'static str>>,
    }

    impl Moments {
        fn of(
            audit: Vec<Result<Vec<ApplyJobEnded>, &'static str>>,
            write_log: Vec<Result<Vec<LoggedApply>, &'static str>>,
            queue: Vec<Option<LiveApply>>,
        ) -> Self {
            Self {
                now: std::cell::Cell::new(0),
                audit,
                write_log,
                queue,
                asked: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn at<T: Clone>(&self, who: &'static str, held: &[T]) -> Option<T> {
            let now = self.now.get();
            self.now.set(now + 1);
            self.asked.borrow_mut().push(who);
            held.get(now).or(held.last()).cloned()
        }

        async fn told(&self) -> Result<Option<ApplyJobStatus>, &'static str> {
            the_latest_job(
                &the_plan(),
                || self.at("audit", &self.audit).unwrap_or(Ok(Vec::new())),
                || {
                    self.at("write log", &self.write_log)
                        .unwrap_or(Ok(Vec::new()))
                },
                || async { self.at("queue", &self.queue).flatten() },
            )
            .await
        }

        fn asked(&self) -> Vec<&'static str> {
            self.asked.borrow().clone()
        }
    }

    /// W ended long ago and is in both records. X is the job the tests let come and go.
    fn w_and_x() -> (LoggedApply, ApplyJobEnded, LoggedApply, ApplyJobEnded) {
        (
            closed(logged("w", "aw", 10, None), ApplyEnd::Applied),
            audited("w", 15, ApplyEnd::Applied, Some("aw")),
            logged("x", "ax", 40, Some("backup-x")),
            audited("x", 45, ApplyEnd::Applied, Some("ax")),
        )
    }

    const ONE_READING: [&str; 3] = ["audit", "write log", "queue"];

    #[tokio::test]
    async fn an_apply_that_began_and_ended_between_the_reads_of_the_audit_and_the_write_log_is_told(
    ) -> Result<(), String> {
        let (w, w_ended, x, x_ended) = w_and_x();
        let x = closed(x, ApplyEnd::Applied);
        let moments = Moments::of(
            vec![Ok(vec![w_ended.clone()]), Ok(vec![w_ended, x_ended])],
            vec![Ok(vec![w.clone()]), Ok(vec![w, x])],
            vec![None],
        );
        let told = moments.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Ended, Some(ApplyEnd::Applied)),
            "X is in the write log that was read and not in the audit read before it, so \
             it is told from the write log. Read the other way round, the audit would \
             name an apply the write log read before it does not hold, and W would be told."
        );
        assert_eq!(moments.asked(), ONE_READING);
        Ok(())
    }

    #[tokio::test]
    async fn a_job_that_came_and_logged_its_intent_before_the_write_log_was_read_is_told_as_running(
    ) -> Result<(), String> {
        let (w, w_ended, x, _) = w_and_x();
        let moments = Moments::of(
            vec![Ok(vec![w_ended])],
            vec![Ok(vec![w.clone()]), Ok(vec![w, x])],
            vec![None, None, Some(live("x", true))],
        );
        let told = moments.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Running, None),
            "the queue is asked after the write log is read. Asked before, when it held no \
             job, X would be an open apply with no job and be told as ended"
        );
        assert!(
            told.b0_recorded.is_some(),
            "with the backup its intent recorded"
        );
        assert_eq!(moments.asked(), ONE_READING);
        Ok(())
    }

    #[tokio::test]
    async fn a_job_that_ended_after_the_write_log_was_read_is_read_again_and_told_with_its_end(
    ) -> Result<(), String> {
        let (w, w_ended, x, x_ended) = w_and_x();
        let moments = Moments::of(
            vec![
                Ok(vec![w_ended.clone()]),
                Ok(vec![w_ended.clone()]),
                Ok(vec![w_ended.clone()]),
                Ok(vec![w_ended, x_ended]),
            ],
            vec![
                Ok(vec![w.clone()]),
                Ok(vec![w.clone(), x.clone()]),
                Ok(vec![w.clone(), x.clone()]),
                Ok(vec![w.clone(), x.clone()]),
                Ok(vec![w, closed(x, ApplyEnd::Applied)]),
            ],
            vec![None],
        );
        let told = moments.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end, told.code),
            ("x", ApplyJobState::Ended, Some(ApplyEnd::Applied), None),
            "X was open in the write log first read and its job was gone from the queue: \
             it had ended since, and the second reading has its end"
        );
        assert_eq!(
            moments.asked(),
            [ONE_READING, ONE_READING].concat(),
            "two readings, each in the one order"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_apply_that_stays_open_is_told_as_ended_with_no_end_after_two_readings(
    ) -> Result<(), String> {
        let (w, w_ended, x, _) = w_and_x();
        let moments = Moments::of(vec![Ok(vec![w_ended])], vec![Ok(vec![w, x])], vec![None]);
        let told = moments.told().await?.ok_or("nothing is told")?;
        assert_eq!(
            (told.job_id.as_str(), told.state, told.end),
            ("x", ApplyJobState::Ended, None),
            "an apply that was cut off and is not yet closed"
        );
        assert_eq!(READINGS_MAX, 2);
        assert_eq!(moments.asked(), [ONE_READING, ONE_READING].concat());

        let none = Moments::of(vec![Ok(Vec::new())], vec![Ok(Vec::new())], vec![None]);
        assert_eq!(none.told().await?, None);
        assert_eq!(
            none.asked(),
            ONE_READING,
            "with nothing to tell, nothing is read again"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_audit_that_does_not_read_refuses_only_where_no_job_waits_or_runs() {
        let (w, _, x, _) = w_and_x();
        let no_audit = "the audit does not read";
        let with_a_job = Moments::of(
            vec![Err(no_audit)],
            vec![Ok(vec![w.clone(), x.clone()])],
            vec![Some(live("x", false))],
        );
        assert_eq!(
            with_a_job
                .told()
                .await
                .map(|told| told.map(|job| (job.job_id, job.state))),
            Ok(Some(("x".to_owned(), ApplyJobState::Queued))),
            "a job that waits is told without the audit"
        );

        let with_no_job = Moments::of(vec![Err(no_audit)], vec![Ok(vec![w, x])], vec![None]);
        assert_eq!(with_no_job.told().await, Err(no_audit));
        assert_eq!(with_no_job.asked(), ONE_READING);

        let no_write_log = Moments::of(
            vec![Ok(Vec::new())],
            vec![Err("the write log does not read")],
            vec![Some(live("x", true))],
        );
        assert_eq!(
            no_write_log.told().await,
            Err("the write log does not read"),
            "a write log that does not read refuses, whatever the queue holds"
        );
        assert_eq!(no_write_log.asked(), ["audit", "write log"]);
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
