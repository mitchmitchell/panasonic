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

/// The latest apply of the plan: the job that is waiting or running, or else the one
/// that ended last.
async fn latest_job(
    state: &ApiState,
    plan_id: &PlanId,
) -> Result<Option<ApplyJobStatus>, ApiErrorBody> {
    let logged: Vec<LoggedApply> = WriteLog::new(&state.config.data_dir)
        .logged_applies()
        .map_err(|e| {
            tracing::warn!(error = %e, "apply_status: the write log could not be read");
            refusal("write_log", "the write log could not be read")
        })?
        .into_iter()
        .filter(|apply| apply.plan_id == plan_id.as_str())
        .collect();
    if let Some(live) = state.queue.live_apply_of(plan_id).await {
        return Ok(Some(not_ended(live, &logged)));
    }
    let audited = ApplyAudit::new(&state.config.data_dir)
        .latest_of(plan_id)
        .map_err(|e| {
            tracing::warn!(error = %e, "apply_status: the apply audit could not be read");
            refusal("apply_audit", "the apply audit could not be read")
        })?;
    Ok(ended_last(audited, &logged))
}

/// An apply job that waits or runs. Once it has logged its intent, the backup that
/// intent records is told with it.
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

/// The apply that ended last, of the job the audit holds and the applies the write log
/// holds for the plan.
///
/// Every apply job leaves its end in the audit. An apply whose job was cut off (the
/// daemon stopped under it) leaves none: its intent is in the write log, and its end is
/// put there when the daemon next starts. Such an apply is the latest when its intent is
/// later than the last end in the audit and that end is not its own.
///
/// Later is by the daemon's clock, which is all the two records have in common. If the
/// clock was set back between an audited end and the intent of an apply that was then
/// cut off, that apply is not told as the latest: the audited end is.
fn ended_last(audited: Option<ApplyJobEnded>, logged: &[LoggedApply]) -> Option<ApplyJobStatus> {
    let last_logged = logged.last();
    let Some(ended) = audited else {
        return last_logged.map(as_the_write_log_holds_it);
    };
    let cut_off_since = last_logged.filter(|apply| {
        apply.at_ms > ended.at_ms && ended.apply_id.as_deref() != Some(&apply.owner.apply_id)
    });
    if let Some(apply) = cut_off_since {
        return Some(as_the_write_log_holds_it(apply));
    }
    let its_intent = ended
        .apply_id
        .as_deref()
        .and_then(|apply_id| logged.iter().find(|apply| apply.owner.apply_id == apply_id));
    Some(ApplyJobStatus {
        job_id: ended.job_id,
        state: ApplyJobState::Ended,
        end: Some(ended.end),
        code: ended.code,
        b0_recorded: its_intent.and_then(b0_of),
    })
}

/// An apply that has no job any more, told from the write log alone. Its end is absent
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
            by: None,
        }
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
        assert_eq!(ended_last(None, &[]), None);
    }

    #[test]
    fn a_job_refused_before_its_intent_is_told_from_the_audit_alone() {
        let refused = ApplyJobEnded {
            code: Some("backup".to_owned()),
            ..audited("j3", 50, ApplyEnd::NothingSent, None)
        };
        assert_eq!(
            ended_last(Some(refused), &[]),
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
        let an_earlier_run = LoggedApply {
            end: Some(ApplyEnd::RolledBack),
            ..logged("j1", "a1", 10, Some("b0-then"))
        };
        let its_own = LoggedApply {
            end: Some(ApplyEnd::Applied),
            ..logged("j4", "a2", 40, Some("b0-now"))
        };
        assert_eq!(
            ended_last(
                Some(audited("j4", 45, ApplyEnd::Applied, Some("a2"))),
                &[an_earlier_run.clone(), its_own]
            ),
            Some(ApplyJobStatus {
                job_id: "j4".to_owned(),
                state: ApplyJobState::Ended,
                end: Some(ApplyEnd::Applied),
                code: None,
                b0_recorded: Some("b0-now".to_owned()),
            })
        );
        assert_eq!(
            ended_last(
                Some(audited("j5", 60, ApplyEnd::NothingSent, None)),
                &[an_earlier_run]
            )
            .and_then(|job| job.b0_recorded),
            None,
            "a later job that was refused before its intent recorded no backup, whatever \
             an earlier apply of the plan recorded"
        );
    }

    #[test]
    fn an_apply_cut_off_after_the_last_audited_end_is_the_latest() {
        let cut_off = logged("j2", "a9", 70, Some("b0-of-the-cut-off"));
        let told = ended_last(
            Some(audited("j1", 60, ApplyEnd::NothingSent, None)),
            std::slice::from_ref(&cut_off),
        );
        assert_eq!(
            told,
            Some(ApplyJobStatus {
                job_id: "j2".to_owned(),
                state: ApplyJobState::Ended,
                end: None,
                code: None,
                b0_recorded: Some("b0-of-the-cut-off".to_owned()),
            }),
            "its job is gone and the daemon has not yet put an end in the write log"
        );

        let closed_at_the_next_start = LoggedApply {
            end: Some(ApplyEnd::CutShort),
            code: Some("cut_short".to_owned()),
            ..cut_off
        };
        assert_eq!(
            ended_last(None, std::slice::from_ref(&closed_at_the_next_start)),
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
    fn an_apply_logged_before_the_last_audited_end_is_not_the_latest() {
        let earlier = LoggedApply {
            end: Some(ApplyEnd::CutShort),
            ..logged("j2", "a9", 30, Some("b0-then"))
        };
        assert_eq!(
            ended_last(
                Some(audited("j3", 60, ApplyEnd::NothingSent, None)),
                &[earlier]
            )
            .map(|job| job.job_id),
            Some("j3".to_owned())
        );
    }

    #[test]
    fn the_audited_end_of_an_apply_is_not_taken_for_one_cut_off_after_it() {
        let its_own = LoggedApply {
            end: Some(ApplyEnd::MayHaveSent),
            ..logged("j4", "a2", 40, Some("b0-now"))
        };
        let ended = ApplyJobEnded {
            code: Some("apply".to_owned()),
            ..audited("j4", 39, ApplyEnd::MayHaveSent, Some("a2"))
        };
        assert_eq!(
            ended_last(Some(ended), &[its_own]),
            Some(ApplyJobStatus {
                job_id: "j4".to_owned(),
                state: ApplyJobState::Ended,
                end: Some(ApplyEnd::MayHaveSent),
                code: Some("apply".to_owned()),
                b0_recorded: Some("b0-now".to_owned()),
            }),
            "the intent is its own even where the clock went back between the two records"
        );
    }
}
