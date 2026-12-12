//! What `apply_status` tells of one plan: whether it can be applied now, and how its
//! latest apply went.
//!
//! The reply is made from what the daemon holds on disk and in its queue. Asking for it
//! reads nothing from the unit and changes nothing. It holds no bearer, no token id, no
//! session id, no byte of a field, no path and no frame, and nothing of any other plan.

use serde::{Deserialize, Serialize};

use crate::{BackupLine, DiffHash, PlanId, Profile};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyStatusParams {
    /// The plan's whole id. A prefix is not taken.
    pub plan_id: PlanId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyStatusResult {
    pub plan: PlanStatus,
    pub gates: ApplyGates,
    pub approval: ApprovalStatus,
    /// The backup an apply would record as B0 if it started now, under the profile the
    /// daemon runs and on its line, or why the backup gate would refuse it. Absent where
    /// the gate asks for no backup and there is none, which is only off the prod
    /// profile. An apply asks the gate again when it runs and records its own answer:
    /// that one is [`ApplyJobStatus::b0_recorded`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b0_expected: Option<B0Expected>,
    /// The latest apply of the plan, if there has been one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<ApplyJobStatus>,
}

/// The plan as the daemon stores it, without the bytes it would write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStatus {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub profile: Profile,
    pub expires_at_ms: u64,
    /// When an apply of it was recorded as applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_at_ms: Option<u64>,
}

/// The gates an apply meets that do not depend on the plan, as they stand now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyGates {
    pub locked: bool,
    pub live_writes_approved: bool,
    pub transition_blocked: bool,
    /// The line the daemon is on.
    pub line: BackupLine,
    /// Whether an apply is refused on this daemon's line because applies run on the
    /// simulator only.
    pub sim_only: bool,
    /// The profile the daemon runs. The gates, the approval and the expected backup of
    /// this answer are asked under it. An apply of a plan made under another profile
    /// ([`PlanStatus::profile`]) is refused.
    pub profile: Profile,
    /// The first of these gates that would refuse an apply now, under the profile the
    /// daemon runs and on its line. The daemon works it out with the rule its apply
    /// uses, so that a caller need not know which gate binds on which profile. Absent
    /// where none of them would refuse. The approval and the backup are not among
    /// these gates: [`ApplyStatusResult::approval`] and
    /// [`ApplyStatusResult::b0_expected`] say where they stand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_by: Option<GateRefusal>,
}

/// A gate that refuses an apply whatever the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateRefusal {
    /// The daemon is LOCKED.
    Locked,
    /// `live_writes_approved` is false, and this profile and line ask for it.
    LiveWritesNotApproved,
    /// Writes are blocked after a switch to Production that did not match.
    TransitionBlocked,
    /// An apply runs on the simulator only, and the daemon is on another line.
    SimOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalStatus {
    /// Whether an apply needs an approval of its own under the profile the daemon runs.
    pub required: bool,
    pub state: ApprovalState,
}

/// Where the plan's approval stands. It never says who gave one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// No approval of the plan can be used now: none was given, or what was given has
    /// run out.
    None,
    /// An approval of the plan is waiting to be used by an apply.
    Active { expires_at_ms: u64 },
    /// An apply has taken the plan's approval. An apply that ends before its first
    /// write frame gives it back.
    Consumed,
}

/// What the backup gate answers for a write under the daemon's profile on its line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum B0Expected {
    Backup(B0Backup),
    Refused { refused: B0Refusal },
}

/// A backup that stands behind a write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct B0Backup {
    pub backup_id: String,
    pub taken_at_ms: u64,
    /// The label its file holds, as [`crate::BackupInfo::label`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Why no backup stands behind a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum B0Refusal {
    /// No backup counts here at all.
    NoBackup,
    /// None that counts was taken over a serial line.
    NoSerialBackup,
    /// None that counts was taken on the simulator.
    NoSimulatorBackup,
    /// Backups were taken on this line, and none of them under the prod profile.
    NoProdProfileBackup,
    /// The backups could not be listed.
    NotListed,
}

/// The latest apply of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyJobStatus {
    /// The job's id. Job ids start again when the daemon does.
    pub job_id: String,
    pub state: ApplyJobState,
    /// How it ended. Absent while it has not, and for an apply that was cut off before
    /// the daemon recorded an end for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<ApplyEnd>,
    /// The code the job reported when it did not simply apply. It is as coarse as a
    /// job's code is: every step of an apply before its first frame can report `apply`.
    /// Which gate stands in the way now is told by [`ApplyStatusResult::gates`] and
    /// [`ApplyStatusResult::b0_expected`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The id of the backup it recorded as B0 in the write log. Absent for an apply that
    /// ended before it logged its intent, and for one that had no backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b0_recorded: Option<String>,
}

impl ApplyJobStatus {
    /// The code, read: `None` where the job reported none, `Ok` of a code this build
    /// knows, and `Err` of the spelling as it came where it knows none, as a code from a
    /// newer daemon may be. It is the one reader of [`Self::code`], so that a spelling
    /// it cannot read is never lost on the way to whoever shows it.
    pub fn code_kind(&self) -> Option<Result<crate::JobErrorCode, &str>> {
        let code = self.code.as_deref()?;
        Some(crate::JobErrorCode::from_code(code).ok_or(code))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyJobState {
    Queued,
    Running,
    Ended,
}

/// How an apply ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyEnd {
    /// Every write was sent and read back as planned.
    Applied,
    /// It stopped before its first write frame. The unit is as it was.
    NothingSent,
    /// It stopped at a write frame or after one. What the unit holds is not known.
    MayHaveSent,
    /// It stopped at a write frame or after one, and every frame it had logged an intent
    /// for was written back and read back as the plan's base bytes. The unit is as it
    /// was.
    RolledBack,
    /// Its intent and at least one write intent were found with no end, at a start or
    /// before a later apply. What the unit holds is not known.
    CutShort,
    /// Its intent was found with no end and no write intent, so no frame of it can have
    /// been sent.
    Unterminated,
}
