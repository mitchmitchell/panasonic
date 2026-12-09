use crate::ids::{Approval, DiffHash, PlanId, TokenId};
use serde::{Deserialize, Serialize};

pub use crate::ids::Profile;

/// Daemon operating mode (design §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonMode {
    ReadOnly,
    DryRun,
    Simulator,
}

/// Operational mode from mode.json (v2.7 F1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationalMode {
    Testing,
    Production,
}

/// Caller capability enforced in `kxprovd` from SO_PEERCRED + token store (v2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Read,
    Plan,
    Write,
    Approve,
    /// Read stored SMDR call records; separate from [`Scope::Read`] (S6).
    CallLog,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateFlags {
    pub live_writes_approved: bool,
    pub locked: bool,
}

/// LOCKED alert timing (v2.4: held until 08:00 America/Chicago).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedAlertStatus {
    /// Alert suppressed until quiet hours end.
    pub held: bool,
    /// At or after 08:00 Central; notification may fire.
    pub may_fire: bool,
    /// Notification already emitted for this LOCKED episode.
    pub sent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    pub profile: Profile,
    pub mode: DaemonMode,
    pub operational_mode: OperationalMode,
    pub transport: String,
    pub gates: GateFlags,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_alert: Option<LockedAlertStatus>,
    pub queue_depth: u32,
    pub active_job: Option<String>,
    /// Whether a web session can have a plan approved or applied here. A daemon from
    /// before there was a step-up does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_apply: Option<crate::WebApply>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKindWire {
    CidName,
    CidNumber,
    ExtName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFieldsParams {
    pub kind: FieldKindWire,
    pub first: u16,
    pub count: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRow {
    pub index: u32,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFieldsResult {
    pub rows: Vec<FieldRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanChangeParams {
    pub kind: FieldKindWire,
    pub index: u16,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanChangeResult {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub table: u8,
    pub writes: u32,
    pub diff: Vec<String>,
    pub expires_at_ms: u64,
}

/// Gateway forwards the **bearer secret**; the daemon verifies it and derives [`TokenId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestAuth {
    pub bearer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitApprovalParams {
    /// Full 32-hex plan id or exactly 8-hex prefix (v2.11).
    pub plan_id: String,
    pub diff_hash: DiffHash,
    pub profile: Profile,
    /// The grant of a web session's step-up for this approval. With one, the request
    /// is allowed by the grant and by nothing else; without one, by its token's scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<crate::CarriedApprovalGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitApprovalResult {
    pub approval: Approval,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetModeParams {
    pub mode: OperationalMode,
    pub profile: Profile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetModeResult {
    pub mode: OperationalMode,
    pub profile: Profile,
    pub counter: u64,
}

/// How many hex digits of a backup image's SHA-256 make the backup's id. The id is also
/// the name of the backup's file, without its extension.
pub const BACKUP_ID_HEX_DIGITS: usize = 16;

/// Whether `text` has the form of a backup id: [`BACKUP_ID_HEX_DIGITS`] hex digits, in
/// lower case as a hash is written. The daemon and `kxprov backup verify` both ask this
/// one question, so they cannot come to disagree about what an id looks like.
pub fn is_backup_id(text: &str) -> bool {
    text.len() == BACKUP_ID_HEX_DIGITS
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The line a backup's tables were read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupLine {
    Simulator,
    Serial,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInfo {
    /// The first [`BACKUP_ID_HEX_DIGITS`] digits of [`BackupInfo::tables_sha256`], or
    /// of `sha256` for a backup saved before the digest of the tables was recorded.
    pub id: String,
    pub created_at_ms: u64,
    pub bytes: u64,
    /// The SHA-256 of the backup's file, whole.
    pub sha256: String,
    /// The SHA-256 of the canonical wire image of the backup's tables. Two backups of
    /// the same tables have the same one, whatever kind of file each is. Absent for a
    /// backup saved before it was recorded, and in replies from a daemon that does not
    /// say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tables_sha256: Option<String>,
    pub goliath: GoliathCopyStatus,
    /// False for a headerless backup: raw tables with no `.DBH` header, as an older
    /// daemon saved on the serial line. Every backup saved since headers were generated
    /// has one. Whether a backup stands for a write does not depend on it. Absent in
    /// older replies, where every backup had a header.
    #[serde(default = "backup_has_header")]
    pub has_header: bool,
    /// The label in the header of the stored file, with the spaces that pad it taken
    /// off. It is read from the file, so it is the label the file holds and not the
    /// note of whichever request is being answered. Absent for a backup whose header
    /// the daemon did not generate, whatever that header starts with, and in replies
    /// from a daemon that does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The line the backup's tables were read from. A backup stands for a write only on
    /// that line. Absent in replies from a daemon that does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<BackupLine>,
    /// Every profile the backup was taken under, the profile of its latest save first. A
    /// backup stands for a write on prod only when prod is among them. Empty, and absent
    /// from the reply, when the daemon does not say.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<Profile>,
}

fn backup_has_header() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoliathCopyStatus {
    Pending,
    Ok,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListBackupsResult {
    pub backups: Vec<BackupInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupNowResult {
    pub backup: BackupInfo,
}

/// What a caller may say of the backup it asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupNowParams {
    /// A note for the backup: at most 30 bytes of printable ASCII. It is written into the
    /// file's header as its label. It is not for secrets: it is stored in the clear, in
    /// the file and in the off-site copy.
    ///
    /// A note that is absent, empty or all spaces is no note, and the backup gets the
    /// default label. A note that is not a label is refused, and no backup is taken.
    /// A note never changes a backup's id. If the same tables are already stored, the
    /// stored file stands with the label it has: [`BackupInfo::label`] in the reply says
    /// which label that is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl BackupNowParams {
    /// Whether nothing is said in these params. Such params are left off the wire, so
    /// that a request with nothing to say is the request it was before there were
    /// any. It is the whole struct that is compared: params that say anything at all,
    /// in whatever field, are sent.
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The error code of a `backup_now` refused because its note is not a label. No backup
/// was taken, and none was queued.
pub const BAD_NOTE: &str = "bad_note";

/// The error code of a request that names a plan the daemon does not hold. A plan that
/// is held and could not be read is another code, so a caller tells the two apart by
/// the code and never by the words of the message.
pub const PLAN_NOT_FOUND: &str = "plan_not_found";

/// The error code of a request that names a plan by something that is not a plan id,
/// or, for an approval, by something that is neither a plan id nor a prefix of one.
pub const INVALID_PLAN_ID: &str = "invalid_plan_id";

/// The error code of an approval refused because its approver has submitted as many
/// approvals as the approval book takes in an hour or in a day. No approval was
/// recorded. It is not the code of a step-up's wrong passwords, which is
/// [`crate::RATE_LIMITED`].
pub const APPROVAL_RATE_LIMITED: &str = "approval_rate_limited";

/// The error code of a request the daemon could not answer because something of its own
/// failed: a file it keeps could not be read or written, or a task of it ended. The
/// message is fixed and says nothing of the fault, which the daemon logs. Nothing about
/// the request was wrong.
pub const INTERNAL: &str = "internal";

/// The error code of a request that names a plan by a prefix that more than one plan
/// held has.
pub const AMBIGUOUS_PLAN_PREFIX: &str = "ambiguous_prefix";

/// The error code of a request on a plan whose time has run out. Plan again.
pub const PLAN_EXPIRED: &str = "plan_expired";

/// The error code of an apply, or a step-up for one, on a plan that was applied already.
pub const PLAN_ALREADY_APPLIED: &str = "plan_already_applied";

/// The error code of an apply of a plan another token made. A plan is applied only
/// under the token that made it.
pub const PLAN_OF_ANOTHER_TOKEN: &str = "plan_of_another_token";

/// The error code of a request whose plan hash is not the hash of the plan the daemon
/// holds under that id. Plan again.
pub const PLAN_HASH_MISMATCH: &str = "plan_hash_mismatch";

/// The error code of a request on a plan of another profile than the one asked for, or
/// than the daemon's.
pub const PLAN_PROFILE_MISMATCH: &str = "plan_profile_mismatch";

/// The error code of an apply refused because the records the plan was made against
/// have changed on the phone system since. Nothing was written. Plan again.
pub const LIVE_BASE_CHANGED: &str = "live_base_changed";

/// The error code of a write refused because the daemon is LOCKED. Nothing was written.
/// A root admin unlocks it.
pub const LOCKED: &str = "locked";

/// The error code of a write refused because the move from testing to production did
/// not verify, and writes are blocked until it does. Nothing was written.
pub const TRANSITION_BLOCKED: &str = "transition_blocked";

/// The error code of a write refused because live writes are not approved for this
/// daemon. Nothing was written.
pub const LIVE_WRITES_OFF: &str = "live_writes_off";

/// The error code of an apply that needs an approval, where the book holds none for
/// the plan, its hash and its profile.
pub const APPROVAL_NOT_FOUND: &str = "approval_not_found";

/// The error code of an apply whose approval was used by another apply already.
pub const APPROVAL_CONSUMED: &str = "approval_consumed";

/// The error code of an apply whose approval's time has run out.
pub const APPROVAL_EXPIRED: &str = "approval_expired";

/// The error code of an approval, or an apply on one, for another profile than the
/// plan's.
pub const APPROVAL_PROFILE_MISMATCH: &str = "approval_profile_mismatch";

/// The error code of an approval by the token that made the plan. The one who approves
/// a plan is never the one who made it.
pub const APPROVER_MUST_DIFFER: &str = "approver_must_differ";

/// The error code of a request refused because the line to the phone system did not
/// open. Nothing was read or written.
pub const TRANSPORT: &str = "transport";

/// The error code of a request refused because the phone system did not answer as
/// expected. Nothing was written.
pub const PROTOCOL: &str = "protocol";

/// The code an apply job's record gives where live writes were not approved when the
/// job ran. Nothing was written. A job's record names a gate as [`LOCKED`] and
/// [`TRANSITION_BLOCKED`] too, and a line that did not open as [`TRANSPORT`].
pub const JOB_GATE: &str = "gate";

/// The code an apply job's record gives where no backup stood behind its write.
/// Nothing was written.
pub const JOB_BACKUP: &str = "backup";

/// The error code of a read or a plan of a record the table has not.
pub const RANGE: &str = "range";

/// The error code of a plan of a change whose value the field cannot take. No plan was
/// made.
pub const BAD_VALUE: &str = "bad_value";

/// The error code of a request refused because the daemon's queue holds as many jobs
/// as it takes, from the caller's token or in all.
pub const QUEUE_FULL: &str = "rate_limit";

/// The error code of a request refused because the daemon is shutting down.
pub const SHUTTING_DOWN: &str = "queue";

/// Every error code the daemon may answer a request the gateway sends with: status,
/// a read, a backup, a plan, an approval, an apply, an apply's status, a step-up and the
/// call log's requests. The call log's own codes are in [`crate::SmdrApiError`] and are
/// not repeated here. The gateway knows each of them by its code, and by its code only.
pub const ERROR_CODES_TO_THE_GATEWAY: &[&str] = &[
    "forbidden",
    "token_required",
    "unauthorized",
    "token",
    "token_revoked",
    "bad_request",
    RANGE,
    "not_allowed",
    "field",
    TRANSPORT,
    PROTOCOL,
    "backup",
    "io",
    BAD_VALUE,
    BAD_NOTE,
    QUEUE_FULL,
    SHUTTING_DOWN,
    INTERNAL,
    INVALID_PLAN_ID,
    PLAN_NOT_FOUND,
    AMBIGUOUS_PLAN_PREFIX,
    PLAN_EXPIRED,
    PLAN_ALREADY_APPLIED,
    PLAN_OF_ANOTHER_TOKEN,
    PLAN_HASH_MISMATCH,
    PLAN_PROFILE_MISMATCH,
    LIVE_BASE_CHANGED,
    LOCKED,
    TRANSITION_BLOCKED,
    LIVE_WRITES_OFF,
    APPROVAL_NOT_FOUND,
    APPROVAL_CONSUMED,
    APPROVAL_EXPIRED,
    APPROVAL_PROFILE_MISMATCH,
    APPROVER_MUST_DIFFER,
    APPROVAL_RATE_LIMITED,
    crate::APPLY_STATUS_BUSY,
    crate::RATE_LIMITED,
    crate::WRONG_PASSWORD,
    crate::GRANT_INVALID,
    crate::STEP_UP_UNAVAILABLE,
    crate::BUSY,
    crate::TYPED_PREFIX,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyPlanParams {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    /// The grant of a web session's step-up for this apply. With one, the request is
    /// allowed by the grant and by nothing else; without one, by its token's scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<crate::CarriedGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockParams {
    pub job_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockResult {
    pub unlocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum RequestBody {
    Status,
    ReadFields {
        params: ReadFieldsParams,
    },
    PlanChange {
        params: PlanChangeParams,
    },
    SubmitApproval {
        params: SubmitApprovalParams,
    },
    SetMode {
        params: SetModeParams,
    },
    /// Takes a backup. A request with no `params` asks for one with no note, as every
    /// request did before there were any.
    BackupNow {
        #[serde(default, skip_serializing_if = "BackupNowParams::is_default")]
        params: BackupNowParams,
    },
    ListBackups,
    ApplyPlan {
        params: ApplyPlanParams,
    },
    /// Asks where a plan stands and how its latest apply went. It reads nothing from
    /// the unit and changes nothing.
    ApplyStatus {
        params: crate::ApplyStatusParams,
    },
    Unlock {
        params: UnlockParams,
    },
    /// Has the web login password checked again for one act on one plan, and gives a
    /// grant for that act. Only the gateway asks, with its own token.
    StepUp {
        params: crate::StepUpParams,
    },
    /// Lifts the step-up latch and forgets the wrong passwords counted. Root only.
    StepUpReset,
    /// Returns token id + scopes for the presented bearer (gateway startup).
    Whoami,
    /// Read stored call records from SQLite; never touches the serial port.
    SmdrQuery {
        params: crate::SmdrQueryParams,
    },
    /// Port mode for any `Read` caller, plus reader counters with `CallLog`. No serial I/O.
    SmdrStatus,
    /// Turns this connection into a one-way stream of [`crate::SmdrStreamEvent`] lines.
    /// Calls after `since_id` are replayed first. Requires `CallLog`; no serial I/O.
    SmdrSubscribe {
        since_id: Option<i64>,
    },
    /// Simulator / test profile only (feature `sim-fault-triggers`).
    #[cfg(feature = "sim-fault-triggers")]
    SimTriggerBusy {
        params: SimTriggerBusyParams,
    },
    /// Simulator / test profile only (feature `sim-fault-triggers`).
    #[cfg(feature = "sim-fault-triggers")]
    SimTriggerGoliathCopyFail,
}

impl RequestBody {
    /// Mutating RPCs must not be resent after I/O failure: the daemon may have already
    /// processed the request if the response was lost on the wire.
    pub fn is_mutating(&self) -> bool {
        match self {
            RequestBody::Status
            | RequestBody::ReadFields { .. }
            | RequestBody::ListBackups
            | RequestBody::Whoami
            | RequestBody::ApplyStatus { .. }
            | RequestBody::SmdrQuery { .. }
            | RequestBody::SmdrStatus
            | RequestBody::SmdrSubscribe { .. } => false,
            RequestBody::PlanChange { .. }
            | RequestBody::SubmitApproval { .. }
            | RequestBody::SetMode { .. }
            | RequestBody::BackupNow { .. }
            | RequestBody::ApplyPlan { .. }
            | RequestBody::Unlock { .. }
            | RequestBody::StepUp { .. }
            | RequestBody::StepUpReset => true,
            #[cfg(feature = "sim-fault-triggers")]
            RequestBody::SimTriggerBusy { .. } | RequestBody::SimTriggerGoliathCopyFail => true,
        }
    }
}

#[cfg(feature = "sim-fault-triggers")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimTriggerBusyParams {
    pub frames: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoamiResult {
    pub token_id: TokenId,
    pub scopes: Vec<Scope>,
}

#[cfg(feature = "sim-fault-triggers")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimTriggerResult {
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<RequestAuth>,
    /// Logged-in web user or MCP agent label for audit only; never used for authorization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<String>,
    #[serde(flatten)]
    pub body: RequestBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResponseResult {
    Status(StatusResponse),
    ReadFields(ReadFieldsResult),
    PlanChange(PlanChangeResult),
    SubmitApproval(SubmitApprovalResult),
    SetMode(SetModeResult),
    ListBackups(ListBackupsResult),
    BackupNow(BackupNowResult),
    Job(JobRef),
    ApplyApprovalRequired(ApplyApprovalRequiredResult),
    ApplyStatus(crate::ApplyStatusResult),
    Unlock(UnlockResult),
    Whoami(WhoamiResult),
    SmdrPage(crate::SmdrPage),
    SmdrStatus(crate::SmdrStatus),
    SmdrSubscribed(crate::SmdrSubscribed),
    StepUp(crate::StepUpResult),
    StepUpReset(crate::StepUpResetResult),
    #[cfg(feature = "sim-fault-triggers")]
    SimTrigger(SimTriggerResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRef {
    pub job_id: String,
}

/// Returned when apply is blocked pending approval (v2.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyApprovalRequiredResult {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub status: ApplyPlanAwaitingStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyPlanAwaitingStatus {
    ApprovalRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    /// How long to wait before the same request can do better, where the refusal is
    /// one that lifts by waiting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<ResponseResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiErrorBody>,
}

impl Response {
    pub fn into_result(self) -> Result<ResponseResult, ApiErrorBody> {
        if self.ok {
            self.result.ok_or(ApiErrorBody {
                code: "internal".into(),
                message: "missing result".into(),
                retry_after_secs: None,
            })
        } else {
            Err(self.error.unwrap_or(ApiErrorBody {
                code: "unknown".into(),
                message: "request failed".into(),
                retry_after_secs: None,
            }))
        }
    }
}
