pub use kxprov_secret::Secret;
use crate::ids::{DiffHash, PlanId, TokenId};
use crate::ApiErrorCode;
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
    /// Read stored SMDR call records; separate from [`Scope::Read`] (S6).
    CallLog,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateFlags {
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
    /// Whether a web session can have a plan applied here. A daemon from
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
    AccountCode,
    DisaCode,
    PasswordSystem,
    PasswordUser,
    PasswordCos,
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
    /// The value. `None` for a secret kind (a password or a code), whose value is
    /// never sent: the row is `redacted`. Always present on the wire, as `null` when
    /// redacted, so a gateway that predates secret kinds refuses the row loudly.
    pub value: Option<String>,
    /// Whether the value is withheld because the kind is secret.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
    /// For a redacted row: whether a value is set (not empty). Nothing else is said of
    /// it, not even its length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<bool>,
}

impl FieldRow {
    /// A row whose value is shown.
    pub fn shown(index: u32, value: String) -> Self {
        Self {
            index,
            value: Some(value),
            redacted: false,
            set: None,
        }
    }

    /// A row of a secret kind: whether a value is set, and nothing else.
    pub fn redacted(index: u32, set: bool) -> Self {
        Self {
            index,
            value: None,
            redacted: true,
            set: Some(set),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFieldsResult {
    pub rows: Vec<FieldRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanChangeParams {
    pub kind: FieldKindWire,
    pub index: u16,
    /// The new value. A [`Secret`], whatever the kind: it prints as `<redacted>`, and a
    /// value of the wrong type is refused with fixed words that do not echo it.
    pub value: Secret,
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

/// A scoped restore: the frames that the named applies wrote are written back from the
/// backup they recorded as B0, and read back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreParams {
    /// The backup to restore from, by the id `list_backups` gives it. It must be the
    /// B0 that each named apply recorded.
    pub backup_id: String,
    /// The applies whose writes are put back, each by the `apply_id` that `apply_status`
    /// tells for it (the id the write log keeps it under), not by its job id.
    pub apply_ids: Vec<String>,
}

/// What a restore did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreResult {
    /// The backup the frames were written back from.
    pub restored_from: String,
    /// The id that the restore's own entries in the write log carry.
    pub restore_id: String,
    /// How many frames were written back and read back.
    pub frames: usize,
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
    /// Writes back, from their B0, the frames that the named applies wrote, and reads
    /// them back. It is allowed while the daemon is LOCKED, and it does not clear LOCKED:
    /// only `unlock` does. It needs the `write` scope and is answered when it has ended.
    Restore {
        params: RestoreParams,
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
            | RequestBody::SetMode { .. }
            | RequestBody::BackupNow { .. }
            | RequestBody::ApplyPlan { .. }
            | RequestBody::Unlock { .. }
            | RequestBody::Restore { .. }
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
    SetMode(SetModeResult),
    ListBackups(ListBackupsResult),
    BackupNow(BackupNowResult),
    Job(JobRef),
    ApplyStatus(crate::ApplyStatusResult),
    Unlock(UnlockResult),
    Restore(RestoreResult),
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

impl ApiErrorBody {
    /// A refusal with `code` and `message`, and no wait to tell. Every refusal the
    /// daemon makes is made here or by [`Self::with_retry_after`], so that its code is
    /// one of [`ApiErrorCode`]'s.
    pub fn new(code: ApiErrorCode, message: impl Into<String>) -> Self {
        Self {
            code: code.as_str().to_owned(),
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// The refusal of [`Self::new`], telling how long to wait before the same request
    /// can do better.
    pub fn with_retry_after(
        code: ApiErrorCode,
        message: impl Into<String>,
        retry_after_secs: Option<u64>,
    ) -> Self {
        Self {
            retry_after_secs,
            ..Self::new(code, message)
        }
    }

    /// The code, or `None` for a spelling this build does not know, as a code from a
    /// newer daemon may be ([`ApiErrorCode::from_code`]).
    pub fn code_kind(&self) -> Option<ApiErrorCode> {
        ApiErrorCode::from_code(&self.code)
    }
}

impl Response {
    pub fn into_result(self) -> Result<ResponseResult, ApiErrorBody> {
        if self.ok {
            self.result
                .ok_or(ApiErrorBody::new(ApiErrorCode::Internal, "missing result"))
        } else {
            Err(self
                .error
                .unwrap_or(ApiErrorBody::new(ApiErrorCode::Unknown, "request failed")))
        }
    }
}
