use kxprov_api::{DiffHash, OperationalMode, PlanId, Profile};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub profile: Profile,
    pub operational_mode: OperationalMode,
    pub locked: bool,
    pub queue_depth: u32,
    /// Whether a web session can have a plan approved or applied, and if not, why.
    pub web_apply: kxprov_api::WebApply,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInfo {
    pub id: String,
    pub created_at: String,
    /// The label in the header of the stored file, as the daemon read it from the
    /// file. It is not the note of the request that is being answered: where the same
    /// tables were already stored, the stored file is kept with the label it has.
    /// Absent where the daemon gives none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// What a caller may say of the backup it asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupNowRequest {
    /// A note to be the label of the backup's file: at most 30 bytes of printable
    /// ASCII, stored in the clear. `None`, an empty note and a note of spaces all ask
    /// for the default label.
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupList {
    pub backups: Vec<BackupInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFieldsRequest {
    pub table: u8,
    pub record: u16,
}

/// Whether `field` names a secret kind (a password or a code). A name that is no kind
/// is not secret: it is refused elsewhere as no field.
pub fn is_secret_field(field: &str) -> bool {
    field
        .trim()
        .parse::<kxtd1232::FieldKind>()
        .is_ok_and(kxtd1232::FieldKind::is_secret)
}

/// What a plan's old and new values show for a secret kind.
pub const HIDDEN_CHANGE: &str = "changed (hidden)";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldValue {
    pub name: String,
    /// The value; `None` for a secret kind (a password or a code), which is never shown.
    pub value: Option<String>,
    /// Whether the value is withheld because the kind is secret.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
    /// For a redacted value: whether one is set. Nothing else is said of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<bool>,
}

impl FieldValue {
    pub fn shown(name: impl Into<String>, value: String) -> Self {
        Self {
            name: name.into(),
            value: Some(value),
            redacted: false,
            set: None,
        }
    }

    pub fn redacted(name: impl Into<String>, set: bool) -> Self {
        Self {
            name: name.into(),
            value: None,
            redacted: true,
            set: Some(set),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFieldsResponse {
    pub fields: Vec<FieldValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanChangeRequest {
    pub table: u8,
    pub record: u16,
    pub field: String,
    /// The new value: a [`kxprov_api::Secret`], which prints as `<redacted>` and is
    /// refused, when of the wrong type, without being echoed.
    pub new_value: kxprov_api::Secret,
    #[serde(default)]
    pub base_bytes: Vec<u8>,
    #[serde(default)]
    pub new_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSummary {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub summary: String,
    pub table: u8,
    pub record: u16,
    pub field: String,
    /// The old value, or [`HIDDEN_CHANGE`] for a secret kind.
    pub old_value: String,
    /// The new value, or [`HIDDEN_CHANGE`] for a secret kind.
    pub new_value: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JobId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyJob {
    pub job_id: JobId,
    pub state: JobState,
    pub message: String,
}
