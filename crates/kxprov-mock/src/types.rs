use kxprov_api::{DiffHash, OperationalMode, PlanId, Profile};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub profile: Profile,
    pub operational_mode: OperationalMode,
    pub locked: bool,
    pub live_writes_approved: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldValue {
    pub name: String,
    pub value: String,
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
    pub new_value: String,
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
    pub old_value: String,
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
