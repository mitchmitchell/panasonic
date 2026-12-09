use async_trait::async_trait;
use kxprov_api::{
    ApplyStatusResult, Approval, DiffHash, GrantToken, PlanId, Profile, SmdrPage, SmdrQueryParams,
    SmdrStatus, SmdrStreamEvent, StepUpPassword, StepUpPurpose, StepUpResult,
};

use crate::error::BackendError;
use crate::identity::{CallerIdentity, WebSessionIdentity};

/// What a signed-in web session asks a step-up for: one act on one plan, with the web
/// login password. The password is checked by the daemon and kept by nobody; it prints
/// as nothing.
#[derive(Debug, Clone)]
pub struct StepUpRequest {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub profile: Profile,
    pub purpose: StepUpPurpose,
    pub password: StepUpPassword,
}
use crate::types::{
    ApplyJob, BackupInfo, BackupList, BackupNowRequest, DaemonStatus, JobId, PlanChangeRequest,
    PlanSummary, ReadFieldsRequest, ReadFieldsResponse,
};

#[async_trait]
pub trait DaemonBackend: Send + Sync {
    async fn status(&self, caller: &CallerIdentity) -> Result<DaemonStatus, BackendError>;

    async fn list_backups(&self, caller: &CallerIdentity) -> Result<BackupList, BackendError>;

    /// Takes a backup. A note in `req` that is not a label is refused with
    /// [`BackendError::BadNote`], and no backup is taken. The label in the reply is
    /// the one the stored file holds, which is the note's only where this call wrote
    /// the file.
    async fn backup_now(
        &self,
        caller: &CallerIdentity,
        req: BackupNowRequest,
    ) -> Result<BackupInfo, BackendError>;

    async fn read_fields(
        &self,
        caller: &CallerIdentity,
        req: ReadFieldsRequest,
    ) -> Result<ReadFieldsResponse, BackendError>;

    async fn plan_change(
        &self,
        caller: &CallerIdentity,
        req: PlanChangeRequest,
    ) -> Result<PlanSummary, BackendError>;

    async fn submit_approval(
        &self,
        caller: &CallerIdentity,
        plan_id_or_prefix: &str,
        diff_hash: DiffHash,
        profile: Profile,
    ) -> Result<Approval, BackendError>;

    async fn apply_plan(
        &self,
        caller: &CallerIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
    ) -> Result<ApplyJob, BackendError>;

    async fn rollback(
        &self,
        caller: &CallerIdentity,
        job_id: JobId,
    ) -> Result<ApplyJob, BackendError>;

    /// Has the web login password checked again for one act on one plan, for the signed-in
    /// web session `web`, and gives a grant for that act alone. The grant is bound to the
    /// session, the plan, its hash, its profile and the act.
    async fn step_up(
        &self,
        web: &WebSessionIdentity,
        req: StepUpRequest,
    ) -> Result<StepUpResult, BackendError>;

    /// Approves the plan for the web session `web` on a grant its step-up for approving
    /// gave, with the first eight hex digits of the plan's hash as the approver typed
    /// them. The grant is spent only where the approval is recorded.
    async fn submit_approval_on_grant(
        &self,
        web: &WebSessionIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
        profile: Profile,
        grant: GrantToken,
        typed_diff_prefix: String,
    ) -> Result<Approval, BackendError>;

    /// Applies the plan for the web session `web` on a grant its step-up for applying
    /// gave. The grant is spent only where the apply is queued.
    async fn apply_plan_on_grant(
        &self,
        web: &WebSessionIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
        grant: GrantToken,
    ) -> Result<ApplyJob, BackendError>;

    /// Where the plan `plan_id` stands and how its latest apply went; requires
    /// [`kxprov_api::Scope::Read`]. It takes the plan's whole id. It never reaches the
    /// PBX and changes nothing.
    async fn apply_status(
        &self,
        caller: &CallerIdentity,
        plan_id: PlanId,
    ) -> Result<ApplyStatusResult, BackendError>;

    /// Stored call records; requires [`kxprov_api::Scope::CallLog`]. Never reaches the PBX.
    async fn smdr_query(
        &self,
        caller: &CallerIdentity,
        params: SmdrQueryParams,
    ) -> Result<SmdrPage, BackendError>;

    /// Port mode for `Read` callers, plus reader counters with `CallLog`. Never reaches the PBX.
    async fn smdr_status(&self, caller: &CallerIdentity) -> Result<SmdrStatus, BackendError>;

    /// Live calls after `since_id` (or from now), lag notices and heartbeats; requires `CallLog`.
    /// The stream ends when the receiver is dropped. Never reaches the PBX.
    async fn smdr_subscribe(
        &self,
        caller: &CallerIdentity,
        since_id: Option<i64>,
    ) -> Result<SmdrSubscription, BackendError>;
}

/// Bounded receiver of call-log events; see [`kxprov_api::spawn_smdr_relay`].
pub type SmdrSubscription = tokio::sync::mpsc::Receiver<SmdrStreamEvent>;
