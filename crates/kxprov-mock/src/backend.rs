use async_trait::async_trait;
use kxprov_api::{
    ApplyStatusResult, Approval, DiffHash, PlanId, Profile, SmdrPage, SmdrQueryParams, SmdrStatus,
    SmdrStreamEvent,
};

use crate::error::BackendError;
use crate::identity::CallerIdentity;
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
