use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use kxprov_api::{
    ApiClient, ApiError, ApplyStatusParams, ApplyStatusResult, Approval, BackupNowParams, DiffHash,
    FieldKindWire, JobRef, PlanId, Profile, RequestAuth, RequestBody, ResponseResult,
    StatusResponse,
};
use kxprov_mock::{
    ApplyJob, BackendError, BackupInfo, BackupList, BackupNowRequest, CallerIdentity,
    DaemonBackend, DaemonStatus, JobId, JobState, PlanChangeRequest, PlanSummary,
    ReadFieldsRequest, ReadFieldsResponse,
};
use kxtd1232::FieldKind;
use time::OffsetDateTime;
use tokio::sync::Mutex;

pub struct DaemonClient {
    socket_path: PathBuf,
    client: Mutex<ApiClient>,
    gateway_bearer: String,
}

impl DaemonClient {
    pub async fn connect(
        path: impl AsRef<Path>,
        gateway_bearer: String,
    ) -> Result<Arc<Self>, ApiError> {
        let socket_path = path.as_ref().to_path_buf();
        let client = ApiClient::connect(&socket_path).await?;
        Ok(Arc::new(Self {
            socket_path,
            client: Mutex::new(client),
            gateway_bearer,
        }))
    }

    async fn call(
        &self,
        caller: &CallerIdentity,
        body: RequestBody,
    ) -> Result<ResponseResult, BackendError> {
        let (auth, audit) = daemon_auth(caller, &self.gateway_bearer);
        let mut guard = self.client.lock().await;
        match guard
            .call_auth_audit(body.clone(), Some(auth.clone()), audit.clone())
            .await
        {
            Ok(r) => Ok(r),
            Err(e @ ApiError::Io(_)) => {
                drop(guard);
                if body.is_mutating() {
                    if let Ok(fresh) = ApiClient::connect(&self.socket_path).await {
                        let mut guard = self.client.lock().await;
                        *guard = fresh;
                    }
                    return Err(map_api_error(e));
                }
                let fresh = ApiClient::connect(&self.socket_path)
                    .await
                    .map_err(map_api_error)?;
                let mut guard = self.client.lock().await;
                *guard = fresh;
                guard
                    .call_auth_audit(body, Some(auth), audit)
                    .await
                    .map_err(map_api_error)
            }
            Err(e) => Err(map_api_error(e)),
        }
    }
}

const UNEXPECTED_REPLY_REASON: &str =
    "a daemon reply this gateway does not map fails closed as an unexpected reply rather than guessing";

fn unexpected_daemon_reply() -> BackendError {
    tracing::warn!(reason = UNEXPECTED_REPLY_REASON, "unexpected daemon reply");
    BackendError::UnexpectedReply
}

fn daemon_auth(caller: &CallerIdentity, gateway_bearer: &str) -> (RequestAuth, Option<String>) {
    match caller {
        CallerIdentity::Web(w) => (
            RequestAuth {
                bearer: gateway_bearer.to_string(),
            },
            Some(format!("web-session:{}", w.session_hash().shown())),
        ),
        CallerIdentity::Mcp(t) => (
            RequestAuth {
                bearer: t.bearer.clone(),
            },
            Some(format!("mcp:{}:{}", t.token_id.0, t.agent_name)),
        ),
    }
}

fn map_api_error(err: ApiError) -> BackendError {
    match err {
        ApiError::Remote {
            code,
            message: _,
            retry_after_secs,
        } => match map_remote_error(&code) {
            BackendError::StepUpRateLimited { .. } => {
                BackendError::StepUpRateLimited { retry_after_secs }
            }
            BackendError::ApprovalRateLimited { .. } => {
                BackendError::ApprovalRateLimited { retry_after_secs }
            }
            mapped => mapped,
        },
        ApiError::Unexpected => BackendError::UnexpectedReply,
        ApiError::Io(_) | ApiError::Json(_) => BackendError::UnexpectedReply,
    }
}

/// What the daemon's refusal is, by its code and by its code only: no arm reads the
/// message, which is for a person. A spelling this gateway does not know is
/// [`unexpected_daemon_reply`], as is every code the daemon answers only the admin CLI
/// with, or that the daemon never sends ([`map_code`]).
fn map_remote_error(code: &str) -> BackendError {
    match kxprov_api::ApiErrorCode::from_code(code) {
        Some(code) => map_code(code),
        None => unexpected_daemon_reply(),
    }
}

/// What each of the daemon's codes is to the gateway. There is no `_` arm: a code added
/// to [`kxprov_api::ApiErrorCode`] does not compile here until it is placed. The codes
/// that are not [`kxprov_api::ApiErrorCode::to_the_gateway`] are named and answered as
/// [`unexpected_daemon_reply`], and a test holds the two to each other.
fn map_code(code: kxprov_api::ApiErrorCode) -> BackendError {
    use kxprov_api::ApiErrorCode as C;
    match code {
        C::CallLog(e) => BackendError::CallLog(e),
        C::Forbidden => BackendError::ForbiddenScope,
        C::TokenRequired | C::Unauthorized | C::TokenRevoked => BackendError::Unauthorized,
        C::Token | C::Io | C::Backup | C::Internal | C::ShuttingDown => BackendError::Internal,
        C::BadRequest => BackendError::BadRequest("request"),
        C::Range => BackendError::BadRequest("range"),
        C::NotAllowed => BackendError::BadRequest("table"),
        C::BadValue => BackendError::BadRequest("value"),
        C::Field | C::Protocol => BackendError::PbxProtocol,
        C::Transport => BackendError::PbxTransport,
        C::QueueFull => BackendError::QueueFull,
        C::BadNote => BackendError::BadNote,
        C::InvalidPlanId => BackendError::BadRequest("plan_id"),
        C::PlanNotFound => BackendError::PlanNotFound,
        C::AmbiguousPlanPrefix => BackendError::AmbiguousPlanPrefix,
        C::PlanExpired => BackendError::PlanExpired,
        C::PlanAlreadyApplied => BackendError::PlanAlreadyApplied,
        C::PlanOfAnotherToken => BackendError::PlanOfAnotherToken,
        C::PlanHashMismatch => BackendError::PlanHashMismatch,
        C::PlanProfileMismatch => BackendError::PlanProfileMismatch,
        C::LiveBaseChanged => BackendError::LiveBaseChanged,
        C::Locked => BackendError::Locked,
        C::TransitionBlocked => BackendError::TransitionBlocked,
        C::LiveWritesOff => BackendError::LiveWritesBlocked,
        C::ApprovalNotFound => BackendError::ApprovalNotFound,
        C::ApprovalConsumed => BackendError::ApprovalConsumed,
        C::ApprovalExpired => BackendError::ApprovalExpired,
        C::ApprovalProfileMismatch => BackendError::ApprovalProfileMismatch,
        C::ApproverMustDiffer => BackendError::ApproverMustDiffer,
        C::ApprovalRateLimited => BackendError::ApprovalRateLimited {
            retry_after_secs: None,
        },
        C::ApplyStatusBusy => BackendError::ApplyStatusBusy,
        C::RateLimited => BackendError::StepUpRateLimited {
            retry_after_secs: None,
        },
        C::WrongPassword => BackendError::WrongPassword,
        C::GrantInvalid => BackendError::GrantInvalid,
        C::StepUpUnavailable => BackendError::StepUpUnavailable,
        C::Busy => BackendError::StepUpBusy,
        C::TypedPrefix => BackendError::TypedPrefixWrong,
        C::Mode | C::Transition | C::TransitionMismatch | C::TransitionNoBackup | C::Unknown => {
            unexpected_daemon_reply()
        }
    }
}

fn field_kind_wire(kind: FieldKind) -> FieldKindWire {
    match kind {
        FieldKind::CidName => FieldKindWire::CidName,
        FieldKind::CidNumber => FieldKindWire::CidNumber,
        FieldKind::ExtName => FieldKindWire::ExtName,
    }
}

fn status_from_response(status: StatusResponse) -> DaemonStatus {
    DaemonStatus {
        profile: status.profile,
        operational_mode: status.operational_mode,
        locked: status.gates.locked,
        live_writes_approved: status.gates.live_writes_approved,
        queue_depth: status.queue_depth,
        web_apply: status.web_apply.unwrap_or(kxprov_api::WebApply::Off {
            reason: kxprov_api::WebApplyOff::Unknown,
        }),
    }
}

fn expires_at_rfc3339(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    OffsetDateTime::from_unix_timestamp(secs)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| ms.to_string())
}

fn backup_from_api(b: kxprov_api::BackupInfo) -> BackupInfo {
    BackupInfo {
        id: b.id,
        created_at: expires_at_rfc3339(b.created_at_ms),
        label: b.label,
    }
}

#[async_trait]
impl DaemonBackend for DaemonClient {
    async fn status(&self, caller: &CallerIdentity) -> Result<DaemonStatus, BackendError> {
        match self.call(caller, RequestBody::Status).await? {
            ResponseResult::Status(s) => Ok(status_from_response(s)),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn list_backups(&self, caller: &CallerIdentity) -> Result<BackupList, BackendError> {
        match self.call(caller, RequestBody::ListBackups).await? {
            ResponseResult::ListBackups(r) => Ok(BackupList {
                backups: r.backups.into_iter().map(backup_from_api).collect(),
            }),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn backup_now(
        &self,
        caller: &CallerIdentity,
        req: BackupNowRequest,
    ) -> Result<BackupInfo, BackendError> {
        match self
            .call(
                caller,
                RequestBody::BackupNow {
                    params: BackupNowParams { note: req.note },
                },
            )
            .await?
        {
            ResponseResult::BackupNow(r) => Ok(backup_from_api(r.backup)),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn read_fields(
        &self,
        caller: &CallerIdentity,
        req: ReadFieldsRequest,
    ) -> Result<ReadFieldsResponse, BackendError> {
        let mut fields = Vec::new();
        for kind in FieldKind::ALL
            .into_iter()
            .filter(|k| k.table() == req.table)
        {
            let wire = field_kind_wire(kind);
            let result = self
                .call(
                    caller,
                    RequestBody::ReadFields {
                        params: kxprov_api::ReadFieldsParams {
                            kind: wire,
                            first: req.record,
                            count: 1,
                        },
                    },
                )
                .await?;
            let ResponseResult::ReadFields(r) = result else {
                return Err(BackendError::UnexpectedReply);
            };
            for row in r.rows {
                fields.push(kxprov_mock::FieldValue {
                    name: kind.name().into(),
                    value: row.value,
                });
            }
        }
        Ok(ReadFieldsResponse { fields })
    }

    async fn plan_change(
        &self,
        caller: &CallerIdentity,
        req: PlanChangeRequest,
    ) -> Result<PlanSummary, BackendError> {
        let kind = req
            .field
            .parse::<FieldKind>()
            .map_err(|_| BackendError::BadRequest("field"))?;
        if kind.table() != req.table {
            return Err(BackendError::BadRequest("field"));
        }
        let table = req.table;
        let record = req.record;
        let field = req.field.clone();
        let new_value = req.new_value.clone();
        let old_value = match self
            .call(
                caller,
                RequestBody::ReadFields {
                    params: kxprov_api::ReadFieldsParams {
                        kind: field_kind_wire(kind),
                        first: record,
                        count: 1,
                    },
                },
            )
            .await?
        {
            ResponseResult::ReadFields(r) => r
                .rows
                .into_iter()
                .find(|row| row.index == u32::from(record))
                .map(|row| row.value)
                .ok_or(BackendError::RecordNotFound { table, record })?,
            _ => return Err(unexpected_daemon_reply()),
        };
        let result = self
            .call(
                caller,
                RequestBody::PlanChange {
                    params: kxprov_api::PlanChangeParams {
                        kind: field_kind_wire(kind),
                        index: record,
                        value: new_value.clone(),
                    },
                },
            )
            .await?;
        let ResponseResult::PlanChange(r) = result else {
            return Err(BackendError::UnexpectedReply);
        };
        let summary = if r.diff.is_empty() {
            let label = kxtd1232::tables::spec(table).map_or(record, |s| s.index_to_label(record));
            format!("Plan {} (table {table}, record {label})", r.plan_id)
        } else {
            r.diff.join("; ")
        };
        Ok(PlanSummary {
            plan_id: r.plan_id,
            diff_hash: r.diff_hash,
            summary,
            table: r.table,
            record,
            field,
            old_value,
            new_value,
            expires_at: expires_at_rfc3339(r.expires_at_ms),
        })
    }

    async fn submit_approval(
        &self,
        caller: &CallerIdentity,
        plan_id_or_prefix: &str,
        diff_hash: DiffHash,
        profile: Profile,
    ) -> Result<Approval, BackendError> {
        match self
            .call(
                caller,
                RequestBody::SubmitApproval {
                    params: kxprov_api::SubmitApprovalParams {
                        plan_id: plan_id_or_prefix.into(),
                        diff_hash,
                        profile,
                        grant: None,
                    },
                },
            )
            .await?
        {
            ResponseResult::SubmitApproval(r) => Ok(r.approval),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn apply_plan(
        &self,
        caller: &CallerIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
    ) -> Result<ApplyJob, BackendError> {
        match self
            .call(
                caller,
                RequestBody::ApplyPlan {
                    params: kxprov_api::ApplyPlanParams {
                        plan_id,
                        diff_hash,
                        grant: None,
                    },
                },
            )
            .await?
        {
            ResponseResult::Job(JobRef { job_id }) => Ok(ApplyJob {
                job_id: JobId(job_id),
                state: JobState::Queued,
                message: String::new(),
            }),
            ResponseResult::ApplyApprovalRequired(r) => Err(BackendError::ApprovalRequired(r)),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn step_up(
        &self,
        web: &kxprov_mock::WebSessionIdentity,
        req: kxprov_mock::StepUpRequest,
    ) -> Result<kxprov_api::StepUpResult, BackendError> {
        let caller = CallerIdentity::Web(web.clone());
        match self
            .call(
                &caller,
                RequestBody::StepUp {
                    params: kxprov_api::StepUpParams {
                        plan_id: req.plan_id,
                        diff_hash: req.diff_hash,
                        profile: req.profile,
                        purpose: req.purpose,
                        password: req.password,
                        session: web.session_hash().clone(),
                    },
                },
            )
            .await?
        {
            ResponseResult::StepUp(granted) => Ok(granted),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn submit_approval_on_grant(
        &self,
        web: &kxprov_mock::WebSessionIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
        profile: Profile,
        grant: kxprov_api::GrantToken,
        typed_diff_prefix: String,
    ) -> Result<Approval, BackendError> {
        let caller = CallerIdentity::Web(web.clone());
        match self
            .call(
                &caller,
                RequestBody::SubmitApproval {
                    params: kxprov_api::SubmitApprovalParams {
                        plan_id: plan_id.as_str().into(),
                        diff_hash,
                        profile,
                        grant: Some(kxprov_api::CarriedApprovalGrant {
                            token: grant,
                            session: web.session_hash().clone(),
                            typed_diff_prefix,
                        }),
                    },
                },
            )
            .await?
        {
            ResponseResult::SubmitApproval(r) => Ok(r.approval),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn apply_plan_on_grant(
        &self,
        web: &kxprov_mock::WebSessionIdentity,
        plan_id: PlanId,
        diff_hash: DiffHash,
        grant: kxprov_api::GrantToken,
    ) -> Result<ApplyJob, BackendError> {
        let caller = CallerIdentity::Web(web.clone());
        match self
            .call(
                &caller,
                RequestBody::ApplyPlan {
                    params: kxprov_api::ApplyPlanParams {
                        plan_id,
                        diff_hash,
                        grant: Some(kxprov_api::CarriedGrant {
                            token: grant,
                            session: web.session_hash().clone(),
                        }),
                    },
                },
            )
            .await?
        {
            ResponseResult::Job(JobRef { job_id }) => Ok(ApplyJob {
                job_id: JobId(job_id),
                state: JobState::Queued,
                message: String::new(),
            }),
            ResponseResult::ApplyApprovalRequired(r) => Err(BackendError::ApprovalRequired(r)),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn apply_status(
        &self,
        caller: &CallerIdentity,
        plan_id: PlanId,
    ) -> Result<ApplyStatusResult, BackendError> {
        match self
            .call(
                caller,
                RequestBody::ApplyStatus {
                    params: ApplyStatusParams { plan_id },
                },
            )
            .await?
        {
            ResponseResult::ApplyStatus(status) => Ok(status),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn rollback(
        &self,
        _caller: &CallerIdentity,
        _job_id: JobId,
    ) -> Result<ApplyJob, BackendError> {
        // kxprovd has no job-scoped rollback RPC yet; Unlock only clears the global lock
        // and ignores job_id — do not map MCP rollback to it.
        Err(BackendError::BadRequest("rollback not supported by daemon"))
    }

    async fn smdr_query(
        &self,
        caller: &CallerIdentity,
        params: kxprov_api::SmdrQueryParams,
    ) -> Result<kxprov_api::SmdrPage, BackendError> {
        match self.call(caller, RequestBody::SmdrQuery { params }).await? {
            ResponseResult::SmdrPage(p) => Ok(p),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    async fn smdr_status(
        &self,
        caller: &CallerIdentity,
    ) -> Result<kxprov_api::SmdrStatus, BackendError> {
        match self.call(caller, RequestBody::SmdrStatus).await? {
            ResponseResult::SmdrStatus(s) => Ok(s),
            _ => Err(unexpected_daemon_reply()),
        }
    }

    /// Opens a dedicated daemon connection per subscriber and forwards its events through a
    /// small bounded channel. A slow browser stalls only this pump; the daemon side then lags.
    async fn smdr_subscribe(
        &self,
        caller: &CallerIdentity,
        since_id: Option<i64>,
    ) -> Result<kxprov_mock::SmdrSubscription, BackendError> {
        let (auth, audit) = daemon_auth(caller, &self.gateway_bearer);
        let client = ApiClient::connect(&self.socket_path)
            .await
            .map_err(map_api_error)?;
        let (_ack, mut stream) = client
            .subscribe_smdr(since_id, Some(auth), audit)
            .await
            .map_err(map_api_error)?;
        let (tx, rx) = tokio::sync::mpsc::channel(kxprov_api::SMDR_RELAY_BUFFER);
        tokio::spawn(async move {
            loop {
                match stream.next_event().await {
                    Ok(Some(event)) => {
                        if tx.send(event).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(e) => {
                        tracing::debug!(%e, "call-log stream from daemon ended");
                        return;
                    }
                }
            }
        });
        Ok(rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kxprov_api::{ApplyPlanParams, DiffHash, PlanId, Profile};
    use kxprov_mock::BackendError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn a_daemon_that_does_not_say_whether_a_web_session_may_apply_is_read_as_not_saying() {
        let status = |web_apply| {
            status_from_response(kxprov_api::StatusResponse {
                profile: Profile::Sim,
                mode: kxprov_api::DaemonMode::ReadOnly,
                operational_mode: kxprov_api::OperationalMode::Testing,
                transport: "test".into(),
                gates: kxprov_api::GateFlags {
                    locked: false,
                    live_writes_approved: false,
                },
                locked_alert: None,
                queue_depth: 0,
                active_job: None,
                web_apply,
            })
        };
        assert!(matches!(
            status(None).web_apply,
            kxprov_api::WebApply::Off {
                reason: kxprov_api::WebApplyOff::Unknown
            }
        ));
        assert!(matches!(
            status(Some(kxprov_api::WebApply::On)).web_apply,
            kxprov_api::WebApply::On
        ));
    }

    #[test]
    fn a_web_caller_is_named_to_the_daemon_by_its_session_hash_and_never_by_its_session_id() {
        const SESSION_ID: &str = "pB3nY0c7mK1xQe9tZr5uWg";
        let hash = kxprov_api::SessionHash::of_session_id(SESSION_ID);
        let caller =
            CallerIdentity::Web(kxprov_mock::WebSessionIdentity::of_session_id(SESSION_ID));

        let (auth, audit) = daemon_auth(&caller, "the-gateway-bearer");

        assert_eq!(auth.bearer, "the-gateway-bearer");
        assert_eq!(audit, Some(format!("web-session:{}", hash.shown())));
        assert_eq!(
            hash.shown().len(),
            kxprov_api::SESSION_HASH_SHOWN_HEX_DIGITS
        );
        for told in [
            audit.unwrap_or_default(),
            caller.rate_limit_key(),
            caller.plan_requester_token().0,
        ] {
            assert_eq!(told, format!("web-session:{}", hash.shown()));
            assert!(!told.contains(SESSION_ID), "{told}");
        }
    }

    #[test]
    fn transport_and_protocol_job_errors_map_to_pbx_errors() {
        assert!(matches!(
            map_remote_error("transport"),
            BackendError::PbxTransport
        ));
        assert!(matches!(
            map_remote_error("protocol"),
            BackendError::PbxProtocol
        ));
        assert!(matches!(
            map_remote_error("range"),
            BackendError::BadRequest("range")
        ));
    }

    #[test]
    fn a_plan_the_daemon_does_not_hold_is_known_by_its_code_and_not_by_the_message() {
        for message in ["plan not found", "worded in some other way", ""] {
            assert!(
                matches!(
                    map_remote_error(kxprov_api::ApiErrorCode::PlanNotFound.as_str()),
                    BackendError::PlanNotFound
                ),
                "{message:?}"
            );
        }
        for another_code in ["plan", "not_found", "bad_request"] {
            let mapped = map_remote_error(another_code);
            assert!(
                !matches!(mapped, BackendError::PlanNotFound),
                "{another_code}: {mapped:?}"
            );
        }
    }

    #[test]
    fn the_approval_books_limit_is_known_by_its_code_and_not_by_the_message() {
        for message in ["rate limit", "worded in some other way", ""] {
            assert!(
                matches!(
                    map_remote_error(kxprov_api::ApiErrorCode::ApprovalRateLimited.as_str()),
                    BackendError::ApprovalRateLimited { .. }
                ),
                "{message:?}"
            );
        }
        for told in [Some(1_234), None] {
            assert_eq!(
                map_api_error(ApiError::Remote {
                    code: kxprov_api::ApiErrorCode::ApprovalRateLimited
                        .as_str()
                        .into(),
                    message: "rate limit".into(),
                    retry_after_secs: told,
                }),
                BackendError::ApprovalRateLimited {
                    retry_after_secs: told
                },
                "the wait the daemon told comes through: {told:?}"
            );
        }
        for another_code in [
            "approval",
            kxprov_api::ApiErrorCode::RateLimited.as_str(),
            "rate_limit",
        ] {
            let mapped = map_remote_error(another_code);
            assert!(
                !matches!(mapped, BackendError::ApprovalRateLimited { .. }),
                "{another_code}: {mapped:?}"
            );
        }
    }

    #[test]
    fn a_plan_that_would_not_hold_still_is_known_by_its_code_and_is_no_bad_request() {
        for message in [
            "the plan's apply changed while its status was read; ask again",
            "worded in some other way",
            "",
        ] {
            let mapped = map_remote_error(kxprov_api::ApiErrorCode::ApplyStatusBusy.as_str());
            assert_eq!(mapped, BackendError::ApplyStatusBusy, "{message:?}");
            assert!(
                mapped.ask_again_after().is_some(),
                "it is a refusal the caller may send again"
            );
        }
        assert_eq!(
            kxprov_api::ApiErrorCode::ApplyStatusBusy.as_str(),
            "apply_status_busy"
        );
        for another_code in ["apply_audit", "write_log", "plan", "bad_request"] {
            let mapped = map_remote_error(another_code);
            assert_ne!(mapped, BackendError::ApplyStatusBusy, "{another_code}");
            assert_eq!(mapped.ask_again_after(), None, "{another_code}");
        }
    }

    #[test]
    fn the_refusals_of_a_step_up_are_known_by_their_codes_and_its_wait_comes_through() {
        let limited = map_api_error(ApiError::Remote {
            code: kxprov_api::ApiErrorCode::RateLimited.as_str().into(),
            message: "anything at all".into(),
            retry_after_secs: Some(900),
        });
        assert_eq!(
            limited,
            BackendError::StepUpRateLimited {
                retry_after_secs: Some(900)
            },
            "a step-up's rate limit is no approval's"
        );
        assert_eq!(
            map_api_error(ApiError::Remote {
                code: kxprov_api::ApiErrorCode::RateLimited.as_str().into(),
                message: String::new(),
                retry_after_secs: None,
            }),
            BackendError::StepUpRateLimited {
                retry_after_secs: None
            }
        );
        for (code, mapped) in [
            (
                kxprov_api::ApiErrorCode::WrongPassword.as_str(),
                BackendError::WrongPassword,
            ),
            (
                kxprov_api::ApiErrorCode::GrantInvalid.as_str(),
                BackendError::GrantInvalid,
            ),
            (
                kxprov_api::ApiErrorCode::StepUpUnavailable.as_str(),
                BackendError::StepUpUnavailable,
            ),
            (
                kxprov_api::ApiErrorCode::Busy.as_str(),
                BackendError::StepUpBusy,
            ),
            (
                kxprov_api::ApiErrorCode::TypedPrefix.as_str(),
                BackendError::TypedPrefixWrong,
            ),
        ] {
            for message in ["as the daemon says it", "worded in some other way", ""] {
                assert_eq!(map_remote_error(code), mapped, "{code} {message:?}");
            }
        }
        for another_code in ["approval", "rate_limit", "plan"] {
            let mapped = map_api_error(ApiError::Remote {
                code: another_code.into(),
                message: "that is not the web login password".into(),
                retry_after_secs: Some(1),
            });
            assert!(
                !matches!(
                    mapped,
                    BackendError::StepUpRateLimited { .. }
                        | BackendError::WrongPassword
                        | BackendError::GrantInvalid
                        | BackendError::StepUpUnavailable
                        | BackendError::StepUpBusy
                        | BackendError::TypedPrefixWrong
                ),
                "{another_code}: {mapped:?}"
            );
        }
    }

    /// Both ways: every code the daemon may answer the gateway with is mapped to an
    /// error of the gateway's own, and every code it may not is answered as an
    /// unexpected reply. So `to_the_gateway` can't drift from the match.
    #[test]
    fn a_code_is_an_unexpected_reply_exactly_when_it_is_not_to_the_gateway() {
        for code in kxprov_api::ApiErrorCode::ALL {
            let mapped = map_remote_error(code.as_str());
            assert_eq!(
                mapped == unexpected_daemon_reply(),
                !code.to_the_gateway(),
                "{code:?}: {mapped:?}"
            );
            for message in ["", "rate limit", "live_write", "job not found", "anything"] {
                assert_eq!(
                    map_api_error(ApiError::Remote {
                        code: code.as_str().into(),
                        message: message.into(),
                        retry_after_secs: None,
                    }),
                    mapped,
                    "{code:?} is known by its code and not by {message:?}"
                );
            }
        }
        for retired in [
            "plan",
            "diff",
            "gate",
            "approval",
            "expired",
            "not_found",
            "scope",
            "plan_store",
            "locked_out",
        ] {
            assert_eq!(
                kxprov_api::ApiErrorCode::from_code(retired),
                None,
                "{retired}"
            );
            assert_eq!(
                map_remote_error(retired),
                unexpected_daemon_reply(),
                "{retired}"
            );
        }
    }

    /// The codes only the admin CLI is answered with, and the client's own, are each
    /// named, and are each an unexpected reply to the gateway.
    #[test]
    fn the_admin_s_codes_and_the_client_s_are_unexpected_replies() {
        use kxprov_api::ApiErrorCode as C;
        for code in [
            C::Mode,
            C::Transition,
            C::TransitionMismatch,
            C::TransitionNoBackup,
            C::Unknown,
        ] {
            assert!(!code.to_the_gateway(), "{code:?}");
            assert_eq!(map_code(code), unexpected_daemon_reply(), "{code:?}");
        }
    }

    #[test]
    fn each_code_of_a_token_a_request_or_the_daemon_s_own_fault_is_known_by_what_it_means() {
        for (code, mapped) in [
            ("token_required", BackendError::Unauthorized),
            ("unauthorized", BackendError::Unauthorized),
            ("token_revoked", BackendError::Unauthorized),
            ("token", BackendError::Internal),
            ("io", BackendError::Internal),
            ("backup", BackendError::Internal),
            ("bad_request", BackendError::BadRequest("request")),
            ("not_allowed", BackendError::BadRequest("table")),
            ("field", BackendError::PbxProtocol),
        ] {
            assert_eq!(map_remote_error(code), mapped, "{code}");
        }
    }

    #[test]
    fn each_refusal_of_a_plan_an_approval_or_a_gate_is_known_by_its_own_code() {
        for (code, mapped) in [
            (
                kxprov_api::ApiErrorCode::PlanExpired.as_str(),
                BackendError::PlanExpired,
            ),
            (
                kxprov_api::ApiErrorCode::PlanAlreadyApplied.as_str(),
                BackendError::PlanAlreadyApplied,
            ),
            (
                kxprov_api::ApiErrorCode::PlanOfAnotherToken.as_str(),
                BackendError::PlanOfAnotherToken,
            ),
            (
                kxprov_api::ApiErrorCode::PlanHashMismatch.as_str(),
                BackendError::PlanHashMismatch,
            ),
            (
                kxprov_api::ApiErrorCode::PlanProfileMismatch.as_str(),
                BackendError::PlanProfileMismatch,
            ),
            (
                kxprov_api::ApiErrorCode::LiveBaseChanged.as_str(),
                BackendError::LiveBaseChanged,
            ),
            (
                kxprov_api::ApiErrorCode::AmbiguousPlanPrefix.as_str(),
                BackendError::AmbiguousPlanPrefix,
            ),
            (
                kxprov_api::ApiErrorCode::Locked.as_str(),
                BackendError::Locked,
            ),
            (
                kxprov_api::ApiErrorCode::TransitionBlocked.as_str(),
                BackendError::TransitionBlocked,
            ),
            (
                kxprov_api::ApiErrorCode::LiveWritesOff.as_str(),
                BackendError::LiveWritesBlocked,
            ),
            (
                kxprov_api::ApiErrorCode::ApprovalNotFound.as_str(),
                BackendError::ApprovalNotFound,
            ),
            (
                kxprov_api::ApiErrorCode::ApprovalConsumed.as_str(),
                BackendError::ApprovalConsumed,
            ),
            (
                kxprov_api::ApiErrorCode::ApprovalExpired.as_str(),
                BackendError::ApprovalExpired,
            ),
            (
                kxprov_api::ApiErrorCode::ApprovalProfileMismatch.as_str(),
                BackendError::ApprovalProfileMismatch,
            ),
            (
                kxprov_api::ApiErrorCode::ApproverMustDiffer.as_str(),
                BackendError::ApproverMustDiffer,
            ),
            (
                kxprov_api::ApiErrorCode::Internal.as_str(),
                BackendError::Internal,
            ),
            (
                kxprov_api::ApiErrorCode::QueueFull.as_str(),
                BackendError::QueueFull,
            ),
            (
                kxprov_api::ApiErrorCode::ShuttingDown.as_str(),
                BackendError::Internal,
            ),
            (
                kxprov_api::ApiErrorCode::BadValue.as_str(),
                BackendError::BadRequest("value"),
            ),
        ] {
            assert_eq!(map_remote_error(code), mapped, "{code}");
        }
    }

    #[test]
    fn a_call_log_code_and_forbidden_are_each_known_by_their_own_code() {
        for e in [
            kxprov_api::SmdrApiError::BadRange,
            kxprov_api::SmdrApiError::BadCursor,
            kxprov_api::SmdrApiError::StoreUnavailable,
            kxprov_api::SmdrApiError::StoreFailed,
            kxprov_api::SmdrApiError::Disabled,
        ] {
            assert_eq!(
                map_remote_error(kxprov_api::ApiErrorCode::CallLog(e).as_str()),
                BackendError::CallLog(e),
                "{e:?}"
            );
        }
        assert_eq!(map_remote_error("forbidden"), BackendError::ForbiddenScope);
    }

    #[test]
    fn a_plan_named_by_no_plan_id_is_a_bad_request_for_the_plan_id() {
        assert!(matches!(
            map_remote_error("invalid_plan_id"),
            BackendError::BadRequest("plan_id")
        ));
    }

    #[test]
    fn mutating_requests_are_classified() {
        assert!(!RequestBody::Status.is_mutating());
        assert!(!RequestBody::ListBackups.is_mutating());
        assert!(!RequestBody::Whoami.is_mutating());
        assert!(RequestBody::BackupNow {
            params: Default::default(),
        }
        .is_mutating());
        assert!(RequestBody::PlanChange {
            params: kxprov_api::PlanChangeParams {
                kind: FieldKindWire::CidName,
                index: 0,
                value: "x".into(),
            },
        }
        .is_mutating());
        assert!(RequestBody::ApplyPlan {
            params: ApplyPlanParams {
                plan_id: PlanId::from_bytes([1; 16]),
                diff_hash: DiffHash("h".into()),
                grant: None,
            },
        }
        .is_mutating());
        assert!(RequestBody::SubmitApproval {
            params: kxprov_api::SubmitApprovalParams {
                plan_id: "p".into(),
                diff_hash: DiffHash("h".into()),
                profile: Profile::Sim,
                grant: None,
            },
        }
        .is_mutating());
        assert!(RequestBody::Unlock {
            params: kxprov_api::UnlockParams {
                job_id: "j".into(),
                reason: "x".into(),
            },
        }
        .is_mutating());
    }

    #[tokio::test]
    async fn rollback_fail_closed_without_daemon_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("kxprovd.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let lines = Arc::new(AtomicUsize::new(0));
        let lines_in = Arc::clone(&lines);
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            loop {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut reader = tokio::io::BufReader::new(&mut stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() && !line.is_empty() {
                    lines_in.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let client = DaemonClient::connect(&sock, "gw-bearer".into())
            .await
            .expect("connect");
        let caller = kxprov_mock::CallerIdentity::Mcp(kxprov_mock::McpTokenIdentity {
            token_id: kxprov_api::TokenId("t".into()),
            agent_name: "test".into(),
            scopes: kxprov_mock::ScopeSet::empty(),
            bearer: "b".into(),
        });
        let before = lines.load(Ordering::SeqCst);
        let err = client
            .rollback(&caller, JobId("job-1".into()))
            .await
            .expect_err("rollback must not call daemon");
        assert_eq!(
            err,
            BackendError::BadRequest("rollback not supported by daemon")
        );
        assert_eq!(
            lines.load(Ordering::SeqCst),
            before,
            "rollback must not send a daemon RPC line"
        );
    }

    #[tokio::test]
    async fn apply_plan_io_sends_exactly_one_request_and_reconnects() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use kxprov_api::{
            DaemonMode, DiffHash, GateFlags, OperationalMode, PlanId, Profile, Scope,
        };
        use kxprov_mock::{McpTokenIdentity, ScopeSet};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("kxprovd.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let reqs = Arc::clone(&requests);
        tokio::spawn(async move {
            while reqs.load(Ordering::SeqCst) < 2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let n = reqs.fetch_add(1, Ordering::SeqCst);
                let mut line = String::new();
                let mut reader = tokio::io::BufReader::new(&mut stream);
                let _ = reader.read_line(&mut line).await;
                if n == 0 {
                    drop(stream);
                    continue;
                }
                let id = serde_json::from_str::<serde_json::Value>(&line)
                    .ok()
                    .and_then(|v| v.get("id").and_then(|id| id.as_str().map(String::from)))
                    .unwrap_or_else(|| "1".into());
                let resp = kxprov_api::Response {
                    id,
                    ok: true,
                    result: Some(kxprov_api::ResponseResult::Status(
                        kxprov_api::StatusResponse {
                            profile: Profile::Sim,
                            mode: DaemonMode::ReadOnly,
                            operational_mode: OperationalMode::Testing,
                            transport: "test".into(),
                            gates: GateFlags {
                                locked: false,
                                live_writes_approved: false,
                            },
                            locked_alert: None,
                            queue_depth: 0,
                            active_job: None,
                            web_apply: None,
                        },
                    )),
                    error: None,
                };
                let out = serde_json::to_string(&resp).unwrap() + "\n";
                let _ = stream.write_all(out.as_bytes()).await;
            }
        });

        let client = DaemonClient::connect(&sock, "gw-bearer".into())
            .await
            .expect("connect");
        let caller = CallerIdentity::Mcp(McpTokenIdentity {
            token_id: kxprov_api::TokenId("t".into()),
            agent_name: "test".into(),
            scopes: ScopeSet::empty().with(Scope::Write),
            bearer: "b".into(),
        });
        let apply_err = client
            .apply_plan(
                &caller,
                PlanId::from_bytes([1; 16]),
                DiffHash("hash".into()),
            )
            .await;
        assert!(apply_err.is_err(), "expected I/O error after dropped read");
        assert_eq!(requests.load(Ordering::SeqCst), 1, "single mutating send");

        client
            .status(&caller)
            .await
            .expect("status after reconnect");
        assert_eq!(
            requests.load(Ordering::SeqCst),
            2,
            "read-only call uses fresh connection"
        );
    }

    fn a_caller() -> CallerIdentity {
        CallerIdentity::Mcp(kxprov_mock::McpTokenIdentity {
            token_id: kxprov_api::TokenId("t".into()),
            agent_name: "test".into(),
            scopes: kxprov_mock::ScopeSet::empty(),
            bearer: "b".into(),
        })
    }

    fn a_status_answer() -> ResponseResult {
        ResponseResult::Status(StatusResponse {
            profile: Profile::Sim,
            mode: kxprov_api::DaemonMode::ReadOnly,
            operational_mode: kxprov_api::OperationalMode::Testing,
            transport: "test".into(),
            gates: kxprov_api::GateFlags {
                locked: false,
                live_writes_approved: false,
            },
            locked_alert: None,
            queue_depth: 0,
            active_job: None,
            web_apply: None,
        })
    }

    /// A daemon that answers each request it reads with the next of `answers`, under
    /// the request's own id, and counts what it answered. A test asserts the count, so
    /// that it passes because the gateway took an answer for what it is, and never
    /// because this daemon broke: a request with no id it can read ends it unanswered.
    async fn a_daemon_that_answers_in_turn(
        answers: Vec<ResponseResult>,
    ) -> (
        tempfile::TempDir,
        Arc<DaemonClient>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("kxprovd.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let answered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&answered);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (read, mut write) = stream.into_split();
            let mut lines = tokio::io::BufReader::new(read).lines();
            for answer in answers {
                let Ok(Some(line)) = lines.next_line().await else {
                    return;
                };
                let Some(id) = serde_json::from_str::<serde_json::Value>(&line)
                    .ok()
                    .and_then(|v| v.get("id").and_then(|id| id.as_str().map(String::from)))
                else {
                    return;
                };
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let reply = kxprov_api::Response {
                    id,
                    ok: true,
                    result: Some(answer),
                    error: None,
                };
                let out = serde_json::to_string(&reply).unwrap() + "\n";
                let _ = write.write_all(out.as_bytes()).await;
            }
        });
        let client = DaemonClient::connect(&sock, "gw-bearer".into())
            .await
            .expect("connect");
        (dir, client, answered)
    }

    /// How many requests [`a_daemon_that_answers_in_turn`] answered.
    fn answered(count: &std::sync::atomic::AtomicUsize) -> usize {
        count.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn a_change_of_a_caller_id_name() -> PlanChangeRequest {
        PlanChangeRequest {
            table: FieldKind::CidName.table(),
            record: 2,
            field: FieldKind::CidName.to_string(),
            new_value: "CHANGED".into(),
            base_bytes: vec![],
            new_bytes: vec![],
        }
    }

    #[test]
    fn a_reply_the_gateway_does_not_know_is_an_unexpected_reply_by_every_way_it_comes() {
        assert_eq!(unexpected_daemon_reply(), BackendError::UnexpectedReply);
        assert_eq!(
            map_remote_error("a code the daemon does not answer the gateway with"),
            BackendError::UnexpectedReply
        );
        assert_eq!(
            map_api_error(ApiError::Unexpected),
            BackendError::UnexpectedReply
        );
        assert_eq!(
            map_api_error(ApiError::Io(std::io::Error::other("a dead socket"))),
            BackendError::UnexpectedReply
        );
        assert_eq!(
            map_api_error(ApiError::Json(serde_json::from_str::<u8>("{").unwrap_err())),
            BackendError::UnexpectedReply
        );
        assert_ne!(
            BackendError::UnexpectedReply,
            BackendError::BadRequest("daemon")
        );
    }

    #[tokio::test]
    async fn a_result_of_another_kind_than_a_read_asked_for_is_an_unexpected_reply() {
        let (_dir, client, served) = a_daemon_that_answers_in_turn(vec![a_status_answer()]).await;
        let read = client
            .read_fields(
                &a_caller(),
                kxprov_mock::ReadFieldsRequest {
                    table: FieldKind::CidName.table(),
                    record: 2,
                },
            )
            .await;
        assert_eq!(read.err(), Some(BackendError::UnexpectedReply));
        assert_eq!(answered(&served), 1);
    }

    #[tokio::test]
    async fn a_result_of_another_kind_than_a_plan_asked_for_is_an_unexpected_reply() {
        let (_dir, client, served) = a_daemon_that_answers_in_turn(vec![
            ResponseResult::ReadFields(kxprov_api::ReadFieldsResult {
                rows: vec![kxprov_api::FieldRow {
                    index: 2,
                    value: "BEFORE".into(),
                }],
            }),
            a_status_answer(),
        ])
        .await;
        let planned = client
            .plan_change(&a_caller(), a_change_of_a_caller_id_name())
            .await;
        assert_eq!(planned.err(), Some(BackendError::UnexpectedReply));
        assert_eq!(answered(&served), 2);
    }

    #[tokio::test]
    async fn a_result_of_another_kind_than_the_read_before_a_plan_is_an_unexpected_reply() {
        let (_dir, client, served) = a_daemon_that_answers_in_turn(vec![a_status_answer()]).await;
        let planned = client
            .plan_change(&a_caller(), a_change_of_a_caller_id_name())
            .await;
        assert_eq!(planned.err(), Some(BackendError::UnexpectedReply));
        assert_eq!(answered(&served), 1);
    }
}
