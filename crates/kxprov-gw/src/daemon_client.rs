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

    /// Sends `body` to the daemon, by the phase a failure of the socket came in
    /// ([`ApiError::NotSent`] or [`ApiError::Lost`]):
    ///
    /// - not sent, any request: nothing was delivered, so the gateway reconnects and
    ///   sends once more. A daemon restarted since the last request is reached so, and a
    ///   request is still delivered at most once. If that fails too, the daemon is
    ///   [`BackendError::DaemonUnreachable`].
    /// - lost, a request that reads: it is sent once more on a new connection, and if
    ///   that fails, the daemon is unreachable.
    /// - lost, a request that writes: it may have been carried out, so it is never sent
    ///   again: [`BackendError::ReplyLost`]. The connection is made anew for the next.
    async fn call(
        &self,
        caller: &CallerIdentity,
        body: RequestBody,
    ) -> Result<ResponseResult, BackendError> {
        let (auth, audit) = daemon_auth(caller, &self.gateway_bearer);
        let mut guard = self.client.lock().await;
        let first = guard
            .call_auth_audit(body.clone(), Some(auth.clone()), audit.clone())
            .await;
        let lost = match first {
            Ok(r) => return Ok(r),
            Err(ApiError::NotSent(_)) => false,
            Err(e @ ApiError::Lost(_)) if body.is_mutating() => {
                match ApiClient::connect(&self.socket_path).await {
                    Ok(fresh) => *guard = fresh,
                    Err(not_made) => tracing::debug!(
                        kind = ?not_made.io_kind(),
                        "a reply was lost, and the connection for the next request could not be made"
                    ),
                }
                return Err(map_api_error(e));
            }
            Err(ApiError::Lost(_)) => true,
            Err(e) => return Err(map_api_error(e)),
        };
        tracing::info!(
            phase = if lost { "lost" } else { "not_sent" },
            "the daemon's connection failed: reconnecting to send once more"
        );
        *guard = match ApiClient::connect(&self.socket_path).await {
            Ok(fresh) => fresh,
            Err(e) => return Err(map_api_error(e)),
        };
        let mutating = body.is_mutating();
        match guard.call_auth_audit(body, Some(auth), audit).await {
            Ok(r) => Ok(r),
            Err(e @ ApiError::Lost(_)) if mutating => Err(map_api_error(e)),
            Err(ApiError::NotSent(e)) | Err(ApiError::Lost(e)) => {
                tracing::warn!(kind = ?e.kind(), "the daemon could not be reached on a second send");
                Err(BackendError::DaemonUnreachable)
            }
            Err(e) => Err(map_api_error(e)),
        }
    }
}

const UNEXPECTED_REPLY_REASON: &str =
    "a daemon reply this gateway does not map fails closed as an unexpected reply rather than guessing";

/// Why a reply of the daemon's was not one the gateway takes. It is logged as a typed
/// field, so that a log line says what was wrong with a reply and never what the reply
/// held: no body, no message of the daemon's, no value serde quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnexpectedSource {
    /// A refusal whose code this build does not know.
    UnknownCode,
    /// A refusal by a code the daemon answers only the admin CLI with, or that only a
    /// client makes.
    AdminOnlyCode,
    /// A result of another request's kind than the one asked.
    WrongResultKind,
    /// A reply under another request's id.
    IdMismatch,
    /// A line that is not a reply, by serde's category of what was wrong and where.
    Unreadable {
        category: serde_json::error::Category,
        line: usize,
        column: usize,
    },
}

/// [`BackendError::UnexpectedReply`], logged with what was wrong with the reply.
fn unexpected_daemon_reply(source: UnexpectedSource) -> BackendError {
    tracing::warn!(
        reason = UNEXPECTED_REPLY_REASON,
        source = ?source,
        "unexpected daemon reply"
    );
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
        ApiError::IdMismatch => unexpected_daemon_reply(UnexpectedSource::IdMismatch),
        ApiError::WrongResultKind => unexpected_daemon_reply(UnexpectedSource::WrongResultKind),
        ApiError::Json(e) => unexpected_daemon_reply(UnexpectedSource::Unreadable {
            category: e.classify(),
            line: e.line(),
            column: e.column(),
        }),
        ApiError::NotSent(e) => {
            tracing::warn!(phase = "not_sent", kind = ?e.kind(), "the daemon could not be reached");
            BackendError::DaemonUnreachable
        }
        ApiError::Lost(e) => {
            tracing::warn!(
                phase = "lost",
                kind = ?e.kind(),
                "the daemon stopped answering after the request was sent"
            );
            BackendError::ReplyLost
        }
    }
}

/// What the daemon's refusal is, by its code and by its code only: no arm reads the
/// message, which is for a person. A spelling this gateway does not know is
/// [`unexpected_daemon_reply`], as is every code the daemon answers only the admin CLI
/// with, or that the daemon never sends ([`map_code`]).
fn map_remote_error(code: &str) -> BackendError {
    match kxprov_api::ApiErrorCode::from_code(code) {
        Some(code) => map_code(code),
        None => {
            tracing::warn!(code, "a refusal by a code this gateway does not know");
            unexpected_daemon_reply(UnexpectedSource::UnknownCode)
        }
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
            unexpected_daemon_reply(UnexpectedSource::AdminOnlyCode)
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
        }
    }

    async fn list_backups(&self, caller: &CallerIdentity) -> Result<BackupList, BackendError> {
        match self.call(caller, RequestBody::ListBackups).await? {
            ResponseResult::ListBackups(r) => Ok(BackupList {
                backups: r.backups.into_iter().map(backup_from_api).collect(),
            }),
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
                return Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind));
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
            _ => return Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
            return Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind));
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
        }
    }

    async fn smdr_status(
        &self,
        caller: &CallerIdentity,
    ) -> Result<kxprov_api::SmdrStatus, BackendError> {
        match self.call(caller, RequestBody::SmdrStatus).await? {
            ResponseResult::SmdrStatus(s) => Ok(s),
            _ => Err(unexpected_daemon_reply(UnexpectedSource::WrongResultKind)),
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
                mapped == BackendError::UnexpectedReply,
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
                BackendError::UnexpectedReply,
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
            assert_eq!(map_code(code), BackendError::UnexpectedReply, "{code:?}");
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
        assert_eq!(
            unexpected_daemon_reply(UnexpectedSource::WrongResultKind),
            BackendError::UnexpectedReply
        );
        assert_eq!(
            map_remote_error("a code the daemon does not answer the gateway with"),
            BackendError::UnexpectedReply
        );
        assert_eq!(
            map_api_error(ApiError::IdMismatch),
            BackendError::UnexpectedReply
        );
        assert_eq!(
            map_api_error(ApiError::WrongResultKind),
            BackendError::UnexpectedReply
        );
        assert_eq!(
            map_api_error(ApiError::NotSent(std::io::ErrorKind::BrokenPipe.into())),
            BackendError::DaemonUnreachable
        );
        assert_eq!(
            map_api_error(ApiError::Lost(std::io::ErrorKind::UnexpectedEof.into())),
            BackendError::ReplyLost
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

    /// What a scripted daemon does with one connection.
    #[derive(Debug, Clone, Copy)]
    enum OnConnection {
        /// Closes it before reading anything: a daemon gone since the last request.
        CloseUnread,
        /// Reads one request, counts it delivered, and closes with no reply.
        ReadAndClose,
        /// Reads one request, counts it delivered, and answers it.
        Answer,
        /// Reads one request, counts it delivered, writes its answer without the
        /// newline that ends it, and closes: a reply cut off by the end of the
        /// connection.
        AnswerCut,
    }

    /// A daemon that takes its connections in turn, doing with each what `script`
    /// says, and counts the requests delivered to it: read whole from the socket. The
    /// answer to a request is a job for an apply and a status for anything else.
    async fn a_scripted_daemon(script: Vec<OnConnection>) -> Scripted {
        a_scripted_daemon_at("kxprovd.sock", script).await
    }

    /// [`a_scripted_daemon`], with its socket named `name`.
    async fn a_scripted_daemon_at(name: &str, script: Vec<OnConnection>) -> Scripted {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join(name);
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed = Arc::new(tokio::sync::Notify::new());
        let counted = Arc::clone(&delivered);
        let taken = Arc::clone(&accepted);
        let told = Arc::clone(&closed);
        tokio::spawn(async move {
            for step in script {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                taken.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let OnConnection::CloseUnread = step {
                    drop(stream);
                    told.notify_one();
                    continue;
                }
                let (read, mut write) = stream.into_split();
                let mut lines = tokio::io::BufReader::new(read).lines();
                let Ok(Some(line)) = lines.next_line().await else {
                    continue;
                };
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let OnConnection::ReadAndClose = step {
                    continue;
                }
                let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                let id = request["id"].as_str().unwrap().to_owned();
                let result = if request["method"] == "apply_plan" {
                    ResponseResult::Job(kxprov_api::JobRef {
                        job_id: "job-1".into(),
                    })
                } else {
                    a_status_answer()
                };
                let reply = kxprov_api::Response {
                    id,
                    ok: true,
                    result: Some(result),
                    error: None,
                };
                let whole = serde_json::to_string(&reply).unwrap();
                if let OnConnection::AnswerCut = step {
                    let _ = write.write_all(whole.as_bytes()).await;
                    continue;
                }
                let _ = write.write_all((whole + "\n").as_bytes()).await;
                let _ = lines.next_line().await;
            }
        });
        Scripted {
            dir,
            sock,
            delivered,
            accepted,
            closed,
        }
    }

    /// A scripted daemon: its socket, what it counts, and the word it gives when it has
    /// closed a connection unread.
    struct Scripted {
        dir: tempfile::TempDir,
        sock: std::path::PathBuf,
        delivered: Arc<std::sync::atomic::AtomicUsize>,
        accepted: Arc<std::sync::atomic::AtomicUsize>,
        closed: Arc<tokio::sync::Notify>,
    }

    impl Scripted {
        async fn a_client(&self) -> Arc<DaemonClient> {
            self.a_client_with("gw-bearer".into()).await
        }

        async fn a_client_with(&self, gateway_bearer: String) -> Arc<DaemonClient> {
            DaemonClient::connect(&self.sock, gateway_bearer)
                .await
                .unwrap()
        }

        fn delivered(&self) -> usize {
            count(&self.delivered)
        }

        fn accepted(&self) -> usize {
            count(&self.accepted)
        }
    }

    fn count(counter: &std::sync::atomic::AtomicUsize) -> usize {
        counter.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn an_apply(client: &DaemonClient) -> Result<ApplyJob, BackendError> {
        an_apply_by(client, &a_caller()).await
    }

    async fn an_apply_by(
        client: &DaemonClient,
        caller: &CallerIdentity,
    ) -> Result<ApplyJob, BackendError> {
        client
            .apply_plan(
                caller,
                kxprov_api::PlanId::from_bytes([1; 16]),
                kxprov_api::DiffHash("hash".into()),
            )
            .await
    }

    thread_local! {
        /// The log lines written on this thread, where a test is capturing them.
        static CAPTURED: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
    }

    /// A writer of log lines into this thread's capture, where there is one, and
    /// nowhere where there is none.
    struct IntoThisThread;

    impl std::io::Write for IntoThisThread {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            CAPTURED.with(|held| {
                if let Some(held) = held.borrow_mut().as_mut() {
                    held.extend_from_slice(buf);
                }
            });
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Captures what is logged on this thread while `body` runs. One subscriber is
    /// installed for the whole test process, so that every callsite, on every
    /// thread, is always of interest: none is cached as of no interest by a test
    /// that ran first with no subscriber, and none drops an event here.
    async fn logged_while<F: std::future::Future<Output = ()>>(body: F) -> String {
        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(|| IntoThisThread)
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .finish();
            tracing::subscriber::set_global_default(subscriber)
                .expect("no other test installs a subscriber");
        });
        CAPTURED.with(|held| *held.borrow_mut() = Some(Vec::new()));
        body.await;
        let held = CAPTURED.with(|held| held.borrow_mut().take().unwrap_or_default());
        String::from_utf8(held).unwrap()
    }

    /// What the gateway logs of a reply it does not take says what was wrong with it,
    /// and none of what it held: not the daemon's message, not a value serde would
    /// quote, not the caller's bearer, not the gateway's, not the audit string, not
    /// the socket's path.
    #[tokio::test(flavor = "current_thread")]
    async fn a_reply_not_taken_is_logged_by_what_was_wrong_and_never_by_what_it_held() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        const MARKER: &str = "MARKER-0f9e";
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join(format!("{MARKER}.sock"));
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (read, mut write) = stream.into_split();
            let mut lines = tokio::io::BufReader::new(read).lines();
            let replies = [
                format!(
                    r#"{{"id":"1","ok":false,"error":{{"code":"x_unknown","message":"{MARKER} in the message"}}}}"#
                ),
                format!(r#"{{"id":"2","ok":"{MARKER} where a yes or no is"}}"#),
                format!(r#"{{"id":"3","ok":true,"result":{{"job_id":"{MARKER}"}}}}"#),
            ];
            for reply in replies {
                if lines.next_line().await.ok().flatten().is_none() {
                    return;
                }
                let _ = write.write_all(format!("{reply}\n").as_bytes()).await;
            }
        });
        let caller = CallerIdentity::Mcp(kxprov_mock::McpTokenIdentity {
            token_id: kxprov_api::TokenId("t".into()),
            agent_name: "test".into(),
            scopes: kxprov_mock::ScopeSet::empty(),
            bearer: format!("caller-bearer-{MARKER}"),
        });
        let logged = logged_while(async {
            let client = DaemonClient::connect(&sock, format!("gw-bearer-{MARKER}"))
                .await
                .unwrap();
            for _ in 0..3 {
                assert_eq!(
                    client.status(&caller).await.err(),
                    Some(BackendError::UnexpectedReply)
                );
            }

            let twice_lost = a_scripted_daemon_at(
                &format!("{MARKER}-2.sock"),
                vec![OnConnection::ReadAndClose, OnConnection::ReadAndClose],
            )
            .await;
            let client = twice_lost
                .a_client_with(format!("gw-bearer-{MARKER}"))
                .await;
            assert_eq!(
                client.status(&caller).await.err(),
                Some(BackendError::DaemonUnreachable)
            );

            let gone_after = a_scripted_daemon_at(
                &format!("{MARKER}-3.sock"),
                vec![OnConnection::ReadAndClose],
            )
            .await;
            let client = gone_after
                .a_client_with(format!("gw-bearer-{MARKER}"))
                .await;
            assert_eq!(
                an_apply_by(&client, &caller).await.err(),
                Some(BackendError::ReplyLost)
            );
        })
        .await;
        assert!(logged.contains("UnknownCode"), "{logged}");
        assert!(logged.contains("Unreadable"), "{logged}");
        assert!(logged.contains("WrongResultKind"), "{logged}");
        assert!(
            logged.contains("could not be reached on a second send"),
            "{logged}"
        );
        assert!(
            logged.contains("the connection for the next request could not be made"),
            "{logged}"
        );
        assert!(
            logged.contains("x_unknown"),
            "the unknown code's spelling may be told"
        );
        assert!(!logged.contains(MARKER), "{logged}");
        assert!(
            !logged.contains("mcp:"),
            "the audit string is not logged: {logged}"
        );
    }

    /// A connection that went stale, the daemon restarted since: the apply is not sent
    /// on it, so it is sent once more on a new one, delivered exactly once, and done.
    #[tokio::test]
    async fn an_apply_on_a_stale_connection_is_sent_on_a_new_one_and_delivered_once() {
        let daemon = a_scripted_daemon(vec![OnConnection::CloseUnread, OnConnection::Answer]).await;
        let client = daemon.a_client().await;
        daemon.closed.notified().await;
        let applied = an_apply(&client).await;
        assert!(applied.is_ok(), "{:?}", applied.err());
        assert_eq!(daemon.delivered(), 1);
        assert_eq!(daemon.accepted(), 2);
    }

    /// The daemon read the apply and closed with no reply: it may have been carried
    /// out, so it is a lost reply, delivered once and never sent again. The next
    /// request goes on a new connection.
    #[tokio::test]
    async fn an_apply_whose_reply_is_lost_is_not_sent_again() {
        let daemon =
            a_scripted_daemon(vec![OnConnection::ReadAndClose, OnConnection::Answer]).await;
        let client = daemon.a_client().await;
        assert_eq!(an_apply(&client).await.err(), Some(BackendError::ReplyLost));
        assert_eq!(daemon.delivered(), 1, "the apply was not sent again");
        assert!(client.status(&a_caller()).await.is_ok());
        assert_eq!(daemon.delivered(), 2);
    }

    /// An apply sent once more because its first connection was stale, whose reply is
    /// then lost: it reached the daemon, so it is a lost reply and not a daemon
    /// unreachable, and it is not sent a third time.
    #[tokio::test]
    async fn an_apply_sent_once_more_whose_reply_is_lost_is_a_reply_lost() {
        let daemon = a_scripted_daemon(vec![
            OnConnection::CloseUnread,
            OnConnection::ReadAndClose,
            OnConnection::Answer,
        ])
        .await;
        let client = daemon.a_client().await;
        daemon.closed.notified().await;
        assert_eq!(an_apply(&client).await.err(), Some(BackendError::ReplyLost));
        assert_eq!(daemon.delivered(), 1, "it was not sent a third time");
        assert_eq!(daemon.accepted(), 2, "no third connection was made for it");
    }

    /// An apply whose reply is cut off before its newline, the connection closed: the
    /// daemon read it and may have carried it out, so it is a lost reply, not a reply
    /// not understood, and it is not sent again.
    #[tokio::test]
    async fn an_apply_whose_reply_is_cut_off_is_a_reply_lost_and_not_sent_again() {
        let daemon = a_scripted_daemon(vec![OnConnection::AnswerCut, OnConnection::Answer]).await;
        let client = daemon.a_client().await;
        assert_eq!(an_apply(&client).await.err(), Some(BackendError::ReplyLost));
        assert_eq!(daemon.delivered(), 1, "the apply was not sent again");
    }

    /// A read whose reply is lost is sent once more, on a new connection.
    #[tokio::test]
    async fn a_read_whose_reply_is_lost_is_sent_once_more() {
        let daemon =
            a_scripted_daemon(vec![OnConnection::ReadAndClose, OnConnection::Answer]).await;
        let client = daemon.a_client().await;
        assert!(client.status(&a_caller()).await.is_ok());
        assert_eq!(daemon.delivered(), 2);
    }

    /// Where the send fails twice, the daemon is unreachable: for an apply, sent on a
    /// stale connection and then to a daemon that is gone, and for a read whose reply
    /// is lost twice.
    #[tokio::test]
    async fn a_send_that_fails_twice_is_a_daemon_unreachable() {
        let daemon = a_scripted_daemon(vec![OnConnection::CloseUnread]).await;
        let client = daemon.a_client().await;
        daemon.closed.notified().await;
        std::fs::remove_file(&daemon.sock).unwrap();
        assert_eq!(
            an_apply(&client).await.err(),
            Some(BackendError::DaemonUnreachable)
        );
        assert_eq!(daemon.delivered(), 0);
        drop(daemon.dir);

        let daemon =
            a_scripted_daemon(vec![OnConnection::ReadAndClose, OnConnection::ReadAndClose]).await;
        let client = daemon.a_client().await;
        assert_eq!(
            client.status(&a_caller()).await.err(),
            Some(BackendError::DaemonUnreachable)
        );
        assert_eq!(daemon.delivered(), 2);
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
