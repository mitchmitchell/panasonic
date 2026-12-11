use crate::approval::ApprovalBook;
use crate::backup::BackupStore;
use crate::config::Config;
use crate::gates::{prod_write_gate, GateState};
use crate::job_principal::JobPrincipal;
use crate::locked::LockedStore;
use crate::mode::{write_approval_required, ModeStore};
#[cfg(feature = "sim-fault-triggers")]
use crate::peer::PeerCred;
use crate::peer::{PeerPolicy, PeerRole};
use crate::plan_live::verify_live_diff_hash;
use crate::plan_store::PlanStore;
use crate::queue::QueueError;
use crate::queue::{ApplyRequest, JobKind, JobOutcome, JobQueue, NotQueued};
use crate::time::now_ms;
use crate::tokens::{TokenError, TokenStore};
use crate::worker::backup_info;
use kxprov_api::{
    ApiErrorBody, ApplyPlanParams, OperationalMode, PlanChangeParams, Profile, RequestAuth,
    RequestBody, RequestEnvelope, Response, ResponseResult, Scope, SetModeParams, SetModeResult,
    SubmitApprovalParams, SubmitApprovalResult, TokenId, UnlockParams, UnlockResult, WhoamiResult,
};
use kxtd1232::dbh_header::{Label, LabelError};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::RwLock;

pub struct ApiState {
    pub config: Config,
    pub port: Arc<crate::port::DeviceArbiter>,
    /// Live call-log broadcast and reader counters (S6).
    pub smdr: Arc<crate::smdr_bus::SmdrLive>,
    pub profile: Arc<tokio::sync::RwLock<Profile>>,
    pub transport_label: String,
    pub gates: Arc<RwLock<GateState>>,
    pub peer_policy: PeerPolicy,
    pub tokens: TokenStore,
    pub queue: Arc<JobQueue>,
    pub backups: BackupStore,
    pub plans: PlanStore,
    pub approvals: ApprovalBook,
    pub locked: LockedStore,
    pub goliath: crate::goliath::GoliathQueue,
    pub mode: ModeStore,
    pub transition: crate::transition::TransitionBlockStore,
    /// Grants, the password gate and the count of wrong passwords of the step-up.
    pub step_up: crate::step_up::StepUp,
}

pub async fn serve(listener: UnixListener, state: Arc<ApiState>) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, st).await {
                tracing::debug!("connection closed: {e}");
            }
        });
    }
}

async fn handle_conn(
    stream: tokio::net::UnixStream,
    state: Arc<ApiState>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cred = crate::peer::peer_cred(&stream).map_err(|e| e.to_string())?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let env = match kxprov_api::read_request(line.trim()) {
            Ok(v) => v,
            Err(refused) => {
                write_response(&mut write_half, &the_answer_to_a_line_not_taken(&refused)).await?;
                continue;
            }
        };
        if let RequestBody::SmdrSubscribe { since_id } = env.body {
            return smdr_subscribe(&state, cred, &env, since_id, write_half).await;
        }
        let resp = dispatch(&state, cred, &env).await;
        write_response(&mut write_half, &resp).await?;
    }
    Ok(())
}

/// Serves one call-log subscription until the client goes away. Reads SQLite and the
/// in-memory broadcast only; the port is never touched.
async fn smdr_subscribe<W: tokio::io::AsyncWrite + Unpin>(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    env: &RequestEnvelope,
    since_id: Option<i64>,
    mut w: W,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let role = state.peer_policy.role(cred);
    if let Err(e) = require_access(state, cred, role, &env.auth, Scope::CallLog) {
        write_response(&mut w, &err_response(env.id.clone(), e)).await?;
        return Ok(());
    }
    if !state.config.smdr.enabled {
        write_response(&mut w, &err_response(env.id.clone(), smdr_disabled())).await?;
        return Ok(());
    }
    let live = state.smdr.subscribe();
    let alerts = state.smdr.subscribe_alerts();
    let db = crate::smdr_api::db_path(&state.config.data_dir);
    let replay = blocking_call_log("smdr replay", move || {
        let after = match since_id {
            Some(id) => id,
            None => crate::smdr_api::max_call_id(&db)?,
        };
        let pending = crate::smdr_api::count_after(&db, after)?;
        let cap = kxprov_api::QUERY_LIMIT_MAX;
        if pending > u64::from(cap) {
            Ok::<_, kxprov_api::SmdrApiError>((after, Vec::new(), pending))
        } else {
            Ok((after, crate::smdr_api::calls_after(&db, after, cap)?, 0))
        }
    })
    .await;
    let (after, calls, truncated) = match replay {
        Ok(r) => r,
        Err(body) => {
            write_response(&mut w, &err_response(env.id.clone(), body)).await?;
            return Ok(());
        }
    };
    let ack = Response {
        id: env.id.clone(),
        ok: true,
        result: Some(ResponseResult::SmdrSubscribed(kxprov_api::SmdrSubscribed {
            replay_after_id: after,
        })),
        error: None,
    };
    write_response(&mut w, &ack).await?;
    let mut events = kxprov_api::spawn_smdr_relay_with_alerts(
        calls,
        truncated,
        live,
        Some(alerts),
        std::time::Duration::from_secs(kxprov_api::SMDR_HEARTBEAT_SECS),
    );
    while let Some(event) = events.recv().await {
        let line = serde_json::to_string(&event)?;
        w.write_all(line.as_bytes()).await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
    }
    Ok(())
}

async fn write_response<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    resp: &Response,
) -> std::io::Result<()> {
    let line = serde_json::to_string(resp)?;
    w.write_all(line.as_bytes()).await?;
    w.write_all(b"\n").await?;
    w.flush().await
}

/// Runs a blocking call-log read off the async runtime and maps its typed error to the wire.
///
/// A task that panicked or was cancelled is a daemon fault, reported with the `internal`
/// code so it is never counted as a store failure or a busy store.
async fn blocking_call_log<T, F>(what: &'static str, read: F) -> Result<T, ApiErrorBody>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, kxprov_api::SmdrApiError> + Send + 'static,
{
    match tokio::task::spawn_blocking(read).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(api_err(
            kxprov_api::ApiErrorCode::CallLog(e),
            &e.to_string(),
        )),
        Err(join) => {
            tracing::warn!(%join, task = what, "call log task failed");
            Err(api_err(
                kxprov_api::ApiErrorCode::Internal,
                "call log task failed",
            ))
        }
    }
}

/// A refusal with `code` and `message` ([`ApiErrorBody::new`]). It takes only an
/// [`kxprov_api::ApiErrorCode`], so that every code the daemon answers with is one of
/// its variants; the one place a code comes as a string, a job's outcome, is turned
/// into one in [`map_outcome`].
pub(crate) fn api_err(code: kxprov_api::ApiErrorCode, message: &str) -> ApiErrorBody {
    ApiErrorBody::new(code, message)
}

/// The fixed message of a fault of the approval book. What the fault was is logged at
/// the daemon only, and never answered.
pub(crate) const APPROVAL_BOOK_FAULT: &str = "the approval book could not be read or written";

/// The answer to an error of the approval book. The book's limit of approvals an hour
/// or a day has its own code and tells how long to wait. A fault of the book, which
/// could not be read or written, is `internal` with a fixed message, and its detail is
/// logged here. Every other refusal has a code of its own. Every variant is named, so
/// that a new one has to be given its answer.
pub(crate) fn approval_refused(refused: &crate::approval::ApprovalError) -> ApiErrorBody {
    use crate::approval::ApprovalError;
    match refused {
        ApprovalError::RateLimit { retry_after_secs } => ApiErrorBody::with_retry_after(
            kxprov_api::ApiErrorCode::ApprovalRateLimited,
            refused.to_string(),
            Some(*retry_after_secs),
        ),
        ApprovalError::Io(_) | ApprovalError::Json(_) => {
            tracing::error!(fault = %refused, "approval book fault");
            api_err(kxprov_api::ApiErrorCode::Internal, APPROVAL_BOOK_FAULT)
        }
        ApprovalError::NotFound => api_err(
            kxprov_api::ApiErrorCode::ApprovalNotFound,
            &refused.to_string(),
        ),
        ApprovalError::Consumed => api_err(
            kxprov_api::ApiErrorCode::ApprovalConsumed,
            &refused.to_string(),
        ),
        ApprovalError::Expired => api_err(
            kxprov_api::ApiErrorCode::ApprovalExpired,
            &refused.to_string(),
        ),
        ApprovalError::ProfileMismatch => api_err(
            kxprov_api::ApiErrorCode::ApprovalProfileMismatch,
            &refused.to_string(),
        ),
        ApprovalError::SameApprover => api_err(
            kxprov_api::ApiErrorCode::ApproverMustDiffer,
            &refused.to_string(),
        ),
    }
}

/// The refusal of a step-up, and of a request that carries a grant, where this daemon
/// gives no grants. A request with a grant is allowed by its grant or not at all: it
/// is never passed on to be allowed by its token's scope.
pub(crate) fn step_up_unavailable() -> ApiErrorBody {
    api_err(
        kxprov_api::ApiErrorCode::StepUpUnavailable,
        "web apply is off at this daemon",
    )
}

/// The refusal of a request that names a plan by anything but a whole plan id
/// ([`kxprov_api::PlanId`]). It is given where the request is read, before any handler
/// has it, so it is the same whatever is at the path the name would have made.
fn not_a_plan_id() -> ApiErrorBody {
    api_err(
        kxprov_api::ApiErrorCode::InvalidPlanId,
        "plan_id must be the plan's whole id: 32 hex digits in lower case",
    )
}

/// The fixed message of a fault of the daemon's own files. What the fault was is
/// logged at the daemon only, and never answered.
pub(crate) const FILE_FAULT: &str = "the daemon could not read or write a file of its own";

/// The fixed message of a job that ended before it answered.
pub(crate) const JOB_ENDED_UNANSWERED: &str = "a job of the daemon ended before it answered";

/// The answer to a fault of one of the daemon's own files: `internal` with a fixed
/// message. The fault is logged here, with what was being done, and is not answered.
pub(crate) fn file_fault(doing: &'static str, fault: &dyn std::fmt::Display) -> ApiErrorBody {
    tracing::error!(%fault, doing, "file fault");
    api_err(kxprov_api::ApiErrorCode::Internal, FILE_FAULT)
}

/// The fixed message of a line to the phone system that did not open.
pub(crate) const PBX_TRANSPORT_FAULT: &str = "the phone system's line could not be opened";

/// The fixed message of a phone system that did not sign on or give a table.
pub(crate) const PBX_PROTOCOL_FAULT: &str = "the phone system did not answer as expected";

/// The answer to the check that the phone system's records are those a plan was made
/// against. Only records that differ are `live_base_changed`. A line that did not open
/// is `transport`, a phone system that did not answer is `protocol`, each with a fixed
/// message and its detail logged here, and the plan store's refusal or fault is
/// [`plan_refused`]'s answer. Every variant is named.
pub(crate) fn live_base_refused(refused: &crate::plan_live::LiveBaseError) -> ApiErrorBody {
    use crate::plan_live::LiveBaseError;
    match refused {
        LiveBaseError::Plan(plan) => plan_refused(plan),
        LiveBaseError::Transport(_) => {
            tracing::warn!(fault = %refused, "live base check");
            api_err(kxprov_api::ApiErrorCode::Transport, PBX_TRANSPORT_FAULT)
        }
        LiveBaseError::Protocol(_) | LiveBaseError::ShortTable { .. } => {
            tracing::warn!(fault = %refused, "live base check");
            api_err(kxprov_api::ApiErrorCode::Protocol, PBX_PROTOCOL_FAULT)
        }
        LiveBaseError::Changed => api_err(
            kxprov_api::ApiErrorCode::LiveBaseChanged,
            &refused.to_string(),
        ),
    }
}

/// The fixed message of a fault of the plan store. What the fault was is logged at the
/// daemon only, and never answered.
pub(crate) const PLAN_STORE_FAULT: &str = "the plan store could not be read or written";

/// The answer to an error of the plan store. Each refusal has a code of its own. A
/// fault of the store (a file that could not be read or written, a plan file whose id
/// is not its name's, no random id to be had) is `internal` with a fixed message, and
/// its detail is logged here. Every variant is named, so that a new one has to be given
/// its answer.
pub(crate) fn plan_refused(refused: &crate::plan_store::PlanError) -> ApiErrorBody {
    use crate::plan_store::PlanError;
    let code = match refused {
        PlanError::NotFound => kxprov_api::ApiErrorCode::PlanNotFound,
        PlanError::Expired => kxprov_api::ApiErrorCode::PlanExpired,
        PlanError::AlreadyApplied => kxprov_api::ApiErrorCode::PlanAlreadyApplied,
        PlanError::TokenMismatch => kxprov_api::ApiErrorCode::PlanOfAnotherToken,
        PlanError::DiffMismatch => kxprov_api::ApiErrorCode::PlanHashMismatch,
        PlanError::ProfileMismatch => kxprov_api::ApiErrorCode::PlanProfileMismatch,
        PlanError::AmbiguousPrefix => kxprov_api::ApiErrorCode::AmbiguousPlanPrefix,
        PlanError::InvalidRef => kxprov_api::ApiErrorCode::InvalidPlanId,
        PlanError::Io(_) | PlanError::Json(_) | PlanError::IdMismatch | PlanError::Random => {
            tracing::error!(fault = %refused, "plan store fault");
            return api_err(kxprov_api::ApiErrorCode::Internal, PLAN_STORE_FAULT);
        }
    };
    api_err(code, &refused.to_string())
}

/// The id a refusal is sent under where the line it answers gave none that could be
/// read.
const NO_REQUEST_ID: &str = "0";

/// What is said of a line that did not read: the kind of fault, and where on the line
/// it was found. None of the reader's own words are passed on. They can repeat what
/// the line held, such as a string where an object was expected, and a line may hold a
/// password or a grant.
fn what_did_not_read(cause: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let fault = match cause.classify() {
        Category::Syntax => "is not JSON",
        Category::Eof => "ends before its JSON does",
        Category::Data => "is not a request this daemon reads",
        Category::Io => "could not be read",
    };
    match (cause.line(), cause.column()) {
        (0, _) => format!("the line {fault}"),
        (line, column) => format!("the line {fault} (line {line}, column {column})"),
    }
}

/// What the daemon answers to a line it did not take as a request
/// ([`kxprov_api::read_request`]). A line that is no envelope has no id to answer
/// under and is answered under [`NO_REQUEST_ID`]. Every other refusal is answered under
/// the request's own id: `invalid_plan_id` for a plan named by something that is not a
/// plan id, and `bad_request` for anything else, with what kind of fault it was and
/// where ([`what_did_not_read`]).
fn the_answer_to_a_line_not_taken(refused: &kxprov_api::RequestRefused) -> Response {
    let error = match refused {
        kxprov_api::RequestRefused::PlanId { .. } => not_a_plan_id(),
        kxprov_api::RequestRefused::Envelope(cause)
        | kxprov_api::RequestRefused::Request { cause, .. } => api_err(
            kxprov_api::ApiErrorCode::BadRequest,
            &what_did_not_read(cause),
        ),
        _ => api_err(
            kxprov_api::ApiErrorCode::BadRequest,
            "the line did not read as a request",
        ),
    };
    err_response(refused.id().unwrap_or(NO_REQUEST_ID).to_owned(), error)
}

/// The most of a gateway's audit tag that reaches the log, in bytes.
const AUDIT_TAG_LOGGED_BYTES: usize = 128;

/// A gateway's audit tag as it is logged. The tag is whatever the peer sent, so it is
/// not written to the log as it came: every control character is taken out, and every
/// whitespace character but the plain space, so that nothing in it can end a log line
/// and begin another, and what is left is cut to [`AUDIT_TAG_LOGGED_BYTES`] at a
/// character boundary.
fn audit_tag_as_logged(tag: &str) -> String {
    let mut logged = String::new();
    let kept = tag
        .chars()
        .filter(|c| *c == ' ' || !(c.is_control() || c.is_whitespace()));
    for c in kept {
        if logged.len() + c.len_utf8() > AUDIT_TAG_LOGGED_BYTES {
            break;
        }
        logged.push(c);
    }
    logged
}

/// Logs the tag a gateway sent with a request, as [`audit_tag_as_logged`] gives it.
/// The tag names the gateway's caller to whoever reads the log and authorizes nothing.
/// `whole` is false where the tag was cut or had characters taken out.
fn log_the_audit_tag(tag: &str) {
    let audit = audit_tag_as_logged(tag);
    tracing::info!(
        %audit,
        whole = audit == tag,
        "gateway audit (not used for authorization)"
    );
}

async fn dispatch(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    env: &RequestEnvelope,
) -> Response {
    let id = env.id.clone();
    if let Some(tag) = &env.audit {
        log_the_audit_tag(tag);
    }
    let role = state.peer_policy.role(cred);
    let lock_in_force = state.locked.in_force();
    let locked = lock_in_force.locked;

    let result = match &env.body {
        RequestBody::Status => Ok(ResponseResult::Status(
            status_snapshot(state, lock_in_force).await,
        )),
        RequestBody::ReadFields { params } => {
            let token = match require_access(state, cred, role, &env.auth, Scope::Read) {
                Ok(t) => t,
                Err(e) => return err_response(id, e),
            };
            run_job(
                state,
                JobKind::ReadFields {
                    params: params.clone(),
                },
                Some(token),
            )
            .await
        }
        RequestBody::PlanChange { params } => {
            let token = match require_access(state, cred, role, &env.auth, Scope::Plan) {
                Ok(t) => t,
                Err(e) => return err_response(id, e),
            };
            let token = match require_bearer_token(token) {
                Ok(t) => t,
                Err(e) => return err_response(id, e),
            };
            run_plan(state, params.clone(), token).await
        }
        RequestBody::SubmitApproval { params } => {
            if let Some(carried) = &params.grant {
                let answer =
                    crate::step_up::approve_on_a_grant(state, cred, &env.auth, params, carried)
                        .await;
                return match answer {
                    Ok(result) => Response {
                        id,
                        ok: true,
                        result: Some(result),
                        error: None,
                    },
                    Err(e) => err_response(id, e),
                };
            }
            let approver = match require_access(state, cred, role, &env.auth, Scope::Approve) {
                Ok(t) => t,
                Err(e) => return err_response(id, e),
            };
            let approver = match require_bearer_token(approver) {
                Ok(t) => t,
                Err(e) => return err_response(id, e),
            };
            submit_approval(state, params, approver).await
        }
        RequestBody::SetMode { params } => set_mode(state, cred, params.clone()).await,
        RequestBody::BackupNow { params } => {
            if let Err(e) = require_backup_access(state, cred, role, &env.auth) {
                return err_response(id, e);
            }
            let label = match Label::for_note(params.note.as_deref()) {
                Ok(label) => label,
                Err(not_a_label) => {
                    return err_response(
                        id,
                        api_err(
                            kxprov_api::ApiErrorCode::BadNote,
                            &bad_note_message(&not_a_label),
                        ),
                    )
                }
            };
            let mode = state
                .mode
                .read_stored_mode()
                .unwrap_or(OperationalMode::Production);
            run_job(
                state,
                JobKind::BackupNow {
                    operational_mode: mode,
                    label,
                },
                None,
            )
            .await
        }
        RequestBody::ListBackups => {
            if let Err(e) = require_access(state, cred, role, &env.auth, Scope::Read) {
                return err_response(id, e);
            }
            list_backups(state).await
        }
        RequestBody::ApplyPlan { params } => {
            if let Some(carried) = &params.grant {
                let on_a_grant =
                    match crate::step_up::apply_on_a_grant(state, cred, &env.auth, params, carried)
                        .await
                    {
                        Ok(on_a_grant) => on_a_grant,
                        Err(e) => return err_response(id, e),
                    };
                let gateway = on_a_grant.gateway.clone();
                return match apply_plan(state, params, gateway, locked, Some(on_a_grant)).await {
                    Ok(result) => Response {
                        id,
                        ok: true,
                        result: Some(result),
                        error: None,
                    },
                    Err(e) => err_response(id, e),
                };
            }
            let token = match require_access(state, cred, role, &env.auth, Scope::Write) {
                Ok(t) => t,
                Err(e) => return err_response(id, e),
            };
            let token = match require_bearer_token(token) {
                Ok(t) => t,
                Err(e) => return err_response(id, e),
            };
            apply_plan(state, params, token, locked, None).await
        }
        RequestBody::ApplyStatus { params } => {
            if let Err(e) = require_access(state, cred, role, &env.auth, Scope::Read) {
                return err_response(id, e);
            }
            crate::apply_status::apply_status(state, params, locked)
                .await
                .map(ResponseResult::ApplyStatus)
        }
        RequestBody::Unlock { params } => unlock(state, cred, params.clone()).await,
        RequestBody::StepUp { params } => {
            crate::step_up::step_up(state, cred, &env.auth, params).await
        }
        RequestBody::StepUpReset => crate::step_up::reset(state, cred),
        RequestBody::Whoami => whoami(state, role, &env.auth).await,
        RequestBody::SmdrQuery { params } => {
            if let Err(e) = require_access(state, cred, role, &env.auth, Scope::CallLog) {
                return err_response(id, e);
            }
            smdr_query(state, params.clone()).await
        }
        RequestBody::SmdrStatus => {
            let with_counters =
                require_access(state, cred, role, &env.auth, Scope::CallLog).is_ok();
            if !with_counters {
                if let Err(e) = require_access(state, cred, role, &env.auth, Scope::Read) {
                    return err_response(id, e);
                }
            }
            smdr_status(state, with_counters).await
        }
        RequestBody::SmdrSubscribe { .. } => Err(api_err(
            kxprov_api::ApiErrorCode::BadRequest,
            "smdr_subscribe is served only as the first request on a connection",
        )),
        #[cfg(feature = "sim-fault-triggers")]
        RequestBody::SimTriggerBusy { params } => {
            sim_trigger_busy(state, cred, role, &env.auth, params).await
        }
        #[cfg(feature = "sim-fault-triggers")]
        RequestBody::SimTriggerGoliathCopyFail => {
            sim_trigger_goliath_copy_fail(state, cred, role, &env.auth).await
        }
        #[cfg(all(kxprov_api_sim, not(feature = "sim-fault-triggers")))]
        RequestBody::SimTriggerBusy { .. } => Err(method_not_built("sim_trigger_busy")),
        #[cfg(all(kxprov_api_sim, not(feature = "sim-fault-triggers")))]
        RequestBody::SimTriggerGoliathCopyFail => {
            Err(method_not_built("sim_trigger_goliath_copy_fail"))
        }
    };

    match result {
        Ok(r) => Response {
            id,
            ok: true,
            result: Some(r),
            error: None,
        },
        Err(e) => err_response(id, e),
    }
}

#[cfg(all(kxprov_api_sim, not(feature = "sim-fault-triggers")))]
fn method_not_built(method: &str) -> ApiErrorBody {
    api_err(
        kxprov_api::ApiErrorCode::BadRequest,
        &format!("unknown method {method:?}: not built into this daemon"),
    )
}

fn err_response(id: String, e: ApiErrorBody) -> Response {
    Response {
        id,
        ok: false,
        result: None,
        error: Some(e),
    }
}

async fn whoami(
    state: &ApiState,
    role: PeerRole,
    auth: &Option<RequestAuth>,
) -> Result<ResponseResult, ApiErrorBody> {
    if role == PeerRole::ReadOnly {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "read-only peer",
        ));
    }
    let auth = auth
        .as_ref()
        .ok_or_else(|| api_err(kxprov_api::ApiErrorCode::TokenRequired, "bearer required"))?;
    let now = now_ms();
    let verified = state
        .tokens
        .verify_bearer_identity(&auth.bearer, now)
        .map_err(token_error_to_api)?;
    Ok(ResponseResult::Whoami(WhoamiResult {
        token_id: verified.id,
        scopes: verified.scopes,
    }))
}

#[cfg(feature = "sim-fault-triggers")]
async fn sim_runtime_allowed(state: &ApiState) -> Result<(), ApiErrorBody> {
    if state.config.transport != crate::config::TransportKind::Sim {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "sim transport only",
        ));
    }
    let profile = *state.profile.read().await;
    if profile != Profile::Sim && profile != Profile::Test {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "sim/test profile only",
        ));
    }
    Ok(())
}

#[cfg(feature = "sim-fault-triggers")]
async fn sim_trigger_busy(
    state: &ApiState,
    cred: PeerCred,
    role: PeerRole,
    auth: &Option<RequestAuth>,
    params: &kxprov_api::SimTriggerBusyParams,
) -> Result<ResponseResult, ApiErrorBody> {
    sim_trigger_access(state, cred, role, auth).await?;
    let Some(pbx) = state.config.sim_pbx.as_ref() else {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "no sim transport",
        ));
    };
    if params.frames == 0 {
        return Err(api_err(
            kxprov_api::ApiErrorCode::BadRequest,
            "frames must be > 0",
        ));
    }
    pbx.lock()
        .expect("sim pbx lock")
        .inject(kxtd1232_sim::Fault::Busy {
            frames: params.frames,
        });
    Ok(ResponseResult::SimTrigger(kxprov_api::SimTriggerResult {
        ok: true,
    }))
}

#[cfg(feature = "sim-fault-triggers")]
async fn sim_trigger_goliath_copy_fail(
    state: &ApiState,
    cred: PeerCred,
    role: PeerRole,
    auth: &Option<RequestAuth>,
) -> Result<ResponseResult, ApiErrorBody> {
    sim_trigger_access(state, cred, role, auth).await?;
    state.goliath.trigger_next_copy_fail();
    Ok(ResponseResult::SimTrigger(kxprov_api::SimTriggerResult {
        ok: true,
    }))
}

#[cfg(feature = "sim-fault-triggers")]
async fn sim_trigger_access(
    state: &ApiState,
    cred: PeerCred,
    role: PeerRole,
    auth: &Option<RequestAuth>,
) -> Result<(), ApiErrorBody> {
    sim_runtime_allowed(state).await?;
    if state.peer_policy.is_admin(cred) {
        return Ok(());
    }
    require_access(state, cred, role, auth, Scope::Write).map(|_| ())
}

fn verify_bearer(
    state: &ApiState,
    auth: &RequestAuth,
    need: Scope,
) -> Result<TokenId, ApiErrorBody> {
    let now = now_ms();
    state
        .tokens
        .verify_bearer(&auth.bearer, now, need)
        .map(|v| v.id)
        .map_err(token_error_to_api)
}

pub(crate) fn token_error_to_api(e: TokenError) -> ApiErrorBody {
    match e {
        TokenError::Unauthorized | TokenError::Revoked | TokenError::Expired => {
            api_err(kxprov_api::ApiErrorCode::Unauthorized, "invalid bearer")
        }
        TokenError::ScopeDenied => {
            api_err(kxprov_api::ApiErrorCode::Forbidden, "token scope denied")
        }
        TokenError::StoreUnavailable => {
            api_err(kxprov_api::ApiErrorCode::Token, "token store unavailable")
        }
        TokenError::InsecurePermissions | TokenError::Invalid(_) => api_err(
            kxprov_api::ApiErrorCode::Token,
            "invalid tokens configuration",
        ),
        TokenError::Io(err) => file_fault("reading the tokens", &err),
        TokenError::Json(err) => file_fault("reading the tokens", &err),
    }
}

fn require_access(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    role: PeerRole,
    auth: &Option<RequestAuth>,
    need: Scope,
) -> Result<JobPrincipal, ApiErrorBody> {
    match role {
        PeerRole::Gateway => {
            let auth = auth.as_ref().ok_or_else(|| {
                api_err(kxprov_api::ApiErrorCode::TokenRequired, "bearer required")
            })?;
            verify_bearer(state, auth, need).map(JobPrincipal::Token)
        }
        PeerRole::Admin => {
            if need == Scope::Read && auth.is_none() {
                return Ok(JobPrincipal::SyntheticRoot);
            }
            let auth = auth.as_ref().ok_or_else(|| {
                api_err(kxprov_api::ApiErrorCode::TokenRequired, "bearer required")
            })?;
            verify_bearer(state, auth, need).map(JobPrincipal::Token)
        }
        PeerRole::ReadOnly => {
            if need != Scope::Read {
                return Err(api_err(
                    kxprov_api::ApiErrorCode::Forbidden,
                    "read-only peer",
                ));
            }
            Ok(JobPrincipal::SyntheticLocal { uid: cred.uid })
        }
    }
}

fn smdr_disabled() -> ApiErrorBody {
    let e = kxprov_api::SmdrApiError::Disabled;
    api_err(kxprov_api::ApiErrorCode::CallLog(e), &e.to_string())
}

async fn smdr_query(
    state: &ApiState,
    params: kxprov_api::SmdrQueryParams,
) -> Result<ResponseResult, ApiErrorBody> {
    if !state.config.smdr.enabled {
        return Err(smdr_disabled());
    }
    let db = crate::smdr_api::db_path(&state.config.data_dir);
    let journal = crate::smdr_api::lease_journal_path(&state.config.data_dir);
    blocking_call_log("smdr query", move || {
        crate::smdr_api::query(&db, &journal, &params)
    })
    .await
    .map(ResponseResult::SmdrPage)
}

/// Banner state from the port's `mode()`/`holder()` and the reader's own report; no serial I/O.
///
/// `mode()` and `holder()` are two reads, so a lease released between them yields
/// `Programming` with no holder; the banner then shows an empty job id rather than failing,
/// and the next status poll shows the port listening again.
pub fn port_mode_view(state: &ApiState) -> kxprov_api::PortModeView {
    use kxprov_api::{DownReason, PortModeView};
    if !state.config.smdr.enabled {
        return PortModeView::Disabled;
    }
    if state.port.mode() == crate::port::PortMode::Programming {
        return PortModeView::PausedForProgramming {
            job_id: state.port.holder().unwrap_or_default(),
        };
    }
    let live = state.smdr.snapshot();
    if !live.running {
        PortModeView::Down {
            reason: DownReason::ReaderNotRunning,
        }
    } else if live.link_down {
        PortModeView::Down {
            reason: DownReason::LinkDown,
        }
    } else {
        PortModeView::Listening
    }
}

fn local_midnight_utc() -> String {
    use chrono::{Local, TimeZone};
    let midnight = Local::now().date_naive().and_time(chrono::NaiveTime::MIN);
    Local
        .from_local_datetime(&midnight)
        .earliest()
        .map(|t| t.with_timezone(&chrono::Utc))
        .unwrap_or_else(chrono::Utc::now)
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

async fn smdr_status(
    state: &ApiState,
    with_counters: bool,
) -> Result<ResponseResult, ApiErrorBody> {
    let port_mode = port_mode_view(state);
    let live = state.smdr.snapshot();
    if !with_counters || !state.config.smdr.enabled {
        return Ok(ResponseResult::SmdrStatus(kxprov_api::SmdrStatus {
            port_mode,
            counters: None,
            alerts: live.alerts,
            cts: live.cts,
        }));
    }
    let db = crate::smdr_api::db_path(&state.config.data_dir);
    let since = local_midnight_utc();
    match blocking_call_log("smdr status", move || {
        crate::smdr_api::store_counters(&db, &since)
    })
    .await
    {
        Ok((lines_today, unparsed_count, last_line_at)) => {
            Ok(ResponseResult::SmdrStatus(kxprov_api::SmdrStatus {
                port_mode,
                counters: Some(kxprov_api::SmdrCounters {
                    last_byte_at: live.last_byte_at,
                    last_line_at,
                    lines_today,
                    unparsed_count,
                    header_mismatch_count: live.header_mismatch_count,
                }),
                alerts: live.alerts,
                cts: live.cts,
            }))
        }
        Err(body) => Err(body),
    }
}

fn require_bearer_token(principal: JobPrincipal) -> Result<TokenId, ApiErrorBody> {
    match principal {
        JobPrincipal::Token(id) => Ok(id),
        _ => Err(api_err(
            kxprov_api::ApiErrorCode::TokenRequired,
            "bearer required",
        )),
    }
}

fn require_backup_access(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    role: PeerRole,
    auth: &Option<RequestAuth>,
) -> Result<(), ApiErrorBody> {
    if role == PeerRole::Admin && auth.is_none() {
        return Ok(());
    }
    require_access(state, cred, role, auth, Scope::Write)
        .and_then(require_bearer_token)
        .map(|_| ())
}

async fn status_snapshot(
    state: &ApiState,
    lock_in_force: crate::locked::LockedState,
) -> kxprov_api::StatusResponse {
    let locked = lock_in_force.locked;
    let gates = state.gates.read().await;
    state.transition.maybe_fire_alert();
    let profile = *state.profile.read().await;
    let effective = state.mode.effective(profile);
    let locked_alert = if locked {
        let st = lock_in_force;
        let now = chrono::Utc::now();
        let may_fire = crate::alert::locked_alert_may_fire_utc(now);
        if may_fire && !st.alert_sent {
            crate::discard::mark_locked_alert_sent_best_effort(&state.locked);
            tracing::warn!(
                reason = %st.reason,
                job_id = ?st.job_id,
                "LOCKED alert (quiet hours ended)"
            );
        }
        let st = state.locked.load().ok().unwrap_or(st);
        Some(kxprov_api::LockedAlertStatus {
            held: !may_fire,
            may_fire,
            sent: st.alert_sent,
        })
    } else {
        None
    };
    kxprov_api::StatusResponse {
        profile,
        mode: kxprov_api::DaemonMode::Simulator,
        operational_mode: effective.operational,
        transport: state.transport_label.clone(),
        gates: kxprov_api::GateFlags {
            live_writes_approved: gates.config.live_writes_approved,
            locked,
        },
        locked_alert,
        queue_depth: state.queue.depth().await,
        active_job: state.queue.active().await,
        web_apply: Some(match state.tokens.gateway_token() {
            Ok(gateway) => {
                state.step_up.note_the_tokens(None);
                state.step_up.web_apply(&gateway)
            }
            Err(why) => {
                state.step_up.note_the_tokens(Some(&why));
                kxprov_api::WebApply::Off {
                    reason: kxprov_api::WebApplyOff::TokensUnavailable,
                }
            }
        }),
    }
}

async fn list_backups(state: &ApiState) -> Result<ResponseResult, ApiErrorBody> {
    let list = state
        .backups
        .list_with_labels()
        .map_err(|e| file_fault("listing backups", &e))?;
    let backups = list
        .into_iter()
        .map(|(meta, label)| backup_info(&meta, label, &state.backups, &state.goliath))
        .collect();
    Ok(ResponseResult::ListBackups(kxprov_api::ListBackupsResult {
        backups,
    }))
}

async fn run_plan(
    state: &ApiState,
    params: PlanChangeParams,
    token: TokenId,
) -> Result<ResponseResult, ApiErrorBody> {
    let now = now_ms();
    let (_job_id, rx) = state
        .queue
        .enqueue(
            JobKind::PlanChange {
                params,
                token_id: token.clone(),
            },
            Some(JobPrincipal::Token(token)),
            now,
        )
        .await
        .map_err(queue_err)?;
    map_outcome(
        rx.await
            .map_err(|_| api_err(kxprov_api::ApiErrorCode::Internal, JOB_ENDED_UNANSWERED))?,
    )
}

async fn submit_approval(
    state: &ApiState,
    params: &SubmitApprovalParams,
    approver: TokenId,
) -> Result<ResponseResult, ApiErrorBody> {
    let plan_id = state
        .plans
        .resolve_plan_ref(&params.plan_id)
        .map_err(|e| match e {
            crate::plan_store::PlanError::AmbiguousPrefix => api_err(
                kxprov_api::ApiErrorCode::AmbiguousPlanPrefix,
                "plan prefix matches more than one plan",
            ),
            crate::plan_store::PlanError::InvalidRef => api_err(
                kxprov_api::ApiErrorCode::InvalidPlanId,
                "plan_id must be 32-hex id or 8-hex prefix",
            ),
            other => plan_refused(&other),
        })?;
    let rec = state.plans.get(&plan_id).map_err(|e| plan_refused(&e))?;
    if rec.diff_hash != params.diff_hash {
        return Err(api_err(
            kxprov_api::ApiErrorCode::PlanHashMismatch,
            "diff hash mismatch",
        ));
    }
    let runtime_profile = *state.profile.read().await;
    if params.profile != runtime_profile {
        return Err(api_err(
            kxprov_api::ApiErrorCode::PlanProfileMismatch,
            "profile mismatch",
        ));
    }
    if rec.profile != params.profile {
        return Err(api_err(
            kxprov_api::ApiErrorCode::PlanProfileMismatch,
            "plan profile mismatch",
        ));
    }
    let now = now_ms();
    let approval = state
        .approvals
        .submit(
            plan_id,
            params.diff_hash.clone(),
            params.profile,
            &rec.creator_token,
            approver,
            now,
        )
        .map_err(|e| approval_refused(&e))?;
    Ok(ResponseResult::SubmitApproval(SubmitApprovalResult {
        approval,
    }))
}

/// Prefix of the port-lease holder id for the apply preflight live diff check.
pub(crate) const APPLY_PREFLIGHT_HOLDER: &str = "apply-preflight-diff-verify";

/// Returns a fresh per-request lease holder id for an apply preflight, so the lease journal
/// can tell concurrent or repeated requests apart (#74).
pub(crate) fn apply_preflight_holder() -> String {
    format!("{APPLY_PREFLIGHT_HOLDER}-{}", crate::queue::next_job_id())
}

/// The code of a move to production that did not verify. Each is answered to the
/// admin CLI only ([`kxprov_api::Audience::Admin`]). Every variant is named, so that a
/// new one has to be given its code.
fn transition_refused(e: &crate::transition::TransitionError) -> kxprov_api::ApiErrorCode {
    use crate::transition::TransitionError as T;
    match e {
        T::Mismatch => kxprov_api::ApiErrorCode::TransitionMismatch,
        T::NoDigest => kxprov_api::ApiErrorCode::TransitionNoBackup,
        T::Protocol(_) | T::Backup(_) | T::Transport(_) | T::BlockPersist(_) | T::Table(_) => {
            kxprov_api::ApiErrorCode::Transition
        }
    }
}

async fn set_mode(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    params: SetModeParams,
) -> Result<ResponseResult, ApiErrorBody> {
    if !state.peer_policy.is_admin(cred) {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "root admin required",
        ));
    }
    if !state.queue.is_idle().await {
        return Err(api_err(kxprov_api::ApiErrorCode::Busy, "daemon not idle"));
    }
    if params.mode == OperationalMode::Production {
        if let Err(e) = crate::transition::verify_enter_production_or_block(
            &state.config,
            &state.port,
            &state.backups,
            &state.transition,
        ) {
            return Err(api_err(transition_refused(&e), &e.to_string()));
        }
        crate::discard::transition_clear_after_verified_production(&state.transition);
    }
    let (effective, profile, counter) = state
        .mode
        .set_operational(params.mode, params.profile, true)
        .map_err(|e| api_err(kxprov_api::ApiErrorCode::Mode, &e.to_string()))?;
    *state.profile.write().await = profile;
    Ok(ResponseResult::SetMode(SetModeResult {
        mode: effective.operational,
        profile,
        counter,
    }))
}

/// Queues the apply of a plan, asked under `token`. Where it came from the web,
/// `on_a_grant` is the grant it was checked on, which is spent last, after every check
/// and the approval and just before the job is queued; it is given back, with the time
/// it had, if the job is not queued after all.
async fn apply_plan(
    state: &ApiState,
    params: &ApplyPlanParams,
    token: TokenId,
    locked: bool,
    on_a_grant: Option<crate::step_up::ApplyOnAGrant>,
) -> Result<ResponseResult, ApiErrorBody> {
    let now = now_ms();
    let profile = *state.profile.read().await;
    let live_writes = state.gates.read().await.config.live_writes_approved;
    if let Some(gate) = prod_write_gate(
        profile,
        state.config.transport == crate::config::TransportKind::Serial,
        locked,
        live_writes,
        state.transition.writes_blocked(),
    ) {
        let refused = gate.refused();
        return Err(api_err(refused.request_code, refused.message));
    }
    state
        .plans
        .verify_for_apply(&params.plan_id, &params.diff_hash, profile, &token, now)
        .map_err(|e| plan_refused(&e))?;

    verify_live_diff_hash(
        &state.config,
        &state.port,
        &apply_preflight_holder(),
        profile,
        &state.plans,
        &params.plan_id,
        &params.diff_hash,
    )
    .map_err(|e| live_base_refused(&e))?;

    let operational = state.mode.effective(profile).operational;
    let needs_approval = write_approval_required(profile, operational);
    if needs_approval
        && !state
            .approvals
            .has_active(&params.plan_id, &params.diff_hash, profile, now)
            .map_err(|e| approval_refused(&e))?
    {
        return Ok(ResponseResult::ApplyApprovalRequired(
            kxprov_api::ApplyApprovalRequiredResult {
                plan_id: params.plan_id.clone(),
                diff_hash: params.diff_hash.clone(),
                status: kxprov_api::ApplyPlanAwaitingStatus::ApprovalRequired,
            },
        ));
    }

    let mut approval_lease = None;
    if needs_approval {
        approval_lease = Some(
            state
                .approvals
                .consume(&params.plan_id, &params.diff_hash, profile, now)
                .map_err(|e| approval_refused(&e))?,
        );
    }

    let mut grant_lease = None;
    let mut web = None;
    if let Some(on_a_grant) = on_a_grant {
        match state.step_up.grants().spend(
            on_a_grant.grant.expose(),
            &on_a_grant.binding,
            std::time::Instant::now(),
        ) {
            Ok(lease) => {
                web = Some(crate::principal::WebAdmin {
                    session: on_a_grant.binding.session.clone(),
                    grant: lease.id().clone(),
                });
                grant_lease = Some(lease);
            }
            Err(why) => {
                state.step_up.audited_grant_refused(
                    crate::grants::Purpose::Apply,
                    &params.plan_id,
                    &on_a_grant.binding.session,
                    why,
                );
                if let Some(lease) = approval_lease {
                    if let Err(e) = state.approvals.release_consumed(lease) {
                        tracing::error!(error = %e, "approval rollback failed after a grant was refused");
                    }
                }
                return Err(crate::step_up::grant_invalid());
            }
        }
    }

    let queued = state
        .queue
        .enqueue_or_hand_back(
            JobKind::ApplyPlan(ApplyRequest {
                plan_id: params.plan_id.clone(),
                diff_hash: params.diff_hash.clone(),
                token_id: token.clone(),
                web,
                approval: approval_lease,
            }),
            Some(JobPrincipal::Token(token)),
            now,
        )
        .await;
    if let (Err(_), Some(lease)) = (&queued, grant_lease) {
        state
            .step_up
            .grants()
            .give_back(lease, std::time::Instant::now());
    }
    let (job_id, _rx) = match queued {
        Ok(queued) => queued,
        Err(NotQueued {
            error,
            kind:
                JobKind::ApplyPlan(ApplyRequest {
                    approval: Some(lease),
                    ..
                }),
        }) => {
            return Err(rollback_apply_approval_after_enqueue_fail(
                &state.approvals,
                lease,
                error,
            ))
        }
        Err(NotQueued { error, .. }) => return Err(queue_err(error)),
    };

    Ok(ResponseResult::Job(kxprov_api::JobRef { job_id }))
}

async fn unlock(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    params: UnlockParams,
) -> Result<ResponseResult, ApiErrorBody> {
    if !state.peer_policy.is_admin(cred) {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "root admin required",
        ));
    }
    tracing::info!(
        reason = %params.reason,
        job_id = %params.job_id,
        "root unlock clearing LOCKED state (reason/job_id not persisted)"
    );
    state
        .locked
        .clear()
        .map_err(|e| file_fault("clearing LOCKED", &e))?;
    Ok(ResponseResult::Unlock(UnlockResult { unlocked: true }))
}

fn queue_err_message(e: QueueError) -> &'static str {
    match e {
        QueueError::RateLimit => "per-token queue or rate cap exceeded",
        QueueError::Shutdown => "daemon shutting down",
    }
}

fn queue_err(e: QueueError) -> ApiErrorBody {
    api_err(
        match e {
            QueueError::RateLimit => kxprov_api::ApiErrorCode::QueueFull,
            QueueError::Shutdown => kxprov_api::ApiErrorCode::ShuttingDown,
        },
        queue_err_message(e),
    )
}

fn rollback_apply_approval_after_enqueue_fail(
    approvals: &ApprovalBook,
    lease: crate::approval::ConsumedApproval,
    queue: QueueError,
) -> ApiErrorBody {
    if let Err(e) = approvals.release_consumed(lease) {
        tracing::error!(error = %e, "approval rollback failed after enqueue failure");
        return api_err(
            kxprov_api::ApiErrorCode::Internal,
            "the apply was not queued, and its approval could not be given back",
        );
    }
    queue_err(queue)
}

/// What a caller is told when the note it sent with a backup is not a label. No backup
/// is taken. The message says the rule and never repeats the note.
fn bad_note_message(why: &LabelError) -> String {
    format!("the note is not a label, and no backup was taken: {why}")
}

async fn run_job(
    state: &ApiState,
    kind: JobKind,
    principal: Option<JobPrincipal>,
) -> Result<ResponseResult, ApiErrorBody> {
    let (_job_id, rx) = state
        .queue
        .enqueue(kind, principal, now_ms())
        .await
        .map_err(queue_err)?;
    let outcome = rx
        .await
        .map_err(|_| api_err(kxprov_api::ApiErrorCode::Internal, JOB_ENDED_UNANSWERED))?;
    map_outcome(outcome)
}

fn map_outcome(outcome: JobOutcome) -> Result<ResponseResult, ApiErrorBody> {
    match outcome {
        JobOutcome::ReadFields(r) => Ok(ResponseResult::ReadFields(r)),
        JobOutcome::PlanChange(r) => Ok(ResponseResult::PlanChange(r)),
        JobOutcome::BackupNow(r) => Ok(ResponseResult::BackupNow(*r)),
        JobOutcome::ApplyPlan { .. } => Err(api_err(
            kxprov_api::ApiErrorCode::Internal,
            "apply uses job_id response",
        )),
        JobOutcome::Restore(_) => Err(api_err(
            kxprov_api::ApiErrorCode::Internal,
            "restore uses job_id response",
        )),
        JobOutcome::Err { code, message } => Err(api_err(job_code_answered(&code), &message)),
    }
}

/// The code a job's outcome is answered with. A job's outcome holds its code as a
/// string, as its record does, so this is the one place a code comes to [`api_err`] as
/// one. A string that is no code, or a code no job's caller is answered with (the admin
/// CLI's or a client's own, [`kxprov_api::ApiErrorCode::to_the_gateway`]), is answered
/// `internal`, and logged: it fails closed, and is never passed on.
fn job_code_answered(code: &str) -> kxprov_api::ApiErrorCode {
    match kxprov_api::ApiErrorCode::from_code(code) {
        Some(known) if known.to_the_gateway() => known,
        _ => {
            tracing::warn!(code, "a job ended with a code no job is answered with");
            kxprov_api::ApiErrorCode::Internal
        }
    }
}

#[cfg(all(test, feature = "test-util"))]
mod apply_plan_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::approval::ApprovalBook;
    use crate::backup::BackupStore;
    use crate::config::Config;
    use crate::gates::GateState;
    use crate::goliath::GoliathQueue;
    use crate::mode::ModeStore;
    use crate::peer::PeerPolicy;
    use crate::plan_store::{PlanSnapshot, PlanStore};
    use crate::test_util;
    use crate::transport::open;
    use kxprov_api::{ApplyPlanParams, Profile, TokenId};
    use kxtd1232::frame::Access;
    use kxtd1232::{build_plan, field_patch, FieldKind, Granularity};
    use std::sync::Arc;
    use tokio::sync::{mpsc, RwLock};

    fn test_api_state(tmp: &tempfile::TempDir, queue: Arc<JobQueue>) -> ApiState {
        let data = tmp.path().to_path_buf();
        std::fs::create_dir_all(data.join("plans")).unwrap();
        std::fs::create_dir_all(data.join("backups")).unwrap();
        test_util::write_integration_tokens(&data.join("tokens.json"));
        let mut cfg = Config::sim_test(data.clone(), data.join("kxprovd.sock"), 1000);
        cfg.profile = Profile::Prod;
        cfg.gates.live_writes_approved = true;
        ApiState {
            port: crate::transport::device_arbiter(&cfg),
            smdr: Arc::new(crate::smdr_bus::SmdrLive::new()),
            config: cfg.clone(),
            profile: Arc::new(RwLock::new(Profile::Prod)),
            transport_label: "sim".into(),
            gates: Arc::new(RwLock::new(GateState { config: cfg.gates })),
            peer_policy: PeerPolicy::new(1001, 1000),
            tokens: TokenStore::load_insecure(cfg.tokens_path.clone()).unwrap(),
            queue,
            backups: BackupStore::new(data.join("backups"), cfg.profile).unwrap(),
            plans: PlanStore::new(data.join("plans")).unwrap(),
            approvals: ApprovalBook::new(&data),
            locked: LockedStore::new(&data),
            goliath: GoliathQueue::new(data.join("goliath")).unwrap(),
            mode: ModeStore::new(&data, Profile::Prod),
            transition: crate::transition::TransitionBlockStore::new(&data),
            step_up: crate::step_up::StepUp::open(
                tmp.path().join("admin-password.hash"),
                tmp.path(),
            ),
        }
    }

    #[test]
    fn rollback_enqueue_fail_surfaces_release_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let book = ApprovalBook::new(tmp.path());
        let plan_id = kxprov_api::PlanId::from_bytes([1; 16]);
        let diff = kxprov_api::DiffHash("d".into());
        book.submit(
            plan_id.clone(),
            diff.clone(),
            Profile::Prod,
            &TokenId("writer".into()),
            TokenId("approver".into()),
            0,
        )
        .unwrap();
        let lease = book.consume(&plan_id, &diff, Profile::Prod, 0).unwrap();
        std::fs::write(tmp.path().join("approvals.json"), b"{\"items\":[]}").unwrap();
        let err = rollback_apply_approval_after_enqueue_fail(&book, lease, QueueError::Shutdown);
        assert_eq!(err.code, kxprov_api::ApiErrorCode::Internal.as_str());
        assert_eq!(
            err.message,
            "the apply was not queued, and its approval could not be given back"
        );
    }

    #[tokio::test]
    async fn apply_plan_keeps_approval_when_enqueue_shuts_down() {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, rx) = mpsc::channel(8);
        drop(rx);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let token = TokenId("writer".into());
        let kind = FieldKind::CidName;
        let pwd = state.config.password.clone();
        let rec = {
            let transport = open(&state.config, &state.port, "api-test").unwrap();
            let mut client = crate::transport::client(&state.config, transport, Access::ReadOnly);
            client.login(&pwd).unwrap();
            let base = client.read_table(kind.table()).unwrap();
            let patch = field_patch(kind, 4, "AP").unwrap();
            let plan = build_plan(kind.table(), &base, &[patch], Granularity::Chunk).unwrap();
            crate::discard::end_kxtd_session_binary(&mut client);
            let snap = PlanSnapshot::from(&plan);
            let now = now_ms();
            state
                .plans
                .put(Profile::Prod, &token, &snap, now)
                .expect("plan")
        };
        let now = now_ms();
        state
            .approvals
            .submit(
                rec.id.clone(),
                rec.diff_hash.clone(),
                Profile::Prod,
                &token,
                TokenId("approver".into()),
                now,
            )
            .expect("approval");
        let err = apply_plan(
            &state,
            &ApplyPlanParams {
                plan_id: rec.id.clone(),
                diff_hash: rec.diff_hash.clone(),
                grant: None,
            },
            token,
            false,
            None,
        )
        .await
        .expect_err("enqueue must fail");
        assert_eq!(err.code, "queue");
        assert!(
            state
                .approvals
                .has_active(&rec.id, &rec.diff_hash, Profile::Prod, now)
                .is_ok_and(|active| active),
            "approval must not be consumed when enqueue fails"
        );
    }

    #[tokio::test]
    async fn a_grant_is_given_back_with_its_time_when_the_queue_refuses_the_apply(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let (tx, rx) = mpsc::channel(8);
        drop(rx);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let (plan_id, diff_hash, token) = prod_plan_with_approval(&state).await;
        let binding = crate::grants::Binding {
            gateway: token.clone(),
            purpose: crate::grants::Purpose::Apply,
            session: kxprov_api::SessionHash::of_session_id("s1"),
            plan_id: plan_id.clone(),
            diff_hash: diff_hash.clone(),
            profile: Profile::Prod,
        };
        let now = std::time::Instant::now();
        let (grant, id) = state
            .step_up
            .grants()
            .grant(binding.clone(), now)
            .map_err(|e| format!("{e:?}"))?;
        let refused = apply_plan(
            &state,
            &ApplyPlanParams {
                plan_id,
                diff_hash,
                grant: None,
            },
            token.clone(),
            false,
            Some(crate::step_up::ApplyOnAGrant {
                gateway: token,
                grant: kxprov_api::GrantToken::new(grant.expose()),
                binding: binding.clone(),
                id: id.clone(),
            }),
        )
        .await;
        assert_eq!(refused.err().map(|e| e.code), Some("queue".to_owned()));
        assert_eq!(
            state.step_up.grants().check(grant.expose(), &binding, now),
            Ok(id),
            "the grant is back and good"
        );
        assert!(state
            .step_up
            .grants()
            .check(
                grant.expose(),
                &binding,
                now + crate::grants::GRANT_LIFETIME
            )
            .is_err());
        Ok(())
    }

    fn a_grant_for(
        state: &ApiState,
        plan_id: &kxprov_api::PlanId,
        diff_hash: &kxprov_api::DiffHash,
        token: &TokenId,
    ) -> Result<(crate::grants::Binding, crate::step_up::ApplyOnAGrant), String> {
        let binding = crate::grants::Binding {
            gateway: token.clone(),
            purpose: crate::grants::Purpose::Apply,
            session: kxprov_api::SessionHash::of_session_id("s1"),
            plan_id: plan_id.clone(),
            diff_hash: diff_hash.clone(),
            profile: Profile::Prod,
        };
        let (grant, id) = state
            .step_up
            .grants()
            .grant(binding.clone(), std::time::Instant::now())
            .map_err(|e| format!("{e:?}"))?;
        let on_a_grant = crate::step_up::ApplyOnAGrant {
            gateway: token.clone(),
            grant: kxprov_api::GrantToken::new(grant.expose()),
            binding: binding.clone(),
            id,
        };
        Ok((binding, on_a_grant))
    }

    #[tokio::test]
    async fn a_grant_is_not_spent_where_the_write_gate_turns_the_apply_away(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let (tx, _rx) = mpsc::channel(8);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let (plan_id, diff_hash, token) = prod_plan_with_approval(&state).await;
        let (binding, on_a_grant) = a_grant_for(&state, &plan_id, &diff_hash, &token)?;
        let grant = on_a_grant.grant.clone();
        let refused = apply_plan(
            &state,
            &ApplyPlanParams {
                plan_id,
                diff_hash,
                grant: None,
            },
            token,
            true,
            Some(on_a_grant),
        )
        .await;
        assert_eq!(refused.err().map(|e| e.code), Some("locked".to_owned()));
        assert!(state
            .step_up
            .grants()
            .check(grant.expose(), &binding, std::time::Instant::now())
            .is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn the_approval_is_kept_where_the_grant_is_gone_by_the_time_it_is_spent(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let (tx, _rx) = mpsc::channel(8);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let (plan_id, diff_hash, token) = prod_plan_with_approval(&state).await;
        let (binding, on_a_grant) = a_grant_for(&state, &plan_id, &diff_hash, &token)?;
        state
            .step_up
            .grants()
            .spend(
                on_a_grant.grant.expose(),
                &binding,
                std::time::Instant::now(),
            )
            .map_err(|e| format!("{e:?}"))?;
        let refused = apply_plan(
            &state,
            &ApplyPlanParams {
                plan_id: plan_id.clone(),
                diff_hash: diff_hash.clone(),
                grant: None,
            },
            token,
            false,
            Some(on_a_grant),
        )
        .await;
        assert_eq!(
            refused.err().map(|e| e.code),
            Some(kxprov_api::ApiErrorCode::GrantInvalid.as_str().to_owned())
        );
        assert!(state
            .approvals
            .has_active(&plan_id, &diff_hash, Profile::Prod, now_ms())
            .is_ok_and(|active| active));
        Ok(())
    }

    async fn prod_plan_with_approval(
        state: &ApiState,
    ) -> (kxprov_api::PlanId, kxprov_api::DiffHash, TokenId) {
        let token = TokenId("writer".into());
        let kind = FieldKind::CidName;
        let pwd = state.config.password.clone();
        let rec = {
            let transport = open(&state.config, &state.port, "api-test").unwrap();
            let mut client = crate::transport::client(&state.config, transport, Access::ReadOnly);
            client.login(&pwd).unwrap();
            let base = client.read_table(kind.table()).unwrap();
            let patch = field_patch(kind, 5, "C").unwrap();
            let plan = build_plan(kind.table(), &base, &[patch], Granularity::Chunk).unwrap();
            crate::discard::end_kxtd_session_binary(&mut client);
            let snap = PlanSnapshot::from(&plan);
            let now = now_ms();
            state
                .plans
                .put(Profile::Prod, &token, &snap, now)
                .expect("plan")
        };
        let now = now_ms();
        state
            .approvals
            .submit(
                rec.id.clone(),
                rec.diff_hash.clone(),
                Profile::Prod,
                &token,
                TokenId("approver".into()),
                now,
            )
            .expect("approval");
        (rec.id, rec.diff_hash, token)
    }

    async fn apply_plan_error_on(
        transport: crate::config::TransportKind,
        profile: Profile,
        live_writes_approved: bool,
    ) -> ApiErrorBody {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let mut state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        state.config.transport = transport;
        *state.profile.write().await = profile;
        state.gates.write().await.config.live_writes_approved = live_writes_approved;
        apply_plan(
            &state,
            &ApplyPlanParams {
                plan_id: kxprov_api::PlanId::from_bytes([0; 16]),
                diff_hash: kxprov_api::DiffHash("unknown".into()),
                grant: None,
            },
            TokenId("writer".into()),
            false,
            None,
        )
        .await
        .expect_err("an unknown plan never applies")
    }

    #[tokio::test]
    async fn a_line_that_does_not_open_at_the_live_base_check_is_transport_and_no_changed_base() {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let mut state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let token = TokenId("writer".into());
        let kind = FieldKind::CidName;
        let pwd = state.config.password.clone();
        let rec = {
            let transport = open(&state.config, &state.port, "api-test").unwrap();
            let mut client = crate::transport::client(&state.config, transport, Access::ReadOnly);
            client.login(&pwd).unwrap();
            let base = client.read_table(kind.table()).unwrap();
            let patch = field_patch(kind, 4, "AP").unwrap();
            let plan = build_plan(kind.table(), &base, &[patch], Granularity::Chunk).unwrap();
            crate::discard::end_kxtd_session_binary(&mut client);
            state
                .plans
                .put(Profile::Prod, &token, &PlanSnapshot::from(&plan), now_ms())
                .expect("plan")
        };
        state.config.sim_pbx = None;
        let err = apply_plan(
            &state,
            &ApplyPlanParams {
                plan_id: rec.id.clone(),
                diff_hash: rec.diff_hash.clone(),
                grant: None,
            },
            token,
            false,
            None,
        )
        .await
        .expect_err("a line that does not open applies nothing");
        assert_eq!(err.code, kxprov_api::ApiErrorCode::Transport.as_str());
        assert_eq!(err.message, super::PBX_TRANSPORT_FAULT);
    }

    #[tokio::test]
    async fn apply_plan_live_writes_gate_blocks_serial_transport_on_non_prod_profiles() {
        for profile in [Profile::Test, Profile::Sim] {
            let err =
                apply_plan_error_on(crate::config::TransportKind::Serial, profile, false).await;
            assert_eq!(
                err.code,
                kxprov_api::ApiErrorCode::LiveWritesOff.as_str(),
                "{profile:?}"
            );
            assert_eq!(err.message, "live_writes_approved is false", "{profile:?}");
        }
    }

    #[tokio::test]
    async fn apply_plan_live_writes_gate_skips_non_prod_profiles_on_sim_transport() {
        for profile in [Profile::Test, Profile::Sim] {
            let err = apply_plan_error_on(crate::config::TransportKind::Sim, profile, false).await;
            assert_eq!(
                err.code,
                kxprov_api::ApiErrorCode::PlanNotFound.as_str(),
                "{profile:?}"
            );
        }
    }

    #[tokio::test]
    async fn apply_plan_serial_transport_passes_the_gate_when_live_writes_approved() {
        for profile in [Profile::Test, Profile::Sim] {
            let err =
                apply_plan_error_on(crate::config::TransportKind::Serial, profile, true).await;
            assert_eq!(
                err.code,
                kxprov_api::ApiErrorCode::PlanNotFound.as_str(),
                "{profile:?}"
            );
        }
    }

    #[tokio::test]
    async fn apply_plan_second_submit_needs_fresh_approval() {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let (plan_id, diff_hash, token) = prod_plan_with_approval(&state).await;
        let first = apply_plan(
            &state,
            &ApplyPlanParams {
                plan_id: plan_id.clone(),
                diff_hash: diff_hash.clone(),
                grant: None,
            },
            token.clone(),
            false,
            None,
        )
        .await
        .expect("first apply");
        assert!(matches!(first, ResponseResult::Job(_)));
        let resp = apply_plan(
            &state,
            &ApplyPlanParams {
                plan_id,
                diff_hash,
                grant: None,
            },
            token,
            false,
            None,
        )
        .await
        .expect("second apply response");
        assert!(matches!(resp, ResponseResult::ApplyApprovalRequired(_)));
    }

    #[tokio::test]
    async fn apply_plan_concurrent_single_approval() {
        use std::sync::Arc;
        use tokio::sync::Barrier;

        let tmp = tempfile::tempdir().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let state = Arc::new(test_api_state(&tmp, Arc::new(JobQueue::new(tx))));
        let (plan_id, diff_hash, token) = prod_plan_with_approval(&state).await;
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let state = Arc::clone(&state);
            let barrier = Arc::clone(&barrier);
            let plan_id = plan_id.clone();
            let diff_hash = diff_hash.clone();
            let token = token.clone();
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                apply_plan(
                    &state,
                    &ApplyPlanParams {
                        plan_id,
                        diff_hash,
                        grant: None,
                    },
                    token,
                    false,
                    None,
                )
                .await
            }));
        }
        let mut jobs = 0u32;
        let mut approval_blocks = 0u32;
        for h in handles {
            match h.await.unwrap() {
                Ok(ResponseResult::Job(_)) => jobs += 1,
                Ok(ResponseResult::ApplyApprovalRequired(_)) => approval_blocks += 1,
                Err(e) if e.code == kxprov_api::ApiErrorCode::ApprovalNotFound.as_str() => {
                    approval_blocks += 1
                }
                other => panic!("unexpected: {other:?}"),
            }
        }
        assert_eq!(jobs, 1, "exactly one apply may consume the approval");
        assert_eq!(
            approval_blocks, 1,
            "second concurrent apply must not enqueue"
        );
    }

    fn approval_of(
        plan_id: &kxprov_api::PlanId,
        diff_hash: kxprov_api::DiffHash,
        profile: Profile,
    ) -> kxprov_api::SubmitApprovalParams {
        kxprov_api::SubmitApprovalParams {
            plan_id: plan_id.as_str().to_owned(),
            diff_hash,
            profile,
            grant: None,
        }
    }

    #[tokio::test]
    async fn an_approval_is_told_why_its_plan_is_refused_by_a_code_of_its_own() {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let (plan_id, diff_hash, _) = prod_plan_with_approval(&state).await;
        let approver = || TokenId("approver".into());

        let another_hash = approval_of(
            &plan_id,
            kxprov_api::DiffHash("0".repeat(64)),
            Profile::Prod,
        );
        let told = submit_approval(&state, &another_hash, approver()).await;
        assert_eq!(
            told.err().map(|e| e.code),
            Some(
                kxprov_api::ApiErrorCode::PlanHashMismatch
                    .as_str()
                    .to_owned()
            )
        );

        let not_the_daemon_s = approval_of(&plan_id, diff_hash.clone(), Profile::Test);
        let told = submit_approval(&state, &not_the_daemon_s, approver()).await;
        assert_eq!(
            told.err().map(|e| e.code),
            Some(
                kxprov_api::ApiErrorCode::PlanProfileMismatch
                    .as_str()
                    .to_owned()
            )
        );

        *state.profile.write().await = Profile::Test;
        let not_the_plan_s = approval_of(&plan_id, diff_hash, Profile::Test);
        let told = submit_approval(&state, &not_the_plan_s, approver()).await;
        assert_eq!(
            told.err().map(|e| e.code),
            Some(
                kxprov_api::ApiErrorCode::PlanProfileMismatch
                    .as_str()
                    .to_owned()
            )
        );
    }

    #[tokio::test]
    async fn a_job_that_ends_unanswered_is_internal_with_a_fixed_message() {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let unanswered = tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                drop(job);
            }
        });
        let read = run_job(
            &state,
            JobKind::ReadFields {
                params: kxprov_api::ReadFieldsParams {
                    kind: kxprov_api::FieldKindWire::CidName,
                    first: 0,
                    count: 1,
                },
            },
            Some(JobPrincipal::SyntheticRoot),
        )
        .await;
        unanswered.abort();
        let answer = read.err().unwrap();
        assert_eq!(answer.code, kxprov_api::ApiErrorCode::Internal.as_str());
        assert_eq!(answer.message, JOB_ENDED_UNANSWERED);
    }

    /// Every refusal of a mode change is a code of the enum, and each is told to the
    /// one it is for: the root check and a daemon with a job queued by the codes the
    /// gateway knows too; a move to production that did not verify, and a mode the
    /// daemon would not take, by the admin CLI's own.
    #[tokio::test]
    async fn every_refusal_of_a_mode_change_is_a_code_and_the_transition_s_are_the_admin_s() {
        use crate::transition::TransitionError as T;
        let tmp = tempfile::tempdir().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let not_root = crate::peer::PeerCred {
            uid: 4242,
            gid: 4242,
            pid: 1,
        };
        let refused = set_mode(
            &state,
            not_root,
            SetModeParams {
                mode: OperationalMode::Production,
                profile: Profile::Test,
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            refused.code_kind(),
            Some(kxprov_api::ApiErrorCode::Forbidden)
        );
        let root = crate::peer::PeerCred {
            uid: 1000,
            gid: 1000,
            pid: 1,
        };
        let refused = set_mode(
            &state,
            root,
            SetModeParams {
                mode: OperationalMode::Testing,
                profile: Profile::Prod,
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(refused.code_kind(), Some(kxprov_api::ApiErrorCode::Mode));
        let (_queued, _answer) = state
            .queue
            .enqueue(
                JobKind::ReadFields {
                    params: kxprov_api::ReadFieldsParams {
                        kind: kxprov_api::FieldKindWire::CidName,
                        first: 0,
                        count: 1,
                    },
                },
                Some(JobPrincipal::SyntheticRoot),
                0,
            )
            .await
            .unwrap();
        let refused = set_mode(
            &state,
            root,
            SetModeParams {
                mode: OperationalMode::Testing,
                profile: Profile::Test,
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(refused.code_kind(), Some(kxprov_api::ApiErrorCode::Busy));
        for (e, code) in [
            (T::Mismatch, kxprov_api::ApiErrorCode::TransitionMismatch),
            (T::NoDigest, kxprov_api::ApiErrorCode::TransitionNoBackup),
            (
                T::Transport("x".into()),
                kxprov_api::ApiErrorCode::Transition,
            ),
            (
                T::BlockPersist("x".into()),
                kxprov_api::ApiErrorCode::Transition,
            ),
            (
                T::Protocol(kxtd1232::Error::Timeout),
                kxprov_api::ApiErrorCode::Transition,
            ),
            (
                T::Backup(crate::backup::BackupError::Verify),
                kxprov_api::ApiErrorCode::Transition,
            ),
        ] {
            assert_eq!(transition_refused(&e), code, "{e:?}");
            assert_eq!(code.audience(), kxprov_api::Audience::Admin, "{e:?}");
        }
        assert_eq!(
            kxprov_api::ApiErrorCode::Mode.audience(),
            kxprov_api::Audience::Admin
        );
    }

    /// A job's outcome that carries a string no code has is answered `internal`, and
    /// never as that string.
    #[test]
    fn a_job_s_code_that_is_no_code_is_answered_internal() {
        for (code, answered) in [
            ("range", kxprov_api::ApiErrorCode::Range),
            ("token_revoked", kxprov_api::ApiErrorCode::TokenRevoked),
            (
                "smdr_disabled",
                kxprov_api::ApiErrorCode::CallLog(kxprov_api::SmdrApiError::Disabled),
            ),
            ("write_log", kxprov_api::ApiErrorCode::Internal),
            ("mode", kxprov_api::ApiErrorCode::Internal),
            ("transition_mismatch", kxprov_api::ApiErrorCode::Internal),
            ("unknown", kxprov_api::ApiErrorCode::Internal),
            ("not a code", kxprov_api::ApiErrorCode::Internal),
            ("", kxprov_api::ApiErrorCode::Internal),
        ] {
            assert_eq!(job_code_answered(code), answered, "{code:?}");
            let refused = map_outcome(JobOutcome::Err {
                code: code.into(),
                message: "m".into(),
            })
            .err()
            .unwrap();
            assert_eq!(refused.code, answered.as_str(), "{code:?}");
        }
    }

    /// A plan whose job ends unanswered is answered as a read's is: `internal`, with
    /// the fixed message. `run_plan` waits on its job itself, apart from `run_job`.
    #[tokio::test]
    async fn a_plan_whose_job_ends_unanswered_is_internal_with_a_fixed_message() {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let unanswered = tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                drop(job);
            }
        });
        let plan = run_plan(
            &state,
            kxprov_api::PlanChangeParams {
                kind: kxprov_api::FieldKindWire::CidName,
                index: 0,
                value: "X".into(),
            },
            TokenId("t".into()),
        )
        .await;
        unanswered.abort();
        let answer = plan.err().unwrap();
        assert_eq!(answer.code, kxprov_api::ApiErrorCode::Internal.as_str());
        assert_eq!(answer.message, JOB_ENDED_UNANSWERED);
    }

    #[test]
    fn a_fault_of_the_daemon_s_own_files_is_internal_and_holds_none_of_its_text() {
        let fire = || std::io::Error::other("the disk named sdq1 is on fire");
        let unparsed = serde_json::from_slice::<serde_json::Value>(b"{ sdq1").unwrap_err();
        for answer in [
            file_fault("listing backups", &fire()),
            token_error_to_api(TokenError::Io(fire())),
            token_error_to_api(TokenError::Json(unparsed)),
        ] {
            assert_eq!(answer.code, kxprov_api::ApiErrorCode::Internal.as_str());
            assert_eq!(answer.message, FILE_FAULT);
            assert!(!answer.message.contains("sdq1"));
        }
    }

    /// The directories are made unreadable or read-only, which stops an unprivileged
    /// user and not root: run as root, the faults do not happen and the test fails.
    #[tokio::test]
    async fn a_fault_listing_backups_clearing_locked_or_resetting_the_latch_is_internal() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let state = test_api_state(&tmp, Arc::new(JobQueue::new(tx)));
        let mode = |path: &std::path::Path, bits: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        let root = crate::peer::PeerCred {
            uid: 1000,
            gid: 1000,
            pid: 1,
        };

        let backups = tmp.path().join("backups");
        mode(&backups, 0o000);
        let listed = list_backups(&state).await;
        mode(&backups, 0o755);

        mode(tmp.path(), 0o555);
        let unlocked = unlock(
            &state,
            root,
            UnlockParams {
                job_id: "job".into(),
                reason: "test".into(),
            },
        )
        .await;
        let reset = crate::step_up::reset(&state, root);
        mode(tmp.path(), 0o755);

        for (doing, answer) in [
            ("list", listed.err()),
            ("unlock", unlocked.err()),
            ("reset", reset.err()),
        ] {
            let answer = answer.unwrap_or_else(|| panic!("{doing}: no fault"));
            assert_eq!(
                answer.code,
                kxprov_api::ApiErrorCode::Internal.as_str(),
                "{doing}"
            );
            assert_eq!(answer.message, FILE_FAULT, "{doing}");
        }
    }
}

#[cfg(all(test, kxprov_api_sim, not(feature = "sim-fault-triggers")))]
mod unbuilt_sim_trigger_tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test setup failures should panic with the underlying error"
    )]

    use super::*;
    use crate::approval::ApprovalBook;
    use crate::backup::BackupStore;
    use crate::config::Config;
    use crate::gates::GateState;
    use crate::goliath::GoliathQueue;
    use crate::mode::ModeStore;
    use crate::peer::PeerCred;
    use crate::plan_store::PlanStore;
    use kxprov_api::{
        hash_bearer_secret, Profile, Scope, SimTriggerBusyParams, TokenEntry, TokenId, TokensFile,
    };
    use std::sync::Arc;
    use tokio::sync::{mpsc, RwLock};

    fn api_state(tmp: &tempfile::TempDir) -> ApiState {
        let data = tmp.path().to_path_buf();
        std::fs::create_dir_all(data.join("plans")).unwrap();
        std::fs::create_dir_all(data.join("backups")).unwrap();
        let cfg = Config::sim_test(data.clone(), data.join("kxprovd.sock"), 1000);
        let tokens = TokensFile {
            approver_token_id: TokenId("approver".into()),
            gateway_token_id: None,
            tokens: vec![TokenEntry {
                id: TokenId("approver".into()),
                secret_hash: hash_bearer_secret("approver-secret"),
                scopes: vec![Scope::Read, Scope::Approve],
                expires_at_ms: u64::MAX / 2,
                revoked: false,
            }],
        };
        std::fs::write(&cfg.tokens_path, serde_json::to_vec(&tokens).unwrap()).unwrap();
        let (tx, _rx) = mpsc::channel(4);
        ApiState {
            port: crate::transport::device_arbiter(&cfg),
            smdr: Arc::new(crate::smdr_bus::SmdrLive::new()),
            config: cfg.clone(),
            profile: Arc::new(RwLock::new(Profile::Sim)),
            transport_label: "sim".into(),
            gates: Arc::new(RwLock::new(GateState { config: cfg.gates })),
            peer_policy: cfg.peer_policy.clone(),
            tokens: TokenStore::load_insecure(cfg.tokens_path.clone()).unwrap(),
            queue: Arc::new(JobQueue::new(tx)),
            backups: BackupStore::new(data.join("backups"), cfg.profile).unwrap(),
            plans: PlanStore::new(data.join("plans")).unwrap(),
            approvals: ApprovalBook::new(&data),
            locked: LockedStore::new(&data),
            goliath: GoliathQueue::new(data.join("goliath")).unwrap(),
            mode: ModeStore::new(&data, Profile::Sim),
            transition: crate::transition::TransitionBlockStore::new(&data),
            step_up: crate::step_up::StepUp::open(
                tmp.path().join("admin-password.hash"),
                tmp.path(),
            ),
        }
    }

    async fn refused(state: &ApiState, body: RequestBody, method: &str) {
        let env = RequestEnvelope {
            id: "1".into(),
            auth: None,
            audit: None,
            body,
        };
        let cred = PeerCred {
            uid: 1000,
            gid: 1000,
            pid: 1,
        };
        let resp = dispatch(state, cred, &env).await;
        assert!(!resp.ok);
        assert!(resp.result.is_none());
        let err = resp.error.unwrap();
        assert_eq!(err.code, "bad_request");
        assert_eq!(
            err.message,
            format!("unknown method {method:?}: not built into this daemon")
        );
    }

    #[tokio::test]
    async fn dispatch_refuses_sim_triggers_on_a_daemon_built_without_them() {
        let tmp = tempfile::tempdir().unwrap();
        let state = api_state(&tmp);
        refused(
            &state,
            RequestBody::SimTriggerBusy {
                params: SimTriggerBusyParams { frames: 4 },
            },
            "sim_trigger_busy",
        )
        .await;
        refused(
            &state,
            RequestBody::SimTriggerGoliathCopyFail,
            "sim_trigger_goliath_copy_fail",
        )
        .await;
    }
}

#[cfg(test)]
mod smdr_dispatch_tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test setup failures should abort the test"
    )]

    use super::*;
    use crate::approval::ApprovalBook;
    use crate::backup::BackupStore;
    use crate::config::Config;
    use crate::gates::GateState;
    use crate::goliath::GoliathQueue;
    use crate::mode::ModeStore;
    use crate::peer::PeerCred;
    use crate::plan_store::PlanStore;
    use kxprov_api::{
        hash_bearer_secret, Profile, Scope, SmdrQueryParams, TokenEntry, TokenId, TokensFile,
    };
    use std::sync::Arc;
    use tokio::sync::{mpsc, RwLock};

    const GATEWAY: PeerCred = PeerCred {
        uid: 1001,
        gid: 1001,
        pid: 1,
    };
    const ADMIN: PeerCred = PeerCred {
        uid: 1000,
        gid: 1000,
        pid: 1,
    };
    const OTHER: PeerCred = PeerCred {
        uid: 4242,
        gid: 4242,
        pid: 1,
    };

    fn entry(id: &str, scopes: Vec<Scope>) -> TokenEntry {
        TokenEntry {
            id: TokenId(id.into()),
            secret_hash: hash_bearer_secret(&format!("{id}-secret")),
            scopes,
            expires_at_ms: u64::MAX / 2,
            revoked: false,
        }
    }

    fn state(tmp: &tempfile::TempDir) -> ApiState {
        let data = tmp.path().to_path_buf();
        std::fs::create_dir_all(data.join("plans")).unwrap();
        std::fs::create_dir_all(data.join("backups")).unwrap();
        let cfg = Config::sim_test(data.clone(), data.join("kxprovd.sock"), 1000);
        let tokens = TokensFile {
            approver_token_id: TokenId("approver".into()),
            gateway_token_id: None,
            tokens: vec![
                entry("approver", vec![Scope::Read, Scope::Approve]),
                entry("bots", vec![Scope::Read, Scope::CallLog]),
                entry("planner", vec![Scope::Read, Scope::Plan]),
            ],
        };
        std::fs::write(&cfg.tokens_path, serde_json::to_vec(&tokens).unwrap()).unwrap();
        let (tx, _rx) = mpsc::channel(4);
        drop(
            crate::smdr_store::SmdrStore::open(&cfg.data_dir, &[], kxtd1232::smdr::DateOrder::Mdy)
                .unwrap(),
        );
        ApiState {
            port: crate::transport::device_arbiter(&cfg),
            smdr: Arc::new(crate::smdr_bus::SmdrLive::new()),
            config: cfg.clone(),
            profile: Arc::new(RwLock::new(Profile::Sim)),
            transport_label: "sim".into(),
            gates: Arc::new(RwLock::new(GateState { config: cfg.gates })),
            peer_policy: cfg.peer_policy.clone(),
            tokens: TokenStore::load_insecure(cfg.tokens_path.clone()).unwrap(),
            queue: Arc::new(JobQueue::new(tx)),
            backups: BackupStore::new(data.join("backups"), cfg.profile).unwrap(),
            plans: PlanStore::new(data.join("plans")).unwrap(),
            approvals: ApprovalBook::new(&data),
            locked: LockedStore::new(&data),
            goliath: GoliathQueue::new(data.join("goliath")).unwrap(),
            mode: ModeStore::new(&data, Profile::Sim),
            transition: crate::transition::TransitionBlockStore::new(&data),
            step_up: crate::step_up::StepUp::open(
                tmp.path().join("admin-password.hash"),
                tmp.path(),
            ),
        }
    }

    async fn call(state: &ApiState, cred: PeerCred, bearer: Option<&str>) -> Response {
        let env = RequestEnvelope {
            id: "1".into(),
            auth: bearer.map(|b| RequestAuth {
                bearer: format!("{b}-secret"),
            }),
            audit: None,
            body: RequestBody::SmdrQuery {
                params: SmdrQueryParams::with_defaults(None, None, 1_800_000_000_000),
            },
        };
        dispatch(state, cred, &env).await
    }

    #[tokio::test]
    async fn issue_61_serial_apply_refused_without_live_writes_even_for_admin_call_log() {
        for profile in [Profile::Test, Profile::Prod] {
            let tmp = tempfile::tempdir().unwrap();
            let mut st = state(&tmp);
            let tokens = TokensFile {
                approver_token_id: TokenId("approver".into()),
                gateway_token_id: None,
                tokens: vec![
                    entry("approver", vec![Scope::Read, Scope::Approve]),
                    entry(
                        "admin",
                        vec![Scope::Read, Scope::Plan, Scope::Write, Scope::CallLog],
                    ),
                ],
            };
            std::fs::write(&st.config.tokens_path, serde_json::to_vec(&tokens).unwrap()).unwrap();
            st.tokens = TokenStore::load_insecure(st.config.tokens_path.clone()).unwrap();
            st.config.transport = crate::config::TransportKind::Serial;
            st.config.gates.live_writes_approved = false;
            st.gates = Arc::new(RwLock::new(GateState {
                config: st.config.gates,
            }));
            *st.profile.write().await = profile;
            let env = RequestEnvelope {
                id: "1".into(),
                auth: Some(RequestAuth {
                    bearer: "admin-secret".into(),
                }),
                audit: None,
                body: RequestBody::ApplyPlan {
                    params: kxprov_api::ApplyPlanParams {
                        plan_id: kxprov_api::PlanId::from_bytes([1; 16]),
                        diff_hash: kxprov_api::DiffHash("d".into()),
                        grant: None,
                    },
                },
            };
            let resp = dispatch(&st, ADMIN, &env).await;
            assert!(!resp.ok, "{profile:?}");
            let code = resp.error.unwrap().code;
            let want: &[&str] = match profile {
                Profile::Prod => &[
                    kxprov_api::ApiErrorCode::LiveWritesOff.as_str(),
                    kxprov_api::ApiErrorCode::Locked.as_str(),
                ],
                Profile::Sim | Profile::Test => &[kxprov_api::ApiErrorCode::LiveWritesOff.as_str()],
            };
            assert!(want.contains(&code.as_str()), "{profile:?} got {code}");
        }
    }

    fn env(bearer: &str, body: RequestBody) -> RequestEnvelope {
        RequestEnvelope {
            id: "1".into(),
            auth: Some(RequestAuth {
                bearer: format!("{bearer}-secret"),
            }),
            audit: None,
            body,
        }
    }

    fn sample_call(id: i64) -> kxprov_api::SmdrCallView {
        kxprov_api::SmdrCallView {
            id,
            rx_ts_utc: "2026-11-01T18:00:00.000Z".into(),
            pbx_local: String::new(),
            ext: "101".into(),
            co: "01".into(),
            direction: kxprov_api::CallDirection::Incoming,
            number: "5550100".into(),
            cid_text: None,
            ring_s: None,
            duration_s: Some(5),
            acc: None,
            raw: None,
        }
    }

    async fn status_of(st: &ApiState, bearer: &str) -> kxprov_api::SmdrStatus {
        let resp = dispatch(st, GATEWAY, &env(bearer, RequestBody::SmdrStatus)).await;
        match resp.result {
            Some(ResponseResult::SmdrStatus(s)) => s,
            other => panic!("{other:?} {:?}", resp.error),
        }
    }

    #[tokio::test]
    async fn smdr_status_shows_counters_only_with_the_call_log_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state(&tmp);
        let full = status_of(&st, "bots").await;
        assert_eq!(
            full.port_mode,
            kxprov_api::PortModeView::Down {
                reason: kxprov_api::DownReason::ReaderNotRunning
            }
        );
        assert_eq!(full.counters.unwrap().lines_today, 0);
        assert!(status_of(&st, "planner").await.counters.is_none());
        st.smdr.set_running(true);
        assert_eq!(
            status_of(&st, "planner").await.port_mode,
            kxprov_api::PortModeView::Listening
        );
        let _lease = st
            .port
            .request_lease("job-7", std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(
            status_of(&st, "planner").await.port_mode,
            kxprov_api::PortModeView::PausedForProgramming {
                job_id: "job-7".into()
            }
        );
    }

    #[tokio::test]
    async fn missing_call_log_database_is_empty_and_status_still_reports_the_reader() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state(&tmp);
        let db = crate::smdr_api::db_path(&st.config.data_dir);
        std::fs::remove_dir_all(db.parent().unwrap()).unwrap();
        assert!(!db.exists());
        let status = status_of(&st, "bots").await;
        assert_eq!(
            status.port_mode,
            kxprov_api::PortModeView::Down {
                reason: kxprov_api::DownReason::ReaderNotRunning
            }
        );
        let counters = status.counters.unwrap();
        assert_eq!(counters.lines_today, 0);
        assert_eq!(counters.unparsed_count, 0);
        assert_eq!(counters.last_line_at, None);
        let body = RequestBody::SmdrQuery {
            params: kxprov_api::SmdrQueryParams::with_defaults(None, None, 1_800_000_000_000),
        };
        let resp = dispatch(&st, GATEWAY, &env("bots", body)).await;
        match resp.result {
            Some(ResponseResult::SmdrPage(page)) => {
                assert!(page.calls.is_empty());
                assert!(page.next.is_none());
            }
            other => panic!("{other:?} {:?}", resp.error),
        }
    }

    #[tokio::test]
    async fn a_panicking_call_log_task_is_internal_not_a_store_error() {
        let err = blocking_call_log::<(), _>("test", || panic!("injected call log task panic"))
            .await
            .unwrap_err();
        assert_eq!(err.code, "internal");
    }

    #[tokio::test]
    async fn a_corrupt_call_log_database_is_store_failed_at_dispatch() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state(&tmp);
        std::fs::write(
            crate::smdr_api::db_path(&st.config.data_dir),
            vec![0x5a; 8192],
        )
        .unwrap();
        let body = RequestBody::SmdrQuery {
            params: kxprov_api::SmdrQueryParams::with_defaults(None, None, 1_800_000_000_000),
        };
        let resp = dispatch(&st, GATEWAY, &env("bots", body)).await;
        assert!(!resp.ok);
        assert_eq!(resp.error.unwrap().code, "store_failed");
        let resp = dispatch(&st, GATEWAY, &env("bots", RequestBody::SmdrStatus)).await;
        assert_eq!(resp.error.unwrap().code, "store_failed");
    }

    async fn open_subscription(
        st: &Arc<ApiState>,
        bearer: &str,
    ) -> (
        Response,
        tokio::io::Lines<tokio::io::BufReader<tokio::io::DuplexStream>>,
    ) {
        use tokio::io::AsyncBufReadExt;
        let (client, server) = tokio::io::duplex(64 * 1024);
        let st2 = Arc::clone(st);
        let e = env(bearer, RequestBody::SmdrSubscribe { since_id: None });
        tokio::spawn(async move {
            let _client_closed_the_stream = smdr_subscribe(&st2, GATEWAY, &e, None, server).await;
        });
        let mut lines = tokio::io::BufReader::new(client).lines();
        let first = lines.next_line().await.unwrap().unwrap();
        (serde_json::from_str(&first).unwrap(), lines)
    }

    #[tokio::test]
    async fn smdr_subscribe_acks_then_streams_new_calls_and_needs_call_log() {
        let tmp = tempfile::tempdir().unwrap();
        let st = Arc::new(state(&tmp));
        let (refused, _) = open_subscription(&st, "planner").await;
        assert!(!refused.ok);
        let (ack, mut lines) = open_subscription(&st, "bots").await;
        assert!(
            matches!(
                ack.result,
                Some(ResponseResult::SmdrSubscribed(kxprov_api::SmdrSubscribed {
                    replay_after_id: 0
                }))
            ),
            "{ack:?}"
        );
        st.smdr.publish(sample_call(9));
        let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let ev: kxprov_api::SmdrStreamEvent = serde_json::from_str(&line).unwrap();
        assert!(
            matches!(ev, kxprov_api::SmdrStreamEvent::Call { ref call } if call.id == 9),
            "{ev:?}"
        );
    }

    /// Publishes one alert edge from inside the first write, which is the subscription ack.
    struct AlertOnAck {
        inner: tokio::io::DuplexStream,
        st: Arc<ApiState>,
        fired: bool,
    }

    impl tokio::io::AsyncWrite for AlertOnAck {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if !self.fired {
                self.fired = true;
                self.st.smdr.publish_alert(kxprov_api::SmdrAlert {
                    kind: kxprov_api::SmdrAlertKind::LineSilence,
                    state: kxprov_api::SmdrAlertState::Raised {
                        since: "2026-11-04T22:00:00.000Z".into(),
                    },
                });
            }
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn an_alert_raised_while_the_ack_is_written_still_reaches_the_subscriber() {
        use tokio::io::AsyncBufReadExt;
        let tmp = tempfile::tempdir().unwrap();
        let st = Arc::new(state(&tmp));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let writer = AlertOnAck {
            inner: server,
            st: Arc::clone(&st),
            fired: false,
        };
        let st2 = Arc::clone(&st);
        let e = env("bots", RequestBody::SmdrSubscribe { since_id: None });
        tokio::spawn(async move {
            let _client_closed_the_stream = smdr_subscribe(&st2, GATEWAY, &e, None, writer).await;
        });
        let mut lines = tokio::io::BufReader::new(client).lines();
        let ack: Response =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(ack.ok, "{ack:?}");
        let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let ev: kxprov_api::SmdrStreamEvent = serde_json::from_str(&line).unwrap();
        assert!(
            matches!(
                ev,
                kxprov_api::SmdrStreamEvent::Alert { ref alert }
                    if alert.kind == kxprov_api::SmdrAlertKind::LineSilence
            ),
            "{line}"
        );
    }

    #[tokio::test]
    async fn s7_alerts_show_in_status_and_stream_as_alert_events() {
        use crate::smdr_health::{HealthBoard, HealthConfig, Observation};
        let tmp = tempfile::tempdir().unwrap();
        let st = Arc::new(state(&tmp));
        let (_ack, mut lines) = open_subscription(&st, "bots").await;
        let mut board = HealthBoard::without_byte_tap(
            HealthConfig {
                silence_after: std::time::Duration::from_secs(60),
                cts_low_after: std::time::Duration::from_secs(5),
                cts_monitor: true,
            },
            Arc::clone(&st.smdr),
        );
        board.observe(
            Observation::HeaderMismatch,
            std::time::Instant::now(),
            chrono::Utc::now(),
        );
        let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let ev: kxprov_api::SmdrStreamEvent = serde_json::from_str(&line).unwrap();
        assert!(
            matches!(
                ev,
                kxprov_api::SmdrStreamEvent::Alert { ref alert }
                    if alert.kind == kxprov_api::SmdrAlertKind::HeaderMismatch
            ),
            "{line}"
        );
        for bearer in ["bots", "planner"] {
            let status = status_of(&st, bearer).await;
            assert_eq!(status.alerts.len(), 1, "{bearer}");
            assert!(status.cts.monitored);
        }
        board.observe(
            Observation::HeaderMatched,
            std::time::Instant::now(),
            chrono::Utc::now(),
        );
        assert!(
            status_of(&st, "bots").await.alerts.is_empty(),
            "cleared alerts leave status"
        );
    }

    struct DeviceSentinel {
        path: std::path::PathBuf,
        watch: nix::sys::inotify::Inotify,
    }

    impl DeviceSentinel {
        fn arm(tmp: &tempfile::TempDir, st: &mut ApiState) -> Self {
            use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};
            let path = tmp.path().join("sentinel-tty");
            std::fs::write(&path, b"").unwrap();
            let watch = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC).unwrap();
            watch
                .add_watch(
                    &path,
                    AddWatchFlags::IN_OPEN
                        | AddWatchFlags::IN_ACCESS
                        | AddWatchFlags::IN_MODIFY
                        | AddWatchFlags::IN_ATTRIB
                        | AddWatchFlags::IN_DELETE_SELF,
                )
                .unwrap();
            st.config.serial_device = path.clone();
            Self { path, watch }
        }

        fn assert_untouched(&self) {
            let events = match self.watch.read_events() {
                Ok(events) => events,
                Err(nix::errno::Errno::EAGAIN) => Vec::new(),
                Err(e) => panic!("inotify read failed: {e}"),
            };
            assert!(
                events.is_empty(),
                "serial_device sentinel was touched: {:?}",
                events.iter().map(|e| e.mask).collect::<Vec<_>>()
            );
            assert_eq!(std::fs::read(&self.path).unwrap(), b"");
        }
    }

    fn handler_source(name: &str) -> &'static str {
        let src = include_str!("api.rs");
        let body = src.split("#[cfg(test)]").next().unwrap();
        let start = body
            .find(&format!("fn {name}"))
            .unwrap_or_else(|| panic!("{name} not found"));
        let len = body[start..].find("\n}\n").unwrap();
        &body[start..start + len]
    }

    #[test]
    fn smdr_handlers_never_open_a_device_or_take_a_lease() {
        for name in [
            "smdr_query",
            "smdr_status",
            "smdr_subscribe",
            "port_mode_view",
        ] {
            let body = handler_source(name);
            for word in [
                "serial_device",
                "File::open",
                "OpenOptions",
                "std::fs",
                "tokio::fs",
                "request_lease",
                "transport",
                "tty",
            ] {
                assert!(!body.contains(word), "{name} must not reference {word}");
            }
        }
    }

    #[tokio::test]
    async fn smdr_status_and_subscribe_never_touch_the_port_even_while_it_is_leased() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state(&tmp);
        st.config.transport = crate::config::TransportKind::Serial;
        st.config.sim_pbx = None;
        let sentinel = DeviceSentinel::arm(&tmp, &mut st);
        let st = Arc::new(st);
        let lease = st
            .port
            .request_lease("job-hold", std::time::Duration::from_secs(5))
            .unwrap();
        let journal = tmp.path().join(crate::lease_journal::LEASE_JOURNAL_NAME);
        let before = std::fs::read(&journal).unwrap_or_default();
        let holder = st.port.holder();
        for _ in 0..1000 {
            status_of(&st, "bots").await;
        }
        let mut subs = Vec::new();
        for _ in 0..50 {
            let (ack, lines) = open_subscription(&st, "bots").await;
            assert!(ack.ok, "{:?}", ack.error);
            subs.push(lines);
        }
        st.smdr.publish(sample_call(1));
        drop(subs);
        assert_eq!(st.port.holder(), holder);
        assert_eq!(st.port.mode(), crate::port::PortMode::Programming);
        assert_eq!(std::fs::read(&journal).unwrap_or_default(), before);
        sentinel.assert_untouched();
        drop(lease);
    }

    #[tokio::test]
    async fn smdr_disabled_in_config_is_a_typed_refusal_everywhere() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state(&tmp);
        st.config.smdr.enabled = false;
        let st = Arc::new(st);
        let q = call(&st, GATEWAY, Some("bots")).await;
        assert_eq!(q.error.unwrap().code, "smdr_disabled");
        let s = status_of(&st, "bots").await;
        assert_eq!(s.port_mode, kxprov_api::PortModeView::Disabled);
        assert!(s.counters.is_none());
        let (sub, _) = open_subscription(&st, "bots").await;
        assert_eq!(sub.error.unwrap().code, "smdr_disabled");
    }

    #[tokio::test]
    async fn smdr_queries_never_touch_the_port_even_while_it_is_leased() {
        let tmp = tempfile::tempdir().unwrap();
        let mut st = state(&tmp);
        st.config.transport = crate::config::TransportKind::Serial;
        st.config.sim_pbx = None;
        let sentinel = DeviceSentinel::arm(&tmp, &mut st);
        let lease = st
            .port
            .request_lease("job-hold", std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(st.port.mode(), crate::port::PortMode::Programming);
        let journal = tmp.path().join("port-lease.jsonl");
        let before = std::fs::read(&journal).unwrap_or_default();
        let holder = st.port.holder();
        for _ in 0..1000 {
            let resp = call(&st, GATEWAY, Some("bots")).await;
            assert!(resp.ok, "{:?}", resp.error);
        }
        assert_eq!(st.port.holder(), holder);
        assert_eq!(st.port.mode(), crate::port::PortMode::Programming);
        assert_eq!(std::fs::read(&journal).unwrap_or_default(), before);
        sentinel.assert_untouched();
        drop(lease);
    }

    #[tokio::test]
    async fn smdr_query_requires_the_call_log_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state(&tmp);
        let ok = call(&st, GATEWAY, Some("bots")).await;
        assert!(ok.ok, "{:?}", ok.error);
        assert!(matches!(ok.result, Some(ResponseResult::SmdrPage(_))));
        for (cred, bearer) in [
            (GATEWAY, Some("planner")),
            (GATEWAY, Some("approver")),
            (GATEWAY, None),
            (ADMIN, None),
            (OTHER, None),
        ] {
            let resp = call(&st, cred, bearer).await;
            assert!(!resp.ok, "{cred:?} {bearer:?}");
            assert!(resp.result.is_none());
            let code = resp.error.unwrap().code;
            assert!(
                code == "forbidden" || code == "token_required",
                "{cred:?} {bearer:?} {code}"
            );
        }
    }

    fn listing(dir: &std::path::Path) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = walk(dir)
            .into_iter()
            .filter(|p| {
                !p.ends_with(crate::smdr_store::SMDR_DIR_NAME)
                    && !p
                        .components()
                        .any(|c| c.as_os_str() == crate::smdr_store::SMDR_DIR_NAME)
            })
            .map(|p| {
                let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                (p.display().to_string(), len)
            })
            .collect();
        out.sort();
        out
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            }
            out.push(p);
        }
        out
    }

    #[tokio::test]
    async fn a_thousand_queries_leave_the_port_and_lease_journal_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let st = state(&tmp);
        let mode_before = format!("{:?}", st.port.mode());
        let before = listing(tmp.path());
        for _ in 0..1000 {
            assert!(call(&st, GATEWAY, Some("bots")).await.ok);
        }
        assert_eq!(format!("{:?}", st.port.mode()), mode_before);
        assert_eq!(listing(tmp.path()), before);
    }
}

#[cfg(test)]
mod audit_tag_tests {
    use super::{audit_tag_as_logged, log_the_audit_tag, AUDIT_TAG_LOGGED_BYTES};
    use crate::test_log::logged;

    #[test]
    fn a_tag_of_plain_text_is_logged_as_it_came() {
        for tag in ["web-session:0123456789abcdef", "mcp token 7", ""] {
            assert_eq!(audit_tag_as_logged(tag), tag);
        }
        let ((), log) = logged(|| log_the_audit_tag("web-session:0123456789abcdef"));
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("audit=web-session:0123456789abcdef"), "{log}");
        assert!(log.contains("whole=true"), "{log}");
    }

    #[test]
    fn a_tag_cannot_begin_a_log_line_of_its_own() {
        let forged = "x\n2026-12-05T00:00:00Z  INFO kxprovd: apply approved by root";
        for line_end in [
            "\n", "\r", "\r\n", "\u{85}", "\u{2028}", "\u{2029}", "\u{b}", "\u{c}",
        ] {
            let tag = forged.replace('\n', line_end);

            let ((), log) = logged(|| log_the_audit_tag(&tag));

            assert_eq!(log.lines().count(), 1, "{line_end:?}: {log}");
            assert_eq!(log.matches('\n').count(), 1, "{line_end:?}: {log}");
            assert!(
                log.contains("audit=x2026-12-05T00:00:00Z"),
                "{line_end:?}: {log}"
            );
            assert!(log.contains("whole=false"), "{line_end:?}: {log}");
        }
    }

    #[test]
    fn control_characters_are_taken_out_and_a_plain_space_is_kept() {
        assert_eq!(
            audit_tag_as_logged("a\u{0}b\u{1b}[2Jc\u{7f}d\te f"),
            "ab[2Jcde f"
        );
    }

    #[test]
    fn a_long_tag_is_cut_at_a_character_boundary_within_the_limit() {
        let at_the_limit = "a".repeat(AUDIT_TAG_LOGGED_BYTES);
        assert_eq!(audit_tag_as_logged(&at_the_limit), at_the_limit);
        assert_eq!(
            audit_tag_as_logged(&format!("{at_the_limit}b")),
            at_the_limit
        );

        let two_bytes_each = "\u{e9}".repeat(AUDIT_TAG_LOGGED_BYTES);
        let cut = audit_tag_as_logged(&format!("a{two_bytes_each}"));
        assert_eq!(cut.len(), AUDIT_TAG_LOGGED_BYTES - 1);
        assert_eq!(cut.chars().count(), 1 + (AUDIT_TAG_LOGGED_BYTES - 1) / 2);

        let stripped_first = format!("{}{at_the_limit}", "\n".repeat(4096));
        assert_eq!(audit_tag_as_logged(&stripped_first), at_the_limit);

        let ((), log) = logged(|| log_the_audit_tag(&"a".repeat(100_000)));
        assert!(log.len() < AUDIT_TAG_LOGGED_BYTES + 200, "{}", log.len());
        assert!(log.contains("whole=false"), "{log}");
    }
}

#[cfg(test)]
mod a_line_not_taken_tests {
    use super::the_answer_to_a_line_not_taken;
    use kxprov_api::read_request;

    const PASSWORD: &str = "the-web-login-password-of-this-test";
    const GRANT: &str = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";
    const PLAN: &str = "0123456789abcdef0123456789abcdef";

    /// The code and the message the daemon answers to `line`, which must not read.
    fn answered(line: &str) -> Result<(String, String, String), String> {
        let refused = read_request(line)
            .err()
            .ok_or_else(|| format!("{line} reads"))?;
        let answer = the_answer_to_a_line_not_taken(&refused);
        let error = answer.error.ok_or("an answer with no error")?;
        Ok((answer.id, error.code, error.message))
    }

    #[test]
    fn what_is_said_of_a_line_that_did_not_read_repeats_nothing_the_line_held() -> Result<(), String>
    {
        let a_grant_that_is_a_string = format!(
            r#"{{"id":"r1","method":"apply_plan","params":{{"plan_id":"{PLAN}","diff_hash":"dd","grant":"{GRANT}"}}}}"#
        );
        let a_password_where_the_act_goes = format!(
            r#"{{"id":"r2","method":"step_up","params":{{"plan_id":"{PLAN}","diff_hash":"dd","profile":"prod","purpose":"{PASSWORD}","password":"{PASSWORD}","session":"{PASSWORD}"}}}}"#
        );
        let a_method_that_is_a_secret = format!(r#"{{"id":"r3","method":"{PASSWORD}"}}"#);
        let cut_short =
            format!(r#"{{"id":"r4","method":"step_up","params":{{"password":"{PASSWORD}"#);
        let not_json = format!("{PASSWORD} {GRANT}");
        for (line, id) in [
            (&a_grant_that_is_a_string, "r1"),
            (&a_password_where_the_act_goes, "r2"),
            (&a_method_that_is_a_secret, "r3"),
            (&cut_short, "0"),
            (&not_json, "0"),
        ] {
            let (answered_under, code, message) = answered(line)?;
            assert_eq!(
                (answered_under.as_str(), code.as_str()),
                (id, "bad_request")
            );
            for held in [PASSWORD, GRANT, &PASSWORD[..8], &GRANT[..8]] {
                assert!(!message.contains(held), "{message}");
            }
            assert!(
                message.starts_with("the line "),
                "it says what kind of fault it was: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn it_says_the_kind_of_fault_and_where_on_the_line() -> Result<(), String> {
        let (_, _, not_json) = answered("not json")?;
        assert!(
            not_json.starts_with("the line is not JSON (line 1, column "),
            "{not_json}"
        );
        let (_, _, cut_short) = answered(r#"{"id":"r4","method":"#)?;
        assert!(
            cut_short.starts_with("the line ends before its JSON does (line 1, column "),
            "{cut_short}"
        );
        let (id, _, no_such_request) = answered(r#"{"id":"r5","method":"no_such_request"}"#)?;
        assert_eq!(id, "r5");
        assert!(
            no_such_request.starts_with("the line is not a request this daemon reads"),
            "{no_such_request}"
        );
        assert!(!no_such_request.contains("no_such_request"));
        Ok(())
    }
}

#[cfg(test)]
mod approval_refused_tests {
    use super::approval_refused;
    use crate::approval::ApprovalError;

    #[test]
    fn every_refusal_of_the_approval_book_has_a_code_of_its_own() {
        let limit = approval_refused(&ApprovalError::RateLimit {
            retry_after_secs: 1_234,
        });
        assert_eq!(
            limit.code,
            kxprov_api::ApiErrorCode::ApprovalRateLimited.as_str()
        );
        assert_eq!(limit.retry_after_secs, Some(1_234));
        for (other, code) in [
            (
                ApprovalError::NotFound,
                kxprov_api::ApiErrorCode::ApprovalNotFound.as_str(),
            ),
            (
                ApprovalError::Consumed,
                kxprov_api::ApiErrorCode::ApprovalConsumed.as_str(),
            ),
            (
                ApprovalError::Expired,
                kxprov_api::ApiErrorCode::ApprovalExpired.as_str(),
            ),
            (
                ApprovalError::ProfileMismatch,
                kxprov_api::ApiErrorCode::ApprovalProfileMismatch.as_str(),
            ),
            (
                ApprovalError::SameApprover,
                kxprov_api::ApiErrorCode::ApproverMustDiffer.as_str(),
            ),
        ] {
            let answer = approval_refused(&other);
            assert_eq!(answer.code, code, "{other:?}");
            assert_eq!(answer.retry_after_secs, None, "{other:?}");
            assert!(!other.is_a_fault(), "{other:?}");
        }
    }

    #[test]
    fn a_fault_of_the_book_is_internal_and_its_answer_holds_none_of_the_fault_s_text() {
        let unreadable = std::io::Error::other("the disk named sdq1 is on fire");
        let json = serde_json::from_slice::<serde_json::Value>(b"{ not json")
            .err()
            .map(ApprovalError::Json);
        let mut faults = vec![ApprovalError::Io(unreadable)];
        faults.extend(json);
        assert_eq!(faults.len(), 2);
        for fault in faults {
            let told = fault.to_string();
            let answer = approval_refused(&fault);
            assert!(fault.is_a_fault(), "{fault:?}");
            assert_eq!(answer.code, "internal", "{fault:?}");
            assert_eq!(answer.message, super::APPROVAL_BOOK_FAULT, "{fault:?}");
            assert_eq!(answer.retry_after_secs, None, "{fault:?}");
            for word in told.split_whitespace().filter(|word| word.len() > 3) {
                assert!(
                    !answer.message.contains(word) || super::APPROVAL_BOOK_FAULT.contains(word),
                    "{word:?} of {told:?} is in the answer"
                );
            }
            assert!(!answer.message.contains("sdq1") && !answer.message.contains("column"));
        }
    }
}

#[cfg(test)]
mod plan_refused_tests {
    use super::{plan_refused, PLAN_STORE_FAULT};
    use crate::plan_store::PlanError;

    #[test]
    fn every_refusal_of_the_plan_store_has_a_code_of_its_own_and_none_is_plan() {
        for (refused, code) in [
            (
                PlanError::NotFound,
                kxprov_api::ApiErrorCode::PlanNotFound.as_str(),
            ),
            (
                PlanError::Expired,
                kxprov_api::ApiErrorCode::PlanExpired.as_str(),
            ),
            (
                PlanError::AlreadyApplied,
                kxprov_api::ApiErrorCode::PlanAlreadyApplied.as_str(),
            ),
            (
                PlanError::TokenMismatch,
                kxprov_api::ApiErrorCode::PlanOfAnotherToken.as_str(),
            ),
            (
                PlanError::DiffMismatch,
                kxprov_api::ApiErrorCode::PlanHashMismatch.as_str(),
            ),
            (
                PlanError::ProfileMismatch,
                kxprov_api::ApiErrorCode::PlanProfileMismatch.as_str(),
            ),
            (
                PlanError::AmbiguousPrefix,
                kxprov_api::ApiErrorCode::AmbiguousPlanPrefix.as_str(),
            ),
            (
                PlanError::InvalidRef,
                kxprov_api::ApiErrorCode::InvalidPlanId.as_str(),
            ),
        ] {
            let answer = plan_refused(&refused);
            assert_eq!(answer.code, code, "{refused:?}");
            assert_ne!(answer.code, "plan", "{refused:?}");
            assert_eq!(answer.retry_after_secs, None, "{refused:?}");
        }
    }

    #[test]
    fn a_fault_of_the_plan_store_is_internal_and_its_answer_holds_none_of_the_fault_s_text() {
        let json = serde_json::from_slice::<serde_json::Value>(b"{ not json")
            .err()
            .map(PlanError::Json);
        let mut faults = vec![
            PlanError::Io(std::io::Error::other("the disk named sdq1 is on fire")),
            PlanError::IdMismatch,
            PlanError::Random,
        ];
        faults.extend(json);
        assert_eq!(faults.len(), 4);
        for fault in faults {
            let told = fault.to_string();
            let answer = plan_refused(&fault);
            assert_eq!(
                answer.code,
                kxprov_api::ApiErrorCode::Internal.as_str(),
                "{fault:?}"
            );
            assert_eq!(answer.message, PLAN_STORE_FAULT, "{fault:?}");
            for word in told.split_whitespace().filter(|word| word.len() > 3) {
                assert!(
                    !answer.message.contains(word) || PLAN_STORE_FAULT.contains(word),
                    "{word:?} of {told:?} is in the answer"
                );
            }
            assert!(!answer.message.contains("sdq1") && !answer.message.contains("column"));
        }
    }
}

#[cfg(test)]
mod gate_refused_tests {
    use crate::gates::ProdWriteGate;

    #[test]
    fn a_request_is_told_the_new_codes_and_a_job_keeps_the_codes_its_records_have_always_held() {
        for (gate, request, job) in [
            (
                ProdWriteGate::LiveWrites,
                kxprov_api::ApiErrorCode::LiveWritesOff.as_str(),
                "gate",
            ),
            (
                ProdWriteGate::Locked,
                kxprov_api::ApiErrorCode::Locked.as_str(),
                "locked",
            ),
            (
                ProdWriteGate::TransitionMismatch,
                kxprov_api::ApiErrorCode::TransitionBlocked.as_str(),
                "transition_blocked",
            ),
        ] {
            let refused = gate.refused();
            assert_eq!(refused.request_code.as_str(), request, "{gate:?}");
            assert_eq!(refused.job_code, job, "{gate:?}");
            assert!(!refused.message.is_empty(), "{gate:?}");
        }
    }
}

#[cfg(test)]
mod live_base_refused_tests {
    use super::{live_base_refused, PBX_PROTOCOL_FAULT, PBX_TRANSPORT_FAULT, PLAN_STORE_FAULT};
    use crate::plan_live::LiveBaseError;
    use crate::plan_store::PlanError;

    #[test]
    fn only_records_that_differ_are_a_changed_base_and_a_fault_on_the_way_says_so() {
        let changed = live_base_refused(&LiveBaseError::Changed);
        assert_eq!(
            changed.code,
            kxprov_api::ApiErrorCode::LiveBaseChanged.as_str()
        );

        let line = live_base_refused(&LiveBaseError::Transport("ttyUSB9 is busy".into()));
        assert_eq!(line.code, kxprov_api::ApiErrorCode::Transport.as_str());
        assert_eq!(line.message, PBX_TRANSPORT_FAULT);

        let answer = live_base_refused(&LiveBaseError::Protocol(kxtd1232::Error::Timeout));
        assert_eq!(answer.code, kxprov_api::ApiErrorCode::Protocol.as_str());
        assert_eq!(answer.message, PBX_PROTOCOL_FAULT);

        let short = live_base_refused(&LiveBaseError::ShortTable {
            needed: 70,
            got: 64,
        });
        assert_eq!(short.code, kxprov_api::ApiErrorCode::Protocol.as_str());
        assert_eq!(short.message, PBX_PROTOCOL_FAULT);

        let hash = live_base_refused(&LiveBaseError::Plan(PlanError::DiffMismatch));
        assert_eq!(
            hash.code,
            kxprov_api::ApiErrorCode::PlanHashMismatch.as_str()
        );

        let fault = live_base_refused(&LiveBaseError::Plan(PlanError::Io(std::io::Error::other(
            "the disk named sdq1 is on fire",
        ))));
        assert_eq!(fault.code, kxprov_api::ApiErrorCode::Internal.as_str());
        assert_eq!(fault.message, PLAN_STORE_FAULT);

        for not_changed in [&line, &answer, &short, &hash, &fault] {
            assert_ne!(
                not_changed.code,
                kxprov_api::ApiErrorCode::LiveBaseChanged.as_str()
            );
            assert!(!not_changed.message.contains("ttyUSB9"));
        }
    }
}
