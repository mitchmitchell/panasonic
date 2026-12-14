mod apply_page;
mod ask_again;
pub use ask_again::{ask_again, ASK_AGAIN_MESSAGE};
mod calls;
pub use calls::{csv_cell, CSV_EXPORT_MAX_ROWS, CSV_HEADER};
mod csrf;
mod expiry;
mod fields;
mod login_client;
mod login_limit;
mod session;
mod static_files;
mod templates;

use askama::Template;
use axum::extract::{ConnectInfo, Extension, Form, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use kxprov_api::{OperationalMode, Profile};
use kxprov_mock::{
    BackendError, CallerIdentity, DaemonBackend, PlanChangeRequest, PlanSummary, ReadFieldsRequest,
    WebSessionIdentity,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use templates::{DashboardTemplate, ReadFieldRow};
use tower_sessions::Session;

pub use login_client::{login_rate_ip_key, ServeProxyTrusted, WebConnectInfo};
pub use login_limit::{LoginGateError, LoginPrecheck, LoginRateLimiter};

/// Set by the gateway per listener: trust `X-Forwarded-For` only on Tailscale Serve fronted binds.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientIpPolicy {
    pub trust_x_forwarded_for: bool,
}
pub use calls::{
    call_log_message, query_from_form, CallsQuery, StreamLimiter, StreamPermit, CALLS_PAGE_SIZE,
};
pub use session::{
    absolute_session_valid, enforce_absolute_session_limit, is_n1_unregistered_web_path,
    now_unix_ms, reject_authenticated_login, require_web_session, SESSION_AUTH_KEY,
    SESSION_STARTED_MS_KEY, WEB_SESSION_ABSOLUTE_SECS, WEB_SESSION_IDLE_SECS,
};
pub use static_files::serve_static;

pub trait PasswordVerifier: Send + Sync {
    fn verify(&self, password: &str) -> bool;
}

#[derive(Clone)]
pub struct WebState {
    pub backend: Arc<dyn DaemonBackend>,
    pub admin: Arc<dyn PasswordVerifier>,
    pub login_limiter: Arc<crate::login_limit::LoginRateLimiter>,
    /// Open live call-log streams per web session.
    pub call_streams: Arc<calls::StreamLimiter>,
}

pub fn sign_in_page_title() -> &'static str {
    "Sign in"
}

pub fn router(state: WebState) -> Router {
    Router::new()
        .route("/static/{file}", get(static_file))
        .route("/login", get(login_form).post(login_submit))
        .route("/logout", post(logout))
        .route("/", get(dashboard))
        .route("/status", get(dashboard))
        .route("/read", post(read_record))
        .route("/plan", post(plan_change))
        .route(
            "/plan/{plan_id}/apply",
            get(apply_page::confirm).post(apply_page::submit),
        )
        .route("/plan/{plan_id}/apply/status", get(apply_page::status))
        .route("/api/plan", post(plan_change))
        .route("/calls", get(calls::calls_page))
        .route("/calls/status", get(calls::calls_status))
        .route("/calls/export.csv", get(calls::calls_export_csv))
        .route("/calls/stream", get(calls::calls_stream))
        .with_state(state)
}

async fn static_file(Path(file): Path<String>) -> impl IntoResponse {
    serve_static(file).await
}

pub fn operational_mode_banner_label(mode: OperationalMode) -> &'static str {
    match mode {
        OperationalMode::Testing => "TESTING",
        OperationalMode::Production => "PRODUCTION",
    }
}

pub fn environment_banner(profile: Profile, mode: OperationalMode) -> (&'static str, &'static str) {
    match profile {
        Profile::Sim => ("SIMULATOR \u{b7} no phone system connected", "sim"),
        Profile::Test | Profile::Prod => (
            operational_mode_banner_label(mode),
            operational_mode_banner_class(mode),
        ),
    }
}

pub fn operational_mode_banner_class(mode: OperationalMode) -> &'static str {
    match mode {
        OperationalMode::Testing => "testing",
        OperationalMode::Production => "production",
    }
}

fn default_plan_form() -> (String, String, String, String) {
    (
        "36".into(),
        "1".into(),
        "cid_number".into(),
        "5550100".into(),
    )
}

fn empty_dashboard(csrf: &str) -> DashboardTemplate {
    let (table_value, record_value, field_value, new_value_value) = default_plan_form();
    DashboardTemplate {
        show_mode_banner: false,
        mode_banner: String::new(),
        mode_banner_class: String::new(),
        show_profile_badge: false,
        profile_badge: String::new(),
        profile_badge_class: String::new(),
        show_status: false,
        locked: false,
        queue_depth: 0,
        table_value,
        record_value,
        record_help: fields::record_range_help(),
        field_value,
        new_value_value,
        show_read_form_error: false,
        read_form_error: String::new(),
        show_read_result: false,
        read_table: 0,
        read_record: 0,
        read_fields: Vec::new(),
        show_plan_form_error: false,
        plan_form_error: String::new(),
        show_plan: false,
        plan_id_hex: String::new(),
        diff_hash_hex: String::new(),
        plan_summary: String::new(),
        plan_table: 0,
        plan_record: 0,
        plan_field: String::new(),
        plan_old_value: String::new(),
        plan_new_value: String::new(),
        show_production_plan_hint: false,
        plan_expires_at_iso: String::new(),
        plan_expires_at_chicago: String::new(),
        plan_expires_at_ms: String::new(),
        show_apply_link: false,
        web_apply_off: String::new(),
        csrf_token: csrf.to_string(),
    }
}

fn profile_badge_label(profile: Profile) -> (String, String) {
    let wire = serde_json::to_string(&profile).unwrap_or_else(|_| "\"test\"".into());
    let trimmed = wire.trim_matches('"');
    (trimmed.to_ascii_uppercase(), trimmed.to_string())
}

async fn fill_dashboard_from_status(
    tpl: &mut DashboardTemplate,
    state: &WebState,
    caller: &CallerIdentity,
) {
    if let Ok(status) = state.backend.status(caller).await {
        tpl.show_mode_banner = true;
        let (banner, banner_class) = environment_banner(status.profile, status.operational_mode);
        tpl.mode_banner = banner.into();
        tpl.mode_banner_class = banner_class.into();
        tpl.show_profile_badge = true;
        let (badge, badge_class) = profile_badge_label(status.profile);
        tpl.profile_badge = badge;
        tpl.profile_badge_class = badge_class;
        tpl.show_status = true;
        tpl.locked = status.locked;
        tpl.queue_depth = status.queue_depth;
    }
}

pub const EMPTY_VALUE_LABEL: &str = "(empty)";

/// How a read shows a password or code that is set. Its value is never shown.
pub const SECRET_SET_LABEL: &str = "set (hidden)";
/// How a read shows a password or code that is empty.
pub const SECRET_UNSET_LABEL: &str = "not set";

fn display_value(value: &str) -> String {
    if value.trim().is_empty() {
        EMPTY_VALUE_LABEL.into()
    } else {
        value.to_string()
    }
}

pub fn shows_production_plan_hint(profile: Profile, mode: OperationalMode) -> bool {
    profile != Profile::Sim && mode == OperationalMode::Production
}

fn apply_plan_result(
    tpl: &mut DashboardTemplate,
    summary: &PlanSummary,
    profile: Profile,
    mode: OperationalMode,
) {
    tpl.show_plan = true;
    tpl.plan_id_hex = summary.plan_id.as_str().to_owned();
    tpl.diff_hash_hex = summary.diff_hash.0.clone();
    tpl.plan_summary = summary.summary.clone();
    tpl.plan_table = summary.table;
    tpl.plan_record = fields::record_label(summary.table, summary.record);
    tpl.plan_field = summary.field.clone();
    tpl.plan_old_value = display_value(&summary.old_value);
    tpl.plan_new_value = display_value(&summary.new_value);
    if shows_production_plan_hint(profile, mode) {
        tpl.plan_expires_at_iso = summary.expires_at.clone();
        tpl.plan_expires_at_chicago = expiry::format_expiry_chicago(&summary.expires_at);
        tpl.plan_expires_at_ms = expiry::expiry_unix_ms(&summary.expires_at)
            .map(|ms| ms.to_string())
            .unwrap_or_default();
        tpl.show_production_plan_hint = true;
    }
}

const PBX_TRANSPORT_MESSAGE: &str =
    "Could not open the phone system's serial port. Nothing was changed. Try again in a minute.";
const PBX_PROTOCOL_MESSAGE: &str = "The phone system did not answer as expected, so nothing was read or changed. Try again in a minute.";
const DAEMON_FAULT_MESSAGE: &str = "The provisioning service could not answer. Nothing about your entries was wrong, and nothing was changed. Try again, and tell the admin if it keeps happening.";
const QUEUE_FULL_MESSAGE: &str =
    "The provisioning service is busy with other work. Nothing was changed. Try again in a minute.";

fn plan_error_message(err: BackendError, form: &PlanForm) -> String {
    match err {
        BackendError::RecordNotFound { .. } => format!(
            "Table {}, record {} could not be read from the phone system, so no plan was created. Check the record number and try again.",
            form.table.trim(),
            form.record.trim()
        ),
        BackendError::ForbiddenScope => {
            "You don't have permission to create plans with this session.".into()
        }
        BackendError::BadRequest(field) => match field {
            "field" => "That field is not valid for the phone table you chose.".into(),
            other => format!("Invalid input: {other}."),
        },
        BackendError::UnexpectedReply
        | BackendError::DaemonUnreachable
        | BackendError::ReplyLost => DAEMON_FAULT_MESSAGE.into(),
        BackendError::PlanExpired => "That plan window has expired. Create a new plan.".into(),
        BackendError::PbxTransport => PBX_TRANSPORT_MESSAGE.into(),
        BackendError::PbxProtocol => PBX_PROTOCOL_MESSAGE.into(),
        BackendError::Internal => DAEMON_FAULT_MESSAGE.into(),
        BackendError::QueueFull => QUEUE_FULL_MESSAGE.into(),
        _ => "Could not create the plan. Check your entries and try again.".into(),
    }
}

fn read_error_message(err: BackendError) -> String {
    match err {
        BackendError::ForbiddenScope => {
            "You don't have permission to read phone data with this session.".into()
        }
        BackendError::BadRequest(field) => format!("Invalid input: {field}."),
        BackendError::UnexpectedReply
        | BackendError::DaemonUnreachable
        | BackendError::ReplyLost => DAEMON_FAULT_MESSAGE.into(),
        BackendError::PbxTransport => PBX_TRANSPORT_MESSAGE.into(),
        BackendError::PbxProtocol => PBX_PROTOCOL_MESSAGE.into(),
        BackendError::Internal => DAEMON_FAULT_MESSAGE.into(),
        BackendError::QueueFull => QUEUE_FULL_MESSAGE.into(),
        _ => "Could not read that record. Check your entries and try again.".into(),
    }
}

/// A request whose session has no id. It is from no one, and is answered `401`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoSession;

impl IntoResponse for NoSession {
    fn into_response(self) -> Response {
        (StatusCode::UNAUTHORIZED, "no session").into_response()
    }
}

/// Who a request is from: its web session, named by the hash of the session's id.
///
/// A session that has no id is no one. Its request goes no further, so that an
/// identity is only ever made from an id that is there: no two sessions without one
/// share a hash, a rate limit or a plan.
///
/// # Errors
///
/// [`NoSession`] when the session has no id.
fn caller_from_session(session: &Session) -> Result<CallerIdentity, NoSession> {
    match session.id() {
        Some(id) => Ok(CallerIdentity::Web(WebSessionIdentity::of_session_id(
            &id.to_string(),
        ))),
        None => Err(NoSession),
    }
}

/// Display / audit client IP (last XFF hop when trusted Serve proxy, else socket peer).
pub fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_x_forwarded_for: bool,
    serve_proxy_trusted: bool,
) -> String {
    const UNKNOWN_PEER: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
    let peer = peer.unwrap_or(UNKNOWN_PEER);
    if trust_x_forwarded_for && serve_proxy_trusted {
        if let Some(ip) = login_client::x_forwarded_for_last(headers) {
            return ip.to_string();
        }
    }
    peer.ip().to_string()
}

fn login_rate_limited_response(message: &str, retry_after: std::time::Duration) -> Response {
    let secs = retry_after.as_secs().max(1);
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, message.to_string()).into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&secs.to_string()) {
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, value);
    }
    resp
}

const RENDER_FALLBACK_REASON: &str =
    "askama render fails only on a template bug; answer with plain text instead of panicking the handler";

fn render_page<T: Template>(tpl: &T) -> Html<String> {
    Html(tpl.render().unwrap_or_else(|err| {
        tracing::warn!(reason = RENDER_FALLBACK_REASON, %err, "page render failed");
        "This page could not be shown. Reload to try again.".into()
    }))
}

pub fn error_page(status: StatusCode, title: &str, message: &str, next_step: &str) -> Response {
    let html = templates::ErrorTemplate {
        page_title: title.into(),
        message: message.into(),
        next_step: next_step.into(),
    }
    .render()
    .unwrap_or_else(|err| {
        tracing::warn!(reason = RENDER_FALLBACK_REASON, %err, "error page render failed");
        format!("{title}. {message} {next_step}")
    });
    (status, Html(html)).into_response()
}

pub fn stale_form_page() -> Response {
    error_page(
        StatusCode::FORBIDDEN,
        "Your session needs a refresh",
        "This form came from an old or different page, so nothing was changed.",
        "Go back to the home page and try again. If it keeps happening, sign in again.",
    )
}

pub const LOGIN_FAILED_MESSAGE: &str = "That password isn't correct. Try again.";

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(default)]
    error: Option<String>,
}

async fn login_form(session: Session, Query(query): Query<LoginQuery>) -> impl IntoResponse {
    let show_error = query.error.is_some();
    let token = csrf::token_for_session(&session).await;
    let cookie = csrf::csrf_set_cookie_value(&token);
    (
        [(header::SET_COOKIE, cookie)],
        render_page(&templates::LoginTemplate {
            page_title: sign_in_page_title().into(),
            show_error,
            error: if show_error {
                LOGIN_FAILED_MESSAGE.into()
            } else {
                String::new()
            },
            csrf_token: token,
        }),
    )
}

#[derive(Deserialize)]
struct LoginForm {
    password: String,
    #[serde(default, rename = "_csrf")]
    _csrf: String,
}

#[derive(Deserialize)]
struct LogoutForm {
    #[serde(default, rename = "_csrf")]
    _csrf: String,
}

async fn login_submit(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    connect: Option<Extension<WebConnectInfo>>,
    policy: Option<Extension<ClientIpPolicy>>,
    Form(form): Form<LoginForm>,
) -> Response {
    if let Some(resp) = csrf::verify_form_csrf(&session, &headers, &form._csrf).await {
        return resp;
    }
    let trust = policy
        .as_ref()
        .map(|Extension(p)| p.trust_x_forwarded_for)
        .unwrap_or(false);
    let WebConnectInfo {
        remote: peer,
        serve_proxy_trusted,
    } = connect
        .map(|Extension(info)| info)
        .unwrap_or_else(|| WebConnectInfo::from_parts(peer, false));
    let ip_key = login_rate_ip_key(&headers, peer, trust, serve_proxy_trusted);
    let session_prior_ip_key = session
        .get::<String>(crate::session::SESSION_LOGIN_IP_KEY)
        .await
        .ok()
        .flatten();
    let acct_key = "acct:admin".to_string();
    match state.login_limiter.precheck_login(&acct_key, &ip_key).await {
        LoginPrecheck::IpRateLimited(delay) => {
            return login_rate_limited_response(
                "Too many login attempts from this address. Try again later.",
                delay,
            );
        }
        LoginPrecheck::Ready => {}
    }
    let outcome = state
        .login_limiter
        .enter_account_login(
            &acct_key,
            &ip_key,
            session_prior_ip_key.as_deref(),
            || async {
                if !state.admin.verify(&form.password) {
                    state.login_limiter.record_failure(&acct_key, &ip_key).await;
                    return Redirect::to("/login?error=1").into_response();
                }
                state.login_limiter.on_success(&acct_key, &ip_key).await;
                let _ = session
                    .insert(crate::session::SESSION_LOGIN_IP_KEY, ip_key.clone())
                    .await;
                let _ = session.cycle_id().await;
                let _ = csrf::rotate_for_session(&session).await;
                let _ = session.insert(crate::session::SESSION_AUTH_KEY, true).await;
                let _ = session
                    .insert(
                        crate::session::SESSION_STARTED_MS_KEY,
                        crate::session::now_unix_ms(),
                    )
                    .await;
                Redirect::to("/").into_response()
            },
        )
        .await;
    match outcome {
        Ok(resp) => resp,
        Err(LoginGateError::IpRateLimited(delay)) => login_rate_limited_response(
            "Too many login attempts from this address. Try again later.",
            delay,
        ),
        Err(
            LoginGateError::AccountQueueFull
            | LoginGateError::AccountQueueTimeout
            | LoginGateError::AccountPaceRejected,
        ) => (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many login attempts. Try again shortly.",
        )
            .into_response(),
    }
}

async fn logout(session: Session, headers: HeaderMap, Form(form): Form<LogoutForm>) -> Response {
    if let Some(resp) = csrf::verify_form_csrf(&session, &headers, &form._csrf).await {
        return resp;
    }
    let _ = session.delete().await;
    Redirect::to("/login").into_response()
}

#[derive(Deserialize)]
pub struct TableRecordForm {
    #[serde(default)]
    table: String,
    #[serde(default)]
    record: String,
    #[serde(default, rename = "_csrf")]
    pub _csrf: String,
}

#[derive(Deserialize)]
pub struct PlanForm {
    #[serde(default)]
    table: String,
    #[serde(default)]
    record: String,
    #[serde(default)]
    field: String,
    #[serde(default)]
    new_value: String,
    /// The new value of a password or code, typed into a masked box. Never echoed back
    /// into the page, and printed by nothing: it is a [`kxprov_api::Secret`].
    #[serde(default)]
    secret_value: kxprov_api::Secret,
    /// The same value typed a second time, to catch a slip no one can see.
    #[serde(default)]
    secret_value_again: kxprov_api::Secret,
    /// Ticked to clear a code: the only way empty masked boxes plan an empty value.
    #[serde(default)]
    secret_clear: Option<String>,
    #[serde(default, rename = "_csrf")]
    pub _csrf: String,
}

/// What the page says when a password or code is typed into the plain box. The page
/// keeps nothing of it.
pub const SECRET_IN_PLAIN_BOX: &str = "A password or code goes only in the two masked boxes, never in New value. Type it again there.";

/// What the page says when the masked boxes are empty and clearing was not chosen.
pub const SECRET_EMPTY: &str =
    "Type the new password or code in both masked boxes, or tick Clear it to empty it.";

/// What the page says when clearing is ticked but the masked boxes hold a value.
pub const SECRET_CLEAR_AND_VALUE: &str =
    "Either tick Clear it or type a new value in the masked boxes, not both.";

/// What the page says when the two masked entries differ. It names neither.
pub const SECRET_ENTRIES_DIFFER: &str =
    "The two entries of the new password or code do not match. Type it again in both boxes.";

fn parse_table_record(form: &TableRecordForm) -> Result<(u8, u16), String> {
    let table = fields::parse_table_input(&form.table)?;
    let record = fields::parse_record_input(table, &form.record)?;
    Ok((table, record))
}

async fn read_record(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<TableRecordForm>,
) -> Response {
    if let Some(resp) = csrf::verify_form_csrf(&session, &headers, &form._csrf).await {
        return resp;
    }
    let token = csrf::token_for_session(&session).await;
    let caller = match caller_from_session(&session) {
        Ok(caller) => caller,
        Err(no_session) => return no_session.into_response(),
    };
    let mut tpl = empty_dashboard(&token);
    tpl.table_value = form.table.clone();
    tpl.record_value = form.record.clone();
    fill_dashboard_from_status(&mut tpl, &state, &caller).await;

    let (table, record) = match parse_table_record(&form) {
        Ok(v) => v,
        Err(msg) => {
            tpl.show_read_form_error = true;
            tpl.read_form_error = msg;
            return render_page(&tpl).into_response();
        }
    };

    match state
        .backend
        .read_fields(&caller, ReadFieldsRequest { table, record })
        .await
    {
        Ok(resp) => {
            tpl.show_read_result = true;
            tpl.read_table = table;
            tpl.read_record = fields::record_label(table, record);
            tpl.read_fields = resp
                .fields
                .into_iter()
                .map(|f| ReadFieldRow {
                    value: match (&f.value, f.redacted) {
                        (Some(value), false) => display_value(value),
                        _ if f.set == Some(true) => SECRET_SET_LABEL.into(),
                        _ => SECRET_UNSET_LABEL.into(),
                    },
                    name: f.name,
                })
                .collect();
        }
        Err(err) => {
            tpl.show_read_form_error = true;
            tpl.read_form_error = read_error_message(err);
        }
    }

    render_page(&tpl).into_response()
}

async fn dashboard(State(state): State<WebState>, session: Session) -> Response {
    let token = csrf::token_for_session(&session).await;
    let cookie = csrf::csrf_set_cookie_value(&token);
    let caller = match caller_from_session(&session) {
        Ok(caller) => caller,
        Err(no_session) => return no_session.into_response(),
    };
    let mut tpl = empty_dashboard(&token);
    fill_dashboard_from_status(&mut tpl, &state, &caller).await;
    ([(header::SET_COOKIE, cookie)], render_page(&tpl)).into_response()
}

fn parse_plan_form(form: &PlanForm) -> Result<PlanChangeRequest, String> {
    let (table, record) = parse_table_record(&TableRecordForm {
        table: form.table.clone(),
        record: form.record.clone(),
        _csrf: String::new(),
    })?;
    let kind = fields::field_for_table(table, &form.field)?;
    let new_value = if kind.is_secret() {
        if !form.new_value.is_empty() {
            return Err(SECRET_IN_PLAIN_BOX.into());
        }
        if form.secret_value != form.secret_value_again {
            return Err(SECRET_ENTRIES_DIFFER.into());
        }
        match (form.secret_clear.is_some(), form.secret_value.is_empty()) {
            (false, true) => return Err(SECRET_EMPTY.into()),
            (true, false) => return Err(SECRET_CLEAR_AND_VALUE.into()),
            (true, true) | (false, false) => form.secret_value.clone(),
        }
    } else {
        kxprov_api::Secret::new(form.new_value.clone())
    };
    Ok(PlanChangeRequest {
        table,
        record,
        field: form.field.clone(),
        new_value,
        base_bytes: Vec::new(),
        new_bytes: Vec::new(),
    })
}

async fn plan_change(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Form(form): Form<PlanForm>,
) -> Response {
    if let Some(resp) = csrf::verify_form_csrf(&session, &headers, &form._csrf).await {
        return resp;
    }
    let token = csrf::token_for_session(&session).await;
    let caller = match caller_from_session(&session) {
        Ok(caller) => caller,
        Err(no_session) => return no_session.into_response(),
    };
    let mut tpl = empty_dashboard(&token);
    tpl.table_value = form.table.clone();
    tpl.record_value = form.record.clone();
    tpl.field_value = form.field.clone();
    if !kxprov_mock::is_secret_field(&form.field) {
        tpl.new_value_value = form.new_value.clone();
    }
    fill_dashboard_from_status(&mut tpl, &state, &caller).await;

    let (profile, mode, web_apply) = match state.backend.status(&caller).await {
        Ok(status) => (status.profile, status.operational_mode, status.web_apply),
        Err(_) => {
            tpl.show_plan_form_error = true;
            tpl.plan_form_error =
                "Could not read daemon status. Planning is unavailable until status succeeds."
                    .into();
            return render_page(&tpl).into_response();
        }
    };

    let request = match parse_plan_form(&form) {
        Ok(req) => req,
        Err(msg) => {
            tpl.show_plan_form_error = true;
            tpl.plan_form_error = msg;
            return render_page(&tpl).into_response();
        }
    };

    match state.backend.plan_change(&caller, request).await {
        Ok(summary) => {
            apply_page::hold_plan(&session, &summary, profile).await;
            apply_plan_result(&mut tpl, &summary, profile, mode);
            match apply_page::web_apply_off(web_apply) {
                None => tpl.show_apply_link = true,
                Some(why) => tpl.web_apply_off = why.into(),
            }
        }
        Err(err) => {
            tpl.show_plan_form_error = true;
            tpl.plan_form_error = plan_error_message(err, &form);
        }
    }

    render_page(&tpl).into_response()
}

#[cfg(test)]
mod client_ip_tests {
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn trusts_x_forwarded_for_only_when_listener_allows() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
        let peer = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(client_ip(&headers, Some(peer), true, true), "203.0.113.5");
        assert_eq!(client_ip(&headers, Some(peer), false, false), "127.0.0.1");

        let peer = "10.0.0.2:443".parse().unwrap();
        assert_eq!(client_ip(&headers, Some(peer), true, true), "203.0.113.5");
        assert_eq!(client_ip(&headers, Some(peer), false, false), "10.0.0.2");
    }
}

#[cfg(test)]
mod display_value_tests {
    use super::*;

    #[test]
    fn blank_values_show_empty_label() {
        assert_eq!(display_value(""), EMPTY_VALUE_LABEL);
        assert_eq!(display_value("   "), EMPTY_VALUE_LABEL);
        assert_eq!(display_value("5550100"), "5550100");
    }

    #[test]
    fn production_hint_only_off_sim_in_production_mode() {
        assert!(!shows_production_plan_hint(
            Profile::Sim,
            OperationalMode::Production
        ));
        assert!(shows_production_plan_hint(
            Profile::Prod,
            OperationalMode::Production
        ));
        assert!(shows_production_plan_hint(
            Profile::Test,
            OperationalMode::Production
        ));
        assert!(!shows_production_plan_hint(
            Profile::Prod,
            OperationalMode::Testing
        ));
    }
}

#[cfg(test)]
mod plan_error_message_tests {
    use super::*;

    #[test]
    fn record_not_found_names_the_form_label_and_says_no_plan() {
        let form = PlanForm {
            table: "36".into(),
            record: "12".into(),
            field: "cid_name".into(),
            new_value: "X".into(),
            secret_value: Default::default(),
            secret_value_again: Default::default(),
            secret_clear: None,
            _csrf: String::new(),
        };
        let msg = plan_error_message(
            BackendError::RecordNotFound {
                table: 36,
                record: 11,
            },
            &form,
        );
        assert!(msg.contains("Table 36, record 12"), "{msg}");
        assert!(msg.contains("no plan was created"), "{msg}");
    }
}

#[cfg(test)]
mod pbx_error_message_tests {
    use super::*;

    #[test]
    fn read_and_plan_show_plain_pbx_errors() {
        for err in [BackendError::PbxTransport, BackendError::PbxProtocol] {
            let read = read_error_message(err.clone());
            assert!(!read.contains("Invalid input"), "{read}");
            assert!(read.contains("phone system"), "{read}");
        }
        let form = PlanForm {
            table: "36".into(),
            record: "12".into(),
            field: "cid_name".into(),
            new_value: "X".into(),
            secret_value: Default::default(),
            secret_value_again: Default::default(),
            secret_clear: None,
            _csrf: String::new(),
        };
        assert_eq!(
            plan_error_message(BackendError::PbxProtocol, &form),
            PBX_PROTOCOL_MESSAGE
        );
        assert_eq!(
            read_error_message(BackendError::PbxTransport),
            PBX_TRANSPORT_MESSAGE
        );
    }

    #[test]
    fn the_read_and_plan_pages_answer_each_new_refusal_without_the_daemon_s_words_and_a_fault_or_a_full_queue_as_such(
    ) {
        let form = PlanForm {
            table: "36".into(),
            record: "12".into(),
            field: "cid_name".into(),
            new_value: "X".into(),
            secret_value: Default::default(),
            secret_value_again: Default::default(),
            secret_clear: None,
            _csrf: String::new(),
        };
        for err in [
            BackendError::Locked,
            BackendError::TransitionBlocked,
            BackendError::PlanAlreadyApplied,
            BackendError::PlanOfAnotherToken,
            BackendError::PlanHashMismatch,
            BackendError::PlanProfileMismatch,
            BackendError::LiveBaseChanged,
            BackendError::QueueFull,
            BackendError::Internal,
            BackendError::BadRequest("value"),
            BackendError::BadRequest("range"),
            BackendError::UnexpectedReply,
            BackendError::DaemonUnreachable,
            BackendError::ReplyLost,
        ] {
            for told in [
                plan_error_message(err.clone(), &form),
                read_error_message(err.clone()),
            ] {
                assert!(!told.is_empty(), "{err:?}");
                assert!(!told.contains("daemon"), "{err:?}: {told}");
            }
        }
        for err in [
            BackendError::UnexpectedReply,
            BackendError::DaemonUnreachable,
            BackendError::ReplyLost,
        ] {
            assert_eq!(
                plan_error_message(err.clone(), &form),
                DAEMON_FAULT_MESSAGE,
                "{err:?}: the forms write nothing to the phone system, so the fault's line holds"
            );
            assert_eq!(
                read_error_message(err.clone()),
                DAEMON_FAULT_MESSAGE,
                "{err:?}"
            );
        }
        assert_eq!(
            plan_error_message(BackendError::Internal, &form),
            DAEMON_FAULT_MESSAGE
        );
        assert_eq!(
            read_error_message(BackendError::QueueFull),
            QUEUE_FULL_MESSAGE
        );
        assert_eq!(
            read_error_message(BackendError::Internal),
            DAEMON_FAULT_MESSAGE
        );
        assert_eq!(
            plan_error_message(BackendError::QueueFull, &form),
            QUEUE_FULL_MESSAGE
        );
    }
}

#[cfg(test)]
mod caller_tests {
    use super::caller_from_session;
    use axum::http::StatusCode;
    use kxprov_mock::CallerIdentity;
    use std::sync::Arc;
    use tower_sessions::session::Id;
    use tower_sessions::{MemoryStore, Session};

    fn session_with(id: Option<Id>) -> Session {
        Session::new(id, Arc::new(MemoryStore::default()), None)
    }

    /// The hash a session with the id `id` is named by.
    fn named_by(id: Id) -> Result<kxprov_api::SessionHash, String> {
        match caller_from_session(&session_with(Some(id))) {
            Ok(CallerIdentity::Web(web)) => Ok(web.session_hash().clone()),
            Ok(other) => Err(format!("not a web caller: {other:?}")),
            Err(refused) => Err(format!("refused: {refused:?}")),
        }
    }

    #[test]
    fn a_session_is_named_by_the_hash_of_its_own_id() -> Result<(), String> {
        let (one, another) = (Id::default(), Id::default());
        assert_ne!(one, another);

        assert_eq!(
            named_by(one)?,
            kxprov_api::SessionHash::of_session_id(&one.to_string())
        );
        assert_ne!(named_by(one)?, named_by(another)?);
        Ok(())
    }

    struct NoPassword;

    impl super::PasswordVerifier for NoPassword {
        fn verify(&self, _password: &str) -> bool {
            false
        }
    }

    fn web_state() -> super::WebState {
        super::WebState {
            call_streams: Default::default(),
            backend: Arc::new(kxprov_mock::MockDaemon::new()),
            admin: Arc::new(NoPassword),
            login_limiter: Arc::new(super::LoginRateLimiter::new(
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(30),
                std::time::Duration::from_secs(300),
            )),
        }
    }

    /// The `POST` handlers check the form's CSRF token before they ask who the
    /// request is from, so through the router a session that has a token has been saved
    /// and has an id. Called as a function, with a session that holds a token and has no
    /// id, each of them still refuses it.
    #[tokio::test]
    async fn a_post_handler_refuses_a_session_with_no_id_even_when_it_holds_a_csrf_token(
    ) -> Result<(), String> {
        use axum::extract::{Form, State};
        use axum::http::{header, HeaderMap, HeaderValue};
        use axum::response::IntoResponse;

        let session = session_with(None);
        let token = crate::csrf::token_for_session(&session).await;
        assert_eq!(session.id(), None, "the session has no id");
        let cookie = format!("{}={token}", crate::csrf::CSRF_COOKIE_NAME);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&cookie).map_err(|e| e.to_string())?,
        );

        let read = super::read_record(
            State(web_state()),
            session.clone(),
            headers.clone(),
            Form(super::TableRecordForm {
                table: "0x24".into(),
                record: "0".into(),
                _csrf: token.clone(),
            }),
        )
        .await;
        assert_eq!(read.status(), StatusCode::UNAUTHORIZED, "/read");

        let backend = Arc::new(kxprov_mock::MockDaemon::new());
        let mut state = web_state();
        state.backend = backend.clone();
        let apply = super::apply_page::submit(
            State(state),
            session.clone(),
            headers.clone(),
            axum::extract::Path("0123456789abcdef0123456789abcdef".to_owned()),
            Ok(Form(super::apply_page::ApplyForm {
                csrf: token.clone(),
            })),
        )
        .await;
        assert_eq!(
            apply.status(),
            StatusCode::NOT_FOUND,
            "/plan/{{plan_id}}/apply"
        );
        assert_eq!(backend.web_calls().await, vec![], "no daemon call");

        let plan = super::plan_change(
            State(web_state()),
            session,
            headers,
            Form(super::PlanForm {
                table: "0x24".into(),
                record: "0".into(),
                field: "name".into(),
                new_value: "x".into(),
                secret_value: Default::default(),
                secret_value_again: Default::default(),
                secret_clear: None,
                _csrf: token,
            }),
        )
        .await;
        assert_eq!(
            plan.into_response().status(),
            StatusCode::UNAUTHORIZED,
            "/plan"
        );
        Ok(())
    }

    #[test]
    fn a_session_with_no_id_is_refused_and_is_given_no_name() -> Result<(), String> {
        let refused = match caller_from_session(&session_with(None)) {
            Err(refused) => refused,
            Ok(named) => {
                return Err(format!(
                "a session with no id was named, as every other such session would be: {named:?}"
            ))
            }
        };
        assert_eq!(
            axum::response::IntoResponse::into_response(refused).status(),
            StatusCode::UNAUTHORIZED
        );
        Ok(())
    }
}
