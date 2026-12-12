//! The web apply page (#39 (c)): a signed-in web session applies the plan it made, and
//! on the prod profile approves it first, each act on a grant its step-up for that act
//! gave.
//!
//! The page shows the plan this session made at `POST /plan` and holds in the session
//! ([`HeldPlan`]), and nothing else: the diff comes from that plan, and whether it can be
//! applied comes from [`DaemonBackend::apply_status`]. What an approval and an apply are
//! of (the plan id, its hash and its profile) is taken from the session and checked
//! against the daemon, never from the form. The form carries the password, and on prod
//! the typed digits and the tick box, and its CSRF token.

use askama::Template;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use kxprov_api::{
    ApplyEnd, ApplyJobState, ApplyJobStatus, ApplyStatusResult, ApprovalState, B0Expected,
    B0Refusal, GateRefusal, PlanId, Profile, StepUpPassword, StepUpPurpose, WebApply, WebApplyOff,
};
use kxprov_mock::{BackendError, CallerIdentity, PlanSummary, StepUpRequest, WebSessionIdentity};
use serde::{Deserialize, Serialize};
use tower_sessions::Session;

use crate::{csrf, render_page, WebState};

/// The session key the plan this session made is held under.
pub(crate) const HELD_PLAN_KEY: &str = "web_held_plan";

/// How long after its apply was queued the status page keeps asking again by itself.
pub(crate) const REFRESH_FOR_MS: u64 = 5 * 60 * 1000;

/// How often the status page asks again, in seconds, while the apply has not ended.
pub(crate) const REFRESH_EVERY_SECS: u64 = 2;

/// How long a refusal tells a caller to wait where the daemon told no wait.
pub(crate) const RETRY_AFTER_UNTOLD_SECS: u64 = 60;

/// The plan this session made, as `POST /plan` was answered, with the profile the
/// daemon ran then. It is the one plan the apply page shows, and it is replaced by the
/// next plan this session makes. The session ends with it.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct HeldPlan {
    pub summary: PlanSummary,
    pub profile: Profile,
    /// When this session's apply of the plan was queued, in ms since the epoch.
    #[serde(default)]
    pub queued_at_ms: Option<u64>,
}

/// Holds `summary` as the plan this session made, in place of any it made before.
pub(crate) async fn hold_plan(session: &Session, summary: &PlanSummary, profile: Profile) {
    let held = HeldPlan {
        summary: summary.clone(),
        profile,
        queued_at_ms: None,
    };
    if let Err(err) = session.insert(HELD_PLAN_KEY, held).await {
        tracing::warn!(%err, "the plan could not be held in the session");
    }
}

async fn held_plan(session: &Session) -> Option<HeldPlan> {
    match session.get::<HeldPlan>(HELD_PLAN_KEY).await {
        Ok(held) => held,
        Err(err) => {
            tracing::warn!(%err, "the plan held in the session could not be read");
            None
        }
    }
}

/// The form of the apply page. It has no `Debug`, so that the password is never
/// printed with it.
#[derive(Deserialize)]
pub(crate) struct ApplyForm {
    #[serde(default, rename = "_csrf")]
    pub(crate) csrf: String,
    #[serde(default)]
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) typed_prefix: String,
    #[serde(default)]
    pub(crate) approve: Option<String>,
}

/// The page answered for every plan this session cannot be shown: one it did not make,
/// one it no longer holds, one the daemon holds otherwise, and a path that is no plan
/// id. It is the same page for all of them, so that it tells nothing of other plans.
pub(crate) fn plan_not_here() -> Response {
    no_store(crate::error_page(
        StatusCode::NOT_FOUND,
        "Plan not found",
        "This is not a plan you made in this session, or it is no longer held.",
        "Plan the change again from the home page.",
    ))
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn with_retry_after(mut response: Response, secs: u64) -> Response {
    if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// What the apply page says where the service could not be reached: nothing was sent.
const DAEMON_UNREACHABLE_LINE: &str =
    "The service could not be reached. Nothing was sent. Try again in a moment.";

/// What the apply page says where the service stopped answering after the apply was
/// sent: it may have been carried out, so the page never says nothing was sent, and
/// sends the operator to the plan's status before an apply again.
const REPLY_LOST_LINE: &str = "The service stopped answering after the request was sent, so it may have been carried out. Check the plan's status before applying again.";

/// How a refusal from the daemon is answered on the apply page: its HTTP status, the
/// wait to tell where there is one, and what the page says. The daemon's own words are
/// never shown. Every variant is named, so that a new one has to be given its answer.
pub(crate) fn refusal(err: &BackendError) -> (StatusCode, Option<u64>, &'static str) {
    use BackendError as E;
    match err {
        E::PlanNotFound | E::AmbiguousPlanPrefix => (
            StatusCode::NOT_FOUND,
            None,
            "This plan is no longer held. Plan the change again.",
        ),
        E::PlanExpired => (
            StatusCode::GONE,
            None,
            "This plan has run out. Plan the change again.",
        ),
        E::PlanAlreadyApplied => (
            StatusCode::CONFLICT,
            None,
            "This plan was applied already.",
        ),
        E::PlanOfAnotherToken => (
            StatusCode::CONFLICT,
            None,
            "This plan was made elsewhere. Plan the change again here.",
        ),
        E::PlanHashMismatch | E::PlanProfileMismatch => (
            StatusCode::CONFLICT,
            None,
            "The plan changed since this page was shown. Plan the change again.",
        ),
        E::LiveBaseChanged => (
            StatusCode::CONFLICT,
            None,
            "The phone system changed since the plan was made, so nothing was written. Plan the change again.",
        ),
        E::Locked => (
            StatusCode::CONFLICT,
            None,
            "The system is locked, so nothing was written. An admin unlocks it.",
        ),
        E::TransitionBlocked => (
            StatusCode::CONFLICT,
            None,
            "Writes are blocked until the move to production is verified, so nothing was written.",
        ),
        E::LiveWritesBlocked => (
            StatusCode::CONFLICT,
            None,
            "Live writes are not turned on for this system, so nothing was written.",
        ),
        E::ApprovalRequired(_) | E::ApprovalNotFound => (
            StatusCode::CONFLICT,
            None,
            "This plan needs an approval first. Approve it below.",
        ),
        E::ApprovalConsumed => (
            StatusCode::CONFLICT,
            None,
            "The plan's approval was used by another apply.",
        ),
        E::ApprovalExpired => (
            StatusCode::CONFLICT,
            None,
            "The plan's approval has run out. Approve it again.",
        ),
        E::ApprovalProfileMismatch | E::InvalidApproval => (
            StatusCode::CONFLICT,
            None,
            "The approval held is not for this plan as it is now.",
        ),
        E::ApproverMustDiffer => (
            StatusCode::CONFLICT,
            None,
            "The one who made a plan cannot approve it.",
        ),
        E::ApprovalRateLimited { retry_after_secs } => (
            StatusCode::TOO_MANY_REQUESTS,
            Some(retry_after_secs.unwrap_or(RETRY_AFTER_UNTOLD_SECS)),
            "Too many approvals for now. Wait, then try again.",
        ),
        E::StepUpRateLimited { retry_after_secs } => (
            StatusCode::TOO_MANY_REQUESTS,
            Some(retry_after_secs.unwrap_or(RETRY_AFTER_UNTOLD_SECS)),
            "Too many wrong passwords for now. Wait, then try again.",
        ),
        E::WrongPassword => (
            StatusCode::FORBIDDEN,
            None,
            "That is not the web login password. Nothing was approved or applied.",
        ),
        E::GrantInvalid => (
            StatusCode::CONFLICT,
            None,
            "The password check ran out before it was used. Enter the password again.",
        ),
        E::TypedPrefixWrong => (
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            "The digits typed are not the first 8 of the plan's hash shown on this page.",
        ),
        E::StepUpUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            "Applying from the web is turned off in the provisioning service.",
        ),
        E::StepUpBusy | E::ApplyStatusBusy => (
            StatusCode::SERVICE_UNAVAILABLE,
            Some(1),
            "The service is busy. Try again in a moment.",
        ),
        E::QueueFull => (
            StatusCode::SERVICE_UNAVAILABLE,
            Some(RETRY_AFTER_UNTOLD_SECS),
            "The service is busy with other work. Try again in a minute.",
        ),
        E::PbxTransport => (
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            "The phone system's line could not be opened, so nothing was written.",
        ),
        E::PbxProtocol => (
            StatusCode::BAD_GATEWAY,
            None,
            "The phone system did not answer as expected, so nothing was written.",
        ),
        E::Internal => (
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            "The service could not answer. Nothing about your entries was wrong. Tell the admin if it keeps happening.",
        ),
        E::ForbiddenScope | E::ForbiddenAdmin => (
            StatusCode::FORBIDDEN,
            None,
            "This session is not allowed to do that.",
        ),
        E::Unauthorized => (
            StatusCode::UNAUTHORIZED,
            None,
            "Your sign-in is no longer good. Sign in again.",
        ),
        E::UnexpectedReply => (
            StatusCode::BAD_GATEWAY,
            None,
            "The service answered in a way this page does not know.",
        ),
        E::DaemonUnreachable => (
            StatusCode::SERVICE_UNAVAILABLE,
            Some(RETRY_AFTER_UNTOLD_SECS),
            DAEMON_UNREACHABLE_LINE,
        ),
        E::ReplyLost => (StatusCode::BAD_GATEWAY, None, REPLY_LOST_LINE),
        E::BadRequest(_)
        | E::BadNote
        | E::InvalidScopeSet
        | E::RecordNotFound { .. }
        | E::JobNotFound
        | E::CallLog(_) => (
            StatusCode::BAD_REQUEST,
            None,
            "The request was not accepted.",
        ),
    }
}

/// What the status page says of an apply that has ended. Only an apply that applied
/// says so. Where what the unit holds is not known, it says not to apply again
/// blindly.
pub(crate) fn ended_as(end: Option<ApplyEnd>) -> &'static str {
    match end {
        Some(ApplyEnd::Applied) => "Applied. Every write was sent and read back as planned.",
        Some(ApplyEnd::NothingSent) => {
            "Not applied. It stopped before its first write, so the phone system is as it was."
        }
        Some(ApplyEnd::RolledBack) => {
            "Not applied. It stopped during the writes, and every write was undone and read back, so the phone system is as it was."
        }
        Some(ApplyEnd::Unterminated) => {
            "Not applied. No write was sent, so the phone system is as it was, but the job has no recorded end. Do not apply this again blindly: ask the admin to look at the write log first."
        }
        Some(ApplyEnd::MayHaveSent) | Some(ApplyEnd::CutShort) => {
            "It stopped during the writes. The phone system may have changed. Do not apply this again blindly: ask the admin to compare a fresh backup with the B0 backup before anything else is done."
        }
        None => {
            "It stopped, and how it ended was not recorded. The phone system may have changed. Do not apply this again blindly: ask the admin to compare a fresh backup with the B0 backup before anything else is done."
        }
    }
}

/// What the status page says of a job code that has no line of its own: a fault of the
/// daemon's, for which the operator asks the admin whatever it was, and a spelling this
/// build does not know. The code itself is never shown.
const JOB_CODE_GENERIC: &str = "The apply reported a problem. The admin can see the details.";

/// What the status page says of the code `job` reported, or `None` where it reported
/// none. Every code is named, so a new one does not compile here until it is placed;
/// a spelling this build does not know is shown as [`JOB_CODE_GENERIC`], never as
/// itself.
pub(crate) fn job_code_shown(job: &ApplyJobStatus) -> Option<&'static str> {
    use kxprov_api::JobErrorCode as C;
    let Ok(code) = job.code_kind()? else {
        return Some(JOB_CODE_GENERIC);
    };
    Some(match code {
        C::Gate => "Live writes were not turned on.",
        C::Locked => "The system was locked.",
        C::TransitionBlocked => "Writes were blocked until the move to production is verified.",
        C::Transport => "The phone system's line could not be opened.",
        C::Protocol => "The phone system did not answer as expected.",
        C::Backup => "No backup stood behind the write.",
        C::WriteLog
        | C::Apply
        | C::Journal
        | C::Restore
        | C::Approval
        | C::Field
        | C::NotAllowed
        | C::Range
        | C::BadValue
        | C::Io
        | C::Token
        | C::TokenRevoked
        | C::Internal
        | C::Plan(_) => JOB_CODE_GENERIC,
    })
}

fn gate_refused_as(refused: GateRefusal) -> &'static str {
    match refused {
        GateRefusal::Locked => "The system is locked. An admin unlocks it.",
        GateRefusal::LiveWritesNotApproved => "Live writes are not turned on for this system.",
        GateRefusal::TransitionBlocked => {
            "Writes are blocked until the move to production is verified."
        }
    }
}

fn b0_refused_as(refused: B0Refusal) -> &'static str {
    match refused {
        B0Refusal::NoBackup => "No backup stands behind a write. Take a backup first.",
        B0Refusal::NoSerialBackup => "No backup taken over the serial line stands behind a write.",
        B0Refusal::NoSimulatorBackup => "No backup taken on the simulator stands behind a write.",
        B0Refusal::NoProdProfileBackup => {
            "No backup taken under the prod profile stands behind a write."
        }
        B0Refusal::NotListed => "The backups could not be listed.",
    }
}

/// A value as the page shows it: a blank one as "(empty)", so that it does not read as
/// missing.
fn shown_value(value: &str) -> String {
    if value.trim().is_empty() {
        "(empty)".to_owned()
    } else {
        value.to_owned()
    }
}

/// Why web apply is off, in plain words.
pub(crate) fn web_apply_off_as(reason: WebApplyOff) -> &'static str {
    match reason {
        WebApplyOff::NoGatewayToken => "the provisioning service names no token for this web page",
        WebApplyOff::NoAdminHash => "the provisioning service has no web login password to check",
        WebApplyOff::StepUpLatched => {
            "it is locked out after too many wrong passwords, until root lifts it"
        }
        WebApplyOff::TokensUnavailable => "the provisioning service cannot read its tokens now",
        WebApplyOff::Unknown => "the provisioning service gave a reason this page does not know",
    }
}

/// Whether the daemon turns web apply on, and why not.
pub(crate) fn web_apply_off(web_apply: WebApply) -> Option<&'static str> {
    match web_apply {
        WebApply::On => None,
        WebApply::Off { reason } => Some(web_apply_off_as(reason)),
    }
}

#[derive(Template)]
#[template(path = "apply.html")]
pub(crate) struct ApplyTemplate {
    pub plan_id: String,
    pub profile: String,
    pub expires_at: String,
    pub table: String,
    pub record: String,
    pub field: String,
    pub old_value: String,
    pub new_value: String,
    pub diff_hash: String,
    pub b0: String,
    pub approval: String,
    pub refused: String,
    pub show_form: bool,
    pub needs_approval: bool,
    /// How many characters of the plan hash the approver types.
    pub prefix_digits: usize,
    pub error: String,
    pub csrf_token: String,
}

#[derive(Template)]
#[template(path = "apply_status.html")]
pub(crate) struct ApplyStatusTemplate {
    pub plan_id: String,
    pub state: String,
    pub detail: String,
    pub b0: String,
    pub refresh: bool,
    pub refresh_secs: u64,
}

fn caller_and_web(session: &Session) -> Option<(CallerIdentity, WebSessionIdentity)> {
    let id = session.id()?.to_string();
    let web = WebSessionIdentity::of_session_id(&id);
    Some((CallerIdentity::Web(web.clone()), web))
}

/// The plan of the path, where it is the plan this session holds; `None` otherwise.
async fn the_held_plan(session: &Session, plan_id: &str) -> Option<HeldPlan> {
    let id: PlanId = plan_id.parse().ok()?;
    let held = held_plan(session).await?;
    (held.summary.plan_id == id).then_some(held)
}

/// Whether the daemon holds the plan as this session made it.
fn as_made(held: &HeldPlan, status: &ApplyStatusResult) -> bool {
    status.plan.plan_id == held.summary.plan_id
        && status.plan.diff_hash == held.summary.diff_hash
        && status.plan.profile == held.profile
}

/// Whether the plan has an apply: a job, or a record that it was applied. Such a plan
/// is shown only by its status page.
fn has_an_apply(status: &ApplyStatusResult) -> bool {
    status.job.is_some() || status.plan.applied_at_ms.is_some()
}

/// Whether a refusal means this plan can never be applied as it is, so that the page
/// offers no form, only planning the change again.
pub(crate) fn plans_again(err: &BackendError) -> bool {
    use BackendError as E;
    match err {
        E::PlanNotFound
        | E::AmbiguousPlanPrefix
        | E::PlanExpired
        | E::PlanAlreadyApplied
        | E::PlanOfAnotherToken
        | E::PlanHashMismatch
        | E::PlanProfileMismatch
        | E::LiveBaseChanged => true,
        E::Locked
        | E::TransitionBlocked
        | E::LiveWritesBlocked
        | E::ApprovalRequired(_)
        | E::ApprovalNotFound
        | E::ApprovalConsumed
        | E::ApprovalExpired
        | E::ApprovalProfileMismatch
        | E::InvalidApproval
        | E::ApproverMustDiffer
        | E::ApprovalRateLimited { .. }
        | E::StepUpRateLimited { .. }
        | E::WrongPassword
        | E::GrantInvalid
        | E::TypedPrefixWrong
        | E::StepUpUnavailable
        | E::StepUpBusy
        | E::ApplyStatusBusy
        | E::QueueFull
        | E::PbxTransport
        | E::PbxProtocol
        | E::Internal
        | E::ForbiddenScope
        | E::ForbiddenAdmin
        | E::Unauthorized
        | E::BadRequest(_)
        | E::UnexpectedReply
        | E::DaemonUnreachable
        | E::ReplyLost
        | E::BadNote
        | E::InvalidScopeSet
        | E::RecordNotFound { .. }
        | E::JobNotFound
        | E::CallLog(_) => false,
    }
}

/// Whether the page is still within the time it asks again after an apply was queued
/// at `queued_at_ms`, at `now_ms`.
fn within_refresh(queued_at_ms: Option<u64>, now_ms: u64) -> bool {
    queued_at_ms.is_some_and(|at| now_ms.saturating_sub(at) < REFRESH_FOR_MS)
}

/// What the status page shows of a job: its state, what it says, and whether the page
/// asks again. It asks again only while the job is queued or running, and only
/// `within` the time after it was queued. A job code is named only for an apply that
/// did not apply.
fn job_shown(job: &ApplyJobStatus, within: bool) -> (String, String, bool) {
    match job.state {
        ApplyJobState::Queued => ("Queued".into(), "Waiting for its turn.".into(), within),
        ApplyJobState::Running => (
            "Running".into(),
            "Writing to the phone system.".into(),
            within,
        ),
        ApplyJobState::Ended => {
            let mut detail = ended_as(job.end).to_owned();
            if job.end != Some(ApplyEnd::Applied) {
                if let Some(code) = job_code_shown(job) {
                    detail = format!("{detail} {code}");
                }
            }
            ("Ended".into(), detail, false)
        }
    }
}

/// What the status page shows of a plan with no job: applied, where the daemon records
/// it so, and not applied otherwise. Only this record and an `Applied` end say
/// "applied".
fn no_job_shown(applied: bool) -> (String, String, bool) {
    if applied {
        (
            "Applied".into(),
            "Applied. The provisioning service records this plan as applied, but holds no record of its job to show here. The write log has the details.".into(),
            false,
        )
    } else {
        (
            "Not applied".into(),
            "No apply of this plan has been queued.".into(),
            false,
        )
    }
}

fn status_path(plan_id: &PlanId) -> String {
    format!("/plan/{}/apply/status", plan_id.as_str())
}

fn needs_approval(status: &ApplyStatusResult) -> bool {
    status.approval.required && matches!(status.approval.state, ApprovalState::None)
}

fn refused_now(status: &ApplyStatusResult) -> Option<&'static str> {
    if let Some(gate) = status.gates.refused_by {
        return Some(gate_refused_as(gate));
    }
    match &status.b0_expected {
        Some(B0Expected::Refused { refused }) => Some(b0_refused_as(*refused)),
        _ => None,
    }
}

fn b0_shown(status: &ApplyStatusResult) -> String {
    match &status.b0_expected {
        Some(B0Expected::Backup(b)) => format!("backup {}", b.backup_id),
        Some(B0Expected::Refused { refused }) => b0_refused_as(*refused).into(),
        None => "none needed".into(),
    }
}

fn approval_shown(status: &ApplyStatusResult) -> String {
    match (status.approval.required, status.approval.state) {
        (false, _) => "not needed".into(),
        (true, ApprovalState::None) => "needed, none held".into(),
        (true, ApprovalState::Active { .. }) => "held, ready to use".into(),
        (true, ApprovalState::Consumed) => "used by an apply".into(),
    }
}

fn confirm_page(
    held: &HeldPlan,
    status: &ApplyStatusResult,
    csrf_token: &str,
    error: &str,
) -> ApplyTemplate {
    let refused = refused_now(status);
    ApplyTemplate {
        plan_id: held.summary.plan_id.as_str().into(),
        profile: kxprov_api::profile_dir_name(held.profile).into(),
        expires_at: held.summary.expires_at.clone(),
        table: held.summary.table.to_string(),
        record: held.summary.record.to_string(),
        field: held.summary.field.clone(),
        old_value: shown_value(&held.summary.old_value),
        new_value: shown_value(&held.summary.new_value),
        diff_hash: held.summary.diff_hash.0.clone(),
        b0: b0_shown(status),
        approval: approval_shown(status),
        refused: refused.unwrap_or_default().into(),
        show_form: refused.is_none(),
        needs_approval: needs_approval(status),
        prefix_digits: kxprov_api::TYPED_PREFIX_HEX_DIGITS,
        error: error.into(),
        csrf_token: csrf_token.into(),
    }
}

/// `GET /plan/{plan_id}/apply`: what applying the plan would do, and the form.
pub(crate) async fn confirm(
    State(state): State<WebState>,
    session: Session,
    Path(plan_id): Path<String>,
) -> Response {
    let Some((caller, _web)) = caller_and_web(&session) else {
        return plan_not_here();
    };
    let Some(held) = the_held_plan(&session, &plan_id).await else {
        return plan_not_here();
    };
    let status = match state
        .backend
        .apply_status(&caller, held.summary.plan_id.clone())
        .await
    {
        Ok(status) => status,
        Err(err) => return refused_page(&err),
    };
    if !as_made(&held, &status) {
        return plan_not_here();
    }
    if has_an_apply(&status) {
        return no_store(Redirect::to(&status_path(&held.summary.plan_id)).into_response());
    }
    let token = csrf::token_for_session(&session).await;
    let cookie = csrf::csrf_set_cookie_value(&token);
    no_store(
        (
            [(header::SET_COOKIE, cookie)],
            render_page(&confirm_page(&held, &status, &token, "")),
        )
            .into_response(),
    )
}

fn refused_page(err: &BackendError) -> Response {
    refused_page_saying(err, refusal(err).2)
}

/// The refusal page of `err`, saying `told`.
fn refused_page_saying(err: &BackendError, told: &str) -> Response {
    let (code, wait, _) = refusal(err);
    let page = crate::error_page(
        code,
        "Not applied",
        told,
        "Go back to the plan and try again.",
    );
    no_store(match wait {
        Some(secs) => with_retry_after(page, secs),
        None => page,
    })
}

/// Why the form is not sent on to the daemon, where it cannot pass: an empty password,
/// or, where an approval is needed, typed digits that are not 8 hex digits. Each would
/// cost a step-up, and a wrong password counts towards the step-up limits.
fn not_sent_on(form: &ApplyForm, needs_approval: bool) -> Option<&'static str> {
    if form.password.is_empty() {
        return Some("Enter the web login password. Nothing was approved or applied.");
    }
    let typed = form.typed_prefix.trim();
    let is_prefix = typed.len() == kxprov_api::TYPED_PREFIX_HEX_DIGITS
        && typed.bytes().all(|b| b.is_ascii_hexdigit());
    if needs_approval && !is_prefix {
        return Some(
            "Type the first 8 characters of the plan hash shown on this page. Nothing was approved or applied.",
        );
    }
    None
}

/// `POST /plan/{plan_id}/apply`: on prod with no approval held, approves the plan on a
/// grant; then applies it on a grant. Each act has its own step-up.
pub(crate) async fn submit(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(plan_id): Path<String>,
    form: Result<Form<ApplyForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return no_store(crate::error_page(
            StatusCode::BAD_REQUEST,
            "The form could not be read",
            "Nothing was approved or applied.",
            "Go back to the plan and try again.",
        ));
    };
    if let Some(refused) = csrf::verify_form_csrf(&session, &headers, &form.csrf).await {
        return no_store(refused);
    }
    let Some((caller, web)) = caller_and_web(&session) else {
        return plan_not_here();
    };
    let Some(mut held) = the_held_plan(&session, &plan_id).await else {
        return plan_not_here();
    };
    let plan = held.summary.plan_id.clone();
    let status = match state.backend.apply_status(&caller, plan.clone()).await {
        Ok(status) => status,
        Err(err) => return refused_page(&err),
    };
    if !as_made(&held, &status) {
        return plan_not_here();
    }
    if has_an_apply(&status) {
        return no_store(Redirect::to(&status_path(&plan)).into_response());
    }
    let token = csrf::token_for_session(&session).await;
    if let Some(refused) = refused_now(&status) {
        return no_store(
            (
                StatusCode::CONFLICT,
                render_page(&confirm_page(&held, &status, &token, refused)),
            )
                .into_response(),
        );
    }

    if let Some(said) = not_sent_on(&form, needs_approval(&status)) {
        return no_store(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                render_page(&confirm_page(&held, &status, &token, said)),
            )
                .into_response(),
        );
    }

    let mut approved = false;
    if needs_approval(&status) {
        if form.approve.as_deref() != Some("yes") {
            return no_store(
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    render_page(&confirm_page(
                        &held,
                        &status,
                        &token,
                        "Tick the box to approve this change before applying it.",
                    )),
                )
                    .into_response(),
            );
        }
        let granted = state
            .backend
            .step_up(
                &web,
                StepUpRequest {
                    plan_id: plan.clone(),
                    diff_hash: held.summary.diff_hash.clone(),
                    profile: held.profile,
                    purpose: StepUpPurpose::Approve,
                    password: StepUpPassword::new(form.password.clone()),
                },
            )
            .await;
        let approval = match granted {
            Ok(granted) => {
                state
                    .backend
                    .submit_approval_on_grant(
                        &web,
                        plan.clone(),
                        held.summary.diff_hash.clone(),
                        held.profile,
                        granted.grant,
                        form.typed_prefix.trim().to_owned(),
                    )
                    .await
            }
            Err(err) => Err(err),
        };
        match approval {
            Ok(_) => approved = true,
            Err(err) => {
                return refused_after(&state, &session, &caller, &held, &err, false).await;
            }
        }
    }

    let granted = state
        .backend
        .step_up(
            &web,
            StepUpRequest {
                plan_id: plan.clone(),
                diff_hash: held.summary.diff_hash.clone(),
                profile: held.profile,
                purpose: StepUpPurpose::Apply,
                password: StepUpPassword::new(form.password),
            },
        )
        .await;
    let applied = match granted {
        Ok(granted) => {
            state
                .backend
                .apply_plan_on_grant(
                    &web,
                    plan.clone(),
                    held.summary.diff_hash.clone(),
                    granted.grant,
                )
                .await
        }
        Err(err) => Err(err),
    };
    match applied {
        Ok(_) => {
            held.queued_at_ms = Some(crate::session::now_unix_ms());
            if let Err(err) = session.insert(HELD_PLAN_KEY, held).await {
                tracing::warn!(%err, "the apply's time could not be kept in the session");
            }
            no_store(Redirect::to(&status_path(&plan)).into_response())
        }
        Err(err) => refused_after(&state, &session, &caller, &held, &err, approved).await,
    }
}

/// The answer to a refusal after the first call to the daemon. The plan's status is
/// read again: where an apply of it exists, the status page is shown, and asks again
/// while the apply runs; otherwise the confirm page, built from the status as it is
/// now, with the refusal. A refusal that means the plan cannot be applied as it is
/// offers no form. It says the approval was recorded only where this request recorded
/// one.
async fn refused_after(
    state: &WebState,
    session: &Session,
    caller: &CallerIdentity,
    held: &HeldPlan,
    err: &BackendError,
    approved: bool,
) -> Response {
    let (code, wait, said) = refusal(err);
    let told = if approved {
        format!("The approval is recorded. The apply was not done: {said}")
    } else {
        said.to_owned()
    };
    let status = match state
        .backend
        .apply_status(caller, held.summary.plan_id.clone())
        .await
    {
        Ok(status) => status,
        Err(_) => return refused_page_saying(err, &told),
    };
    if has_an_apply(&status) {
        let running = status
            .job
            .as_ref()
            .is_some_and(|job| job.state != ApplyJobState::Ended);
        if running && held.queued_at_ms.is_none() {
            let mut held = held.clone();
            held.queued_at_ms = Some(crate::session::now_unix_ms());
            if let Err(err) = session.insert(HELD_PLAN_KEY, held).await {
                tracing::warn!(%err, "the apply's time could not be kept in the session");
            }
        }
        return no_store(Redirect::to(&status_path(&held.summary.plan_id)).into_response());
    }
    let token = csrf::token_for_session(session).await;
    let mut shown = confirm_page(held, &status, &token, &told);
    if plans_again(err) {
        shown.show_form = false;
        shown.refused = "Plan the change again from the home page.".into();
    }
    let page = (code, render_page(&shown)).into_response();
    no_store(match wait {
        Some(secs) => with_retry_after(page, secs),
        None => page,
    })
}

/// `GET /plan/{plan_id}/apply/status`: how this session's apply of the plan stands.
/// While it has not ended, the page asks again by itself for a while after it was
/// queued.
pub(crate) async fn status(
    State(state): State<WebState>,
    session: Session,
    Path(plan_id): Path<String>,
) -> Response {
    let Some((caller, _web)) = caller_and_web(&session) else {
        return plan_not_here();
    };
    let Some(held) = the_held_plan(&session, &plan_id).await else {
        return plan_not_here();
    };
    let within = within_refresh(held.queued_at_ms, crate::session::now_unix_ms());
    let status = match state
        .backend
        .apply_status(&caller, held.summary.plan_id.clone())
        .await
    {
        Ok(status) => status,
        Err(err) => {
            let (code, wait, said) = refusal(&err);
            let page = ApplyStatusTemplate {
                plan_id: held.summary.plan_id.as_str().into(),
                state: "Not known right now".into(),
                detail: said.into(),
                b0: String::new(),
                refresh: within && wait.is_some(),
                refresh_secs: REFRESH_EVERY_SECS,
            };
            let page = (code, render_page(&page)).into_response();
            return no_store(match wait {
                Some(secs) => with_retry_after(page, secs),
                None => page,
            });
        }
    };
    if !as_made(&held, &status) {
        return plan_not_here();
    }
    let (state_shown, detail, refresh) = match &status.job {
        None => no_job_shown(status.plan.applied_at_ms.is_some()),
        Some(job) => job_shown(job, within),
    };
    let b0 = status
        .job
        .as_ref()
        .and_then(|job| job.b0_recorded.clone())
        .map(|id| format!("backup {id}"))
        .unwrap_or_default();
    no_store(
        render_page(&ApplyStatusTemplate {
            plan_id: held.summary.plan_id.as_str().into(),
            state: state_shown,
            detail,
            b0,
            refresh,
            refresh_secs: REFRESH_EVERY_SECS,
        })
        .into_response(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use kxprov_mock::BackendError as E;

    /// Every refusal an approval, a step-up or an apply can meet, with the status the
    /// page answers it with.
    fn apply_refusals() -> Vec<(E, StatusCode)> {
        vec![
            (E::PlanNotFound, StatusCode::NOT_FOUND),
            (E::AmbiguousPlanPrefix, StatusCode::NOT_FOUND),
            (E::PlanExpired, StatusCode::GONE),
            (E::PlanAlreadyApplied, StatusCode::CONFLICT),
            (E::PlanOfAnotherToken, StatusCode::CONFLICT),
            (E::PlanHashMismatch, StatusCode::CONFLICT),
            (E::PlanProfileMismatch, StatusCode::CONFLICT),
            (E::LiveBaseChanged, StatusCode::CONFLICT),
            (E::Locked, StatusCode::CONFLICT),
            (E::TransitionBlocked, StatusCode::CONFLICT),
            (E::LiveWritesBlocked, StatusCode::CONFLICT),
            (E::ApprovalNotFound, StatusCode::CONFLICT),
            (E::ApprovalConsumed, StatusCode::CONFLICT),
            (E::ApprovalExpired, StatusCode::CONFLICT),
            (E::ApprovalProfileMismatch, StatusCode::CONFLICT),
            (E::InvalidApproval, StatusCode::CONFLICT),
            (E::ApproverMustDiffer, StatusCode::CONFLICT),
            (
                E::ApprovalRateLimited {
                    retry_after_secs: Some(7),
                },
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                E::StepUpRateLimited {
                    retry_after_secs: None,
                },
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (E::WrongPassword, StatusCode::FORBIDDEN),
            (E::GrantInvalid, StatusCode::CONFLICT),
            (E::TypedPrefixWrong, StatusCode::UNPROCESSABLE_ENTITY),
            (E::StepUpUnavailable, StatusCode::SERVICE_UNAVAILABLE),
            (E::StepUpBusy, StatusCode::SERVICE_UNAVAILABLE),
            (E::ApplyStatusBusy, StatusCode::SERVICE_UNAVAILABLE),
            (E::QueueFull, StatusCode::SERVICE_UNAVAILABLE),
            (E::PbxTransport, StatusCode::SERVICE_UNAVAILABLE),
            (E::PbxProtocol, StatusCode::BAD_GATEWAY),
            (E::Internal, StatusCode::INTERNAL_SERVER_ERROR),
            (E::ForbiddenScope, StatusCode::FORBIDDEN),
            (E::Unauthorized, StatusCode::UNAUTHORIZED),
            (E::UnexpectedReply, StatusCode::BAD_GATEWAY),
            (E::DaemonUnreachable, StatusCode::SERVICE_UNAVAILABLE),
            (E::ReplyLost, StatusCode::BAD_GATEWAY),
        ]
    }

    #[test]
    fn each_apply_refusal_has_its_row_of_the_status_table() {
        for (err, want) in apply_refusals() {
            let (status, _, message) = refusal(&err);
            assert_eq!(status, want, "{err:?}");
            assert!(!message.is_empty(), "{err:?}");
        }
    }

    #[test]
    fn a_reply_the_page_does_not_know_is_a_502_that_says_so_with_no_wait_and_no_new_plan() {
        let (status, retry_after, message) = refusal(&E::UnexpectedReply);
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(retry_after, None);
        assert_eq!(
            message,
            "The service answered in a way this page does not know."
        );
        assert!(!plans_again(&E::UnexpectedReply));
    }

    /// A daemon the gateway could not reach is a 503 with the page's own wait, and says
    /// nothing was sent; a reply lost after the apply was sent is a 502 with no wait,
    /// and never says nothing was sent, but to check the plan's status first. Neither
    /// offers only a new plan.
    #[test]
    fn a_daemon_not_reached_and_a_reply_lost_each_say_only_what_is_true() {
        let (status, retry_after, message) = refusal(&E::DaemonUnreachable);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(retry_after, Some(RETRY_AFTER_UNTOLD_SECS));
        assert_eq!(
            message,
            "The service could not be reached. Nothing was sent. Try again in a moment."
        );
        let (status, retry_after, message) = refusal(&E::ReplyLost);
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(retry_after, None);
        assert!(!message.contains("Nothing was sent"), "{message}");
        assert!(message.contains("Check the plan's status"), "{message}");
        assert!(!plans_again(&E::DaemonUnreachable));
        assert!(!plans_again(&E::ReplyLost));
    }

    #[test]
    fn no_refusal_an_apply_can_meet_is_called_a_bad_request() {
        for (err, _) in apply_refusals() {
            assert_ne!(refusal(&err).0, StatusCode::BAD_REQUEST, "{err:?}");
        }
    }

    #[test]
    fn a_429_or_a_busy_503_says_when_to_try_again() {
        for (err, _) in apply_refusals() {
            let (status, retry_after, _) = refusal(&err);
            let busy = matches!(err, E::StepUpBusy | E::ApplyStatusBusy | E::QueueFull);
            if status == StatusCode::TOO_MANY_REQUESTS || busy {
                assert!(retry_after.is_some_and(|secs| secs > 0), "{err:?}");
            }
        }
        assert_eq!(
            refusal(&E::ApprovalRateLimited {
                retry_after_secs: Some(7)
            })
            .1,
            Some(7)
        );
        assert_eq!(
            refusal(&E::StepUpRateLimited {
                retry_after_secs: None
            })
            .1,
            Some(RETRY_AFTER_UNTOLD_SECS)
        );
    }

    #[test]
    fn a_refusal_that_wrote_nothing_says_so_and_none_says_it_applied() {
        for err in [
            E::LiveBaseChanged,
            E::Locked,
            E::TransitionBlocked,
            E::LiveWritesBlocked,
            E::PbxTransport,
            E::PbxProtocol,
            E::WrongPassword,
        ] {
            let message = refusal(&err).2;
            assert!(
                message.contains("nothing was written") || message.contains("Nothing was"),
                "{err:?}: {message}"
            );
        }
        for (err, _) in apply_refusals() {
            assert!(!refusal(&err).2.starts_with("Applied"), "{err:?}");
        }
    }

    #[test]
    fn a_blank_value_is_shown_as_empty() {
        assert_eq!(shown_value(""), "(empty)");
        assert_eq!(shown_value("  "), "(empty)");
        assert_eq!(shown_value("5550100"), "5550100");
    }

    #[test]
    fn no_message_the_page_shows_names_the_daemon() {
        let mut shown: Vec<&str> = apply_refusals()
            .iter()
            .map(|(err, _)| refusal(err).2)
            .collect();
        shown.extend(
            [
                WebApplyOff::NoGatewayToken,
                WebApplyOff::NoAdminHash,
                WebApplyOff::StepUpLatched,
                WebApplyOff::TokensUnavailable,
                WebApplyOff::Unknown,
            ]
            .map(web_apply_off_as),
        );
        shown.extend(
            [
                GateRefusal::Locked,
                GateRefusal::LiveWritesNotApproved,
                GateRefusal::TransitionBlocked,
            ]
            .map(gate_refused_as),
        );
        for message in shown {
            assert!(!message.contains("daemon"), "{message}");
        }
    }

    #[test]
    fn each_end_says_what_it_leaves_on_the_phone_system() {
        let applied = ended_as(Some(ApplyEnd::Applied));
        assert!(applied.starts_with("Applied."), "{applied}");
        for end in [Some(ApplyEnd::NothingSent), Some(ApplyEnd::RolledBack)] {
            let said = ended_as(end);
            assert!(said.starts_with("Not applied."), "{end:?}: {said}");
            assert!(said.contains("as it was"), "{end:?}: {said}");
            assert!(!said.contains("may have changed"), "{end:?}: {said}");
        }
        let unterminated = ended_as(Some(ApplyEnd::Unterminated));
        for part in [
            "Not applied.",
            "No write was sent",
            "no recorded end",
            "Do not apply this again blindly",
        ] {
            assert!(unterminated.contains(part), "{part}: {unterminated}");
        }
        for end in [Some(ApplyEnd::MayHaveSent), Some(ApplyEnd::CutShort), None] {
            let said = ended_as(end);
            for part in ["may have changed", "again blindly", "B0 backup"] {
                assert!(said.contains(part), "{end:?} lacks {part}: {said}");
            }
            assert!(!said.contains("as it was"), "{end:?}: {said}");
            assert!(!said.starts_with("Applied"), "{end:?}: {said}");
        }
    }

    /// The codes an apply ends with that have a line of their own have it; the job's
    /// own faults, and every other code, are the generic line, each named; and a
    /// spelling this build does not know is the generic line, never itself.
    #[test]
    fn each_known_job_code_has_its_own_line_and_an_unknown_one_is_never_shown() {
        use kxprov_api::JobErrorCode as C;
        let shown = |code: &str| {
            job_code_shown(&a_job(
                ApplyJobState::Ended,
                Some(ApplyEnd::NothingSent),
                Some(code),
            ))
        };
        let known = [
            ("gate", "Live writes were not turned on."),
            ("locked", "The system was locked."),
            (
                "transition_blocked",
                "Writes were blocked until the move to production is verified.",
            ),
            ("transport", "The phone system's line could not be opened."),
            ("protocol", "The phone system did not answer as expected."),
            ("backup", "No backup stood behind the write."),
        ];
        for (code, line) in known {
            assert_eq!(shown(code), Some(line), "{code}");
        }
        for code in [C::WriteLog, C::Apply, C::Journal, C::Restore, C::Approval] {
            assert_eq!(shown(code.as_str()), Some(JOB_CODE_GENERIC), "{code:?}");
        }
        for code in C::every() {
            let line = shown(code.as_str());
            let named = known.iter().any(|(spelled, _)| *spelled == code.as_str());
            assert_eq!(line == Some(JOB_CODE_GENERIC), !named, "{code:?}");
        }
        assert_eq!(
            job_code_shown(&a_job(
                ApplyJobState::Ended,
                Some(ApplyEnd::NothingSent),
                None
            )),
            None
        );
        let unknown = shown("x_secret_detail");
        assert_eq!(unknown, Some(JOB_CODE_GENERIC));
        assert!(!JOB_CODE_GENERIC.contains("x_secret_detail"));
    }

    /// The web half of the daemon's test of a code no build knows, told over the API
    /// as it is on disk: the status of such an apply is shown with the generic line,
    /// and the code is not.
    #[test]
    fn an_apply_told_with_a_code_no_build_knows_shows_the_generic_line_and_not_the_code() {
        let told = a_job(
            ApplyJobState::Ended,
            Some(ApplyEnd::NothingSent),
            Some("from_a_newer_build"),
        );
        let (state, detail, again) = job_shown(&told, true);
        assert_eq!(state, "Ended");
        assert!(detail.ends_with(JOB_CODE_GENERIC), "{detail}");
        assert!(!detail.contains("from_a_newer_build"), "{detail}");
        assert!(!again);
    }

    fn a_job(state: ApplyJobState, end: Option<ApplyEnd>, code: Option<&str>) -> ApplyJobStatus {
        ApplyJobStatus {
            job_id: "1".into(),
            state,
            end,
            code: code.map(str::to_owned),
            b0_recorded: None,
        }
    }

    #[test]
    fn a_job_is_asked_again_only_while_queued_or_running_and_within_its_time() {
        for state in [ApplyJobState::Queued, ApplyJobState::Running] {
            assert!(job_shown(&a_job(state, None, None), true).2, "{state:?}");
            assert!(!job_shown(&a_job(state, None, None), false).2, "{state:?}");
        }
        let ended = a_job(ApplyJobState::Ended, Some(ApplyEnd::MayHaveSent), None);
        assert!(!job_shown(&ended, true).2);
    }

    #[test]
    fn the_time_to_ask_again_ends_5_minutes_after_the_apply_was_queued() {
        let at = 1_000_000;
        assert!(within_refresh(Some(at), at));
        assert!(within_refresh(Some(at), at + REFRESH_FOR_MS - 1));
        assert!(!within_refresh(Some(at), at + REFRESH_FOR_MS));
        assert!(!within_refresh(None, at));
    }

    #[test]
    fn an_applied_job_names_no_code_and_another_end_names_its_code() {
        let applied = a_job(
            ApplyJobState::Ended,
            Some(ApplyEnd::Applied),
            Some(kxprov_api::ApiErrorCode::Locked.as_str()),
        );
        let (_, said, _) = job_shown(&applied, true);
        assert!(!said.contains("The system was locked."), "{said}");
        let refused = a_job(
            ApplyJobState::Ended,
            Some(ApplyEnd::NothingSent),
            Some(kxprov_api::ApiErrorCode::Locked.as_str()),
        );
        let (_, said, _) = job_shown(&refused, true);
        assert!(said.ends_with("The system was locked."), "{said}");
    }

    #[test]
    fn a_plan_with_no_job_reads_as_applied_only_where_it_is_recorded_so() {
        let (state, said, refresh) = no_job_shown(true);
        assert_eq!(state, "Applied");
        assert!(said.starts_with("Applied."), "{said}");
        assert!(!refresh);
        let (state, said, refresh) = no_job_shown(false);
        assert_eq!(state, "Not applied");
        assert!(!said.contains("Applied"), "{said}");
        assert!(!refresh);
    }

    #[test]
    fn a_refusal_of_the_plan_itself_offers_no_form() {
        for err in [
            E::PlanNotFound,
            E::AmbiguousPlanPrefix,
            E::PlanExpired,
            E::PlanAlreadyApplied,
            E::PlanOfAnotherToken,
            E::PlanHashMismatch,
            E::PlanProfileMismatch,
            E::LiveBaseChanged,
        ] {
            assert!(plans_again(&err), "{err:?}");
        }
        for err in [
            E::WrongPassword,
            E::PbxTransport,
            E::Locked,
            E::ApprovalExpired,
            E::GrantInvalid,
        ] {
            assert!(!plans_again(&err), "{err:?}");
        }
    }

    fn a_form(password: &str, typed_prefix: &str) -> ApplyForm {
        ApplyForm {
            csrf: String::new(),
            password: password.into(),
            typed_prefix: typed_prefix.into(),
            approve: Some("yes".into()),
        }
    }

    /// The fixed messages that name how many digits to type say the number the page,
    /// the daemon and the mock check, so they cannot drift from it.
    #[test]
    fn the_messages_about_the_typed_digits_name_the_length_checked() {
        let digits = format!("first {}", kxprov_api::TYPED_PREFIX_HEX_DIGITS);
        let typed_wrong = refusal(&E::TypedPrefixWrong).2;
        assert!(typed_wrong.contains(&digits), "{typed_wrong}");
        let not_sent = not_sent_on(&a_form("pw", ""), true).unwrap_or_default();
        assert!(not_sent.contains(&digits), "{not_sent}");
    }

    #[test]
    fn a_form_that_cannot_pass_is_not_sent_on() {
        assert!(not_sent_on(&a_form("", ""), false).is_some());
        assert!(not_sent_on(&a_form("", "0123abcd"), true).is_some());
        assert!(not_sent_on(&a_form("pw", ""), false).is_none());
        for typed in ["", "0123abc", "0123abcde", "0123abcg", "0123 abc"] {
            assert!(
                not_sent_on(&a_form("pw", typed), true).is_some(),
                "{typed:?}"
            );
        }
        assert!(not_sent_on(&a_form("pw", "0123ABcd"), true).is_none());
        assert!(not_sent_on(&a_form("pw", " 0123abcd "), true).is_none());
    }

    async fn a_held_plan_with_its_status() -> (
        HeldPlan,
        ApplyStatusResult,
        std::sync::Arc<kxprov_mock::MockDaemon>,
    ) {
        use kxprov_api::OperationalMode;
        use kxprov_mock::{DaemonBackend, MockDaemon, PlanChangeRequest};
        let mock = std::sync::Arc::new(MockDaemon::with_mode_profile(
            OperationalMode::Testing,
            Profile::Test,
        ));
        let caller = CallerIdentity::Web(WebSessionIdentity::of_session_id("held-session"));
        let summary = mock
            .plan_change(
                &caller,
                PlanChangeRequest {
                    table: 36,
                    record: 12,
                    field: "cid_number".into(),
                    new_value: "5550100".into(),
                    base_bytes: vec![],
                    new_bytes: vec![],
                },
            )
            .await
            .expect("a plan");
        let status = mock
            .apply_status(&caller, summary.plan_id.clone())
            .await
            .expect("its status");
        let held = HeldPlan {
            summary,
            profile: Profile::Test,
            queued_at_ms: None,
        };
        (held, status, mock)
    }

    #[tokio::test]
    async fn a_plan_is_held_as_made_only_where_its_id_hash_and_profile_all_agree() {
        let (held, status, _) = a_held_plan_with_its_status().await;
        assert!(as_made(&held, &status));

        let mut other_hash = status.clone();
        other_hash.plan.diff_hash = kxprov_api::DiffHash("0".repeat(64));
        assert!(!as_made(&held, &other_hash), "another hash");

        let mut other_profile = status.clone();
        other_profile.plan.profile = Profile::Prod;
        assert!(!as_made(&held, &other_profile), "another profile");

        let mut other_plan = status;
        other_plan.plan.plan_id = "0123456789abcdef0123456789abcdef"
            .parse()
            .expect("a plan id");
        assert!(!as_made(&held, &other_plan), "another plan");
    }

    #[tokio::test]
    async fn a_refusal_whose_status_cannot_be_read_says_the_approval_only_where_one_was_recorded() {
        use tower_sessions::MemoryStore;
        let (held, _, mock) = a_held_plan_with_its_status().await;
        mock.test_refuse_apply_status(Some(E::Internal)).await;
        struct NoPassword;
        impl crate::PasswordVerifier for NoPassword {
            fn verify(&self, _password: &str) -> bool {
                false
            }
        }
        let state = WebState {
            call_streams: Default::default(),
            backend: mock,
            admin: std::sync::Arc::new(NoPassword),
            login_limiter: std::sync::Arc::new(crate::login_limit::LoginRateLimiter::new(
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(30),
                std::time::Duration::from_secs(300),
            )),
        };
        let session = Session::new(None, std::sync::Arc::new(MemoryStore::default()), None);
        let caller = CallerIdentity::Web(WebSessionIdentity::of_session_id("held-session"));

        for (approved, said) in [(true, true), (false, false)] {
            let response =
                refused_after(&state, &session, &caller, &held, &E::GrantInvalid, approved).await;
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("a body");
            let html = String::from_utf8_lossy(&body);
            assert_eq!(html.contains("The approval is recorded"), said, "{html}");
        }
    }
}
