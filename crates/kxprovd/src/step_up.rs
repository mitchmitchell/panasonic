//! The step-up: the web login password checked again, by the daemon, for one act of a
//! web session on one plan, and the grant a right password gets.
//!
//! What is checked, in this order, before the password is:
//!
//! 1. The peer is the gateway, and its bearer is the token `tokens.json` names as the
//!    gateway's (`gateway_token_id`). Where the file names none, or names one that is
//!    revoked or gone, a step-up is [`kxprov_api::STEP_UP_UNAVAILABLE`].
//! 2. The plan is held, has not expired, has not been applied, and has the hash and the
//!    profile the request names, which is the daemon's profile. A grant to apply is
//!    only for a plan the gateway's token made: a web apply is of web plans only. A
//!    grant to approve has no such rule.
//! 3. The session may try ([`StepUpLimiter::may_try`]).
//!
//! The password is then checked in the [`PasswordGate`], one at a time, and the limiter
//! is asked again inside the turn, so that no more wrong passwords are counted for a
//! session or for all than the limits allow. Only a wrong password is counted. Nothing
//! that is refused before the password is checked costs an argon2 hash.
//!
//! Every outcome is audited: what was asked, of which plan, from which session, and how
//! it ended, with the grant's id where one was given. Never the password, the grant or
//! its hash. A session that is refused for one reason before the password is checked,
//! or by the limits, or on a grant, is audited once a minute at the most for that
//! reason, with a count of the refusals that were not. A count is written by a later
//! refusal; one still held when refusals stop, or when the daemon stops, is not.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kxprov_api::{
    ApiErrorBody, GatewayToken, RequestAuth, ResponseResult, SessionHash, StepUpParams,
    StepUpPurpose, StepUpResult, TokenId, WebApply, WebApplyOff,
};

use crate::admin_hash::{AdminHash, NoAdminHash};
use crate::api::{api_err, plan_refused, step_up_unavailable, token_error_to_api, ApiState};
use crate::audit::{AuditEntry, AuditKind, AuditLog};
use crate::grants::{
    Binding, GrantId, GrantRefused, GrantStore, NotGranted, Purpose, GRANT_LIFETIME,
};
use crate::password_gate::{check_now, Checked, PasswordGate, Turn};
use crate::peer::PeerRole;
use crate::plan_store::PlanError;
use crate::step_up_limit::{RateLimited, SetOff, StepUpLimiter};
use crate::time::now_ms;

/// The least time between two audit entries of one session refused by the limits.
pub const REFUSALS_AUDITED_EVERY: Duration = Duration::from_secs(60);

/// What the daemon keeps for step-ups: the grants it gave, the gate the password is
/// checked in, the count of wrong passwords, and where the web login hash is.
pub struct StepUp {
    grants: GrantStore,
    gate: PasswordGate,
    limiter: Arc<StepUpLimiter>,
    hash_file: PathBuf,
    audit: AuditLog,
    refusals: Mutex<HashMap<(SessionHash, String), Coalesced>>,
    /// The gateway's token as it stood when it was last looked at. Grants are given
    /// under it, and all are dropped when it changes.
    gateway_seen: Mutex<Option<TokenId>>,
    hash_was_missing: AtomicBool,
    tokens_were_unreadable: AtomicBool,
}

/// The refusals of one session for one reason since its last audit entry.
struct Coalesced {
    audited_at: Instant,
    suppressed: u64,
}

/// How a step-up ended, as the audit has it.
enum Ended<'a> {
    Granted(&'a str),
    Refused(&'a str),
}

/// What a turn of the gate came to.
enum InTurn {
    Limited(RateLimited),
    Checked(Checked, SetOff),
}

impl StepUp {
    /// The step-up of a daemon whose web login hash is at `hash_file` and whose data
    /// directory is `data_dir`, with no grants and the latch as it is on file.
    pub fn open(hash_file: PathBuf, data_dir: &Path) -> Self {
        let step_up = Self {
            grants: GrantStore::new(),
            gate: PasswordGate::new(),
            limiter: Arc::new(StepUpLimiter::open(data_dir)),
            hash_file,
            audit: AuditLog::new(data_dir),
            refusals: Mutex::new(HashMap::new()),
            gateway_seen: Mutex::new(None),
            hash_was_missing: AtomicBool::new(false),
            tokens_were_unreadable: AtomicBool::new(false),
        };
        step_up.note_the_hash(AdminHash::read(&step_up.hash_file).err().as_ref());
        step_up
    }

    /// The grants this daemon holds.
    pub fn grants(&self) -> &GrantStore {
        &self.grants
    }

    /// The count of wrong passwords and the latch.
    pub fn limiter(&self) -> &StepUpLimiter {
        &self.limiter
    }

    /// Whether a web apply can be had now, and if not, the first reason it cannot:
    /// no gateway token, then no web login hash, then the latch.
    pub fn web_apply(&self, gateway: &GatewayToken) -> WebApply {
        self.as_the_gateway_now_stands(gateway);
        let off = |reason| WebApply::Off { reason };
        if !matches!(gateway, GatewayToken::Named(_)) {
            return off(WebApplyOff::NoGatewayToken);
        }
        if AdminHash::read(&self.hash_file).is_err() {
            return off(WebApplyOff::NoAdminHash);
        }
        if self.limiter.latched() {
            return off(WebApplyOff::StepUpLatched);
        }
        WebApply::On
    }

    /// Logs a warning when the tokens file goes from readable to not, and an info line
    /// when it comes back: once each time it changes, and not at every `status`.
    pub fn note_the_tokens(&self, unreadable: Option<&dyn std::fmt::Display>) {
        let was = self
            .tokens_were_unreadable
            .swap(unreadable.is_some(), Ordering::SeqCst);
        match (was, unreadable) {
            (false, Some(why)) => tracing::warn!(
                reason = "tokens_unavailable",
                error = %why,
                "the tokens file cannot be read: a web apply is off"
            ),
            (true, None) => tracing::info!("the tokens file can be read again"),
            _ => {}
        }
    }

    /// Logs a warning when the web login hash goes from readable to not, and an info
    /// line when it comes back: once each time it changes, and not at every step-up.
    fn note_the_hash(&self, missing: Option<&NoAdminHash>) {
        let was_missing = self
            .hash_was_missing
            .swap(missing.is_some(), Ordering::SeqCst);
        match (was_missing, missing) {
            (false, Some(why)) => tracing::warn!(
                reason = "no_admin_hash",
                error = %why,
                "the web login hash cannot be used: a web apply is off"
            ),
            (true, None) => tracing::info!("the web login hash can be used again"),
            _ => {}
        }
    }

    fn audited(&self, params: &StepUpParams, ended: Ended<'_>, suppressed: u64) {
        let purpose = purpose_word(params.purpose);
        let (kind, how) = match ended {
            Ended::Granted(grant_id) => (AuditKind::StepUpGranted, format!("grant={grant_id}")),
            Ended::Refused(code) => (AuditKind::StepUpRefused, format!("reason={code}")),
        };
        let mut detail = format!(
            "purpose={purpose} plan={} session={} {how}",
            params.plan_id.as_str(),
            params.session.shown()
        );
        if suppressed > 0 {
            detail.push_str(&format!(" suppressed={suppressed}"));
        }
        self.append(AuditEntry {
            at_ms: now_ms(),
            kind,
            detail,
        });
    }

    /// Audits a refusal by the limits, unless the session's last one was audited less
    /// than [`REFUSALS_AUDITED_EVERY`] ago, in which case it is only counted, and the
    /// count goes with the next entry.
    fn audited_limited(&self, params: &StepUpParams, now: Instant) {
        if let Some(suppressed) = self.to_be_audited(&params.session, kxprov_api::RATE_LIMITED, now)
        {
            self.audited(params, Ended::Refused(kxprov_api::RATE_LIMITED), suppressed);
        }
    }

    /// Audits a request that carried a grant and was refused on it, at most once a
    /// minute for a session, as [`StepUp::audited_limited`] does.
    pub fn audited_grant_refused(
        &self,
        act: Purpose,
        plan_id: &kxprov_api::PlanId,
        session: &SessionHash,
        why: GrantRefused,
    ) {
        let Some(suppressed) =
            self.to_be_audited(session, kxprov_api::GRANT_INVALID, Instant::now())
        else {
            return;
        };
        let act = match act {
            Purpose::Approve => "approve",
            Purpose::Apply => "apply",
        };
        let why = match why {
            GrantRefused::Unknown => "unknown",
            GrantRefused::NotForThis => "not_for_this",
            GrantRefused::Expired => "expired",
        };
        let mut detail = format!(
            "act={act} plan={} session={} reason=grant_invalid grant={why}",
            plan_id.as_str(),
            session.shown()
        );
        if suppressed > 0 {
            detail.push_str(&format!(" suppressed={suppressed}"));
        }
        self.append(AuditEntry {
            at_ms: now_ms(),
            kind: AuditKind::GrantRefused,
            detail,
        });
    }

    fn append(&self, entry: AuditEntry) {
        if let Err(why) = self.audit.append(&entry) {
            tracing::error!(error = %why, "a step-up could not be audited");
        }
    }

    /// `None` where `session` had a refusal for `reason` audited less than
    /// [`REFUSALS_AUDITED_EVERY`] ago, which counts this one; otherwise how many were
    /// counted and not audited since, which the new entry is to say.
    ///
    /// A count is kept until an entry says it: the session's next entry for that
    /// reason, or, where another session's minute is over when this is asked, an entry
    /// of its own as the count is forgotten. So a count is written only when a later
    /// refusal comes in. A count whose session sends nothing more while no other
    /// refusal comes, and every count when the daemon stops, is not written.
    fn to_be_audited(&self, session: &SessionHash, reason: &str, now: Instant) -> Option<u64> {
        let key = (session.clone(), reason.to_owned());
        let (left_over, verdict) = {
            let mut refusals = self
                .refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut left_over = Vec::new();
            refusals.retain(|other, seen| {
                let its_minute_runs = now.duration_since(seen.audited_at) < REFUSALS_AUDITED_EVERY;
                if *other == key || its_minute_runs {
                    return true;
                }
                if seen.suppressed > 0 {
                    left_over.push((other.clone(), seen.suppressed));
                }
                false
            });
            let verdict = match refusals.get_mut(&key) {
                Some(seen) if now.duration_since(seen.audited_at) < REFUSALS_AUDITED_EVERY => {
                    seen.suppressed = seen.suppressed.saturating_add(1);
                    None
                }
                Some(seen) => {
                    let suppressed = seen.suppressed;
                    seen.audited_at = now;
                    seen.suppressed = 0;
                    Some(suppressed)
                }
                None => {
                    refusals.insert(
                        key,
                        Coalesced {
                            audited_at: now,
                            suppressed: 0,
                        },
                    );
                    Some(0)
                }
            };
            (left_over, verdict)
        };
        for ((session, reason), suppressed) in left_over {
            let kind = if reason == kxprov_api::GRANT_INVALID {
                AuditKind::GrantRefused
            } else {
                AuditKind::StepUpRefused
            };
            self.append(AuditEntry {
                at_ms: now_ms(),
                kind,
                detail: format!(
                    "session={} reason={reason} suppressed={suppressed}",
                    session.shown()
                ),
            });
        }
        verdict
    }

    /// Drops every grant held when the gateway's token is not the one it was when it
    /// was last looked at: revoked, gone, no longer named, or another token. That a
    /// grant is never used under a token it was not given under does not rest on this:
    /// every grant is bound to its token ([`Binding::gateway`]). This only clears the
    /// store of grants no request can use.
    fn as_the_gateway_now_stands(&self, gateway: &GatewayToken) {
        let named = match gateway {
            GatewayToken::Named(id) => Some(id.clone()),
            GatewayToken::NotNamed | GatewayToken::Revoked(_) | GatewayToken::Gone(_) => None,
        };
        let dropped = {
            let mut seen = self
                .gateway_seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *seen == named {
                return;
            }
            let was_named = seen.is_some();
            *seen = named;
            was_named.then(|| self.grants.drop_all())
        };
        if let Some(dropped) = dropped {
            tracing::warn!(
                dropped,
                "the gateway's token changed: every step-up grant is dropped"
            );
            self.append(AuditEntry {
                at_ms: now_ms(),
                kind: AuditKind::GrantsDropped,
                detail: format!("dropped={dropped} reason=gateway_token_changed"),
            });
        }
    }
}

fn purpose_word(purpose: StepUpPurpose) -> &'static str {
    match purpose {
        StepUpPurpose::Approve => "approve",
        StepUpPurpose::Apply => "apply",
    }
}

/// The purpose of a grant, as the wire names it.
pub fn purpose_of(purpose: StepUpPurpose) -> Purpose {
    match purpose {
        StepUpPurpose::Approve => Purpose::Approve,
        StepUpPurpose::Apply => Purpose::Apply,
    }
}

fn rate_limited(limited: RateLimited) -> ApiErrorBody {
    ApiErrorBody {
        retry_after_secs: Some(limited.retry_after_secs),
        ..api_err(
            kxprov_api::RATE_LIMITED,
            "too many wrong passwords: wait before trying again",
        )
    }
}

/// The gateway's token, where the bearer of `auth` is it, from a gateway peer.
///
/// # Errors
///
/// `forbidden` for a peer that is not the gateway, or a bearer that is not the
/// gateway's token; the token store's refusal for a bearer it does not take;
/// [`kxprov_api::STEP_UP_UNAVAILABLE`] where `tokens.json` names no usable gateway
/// token.
pub fn the_gateway_bearer(
    state: &ApiState,
    role: PeerRole,
    auth: &Option<RequestAuth>,
) -> Result<TokenId, ApiErrorBody> {
    if role != PeerRole::Gateway {
        return Err(api_err("forbidden", "only the gateway may ask for this"));
    }
    let auth = auth
        .as_ref()
        .ok_or_else(|| api_err("token_required", "bearer required"))?;
    let bearer = state
        .tokens
        .verify_bearer_identity(&auth.bearer, now_ms())
        .map_err(token_error_to_api)?;
    let gateway = state.tokens.gateway_token().map_err(token_error_to_api)?;
    state.step_up.as_the_gateway_now_stands(&gateway);
    match gateway {
        GatewayToken::Named(id) if id == bearer.id => Ok(id),
        GatewayToken::Named(_) => Err(api_err(
            "forbidden",
            "only the gateway's own token may ask for this",
        )),
        GatewayToken::NotNamed | GatewayToken::Revoked(_) | GatewayToken::Gone(_) => {
            Err(step_up_unavailable())
        }
    }
}

/// The plan rules of a step-up, checked before the password is.
async fn the_plan_may_be_stepped_up(
    state: &ApiState,
    params: &StepUpParams,
    gateway: &TokenId,
) -> Result<(), ApiErrorBody> {
    let plan = state
        .plans
        .get(&params.plan_id)
        .map_err(|e| plan_refused(&e))?;
    let daemon_profile = *state.profile.read().await;
    let refused = if now_ms() >= plan.expires_at_ms {
        Some(PlanError::Expired)
    } else if plan.applied_at_ms.is_some() {
        Some(PlanError::AlreadyApplied)
    } else if plan.diff_hash != params.diff_hash {
        Some(PlanError::DiffMismatch)
    } else if plan.profile != params.profile || params.profile != daemon_profile {
        return Err(api_err(
            "profile",
            "the plan is not of the profile asked for, or not of this daemon's",
        ));
    } else if params.purpose == StepUpPurpose::Apply && plan.creator_token != *gateway {
        return Err(api_err(
            "forbidden",
            "a web apply is only of a plan the web made",
        ));
    } else {
        None
    };
    refused.map_or(Ok(()), |e| Err(plan_refused(&e)))
}

/// Answers a step-up.
///
/// # Errors
///
/// What [`the_gateway_bearer`] and the plan rules refuse, before the password is
/// checked; [`kxprov_api::RATE_LIMITED`] with `retry_after_secs`;
/// [`kxprov_api::BUSY`] where the gate is full or the grants are;
/// [`kxprov_api::STEP_UP_UNAVAILABLE`] where there is no web login hash to check
/// against; [`kxprov_api::WRONG_PASSWORD`].
pub async fn step_up(
    state: &ApiState,
    role: PeerRole,
    auth: &Option<RequestAuth>,
    params: &StepUpParams,
) -> Result<ResponseResult, ApiErrorBody> {
    let gateway = the_gateway_bearer(state, role, auth)?;
    let step_up = &state.step_up;
    if let Err(refused) = the_plan_may_be_stepped_up(state, params, &gateway).await {
        if let Some(suppressed) =
            step_up.to_be_audited(&params.session, &refused.code, Instant::now())
        {
            step_up.audited(params, Ended::Refused(&refused.code), suppressed);
        }
        return Err(refused);
    }
    if let Err(limited) = step_up.limiter.may_try(&params.session, Instant::now()) {
        step_up.audited_limited(params, Instant::now());
        return Err(rate_limited(limited));
    }

    let limiter = Arc::clone(&step_up.limiter);
    let hash_file = step_up.hash_file.clone();
    let password = params.password.clone();
    let session = params.session.clone();
    let turn = step_up
        .gate
        .in_turn(move || {
            if let Err(limited) = limiter.may_try(&session, Instant::now()) {
                return InTurn::Limited(limited);
            }
            let checked = check_now(&hash_file, password.expose());
            let set_off = match &checked {
                Checked::Wrong => limiter.wrong(&session, Instant::now(), now_ms()),
                Checked::Right => {
                    limiter.right(&session);
                    SetOff::default()
                }
                Checked::NoHash(_) => SetOff::default(),
            };
            InTurn::Checked(checked, set_off)
        })
        .await;

    let checked = match turn {
        Turn::Done(InTurn::Checked(checked, set_off)) => {
            alert_what_was_set_off(set_off);
            checked
        }
        Turn::Done(InTurn::Limited(limited)) => {
            step_up.audited_limited(params, Instant::now());
            return Err(rate_limited(limited));
        }
        Turn::Busy => {
            step_up.audited(params, Ended::Refused(kxprov_api::BUSY), 0);
            return Err(api_err(
                kxprov_api::BUSY,
                "passwords are being checked: try again in a moment",
            ));
        }
        Turn::Failed => {
            step_up.audited(params, Ended::Refused("internal"), 0);
            return Err(api_err("internal", "the password could not be checked"));
        }
    };

    match checked {
        Checked::NoHash(why) => {
            step_up.note_the_hash(Some(&why));
            step_up.audited(params, Ended::Refused(kxprov_api::STEP_UP_UNAVAILABLE), 0);
            Err(step_up_unavailable())
        }
        Checked::Wrong => {
            step_up.note_the_hash(None);
            step_up.audited(params, Ended::Refused(kxprov_api::WRONG_PASSWORD), 0);
            Err(api_err(
                kxprov_api::WRONG_PASSWORD,
                "that is not the web login password",
            ))
        }
        Checked::Right => {
            step_up.note_the_hash(None);
            grant(state, params, gateway)
        }
    }
}

fn grant(
    state: &ApiState,
    params: &StepUpParams,
    gateway: TokenId,
) -> Result<ResponseResult, ApiErrorBody> {
    let step_up = &state.step_up;
    let binding = Binding {
        gateway,
        purpose: purpose_of(params.purpose),
        session: params.session.clone(),
        plan_id: params.plan_id.clone(),
        diff_hash: params.diff_hash.clone(),
        profile: params.profile,
    };
    match step_up.grants.grant(binding, Instant::now()) {
        Ok((grant, id)) => {
            step_up.audited(params, Ended::Granted(id.as_str()), 0);
            Ok(ResponseResult::StepUp(StepUpResult {
                grant: kxprov_api::GrantToken::new(grant.expose()),
                expires_in_secs: GRANT_LIFETIME.as_secs(),
            }))
        }
        Err(NotGranted::TooManyOutstanding) => {
            step_up.audited(params, Ended::Refused(kxprov_api::BUSY), 0);
            Err(api_err(
                kxprov_api::BUSY,
                "too many grants are outstanding: try again when one is used or ends",
            ))
        }
        Err(NotGranted::NoRandom(why)) => {
            tracing::error!(error = %why, "no random bytes for a step-up grant");
            step_up.audited(params, Ended::Refused("internal"), 0);
            Err(api_err("internal", "no grant could be made"))
        }
    }
}

/// Tells Mitch, at once, when wrong passwords have turned every step-up away for an
/// hour, or have set the latch. A session that is refused for a while is not told: it
/// is in the audit.
fn alert_what_was_set_off(set_off: SetOff) {
    if set_off.latch {
        tracing::warn!(
            alert = "step_up_latched",
            "(Mitch) too many wrong web passwords in a day: web apply is off until `kxprov step-up reset`"
        );
    } else if set_off.all {
        tracing::warn!(
            alert = "step_up_refused_for_an_hour",
            "(Mitch) too many wrong web passwords in an hour: web apply is off for an hour"
        );
    }
}

/// The refusal of a request that carried a grant the store did not let it through on.
/// It does not say why: the audit does.
pub fn grant_invalid() -> ApiErrorBody {
    api_err(
        kxprov_api::GRANT_INVALID,
        "the grant is not good for this request: step up again",
    )
}

/// What a request that carries a grant to apply is let through on: the gateway's
/// token, and the grant as checked, not yet spent.
pub struct ApplyOnAGrant {
    pub gateway: TokenId,
    pub grant: kxprov_api::GrantToken,
    pub binding: Binding,
    pub id: GrantId,
}

/// Checks a request to apply that carries `carried`, before anything else of it is: the
/// peer and the bearer as [`the_gateway_bearer`] has them, then the grant, for an
/// apply of the plan, hash and session named, under this daemon's profile. Nothing is
/// spent. A grant that is held and is not for this, or has expired, is taken away.
///
/// # Errors
///
/// As [`the_gateway_bearer`], and [`grant_invalid`].
pub async fn apply_on_a_grant(
    state: &ApiState,
    role: PeerRole,
    auth: &Option<RequestAuth>,
    params: &kxprov_api::ApplyPlanParams,
    carried: &kxprov_api::CarriedGrant,
) -> Result<ApplyOnAGrant, ApiErrorBody> {
    let gateway = the_gateway_bearer(state, role, auth)?;
    let binding = Binding {
        gateway: gateway.clone(),
        purpose: Purpose::Apply,
        session: carried.session.clone(),
        plan_id: params.plan_id.clone(),
        diff_hash: params.diff_hash.clone(),
        profile: *state.profile.read().await,
    };
    match state
        .step_up
        .grants
        .check(carried.token.expose(), &binding, Instant::now())
    {
        Ok(id) => Ok(ApplyOnAGrant {
            gateway,
            grant: carried.token.clone(),
            binding,
            id,
        }),
        Err(why) => {
            state.step_up.audited_grant_refused(
                Purpose::Apply,
                &params.plan_id,
                &carried.session,
                why,
            );
            Err(grant_invalid())
        }
    }
}

/// How many hex digits of the plan's hash the admin types to approve it on the web.
pub const TYPED_PREFIX_HEX_DIGITS: usize = 8;

/// Whether `typed` is the first [`TYPED_PREFIX_HEX_DIGITS`] hex digits of `diff_hash`,
/// in either case. Anything shorter or longer, or not hex, is not: a hash is hex, and
/// what is compared with its head is exactly as long as the head.
pub fn is_the_typed_prefix_of(typed: &str, diff_hash: &kxprov_api::DiffHash) -> bool {
    diff_hash
        .0
        .get(..TYPED_PREFIX_HEX_DIGITS)
        .is_some_and(|head| head.eq_ignore_ascii_case(typed))
}

/// Answers a `submit_approval` that carries a grant: the approval of a plan on the web,
/// by the admin who stepped up for it.
///
/// In this order: the peer and the bearer ([`the_gateway_bearer`]); the plan's whole id;
/// the grant, for an approval of that plan, hash and session under this daemon's
/// profile, spent on nothing yet; the plan, its hash and its profile; the prefix of
/// the hash the admin typed, which the daemon compares itself. Only then is the grant
/// spent, and the approval recorded as by the web admin. If the approval book will not
/// record it, the grant is given back with the time it had.
///
/// # Errors
///
/// As [`the_gateway_bearer`]; `invalid_plan_id` for a plan named by anything but its
/// whole id; [`grant_invalid`]; the plan's refusals; `typed_prefix` where the prefix is
/// not the hash's; `approval` where the book refuses.
pub async fn approve_on_a_grant(
    state: &ApiState,
    role: PeerRole,
    auth: &Option<RequestAuth>,
    params: &kxprov_api::SubmitApprovalParams,
    carried: &kxprov_api::CarriedApprovalGrant,
) -> Result<ResponseResult, ApiErrorBody> {
    let gateway = the_gateway_bearer(state, role, auth)?;
    let plan_id: kxprov_api::PlanId = params.plan_id.parse().map_err(|_| {
        api_err(
            kxprov_api::INVALID_PLAN_ID,
            "an approval on the web names the plan by its whole id",
        )
    })?;
    let profile = *state.profile.read().await;
    let binding = Binding {
        gateway: gateway.clone(),
        purpose: Purpose::Approve,
        session: carried.session.clone(),
        plan_id: plan_id.clone(),
        diff_hash: params.diff_hash.clone(),
        profile,
    };
    let refused_on_the_grant = |why| {
        state
            .step_up
            .audited_grant_refused(Purpose::Approve, &plan_id, &carried.session, why);
        grant_invalid()
    };
    state
        .step_up
        .grants
        .check(carried.token.expose(), &binding, Instant::now())
        .map_err(refused_on_the_grant)?;

    let plan = state.plans.get(&plan_id).map_err(|e| plan_refused(&e))?;
    if plan.diff_hash != params.diff_hash {
        return Err(api_err("plan", "diff hash mismatch"));
    }
    if params.profile != profile || plan.profile != profile {
        return Err(api_err("profile", "profile mismatch"));
    }
    if !is_the_typed_prefix_of(&carried.typed_diff_prefix, &plan.diff_hash) {
        return Err(api_err(
            "typed_prefix",
            "the typed digits are not the first 8 of the plan's hash",
        ));
    }

    let lease = state
        .step_up
        .grants
        .spend(carried.token.expose(), &binding, Instant::now())
        .map_err(refused_on_the_grant)?;
    let web = crate::principal::WebAdmin {
        session: carried.session.clone(),
        grant: lease.id().clone(),
    };
    match state.approvals.submit_on_the_web(
        plan_id,
        params.diff_hash.clone(),
        profile,
        gateway,
        &web,
        now_ms(),
    ) {
        Ok(approval) => Ok(ResponseResult::SubmitApproval(
            kxprov_api::SubmitApprovalResult { approval },
        )),
        Err(why) => {
            state.step_up.grants.give_back(lease, Instant::now());
            Err(api_err("approval", &why.to_string()))
        }
    }
}

/// Lifts the step-up latch and forgets every count of wrong passwords, for the root
/// admin only, as `unlock` is. Grants that are held are left as they are. It is
/// audited.
///
/// # Errors
///
/// `forbidden` for any peer but the root admin; `io` where the latch's file could not
/// be written, and the latch then still holds.
pub fn reset(
    state: &ApiState,
    cred: crate::peer::PeerCred,
) -> Result<ResponseResult, ApiErrorBody> {
    if !state.peer_policy.is_admin(cred) {
        return Err(api_err("forbidden", "root admin required"));
    }
    let limiter = &state.step_up.limiter;
    let was_latched = limiter.latched();
    limiter
        .reset()
        .map_err(|why| api_err("io", &why.to_string()))?;
    state.step_up.append(AuditEntry {
        at_ms: now_ms(),
        kind: AuditKind::StepUpReset,
        detail: format!("by=root was_latched={was_latched}"),
    });
    tracing::warn!(
        was_latched,
        "the step-up latch and the counts of wrong web passwords were reset by root"
    );
    Ok(ResponseResult::StepUpReset(kxprov_api::StepUpResetResult {
        was_latched,
    }))
}

#[cfg(test)]
mod tests {
    use super::{is_the_typed_prefix_of, StepUp, REFUSALS_AUDITED_EVERY, TYPED_PREFIX_HEX_DIGITS};
    use kxprov_api::{DiffHash, SessionHash};
    use std::time::{Duration, Instant};

    #[test]
    fn a_count_of_refusals_not_audited_is_never_lost() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let step_up = StepUp::open(dir.path().join("no hash"), dir.path());
        let one = SessionHash::of_session_id("one");
        let other = SessionHash::of_session_id("other");
        let start = Instant::now();
        let later = start + REFUSALS_AUDITED_EVERY + Duration::from_secs(1);

        assert_eq!(step_up.to_be_audited(&one, "rate_limited", start), Some(0));
        assert_eq!(step_up.to_be_audited(&one, "rate_limited", start), None);
        assert_eq!(step_up.to_be_audited(&one, "rate_limited", start), None);
        assert_eq!(
            step_up.to_be_audited(&one, "grant_invalid", start),
            Some(0),
            "another reason is counted apart"
        );
        assert_eq!(
            step_up.to_be_audited(&one, "rate_limited", later),
            Some(2),
            "the next entry after the minute says how many were not audited"
        );

        assert_eq!(step_up.to_be_audited(&other, "plan", start), Some(0));
        assert_eq!(step_up.to_be_audited(&other, "plan", start), None);
        assert_eq!(step_up.to_be_audited(&one, "rate_limited", later), None);
        let audit = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert!(
            audit.contains(&format!(
                "session={} reason=plan suppressed=1",
                other.shown()
            )),
            "a session whose minute is over is audited with its count when it is forgotten: {audit}"
        );
        assert!(
            !audit.contains("reason=grant_invalid suppressed"),
            "{audit}"
        );

        let third = SessionHash::of_session_id("third");
        assert_eq!(
            step_up.to_be_audited(&third, "grant_invalid", start),
            Some(0)
        );
        assert_eq!(step_up.to_be_audited(&third, "grant_invalid", start), None);
        assert_eq!(step_up.to_be_audited(&one, "plan", later), Some(0));
        let audit = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        let left_over = audit
            .lines()
            .find(|line| line.contains(&format!("session={}", third.shown())))
            .ok_or("no entry for the third session's count")?;
        assert!(
            left_over.contains("grant_refused") && left_over.contains("suppressed=1"),
            "a left-over count of grant refusals is of their kind: {left_over}"
        );
        Ok(())
    }

    #[test]
    fn the_typed_prefix_is_the_first_eight_hex_digits_in_either_case_and_nothing_else() {
        let hash = DiffHash(format!("0a1b2c3d{}", "e".repeat(56)));
        assert_eq!(TYPED_PREFIX_HEX_DIGITS, 8);
        for typed in ["0a1b2c3d", "0A1B2C3D", "0a1B2c3D"] {
            assert!(is_the_typed_prefix_of(typed, &hash), "{typed}");
        }
        for typed in [
            "0a1b2c3",
            "0a1b2c3de",
            "1a1b2c3d",
            "0a1b2c3e",
            "",
            "0a1b2c3 ",
            "ga1b2c3d",
            "a1b2c3d0",
        ] {
            assert!(!is_the_typed_prefix_of(typed, &hash), "{typed:?}");
        }
        assert!(!is_the_typed_prefix_of(
            "0a1b2c3d",
            &DiffHash("0a1b".into())
        ));
    }
}
