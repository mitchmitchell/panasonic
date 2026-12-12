//! The step-up: the web login password checked again, by the daemon, for one act of a
//! web session on one plan, and the grant a right password gets.
//!
//! What is checked, in this order, before the password is:
//!
//! 1. The peer is the gateway, and its bearer is the token `tokens.json` names as the
//!    gateway's (`gateway_token_id`). Where the file names none, or names one that is
//!    revoked or gone, a step-up is [`kxprov_api::ApiErrorCode::StepUpUnavailable`].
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
use crate::api::{
    api_err, approval_refused, plan_refused, step_up_unavailable, token_error_to_api, ApiState,
};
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
    refusals: Mutex<HashMap<(Who, AuditKind, String), Coalesced>>,
    /// The gateway's token as it stood when it was last looked at. Grants are given
    /// under it, and all are dropped when it changes.
    gateway_seen: Mutex<Option<TokenId>>,
    hash_was_missing: AtomicBool,
    tokens_were_unreadable: AtomicBool,
}

/// The refusals of one [`Who`] for one reason since its last audit entry, with the
/// kind and the first words of that entry, for the entry that says how many there were.
struct Coalesced {
    audited_at: Instant,
    suppressed: u64,
    kind: AuditKind,
    head: String,
}

/// Who a refused request is counted against in the audit. With the kind of the entry
/// and the reason it keys a count: a `grant_refused` and a `step_up_refused` for one
/// reason are counted apart.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Who {
    /// The web session the gateway named.
    Session(SessionHash),
    /// The uid of a peer refused before its bearer was taken, when nothing it names
    /// can be believed.
    Peer(u32),
    /// Every session past the first [`AUDITED_APART_MAX`] in a minute for one reason.
    Anyone,
}

impl Who {
    fn label(&self) -> String {
        match self {
            Who::Session(session) => format!("session={}", session.shown()),
            Who::Peer(uid) => format!("peer_uid={uid}"),
            Who::Anyone => "session=*".to_owned(),
        }
    }
}

/// How many sessions or peers are audited apart for one reason in a minute. The
/// gateway names the sessions, so it could name a new one at every request: past this
/// many, the refusals of every other one are counted together, as `session=*`, and the
/// audit cannot be flooded.
pub const AUDITED_APART_MAX: usize = 8;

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

    /// Audits a step-up that was granted, or refused for a wrong password. Neither
    /// is coalesced: a grant needs the right password, and wrong ones are bounded by
    /// the limits.
    fn audited(&self, params: &StepUpParams, ended: Ended<'_>) {
        let (kind, how) = match ended {
            Ended::Granted(grant_id) => (AuditKind::StepUpGranted, format!("grant={grant_id}")),
            Ended::Refused(code) => (AuditKind::StepUpRefused, format!("reason={code}")),
        };
        self.append(AuditEntry {
            at_ms: now_ms(),
            kind,
            detail: format!(
                "{} {} {how}",
                head_of(params),
                Who::Session(params.session.clone()).label()
            ),
        });
    }

    /// Audits a refused step-up for `reason`, coalesced ([`StepUp::refused`]).
    fn audited_refusal(&self, params: &StepUpParams, reason: &str) {
        self.refused(
            AuditKind::StepUpRefused,
            &head_of(params),
            &Who::Session(params.session.clone()),
            reason,
        );
    }

    /// Audits a request that carried a grant and was refused on it, coalesced.
    pub fn audited_grant_refused(
        &self,
        act: Purpose,
        plan_id: &kxprov_api::PlanId,
        session: &SessionHash,
        why: GrantRefused,
    ) {
        let why = match why {
            GrantRefused::Unknown => "unknown",
            GrantRefused::NotForThis => "not_for_this",
            GrantRefused::Expired => "expired",
        };
        self.refused(
            AuditKind::GrantRefused,
            &format!(
                "act={} plan={} grant={why}",
                act_word(act),
                plan_id.as_str()
            ),
            &Who::Session(session.clone()),
            kxprov_api::ApiErrorCode::GrantInvalid.as_str(),
        );
    }

    /// Audits a refusal of `who` for `reason`: an entry of `kind` that starts with
    /// `head`, unless one for the same was written less than [`REFUSALS_AUDITED_EVERY`]
    /// ago, in which case it is only counted, and the count goes with the next entry.
    /// Past [`AUDITED_APART_MAX`] sessions or peers for one reason in a minute, it is
    /// counted as [`Who::Anyone`].
    pub fn refused(&self, kind: AuditKind, head: &str, who: &Who, reason: &str) {
        if let Some((as_whom, suppressed)) =
            self.to_be_audited(who, reason, kind.clone(), head, Instant::now())
        {
            let head = if as_whom == Who::Anyone {
                anyones_head(head)
            } else {
                head.to_owned()
            };
            self.write_refusal(kind, &head, &as_whom, reason, suppressed);
        }
    }

    fn write_refusal(&self, kind: AuditKind, head: &str, who: &Who, reason: &str, suppressed: u64) {
        let mut detail = format!("{head} {} reason={reason}", who.label());
        if suppressed > 0 {
            detail.push_str(&format!(" suppressed={suppressed}"));
        }
        self.append(AuditEntry {
            at_ms: now_ms(),
            kind,
            detail,
        });
    }

    fn append(&self, entry: AuditEntry) {
        if let Err(why) = self.audit.append(&entry) {
            tracing::error!(error = %why, "a step-up could not be audited");
        }
    }

    /// Whether a refusal of `who` for `reason` is to be written now, and if it is, as
    /// whom and with how many before it that were counted and not written.
    ///
    /// `None` where one for the same was written less than [`REFUSALS_AUDITED_EVERY`]
    /// ago, which counts this one. A `who` that is not yet counted for `reason` while
    /// [`AUDITED_APART_MAX`] others are is counted as [`Who::Anyone`].
    ///
    /// A count is kept until an entry says it: the next entry for the same, or, where
    /// another's minute is over when this is asked, an entry of its own as the count is
    /// forgotten. So a count is written only when a later refusal comes in. A count
    /// held when the refusals stop, and every count when the daemon stops, is not
    /// written.
    fn to_be_audited(
        &self,
        who: &Who,
        reason: &str,
        kind: AuditKind,
        head: &str,
        now: Instant,
    ) -> Option<(Who, u64)> {
        let (left_over, verdict) = {
            let mut refusals = self
                .refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut left_over = Vec::new();
            refusals.retain(|(other, its_kind, its_reason), seen| {
                let its_minute_runs = now.duration_since(seen.audited_at) < REFUSALS_AUDITED_EVERY;
                if its_minute_runs || (other == who && *its_kind == kind && its_reason == reason) {
                    return true;
                }
                if seen.suppressed > 0 {
                    left_over.push((
                        other.clone(),
                        its_reason.clone(),
                        seen.suppressed,
                        seen.kind.clone(),
                        seen.head.clone(),
                    ));
                }
                false
            });
            let apart = refusals
                .keys()
                .filter(|(other, _, its_reason)| its_reason == reason && *other != Who::Anyone)
                .map(|(other, _, _)| other)
                .collect::<std::collections::HashSet<_>>();
            let counted_as = if apart.contains(who) || apart.len() < AUDITED_APART_MAX {
                who.clone()
            } else {
                Who::Anyone
            };
            let key = (counted_as.clone(), kind.clone(), reason.to_owned());
            let verdict = match refusals.get_mut(&key) {
                Some(seen) if now.duration_since(seen.audited_at) < REFUSALS_AUDITED_EVERY => {
                    seen.suppressed = seen.suppressed.saturating_add(1);
                    None
                }
                Some(seen) => {
                    let suppressed = seen.suppressed;
                    seen.audited_at = now;
                    seen.suppressed = 0;
                    Some((counted_as, suppressed))
                }
                None => {
                    let head = if counted_as == Who::Anyone {
                        anyones_head(head)
                    } else {
                        head.to_owned()
                    };
                    refusals.insert(
                        key,
                        Coalesced {
                            audited_at: now,
                            suppressed: 0,
                            kind,
                            head,
                        },
                    );
                    Some((counted_as, 0))
                }
            };
            (left_over, verdict)
        };
        for (other, its_reason, suppressed, kind, head) in left_over {
            self.write_refusal(kind, &head, &other, &its_reason, suppressed);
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

/// The first words of an entry for [`Who::Anyone`], which counts the refusals of many
/// sessions, of any plan: what for, and `plan=*`.
fn anyones_head(head: &str) -> String {
    head.split(' ')
        .filter(|word| !word.starts_with("grant="))
        .map(|word| {
            if word.starts_with("plan=") {
                "plan=*"
            } else {
                word
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The first words of a step-up's audit entry: what for, and of which plan.
fn head_of(params: &StepUpParams) -> String {
    format!(
        "purpose={} plan={}",
        purpose_word(params.purpose),
        params.plan_id.as_str()
    )
}

fn act_word(act: Purpose) -> &'static str {
    match act {
        Purpose::Approve => "approve",
        Purpose::Apply => "apply",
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
    ApiErrorBody::with_retry_after(
        kxprov_api::ApiErrorCode::RateLimited,
        "too many wrong passwords: wait before trying again",
        Some(limited.retry_after_secs),
    )
}

/// The gateway's token, where the bearer of `auth` is it, from a gateway peer.
///
/// # Errors
///
/// `forbidden` for a peer that is not the gateway, or a bearer that is not the
/// gateway's token; the token store's refusal for a bearer it does not take;
/// [`kxprov_api::ApiErrorCode::StepUpUnavailable`] where `tokens.json` names no usable
/// gateway token.
pub fn the_gateway_bearer(
    state: &ApiState,
    role: PeerRole,
    auth: &Option<RequestAuth>,
) -> Result<TokenId, ApiErrorBody> {
    if role != PeerRole::Gateway {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "only the gateway may ask for this",
        ));
    }
    let auth = auth
        .as_ref()
        .ok_or_else(|| api_err(kxprov_api::ApiErrorCode::TokenRequired, "bearer required"))?;
    let bearer = state
        .tokens
        .verify_bearer_identity(&auth.bearer, now_ms())
        .map_err(token_error_to_api)?;
    let gateway = state.tokens.gateway_token().map_err(token_error_to_api)?;
    state.step_up.as_the_gateway_now_stands(&gateway);
    match gateway {
        GatewayToken::Named(id) if id == bearer.id => Ok(id),
        GatewayToken::Named(_) => Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "only the gateway's own token may ask for this",
        )),
        GatewayToken::NotNamed | GatewayToken::Revoked(_) | GatewayToken::Gone(_) => {
            Err(step_up_unavailable())
        }
    }
}

/// [`the_gateway_bearer`] for the peer `cred`, and where it refuses, an audit entry of
/// `kind` that starts with `head`, counted against the peer's uid: nothing the request
/// names can be believed before its bearer is taken.
fn the_gateway_bearer_audited(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    auth: &Option<RequestAuth>,
    kind: AuditKind,
    head: &str,
) -> Result<TokenId, ApiErrorBody> {
    the_gateway_bearer(state, state.peer_policy.role(cred), auth).inspect_err(|refused| {
        state
            .step_up
            .refused(kind, head, &Who::Peer(cred.uid), &refused.code);
    })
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
            kxprov_api::ApiErrorCode::PlanProfileMismatch,
            "the plan is not of the profile asked for, or not of this daemon's",
        ));
    } else if params.purpose == StepUpPurpose::Apply && plan.creator_token != *gateway {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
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
/// checked; [`kxprov_api::ApiErrorCode::RateLimited`] with `retry_after_secs`;
/// [`kxprov_api::ApiErrorCode::Busy`] where the gate is full or the grants are;
/// [`kxprov_api::ApiErrorCode::StepUpUnavailable`] where there is no web login hash to
/// check against; [`kxprov_api::ApiErrorCode::WrongPassword`].
pub async fn step_up(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    auth: &Option<RequestAuth>,
    params: &StepUpParams,
) -> Result<ResponseResult, ApiErrorBody> {
    let gateway = the_gateway_bearer_audited(
        state,
        cred,
        auth,
        AuditKind::StepUpRefused,
        &head_of(params),
    )?;
    let step_up = &state.step_up;
    if let Err(refused) = the_plan_may_be_stepped_up(state, params, &gateway).await {
        step_up.audited_refusal(params, &refused.code);
        return Err(refused);
    }
    if let Err(limited) = step_up.limiter.may_try(&params.session, Instant::now()) {
        step_up.audited_refusal(params, kxprov_api::ApiErrorCode::RateLimited.as_str());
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
            step_up.audited_refusal(params, kxprov_api::ApiErrorCode::RateLimited.as_str());
            return Err(rate_limited(limited));
        }
        Turn::Busy => {
            step_up.audited_refusal(params, kxprov_api::ApiErrorCode::Busy.as_str());
            return Err(api_err(
                kxprov_api::ApiErrorCode::Busy,
                "passwords are being checked: try again in a moment",
            ));
        }
        Turn::Failed => {
            step_up.audited_refusal(params, "internal");
            return Err(api_err(
                kxprov_api::ApiErrorCode::Internal,
                "the password could not be checked",
            ));
        }
    };

    match checked {
        Checked::NoHash(why) => {
            step_up.note_the_hash(Some(&why));
            step_up.audited_refusal(params, kxprov_api::ApiErrorCode::StepUpUnavailable.as_str());
            Err(step_up_unavailable())
        }
        Checked::Wrong => {
            step_up.note_the_hash(None);
            step_up.audited(
                params,
                Ended::Refused(kxprov_api::ApiErrorCode::WrongPassword.as_str()),
            );
            Err(api_err(
                kxprov_api::ApiErrorCode::WrongPassword,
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
            step_up.audited(params, Ended::Granted(id.as_str()));
            Ok(ResponseResult::StepUp(StepUpResult {
                grant: kxprov_api::GrantToken::new(grant.expose()),
                expires_in_secs: GRANT_LIFETIME.as_secs(),
            }))
        }
        Err(NotGranted::TooManyOutstanding) => {
            step_up.audited_refusal(params, kxprov_api::ApiErrorCode::Busy.as_str());
            Err(api_err(
                kxprov_api::ApiErrorCode::Busy,
                "too many grants are outstanding: try again when one is used or ends",
            ))
        }
        Err(NotGranted::NoRandom(why)) => {
            tracing::error!(error = %why, "no random bytes for a step-up grant");
            step_up.audited_refusal(params, "internal");
            Err(api_err(
                kxprov_api::ApiErrorCode::Internal,
                "no grant could be made",
            ))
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
        kxprov_api::ApiErrorCode::GrantInvalid,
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
    cred: crate::peer::PeerCred,
    auth: &Option<RequestAuth>,
    params: &kxprov_api::ApplyPlanParams,
    carried: &kxprov_api::CarriedGrant,
) -> Result<ApplyOnAGrant, ApiErrorBody> {
    let gateway = the_gateway_bearer_audited(
        state,
        cred,
        auth,
        AuditKind::GrantRefused,
        &format!("act=apply plan={}", params.plan_id.as_str()),
    )?;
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

pub use kxprov_api::TYPED_PREFIX_HEX_DIGITS;

/// Whether `typed` is the first [`TYPED_PREFIX_HEX_DIGITS`] hex digits of `diff_hash`,
/// in either case. Anything shorter or longer, or not hex, is not: a hash is hex, and
/// what is compared with its head is exactly as long as the head.
pub fn is_the_typed_prefix_of(typed: &str, diff_hash: &kxprov_api::DiffHash) -> bool {
    diff_hash
        .0
        .get(..TYPED_PREFIX_HEX_DIGITS)
        .is_some_and(|head| head.eq_ignore_ascii_case(typed))
}

/// What is checked of a web approval once its grant is: the plan, its hash, its
/// profile, and the digits the admin typed.
fn the_approval_on_the_grant_may_go_on(
    state: &ApiState,
    plan_id: &kxprov_api::PlanId,
    params: &kxprov_api::SubmitApprovalParams,
    carried: &kxprov_api::CarriedApprovalGrant,
    profile: kxprov_api::Profile,
) -> Result<(), ApiErrorBody> {
    let plan = state.plans.get(plan_id).map_err(|e| plan_refused(&e))?;
    if plan.diff_hash != params.diff_hash {
        return Err(api_err(
            kxprov_api::ApiErrorCode::PlanHashMismatch,
            "diff hash mismatch",
        ));
    }
    if params.profile != profile || plan.profile != profile {
        return Err(api_err(
            kxprov_api::ApiErrorCode::PlanProfileMismatch,
            "profile mismatch",
        ));
    }
    if !is_the_typed_prefix_of(&carried.typed_diff_prefix, &plan.diff_hash) {
        return Err(api_err(
            kxprov_api::ApiErrorCode::TypedPrefix,
            "the typed digits are not the first 8 of the plan's hash",
        ));
    }
    Ok(())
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
/// not the hash's; the book's refusal as [`approval_refused`] answers it, which is
/// audited, or its fault, which is not.
pub async fn approve_on_a_grant(
    state: &ApiState,
    cred: crate::peer::PeerCred,
    auth: &Option<RequestAuth>,
    params: &kxprov_api::SubmitApprovalParams,
    carried: &kxprov_api::CarriedApprovalGrant,
) -> Result<ResponseResult, ApiErrorBody> {
    let parsed = params.plan_id.parse::<kxprov_api::PlanId>();
    let head = match parsed.as_ref() {
        Ok(plan_id) => format!("act=approve plan={}", plan_id.as_str()),
        Err(_) => "act=approve plan=?".to_owned(),
    };
    let gateway = the_gateway_bearer_audited(state, cred, auth, AuditKind::GrantRefused, &head)?;
    let plan_id = parsed.map_err(|_| {
        api_err(
            kxprov_api::ApiErrorCode::InvalidPlanId,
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

    the_approval_on_the_grant_may_go_on(state, &plan_id, params, carried, profile).inspect_err(
        |refused| {
            state.step_up.refused(
                AuditKind::GrantRefused,
                &head,
                &Who::Session(carried.session.clone()),
                &refused.code,
            );
        },
    )?;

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
            let refused = approval_refused(&why);
            if !why.is_a_fault() {
                state.step_up.refused(
                    AuditKind::GrantRefused,
                    &head,
                    &Who::Session(carried.session.clone()),
                    &refused.code,
                );
            }
            Err(refused)
        }
    }
}

/// Lifts the step-up latch and forgets every count of wrong passwords, for the root
/// admin only, as `unlock` is. Grants that are held are left as they are. It is
/// audited.
///
/// # Errors
///
/// `forbidden` for any peer but the root admin; `internal` where the latch's file could not
/// be written, and the latch then still holds.
pub fn reset(
    state: &ApiState,
    cred: crate::peer::PeerCred,
) -> Result<ResponseResult, ApiErrorBody> {
    if !state.peer_policy.is_admin(cred) {
        return Err(api_err(
            kxprov_api::ApiErrorCode::Forbidden,
            "root admin required",
        ));
    }
    let limiter = &state.step_up.limiter;
    let was_latched = limiter.latched();
    limiter
        .reset()
        .map_err(|why| crate::api::file_fault("resetting the step-up latch", &why))?;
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
    use super::{
        is_the_typed_prefix_of, StepUp, Who, AUDITED_APART_MAX, REFUSALS_AUDITED_EVERY,
        TYPED_PREFIX_HEX_DIGITS,
    };
    use crate::audit::AuditKind;
    use kxprov_api::{DiffHash, SessionHash};
    use std::time::{Duration, Instant};

    /// What [`StepUp::to_be_audited`] says of a refusal, as a count, where it is to be
    /// written as `who`; an error where it is to be written as another.
    fn seen(step_up: &StepUp, who: &Who, reason: &str, at: Instant) -> Result<Option<u64>, String> {
        let kind = if reason == "grant_invalid" {
            AuditKind::GrantRefused
        } else {
            AuditKind::StepUpRefused
        };
        match step_up.to_be_audited(who, reason, kind, "purpose=apply plan=p", at) {
            None => Ok(None),
            Some((as_whom, suppressed)) if as_whom == *who => Ok(Some(suppressed)),
            Some((as_whom, _)) => Err(format!("{who:?} written as {as_whom:?}")),
        }
    }

    fn the_audit(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join("audit.jsonl")).unwrap_or_default()
    }

    #[test]
    fn a_count_of_refusals_not_audited_is_never_lost() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let step_up = StepUp::open(dir.path().join("no hash"), dir.path());
        let one = Who::Session(SessionHash::of_session_id("one"));
        let other = Who::Session(SessionHash::of_session_id("other"));
        let start = Instant::now();
        let later = start + REFUSALS_AUDITED_EVERY + Duration::from_secs(1);

        assert_eq!(seen(&step_up, &one, "rate_limited", start)?, Some(0));
        assert_eq!(seen(&step_up, &one, "rate_limited", start)?, None);
        assert_eq!(seen(&step_up, &one, "rate_limited", start)?, None);
        assert_eq!(
            seen(&step_up, &one, "grant_invalid", start)?,
            Some(0),
            "another reason is counted apart"
        );
        assert_eq!(
            seen(&step_up, &one, "rate_limited", later)?,
            Some(2),
            "the next entry after the minute says how many were not audited"
        );

        assert_eq!(seen(&step_up, &other, "plan", start)?, Some(0));
        assert_eq!(seen(&step_up, &other, "plan", start)?, None);
        assert_eq!(seen(&step_up, &one, "rate_limited", later)?, None);
        let audit = the_audit(dir.path());
        assert!(
            audit.contains(&format!("{} reason=plan suppressed=1", other.label())),
            "a count whose minute is over is audited when it is forgotten: {audit}"
        );
        assert!(
            !audit.contains("reason=grant_invalid suppressed"),
            "{audit}"
        );

        let third = Who::Session(SessionHash::of_session_id("third"));
        assert_eq!(seen(&step_up, &third, "grant_invalid", start)?, Some(0));
        assert_eq!(seen(&step_up, &third, "grant_invalid", start)?, None);
        assert_eq!(seen(&step_up, &one, "plan", later)?, Some(0));
        let audit = the_audit(dir.path());
        let left_over = audit
            .lines()
            .find(|line| line.contains(&third.label()))
            .ok_or("no entry for the third session's count")?;
        assert!(
            left_over.contains("grant_refused") && left_over.contains("suppressed=1"),
            "a left-over count is of the kind of the entries it stands for: {left_over}"
        );
        Ok(())
    }

    #[test]
    fn a_gateway_that_names_a_new_session_at_every_request_cannot_flood_the_audit(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let step_up = StepUp::open(dir.path().join("no hash"), dir.path());
        let start = Instant::now();
        let later = start + REFUSALS_AUDITED_EVERY + Duration::from_secs(1);
        let sessions = 20_usize;
        let each = 3_usize;
        for nth in 0..sessions {
            let who = Who::Session(SessionHash::of_session_id(&format!("s{nth}")));
            for _ in 0..each {
                step_up.refused(
                    AuditKind::StepUpRefused,
                    "purpose=apply plan=p",
                    &who,
                    "plan",
                );
            }
        }
        let audit = the_audit(dir.path());
        let written = audit
            .lines()
            .filter(|line| line.contains("reason=plan"))
            .count();
        assert_eq!(written, AUDITED_APART_MAX + 1, "{audit}");
        assert_eq!(
            audit.matches("session=*").count(),
            1,
            "every session past the first {AUDITED_APART_MAX} is counted as one: {audit}"
        );
        assert!(
            audit.contains("purpose=apply plan=* session=* reason=plan"),
            "the entry for many sessions names no one plan: {audit}"
        );

        assert_eq!(seen(&step_up, &Who::Peer(7), "forbidden", later)?, Some(0));
        let audit = the_audit(dir.path());
        let suppressed: u64 = audit
            .lines()
            .filter_map(|line| line.split("suppressed=").nth(1))
            .filter_map(|count| count.split(|c: char| !c.is_ascii_digit()).next())
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .sum();
        let refused = u64::try_from(sessions * each)?;
        let written = u64::try_from(written)?;
        assert_eq!(
            suppressed,
            refused - written,
            "the counts written add up to every refusal not written: {audit}"
        );
        Ok(())
    }

    #[test]
    fn a_peer_with_a_count_of_its_own_keeps_it_for_another_kind_past_the_bound(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let step_up = StepUp::open(dir.path().join("no hash"), dir.path());
        for uid in 0..u32::try_from(AUDITED_APART_MAX)? {
            step_up.refused(
                AuditKind::StepUpRefused,
                "purpose=apply plan=p",
                &Who::Peer(uid),
                "forbidden",
            );
        }
        step_up.refused(
            AuditKind::GrantRefused,
            "act=apply plan=p",
            &Who::Peer(0),
            "forbidden",
        );
        let audit = the_audit(dir.path());
        assert!(!audit.contains("session=*"), "{audit}");
        assert!(
            audit
                .lines()
                .any(|line| line.contains("grant_refused") && line.contains("peer_uid=0 ")),
            "{audit}"
        );
        Ok(())
    }

    #[test]
    fn refusals_of_two_kinds_for_one_reason_are_counted_apart(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let step_up = StepUp::open(dir.path().join("no hash"), dir.path());
        let peer = Who::Peer(99);
        step_up.refused(
            AuditKind::StepUpRefused,
            "purpose=apply plan=p",
            &peer,
            "forbidden",
        );
        step_up.refused(
            AuditKind::GrantRefused,
            "act=apply plan=p",
            &peer,
            "forbidden",
        );
        let audit = the_audit(dir.path());
        assert!(audit.contains("step_up_refused"), "{audit}");
        assert!(audit.contains("grant_refused"), "{audit}");
        Ok(())
    }

    #[test]
    fn a_peer_refused_before_its_bearer_is_counted_by_its_uid(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let step_up = StepUp::open(dir.path().join("no hash"), dir.path());
        step_up.refused(
            AuditKind::GrantRefused,
            "act=apply plan=p",
            &Who::Peer(1234),
            "forbidden",
        );
        let audit = the_audit(dir.path());
        assert!(audit.contains("peer_uid=1234 reason=forbidden"), "{audit}");
        assert!(!audit.contains("session="), "{audit}");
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

    #[test]
    fn the_audit_is_bounded_at_the_ruled_eight_apart_a_minute() {
        assert_eq!(AUDITED_APART_MAX, 8);
        assert_eq!(REFUSALS_AUDITED_EVERY, Duration::from_secs(60));
    }

    #[test]
    fn a_place_that_frees_up_while_many_are_counted_together_goes_to_the_next_session(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let step_up = StepUp::open(dir.path().join("no hash"), dir.path());
        let start = Instant::now();
        let half = start + REFUSALS_AUDITED_EVERY / 2;
        let later = start + REFUSALS_AUDITED_EVERY + Duration::from_secs(1);
        let session = |nth: usize| Who::Session(SessionHash::of_session_id(&format!("s{nth}")));
        assert_eq!(seen(&step_up, &session(0), "plan", start)?, Some(0));
        for nth in 1..AUDITED_APART_MAX {
            assert_eq!(seen(&step_up, &session(nth), "plan", half)?, Some(0));
        }
        assert_eq!(
            step_up.to_be_audited(
                &session(AUDITED_APART_MAX),
                "plan",
                AuditKind::StepUpRefused,
                "purpose=apply plan=p",
                half,
            ),
            Some((Who::Anyone, 0))
        );
        assert_eq!(
            seen(&step_up, &session(AUDITED_APART_MAX + 1), "plan", later)?,
            Some(0),
            "the first session's place is free, and many counted together hold none"
        );
        Ok(())
    }
}
