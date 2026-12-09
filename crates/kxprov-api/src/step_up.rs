//! The step-up: what the gateway sends to have one act of a web session allowed, and
//! what it gets.
//!
//! A web session that is signed in may plan a change. To approve a plan, or to apply
//! one, the password of the web login is checked again, by the daemon, for that one
//! act on that one plan. A right password gets a grant: a secret that is good for a
//! short time and for one use. The request for the act then carries the grant.
//!
//! A password and a grant are secrets, and a request is a thing that gets logged. The
//! types that hold them here print nothing of them.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{DiffHash, PlanId, Profile, SessionHash};

/// The error code of a step-up, or of a request that carries a grant, at a daemon
/// where web apply is off. `status` says why, under `web_apply`. No password was
/// checked and none was counted as wrong.
pub const STEP_UP_UNAVAILABLE: &str = "step_up_unavailable";

/// The error code of a step-up whose password is not the web login's.
pub const WRONG_PASSWORD: &str = "wrong_password";

/// The error code of a step-up that is refused for now because of the wrong passwords
/// before it. The error says how long to wait, in `retry_after_secs`, and nothing of
/// which limit made it. No password was checked.
pub const RATE_LIMITED: &str = "rate_limited";

/// The error code of a step-up that came while the daemon was checking as many
/// passwords as it holds at once. No password was checked and none was counted as
/// wrong; the same request may be sent again.
pub const BUSY: &str = "busy";

/// The error code of a request whose grant is not one the daemon holds for exactly
/// that act: one it never gave, one that was used or whose time is over, or one given
/// for another act, plan or session.
pub const GRANT_INVALID: &str = "grant_invalid";

/// The refusal of a web approval whose typed digits are not the first 8 of the plan's
/// hash. The grant is not spent, and may be used again with the right digits.
pub const TYPED_PREFIX: &str = "typed_prefix";

/// How many hex digits of the plan's hash the admin types to approve it on the web.
/// The page, the daemon and the mock all check against this one length.
pub const TYPED_PREFIX_HEX_DIGITS: usize = 8;

/// The act a grant is asked for. A grant is good for the one act it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepUpPurpose {
    /// Approving the plan, where its profile asks for an approval.
    Approve,
    /// Applying the plan.
    Apply,
}

/// The password a step-up sends to be checked. It prints as nothing.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StepUpPassword(String);

impl StepUpPassword {
    pub fn new(password: impl Into<String>) -> Self {
        Self(password.into())
    }

    /// The password itself, for the one place that checks it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for StepUpPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StepUpPassword(..)")
    }
}

/// A grant as it goes over the wire. It prints as nothing.
///
/// Whatever string is sent is taken here. Whether it is a grant is for the daemon's
/// store to say, and a string that is none is answered like any grant the daemon does
/// not hold.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GrantToken(String);

impl GrantToken {
    pub fn new(grant: impl Into<String>) -> Self {
        Self(grant.into())
    }

    /// The grant itself, for the one place that looks it up.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for GrantToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantToken(..)")
    }
}

/// What a step-up names: the act, the plan as the session saw it, and the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpParams {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub profile: Profile,
    pub purpose: StepUpPurpose,
    pub password: StepUpPassword,
    /// The whole hash of the web session that asks. The grant is bound to it.
    pub session: SessionHash,
}

/// The grant a step-up was given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpResult {
    pub grant: GrantToken,
    /// How long the grant is good for, counted from when it was given.
    pub expires_in_secs: u64,
}

/// A grant as the request for its act carries it.
///
/// The session is named here, in the request, because a grant is bound to the whole
/// hash of its session. The `audit` label of a request shows only the start of that
/// hash and is never what a request is allowed by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarriedGrant {
    pub token: GrantToken,
    /// The whole hash of the web session that presents the grant.
    pub session: SessionHash,
}

/// A grant as a web approval carries it: the grant, its session, and what the approver
/// typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarriedApprovalGrant {
    pub token: GrantToken,
    /// The whole hash of the web session that presents the grant.
    pub session: SessionHash,
    /// What the approver typed of the plan's diff hash: its first eight hex digits, in
    /// either case. The daemon compares it with the hash of the plan it holds, so that
    /// an approval from the web is of a diff somebody read.
    pub typed_diff_prefix: String,
}

/// What the root reset of the step-up came to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpResetResult {
    /// Whether the latch was set before this reset lifted it. The wrong passwords
    /// counted are forgotten either way.
    pub was_latched: bool,
}

/// Whether a web session can have a plan approved or applied through this daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WebApply {
    On,
    Off { reason: WebApplyOff },
}

/// Why web apply is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebApplyOff {
    /// The tokens file names no token as the gateway's, or names one that is revoked
    /// or gone.
    NoGatewayToken,
    /// There is no hash of the web login password that the daemon will check against.
    NoAdminHash,
    /// Too many wrong passwords set the latch, and root has not lifted it.
    StepUpLatched,
    /// The daemon cannot read its tokens file now, so it cannot say which token is
    /// the gateway's. This is not the file naming none.
    TokensUnavailable,
    /// A reason this build does not know, from a daemon that is newer.
    #[serde(other)]
    Unknown,
}
