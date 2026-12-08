use serde::{Deserialize, Serialize};

/// Profile banner (SIM / TEST / PROD).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    #[default]
    Sim,
    Test,
    Prod,
}
use std::fmt;
use std::str::FromStr;

/// A plan id is this many hexadecimal digits.
pub const PLAN_ID_HEX_DIGITS: usize = 32;

/// Whether `text` is exactly `digits` hexadecimal digits, in lower case. The ids here
/// that are written as hex are all checked by this, each with its own length.
fn is_lower_hex_of(digits: usize, text: &str) -> bool {
    text.len() == digits
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `text` is a plan id as the daemon writes one: [`PLAN_ID_HEX_DIGITS`]
/// hexadecimal digits, in lower case. [`PlanId`] is the one way to ask this from
/// outside: a string is a plan id if it parses as one.
fn is_plan_id(text: &str) -> bool {
    is_lower_hex_of(PLAN_ID_HEX_DIGITS, text)
}

/// A plan's id: 128 random bits as [`PLAN_ID_HEX_DIGITS`] hexadecimal digits in lower
/// case.
///
/// It is only ever made from such a string, also where it is read off the wire or out
/// of a file, so whatever holds a `PlanId` may use it as a file name.
/// A string that is anything else does not parse, and [`NotAPlanId`] says so.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PlanId(String);

/// A string that is not a plan id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAPlanId;

impl fmt::Display for NotAPlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a plan id is {PLAN_ID_HEX_DIGITS} hex digits in lower case"
        )
    }
}

impl std::error::Error for NotAPlanId {}

impl PlanId {
    pub fn new_random() -> Result<Self, getrandom::Error> {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b)?;
        Ok(Self::from_bytes(b))
    }

    /// The id that is these 128 bits.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(hex::encode(bytes))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PlanId {
    type Err = NotAPlanId;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if is_plan_id(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(NotAPlanId)
        }
    }
}

impl TryFrom<String> for PlanId {
    type Error = NotAPlanId;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if is_plan_id(&text) {
            Ok(Self(text))
        } else {
            Err(NotAPlanId)
        }
    }
}

impl From<PlanId> for String {
    fn from(id: PlanId) -> Self {
        id.0
    }
}

impl fmt::Display for PlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// SHA-256 over canonical plan bytes (hex).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DiffHash(pub String);

impl DiffHash {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DiffHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Opaque token identifier (never the secret bearer token).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TokenId(pub String);

impl TokenId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for TokenId {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() || s.len() > 64 {
            return Err("invalid token id");
        }
        Ok(Self(s.to_string()))
    }
}

/// A session hash is this many hex digits: a whole sha256.
pub const SESSION_HASH_HEX_DIGITS: usize = 64;

/// How many of its hex digits a log, an audit tag or a rate-limit key shows.
pub const SESSION_HASH_SHOWN_HEX_DIGITS: usize = 16;

/// What is hashed before a session id, so that the hash of a session id is the hash of
/// nothing else that happens to be the same string.
const SESSION_HASH_DOMAIN: &[u8] = b"kx-provision web session id v1\0";

/// A signed-in web session, named by a hash of its id.
///
/// The session id is what the session cookie carries: whoever reads it can act as that
/// session while it lasts. So the id stays where the cookie is checked. What goes past
/// that is this hash, the sha256 of a fixed domain string and the id, which says which
/// session it was and cannot be used as one.
///
/// The whole hash ([`Self::as_str`], and what is sent on the wire) is what something is
/// bound to a session by. A log, an audit tag or a rate-limit key shows its start
/// ([`Self::shown`]). A value of this type is always [`SESSION_HASH_HEX_DIGITS`] hex
/// digits in lower case: it is made from a session id here, or parsed, and a string
/// that is anything else does not parse.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionHash(String);

/// A string that is not a session hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotASessionHash;

impl fmt::Display for NotASessionHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a session hash is {SESSION_HASH_HEX_DIGITS} hex digits in lower case"
        )
    }
}

impl std::error::Error for NotASessionHash {}

impl SessionHash {
    /// The hash of the session whose id is `session_id`. The id is not kept.
    pub fn of_session_id(session_id: &str) -> Self {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(SESSION_HASH_DOMAIN);
        hasher.update(session_id.as_bytes());
        Self(hex::encode(hasher.finalize()))
    }

    /// The whole hash.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The first [`SESSION_HASH_SHOWN_HEX_DIGITS`] digits: enough to tell one session
    /// from another in a log.
    pub fn shown(&self) -> &str {
        self.0
            .get(..SESSION_HASH_SHOWN_HEX_DIGITS)
            .unwrap_or(&self.0)
    }
}

impl TryFrom<String> for SessionHash {
    type Error = NotASessionHash;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if is_lower_hex_of(SESSION_HASH_HEX_DIGITS, &text) {
            Ok(Self(text))
        } else {
            Err(NotASessionHash)
        }
    }
}

impl From<SessionHash> for String {
    fn from(hash: SessionHash) -> Self {
        hash.0
    }
}

/// Single-use approval for one exact plan under one profile (daemon-minted only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub profile: Profile,
    pub approver_token: TokenId,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub consumed: bool,
    /// Where the approval was given on the web: the session it came from and the id of
    /// the step-up grant it was given on. `approver_token` is then the gateway's token,
    /// which it was asked under. Absent for an approval given under an approver's
    /// token, and in every approval written before there were web approvals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_approver: Option<WebApprover>,
}

/// The web session an approval came from, and the id of the grant it was given on. The
/// id names the grant and is no part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebApprover {
    pub session: SessionHash,
    pub grant_id: String,
}

impl Approval {
    pub fn active(&self, now_ms: u64, profile: Profile) -> bool {
        !self.consumed && now_ms < self.expires_at_ms && self.profile == profile
    }

    pub fn matches(&self, plan_id: &PlanId, diff_hash: &DiffHash, profile: Profile) -> bool {
        self.plan_id == *plan_id && self.diff_hash == *diff_hash && self.profile == profile
    }
}
