use kxprov_api::{Scope, SessionHash, TokenId};

use crate::scope::ScopeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpTokenIdentity {
    pub token_id: TokenId,
    pub agent_name: String,
    pub scopes: ScopeSet,
    /// Presented MCP bearer (gateway forwards this to the daemon).
    pub bearer: String,
}

/// A signed-in web session, known by the hash of its id and never by the id
/// ([`SessionHash`]). The id is what the session cookie carries, so it stays in the web
/// layer: this identity is what the backend, the rate limits and the logs are given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSessionIdentity {
    session_hash: SessionHash,
}

impl WebSessionIdentity {
    /// The identity of the session whose id is `session_id`. The id is not kept.
    pub fn of_session_id(session_id: &str) -> Self {
        Self {
            session_hash: SessionHash::of_session_id(session_id),
        }
    }

    pub fn session_hash(&self) -> &SessionHash {
        &self.session_hash
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerIdentity {
    Web(WebSessionIdentity),
    Mcp(McpTokenIdentity),
}

impl CallerIdentity {
    pub fn rate_limit_key(&self) -> String {
        match self {
            Self::Web(w) => format!("web-session:{}", w.session_hash().shown()),
            Self::Mcp(t) => format!("mcp-token:{}", t.token_id.0),
        }
    }

    pub fn scopes(&self) -> ScopeSet {
        match self {
            Self::Web(_) => ScopeSet::empty()
                .with(Scope::Read)
                .with(Scope::Plan)
                .with(Scope::CallLog),
            Self::Mcp(t) => t.scopes.clone(),
        }
    }

    pub fn token_id(&self) -> Option<&TokenId> {
        match self {
            Self::Mcp(t) => Some(&t.token_id),
            Self::Web(_) => None,
        }
    }

    /// Stable token id for plan requester / approver-differ checks (web sessions included).
    pub fn plan_requester_token(&self) -> TokenId {
        match self {
            Self::Mcp(t) => t.token_id.clone(),
            Self::Web(w) => TokenId(format!("web-session:{}", w.session_hash().shown())),
        }
    }
}
