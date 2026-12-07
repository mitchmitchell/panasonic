//! Canonical on-disk token schema (`tokens.json`). **PR #4 owns this crate**; PR #5 must match.

use crate::{Scope, TokenId};
use serde::{Deserialize, Serialize};

/// Per-token queue depth cap (queued + running jobs).
pub const TOKEN_QUEUE_DEPTH_MAX: u32 = 4;
/// Per-token job starts per rolling minute.
pub const TOKEN_JOBS_PER_MINUTE: u32 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokensFile {
    /// Exactly one token with [`Scope::Approve`] must use this id (Chief of Staff channel).
    pub approver_token_id: TokenId,
    /// The token the web gateway presents, where the operator has named it. It is the
    /// one bearer a step-up may be asked under. Absent in a file written before the key
    /// existed, and left out when absent, so an older daemon reads either file.
    ///
    /// The token it names must hold neither [`Scope::Write`] nor [`Scope::Approve`] and
    /// must not be the approver ([`validate_tokens_file`]). It may be revoked or not in
    /// the file at all: revoking a token must always be a valid thing to do, and such a
    /// name is then taken as no name ([`TokensFile::gateway_token`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_token_id: Option<TokenId>,
    pub tokens: Vec<TokenEntry>,
}

/// What a tokens file says of the gateway's token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayToken {
    /// The file names a token that is in it and is not revoked.
    Named(TokenId),
    /// The file has no `gateway_token_id`.
    NotNamed,
    /// The file names a token that is revoked.
    Revoked(TokenId),
    /// The file names a token that is not in it.
    Gone(TokenId),
}

impl GatewayToken {
    /// The gateway's token, where there is one that can be used.
    #[must_use]
    pub fn usable(&self) -> Option<&TokenId> {
        match self {
            Self::Named(id) => Some(id),
            Self::NotNamed | Self::Revoked(_) | Self::Gone(_) => None,
        }
    }
}

/// What `gateway_token_id` and `tokens` say of the gateway's token.
pub fn gateway_token_of(gateway_token_id: Option<&TokenId>, tokens: &[TokenEntry]) -> GatewayToken {
    let Some(id) = gateway_token_id else {
        return GatewayToken::NotNamed;
    };
    match tokens.iter().find(|entry| entry.id == *id) {
        Some(entry) if entry.revoked => GatewayToken::Revoked(id.clone()),
        Some(_) => GatewayToken::Named(id.clone()),
        None => GatewayToken::Gone(id.clone()),
    }
}

impl TokensFile {
    /// What this file says of the gateway's token.
    #[must_use]
    pub fn gateway_token(&self) -> GatewayToken {
        gateway_token_of(self.gateway_token_id.as_ref(), &self.tokens)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenEntry {
    pub id: TokenId,
    /// SHA-256 hex of the bearer secret (see [`hash_bearer_secret`]).
    pub secret_hash: String,
    pub scopes: Vec<Scope>,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenValidationError {
    ApproverMustNotHoldPlanOrWrite,
    ReservedTokenId,
    /// `gateway_token_id` names the approver.
    GatewayIsTheApprover,
    /// `gateway_token_id` names a token that holds `write` or `approve` and is not
    /// revoked.
    GatewayMustNotHoldWriteOrApprove,
}

/// Ids reserved for Unix-socket synthetic principals (must not appear in `tokens.json`).
pub fn token_id_is_reserved(id: &str) -> bool {
    id == "root" || id == "local" || id.starts_with("local:")
}

/// Validate token layout rules shared by the daemon (load) and CLI (mint/rotate).
///
/// Of `gateway_token_id`: it is not a reserved id, it is not the approver, and the token
/// it names holds neither `write` nor `approve`. A name whose token is revoked, or is not
/// in the file, is valid whatever that token holds, so that revoking a token never makes
/// the file one the daemon refuses to reload.
pub fn validate_tokens_file(file: &TokensFile) -> Result<(), TokenValidationError> {
    if token_id_is_reserved(file.approver_token_id.as_str()) {
        return Err(TokenValidationError::ReservedTokenId);
    }
    for entry in &file.tokens {
        if token_id_is_reserved(entry.id.as_str()) {
            return Err(TokenValidationError::ReservedTokenId);
        }
    }
    if let Some(entry) = file.tokens.iter().find(|t| t.id == file.approver_token_id) {
        if entry
            .scopes
            .iter()
            .any(|s| *s == Scope::Plan || *s == Scope::Write)
        {
            return Err(TokenValidationError::ApproverMustNotHoldPlanOrWrite);
        }
    }
    if let Some(gateway) = &file.gateway_token_id {
        if token_id_is_reserved(gateway.as_str()) {
            return Err(TokenValidationError::ReservedTokenId);
        }
        if *gateway == file.approver_token_id {
            return Err(TokenValidationError::GatewayIsTheApprover);
        }
        let holds_more = file.tokens.iter().any(|entry| {
            entry.id == *gateway
                && !entry.revoked
                && entry
                    .scopes
                    .iter()
                    .any(|s| *s == Scope::Write || *s == Scope::Approve)
        });
        if holds_more {
            return Err(TokenValidationError::GatewayMustNotHoldWriteOrApprove);
        }
    }
    Ok(())
}

/// Hash a presented bearer secret for lookup (daemon never stores plaintext).
pub fn hash_bearer_secret(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(secret.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Scope, TokenId};

    #[test]
    fn reserved_token_id_rejected() {
        let file = TokensFile {
            approver_token_id: TokenId("approver".into()),
            gateway_token_id: None,
            tokens: vec![TokenEntry {
                id: TokenId("root".into()),
                secret_hash: "00".repeat(32),
                scopes: vec![Scope::Read],
                expires_at_ms: 1,
                revoked: false,
            }],
        };
        assert_eq!(
            validate_tokens_file(&file),
            Err(TokenValidationError::ReservedTokenId)
        );
    }

    #[test]
    fn approver_must_not_hold_plan_or_write() {
        let file = TokensFile {
            approver_token_id: TokenId("a".into()),
            gateway_token_id: None,
            tokens: vec![TokenEntry {
                id: TokenId("a".into()),
                secret_hash: "00".repeat(32),
                scopes: vec![Scope::Approve, Scope::Write],
                expires_at_ms: 1,
                revoked: false,
            }],
        };
        assert_eq!(
            validate_tokens_file(&file),
            Err(TokenValidationError::ApproverMustNotHoldPlanOrWrite)
        );
    }

    fn entry(id: &str, scopes: Vec<Scope>) -> TokenEntry {
        TokenEntry {
            id: TokenId(id.into()),
            secret_hash: "00".repeat(32),
            scopes,
            expires_at_ms: 1,
            revoked: false,
        }
    }

    #[test]
    fn call_log_alone_and_approver_with_call_log_are_valid() {
        let file = TokensFile {
            approver_token_id: TokenId("approver".into()),
            gateway_token_id: None,
            tokens: vec![
                entry("calls", vec![Scope::CallLog]),
                entry("approver", vec![Scope::Approve, Scope::CallLog]),
                entry("bots", vec![Scope::Read, Scope::CallLog]),
                entry("gateway", vec![Scope::Read, Scope::Plan, Scope::CallLog]),
            ],
        };
        assert_eq!(validate_tokens_file(&file), Ok(()));
    }

    #[test]
    fn call_log_does_not_let_the_approver_plan() {
        let file = TokensFile {
            approver_token_id: TokenId("approver".into()),
            gateway_token_id: None,
            tokens: vec![entry(
                "approver",
                vec![Scope::Approve, Scope::CallLog, Scope::Plan],
            )],
        };
        assert_eq!(
            validate_tokens_file(&file),
            Err(TokenValidationError::ApproverMustNotHoldPlanOrWrite)
        );
    }

    fn naming(gateway: Option<&str>, tokens: Vec<TokenEntry>) -> TokensFile {
        TokensFile {
            approver_token_id: TokenId("approver".into()),
            gateway_token_id: gateway.map(|id| TokenId(id.into())),
            tokens,
        }
    }

    fn revoked(mut entry: TokenEntry) -> TokenEntry {
        entry.revoked = true;
        entry
    }

    fn a_gateway() -> TokenEntry {
        entry("gateway", vec![Scope::Read, Scope::Plan, Scope::CallLog])
    }

    fn an_approver() -> TokenEntry {
        entry("approver", vec![Scope::Approve])
    }

    #[test]
    fn a_file_without_the_gateway_key_reads_and_a_file_that_names_none_writes_no_key(
    ) -> Result<(), serde_json::Error> {
        let as_before = r#"{"approver_token_id":"approver","tokens":[]}"#;
        let read: TokensFile = serde_json::from_str(as_before)?;
        assert_eq!(read.gateway_token_id, None);
        assert_eq!(serde_json::to_string(&read)?, as_before);

        let named = r#"{"approver_token_id":"approver","gateway_token_id":"gateway","tokens":[]}"#;
        let read: TokensFile = serde_json::from_str(named)?;
        assert_eq!(read.gateway_token_id, Some(TokenId("gateway".into())));
        assert_eq!(serde_json::to_string(&read)?, named);
        Ok(())
    }

    #[test]
    fn the_gateway_token_may_read_plan_and_see_the_call_log() {
        let file = naming(Some("gateway"), vec![an_approver(), a_gateway()]);
        assert_eq!(validate_tokens_file(&file), Ok(()));
        assert_eq!(
            file.gateway_token(),
            GatewayToken::Named(TokenId("gateway".into()))
        );
        assert_eq!(
            file.gateway_token().usable(),
            Some(&TokenId("gateway".into()))
        );
    }

    #[test]
    fn the_gateway_token_is_not_the_approver_and_not_a_reserved_id() {
        let approver = naming(Some("approver"), vec![an_approver(), a_gateway()]);
        assert_eq!(
            validate_tokens_file(&approver),
            Err(TokenValidationError::GatewayIsTheApprover)
        );
        for reserved in ["root", "local", "local:1000"] {
            let file = naming(Some(reserved), vec![an_approver(), a_gateway()]);
            assert_eq!(
                validate_tokens_file(&file),
                Err(TokenValidationError::ReservedTokenId),
                "{reserved}"
            );
        }
    }

    #[test]
    fn the_gateway_token_holds_neither_write_nor_approve() {
        for more in [Scope::Write, Scope::Approve] {
            let holding = entry("gateway", vec![Scope::Read, Scope::Plan, more]);
            let file = naming(Some("gateway"), vec![an_approver(), holding.clone()]);
            assert_eq!(
                validate_tokens_file(&file),
                Err(TokenValidationError::GatewayMustNotHoldWriteOrApprove),
                "{more:?}"
            );

            let not_named = naming(None, vec![an_approver(), holding.clone()]);
            assert_eq!(validate_tokens_file(&not_named), Ok(()), "{more:?}");
            let another = naming(Some("bots"), vec![an_approver(), holding]);
            assert_eq!(validate_tokens_file(&another), Ok(()), "{more:?}");
        }
    }

    #[test]
    fn a_gateway_token_that_is_revoked_or_gone_leaves_the_file_valid_and_cannot_be_used() {
        let holding_write = entry("gateway", vec![Scope::Read, Scope::Write]);
        for (tokens, stands) in [
            (
                vec![an_approver(), revoked(a_gateway())],
                GatewayToken::Revoked(TokenId("gateway".into())),
            ),
            (
                vec![an_approver(), revoked(holding_write)],
                GatewayToken::Revoked(TokenId("gateway".into())),
            ),
            (
                vec![an_approver()],
                GatewayToken::Gone(TokenId("gateway".into())),
            ),
        ] {
            let file = naming(Some("gateway"), tokens);
            assert_eq!(validate_tokens_file(&file), Ok(()), "{stands:?}");
            assert_eq!(file.gateway_token(), stands);
            assert_eq!(file.gateway_token().usable(), None, "{stands:?}");
        }
        let not_named = naming(None, vec![an_approver(), a_gateway()]);
        assert_eq!(not_named.gateway_token(), GatewayToken::NotNamed);
        assert_eq!(not_named.gateway_token().usable(), None);
    }
}
