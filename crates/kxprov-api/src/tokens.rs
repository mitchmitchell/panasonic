//! Canonical on-disk token schema (`tokens.json`). **PR #4 owns this crate**; PR #5 must match.

use crate::{Scope, TokenId};
use serde::{Deserialize, Deserializer, Serialize};

/// Per-token queue depth cap (queued + running jobs).
pub const TOKEN_QUEUE_DEPTH_MAX: u32 = 4;
/// Per-token job starts per rolling minute.
pub const TOKEN_JOBS_PER_MINUTE: u32 = 60;

/// A file written before #224 also names `approver_token_id`, and its tokens may hold
/// `approve`. Nothing approves a plan any more: the key is read and ignored, and is not
/// written back ([`scopes_read`] drops the scope), so such a file keeps loading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokensFile {
    /// The token the web gateway presents, where the operator has named it. It is the
    /// one bearer a step-up may be asked under. Absent in a file written before the key
    /// existed, and left out when absent, so an older daemon reads either file.
    ///
    /// The token it names must not hold [`Scope::Write`] ([`validate_tokens_file`]).
    /// It may be revoked or not in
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
    #[serde(deserialize_with = "scopes_read")]
    pub scopes: Vec<Scope>,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub revoked: bool,
}

/// A token's scopes as a file holds them. `approve` let a token approve a plan, which
/// nothing needs since #224: it is read and dropped, so a file that still gives it
/// loads. Any other word that is not a scope is refused, as before.
fn scopes_read<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Scope>, D::Error> {
    use serde::de::IntoDeserializer;
    let words = Vec::<String>::deserialize(deserializer)?;
    words
        .iter()
        .filter(|word| word.as_str() != "approve")
        .map(|word| Scope::deserialize(word.as_str().into_deserializer()))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenValidationError {
    ReservedTokenId,
    /// `gateway_token_id` names a token that holds `write` and is not revoked.
    GatewayMustNotHoldWrite,
}

/// Ids reserved for Unix-socket synthetic principals (must not appear in `tokens.json`).
pub fn token_id_is_reserved(id: &str) -> bool {
    id == "root" || id == "local" || id.starts_with("local:")
}

/// Validate token layout rules shared by the daemon (load) and CLI (mint/rotate).
///
/// Of `gateway_token_id`: it is not a reserved id, and the token it names does not hold
/// `write`. A name whose token is revoked, or is not
/// in the file, is valid whatever that token holds, so that revoking a token never makes
/// the file one the daemon refuses to reload.
pub fn validate_tokens_file(file: &TokensFile) -> Result<(), TokenValidationError> {
    for entry in &file.tokens {
        if token_id_is_reserved(entry.id.as_str()) {
            return Err(TokenValidationError::ReservedTokenId);
        }
    }
    if let Some(gateway) = &file.gateway_token_id {
        if token_id_is_reserved(gateway.as_str()) {
            return Err(TokenValidationError::ReservedTokenId);
        }
        let holds_more = file.tokens.iter().any(|entry| {
            entry.id == *gateway && !entry.revoked && entry.scopes.contains(&Scope::Write)
        });
        if holds_more {
            return Err(TokenValidationError::GatewayMustNotHoldWrite);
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

    fn entry(id: &str, scopes: Vec<Scope>) -> TokenEntry {
        TokenEntry {
            id: TokenId(id.into()),
            secret_hash: "00".repeat(32),
            scopes,
            expires_at_ms: 1,
            revoked: false,
        }
    }

    fn naming(gateway: Option<&str>, tokens: Vec<TokenEntry>) -> TokensFile {
        TokensFile {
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

    #[test]
    fn reserved_token_id_rejected() {
        let file = naming(None, vec![entry("root", vec![Scope::Read])]);
        assert_eq!(
            validate_tokens_file(&file),
            Err(TokenValidationError::ReservedTokenId)
        );
    }

    /// A file from before #224 names an approver and gives `approve`: it loads, the
    /// scope is dropped, and neither is written back.
    #[test]
    fn a_file_that_still_names_an_approver_and_gives_approve_loads_without_them(
    ) -> Result<(), serde_json::Error> {
        let older = r#"{"approver_token_id":"approver","tokens":[
            {"id":"approver","secret_hash":"00","scopes":["approve","call_log"],"expires_at_ms":1},
            {"id":"bots","secret_hash":"11","scopes":["read","approve","write"],"expires_at_ms":2}
        ]}"#;
        let read: TokensFile = serde_json::from_str(older)?;
        assert_eq!(read.tokens[0].scopes, vec![Scope::CallLog]);
        assert_eq!(read.tokens[1].scopes, vec![Scope::Read, Scope::Write]);
        assert_eq!(validate_tokens_file(&read), Ok(()));
        let written = serde_json::to_string(&read)?;
        assert!(!written.contains(r#""approve""#), "{written}");
        assert!(!written.contains("approver_token_id"), "{written}");
        assert_eq!(serde_json::from_str::<TokensFile>(&written)?, read);
        Ok(())
    }

    /// The refusal names the word and the line it is on, so that in a long file the
    /// token it belongs to can be found.
    #[test]
    fn a_scope_that_was_never_one_is_still_refused_by_its_word_and_line() {
        let unknown = concat!(
            r#"{"tokens":["#,
            "\n",
            r#"{"id":"a","secret_hash":"00","scopes":["read"],"expires_at_ms":1},"#,
            "\n",
            r#"{"id":"b","secret_hash":"00","scopes":["admin"],"expires_at_ms":1}"#,
            "\n]}"
        );
        let refused = match serde_json::from_str::<TokensFile>(unknown) {
            Err(refused) => refused,
            Ok(read) => panic!("read: {read:?}"),
        };
        let said = refused.to_string();
        assert!(said.contains("admin"), "{said}");
        assert_eq!(refused.line(), 3, "{said}");
    }

    #[test]
    fn a_file_without_the_gateway_key_reads_and_a_file_that_names_none_writes_no_key(
    ) -> Result<(), serde_json::Error> {
        let as_before = r#"{"tokens":[]}"#;
        let read: TokensFile = serde_json::from_str(as_before)?;
        assert_eq!(read.gateway_token_id, None);
        assert_eq!(serde_json::to_string(&read)?, as_before);

        let named = r#"{"gateway_token_id":"gateway","tokens":[]}"#;
        let read: TokensFile = serde_json::from_str(named)?;
        assert_eq!(read.gateway_token_id, Some(TokenId("gateway".into())));
        assert_eq!(serde_json::to_string(&read)?, named);
        Ok(())
    }

    #[test]
    fn the_gateway_token_may_read_plan_and_see_the_call_log() {
        let file = naming(Some("gateway"), vec![a_gateway()]);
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
    fn the_gateway_token_is_not_a_reserved_id() {
        for reserved in ["root", "local", "local:1000"] {
            let file = naming(Some(reserved), vec![a_gateway()]);
            assert_eq!(
                validate_tokens_file(&file),
                Err(TokenValidationError::ReservedTokenId),
                "{reserved}"
            );
        }
    }

    #[test]
    fn the_gateway_token_does_not_hold_write() {
        let holding = entry("gateway", vec![Scope::Read, Scope::Plan, Scope::Write]);
        let file = naming(Some("gateway"), vec![holding.clone()]);
        assert_eq!(
            validate_tokens_file(&file),
            Err(TokenValidationError::GatewayMustNotHoldWrite)
        );
        let not_named = naming(None, vec![holding.clone()]);
        assert_eq!(validate_tokens_file(&not_named), Ok(()));
        let another = naming(Some("bots"), vec![holding]);
        assert_eq!(validate_tokens_file(&another), Ok(()));
    }

    #[test]
    fn a_gateway_token_that_is_revoked_or_gone_leaves_the_file_valid_and_cannot_be_used() {
        let holding_write = entry("gateway", vec![Scope::Read, Scope::Write]);
        for (tokens, stands) in [
            (
                vec![revoked(a_gateway())],
                GatewayToken::Revoked(TokenId("gateway".into())),
            ),
            (
                vec![revoked(holding_write)],
                GatewayToken::Revoked(TokenId("gateway".into())),
            ),
            (vec![], GatewayToken::Gone(TokenId("gateway".into()))),
        ] {
            let file = naming(Some("gateway"), tokens);
            assert_eq!(validate_tokens_file(&file), Ok(()), "{stands:?}");
            assert_eq!(file.gateway_token(), stands);
            assert_eq!(file.gateway_token().usable(), None, "{stands:?}");
        }
        let not_named = naming(None, vec![a_gateway()]);
        assert_eq!(not_named.gateway_token(), GatewayToken::NotNamed);
        assert_eq!(not_named.gateway_token().usable(), None);
    }
}
