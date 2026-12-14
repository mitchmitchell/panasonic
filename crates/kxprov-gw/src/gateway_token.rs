use std::path::{Path, PathBuf};

use kxprov_api::{ApiClient, RequestAuth, RequestBody, ResponseResult, Scope};
use thiserror::Error;

use crate::secret_file::read_secret_file;

#[derive(Debug, Error)]
pub enum GatewayTokenError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("api: {0}")]
    Api(#[from] kxprov_api::ApiError),
    #[error("gateway bearer: {0}")]
    Invalid(String),
}

/// Gateway daemon bearer (read + plan only), validated via daemon [`Whoami`](kxprov_api::RequestBody::Whoami).
#[derive(Clone)]
pub struct GatewayDaemonToken {
    bearer: String,
}

impl GatewayDaemonToken {
    pub async fn load(bearer_path: &Path, daemon_socket: &Path) -> Result<Self, GatewayTokenError> {
        let bearer = read_secret_file(bearer_path, "gateway daemon bearer")
            .map_err(|e| GatewayTokenError::Invalid(e.to_string()))?
            .trim()
            .to_string();
        if bearer.is_empty() {
            return Err(GatewayTokenError::Invalid("empty gateway bearer".into()));
        }
        let whoami = Self::whoami(daemon_socket, &bearer).await?;
        validate_gateway_scopes(&whoami)?;
        Ok(Self { bearer })
    }

    async fn whoami(
        socket: &Path,
        bearer: &str,
    ) -> Result<kxprov_api::WhoamiResult, GatewayTokenError> {
        let mut client = ApiClient::connect(socket).await?;
        let result = client
            .call_auth(
                RequestBody::Whoami,
                Some(RequestAuth {
                    bearer: bearer.to_string(),
                }),
            )
            .await?;
        match result {
            ResponseResult::Whoami(w) => Ok(w),
            _ => Err(GatewayTokenError::Invalid(
                "unexpected whoami response".into(),
            )),
        }
    }

    pub fn bearer(&self) -> &str {
        &self.bearer
    }
}

fn validate_gateway_scopes(whoami: &kxprov_api::WhoamiResult) -> Result<(), GatewayTokenError> {
    if whoami.scopes.contains(&Scope::Write) {
        return Err(GatewayTokenError::Invalid(
            "gateway service token must not include write scope".into(),
        ));
    }
    if !whoami.scopes.contains(&Scope::Read) || !whoami.scopes.contains(&Scope::Plan) {
        return Err(GatewayTokenError::Invalid(
            "gateway service token must include read and plan scopes".into(),
        ));
    }
    if !whoami.scopes.contains(&Scope::CallLog) {
        tracing::warn!(
            "gateway service token has no call_log scope; the /calls page will be refused until tokens.json grants it"
        );
    }
    Ok(())
}

pub fn default_paths() -> (PathBuf, PathBuf) {
    (
        PathBuf::from(kxprov_api::TOKENS_JSON),
        PathBuf::from("/etc/kx-provision/secrets/gateway-daemon.bearer"),
    )
}

#[cfg(test)]
mod tests {
    use super::validate_gateway_scopes;
    use kxprov_api::{Scope, TokenId, WhoamiResult};

    fn holding(scopes: &[Scope]) -> WhoamiResult {
        WhoamiResult {
            token_id: TokenId("gateway".into()),
            scopes: scopes.to_vec(),
        }
    }

    #[test]
    fn the_gateway_s_token_reads_and_plans_and_may_see_the_call_log() {
        for scopes in [
            &[Scope::Read, Scope::Plan][..],
            &[Scope::Read, Scope::Plan, Scope::CallLog][..],
        ] {
            assert!(
                validate_gateway_scopes(&holding(scopes)).is_ok(),
                "{scopes:?}"
            );
        }
    }

    /// A gateway whose own token may write would write on anything it is asked to, with no
    /// step-up: it refuses to start on one, whatever else the token holds.
    #[test]
    fn the_gateway_refuses_a_token_that_may_write() {
        for scopes in [
            &[Scope::Read, Scope::Plan, Scope::Write][..],
            &[Scope::Read, Scope::Plan, Scope::CallLog, Scope::Write][..],
            &[Scope::Write][..],
        ] {
            let refused = validate_gateway_scopes(&holding(scopes));
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains("must not include write")),
                "{scopes:?}: {refused:?}"
            );
        }
    }

    #[test]
    fn the_gateway_refuses_a_token_that_cannot_read_and_plan() {
        for scopes in [&[Scope::Read][..], &[Scope::Plan][..], &[][..]] {
            assert!(
                validate_gateway_scopes(&holding(scopes)).is_err(),
                "{scopes:?}"
            );
        }
    }
}
