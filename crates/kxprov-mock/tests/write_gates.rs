use kxprov_api::Profile;
use kxprov_mock::prod_profile_write_gates_active;

#[test]
fn no_profile_gates_a_write_on_the_switch_or_an_approval() {
    for profile in [Profile::Prod, Profile::Test, Profile::Sim] {
        assert!(!prod_profile_write_gates_active(profile), "{profile:?}");
    }
}

/// Web apply is on whenever the gateway's token is named, as on the daemon since #223,
/// with no web login password at all, and off for want of that token otherwise. A web
/// login password set or not changes neither.
#[tokio::test]
async fn web_apply_follows_the_gateway_s_token_and_not_the_web_password() -> TestResult {
    use kxprov_api::{Scope, TokenId, WebApply, WebApplyOff};
    use kxprov_mock::{CallerIdentity, DaemonBackend, McpTokenIdentity, MockDaemon, ScopeSet};

    let reader = CallerIdentity::Mcp(McpTokenIdentity {
        token_id: TokenId("reader".into()),
        agent_name: "reader".into(),
        scopes: ScopeSet::empty().with(Scope::Read),
        bearer: String::new(),
    });
    let daemon = MockDaemon::with_profile(Profile::Test);
    let off = WebApply::Off {
        reason: WebApplyOff::NoGatewayToken,
    };
    for password in [None, Some("a web password")] {
        daemon.test_set_web_password(password).await;
        daemon.test_set_gateway_named(true).await;
        assert_eq!(
            daemon.status(&reader).await?.web_apply,
            WebApply::On,
            "{password:?}"
        );
        daemon.test_set_gateway_named(false).await;
        assert_eq!(daemon.status(&reader).await?.web_apply, off, "{password:?}");
    }
    Ok(())
}

type TestResult = Result<(), Box<dyn std::error::Error>>;
