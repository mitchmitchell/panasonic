//! The gateway's client of the daemon's web apply calls, over a real `kxprovd`: what it
//! sends for an approval and an apply on a grant, and what it makes of the answers.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use kxprov_api::{
    ApiClient, FieldKindWire, PlanChangeParams, PlanChangeResult, Profile, RequestAuth,
    RequestBody, ResponseResult, StepUpPassword, StepUpPurpose, TokenId,
};
use kxprov_gw::daemon_client::DaemonClient;
use kxprov_mock::{BackendError, DaemonBackend, StepUpRequest, WebSessionIdentity};
use kxprovd::config::Config;
use kxprovd::test_util::{default_tokens_file, GATEWAY_SECRET};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const PASSWORD: &str = "the web login password";

fn write_the_hash(path: &Path) -> TestResult {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let cheap = argon2::Params::new(16, 1, 1, None).map_err(|e| e.to_string())?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, cheap);
    let salt = SaltString::encode_b64(b"a salt for tests").map_err(|e| e.to_string())?;
    let hash = argon
        .hash_password(PASSWORD.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();
    std::fs::write(path, hash)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn step_up_for(plan: &PlanChangeResult, purpose: StepUpPurpose) -> StepUpRequest {
    StepUpRequest {
        plan_id: plan.plan_id.clone(),
        diff_hash: plan.diff_hash.clone(),
        profile: Profile::Prod,
        purpose,
        password: StepUpPassword::new(PASSWORD),
    }
}

#[tokio::test]
async fn the_gateway_client_asks_for_an_approval_then_approves_then_applies_on_grants() -> TestResult
{
    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let mut config = Config::sim_test_gateway_caller(
        root.path().to_path_buf(),
        root.path().join("kxprovd.sock"),
        uid,
    );
    config.profile = Profile::Prod;
    config.data_dir = kxprov_api::resolve_profile_data_dir(root.path(), Profile::Prod);
    config.goliath_target = config.data_dir.join("goliath");
    config.gates.live_writes_approved = true;
    let mut tokens = default_tokens_file();
    tokens.gateway_token_id = Some(TokenId("gateway".into()));
    write_the_hash(&config.admin_password_hash_file)?;
    let sock = config.socket_path.clone();
    let _daemon = kxprovd::Daemon::try_for_tests_with_tokens(config, &tokens)?;
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(sock.exists(), "daemon socket at {}", sock.display());

    let mut api = ApiClient::connect(&sock).await?;
    let planned = api
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: FieldKindWire::CidName,
                    index: 2,
                    value: "STEPPED".into(),
                },
            },
            Some(RequestAuth {
                bearer: GATEWAY_SECRET.to_string(),
            }),
        )
        .await?;
    let ResponseResult::PlanChange(plan) = planned else {
        return Err(format!("not a plan: {planned:?}").into());
    };
    let client = DaemonClient::connect(&sock, GATEWAY_SECRET.to_string()).await?;
    let web = WebSessionIdentity::of_session_id("s1");

    let to_apply = client
        .step_up(&web, step_up_for(&plan, StepUpPurpose::Apply))
        .await?;
    let asked = client
        .apply_plan_on_grant(
            &web,
            plan.plan_id.clone(),
            plan.diff_hash.clone(),
            to_apply.grant,
        )
        .await;
    assert!(
        matches!(asked, Err(BackendError::ApprovalRequired(_))),
        "an apply on prod with no approval is told to get one: {asked:?}"
    );

    let to_approve = client
        .step_up(&web, step_up_for(&plan, StepUpPurpose::Approve))
        .await?;
    let approval = client
        .submit_approval_on_grant(
            &web,
            plan.plan_id.clone(),
            plan.diff_hash.clone(),
            Profile::Prod,
            to_approve.grant,
            plan.diff_hash.0[..kxprov_api::TYPED_PREFIX_HEX_DIGITS].to_owned(),
        )
        .await?;
    assert_eq!(approval.approver_token, TokenId("gateway".into()));

    let to_apply = client
        .step_up(&web, step_up_for(&plan, StepUpPurpose::Apply))
        .await?;
    client
        .apply_plan_on_grant(
            &web,
            plan.plan_id.clone(),
            plan.diff_hash.clone(),
            to_apply.grant,
        )
        .await?;
    Ok(())
}
