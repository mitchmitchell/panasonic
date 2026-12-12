//! The step-up through the daemon, from a peer that is the gateway: who may ask, what
//! is checked before the password is, what a right and a wrong password come to, what
//! status says of a web apply, and what the audit holds.

mod common;

use kxprov_api::{
    ApiClient, ApiError, DiffHash, FieldKindWire, PlanChangeParams, PlanChangeResult, Profile,
    RequestAuth, RequestBody, ResponseResult, SessionHash, StepUpParams, StepUpPassword,
    StepUpPurpose, StepUpResult, TokenId, WebApply, WebApplyOff,
};
use kxprovd::config::Config;
use kxprovd::test_util::{default_tokens_file, GATEWAY_SECRET, WRITER_SECRET};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const PASSWORD: &str = "the web login password";
const WRONG: &str = "not the web login password";

struct Running {
    _daemon: kxprovd::Daemon,
    _root: tempfile::TempDir,
    data_dir: PathBuf,
    tokens_path: PathBuf,
    api: ApiClient,
}

/// How the test daemon is set up.
struct Setup {
    gateway_named: bool,
    hash: bool,
    prod: bool,
    peer_is_admin: bool,
    latched: bool,
}

const AS_IT_SHOULD_BE: Setup = Setup {
    gateway_named: true,
    hash: true,
    prod: false,
    peer_is_admin: false,
    latched: false,
};

const ON_PROD: Setup = Setup {
    gateway_named: true,
    hash: true,
    prod: true,
    peer_is_admin: false,
    latched: false,
};

fn hash_of(password: &str) -> Result<String, TestError> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let cheap = argon2::Params::new(16, 1, 1, None).map_err(|e| e.to_string())?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, cheap);
    let salt = SaltString::encode_b64(b"a salt for tests").map_err(|e| e.to_string())?;
    Ok(argon
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string())
}

fn write_the_hash(path: &Path, password: &str) -> TestResult {
    std::fs::write(path, hash_of(password)?)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// A daemon on the simulator, where the peer that connects is the gateway.
async fn daemon(setup: Setup) -> Result<Running, TestError> {
    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let mut config = Config::sim_test_gateway_caller(
        root.path().to_path_buf(),
        root.path().join("kxprovd.sock"),
        uid,
    );
    if setup.prod {
        config.profile = Profile::Prod;
        config.data_dir = kxprov_api::resolve_profile_data_dir(root.path(), Profile::Prod);
        config.goliath_target = config.data_dir.join("goliath");
        config.gates.live_writes_approved = true;
    }
    let mut tokens = default_tokens_file();
    if setup.gateway_named {
        tokens.gateway_token_id = Some(TokenId("gateway".into()));
    }
    if setup.hash {
        write_the_hash(&config.admin_password_hash_file, PASSWORD)?;
    }
    if setup.peer_is_admin {
        config.admin_uid = uid;
        config.gateway_uid = uid.wrapping_add(1);
        config.peer_policy = kxprovd::peer::PeerPolicy::new(uid.wrapping_add(1), uid);
    }
    if setup.latched {
        std::fs::create_dir_all(&config.data_dir)?;
        std::fs::write(
            config.data_dir.join("step-up-latch.json"),
            r#"{"latched": true, "since_ms": 1}"#,
        )?;
    }
    let sock = config.socket_path.clone();
    let data_dir = config.data_dir.clone();
    let tokens_path = config.tokens_path.clone();
    let daemon = kxprovd::Daemon::try_for_tests_with_tokens(config, &tokens)?;
    common::wait_daemon_api_ready(&sock).await;
    let api = ApiClient::connect(&sock).await?;
    Ok(Running {
        _daemon: daemon,
        _root: root,
        data_dir,
        tokens_path,
        api,
    })
}

fn the_gateway() -> Option<RequestAuth> {
    Some(common::bearer_auth(GATEWAY_SECRET))
}

fn the_writer() -> Option<RequestAuth> {
    Some(common::bearer_auth(WRITER_SECRET))
}

async fn planned_by(
    api: &mut ApiClient,
    by: Option<RequestAuth>,
) -> Result<PlanChangeResult, TestError> {
    let planned = api
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: FieldKindWire::CidName,
                    index: 2,
                    value: "STEPPED".into(),
                },
            },
            by,
        )
        .await?;
    match planned {
        ResponseResult::PlanChange(plan) => Ok(plan),
        other => Err(format!("not a plan: {other:?}").into()),
    }
}

fn asked(
    plan: &PlanChangeResult,
    purpose: StepUpPurpose,
    password: &str,
    session: &str,
) -> StepUpParams {
    asked_on(Profile::Sim, plan, purpose, password, session)
}

fn asked_on(
    profile: Profile,
    plan: &PlanChangeResult,
    purpose: StepUpPurpose,
    password: &str,
    session: &str,
) -> StepUpParams {
    StepUpParams {
        plan_id: plan.plan_id.clone(),
        diff_hash: plan.diff_hash.clone(),
        profile,
        purpose,
        password: StepUpPassword::new(password),
        session: SessionHash::of_session_id(session),
    }
}

async fn step_up(
    api: &mut ApiClient,
    params: StepUpParams,
    by: Option<RequestAuth>,
) -> Result<StepUpResult, ApiError> {
    match api.call_auth(RequestBody::StepUp { params }, by).await? {
        ResponseResult::StepUp(granted) => Ok(granted),
        other => Err(ApiError::Io(std::io::Error::other(format!(
            "not a step-up: {other:?}"
        )))),
    }
}

/// The code and the wait of a refusal, or why it was no refusal.
fn refused(answer: Result<StepUpResult, ApiError>) -> Result<(String, Option<u64>), TestError> {
    match answer {
        Err(ApiError::Remote {
            code,
            retry_after_secs,
            ..
        }) => Ok((code, retry_after_secs)),
        other => Err(format!("not refused: {other:?}").into()),
    }
}

async fn web_apply(api: &mut ApiClient) -> Result<Option<WebApply>, TestError> {
    match api.call(RequestBody::Status).await? {
        ResponseResult::Status(status) => Ok(status.web_apply),
        other => Err(format!("not a status: {other:?}").into()),
    }
}

fn the_audit(data_dir: &Path) -> Result<String, TestError> {
    Ok(std::fs::read_to_string(data_dir.join("audit.jsonl")).unwrap_or_default())
}

#[tokio::test]
async fn the_right_password_gets_a_grant_for_two_minutes_and_the_audit_holds_no_secret(
) -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    assert_eq!(web_apply(&mut running.api).await?, Some(WebApply::On));
    let plan = planned_by(&mut running.api, the_gateway()).await?;

    let granted = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let grant = granted.grant.expose().to_owned();
    assert_eq!(granted.expires_in_secs, 120);
    assert_eq!(grant.len(), 64);
    assert!(grant
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));

    let audit = the_audit(&running.data_dir)?;
    assert!(audit.contains("step_up_granted"), "{audit}");
    assert!(audit.contains("purpose=apply"), "{audit}");
    assert!(audit.contains(plan.plan_id.as_str()), "{audit}");
    assert!(
        audit.contains(SessionHash::of_session_id("s1").shown()),
        "{audit}"
    );
    assert!(audit.contains("grant="), "{audit}");
    for secret in [grant.as_str(), &grant[..16], PASSWORD] {
        assert!(!audit.contains(secret), "the audit holds a secret");
    }
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_is_refused_and_five_of_them_refuse_the_session_and_not_another(
) -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    for nth in 0..5 {
        let answer = step_up(
            &mut running.api,
            asked(&plan, StepUpPurpose::Apply, WRONG, "guessing"),
            the_gateway(),
        )
        .await;
        assert_eq!(
            refused(answer)?,
            (
                kxprov_api::ApiErrorCode::WrongPassword.as_str().to_owned(),
                None
            ),
            "{nth}"
        );
    }
    let (code, wait) = refused(
        step_up(
            &mut running.api,
            asked(&plan, StepUpPurpose::Apply, PASSWORD, "guessing"),
            the_gateway(),
        )
        .await,
    )?;
    assert_eq!(code, kxprov_api::ApiErrorCode::RateLimited.as_str());
    assert!(
        wait.is_some_and(|secs| secs > 0 && secs <= 15 * 60),
        "{wait:?}"
    );
    for nth in 0..2 {
        let again = step_up(
            &mut running.api,
            asked(&plan, StepUpPurpose::Apply, PASSWORD, "guessing"),
            the_gateway(),
        )
        .await;
        assert_eq!(
            refused(again)?.0,
            kxprov_api::ApiErrorCode::RateLimited.as_str(),
            "{nth}"
        );
    }

    step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "another"),
        the_gateway(),
    )
    .await?;
    let audit = the_audit(&running.data_dir)?;
    assert_eq!(audit.matches("reason=wrong_password").count(), 5, "{audit}");
    assert_eq!(
        audit.matches("reason=rate_limited").count(),
        1,
        "three refusals by the limits in a minute are one entry: {audit}"
    );
    Ok(())
}

#[tokio::test]
async fn only_the_gateway_token_may_step_up() -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let by_the_writer = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_writer(),
    )
    .await;
    assert_eq!(refused(by_the_writer)?.0, "forbidden");
    let by_no_one = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        None,
    )
    .await;
    assert_eq!(refused(by_no_one)?.0, "token_required");
    Ok(())
}

#[tokio::test]
async fn with_no_gateway_token_named_a_step_up_is_unavailable_and_status_says_why() -> TestResult {
    let mut running = daemon(Setup {
        gateway_named: false,
        hash: true,
        prod: false,
        peer_is_admin: false,
        latched: false,
    })
    .await?;
    assert_eq!(
        web_apply(&mut running.api).await?,
        Some(WebApply::Off {
            reason: WebApplyOff::NoGatewayToken
        })
    );
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let answer = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await;
    assert_eq!(
        refused(answer)?.0,
        kxprov_api::ApiErrorCode::StepUpUnavailable.as_str()
    );
    Ok(())
}

#[tokio::test]
async fn with_no_web_login_hash_a_step_up_is_unavailable_and_is_not_a_wrong_password() -> TestResult
{
    let mut running = daemon(Setup {
        gateway_named: true,
        hash: false,
        prod: false,
        peer_is_admin: false,
        latched: false,
    })
    .await?;
    assert_eq!(
        web_apply(&mut running.api).await?,
        Some(WebApply::Off {
            reason: WebApplyOff::NoAdminHash
        })
    );
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    for nth in 0..6 {
        let answer = step_up(
            &mut running.api,
            asked(&plan, StepUpPurpose::Apply, PASSWORD, "s1"),
            the_gateway(),
        )
        .await;
        assert_eq!(
            refused(answer)?,
            (
                kxprov_api::ApiErrorCode::StepUpUnavailable
                    .as_str()
                    .to_owned(),
                None
            ),
            "{nth}: never rate limited, since nothing was counted"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_web_apply_of_a_plan_the_web_did_not_make_is_refused_before_the_password() -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_writer()).await?;
    for nth in 0..6 {
        let answer = step_up(
            &mut running.api,
            asked(&plan, StepUpPurpose::Apply, WRONG, "s1"),
            the_gateway(),
        )
        .await;
        assert_eq!(refused(answer)?.0, "forbidden", "{nth}");
    }
    step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let audit = the_audit(&running.data_dir)?;
    assert!(!audit.contains("wrong_password"), "{audit}");
    assert_eq!(
        audit.matches("reason=forbidden").count(),
        1,
        "six refusals for one reason in a minute are one entry: {audit}"
    );
    Ok(())
}

#[tokio::test]
async fn a_step_up_for_another_hash_or_profile_or_no_plan_is_refused_before_the_password(
) -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let mut another_hash = asked(&plan, StepUpPurpose::Apply, WRONG, "s1");
    another_hash.diff_hash = DiffHash("0".repeat(64));
    assert_eq!(
        refused(step_up(&mut running.api, another_hash, the_gateway()).await)?.0,
        kxprov_api::ApiErrorCode::PlanHashMismatch.as_str()
    );
    let mut another_profile = asked(&plan, StepUpPurpose::Apply, WRONG, "s1");
    another_profile.profile = Profile::Prod;
    assert_eq!(
        refused(step_up(&mut running.api, another_profile, the_gateway()).await)?.0,
        kxprov_api::ApiErrorCode::PlanProfileMismatch.as_str()
    );
    let mut no_plan = asked(&plan, StepUpPurpose::Apply, WRONG, "s1");
    no_plan.plan_id = kxprov_api::PlanId::from_bytes([9; 16]);
    assert_eq!(
        refused(step_up(&mut running.api, no_plan, the_gateway()).await)?.0,
        kxprov_api::ApiErrorCode::PlanNotFound.as_str()
    );
    let audit = the_audit(&running.data_dir)?;
    assert!(!audit.contains("wrong_password"), "{audit}");
    Ok(())
}

async fn apply_on(
    api: &mut ApiClient,
    plan: &PlanChangeResult,
    grant: Option<kxprov_api::CarriedGrant>,
) -> Result<ResponseResult, ApiError> {
    api.call_auth(
        RequestBody::ApplyPlan {
            params: kxprov_api::ApplyPlanParams {
                plan_id: plan.plan_id.clone(),
                diff_hash: plan.diff_hash.clone(),
                grant,
            },
        },
        the_gateway(),
    )
    .await
}

fn carried(granted: &StepUpResult, session: &str) -> kxprov_api::CarriedGrant {
    kxprov_api::CarriedGrant {
        token: granted.grant.clone(),
        session: SessionHash::of_session_id(session),
    }
}

fn code_of(answer: Result<ResponseResult, ApiError>) -> Result<String, TestError> {
    match answer {
        Err(ApiError::Remote { code, .. }) => Ok(code),
        other => Err(format!("not refused: {other:?}").into()),
    }
}

/// Waits until the plan's apply has ended.
async fn ended(api: &mut ApiClient, plan: &PlanChangeResult) -> TestResult {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let status = api
            .call_auth(
                RequestBody::ApplyStatus {
                    params: kxprov_api::ApplyStatusParams {
                        plan_id: plan.plan_id.clone(),
                    },
                },
                the_gateway(),
            )
            .await?;
        if let ResponseResult::ApplyStatus(status) = status {
            if status
                .job
                .is_some_and(|job| job.state == kxprov_api::ApplyJobState::Ended)
            {
                return Ok(());
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err("the apply did not end".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// Everything under `dir`, as text, file after file.
fn all_the_records(dir: &Path) -> Result<String, TestError> {
    let mut all = String::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            all.push_str(&all_the_records(&path)?);
        } else if let Ok(text) = std::fs::read_to_string(&path) {
            all.push_str(&text);
        }
    }
    Ok(all)
}

#[tokio::test]
async fn a_web_apply_on_its_grant_is_queued_once_and_is_recorded_as_by_the_web_admin() -> TestResult
{
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let granted = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;

    let queued = apply_on(&mut running.api, &plan, Some(carried(&granted, "s1"))).await?;
    assert!(matches!(queued, ResponseResult::Job(_)), "{queued:?}");
    let again = apply_on(&mut running.api, &plan, Some(carried(&granted, "s1"))).await;
    assert_eq!(
        code_of(again)?,
        kxprov_api::ApiErrorCode::GrantInvalid.as_str()
    );

    ended(&mut running.api, &plan).await?;
    let records = all_the_records(&running.data_dir)?;
    let by = format!("web_admin:{}#", SessionHash::of_session_id("s1").shown());
    assert!(records.contains(&by), "no record of the apply names {by}");
    assert!(!records.contains(granted.grant.expose()));
    Ok(())
}

#[tokio::test]
async fn the_gateway_bearer_without_a_grant_cannot_apply() -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let refused = apply_on(&mut running.api, &plan, None).await;
    assert!(
        matches!(refused, Err(ApiError::Remote { .. })),
        "{refused:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_grant_carried_from_another_session_or_for_another_act_is_refused_and_taken_away(
) -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;

    let granted = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let from_another = apply_on(&mut running.api, &plan, Some(carried(&granted, "s2"))).await;
    assert_eq!(
        code_of(from_another)?,
        kxprov_api::ApiErrorCode::GrantInvalid.as_str()
    );
    let from_its_own = apply_on(&mut running.api, &plan, Some(carried(&granted, "s1"))).await;
    assert_eq!(
        code_of(from_its_own)?,
        kxprov_api::ApiErrorCode::GrantInvalid.as_str(),
        "a grant used for what it is not for is taken away"
    );

    let to_approve = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let applied_on_it = apply_on(&mut running.api, &plan, Some(carried(&to_approve, "s1"))).await;
    assert_eq!(
        code_of(applied_on_it)?,
        kxprov_api::ApiErrorCode::GrantInvalid.as_str()
    );

    let made_up = StepUpResult {
        grant: kxprov_api::GrantToken::new("0".repeat(64)),
        expires_in_secs: 120,
    };
    let unknown = apply_on(&mut running.api, &plan, Some(carried(&made_up, "s1"))).await;
    assert_eq!(
        code_of(unknown)?,
        kxprov_api::ApiErrorCode::GrantInvalid.as_str()
    );

    let audit = the_audit(&running.data_dir)?;
    assert!(audit.contains("grant=not_for_this"), "{audit}");
    Ok(())
}

#[tokio::test]
async fn a_writer_bearer_cannot_use_a_grant() -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let granted = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let by_the_writer = running
        .api
        .call_auth(
            RequestBody::ApplyPlan {
                params: kxprov_api::ApplyPlanParams {
                    plan_id: plan.plan_id.clone(),
                    diff_hash: plan.diff_hash.clone(),
                    grant: Some(carried(&granted, "s1")),
                },
            },
            the_writer(),
        )
        .await;
    assert_eq!(code_of(by_the_writer)?, "forbidden");
    let queued = apply_on(&mut running.api, &plan, Some(carried(&granted, "s1"))).await?;
    assert!(
        matches!(queued, ResponseResult::Job(_)),
        "a grant refused before it was looked at is still good: {queued:?}"
    );
    Ok(())
}

async fn approve_on(
    api: &mut ApiClient,
    plan: &PlanChangeResult,
    granted: &StepUpResult,
    typed: &str,
) -> Result<ResponseResult, ApiError> {
    api.call_auth(
        RequestBody::SubmitApproval {
            params: kxprov_api::SubmitApprovalParams {
                plan_id: plan.plan_id.as_str().to_owned(),
                diff_hash: plan.diff_hash.clone(),
                profile: Profile::Prod,
                grant: Some(kxprov_api::CarriedApprovalGrant {
                    token: granted.grant.clone(),
                    session: SessionHash::of_session_id("s1"),
                    typed_diff_prefix: typed.to_owned(),
                }),
            },
        },
        the_gateway(),
    )
    .await
}

#[tokio::test]
async fn on_prod_the_web_admin_approves_with_the_typed_prefix_and_then_applies() -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let to_approve = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;

    let head = plan.diff_hash.0[..8].to_owned();
    let mut wrong = head.clone();
    wrong.replace_range(..1, if head.starts_with('0') { "1" } else { "0" });
    for typed in [
        wrong.as_str(),
        &head[..7],
        &plan.diff_hash.0[..9],
        "zzzzzzzz",
    ] {
        let refused = approve_on(&mut running.api, &plan, &to_approve, typed).await;
        assert_eq!(code_of(refused)?, "typed_prefix", "{typed}");
    }
    let approved = approve_on(
        &mut running.api,
        &plan,
        &to_approve,
        &head.to_ascii_uppercase(),
    )
    .await?;
    let ResponseResult::SubmitApproval(approved) = approved else {
        return Err(format!("not an approval: {approved:?}").into());
    };
    let web = approved
        .approval
        .web_approver
        .ok_or("the approval does not say it was given on the web")?;
    assert_eq!(web.session, SessionHash::of_session_id("s1"));
    assert_eq!(approved.approval.approver_token, TokenId("gateway".into()));
    let again = approve_on(&mut running.api, &plan, &to_approve, &head).await;
    assert_eq!(
        code_of(again)?,
        kxprov_api::ApiErrorCode::GrantInvalid.as_str()
    );

    let to_apply = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let queued = apply_on(&mut running.api, &plan, Some(carried(&to_apply, "s1"))).await?;
    assert!(matches!(queued, ResponseResult::Job(_)), "{queued:?}");
    Ok(())
}

#[tokio::test]
async fn a_web_approval_names_the_plan_by_its_whole_id() -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let to_approve = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let by_prefix = running
        .api
        .call_auth(
            RequestBody::SubmitApproval {
                params: kxprov_api::SubmitApprovalParams {
                    plan_id: plan.plan_id.as_str()[..8].to_owned(),
                    diff_hash: plan.diff_hash.clone(),
                    profile: Profile::Prod,
                    grant: Some(kxprov_api::CarriedApprovalGrant {
                        token: to_approve.grant.clone(),
                        session: SessionHash::of_session_id("s1"),
                        typed_diff_prefix: plan.diff_hash.0[..8].to_owned(),
                    }),
                },
            },
            the_gateway(),
        )
        .await;
    assert_eq!(
        code_of(by_prefix)?,
        kxprov_api::ApiErrorCode::InvalidPlanId.as_str()
    );
    approve_on(&mut running.api, &plan, &to_approve, &plan.diff_hash.0[..8]).await?;
    Ok(())
}

async fn reset(api: &mut ApiClient) -> Result<ResponseResult, ApiError> {
    api.call(RequestBody::StepUpReset).await
}

#[tokio::test]
async fn only_root_may_reset_the_latch_and_the_reset_turns_web_apply_back_on() -> TestResult {
    let mut gateway = daemon(Setup {
        latched: true,
        ..AS_IT_SHOULD_BE
    })
    .await?;
    assert_eq!(code_of(reset(&mut gateway.api).await)?, "forbidden");
    let plan = planned_by(&mut gateway.api, the_gateway()).await?;
    let (code, wait) = refused(
        step_up(
            &mut gateway.api,
            asked(&plan, StepUpPurpose::Apply, PASSWORD, "s1"),
            the_gateway(),
        )
        .await,
    )?;
    assert_eq!(code, kxprov_api::ApiErrorCode::RateLimited.as_str());
    assert_eq!(wait, Some(24 * 60 * 60));

    let mut root = daemon(Setup {
        latched: true,
        peer_is_admin: true,
        ..AS_IT_SHOULD_BE
    })
    .await?;
    assert_eq!(
        web_apply(&mut root.api).await?,
        Some(WebApply::Off {
            reason: WebApplyOff::StepUpLatched
        })
    );
    let ResponseResult::StepUpReset(first) = reset(&mut root.api).await? else {
        return Err("not a reset".into());
    };
    assert!(first.was_latched);
    assert_eq!(web_apply(&mut root.api).await?, Some(WebApply::On));
    let ResponseResult::StepUpReset(second) = reset(&mut root.api).await? else {
        return Err("not a reset".into());
    };
    assert!(!second.was_latched);
    let audit = the_audit(&root.data_dir)?;
    assert_eq!(audit.matches("step_up_reset").count(), 2, "{audit}");
    let latch = std::fs::read_to_string(root.data_dir.join("step-up-latch.json"))?;
    assert!(latch.contains("false"), "{latch}");
    Ok(())
}

/// Rewrites the plan the daemon holds as `change` has it.
fn rewrite_the_plan(
    data_dir: &Path,
    plan: &PlanChangeResult,
    change: impl FnOnce(&mut serde_json::Value),
) -> TestResult {
    let path = data_dir
        .join("plans")
        .join(format!("{}.json", plan.plan_id.as_str()));
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    change(&mut record);
    std::fs::write(&path, serde_json::to_vec(&record)?)?;
    Ok(())
}

/// A web approval of a plan whose record changed after its grant was given is told why
/// by the plan's own code.
#[tokio::test]
async fn a_web_approval_of_a_plan_changed_since_its_grant_is_told_why_by_its_code() -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    type Change = Box<dyn FnOnce(&mut serde_json::Value)>;
    let changes: [(Change, &str); 2] = [
        (
            Box::new(|record| record["diff_hash"] = serde_json::json!("0".repeat(64))),
            kxprov_api::ApiErrorCode::PlanHashMismatch.as_str(),
        ),
        (
            Box::new(|record| record["profile"] = serde_json::json!("test")),
            kxprov_api::ApiErrorCode::PlanProfileMismatch.as_str(),
        ),
    ];
    for (change, code) in changes {
        let plan = planned_by(&mut running.api, the_gateway()).await?;
        let to_approve = step_up(
            &mut running.api,
            asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
            the_gateway(),
        )
        .await?;
        rewrite_the_plan(&running.data_dir, &plan, change)?;
        let refused =
            approve_on(&mut running.api, &plan, &to_approve, &plan.diff_hash.0[..8]).await;
        assert_eq!(code_of(refused)?, code);
    }
    Ok(())
}

#[tokio::test]
async fn only_the_gateway_peer_may_step_up_even_with_the_gateway_token() -> TestResult {
    let mut root = daemon(Setup {
        peer_is_admin: true,
        ..AS_IT_SHOULD_BE
    })
    .await?;
    let plan = planned_by(&mut root.api, the_writer()).await?;
    let answer = step_up(
        &mut root.api,
        asked(&plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await;
    assert_eq!(refused(answer)?.0, "forbidden");
    Ok(())
}

#[tokio::test]
async fn an_expired_plan_an_applied_plan_and_a_plan_of_another_profile_are_refused_before_the_password(
) -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;

    let expired = planned_by(&mut running.api, the_gateway()).await?;
    rewrite_the_plan(&running.data_dir, &expired, |record| {
        record["expires_at_ms"] = serde_json::json!(1);
    })?;
    let answer = step_up(
        &mut running.api,
        asked(&expired, StepUpPurpose::Approve, WRONG, "s1"),
        the_gateway(),
    )
    .await;
    assert_eq!(
        refused(answer)?.0,
        kxprov_api::ApiErrorCode::PlanExpired.as_str()
    );

    let of_prod = planned_by(&mut running.api, the_gateway()).await?;
    rewrite_the_plan(&running.data_dir, &of_prod, |record| {
        record["profile"] = serde_json::json!("prod");
    })?;
    let answer = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &of_prod, StepUpPurpose::Approve, WRONG, "s1"),
        the_gateway(),
    )
    .await;
    assert_eq!(
        refused(answer)?.0,
        kxprov_api::ApiErrorCode::PlanProfileMismatch.as_str(),
        "a plan of prod, asked for as prod, is not of this daemon's profile"
    );

    let applied = planned_by(&mut running.api, the_gateway()).await?;
    let granted = step_up(
        &mut running.api,
        asked(&applied, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    apply_on(&mut running.api, &applied, Some(carried(&granted, "s1"))).await?;
    ended(&mut running.api, &applied).await?;
    let answer = step_up(
        &mut running.api,
        asked(&applied, StepUpPurpose::Apply, WRONG, "s1"),
        the_gateway(),
    )
    .await;
    assert_eq!(
        refused(answer)?.0,
        kxprov_api::ApiErrorCode::PlanAlreadyApplied.as_str()
    );

    let audit = the_audit(&running.data_dir)?;
    assert!(!audit.contains("wrong_password"), "{audit}");
    Ok(())
}

#[tokio::test]
async fn a_right_password_clears_its_sessions_count_of_wrong_ones() -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    for round in 0..2 {
        for nth in 0..4 {
            let answer = step_up(
                &mut running.api,
                asked(&plan, StepUpPurpose::Approve, WRONG, "s1"),
                the_gateway(),
            )
            .await;
            assert_eq!(
                refused(answer)?.0,
                kxprov_api::ApiErrorCode::WrongPassword.as_str(),
                "round {round}, {nth}"
            );
        }
        step_up(
            &mut running.api,
            asked(&plan, StepUpPurpose::Approve, PASSWORD, "s1"),
            the_gateway(),
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_web_approval_with_no_good_grant_is_refused_on_the_grant_before_anything_else(
) -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let made_up = StepUpResult {
        grant: kxprov_api::GrantToken::new("0".repeat(64)),
        expires_in_secs: 120,
    };
    let refused = approve_on(&mut running.api, &plan, &made_up, "not hex!").await;
    assert_eq!(
        code_of(refused)?,
        kxprov_api::ApiErrorCode::GrantInvalid.as_str()
    );
    Ok(())
}

#[tokio::test]
async fn a_grant_to_approve_is_given_back_when_the_approval_book_refuses() -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    for nth in 0..5 {
        let plan = planned_by(&mut running.api, the_gateway()).await?;
        let granted = step_up(
            &mut running.api,
            asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
            the_gateway(),
        )
        .await?;
        approve_on(&mut running.api, &plan, &granted, &plan.diff_hash.0[..8])
            .await
            .map_err(|e| format!("{nth}: {e}"))?;
    }
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let granted = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    for nth in 0..2 {
        let refused = approve_on(&mut running.api, &plan, &granted, &plan.diff_hash.0[..8]).await;
        assert_eq!(
            code_of(refused)?,
            kxprov_api::ApiErrorCode::ApprovalRateLimited.as_str(),
            "{nth}: the book's hour is used up, and the grant is still good"
        );
    }
    let audit = the_audit(&running.data_dir)?;
    let refusal = format!(
        "act=approve plan={} session={} reason={}",
        plan.plan_id.as_str(),
        SessionHash::of_session_id("s1").shown(),
        kxprov_api::ApiErrorCode::ApprovalRateLimited.as_str()
    );
    let entries = audit
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?;
    let written: Vec<_> = entries
        .iter()
        .filter(|entry| {
            entry["detail"]
                .as_str()
                .is_some_and(|d| d.contains(&refusal))
        })
        .collect();
    assert_eq!(
        written.len(),
        1,
        "the book's two refusals in a minute are written once: {audit}"
    );
    assert_eq!(
        written[0]["kind"], "grant_refused",
        "the book's refusal is a refusal after the grant: {audit}"
    );
    Ok(())
}

#[tokio::test]
async fn the_book_refusal_of_a_web_approval_is_a_grant_refused_entry_that_ends_at_its_code_and_holds_no_secret(
) -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    for nth in 0..5 {
        let plan = planned_by(&mut running.api, the_gateway()).await?;
        let granted = step_up(
            &mut running.api,
            asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
            the_gateway(),
        )
        .await?;
        approve_on(&mut running.api, &plan, &granted, &plan.diff_hash.0[..8])
            .await
            .map_err(|e| format!("{nth}: {e}"))?;
    }
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let granted = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let typed = &plan.diff_hash.0[..8];
    for _ in 0..2 {
        let refused = approve_on(&mut running.api, &plan, &granted, typed).await;
        assert_eq!(
            code_of(refused)?,
            kxprov_api::ApiErrorCode::ApprovalRateLimited.as_str()
        );
    }

    let audit = the_audit(&running.data_dir)?;
    let head = format!("act=approve plan={}", plan.plan_id.as_str());
    let mut entries = Vec::new();
    for line in audit.lines() {
        let entry: serde_json::Value = serde_json::from_str(line)?;
        let detail = entry["detail"].as_str().unwrap_or_default();
        if detail.starts_with(&head)
            && detail.contains(kxprov_api::ApiErrorCode::ApprovalRateLimited.as_str())
        {
            entries.push(entry);
        }
    }
    assert_eq!(
        entries.len(),
        1,
        "two refusals in a minute are one entry: {audit}"
    );
    assert_eq!(entries[0]["kind"], "grant_refused", "{audit}");
    let detail = entries[0]["detail"].as_str().ok_or("no detail")?;
    assert_eq!(
        detail,
        format!(
            "{head} session={} reason={}",
            SessionHash::of_session_id("s1").shown(),
            kxprov_api::ApiErrorCode::ApprovalRateLimited.as_str()
        )
    );
    let hash = hash_of(PASSWORD)?;
    let digest = hash.rsplit('$').next().ok_or("no digest in the hash")?;
    for secret in [
        WRONG,
        PASSWORD,
        hash.as_str(),
        digest,
        granted.grant.expose(),
        typed,
        "rate limit",
    ] {
        assert!(!detail.contains(secret), "the audit holds {secret:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_fault_of_the_approval_book_is_internal_with_none_of_its_text_and_is_no_refusal_in_the_audit(
) -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    let applied = planned_by(&mut running.api, the_gateway()).await?;
    let to_approve = step_up(
        &mut running.api,
        asked_on(
            Profile::Prod,
            &applied,
            StepUpPurpose::Approve,
            PASSWORD,
            "s1",
        ),
        the_gateway(),
    )
    .await?;
    approve_on(
        &mut running.api,
        &applied,
        &to_approve,
        &applied.diff_hash.0[..8],
    )
    .await?;
    let to_apply = step_up(
        &mut running.api,
        asked_on(
            Profile::Prod,
            &applied,
            StepUpPurpose::Apply,
            PASSWORD,
            "s1",
        ),
        the_gateway(),
    )
    .await?;
    let approved = planned_by(&mut running.api, the_gateway()).await?;
    let to_approve = step_up(
        &mut running.api,
        asked_on(
            Profile::Prod,
            &approved,
            StepUpPurpose::Approve,
            PASSWORD,
            "s1",
        ),
        the_gateway(),
    )
    .await?;

    let book = running.data_dir.join("approvals.json");
    if !book.exists() {
        return Err(format!("no approval book at {}", book.display()).into());
    }
    std::fs::write(&book, b"{ the book is not json")?;

    let answers = [
        apply_on(&mut running.api, &applied, Some(carried(&to_apply, "s1"))).await,
        approve_on(
            &mut running.api,
            &approved,
            &to_approve,
            &approved.diff_hash.0[..8],
        )
        .await,
    ];
    for answer in answers {
        match answer {
            Err(ApiError::Remote { code, message, .. }) => {
                assert_eq!(code, kxprov_api::ApiErrorCode::Internal.as_str());
                assert_eq!(message, "the approval book could not be read or written");
            }
            other => {
                return Err(format!(
                    "a book that cannot be read is a fault, and not a book with no approval: \
                     {other:?}"
                )
                .into())
            }
        }
    }

    let audit = the_audit(&running.data_dir)?;
    assert!(
        !audit.contains(&format!("act=approve plan={}", approved.plan_id.as_str())),
        "a fault of the book is not audited as a refusal of the approval: {audit}"
    );
    for text in ["expected", "column", "line 1"] {
        assert!(!audit.contains(text), "{text:?} in the audit: {audit}");
    }
    Ok(())
}

/// The data directory is made read-only for the apply, which stops an unprivileged
/// user and not root: run as root, the apply goes through and the test fails, as it
/// should rather than pass.
#[tokio::test]
async fn an_apply_that_cannot_write_the_approval_book_is_internal_with_none_of_the_fault_s_text(
) -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let mut running = daemon(ON_PROD).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let to_approve = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    approve_on(&mut running.api, &plan, &to_approve, &plan.diff_hash.0[..8]).await?;
    let to_apply = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;

    let book = running.data_dir.join("approvals.json");
    let was = std::fs::metadata(&running.data_dir)?.permissions();
    std::fs::set_permissions(&running.data_dir, std::fs::Permissions::from_mode(0o555))?;
    let answer = apply_on(&mut running.api, &plan, Some(carried(&to_apply, "s1"))).await;
    std::fs::set_permissions(&running.data_dir, was)?;
    assert!(book.exists());
    match answer {
        Err(ApiError::Remote { code, message, .. }) => {
            assert_eq!(code, "internal", "{message}");
            assert_eq!(message, "the approval book could not be read or written");
        }
        other => return Err(format!("not an internal fault: {other:?}").into()),
    }
    let after = running
        .api
        .call_auth(
            RequestBody::ApplyStatus {
                params: kxprov_api::ApplyStatusParams {
                    plan_id: plan.plan_id.clone(),
                },
            },
            the_gateway(),
        )
        .await?;
    let ResponseResult::ApplyStatus(after) = after else {
        return Err(format!("not an apply status: {after:?}").into());
    };
    assert_eq!(after.job, None, "nothing was queued");
    assert!(
        matches!(
            after.approval.state,
            kxprov_api::ApprovalState::Active { .. }
        ),
        "the approval was not spent: {:?}",
        after.approval.state
    );
    Ok(())
}

#[tokio::test]
async fn the_grants_given_under_one_gateway_token_are_dropped_when_another_is_named() -> TestResult
{
    let mut running = daemon(ON_PROD).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let granted = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;

    let mut tokens = default_tokens_file();
    tokens.gateway_token_id = Some(TokenId("reader".into()));
    kxprovd::test_util::replace_file_by_rename(
        &running.tokens_path,
        &serde_json::to_vec(&tokens)?,
        0o600,
    )?;
    let by_the_new_gateway = running
        .api
        .call_auth(
            RequestBody::SubmitApproval {
                params: kxprov_api::SubmitApprovalParams {
                    plan_id: plan.plan_id.as_str().to_owned(),
                    diff_hash: plan.diff_hash.clone(),
                    profile: Profile::Prod,
                    grant: Some(kxprov_api::CarriedApprovalGrant {
                        token: granted.grant.clone(),
                        session: SessionHash::of_session_id("s1"),
                        typed_diff_prefix: plan.diff_hash.0[..8].to_owned(),
                    }),
                },
            },
            Some(common::bearer_auth(kxprovd::test_util::READER_SECRET)),
        )
        .await;
    assert_eq!(
        code_of(by_the_new_gateway)?,
        kxprov_api::ApiErrorCode::GrantInvalid.as_str(),
        "a grant given under the old gateway token is not used under the new one"
    );
    let audit = the_audit(&running.data_dir)?;
    assert!(audit.contains("grants_dropped"), "{audit}");
    assert!(audit.contains("dropped=1"), "{audit}");
    Ok(())
}

#[tokio::test]
async fn no_outcome_of_a_step_up_puts_a_password_the_hash_or_a_grant_in_the_audit() -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let wrong = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, WRONG, "s1"),
        the_gateway(),
    )
    .await;
    assert_eq!(
        refused(wrong)?.0,
        kxprov_api::ApiErrorCode::WrongPassword.as_str()
    );
    let mut another_hash = asked(&plan, StepUpPurpose::Apply, PASSWORD, "s2");
    another_hash.diff_hash = DiffHash("0".repeat(64));
    assert_eq!(
        refused(step_up(&mut running.api, another_hash, the_gateway()).await)?.0,
        kxprov_api::ApiErrorCode::PlanHashMismatch.as_str()
    );
    let granted = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "s3"),
        the_gateway(),
    )
    .await?;

    let audit = the_audit(&running.data_dir)?;
    assert!(audit.contains("reason=wrong_password"), "{audit}");
    assert!(audit.contains("reason=plan"), "{audit}");
    assert!(audit.contains("step_up_granted"), "{audit}");
    let hash = hash_of(PASSWORD)?;
    let digest = hash.rsplit('$').next().ok_or("no digest in the hash")?;
    for secret in [
        WRONG,
        PASSWORD,
        hash.as_str(),
        digest,
        granted.grant.expose(),
    ] {
        assert!(!audit.contains(secret), "the audit holds a secret");
    }
    Ok(())
}

#[tokio::test]
async fn wrong_passwords_that_wait_their_turn_together_are_counted_no_further_than_the_limit(
) -> TestResult {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    for nth in 0..4 {
        let answer = step_up(
            &mut running.api,
            asked(&plan, StepUpPurpose::Apply, WRONG, "racing"),
            the_gateway(),
        )
        .await;
        assert_eq!(
            refused(answer)?.0,
            kxprov_api::ApiErrorCode::WrongPassword.as_str(),
            "{nth}"
        );
    }

    let slow = argon2::Params::new(8192, 3, 1, None).map_err(|e| e.to_string())?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, slow);
    let salt = SaltString::encode_b64(b"a salt for tests").map_err(|e| e.to_string())?;
    let slow_hash = argon
        .hash_password(PASSWORD.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();
    let hash_file = Config::sim_test_gateway_caller(
        running._root.path().to_path_buf(),
        running._root.path().join("kxprovd.sock"),
        nix::unistd::getuid().as_raw(),
    )
    .admin_password_hash_file;
    std::fs::write(&hash_file, slow_hash)?;

    let sock = running._root.path().join("kxprovd.sock");
    let mut one = ApiClient::connect(&sock).await?;
    let mut two = ApiClient::connect(&sock).await?;
    let mut three = ApiClient::connect(&sock).await?;
    let (a, b, c) = tokio::join!(
        step_up(
            &mut one,
            asked(&plan, StepUpPurpose::Apply, WRONG, "racing"),
            the_gateway()
        ),
        step_up(
            &mut two,
            asked(&plan, StepUpPurpose::Apply, WRONG, "racing"),
            the_gateway()
        ),
        step_up(
            &mut three,
            asked(&plan, StepUpPurpose::Apply, WRONG, "racing"),
            the_gateway()
        ),
    );
    let codes = [refused(a)?.0, refused(b)?.0, refused(c)?.0];
    let counted = codes
        .iter()
        .filter(|code| code.as_str() == kxprov_api::ApiErrorCode::WrongPassword.as_str())
        .count();
    assert_eq!(counted, 1, "{codes:?}");
    assert_eq!(
        codes
            .iter()
            .filter(|code| code.as_str() == kxprov_api::ApiErrorCode::RateLimited.as_str())
            .count(),
        2,
        "{codes:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_grant_to_apply_is_not_spent_where_the_apply_waits_for_an_approval() -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let to_apply = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let waiting = apply_on(&mut running.api, &plan, Some(carried(&to_apply, "s1"))).await?;
    assert!(
        matches!(waiting, ResponseResult::ApplyApprovalRequired(_)),
        "{waiting:?}"
    );

    let to_approve = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    approve_on(&mut running.api, &plan, &to_approve, &plan.diff_hash.0[..8]).await?;
    let queued = apply_on(&mut running.api, &plan, Some(carried(&to_apply, "s1"))).await?;
    assert!(matches!(queued, ResponseResult::Job(_)), "{queued:?}");
    Ok(())
}

#[tokio::test]
async fn a_grant_to_apply_is_not_spent_on_a_plan_that_is_refused() -> TestResult {
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let first = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let second = step_up(
        &mut running.api,
        asked(&plan, StepUpPurpose::Apply, PASSWORD, "s2"),
        the_gateway(),
    )
    .await?;
    let queued = apply_on(&mut running.api, &plan, Some(carried(&first, "s1"))).await?;
    assert!(matches!(queued, ResponseResult::Job(_)), "{queued:?}");
    ended(&mut running.api, &plan).await?;

    for nth in 0..2 {
        let refused = apply_on(&mut running.api, &plan, Some(carried(&second, "s2"))).await;
        assert_eq!(
            code_of(refused)?,
            kxprov_api::ApiErrorCode::PlanAlreadyApplied.as_str(),
            "{nth}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn wrong_passwords_of_many_sessions_that_wait_their_turn_together_are_counted_no_further_than_the_hours_limit(
) -> TestResult {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let mut running = daemon(AS_IT_SHOULD_BE).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    for nth in 0..9 {
        let answer = step_up(
            &mut running.api,
            asked(
                &plan,
                StepUpPurpose::Apply,
                WRONG,
                &format!("one of many {nth}"),
            ),
            the_gateway(),
        )
        .await;
        assert_eq!(
            refused(answer)?.0,
            kxprov_api::ApiErrorCode::WrongPassword.as_str(),
            "{nth}"
        );
    }

    let slow = argon2::Params::new(8192, 3, 1, None).map_err(|e| e.to_string())?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, slow);
    let salt = SaltString::encode_b64(b"a salt for tests").map_err(|e| e.to_string())?;
    let slow_hash = argon
        .hash_password(PASSWORD.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();
    let hash_file = Config::sim_test_gateway_caller(
        running._root.path().to_path_buf(),
        running._root.path().join("kxprovd.sock"),
        nix::unistd::getuid().as_raw(),
    )
    .admin_password_hash_file;
    std::fs::write(&hash_file, slow_hash)?;

    let sock = running._root.path().join("kxprovd.sock");
    let mut one = ApiClient::connect(&sock).await?;
    let mut two = ApiClient::connect(&sock).await?;
    let mut three = ApiClient::connect(&sock).await?;
    let (a, b, c) = tokio::join!(
        step_up(
            &mut one,
            asked(&plan, StepUpPurpose::Apply, WRONG, "a new one"),
            the_gateway()
        ),
        step_up(
            &mut two,
            asked(&plan, StepUpPurpose::Apply, WRONG, "another new one"),
            the_gateway()
        ),
        step_up(
            &mut three,
            asked(&plan, StepUpPurpose::Apply, WRONG, "a third new one"),
            the_gateway()
        ),
    );
    let codes = [refused(a)?.0, refused(b)?.0, refused(c)?.0];
    let counted = codes
        .iter()
        .filter(|code| code.as_str() == kxprov_api::ApiErrorCode::WrongPassword.as_str())
        .count();
    assert_eq!(
        counted, 1,
        "the tenth wrong password of the hour is the last counted: {codes:?}"
    );
    assert_eq!(
        codes
            .iter()
            .filter(|code| code.as_str() == kxprov_api::ApiErrorCode::RateLimited.as_str())
            .count(),
        2,
        "{codes:?}"
    );
    Ok(())
}

#[tokio::test]
async fn refusals_before_the_bearer_and_after_the_grant_of_a_web_approval_are_audited_with_no_secret(
) -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    let plan = planned_by(&mut running.api, the_gateway()).await?;
    let by_the_writer = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_writer(),
    )
    .await;
    assert_eq!(refused(by_the_writer)?.0, "forbidden");

    let to_approve = step_up(
        &mut running.api,
        asked_on(Profile::Prod, &plan, StepUpPurpose::Approve, PASSWORD, "s1"),
        the_gateway(),
    )
    .await?;
    let wrong_digits = approve_on(&mut running.api, &plan, &to_approve, "zzzzzzzz").await;
    assert_eq!(
        code_of(wrong_digits)?,
        kxprov_api::ApiErrorCode::TypedPrefix.as_str()
    );

    let audit = the_audit(&running.data_dir)?;
    let uid = nix::unistd::getuid().as_raw();
    assert!(
        audit.contains(&format!("peer_uid={uid} reason=forbidden")),
        "a refusal before the bearer is counted by the peer's uid: {audit}"
    );
    assert!(
        audit.contains(&format!(
            "act=approve plan={} {} reason=typed_prefix",
            plan.plan_id.as_str(),
            format_args!("session={}", SessionHash::of_session_id("s1").shown())
        )),
        "{audit}"
    );
    for secret in [
        PASSWORD,
        to_approve.grant.expose(),
        WRITER_SECRET,
        GATEWAY_SECRET,
    ] {
        assert!(!audit.contains(secret), "the audit holds a secret");
    }
    Ok(())
}

#[tokio::test]
async fn a_plan_id_that_does_not_parse_is_never_written_to_the_audit() -> TestResult {
    let mut running = daemon(ON_PROD).await?;
    let forged = "x session=0123456789abcdef reason=granted";
    let refused = running
        .api
        .call_auth(
            RequestBody::SubmitApproval {
                params: kxprov_api::SubmitApprovalParams {
                    plan_id: forged.to_owned(),
                    diff_hash: DiffHash("0".repeat(64)),
                    profile: Profile::Prod,
                    grant: Some(kxprov_api::CarriedApprovalGrant {
                        token: kxprov_api::GrantToken::new("0".repeat(64)),
                        session: SessionHash::of_session_id("s1"),
                        typed_diff_prefix: "00000000".to_owned(),
                    }),
                },
            },
            the_writer(),
        )
        .await;
    assert_eq!(code_of(refused)?, "forbidden");
    let audit = the_audit(&running.data_dir)?;
    assert!(audit.contains("act=approve plan=? peer_uid="), "{audit}");
    assert!(!audit.contains(forged), "{audit}");
    Ok(())
}
