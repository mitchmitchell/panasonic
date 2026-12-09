//! The mock daemon's grants: a grant is spent by the apply that uses it, also where the
//! apply is refused, as the daemon spends it at queue entry.

use kxprov_api::{Profile, Scope, StepUpPassword, StepUpPurpose, TokenId};
use kxprov_mock::{
    BackendError, CallerIdentity, DaemonBackend, McpTokenIdentity, MockDaemon, PlanChangeRequest,
    PlanSummary, ScopeSet, StepUpRequest, WebSessionIdentity,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASSWORD: &str = "the web login password";

fn a_writer() -> CallerIdentity {
    CallerIdentity::Mcp(McpTokenIdentity {
        token_id: TokenId("writer-token-id".into()),
        agent_name: "writer".into(),
        scopes: ScopeSet::empty()
            .with(Scope::Read)
            .with(Scope::Plan)
            .with(Scope::Write),
        bearer: String::new(),
    })
}

async fn planned(daemon: &MockDaemon) -> Result<PlanSummary, BackendError> {
    daemon
        .plan_change(
            &a_writer(),
            PlanChangeRequest {
                table: 0x24,
                record: 1,
                field: "cid_number".into(),
                new_value: "5550101".into(),
                base_bytes: vec![],
                new_bytes: vec![1],
            },
        )
        .await
}

async fn a_grant_to_apply(
    daemon: &MockDaemon,
    web: &WebSessionIdentity,
    plan: &PlanSummary,
    profile: Profile,
) -> Result<kxprov_api::GrantToken, BackendError> {
    Ok(daemon
        .step_up(
            web,
            StepUpRequest {
                plan_id: plan.plan_id.clone(),
                diff_hash: plan.diff_hash.clone(),
                profile,
                purpose: StepUpPurpose::Apply,
                password: StepUpPassword::new(PASSWORD),
            },
        )
        .await?
        .grant)
}

#[tokio::test]
async fn a_refused_apply_spends_its_grant() -> TestResult {
    let daemon = MockDaemon::with_profile(Profile::Test);
    daemon.test_set_web_password(Some(PASSWORD)).await;
    let web = WebSessionIdentity::of_session_id("one session");
    let plan = planned(&daemon).await?;
    let grant = a_grant_to_apply(&daemon, &web, &plan, Profile::Test).await?;

    daemon
        .test_refuse_apply(Some((BackendError::PbxTransport, false)))
        .await;
    let refused = daemon
        .apply_plan_on_grant(
            &web,
            plan.plan_id.clone(),
            plan.diff_hash.clone(),
            grant.clone(),
        )
        .await;
    assert_eq!(refused.err(), Some(BackendError::PbxTransport));

    daemon.test_refuse_apply(None).await;
    let again = daemon
        .apply_plan_on_grant(&web, plan.plan_id.clone(), plan.diff_hash.clone(), grant)
        .await;
    assert_eq!(again.err(), Some(BackendError::GrantInvalid));
    Ok(())
}

/// Where the apply could not be queued, its grant is spent before the refusal is
/// answered, as the daemon spends it.
#[tokio::test]
async fn an_apply_that_could_not_be_queued_spends_its_grant_too() -> TestResult {
    let daemon = MockDaemon::with_profile(Profile::Prod);
    daemon.test_set_web_password(Some(PASSWORD)).await;
    let web = WebSessionIdentity::of_session_id("one session");
    let plan = planned(&daemon).await?;
    let grant = a_grant_to_apply(&daemon, &web, &plan, Profile::Prod).await?;

    daemon
        .test_refuse_apply(Some((BackendError::Internal, true)))
        .await;
    let refused = daemon
        .apply_plan_on_grant(
            &web,
            plan.plan_id.clone(),
            plan.diff_hash.clone(),
            grant.clone(),
        )
        .await;
    assert_eq!(
        refused.err(),
        Some(BackendError::LiveWritesBlocked),
        "live writes are off, so the apply is not queued"
    );

    daemon.test_refuse_apply(None).await;
    daemon.test_set_live_writes_approved(true).await;
    let again = daemon
        .apply_plan_on_grant(&web, plan.plan_id.clone(), plan.diff_hash.clone(), grant)
        .await;
    assert_eq!(again.err(), Some(BackendError::GrantInvalid));
    Ok(())
}
