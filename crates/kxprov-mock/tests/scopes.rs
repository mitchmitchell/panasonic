use kxprov_api::{OperationalMode, Profile, Scope, TokenId};
use kxprov_mock::{
    BackendError, CallerIdentity, DaemonBackend, McpTokenIdentity, MockDaemon, PlanChangeRequest,
    ScopeSet,
};

fn tester() -> CallerIdentity {
    CallerIdentity::Mcp(McpTokenIdentity {
        token_id: TokenId("tester-token-id".into()),
        agent_name: "Tester".into(),
        scopes: ScopeSet::empty().with(Scope::Read).with(Scope::Plan),
        bearer: String::new(),
    })
}

fn comms() -> CallerIdentity {
    CallerIdentity::Mcp(McpTokenIdentity {
        token_id: TokenId("comms-token-id".into()),
        agent_name: "Communications".into(),
        scopes: ScopeSet::empty()
            .with(Scope::Read)
            .with(Scope::Plan)
            .with(Scope::Write),
        bearer: String::new(),
    })
}

async fn sample_plan(daemon: &MockDaemon) -> kxprov_mock::PlanSummary {
    daemon
        .plan_change(
            &comms(),
            PlanChangeRequest {
                table: 0x24,
                record: 1,
                field: "cid_number".into(),
                new_value: "5550100".into(),
                base_bytes: vec![],
                new_bytes: vec![9],
            },
        )
        .await
        .expect("plan")
}

#[tokio::test]
async fn tester_cannot_apply_or_rollback() {
    let daemon = MockDaemon::new();
    let plan = sample_plan(&daemon).await;
    assert!(matches!(
        daemon
            .apply_plan(&tester(), plan.plan_id, plan.diff_hash)
            .await,
        Err(BackendError::ForbiddenScope)
    ));
}

#[tokio::test]
async fn test_profile_apply_skips_prod_approval_gates() {
    let daemon = MockDaemon::with_operational_mode(OperationalMode::Production);
    let plan = sample_plan(&daemon).await;
    assert!(daemon
        .apply_plan(&comms(), plan.plan_id, plan.diff_hash)
        .await
        .is_ok());
}

#[tokio::test]
async fn prod_profile_apply_needs_no_approval_and_no_live_writes_switch() {
    let daemon = MockDaemon::with_profile(Profile::Prod);
    let plan = sample_plan(&daemon).await;
    assert!(daemon
        .apply_plan(&comms(), plan.plan_id, plan.diff_hash)
        .await
        .is_ok());
}

#[tokio::test]
async fn plan_change_rejects_non_writable_table() {
    let daemon = MockDaemon::new();
    assert!(matches!(
        daemon
            .plan_change(
                &comms(),
                PlanChangeRequest {
                    table: 0x10,
                    record: 1,
                    field: "cid_number".into(),
                    new_value: "x".into(),
                    base_bytes: vec![],
                    new_bytes: vec![1],
                },
            )
            .await,
        Err(BackendError::BadRequest("table not writable"))
    ));
}
