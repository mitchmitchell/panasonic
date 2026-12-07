//! The mock daemon's `apply_status`: it answers by the rules the real one has, with the
//! little the mock keeps: its every apply succeeds at once, and its only gate is live
//! writes on the prod profile.

use kxprov_api::{
    ApplyEnd, ApplyGates, ApplyJobState, ApplyJobStatus, ApprovalState, ApprovalStatus, B0Expected,
    BackupLine, GateRefusal, PlanId, Profile, Scope, TokenId,
};
use kxprov_mock::{
    BackendError, CallerIdentity, DaemonBackend, McpTokenIdentity, MockDaemon, PlanChangeRequest,
    PlanSummary, ScopeSet,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn caller(token: &str, scopes: ScopeSet) -> CallerIdentity {
    CallerIdentity::Mcp(McpTokenIdentity {
        token_id: TokenId(token.into()),
        agent_name: token.into(),
        scopes,
        bearer: String::new(),
    })
}

fn a_writer() -> CallerIdentity {
    caller(
        "writer-token-id",
        ScopeSet::empty()
            .with(Scope::Read)
            .with(Scope::Plan)
            .with(Scope::Write),
    )
}

fn a_reader() -> CallerIdentity {
    caller("reader-token-id", ScopeSet::empty().with(Scope::Read))
}

fn an_approver() -> CallerIdentity {
    caller(
        "approver-token-id",
        ScopeSet::empty().with(Scope::Read).with(Scope::Approve),
    )
}

async fn planned(daemon: &MockDaemon, record: u16) -> Result<PlanSummary, BackendError> {
    daemon
        .plan_change(
            &a_writer(),
            PlanChangeRequest {
                table: 0x24,
                record,
                field: "cid_number".into(),
                new_value: "5550101".into(),
                base_bytes: vec![],
                new_bytes: vec![1],
            },
        )
        .await
}

#[tokio::test]
async fn off_prod_a_plan_is_told_before_its_apply_and_after_it() -> TestResult {
    let daemon = MockDaemon::with_profile(Profile::Test);
    let plan = planned(&daemon, 1).await?;

    let untouched = daemon
        .apply_status(&a_reader(), plan.plan_id.clone())
        .await?;
    assert_eq!(untouched.plan.plan_id, plan.plan_id);
    assert_eq!(untouched.plan.diff_hash, plan.diff_hash);
    assert_eq!(untouched.plan.profile, Profile::Test);
    assert_eq!(untouched.plan.applied_at_ms, None);
    assert!(untouched.plan.expires_at_ms > 0, "{:?}", untouched.plan);
    assert_eq!(
        untouched.gates,
        ApplyGates {
            locked: false,
            live_writes_approved: false,
            transition_blocked: false,
            line: BackupLine::Simulator,
            sim_only: false,
            profile: Profile::Test,
            refused_by: None,
        }
    );
    assert_eq!(
        untouched.approval,
        ApprovalStatus {
            required: false,
            state: ApprovalState::None,
        }
    );
    let Some(B0Expected::Backup(behind_it)) = &untouched.b0_expected else {
        return Err(format!("no backup: {:?}", untouched.b0_expected).into());
    };
    assert_eq!(behind_it.backup_id, "sim-initial");
    assert!(behind_it.taken_at_ms > 0 && behind_it.label.is_some());
    assert_eq!(untouched.job, None);

    let job = daemon
        .apply_plan(&a_writer(), plan.plan_id.clone(), plan.diff_hash.clone())
        .await?;
    let applied = daemon
        .apply_status(&a_reader(), plan.plan_id.clone())
        .await?;
    assert_eq!(
        applied.job,
        Some(ApplyJobStatus {
            job_id: job.job_id.0,
            state: ApplyJobState::Ended,
            end: Some(ApplyEnd::Applied),
            code: None,
            b0_recorded: Some("sim-initial".into()),
        })
    );
    assert!(applied.plan.applied_at_ms.is_some(), "{:?}", applied.plan);
    Ok(())
}

#[tokio::test]
async fn on_prod_the_gate_and_the_approval_are_told_as_the_mock_applies_them() -> TestResult {
    let daemon = MockDaemon::with_profile(Profile::Prod);
    let plan = planned(&daemon, 1).await?;
    let reader = a_reader();
    let asked = || daemon.apply_status(&reader, plan.plan_id.clone());

    let gated = asked().await?;
    assert_eq!(gated.gates.profile, Profile::Prod);
    assert_eq!(
        gated.gates.refused_by,
        Some(GateRefusal::LiveWritesNotApproved)
    );
    assert_eq!(
        gated.approval,
        ApprovalStatus {
            required: true,
            state: ApprovalState::None,
        }
    );

    daemon.test_set_live_writes_approved(true).await;
    let open = asked().await?.gates;
    assert!(open.live_writes_approved);
    assert_eq!(open.refused_by, None);

    let given = daemon
        .submit_approval(
            &an_approver(),
            plan.plan_id.as_str(),
            plan.diff_hash.clone(),
            Profile::Prod,
        )
        .await?;
    assert_eq!(
        asked().await?.approval.state,
        ApprovalState::Active {
            expires_at_ms: given.expires_at_ms
        }
    );

    daemon
        .apply_plan(&a_writer(), plan.plan_id.clone(), plan.diff_hash.clone())
        .await?;
    let applied = asked().await?;
    assert_eq!(applied.approval.state, ApprovalState::Consumed);
    assert_eq!(applied.job.and_then(|job| job.end), Some(ApplyEnd::Applied));
    Ok(())
}

#[tokio::test]
async fn it_takes_read_and_a_whole_plan_id_and_tells_one_plan_nothing_of_another() -> TestResult {
    let daemon = MockDaemon::with_profile(Profile::Test);
    let plan = planned(&daemon, 1).await?;
    let other = planned(&daemon, 2).await?;
    daemon
        .apply_plan(&a_writer(), other.plan_id.clone(), other.diff_hash.clone())
        .await?;

    let with_no_read = caller("planner-token-id", ScopeSet::empty().with(Scope::Plan));
    let refused = daemon
        .apply_status(&with_no_read, plan.plan_id.clone())
        .await;
    assert!(
        matches!(refused, Err(BackendError::ForbiddenScope)),
        "{refused:?}"
    );

    let whole = plan.plan_id.as_str();
    for not_an_id in ["", &whole[..8], &format!("{whole}0"), "../outside"] {
        let refused = kxprov_mock::plan_id_from_hex(not_an_id);
        assert!(
            matches!(refused, Err(BackendError::BadRequest("plan_id"))),
            "{not_an_id:?}: {refused:?}"
        );
    }
    for as_a_person_writes_it in [whole.to_ascii_uppercase(), format!(" {whole}\n")] {
        assert_eq!(
            kxprov_mock::plan_id_from_hex(&as_a_person_writes_it)?,
            plan.plan_id,
            "{as_a_person_writes_it:?}"
        );
    }
    let unknown = daemon
        .apply_status(&a_reader(), PlanId::from_bytes([0; 16]))
        .await;
    assert!(
        matches!(unknown, Err(BackendError::PlanNotFound)),
        "{unknown:?}"
    );

    let of_the_one_not_applied = daemon.apply_status(&a_reader(), plan.plan_id).await?;
    assert_eq!(of_the_one_not_applied.job, None);
    assert_eq!(of_the_one_not_applied.plan.applied_at_ms, None);
    Ok(())
}
