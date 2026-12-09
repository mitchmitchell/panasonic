//! `apply_status` through the gateway's `DaemonClient` to a real `kxprovd`: the answer
//! comes back whole, and each refusal comes back as the backend error the gateway has
//! for it. One test holds the switch that keeps the daemon's plans from holding still,
//! which the whole test process shares, so the tests take turns.

use std::path::Path;
use std::time::{Duration, Instant};

use kxprov_api::{ApplyEnd, ApplyJobState, ApprovalState, PlanId, Profile, Scope, TokenId};
use kxprov_gw::daemon_client::DaemonClient;
use kxprov_mock::{
    BackendError, CallerIdentity, DaemonBackend, McpTokenIdentity, PlanChangeRequest, PlanSummary,
    ScopeSet,
};
use kxprovd::test_util::{PlansNeverStillGuard, GATEWAY_SECRET, READER_SECRET, WRITER_SECRET};
use kxtd1232::FieldKind;

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const DEADLINE: Duration = Duration::from_secs(20);
const BETWEEN_ASKS: Duration = Duration::from_millis(20);

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Running {
    _daemon: kxprovd::Daemon,
    _dir: tempfile::TempDir,
    client: std::sync::Arc<DaemonClient>,
}

async fn socket_is_there(socket: &Path) -> TestResult {
    let deadline = Instant::now() + DEADLINE;
    while !socket.exists() {
        if Instant::now() >= deadline {
            return Err(format!("no daemon socket at {}", socket.display()).into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
    Ok(())
}

async fn a_gateway_on_a_daemon() -> Result<Running, TestError> {
    let dir = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (daemon, socket) =
        kxprovd::Daemon::sim_for_tests_as_gateway_profile(dir.path(), uid, Profile::Test);
    socket_is_there(&socket).await?;
    let client = DaemonClient::connect(&socket, GATEWAY_SECRET.to_string()).await?;
    Ok(Running {
        _daemon: daemon,
        _dir: dir,
        client,
    })
}

fn with_the_token(token: &str, bearer: &str, scopes: ScopeSet) -> CallerIdentity {
    CallerIdentity::Mcp(McpTokenIdentity {
        token_id: TokenId(token.into()),
        agent_name: token.into(),
        scopes,
        bearer: bearer.into(),
    })
}

fn a_writer() -> CallerIdentity {
    with_the_token(
        "writer",
        WRITER_SECRET,
        ScopeSet::empty()
            .with(Scope::Read)
            .with(Scope::Plan)
            .with(Scope::Write),
    )
}

fn a_reader() -> CallerIdentity {
    with_the_token("reader", READER_SECRET, ScopeSet::empty().with(Scope::Read))
}

async fn planned(running: &Running) -> Result<PlanSummary, BackendError> {
    running
        .client
        .plan_change(
            &a_writer(),
            PlanChangeRequest {
                table: FieldKind::CidName.table(),
                record: 2,
                field: FieldKind::CidName.to_string(),
                new_value: "CHANGED".into(),
                base_bytes: vec![],
                new_bytes: vec![],
            },
        )
        .await
}

#[tokio::test]
async fn the_status_of_a_plan_comes_through_the_gateway_before_its_apply_and_after_it() -> TestResult
{
    let _turn = ONE_AT_A_TIME.lock().await;
    let running = a_gateway_on_a_daemon().await?;
    let plan = planned(&running).await?;

    let untouched = running
        .client
        .apply_status(&a_reader(), plan.plan_id.clone())
        .await?;
    assert_eq!(untouched.plan.plan_id, plan.plan_id);
    assert_eq!(untouched.plan.diff_hash, plan.diff_hash);
    assert_eq!(untouched.gates.profile, Profile::Test);
    assert_eq!(untouched.gates.refused_by, None);
    assert_eq!(untouched.approval.state, ApprovalState::None);
    assert_eq!(untouched.job, None);

    let job = running
        .client
        .apply_plan(&a_writer(), plan.plan_id.clone(), plan.diff_hash.clone())
        .await?;
    let deadline = Instant::now() + DEADLINE;
    let ended = loop {
        let status = running
            .client
            .apply_status(&a_reader(), plan.plan_id.clone())
            .await?;
        match status.job {
            Some(told) if told.state == ApplyJobState::Ended => break told,
            still if Instant::now() >= deadline => {
                return Err(format!("the apply was not told as ended: {still:?}").into())
            }
            _ => tokio::time::sleep(BETWEEN_ASKS).await,
        }
    };
    assert_eq!(ended.job_id, job.job_id.0);
    assert_eq!(ended.end, Some(ApplyEnd::Applied));
    Ok(())
}

#[tokio::test]
async fn each_refusal_of_the_daemon_comes_back_as_the_backend_error_for_it() -> TestResult {
    let _turn = ONE_AT_A_TIME.lock().await;
    let running = a_gateway_on_a_daemon().await?;
    let plan = planned(&running).await?;

    let unknown = running
        .client
        .apply_status(&a_reader(), PlanId::from_bytes([0; 16]))
        .await;
    assert!(
        matches!(unknown, Err(BackendError::PlanNotFound)),
        "{unknown:?}"
    );
    let with_a_bearer_the_daemon_does_not_know =
        with_the_token("reader", "not-a-token", ScopeSet::empty().with(Scope::Read));
    let refused = running
        .client
        .apply_status(&with_a_bearer_the_daemon_does_not_know, plan.plan_id)
        .await;
    assert!(refused.is_err(), "{refused:?}");
    Ok(())
}

/// The file a plan is held in, under the daemon's data directory, wherever the profile
/// puts it.
fn the_plan_file(under: &Path, plan: &PlanId) -> Result<std::path::PathBuf, TestError> {
    let name = format!("{}.json", plan.as_str());
    let mut dirs = vec![under.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.file_name().is_some_and(|n| n == name.as_str()) {
                return Ok(path);
            }
        }
    }
    Err(format!("no file of plan {}", plan.as_str()).into())
}

#[tokio::test]
async fn an_apply_s_refusals_come_back_by_their_own_codes_and_a_fault_as_internal() -> TestResult {
    let _turn = ONE_AT_A_TIME.lock().await;
    let dir = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, socket) =
        kxprovd::Daemon::sim_for_tests_as_gateway_profile(dir.path(), uid, Profile::Test);
    socket_is_there(&socket).await?;
    let client = DaemonClient::connect(&socket, GATEWAY_SECRET.to_string()).await?;
    let running = Running {
        _daemon,
        _dir: dir,
        client,
    };

    let plan = planned(&running).await?;
    let another_hash = running
        .client
        .apply_plan(
            &a_writer(),
            plan.plan_id.clone(),
            kxprov_api::DiffHash("0".repeat(64)),
        )
        .await;
    assert_eq!(another_hash.err(), Some(BackendError::PlanHashMismatch));

    running
        .client
        .apply_plan(&a_writer(), plan.plan_id.clone(), plan.diff_hash.clone())
        .await?;
    let deadline = Instant::now() + DEADLINE;
    loop {
        let status = running
            .client
            .apply_status(&a_reader(), plan.plan_id.clone())
            .await?;
        match status.job {
            Some(told) if told.state == ApplyJobState::Ended => break,
            still if Instant::now() >= deadline => {
                return Err(format!("the apply was not told as ended: {still:?}").into())
            }
            _ => tokio::time::sleep(BETWEEN_ASKS).await,
        }
    }
    let again = running
        .client
        .apply_plan(&a_writer(), plan.plan_id.clone(), plan.diff_hash.clone())
        .await;
    assert_eq!(again.err(), Some(BackendError::PlanAlreadyApplied));

    let broken = planned(&running).await?;
    std::fs::write(
        the_plan_file(running._dir.path(), &broken.plan_id)?,
        b"{ not a plan",
    )?;
    let fault = running
        .client
        .apply_plan(
            &a_writer(),
            broken.plan_id.clone(),
            broken.diff_hash.clone(),
        )
        .await;
    assert_eq!(fault.err(), Some(BackendError::Internal));

    let of_prod = planned(&running).await?;
    let held = the_plan_file(running._dir.path(), &of_prod.plan_id)?;
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&held)?)?;
    record["profile"] = serde_json::json!("prod");
    std::fs::write(&held, serde_json::to_vec(&record)?)?;
    let another_profile = running
        .client
        .apply_plan(
            &a_writer(),
            of_prod.plan_id.clone(),
            of_prod.diff_hash.clone(),
        )
        .await;
    assert_eq!(
        another_profile.err(),
        Some(BackendError::PlanProfileMismatch)
    );

    let with_a_bearer_the_daemon_does_not_know = with_the_token(
        "writer",
        "not-a-token",
        ScopeSet::empty().with(Scope::Write),
    );
    let unknown = running
        .client
        .apply_plan(
            &with_a_bearer_the_daemon_does_not_know,
            plan.plan_id.clone(),
            plan.diff_hash.clone(),
        )
        .await;
    assert_eq!(unknown.err(), Some(BackendError::Unauthorized));
    Ok(())
}

/// A plan the daemon holds and cannot read is a fault of the daemon's: the gateway
/// knows it as internal, never as an unexpected reply.
#[tokio::test]
async fn the_status_of_a_plan_that_cannot_be_read_comes_back_as_internal() -> TestResult {
    let _turn = ONE_AT_A_TIME.lock().await;
    let running = a_gateway_on_a_daemon().await?;
    let broken = planned(&running).await?;
    std::fs::write(
        the_plan_file(running._dir.path(), &broken.plan_id)?,
        b"{ not a plan",
    )?;
    let status = running
        .client
        .apply_status(&a_reader(), broken.plan_id.clone())
        .await;
    assert_eq!(status.err(), Some(BackendError::Internal));
    Ok(())
}

/// Two plans of one record made against the same base: once one is applied, the other
/// was made against records that have changed, and comes back as such.
#[tokio::test]
async fn a_plan_made_before_another_was_applied_comes_back_as_live_base_changed() -> TestResult {
    let _turn = ONE_AT_A_TIME.lock().await;
    let running = a_gateway_on_a_daemon().await?;
    let first = planned(&running).await?;
    let second = planned(&running).await?;
    running
        .client
        .apply_plan(&a_writer(), first.plan_id.clone(), first.diff_hash.clone())
        .await?;
    let deadline = Instant::now() + DEADLINE;
    loop {
        let status = running
            .client
            .apply_status(&a_reader(), first.plan_id.clone())
            .await?;
        match status.job {
            Some(told) if told.state == ApplyJobState::Ended => break,
            still if Instant::now() >= deadline => {
                return Err(format!("the apply was not told as ended: {still:?}").into())
            }
            _ => tokio::time::sleep(BETWEEN_ASKS).await,
        }
    }
    let stale = running
        .client
        .apply_plan(
            &a_writer(),
            second.plan_id.clone(),
            second.diff_hash.clone(),
        )
        .await;
    assert_eq!(stale.err(), Some(BackendError::LiveBaseChanged));
    Ok(())
}

#[tokio::test]
async fn a_plan_that_will_not_hold_still_comes_back_as_a_refusal_to_ask_again() -> TestResult {
    let _turn = ONE_AT_A_TIME.lock().await;
    let running = a_gateway_on_a_daemon().await?;
    let plan = planned(&running).await?;

    let never_still = PlansNeverStillGuard::arm();
    let refused = running
        .client
        .apply_status(&a_reader(), plan.plan_id.clone())
        .await;
    drop(never_still);
    assert!(
        matches!(refused, Err(BackendError::ApplyStatusBusy)),
        "{refused:?}"
    );

    let asked_again = running
        .client
        .apply_status(&a_reader(), plan.plan_id)
        .await?;
    assert_eq!(asked_again.job, None);
    Ok(())
}
