//! `apply_status` while an apply waits behind another job, what asking for it leaves as
//! it was, and what it answers for a plan that will not hold still. The tests go by
//! switches and counts the whole test process shares (the hold on plan changes, the
//! list of times the simulator was opened, the switch that keeps plans from holding
//! still), so they take turns.

mod common;

use kxprov_api::{
    ApiClient, ApplyEnd, ApplyJobState, ApplyJobStatus, ApplyPlanParams, ApplyStatusParams,
    ApplyStatusResult, FieldKindWire, PlanChangeParams, PlanChangeResult, PlanId, Profile,
    RequestBody, ResponseResult, SubmitApprovalParams,
};
use kxprovd::test_util::{sim_open_holders, PlanChangeHoldGuard, PlansNeverStillGuard};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const DEADLINE: Duration = Duration::from_secs(20);
const BETWEEN_ASKS: Duration = Duration::from_millis(25);
const TIMES_ASKED: usize = 5;
const CALL_LOG_DIR: &str = "smdr";

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn writer() -> Option<kxprov_api::RequestAuth> {
    Some(common::bearer_auth(common::WRITER_SECRET))
}

async fn daemon_on(
    root: &tempfile::TempDir,
    profile: Profile,
) -> Result<(kxprovd::Daemon, PathBuf, ApiClient), TestError> {
    let uid = nix::unistd::getuid().as_raw();
    let (daemon, sock) = common::init_test_daemon(root, uid, profile);
    common::wait_daemon_api_ready(&sock).await;
    let api = ApiClient::connect(&sock).await?;
    Ok((daemon, sock, api))
}

async fn planned_as(
    api: &mut ApiClient,
    entry: u16,
    name: &str,
) -> Result<PlanChangeResult, TestError> {
    let planned = api
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: FieldKindWire::CidName,
                    index: entry,
                    value: name.into(),
                },
            },
            writer(),
        )
        .await?;
    match planned {
        ResponseResult::PlanChange(plan) => Ok(plan),
        other => Err(format!("not a plan: {other:?}").into()),
    }
}

async fn applying(api: &mut ApiClient, plan: &PlanChangeResult) -> Result<String, TestError> {
    let answer = api
        .call_auth(
            RequestBody::ApplyPlan {
                params: ApplyPlanParams {
                    plan_id: plan.plan_id.clone(),
                    diff_hash: plan.diff_hash.clone(),
                    grant: None,
                },
            },
            writer(),
        )
        .await?;
    match answer {
        ResponseResult::Job(job) => Ok(job.job_id),
        other => Err(format!("the apply was not queued: {other:?}").into()),
    }
}

async fn asked(
    api: &mut ApiClient,
    plan_id: &PlanId,
) -> Result<ResponseResult, kxprov_api::ApiError> {
    api.call_auth(
        RequestBody::ApplyStatus {
            params: ApplyStatusParams {
                plan_id: plan_id.clone(),
            },
        },
        Some(common::bearer_auth(common::READER_SECRET)),
    )
    .await
}

async fn status_of(
    api: &mut ApiClient,
    plan: &PlanChangeResult,
) -> Result<ApplyStatusResult, TestError> {
    match asked(api, &plan.plan_id).await? {
        ResponseResult::ApplyStatus(status) => Ok(status),
        other => Err(format!("not a status: {other:?}").into()),
    }
}

async fn once_ended(
    api: &mut ApiClient,
    plan: &PlanChangeResult,
    job_id: &str,
) -> Result<ApplyStatusResult, TestError> {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let status = status_of(api, plan).await?;
        let ended = status
            .job
            .as_ref()
            .is_some_and(|job| job.job_id == job_id && job.state == ApplyJobState::Ended);
        if ended {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(format!("{job_id} was not told as ended: {status:?}").into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
}

/// Waits until the daemon says a job is running and `waiting` more wait behind it.
async fn held_with(api: &mut ApiClient, waiting: u32) -> TestResult {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let answer = api.call(RequestBody::Status).await?;
        let ResponseResult::Status(status) = &answer else {
            return Err(format!("not a status: {answer:?}").into());
        };
        if status.active_job.is_some() && status.queue_depth == waiting {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(
                format!("the worker is not held with {waiting} waiting: {status:?}").into(),
            );
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
}

#[tokio::test]
async fn an_apply_that_waits_behind_another_job_is_told_as_queued_and_asking_leaves_it_so(
) -> TestResult {
    let _turn = ONE_AT_A_TIME.lock().await;
    let root = tempfile::tempdir()?;
    let (_daemon, sock, mut api) = daemon_on(&root, Profile::Test).await?;
    let plan = planned_as(&mut api, 2, "CHANGED").await?;

    let hold = PlanChangeHoldGuard::arm();
    let mut other = ApiClient::connect(&sock).await?;
    let held = tokio::spawn(async move { planned_as(&mut other, 3, "HELD").await });
    held_with(&mut api, 0).await?;

    let job_id = applying(&mut api, &plan).await?;
    held_with(&mut api, 1).await?;
    let waiting = Some(ApplyJobStatus {
        job_id: job_id.clone(),
        state: ApplyJobState::Queued,
        end: None,
        code: None,
        b0_recorded: None,
    });
    for nth in 0..TIMES_ASKED {
        let status = status_of(&mut api, &plan).await?;
        assert_eq!(
            status.job, waiting,
            "{nth}: it answers while the worker is held, so it is no job of the worker's"
        );
        assert_eq!(status.plan.applied_at_ms, None, "{nth}");
    }
    held_with(&mut api, 1).await?;

    drop(hold);
    held.await??;
    let applied = once_ended(&mut api, &plan, &job_id).await?;
    assert_eq!(
        applied.job,
        Some(ApplyJobStatus {
            job_id,
            state: ApplyJobState::Ended,
            end: Some(ApplyEnd::Applied),
            code: None,
            b0_recorded: None,
        }),
        "off prod it applied with no backup behind it, and recorded none"
    );
    Ok(())
}

/// Every file under `dir` by its path from there, with its bytes. A socket is no file.
/// The call log's own directory is left out: its reader keeps that store going by
/// itself for as long as the daemon runs, whoever asks for what.
fn files_under(dir: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, TestError> {
    let mut found = BTreeMap::new();
    let mut to_walk = vec![dir.to_path_buf()];
    while let Some(walked) = to_walk.pop() {
        for entry in std::fs::read_dir(&walked)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                if entry.file_name() != CALL_LOG_DIR {
                    to_walk.push(entry.path());
                }
            } else if kind.is_file() {
                let from_there = entry.path().strip_prefix(dir)?.to_path_buf();
                found.insert(from_there, std::fs::read(entry.path())?);
            }
        }
    }
    Ok(found)
}

/// Asks for the status of `plan`, of a plan there is none of and of a name that is no
/// plan id, [`TIMES_ASKED`] times each, and says whether the simulator was opened or a
/// file under `root` changed while it did.
async fn asking_left_it_as_it_was(
    api: &mut ApiClient,
    sock: &Path,
    root: &Path,
    plan: &PlanChangeResult,
) -> TestResult {
    let opened_before = sim_open_holders();
    let files_before = files_under(root)?;
    for _ in 0..TIMES_ASKED {
        status_of(api, plan).await?;
        let for_no_such_plan = asked(api, &PlanId::from_bytes([0; 16])).await;
        if for_no_such_plan.is_ok() {
            return Err(
                format!("a plan that is not there was answered: {for_no_such_plan:?}").into(),
            );
        }
        let not_an_id = common::request_line(
            "1",
            common::READER_SECRET,
            "apply_status",
            serde_json::json!({ "plan_id": "../outside" }),
        );
        let for_no_plan_id = common::answer_to_the_line(sock, &not_an_id).await?;
        if for_no_plan_id.ok {
            return Err(
                format!("a name that is no plan id was answered: {for_no_plan_id:?}").into(),
            );
        }
    }
    let files_after = files_under(root)?;
    if !files_before
        .keys()
        .any(|path| path.ends_with("tokens.json"))
    {
        return Err(format!(
            "the daemon's files were not found: {:?}",
            files_before.keys()
        )
        .into());
    }
    let changed: Vec<&PathBuf> = files_before
        .keys()
        .chain(files_after.keys())
        .filter(|path| files_before.get(*path) != files_after.get(*path))
        .collect();
    if !changed.is_empty() {
        return Err(format!("asking changed {changed:?}").into());
    }
    let opened_after = sim_open_holders();
    if opened_after != opened_before {
        let opened = opened_after.get(opened_before.len()..);
        return Err(format!("asking opened the line: {opened:?}").into());
    }
    Ok(())
}

#[tokio::test]
async fn asking_opens_no_line_and_changes_no_file_before_an_apply_or_after_one() -> TestResult {
    let _turn = ONE_AT_A_TIME.lock().await;
    let root = tempfile::tempdir()?;
    let (_daemon, sock, mut api) = daemon_on(&root, Profile::Prod).await?;
    let plan = planned_as(&mut api, 2, "CHANGED").await?;
    assert!(
        !sim_open_holders().is_empty(),
        "the plan was made by opening the line, so an opening is counted"
    );
    asking_left_it_as_it_was(&mut api, &sock, root.path(), &plan).await?;

    let mut approver = ApiClient::connect(&sock).await?;
    approver
        .call_auth(
            RequestBody::SubmitApproval {
                params: SubmitApprovalParams {
                    plan_id: plan.plan_id.as_str().to_string(),
                    diff_hash: plan.diff_hash.clone(),
                    profile: Profile::Prod,
                    grant: None,
                },
            },
            Some(common::bearer_auth(common::APPROVER_SECRET)),
        )
        .await?;
    asking_left_it_as_it_was(&mut api, &sock, root.path(), &plan).await?;
    assert!(
        matches!(
            status_of(&mut api, &plan).await?.approval.state,
            kxprov_api::ApprovalState::Active { .. }
        ),
        "the approval was not spent by the asking"
    );

    let refused_job = applying(&mut api, &plan).await?;
    once_ended(&mut api, &plan, &refused_job).await?;
    asking_left_it_as_it_was(&mut api, &sock, root.path(), &plan).await?;

    api.call_auth(
        RequestBody::BackupNow {
            params: Default::default(),
        },
        writer(),
    )
    .await?;
    let deadline = Instant::now() + DEADLINE;
    let job_id = loop {
        match applying(&mut api, &plan).await {
            Ok(job_id) => break job_id,
            Err(not_yet) if Instant::now() >= deadline => return Err(not_yet),
            Err(_) => tokio::time::sleep(BETWEEN_ASKS).await,
        }
    };
    let applied = once_ended(&mut api, &plan, &job_id).await?;
    assert_eq!(applied.job.and_then(|job| job.end), Some(ApplyEnd::Applied));
    asking_left_it_as_it_was(&mut api, &sock, root.path(), &plan).await?;
    Ok(())
}

#[tokio::test]
async fn a_plan_that_will_not_hold_still_is_refused_as_busy_and_is_told_once_it_does() -> TestResult
{
    let _turn = ONE_AT_A_TIME.lock().await;
    let root = tempfile::tempdir()?;
    let (_daemon, _sock, mut api) = daemon_on(&root, Profile::Test).await?;
    let plan = planned_as(&mut api, 2, "CHANGED").await?;
    let before = status_of(&mut api, &plan).await?;

    let never_still = PlansNeverStillGuard::arm();
    for nth in 0..TIMES_ASKED {
        match asked(&mut api, &plan.plan_id).await {
            Err(kxprov_api::ApiError::Remote { code, message, .. }) => {
                assert_eq!(
                    code,
                    kxprov_api::ApiErrorCode::ApplyStatusBusy.as_str(),
                    "{nth}: {message}"
                );
                assert_eq!(
                    message, "the plan's apply changed while its status was read; ask again",
                    "{nth}"
                );
            }
            other => return Err(format!("{nth}: not refused as busy: {other:?}").into()),
        }
    }
    drop(never_still);

    let after = status_of(&mut api, &plan).await?;
    assert_eq!(
        after, before,
        "the same request, sent again once the plan holds still, is answered as before"
    );
    assert_eq!(after.job, None);
    Ok(())
}
