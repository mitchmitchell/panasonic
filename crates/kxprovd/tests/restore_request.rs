//! `restore` through the daemon's socket: the frames an apply wrote are put back from
//! its B0, on a daemon that is not locked and on one that is, and what is refused.

mod common;

use kxprov_api::{
    ApiClient, ApiError, ApplyEnd, ApplyJobState, ApplyPlanParams, ApplyStatusParams,
    ApplyStatusResult, BackupInfo, BackupNowParams, FieldKindWire, PlanChangeParams,
    PlanChangeResult, Profile, ReadFieldsParams, RequestAuth, RequestBody, ResponseResult,
    RestoreParams, RestoreResult,
};
use kxprovd::locked::LockedStore;
use std::path::PathBuf;
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const DEADLINE: Duration = Duration::from_secs(20);
const BETWEEN_ASKS: Duration = Duration::from_millis(25);
const ENTRY: u16 = 2;
const CHANGED: &str = "CHANGED";

struct Running {
    _daemon: kxprovd::Daemon,
    root: tempfile::TempDir,
    api: ApiClient,
}

impl Running {
    fn data_dir(&self, profile: Profile) -> PathBuf {
        kxprov_api::resolve_profile_data_dir(self.root.path(), profile)
    }
}

/// A daemon on the simulator under `profile`, where the peer that connects is the admin.
async fn daemon_on(profile: Profile) -> Result<Running, TestError> {
    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (daemon, sock) = common::init_test_daemon(&root, uid, profile);
    common::wait_daemon_api_ready(&sock).await;
    let api = ApiClient::connect(&sock).await?;
    Ok(Running {
        _daemon: daemon,
        root,
        api,
    })
}

fn writer() -> Option<RequestAuth> {
    Some(common::bearer_auth(common::WRITER_SECRET))
}

fn reader() -> Option<RequestAuth> {
    Some(common::bearer_auth(common::READER_SECRET))
}

async fn name_on_the_unit(api: &mut ApiClient) -> Result<String, TestError> {
    let answer = api
        .call_auth(
            RequestBody::ReadFields {
                params: ReadFieldsParams {
                    kind: FieldKindWire::CidName,
                    first: ENTRY,
                    count: 1,
                },
            },
            writer(),
        )
        .await?;
    match answer {
        ResponseResult::ReadFields(read) => match read.rows.as_slice() {
            [row] => row
                .value
                .clone()
                .ok_or_else(|| "a caller-ID row is shown".into()),
            rows => Err(format!("not one row: {rows:?}").into()),
        },
        other => Err(format!("not a read: {other:?}").into()),
    }
}

async fn backup_now(api: &mut ApiClient) -> Result<BackupInfo, TestError> {
    match api
        .call_auth(
            RequestBody::BackupNow {
                params: BackupNowParams::default(),
            },
            writer(),
        )
        .await?
    {
        ResponseResult::BackupNow(taken) => Ok(taken.backup),
        other => Err(format!("not a backup: {other:?}").into()),
    }
}

async fn planned(api: &mut ApiClient) -> Result<PlanChangeResult, TestError> {
    match api
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: FieldKindWire::CidName,
                    index: ENTRY,
                    value: CHANGED.into(),
                },
            },
            writer(),
        )
        .await?
    {
        ResponseResult::PlanChange(plan) => Ok(plan),
        other => Err(format!("not a plan: {other:?}").into()),
    }
}

/// Asks for the apply of `plan` until it is queued, and gives the id of its job.
async fn applying(api: &mut ApiClient, plan: &PlanChangeResult) -> Result<String, TestError> {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let answer = apply(api, plan).await;
        if let Ok(ResponseResult::Job(job)) = answer {
            return Ok(job.job_id);
        }
        if Instant::now() >= deadline {
            return Err(format!("the apply was not queued; the last answer was {answer:?}").into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
}

async fn apply(api: &mut ApiClient, plan: &PlanChangeResult) -> Result<ResponseResult, ApiError> {
    api.call_auth(
        RequestBody::ApplyPlan {
            params: ApplyPlanParams {
                plan_id: plan.plan_id.clone(),
                diff_hash: plan.diff_hash.clone(),
                grant: None,
            },
        },
        writer(),
    )
    .await
}

async fn status_of(
    api: &mut ApiClient,
    plan: &PlanChangeResult,
) -> Result<ApplyStatusResult, TestError> {
    match api
        .call_auth(
            RequestBody::ApplyStatus {
                params: ApplyStatusParams {
                    plan_id: plan.plan_id.clone(),
                },
            },
            reader(),
        )
        .await?
    {
        ResponseResult::ApplyStatus(status) => Ok(status),
        other => Err(format!("not a status: {other:?}").into()),
    }
}

/// Waits until the apply `job_id` of `plan` has ended, checks that it applied and
/// recorded `b0` as its B0, and gives the id the write log keeps it under.
async fn applied(
    api: &mut ApiClient,
    plan: &PlanChangeResult,
    job_id: &str,
    b0: &BackupInfo,
) -> Result<String, TestError> {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let status = status_of(api, plan).await?;
        if let Some(job) = status.job.as_ref().filter(|job| job.job_id == job_id) {
            if job.state == ApplyJobState::Ended {
                assert_eq!(job.end, Some(ApplyEnd::Applied), "{job:?}");
                assert_eq!(job.b0_recorded.as_deref(), Some(b0.id.as_str()), "{job:?}");
                return job
                    .apply_id
                    .clone()
                    .ok_or_else(|| format!("no apply id is told: {job:?}").into());
            }
        }
        if Instant::now() >= deadline {
            return Err(format!("{job_id} did not end: {status:?}").into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
}

async fn restore(
    api: &mut ApiClient,
    backup_id: &str,
    apply_ids: &[&str],
    auth: Option<RequestAuth>,
) -> Result<ResponseResult, ApiError> {
    api.call_auth(
        RequestBody::Restore {
            params: RestoreParams {
                backup_id: backup_id.into(),
                apply_ids: apply_ids.iter().map(|id| (*id).to_string()).collect(),
            },
        },
        auth,
    )
    .await
}

fn restored(answer: Result<ResponseResult, ApiError>) -> Result<RestoreResult, TestError> {
    match answer? {
        ResponseResult::Restore(done) => Ok(done),
        other => Err(format!("not a restore: {other:?}").into()),
    }
}

fn refused(answer: &Result<ResponseResult, ApiError>) -> Option<(&str, &str)> {
    match answer {
        Err(ApiError::Remote { code, message, .. }) => Some((code.as_str(), message.as_str())),
        _ => None,
    }
}

/// B0, then an apply of the plan that changes the entry, and the id the write log keeps
/// that apply under.
async fn b0_and_an_apply(
    api: &mut ApiClient,
) -> Result<(BackupInfo, PlanChangeResult, String), TestError> {
    let b0 = backup_now(api).await?;
    let plan = planned(api).await?;
    let job_id = applying(api, &plan).await?;
    let apply_id = applied(api, &plan, &job_id, &b0).await?;
    assert_eq!(name_on_the_unit(api).await?, CHANGED);
    Ok((b0, plan, apply_id))
}

#[tokio::test]
async fn a_restore_puts_back_what_an_apply_wrote_and_a_backup_after_it_is_b0() -> TestResult {
    for profile in [Profile::Test, Profile::Prod] {
        let mut running = daemon_on(profile).await?;
        let api = &mut running.api;
        let before = name_on_the_unit(api).await?;
        let (b0, _plan, apply_id) = b0_and_an_apply(api).await?;

        let done = restored(restore(api, &b0.id, &[&apply_id], writer()).await)?;
        assert_eq!(done.restored_from, b0.id, "{profile:?}");
        assert!(done.frames >= 1, "{profile:?}: {done:?}");
        assert_ne!(done.restore_id, apply_id, "{profile:?}");
        assert_eq!(name_on_the_unit(api).await?, before, "{profile:?}");

        let b1 = backup_now(api).await?;
        assert_eq!(b1.id, b0.id, "{profile:?}: B1 holds what B0 holds");
    }
    Ok(())
}

#[tokio::test]
async fn a_locked_daemon_refuses_an_apply_but_runs_a_restore_and_stays_locked() -> TestResult {
    let mut running = daemon_on(Profile::Test).await?;
    let before = name_on_the_unit(&mut running.api).await?;
    let (b0, plan, apply_id) = b0_and_an_apply(&mut running.api).await?;
    let locked = LockedStore::new(&running.data_dir(Profile::Test));
    locked.set_locked("a test locks the daemon", Some("j1"), 1)?;
    let api = &mut running.api;

    let another = planned(api).await?;
    let answer = apply(api, &another).await;
    assert_eq!(
        refused(&answer).map(|(code, _)| code),
        Some(kxprov_api::ApiErrorCode::Locked.as_str()),
        "{answer:?}"
    );

    let done = restored(restore(api, &b0.id, &[&apply_id], writer()).await)?;
    assert_eq!(done.restored_from, b0.id);
    assert_eq!(name_on_the_unit(api).await?, before);
    assert!(
        status_of(api, &plan).await?.gates.locked,
        "a restore does not clear LOCKED; only unlock does"
    );
    Ok(())
}

#[tokio::test]
async fn a_restore_needs_the_write_scope_and_names_an_apply_the_write_log_holds() -> TestResult {
    let mut running = daemon_on(Profile::Test).await?;
    let api = &mut running.api;
    let (b0, _plan, apply_id) = b0_and_an_apply(api).await?;

    let as_reader = restore(api, &b0.id, &[&apply_id], reader()).await;
    assert_eq!(
        refused(&as_reader).map(|(code, _)| code),
        Some(kxprov_api::ApiErrorCode::Forbidden.as_str()),
        "{as_reader:?}"
    );
    let unnamed = restore(api, &b0.id, &[&apply_id], None).await;
    assert_eq!(
        refused(&unnamed).map(|(code, _)| code),
        Some(kxprov_api::ApiErrorCode::TokenRequired.as_str()),
        "{unnamed:?}"
    );
    let unknown = restore(api, &b0.id, &["no-such-apply"], writer()).await;
    assert!(
        refused(&unknown).is_some_and(|(code, message)| code
            == kxprov_api::ApiErrorCode::Internal.as_str()
            && message.contains("no-such-apply")),
        "{unknown:?}"
    );
    let none = restore(api, &b0.id, &[], writer()).await;
    assert!(
        refused(&none).is_some_and(|(_, message)| message.contains("nothing to restore")),
        "{none:?}"
    );
    let unknown_backup = restore(api, "0000000000000000", &[&apply_id], writer()).await;
    assert!(
        refused(&unknown_backup).is_some_and(|(code, message)| code
            == kxprov_api::ApiErrorCode::Internal.as_str()
            && message.contains("the backup is refused")
            && message.contains("0000000000000000")),
        "{unknown_backup:?}"
    );

    assert_eq!(
        name_on_the_unit(api).await?,
        CHANGED,
        "nothing refused wrote anything"
    );
    Ok(())
}
