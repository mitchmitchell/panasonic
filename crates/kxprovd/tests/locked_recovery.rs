//! LOCKED after an apply that was cut short, and LOCKED on every profile.

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, ApiError, ApplyPlanParams, FieldKindWire,
    PlanChangeParams, PlanChangeResult, Profile, RequestBody, ResponseResult,
};
use kxprovd::journal::{Journal, JournalEntry, JournalError};
use kxprovd::locked::LockedStore;
use std::path::{Path, PathBuf};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const EVERY_PROFILE: [Profile; 3] = [Profile::Sim, Profile::Test, Profile::Prod];

/// The data directory a test daemon of `profile` uses under `root`, made ready for files
/// to be put there before the daemon starts.
fn data_dir_of(root: &Path, profile: Profile) -> std::io::Result<PathBuf> {
    let dir = resolve_profile_data_dir(root, profile);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn an_apply_that_never_finished(data_dir: &Path) -> Result<String, TestError> {
    Journal::new(data_dir).append(&JournalEntry::ApplyStart {
        job_id: "job-cut-short".into(),
        plan_id: "plan".into(),
        diff_hash: "hash".into(),
        backup_id: "backup".into(),
        backup_sha256: "sha".into(),
    })?;
    Ok(std::fs::read_to_string(data_dir.join("journal.jsonl"))?)
}

async fn status_says_locked(api: &mut ApiClient) -> Result<bool, TestError> {
    match api.call(RequestBody::Status).await? {
        ResponseResult::Status(status) => Ok(status.gates.locked),
        other => Err(format!("not a status: {other:?}").into()),
    }
}

async fn planned(api: &mut ApiClient) -> Result<PlanChangeResult, TestError> {
    let planned = api
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: FieldKindWire::CidName,
                    index: 2,
                    value: "CHANGED".into(),
                },
            },
            Some(common::bearer_auth(common::WRITER_SECRET)),
        )
        .await?;
    match planned {
        ResponseResult::PlanChange(plan) => Ok(plan),
        other => Err(format!("not a plan: {other:?}").into()),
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
        Some(common::bearer_auth(common::WRITER_SECRET)),
    )
    .await
}

fn refused_as_locked(answer: &Result<ResponseResult, ApiError>) -> bool {
    matches!(answer, Err(ApiError::Remote { code, .. }) if code == "locked")
}

#[tokio::test]
async fn a_daemon_started_after_an_apply_was_cut_short_is_locked_on_every_profile() -> TestResult {
    for profile in EVERY_PROFILE {
        let tmp = tempfile::tempdir()?;
        let data_dir = data_dir_of(tmp.path(), profile)?;
        an_apply_that_never_finished(&data_dir)?;

        let uid = nix::unistd::getuid().as_raw();
        let (_daemon, sock) = common::init_test_daemon(&tmp, uid, profile);
        common::wait_daemon_api_ready(&sock).await;
        let mut api = ApiClient::connect(&sock).await?;

        assert!(status_says_locked(&mut api).await?, "{profile:?}");
        let state = LockedStore::new(&data_dir).load()?;
        assert!(state.locked, "{profile:?}: the store the write gates read");
        assert_eq!(
            state.job_id.as_deref(),
            Some("job-cut-short"),
            "{profile:?}"
        );
        assert!(
            !data_dir.join("backups").join("locked.json").exists(),
            "{profile:?}: the lock was once written beside the backups, where nothing reads it"
        );
        assert_eq!(
            std::fs::read_to_string(data_dir.join("journal.jsonl"))?,
            "",
            "{profile:?}: the journal is closed once the lock is recorded"
        );

        let plan = planned(&mut api).await?;
        let answer = apply(&mut api, &plan).await;
        assert!(refused_as_locked(&answer), "{profile:?}: {answer:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_daemon_started_with_nothing_cut_short_is_not_locked_and_applies() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let data_dir = data_dir_of(tmp.path(), Profile::Sim)?;
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, sock) = common::init_test_daemon(&tmp, uid, Profile::Sim);
    common::wait_daemon_api_ready(&sock).await;
    let mut api = ApiClient::connect(&sock).await?;

    assert!(!status_says_locked(&mut api).await?);
    assert!(!LockedStore::new(&data_dir).load()?.locked);
    let plan = planned(&mut api).await?;
    let answer = apply(&mut api, &plan).await;
    assert!(
        matches!(answer, Ok(ResponseResult::Job(_))),
        "an unlocked simulator daemon takes the apply: {answer:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_daemon_locked_while_it_runs_refuses_the_next_apply_off_the_prod_profile() -> TestResult {
    for profile in [Profile::Sim, Profile::Test] {
        let tmp = tempfile::tempdir()?;
        let data_dir = data_dir_of(tmp.path(), profile)?;
        let uid = nix::unistd::getuid().as_raw();
        let (_daemon, sock) = common::init_test_daemon(&tmp, uid, profile);
        common::wait_daemon_api_ready(&sock).await;
        let mut api = ApiClient::connect(&sock).await?;
        let plan = planned(&mut api).await?;
        assert!(!status_says_locked(&mut api).await?, "{profile:?}");

        LockedStore::new(&data_dir).set_locked("a rollback failed", Some("job-1"), 1)?;

        assert!(status_says_locked(&mut api).await?, "{profile:?}");
        let answer = apply(&mut api, &plan).await;
        assert!(refused_as_locked(&answer), "{profile:?}: {answer:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_lock_file_that_cannot_be_read_counts_as_locked_at_the_api_too() -> TestResult {
    for profile in EVERY_PROFILE {
        let tmp = tempfile::tempdir()?;
        let data_dir = data_dir_of(tmp.path(), profile)?;
        let uid = nix::unistd::getuid().as_raw();
        let (_daemon, sock) = common::init_test_daemon(&tmp, uid, profile);
        common::wait_daemon_api_ready(&sock).await;
        let mut api = ApiClient::connect(&sock).await?;
        let plan = planned(&mut api).await?;
        assert!(!status_says_locked(&mut api).await?, "{profile:?}");

        std::fs::write(data_dir.join("locked.json"), b"not json")?;

        assert!(
            status_says_locked(&mut api).await?,
            "{profile:?}: a lock that cannot be read is not an open one"
        );
        let answer = apply(&mut api, &plan).await;
        assert!(refused_as_locked(&answer), "{profile:?}: {answer:?}");
    }
    Ok(())
}

#[test]
fn a_daemon_that_cannot_record_the_lock_does_not_start() -> TestResult {
    for profile in EVERY_PROFILE {
        let tmp = tempfile::tempdir()?;
        let data_dir = data_dir_of(tmp.path(), profile)?;
        let journal_before = an_apply_that_never_finished(&data_dir)?;
        std::fs::create_dir(data_dir.join("locked.json"))?;

        let uid = nix::unistd::getuid().as_raw();
        let refused = kxprovd::Daemon::try_sim_for_tests_profile(tmp.path(), uid, profile);

        let why = match refused {
            Ok(_) => return Err(format!("{profile:?}: the daemon started unlocked").into()),
            Err(why) => why,
        };
        assert!(
            matches!(
                why.downcast_ref::<JournalError>(),
                Some(JournalError::LockNotRecorded(_))
            ),
            "{profile:?}: {why:?}"
        );
        assert_eq!(
            std::fs::read_to_string(data_dir.join("journal.jsonl"))?,
            journal_before,
            "{profile:?}: the unfinished apply is still there for the next start"
        );

        std::fs::remove_dir(data_dir.join("locked.json"))?;
        let (_daemon, _sock) =
            kxprovd::Daemon::try_sim_for_tests_profile(tmp.path(), uid, profile)?;
        assert!(
            LockedStore::new(&data_dir).load()?.locked,
            "{profile:?}: once the lock can be written, the next start records it"
        );
    }
    Ok(())
}
