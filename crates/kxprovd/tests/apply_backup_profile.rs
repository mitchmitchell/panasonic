//! A prod apply through the daemon: the backup that stands behind it, and the approval
//! it keeps when it sent nothing.

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, ApiError, ApplyPlanParams, BackupInfo, BackupLine,
    FieldKindWire, OperationalMode, PlanChangeParams, PlanChangeResult, Profile, ReadFieldsParams,
    RequestBody, ResponseResult, SetModeParams, SubmitApprovalParams,
};
use kxprovd::config::Config;
use kxprovd::transition::caller_id_wire_digest;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const DEADLINE: Duration = Duration::from_secs(20);
const BETWEEN_ASKS: Duration = Duration::from_millis(25);
const ENTRY: u16 = 2;
const CHANGED: &str = "CHANGED";

async fn planned(api: &mut ApiClient) -> Result<PlanChangeResult, TestError> {
    let planned = api
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: FieldKindWire::CidName,
                    index: ENTRY,
                    value: CHANGED.into(),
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

/// One approval of `plan` for the prod profile, from the approver's token.
async fn approve(sock: &Path, plan: &PlanChangeResult) -> TestResult {
    let mut approver = ApiClient::connect(sock).await?;
    let submitted = approver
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
    match submitted {
        ResponseResult::SubmitApproval(_) => Ok(()),
        other => Err(format!("not an approval: {other:?}").into()),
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

/// Asks for the apply until it is queued, and gives the id of the job. While the plan's
/// one approval is spent, the answer is that an approval is required, so the apply is
/// queued again only once that approval has come back.
async fn queued_on_the_one_approval(
    api: &mut ApiClient,
    plan: &PlanChangeResult,
) -> Result<String, TestError> {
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

async fn listed(api: &mut ApiClient) -> Result<Vec<BackupInfo>, TestError> {
    let answer = api
        .call_auth(
            RequestBody::ListBackups,
            Some(common::bearer_auth(common::WRITER_SECRET)),
        )
        .await?;
    match answer {
        ResponseResult::ListBackups(list) => Ok(list.backups),
        other => Err(format!("not a list of backups: {other:?}").into()),
    }
}

async fn ids_listed(api: &mut ApiClient) -> Result<Vec<String>, TestError> {
    Ok(listed(api)
        .await?
        .into_iter()
        .map(|backup| backup.id)
        .collect())
}

/// The name the unit holds for the caller-ID entry the plan changes.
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
            Some(common::bearer_auth(common::WRITER_SECRET)),
        )
        .await?;
    match answer {
        ResponseResult::ReadFields(read) => match read.rows.as_slice() {
            [row] => Ok(row.value.clone()),
            rows => Err(format!("not one row: {rows:?}").into()),
        },
        other => Err(format!("not a read: {other:?}").into()),
    }
}

/// Waits until the unit holds the name the plan gives the entry.
async fn written(api: &mut ApiClient) -> TestResult {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let name = name_on_the_unit(api).await?;
        if name == CHANGED {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("the apply did not write; the unit holds {name:?}").into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
}

fn backups_of(tmp: &tempfile::TempDir, profile: Profile) -> PathBuf {
    resolve_profile_data_dir(tmp.path(), profile).join("backups")
}

/// Puts one backup in `backups` as a daemon from before the profile was recorded left
/// it: a Production backup of the simulator's tables whose metadata has no `profile`.
fn an_older_backup_in(backups: &Path) -> TestResult {
    std::fs::create_dir_all(backups)?;
    let digest = caller_id_wire_digest(&kxtd1232_sim::synthetic_db())?;
    common::write_prod_mode_backup_meta(backups, &digest);
    let mut older = 0;
    for entry in std::fs::read_dir(backups)? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "meta")
        {
            let mut json: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
            let fields = json.as_object_mut().ok_or("metadata is not an object")?;
            fields
                .remove("profile")
                .ok_or("the metadata recorded no profile")?;
            std::fs::write(&path, serde_json::to_vec_pretty(&json)?)?;
            older += 1;
        }
    }
    if older == 1 {
        Ok(())
    } else {
        Err(format!("{older} backups were put there, not one").into())
    }
}

async fn taken_now(api: &mut ApiClient) -> Result<BackupInfo, TestError> {
    let taken = api
        .call_auth(
            RequestBody::BackupNow {
                params: Default::default(),
            },
            Some(common::bearer_auth(common::WRITER_SECRET)),
        )
        .await?;
    match taken {
        ResponseResult::BackupNow(taken) => Ok(taken.backup),
        other => Err(format!("not a backup: {other:?}").into()),
    }
}

/// A daemon on the prod profile, its socket, and a client on it.
async fn prod_daemon(
    tmp: &tempfile::TempDir,
) -> Result<(kxprovd::Daemon, PathBuf, ApiClient), TestError> {
    let uid = nix::unistd::getuid().as_raw();
    let (daemon, sock) = common::init_test_daemon(tmp, uid, Profile::Prod);
    common::wait_daemon_api_ready(&sock).await;
    let api = ApiClient::connect(&sock).await?;
    Ok((daemon, sock, api))
}

#[tokio::test]
async fn a_prod_apply_with_no_backup_keeps_its_approval_and_writes_once_there_is_one() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let (_daemon, sock, mut api) = prod_daemon(&tmp).await?;
    assert!(listed(&mut api).await?.is_empty());
    let plan = planned(&mut api).await?;
    approve(&sock, &plan).await?;

    let first = queued_on_the_one_approval(&mut api, &plan).await?;
    let second = queued_on_the_one_approval(&mut api, &plan).await?;

    assert_ne!(
        first, second,
        "the first job was refused at the backup gate, so its approval went back and let a \
         second job in"
    );
    assert_ne!(name_on_the_unit(&mut api).await?, CHANGED);
    assert!(
        listed(&mut api).await?.is_empty(),
        "an apply takes no backup to get itself through"
    );

    let taken = taken_now(&mut api).await?;
    assert_eq!(taken.line, Some(BackupLine::Simulator));
    assert_eq!(ids_listed(&mut api).await?, [taken.id]);

    queued_on_the_one_approval(&mut api, &plan).await?;
    written(&mut api).await?;
    let once_it_has_written = apply(&mut api, &plan).await;
    assert!(
        !matches!(once_it_has_written, Ok(ResponseResult::Job(_))),
        "an apply that wrote spent its approval: {once_it_has_written:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_backup_from_before_the_profile_was_recorded_stands_for_prod_in_the_prod_directory(
) -> TestResult {
    let tmp = tempfile::tempdir()?;
    an_older_backup_in(&backups_of(&tmp, Profile::Prod))?;
    let (_daemon, sock, mut api) = prod_daemon(&tmp).await?;
    let [only] = <[BackupInfo; 1]>::try_from(listed(&mut api).await?)
        .map_err(|listed| format!("not one backup: {listed:?}"))?;
    assert_eq!(only.line, Some(BackupLine::Simulator));
    let plan = planned(&mut api).await?;
    approve(&sock, &plan).await?;

    queued_on_the_one_approval(&mut api, &plan).await?;

    written(&mut api).await?;
    assert_eq!(
        ids_listed(&mut api).await?,
        [only.id],
        "the older backup was enough, and the apply took none"
    );
    Ok(())
}

#[tokio::test]
async fn after_a_switch_to_prod_no_backup_in_the_test_directory_stands_until_one_is_taken_on_prod(
) -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();
    let uid = nix::unistd::getuid().as_raw();
    let mut started_on_test = Config::sim_test(root.clone(), root.join("kxprovd.sock"), uid);
    started_on_test.profile = Profile::Test;
    started_on_test.data_dir = resolve_profile_data_dir(&root, Profile::Test);
    started_on_test.goliath_target = started_on_test.data_dir.join("goliath");
    started_on_test.gates.live_writes_approved = true;
    let sock = started_on_test.socket_path.clone();
    an_older_backup_in(&backups_of(&tmp, Profile::Test))?;
    let _daemon = kxprovd::Daemon::try_for_tests_on(started_on_test)?;
    common::wait_daemon_api_ready(&sock).await;
    let mut api = ApiClient::connect(&sock).await?;
    let [older] = <[String; 1]>::try_from(ids_listed(&mut api).await?)
        .map_err(|listed| format!("not one backup: {listed:?}"))?;

    let mut admin = ApiClient::connect(&sock).await?;
    let switched = admin
        .call(RequestBody::SetMode {
            params: SetModeParams {
                mode: OperationalMode::Production,
                profile: Profile::Prod,
            },
        })
        .await?;
    assert!(
        matches!(&switched, ResponseResult::SetMode(now) if now.profile == Profile::Prod),
        "{switched:?}"
    );
    let plan = planned(&mut api).await?;
    approve(&sock, &plan).await?;

    let first = queued_on_the_one_approval(&mut api, &plan).await?;
    let second = queued_on_the_one_approval(&mut api, &plan).await?;

    assert_ne!(
        first, second,
        "the older backup in the test directory does not stand for a prod write, so the \
         first job was refused and its approval went back"
    );
    assert_ne!(name_on_the_unit(&mut api).await?, CHANGED);

    let taken_on_prod = taken_now(&mut api).await?;
    assert_ne!(
        taken_on_prod.id, older,
        "the unit has not changed, and still this is a backup of its own: the older one is \
         named by the hash of its file, as a daemon named a backup before ids were cut from \
         the tables, and this one by the digest of its tables"
    );
    let mut listed = ids_listed(&mut api).await?;
    listed.sort();
    let mut both = [taken_on_prod.id.clone(), older];
    both.sort();
    assert_eq!(listed, both, "the older one is kept and still counts");
    queued_on_the_one_approval(&mut api, &plan).await?;
    written(&mut api).await?;
    Ok(())
}

/// Switches the daemon to `mode` and `profile` as the root admin, and gives its answer.
async fn switched_to(
    admin: &mut ApiClient,
    mode: OperationalMode,
    profile: Profile,
) -> Result<ResponseResult, ApiError> {
    admin
        .call(RequestBody::SetMode {
            params: SetModeParams { mode, profile },
        })
        .await
}

#[tokio::test]
async fn a_backup_taken_on_prod_and_again_on_test_still_stands_for_a_write_on_prod() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (_daemon, sock, mut api) = prod_daemon(&tmp).await?;
    let on_prod = taken_now(&mut api).await?;
    assert_eq!(on_prod.profiles, [Profile::Prod]);

    let mut admin = ApiClient::connect(&sock).await?;
    let on_test = switched_to(&mut admin, OperationalMode::Production, Profile::Test).await?;
    assert!(
        matches!(&on_test, ResponseResult::SetMode(now) if now.profile == Profile::Test),
        "{on_test:?}"
    );
    let again = taken_now(&mut api).await?;
    assert_eq!(
        again.id, on_prod.id,
        "the unit has not changed, so it is the same backup"
    );
    assert_eq!(again.profiles, [Profile::Test, Profile::Prod]);
    let back_on_prod = switched_to(&mut admin, OperationalMode::Production, Profile::Prod).await?;
    assert!(
        matches!(&back_on_prod, ResponseResult::SetMode(now) if now.profile == Profile::Prod),
        "{back_on_prod:?}"
    );
    let [only] = <[BackupInfo; 1]>::try_from(listed(&mut api).await?)
        .map_err(|listed| format!("not one backup: {listed:?}"))?;
    assert_eq!(
        only.profiles,
        [Profile::Test, Profile::Prod],
        "the list says what the backup was taken under, so it says why prod accepts it"
    );

    let plan = planned(&mut api).await?;
    approve(&sock, &plan).await?;
    queued_on_the_one_approval(&mut api, &plan).await?;
    written(&mut api).await?;
    Ok(())
}

#[tokio::test]
async fn a_testing_backup_of_an_unchanged_unit_does_not_bar_the_way_back_to_production(
) -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (_daemon, sock, mut api) = prod_daemon(&tmp).await?;
    let in_production = taken_now(&mut api).await?;

    let mut admin = ApiClient::connect(&sock).await?;
    let to_testing = switched_to(&mut admin, OperationalMode::Testing, Profile::Test).await?;
    assert!(
        matches!(
            &to_testing,
            ResponseResult::SetMode(now)
                if now.mode == OperationalMode::Testing && now.profile == Profile::Test
        ),
        "{to_testing:?}"
    );
    let in_testing = taken_now(&mut api).await?;
    assert_eq!(
        in_testing.id, in_production.id,
        "the unit has not changed, so it is the same backup, saved again in Testing mode"
    );
    assert_eq!(in_testing.profiles, [Profile::Test, Profile::Prod]);

    let back = switched_to(&mut admin, OperationalMode::Production, Profile::Prod).await;
    assert!(
        matches!(
            &back,
            Ok(ResponseResult::SetMode(now))
                if now.mode == OperationalMode::Production && now.profile == Profile::Prod
        ),
        "the Production backup is still there for the unit to be compared with: {back:?}"
    );
    let block = backups_of(&tmp, Profile::Prod)
        .parent()
        .ok_or("the backups directory has no parent")?
        .join("transition-block.json");
    assert!(
        !block.exists(),
        "the switch set no block: {:?}",
        std::fs::read_to_string(&block)
    );

    let plan = planned(&mut api).await?;
    approve(&sock, &plan).await?;
    queued_on_the_one_approval(&mut api, &plan).await?;
    written(&mut api).await?;
    Ok(())
}
