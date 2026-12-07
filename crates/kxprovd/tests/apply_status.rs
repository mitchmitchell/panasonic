//! `apply_status` through the daemon: what it tells of a plan before, during and after
//! an apply, under which gates, and what it never tells.

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, ApiError, ApplyEnd, ApplyGates, ApplyJobState,
    ApplyJobStatus, ApplyPlanParams, ApplyStatusParams, ApplyStatusResult, ApprovalState,
    ApprovalStatus, B0Backup, B0Expected, B0Refusal, BackupInfo, BackupLine, BackupNowParams,
    FieldKindWire, GateRefusal, OperationalMode, PlanChangeParams, PlanChangeResult, PlanId,
    Profile, ReadFieldsParams, RequestBody, ResponseResult, SetModeParams, SubmitApprovalParams,
};
use kxprovd::config::{Config, TransportKind};
use kxprovd::locked::LockedStore;
use kxprovd::test_util::GATEWAY_SECRET;
use kxprovd::transition::TransitionBlockStore;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const DEADLINE: Duration = Duration::from_secs(20);
const BETWEEN_ASKS: Duration = Duration::from_millis(25);
const ENTRY: u16 = 2;
const CHANGED: &str = "CHANGED";
const EARLIER: &str = "EARLIER";
const NOTE: &str = "BEFORE THE MOVE";

struct Running {
    _daemon: kxprovd::Daemon,
    root: tempfile::TempDir,
    sock: PathBuf,
    api: ApiClient,
}

impl Running {
    fn data_dir(&self, profile: Profile) -> PathBuf {
        resolve_profile_data_dir(self.root.path(), profile)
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
        sock,
        api,
    })
}

/// A daemon started on `config`, which the test put together.
async fn daemon_with(root: tempfile::TempDir, config: Config) -> Result<Running, TestError> {
    let sock = config.socket_path.clone();
    let daemon = kxprovd::Daemon::try_for_tests_on(config)?;
    common::wait_daemon_api_ready(&sock).await;
    let api = ApiClient::connect(&sock).await?;
    Ok(Running {
        _daemon: daemon,
        root,
        sock,
        api,
    })
}

/// The config of a test daemon under `profile` whose data is in `root`.
fn config_in(root: &Path, profile: Profile) -> Config {
    let uid = nix::unistd::getuid().as_raw();
    let mut config = Config::sim_test(root.to_path_buf(), root.join("kxprovd.sock"), uid);
    config.profile = profile;
    config.data_dir = resolve_profile_data_dir(root, profile);
    config.goliath_target = config.data_dir.join("goliath");
    config
}

fn writer() -> Option<kxprov_api::RequestAuth> {
    Some(common::bearer_auth(common::WRITER_SECRET))
}

/// A plan that gives the caller-ID entry `entry` the name `name`.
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

async fn planned(api: &mut ApiClient) -> Result<PlanChangeResult, TestError> {
    planned_as(api, ENTRY, CHANGED).await
}

async fn approve(sock: &Path, plan: &PlanChangeResult) -> TestResult {
    let mut approver = ApiClient::connect(sock).await?;
    let submitted = approver
        .call_auth(
            RequestBody::SubmitApproval {
                params: SubmitApprovalParams {
                    plan_id: plan.plan_id.as_str().to_string(),
                    diff_hash: plan.diff_hash.clone(),
                    profile: Profile::Prod,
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

/// Asks for the apply until it is queued, and gives the id of its job.
async fn applying(api: &mut ApiClient, plan: &PlanChangeResult) -> Result<String, TestError> {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let answer = api
            .call_auth(
                RequestBody::ApplyPlan {
                    params: ApplyPlanParams {
                        plan_id: plan.plan_id.clone(),
                        diff_hash: plan.diff_hash.clone(),
                    },
                },
                writer(),
            )
            .await;
        if let Ok(ResponseResult::Job(job)) = answer {
            return Ok(job.job_id);
        }
        if Instant::now() >= deadline {
            return Err(format!("the apply was not queued; the last answer was {answer:?}").into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
}

async fn taken_with_a_note(api: &mut ApiClient) -> Result<BackupInfo, TestError> {
    let taken = api
        .call_auth(
            RequestBody::BackupNow {
                params: BackupNowParams {
                    note: Some(NOTE.into()),
                },
            },
            writer(),
        )
        .await?;
    match taken {
        ResponseResult::BackupNow(taken) => Ok(taken.backup),
        other => Err(format!("not a backup: {other:?}").into()),
    }
}

async fn asked_as(
    api: &mut ApiClient,
    plan_id: &PlanId,
    auth: Option<kxprov_api::RequestAuth>,
) -> Result<ResponseResult, ApiError> {
    api.call_auth(
        RequestBody::ApplyStatus {
            params: ApplyStatusParams {
                plan_id: plan_id.clone(),
            },
        },
        auth,
    )
    .await
}

/// What the daemon answers to an `apply_status` whose params are `params`, sent as a
/// line under the id `id`: the id the answer comes under, and its error.
async fn answered_to_the_params(
    sock: &Path,
    id: &str,
    params: serde_json::Value,
) -> Result<(String, Option<(String, String)>), TestError> {
    let line = common::request_line(id, common::WRITER_SECRET, "apply_status", params);
    let answer = common::answer_to_the_line(sock, &line).await?;
    Ok((
        answer.id,
        answer.error.map(|error| (error.code, error.message)),
    ))
}

/// The status of `plan`, asked for with the reader's token: read is all it takes.
async fn status_of(
    api: &mut ApiClient,
    plan: &PlanChangeResult,
) -> Result<ApplyStatusResult, TestError> {
    let reader = Some(common::bearer_auth(common::READER_SECRET));
    match asked_as(api, &plan.plan_id, reader).await? {
        ResponseResult::ApplyStatus(status) => Ok(status),
        other => Err(format!("not a status: {other:?}").into()),
    }
}

/// Waits until the job `job_id` is told as ended, and gives the status that tells it.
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

fn now_ms() -> Result<u64, TestError> {
    let since_the_epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(u64::try_from(since_the_epoch.as_millis())?)
}

fn refused_with(answer: &Result<ResponseResult, ApiError>) -> Option<(&str, &str)> {
    match answer {
        Err(ApiError::Remote { code, message }) => Some((code.as_str(), message.as_str())),
        _ => None,
    }
}

fn the_backup(taken: &BackupInfo) -> Option<B0Expected> {
    Some(B0Expected::Backup(B0Backup {
        backup_id: taken.id.clone(),
        taken_at_ms: taken.created_at_ms,
        label: Some(NOTE.into()),
    }))
}

#[tokio::test]
async fn off_prod_a_plan_needs_no_approval_and_its_apply_records_the_backup_there_is() -> TestResult
{
    let mut on_test = daemon_on(Profile::Test).await?;
    let api = &mut on_test.api;
    let plan = planned(api).await?;

    let untouched = status_of(api, &plan).await?;
    assert_eq!(untouched.plan.plan_id, plan.plan_id);
    assert_eq!(untouched.plan.diff_hash, plan.diff_hash);
    assert_eq!(untouched.plan.profile, Profile::Test);
    assert_eq!(untouched.plan.expires_at_ms, plan.expires_at_ms);
    assert_eq!(untouched.plan.applied_at_ms, None);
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
        },
        "live writes are not approved, and on the simulator off prod that refuses nothing"
    );
    assert_eq!(
        untouched.approval,
        ApprovalStatus {
            required: false,
            state: ApprovalState::None,
        }
    );
    assert_eq!(
        untouched.b0_expected, None,
        "there is no backup, and off prod none is asked for"
    );
    assert_eq!(untouched.job, None);

    let taken = taken_with_a_note(api).await?;
    assert_eq!(status_of(api, &plan).await?.b0_expected, the_backup(&taken));

    let job_id = applying(api, &plan).await?;
    let applied = once_ended(api, &plan, &job_id).await?;
    assert_eq!(
        applied.job,
        Some(ApplyJobStatus {
            job_id,
            state: ApplyJobState::Ended,
            end: Some(ApplyEnd::Applied),
            code: None,
            b0_recorded: Some(taken.id.clone()),
        })
    );
    assert!(
        applied.plan.applied_at_ms.is_some(),
        "the plan is recorded as applied: {:?}",
        applied.plan
    );
    assert_eq!(applied.approval, untouched.approval);
    Ok(())
}

#[tokio::test]
async fn on_prod_the_status_follows_the_approval_and_the_backup_through_two_applies() -> TestResult
{
    let mut on_prod = daemon_on(Profile::Prod).await?;
    let sock = on_prod.sock.clone();
    let api = &mut on_prod.api;
    let plan = planned(api).await?;

    let untouched = status_of(api, &plan).await?;
    assert_eq!(untouched.gates.profile, Profile::Prod);
    assert_eq!(untouched.gates.refused_by, None);
    assert_eq!(
        untouched.approval,
        ApprovalStatus {
            required: true,
            state: ApprovalState::None,
        }
    );
    assert_eq!(
        untouched.b0_expected,
        Some(B0Expected::Refused {
            refused: B0Refusal::NoBackup
        })
    );
    assert_eq!(untouched.job, None);

    let before_it_was_given = now_ms()?;
    approve(&sock, &plan).await?;
    let approved = status_of(api, &plan).await?.approval;
    assert!(
        matches!(
            approved,
            ApprovalStatus {
                required: true,
                state: ApprovalState::Active { expires_at_ms },
            } if expires_at_ms > before_it_was_given
        ),
        "an approval that can be used, with when it runs out: {approved:?}"
    );

    let refused_job = applying(api, &plan).await?;
    let refused = once_ended(api, &plan, &refused_job).await?;
    assert_eq!(
        refused.job,
        Some(ApplyJobStatus {
            job_id: refused_job.clone(),
            state: ApplyJobState::Ended,
            end: Some(ApplyEnd::NothingSent),
            code: Some("apply".into()),
            b0_recorded: None,
        }),
        "the job was turned away at the backup gate, before it logged an intent, with the \
         code such a job reports"
    );
    assert_eq!(
        refused.b0_expected, untouched.b0_expected,
        "and the status goes on saying which gate that was"
    );
    assert_eq!(refused.plan.applied_at_ms, None);
    assert_eq!(
        refused.approval, approved,
        "nothing was sent, so the approval went back as it was"
    );

    let taken = taken_with_a_note(api).await?;
    assert_eq!(status_of(api, &plan).await?.b0_expected, the_backup(&taken));

    let job_id = applying(api, &plan).await?;
    assert_ne!(job_id, refused_job);
    let applied = once_ended(api, &plan, &job_id).await?;
    assert_eq!(
        applied.job,
        Some(ApplyJobStatus {
            job_id,
            state: ApplyJobState::Ended,
            end: Some(ApplyEnd::Applied),
            code: None,
            b0_recorded: Some(taken.id.clone()),
        })
    );
    assert!(applied.plan.applied_at_ms.is_some(), "{:?}", applied.plan);
    assert_eq!(
        applied.approval,
        ApprovalStatus {
            required: true,
            state: ApprovalState::Consumed,
        }
    );
    Ok(())
}

#[tokio::test]
async fn a_name_that_is_not_a_whole_plan_id_is_refused_and_an_unknown_plan_is_not_found(
) -> TestResult {
    let mut on_test = daemon_on(Profile::Test).await?;
    let outside = on_test.root.path().join("outside.json");
    std::fs::write(&outside, b"{}")?;
    let plan = planned(&mut on_test.api).await?;
    let sock = on_test.sock.clone();
    let whole = plan.plan_id.as_str();
    let up_and_out = format!("../../{}", "outside");
    let prefix = &whole[..8];
    let in_upper_case = whole.to_ascii_uppercase();
    let not_a_plan_id = Some((
        "invalid_plan_id".to_owned(),
        "plan_id must be the plan's whole id: 32 hex digits in lower case".to_owned(),
    ));

    for not_an_id in [
        json!(""),
        json!(prefix),
        json!(in_upper_case),
        json!(up_and_out),
        json!("."),
        json!(7),
        json!(null),
        json!([whole]),
    ] {
        let answered =
            answered_to_the_params(&sock, "request-7", json!({ "plan_id": not_an_id })).await?;
        assert_eq!(
            answered,
            ("request-7".to_owned(), not_a_plan_id.clone()),
            "{not_an_id:?}"
        );
    }

    let with_no_plan_id = answered_to_the_params(&sock, "request-8", json!({})).await?;
    assert_eq!(with_no_plan_id.0, "request-8");
    let refused_as = |answered: &(String, Option<(String, String)>)| {
        answered.1.as_ref().map(|(code, _)| code.clone())
    };
    assert_eq!(
        refused_as(&with_no_plan_id).as_deref(),
        Some("bad_request"),
        "{with_no_plan_id:?}"
    );

    for no_envelope in [
        r#"{"method":"apply_status","params":{"plan_id":"../../outside"}}"#.to_owned(),
        r#"{"id":7,"method":"apply_status","params":{"plan_id":"../../outside"}}"#.to_owned(),
        "not json".to_owned(),
    ] {
        let answer = common::answer_to_the_line(&sock, &no_envelope).await?;
        assert_eq!(answer.id, "0", "{no_envelope}");
        assert_eq!(
            answer.error.map(|error| error.code).as_deref(),
            Some("bad_request"),
            "{no_envelope}"
        );
    }

    let api = &mut on_test.api;
    let no_such_plan = PlanId::from_bytes([0; 16]);
    let unknown = asked_as(api, &no_such_plan, writer()).await;
    assert_eq!(
        refused_with(&unknown),
        Some(("plan_not_found", "plan not found")),
        "{unknown:?}"
    );
    let root = on_test.root.path().display().to_string();
    let for_a_name_that_is_no_id =
        answered_to_the_params(&sock, "request-9", json!({ "plan_id": up_and_out })).await?;
    for said in [
        format!("{for_a_name_that_is_no_id:?}"),
        format!("{:?}", asked_as(api, &no_such_plan, writer()).await),
    ] {
        assert!(!said.contains(&root), "a refusal names no path: {said}");
        assert!(!said.contains(".json"), "a refusal names no file: {said}");
    }
    Ok(())
}

#[tokio::test]
async fn a_plan_file_that_does_not_read_is_told_as_that_and_no_more() -> TestResult {
    let mut on_test = daemon_on(Profile::Test).await?;
    let plan = planned(&mut on_test.api).await?;
    let stored = on_test
        .data_dir(Profile::Test)
        .join("plans")
        .join(format!("{}.json", plan.plan_id.as_str()));
    assert!(stored.is_file(), "{}", stored.display());
    std::fs::write(&stored, b"not json")?;

    let answer = asked_as(&mut on_test.api, &plan.plan_id, writer()).await;
    assert_eq!(
        refused_with(&answer),
        Some(("plan", "the plan could not be read")),
        "the cause would name the file: {answer:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_record_of_applies_that_does_not_read_is_an_error_and_not_a_plan_with_no_apply(
) -> TestResult {
    for (record, code, message) in [
        (
            "write-log.jsonl",
            "write_log",
            "the write log could not be read",
        ),
        (
            "apply-audit.jsonl",
            "apply_audit",
            "the apply audit could not be read",
        ),
    ] {
        let mut on_test = daemon_on(Profile::Test).await?;
        let plan = planned(&mut on_test.api).await?;
        let job_id = applying(&mut on_test.api, &plan).await?;
        once_ended(&mut on_test.api, &plan, &job_id).await?;
        let file = on_test.data_dir(Profile::Test).join(record);
        assert!(file.is_file(), "the apply left {}", file.display());
        std::fs::write(&file, b"not json\n")?;

        let answer = asked_as(&mut on_test.api, &plan.plan_id, writer()).await;
        assert_eq!(
            refused_with(&answer),
            Some((code, message)),
            "{record}: {answer:?}"
        );
    }
    Ok(())
}

/// Sets every `expires_at_ms` in `book` to `at`.
fn run_out_at(book: &mut serde_json::Value, at: u64) {
    match book {
        serde_json::Value::Object(fields) => {
            for (name, value) in fields {
                if name == "expires_at_ms" {
                    *value = at.into();
                } else {
                    run_out_at(value, at);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                run_out_at(item, at);
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn an_approval_that_has_run_out_is_told_as_none_and_lets_no_apply_through() -> TestResult {
    let mut on_prod = daemon_on(Profile::Prod).await?;
    let sock = on_prod.sock.clone();
    taken_with_a_note(&mut on_prod.api).await?;
    let plan = planned(&mut on_prod.api).await?;
    approve(&sock, &plan).await?;
    let given = status_of(&mut on_prod.api, &plan).await?.approval;
    assert!(
        matches!(given.state, ApprovalState::Active { .. }),
        "{given:?}"
    );

    let file = on_prod.data_dir(Profile::Prod).join("approvals.json");
    let mut book: serde_json::Value = serde_json::from_slice(&std::fs::read(&file)?)?;
    let a_moment_ago = now_ms()?.saturating_sub(1);
    run_out_at(&mut book, a_moment_ago);
    std::fs::write(&file, serde_json::to_vec_pretty(&book)?)?;

    assert_eq!(
        status_of(&mut on_prod.api, &plan).await?.approval,
        ApprovalStatus {
            required: true,
            state: ApprovalState::None,
        },
        "it ran out a moment ago, by the daemon's clock and not by a time of zero"
    );
    let apply = on_prod
        .api
        .call_auth(
            RequestBody::ApplyPlan {
                params: ApplyPlanParams {
                    plan_id: plan.plan_id.clone(),
                    diff_hash: plan.diff_hash.clone(),
                },
            },
            writer(),
        )
        .await;
    assert!(
        matches!(apply, Ok(ResponseResult::ApplyApprovalRequired(_))),
        "an apply is sent back for an approval by the same book: {apply:?}"
    );
    assert_eq!(status_of(&mut on_prod.api, &plan).await?.job, None);
    Ok(())
}

#[tokio::test]
async fn an_approval_book_that_does_not_read_is_an_error_and_not_a_plan_with_no_approval(
) -> TestResult {
    let mut on_prod = daemon_on(Profile::Prod).await?;
    let sock = on_prod.sock.clone();
    let plan = planned(&mut on_prod.api).await?;
    approve(&sock, &plan).await?;
    let book = on_prod.data_dir(Profile::Prod).join("approvals.json");
    assert!(book.is_file(), "the approval left {}", book.display());
    std::fs::write(&book, b"not json")?;

    let answer = asked_as(&mut on_prod.api, &plan.plan_id, writer()).await;
    assert_eq!(
        refused_with(&answer),
        Some(("approvals", "the approval book could not be read")),
        "{answer:?}"
    );
    Ok(())
}

#[tokio::test]
async fn the_gateway_peer_needs_a_bearer_and_any_token_with_read_is_enough() -> TestResult {
    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, sock) =
        kxprovd::Daemon::sim_for_tests_as_gateway_profile(root.path(), uid, Profile::Test);
    let deadline = Instant::now() + DEADLINE;
    while !sock.exists() {
        if Instant::now() >= deadline {
            return Err("no daemon socket".into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
    let mut api = ApiClient::connect(&sock).await?;
    let plan = planned(&mut api).await?;
    let id = &plan.plan_id;

    let with_none = asked_as(&mut api, id, None).await;
    assert_eq!(
        refused_with(&with_none).map(|(code, _)| code),
        Some("token_required"),
        "{with_none:?}"
    );
    let with_a_wrong_one = asked_as(&mut api, id, Some(common::bearer_auth("not-a-token"))).await;
    assert!(
        refused_with(&with_a_wrong_one).is_some(),
        "{with_a_wrong_one:?}"
    );
    for secret in [
        common::READER_SECRET,
        GATEWAY_SECRET,
        common::WRITER_SECRET,
        common::APPROVER_SECRET,
    ] {
        let answer = asked_as(&mut api, id, Some(common::bearer_auth(secret))).await;
        assert!(
            matches!(&answer, Ok(ResponseResult::ApplyStatus(status)) if status.plan.plan_id == plan.plan_id),
            "{secret}: {answer:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn one_plan_is_told_nothing_of_another() -> TestResult {
    let mut on_test = daemon_on(Profile::Test).await?;
    let api = &mut on_test.api;
    let waits = planned_as(api, ENTRY, CHANGED).await?;
    let applies = planned_as(api, ENTRY + 1, CHANGED).await?;
    assert_ne!(waits.plan_id, applies.plan_id);

    let job_id = applying(api, &applies).await?;
    once_ended(api, &applies, &job_id).await?;

    let of_the_other = status_of(api, &waits).await?;
    assert_eq!(of_the_other.job, None);
    assert_eq!(of_the_other.plan.applied_at_ms, None);
    let said = serde_json::to_string(&of_the_other)?;
    assert!(!said.contains(applies.plan_id.as_str()), "{said}");
    assert!(!said.contains(&applies.diff_hash.0), "{said}");
    Ok(())
}

/// The name the unit holds for the entry the plan changes.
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
            [row] => Ok(row.value.clone()),
            rows => Err(format!("not one row: {rows:?}").into()),
        },
        other => Err(format!("not a read: {other:?}").into()),
    }
}

#[tokio::test]
async fn a_reply_holds_no_secret_no_token_no_path_and_no_byte_of_the_change() -> TestResult {
    let mut on_prod = daemon_on(Profile::Prod).await?;
    let sock = on_prod.sock.clone();
    let root = on_prod.root.path().display().to_string();
    let api = &mut on_prod.api;
    taken_with_a_note(api).await?;
    let first = planned_as(api, ENTRY, EARLIER).await?;
    approve(&sock, &first).await?;
    let job_id = applying(api, &first).await?;
    once_ended(api, &first, &job_id).await?;
    assert_eq!(name_on_the_unit(api).await?, EARLIER);

    let plan = planned(api).await?;
    approve(&sock, &plan).await?;
    let mut replies = vec![serde_json::to_string(&status_of(api, &plan).await?)?];
    let job_id = applying(api, &plan).await?;
    replies.push(serde_json::to_string(
        &once_ended(api, &plan, &job_id).await?,
    )?);
    assert_eq!(name_on_the_unit(api).await?, CHANGED);

    let records = resolve_profile_data_dir(on_prod.root.path(), Profile::Prod);
    for (record, names) in [
        (
            "write-log.jsonl",
            [
                r#""by":"token:writer""#,
                r#""approved_by":"token:approver""#,
            ]
            .as_slice(),
        ),
        ("apply-audit.jsonl", [r#""by":"token:writer""#].as_slice()),
    ] {
        let held = std::fs::read_to_string(records.join(record))?;
        for name in names {
            assert!(
                held.contains(name),
                "{record} is where a token is named, and it does not say {name}"
            );
        }
    }

    for reply in &replies {
        for (what, never) in [
            ("the writer's bearer", common::WRITER_SECRET),
            ("the approver's bearer", common::APPROVER_SECRET),
            ("the reader's bearer", common::READER_SECRET),
            ("the id of the token that planned", "writer"),
            ("the id of the token that approved", "approver"),
            ("the id of the token that asked", "reader"),
            ("the value the plan writes", CHANGED),
            ("the value the unit held", EARLIER),
            ("the daemon's directory", root.as_str()),
            ("a backup file", ".dbh"),
            ("a file of the daemon", ".json"),
            ("a frame", "target"),
        ] {
            assert!(!reply.contains(never), "{what} is in the reply: {reply}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn the_lock_and_a_blocked_transition_are_told_as_the_gate_an_apply_would_meet() -> TestResult
{
    let mut on_prod = daemon_on(Profile::Prod).await?;
    let data = on_prod.data_dir(Profile::Prod);
    let api = &mut on_prod.api;
    let plan = planned(api).await?;
    assert_eq!(status_of(api, &plan).await?.gates.refused_by, None);

    let transition = TransitionBlockStore::new(&data);
    transition.set_blocked("the unit is not as the Production backup has it")?;
    let blocked = status_of(api, &plan).await?.gates;
    assert!(blocked.transition_blocked && !blocked.locked, "{blocked:?}");
    assert_eq!(blocked.refused_by, Some(GateRefusal::TransitionBlocked));

    let lock = LockedStore::new(&data);
    lock.set_locked("a rollback failed", Some("j1"), 1)?;
    let locked = status_of(api, &plan).await?.gates;
    assert!(locked.locked && locked.transition_blocked, "{locked:?}");
    assert_eq!(
        locked.refused_by,
        Some(GateRefusal::Locked),
        "the lock is the gate an apply is turned away at first"
    );

    lock.clear()?;
    transition.clear()?;
    assert_eq!(status_of(api, &plan).await?.gates.refused_by, None);
    Ok(())
}

#[tokio::test]
async fn off_prod_a_blocked_transition_is_told_and_refuses_nothing_and_the_lock_refuses(
) -> TestResult {
    let mut on_test = daemon_on(Profile::Test).await?;
    let data = on_test.data_dir(Profile::Test);
    let api = &mut on_test.api;
    let plan = planned(api).await?;

    TransitionBlockStore::new(&data).set_blocked("left from a switch")?;
    let blocked = status_of(api, &plan).await?.gates;
    assert!(blocked.transition_blocked, "{blocked:?}");
    assert_eq!(
        blocked.refused_by, None,
        "the block is told as it stands, and off prod an apply is not turned away by it"
    );

    LockedStore::new(&data).set_locked("a rollback failed", Some("j1"), 1)?;
    assert_eq!(
        status_of(api, &plan).await?.gates.refused_by,
        Some(GateRefusal::Locked)
    );
    Ok(())
}

#[tokio::test]
async fn on_prod_live_writes_that_are_not_approved_are_the_gate() -> TestResult {
    let root = tempfile::tempdir()?;
    let config = config_in(root.path(), Profile::Prod);
    assert!(!config.gates.live_writes_approved);
    let mut on_prod = daemon_with(root, config).await?;
    let plan = planned(&mut on_prod.api).await?;

    let gates = status_of(&mut on_prod.api, &plan).await?.gates;
    assert!(!gates.live_writes_approved, "{gates:?}");
    assert_eq!(
        gates.refused_by,
        Some(GateRefusal::LiveWritesNotApproved),
        "{gates:?}"
    );
    Ok(())
}

/// A plan made on a daemon of its own on the simulator, put among the plans of a daemon
/// that is to run in `root` under the same profile. A daemon on a serial line with no
/// unit cannot make one.
async fn a_plan_put_in(root: &Path, profile: Profile) -> Result<PlanChangeResult, TestError> {
    let mut elsewhere = daemon_on(profile).await?;
    let plan = planned(&mut elsewhere.api).await?;
    let file = format!("{}.json", plan.plan_id.as_str());
    let plans = resolve_profile_data_dir(root, profile).join("plans");
    std::fs::create_dir_all(&plans)?;
    std::fs::copy(
        elsewhere.data_dir(profile).join("plans").join(&file),
        plans.join(&file),
    )?;
    Ok(plan)
}

#[tokio::test]
async fn on_a_serial_line_live_writes_are_the_gate_and_then_the_simulator_only_refusal(
) -> TestResult {
    for (live_writes_approved, the_gate) in [
        (false, GateRefusal::LiveWritesNotApproved),
        (true, GateRefusal::SimOnly),
    ] {
        let root = tempfile::tempdir()?;
        let plan = a_plan_put_in(root.path(), Profile::Test).await?;
        let mut config = config_in(root.path(), Profile::Test);
        config.transport = TransportKind::Serial;
        config.sim_pbx = None;
        config.gates.live_writes_approved = live_writes_approved;
        let mut on_serial = daemon_with(root, config).await?;

        let status = status_of(&mut on_serial.api, &plan).await?;
        assert_eq!(
            status.gates,
            ApplyGates {
                locked: false,
                live_writes_approved,
                transition_blocked: false,
                line: BackupLine::Serial,
                sim_only: true,
                profile: Profile::Test,
                refused_by: Some(the_gate),
            }
        );
        assert_eq!(status.plan.plan_id, plan.plan_id);
        assert_eq!(status.b0_expected, None, "off prod none is asked for");
        assert_eq!(status.job, None);
    }
    Ok(())
}

/// Switches the daemon to `profile` in Production mode, as the admin.
async fn switched_to(sock: &Path, profile: Profile) -> TestResult {
    let mut admin = ApiClient::connect(sock).await?;
    let switched = admin
        .call(RequestBody::SetMode {
            params: SetModeParams {
                mode: OperationalMode::Production,
                profile,
            },
        })
        .await?;
    match switched {
        ResponseResult::SetMode(now) if now.profile == profile => Ok(()),
        other => Err(format!("not switched to {profile:?}: {other:?}").into()),
    }
}

#[tokio::test]
async fn an_approval_given_under_prod_is_not_told_while_the_daemon_runs_another_profile(
) -> TestResult {
    let mut on_prod = daemon_on(Profile::Prod).await?;
    let sock = on_prod.sock.clone();
    let api = &mut on_prod.api;
    taken_with_a_note(api).await?;
    let plan = planned(api).await?;
    approve(&sock, &plan).await?;
    let given = status_of(api, &plan).await?.approval;
    assert!(
        matches!(given.state, ApprovalState::Active { .. }),
        "{given:?}"
    );

    switched_to(&sock, Profile::Test).await?;
    let on_test = status_of(api, &plan).await?;
    assert_eq!(on_test.plan.profile, Profile::Prod);
    assert_eq!(on_test.gates.profile, Profile::Test);
    assert_eq!(
        on_test.approval,
        ApprovalStatus {
            required: false,
            state: ApprovalState::None,
        },
        "the approval is asked as an apply under the test profile would ask it, and the \
         one on record is of the prod profile"
    );

    switched_to(&sock, Profile::Prod).await?;
    assert_eq!(
        status_of(api, &plan).await?.approval,
        given,
        "it was neither spent nor lost"
    );
    Ok(())
}

#[tokio::test]
async fn the_gates_and_the_approval_are_asked_under_the_profile_the_daemon_runs_now() -> TestResult
{
    let mut started_on_test = daemon_on(Profile::Test).await?;
    let plan = planned(&mut started_on_test.api).await?;
    let taken_on_test = taken_with_a_note(&mut started_on_test.api).await?;
    let on_test = status_of(&mut started_on_test.api, &plan).await?;
    assert_eq!(on_test.gates.profile, Profile::Test);
    assert!(!on_test.approval.required);
    assert_eq!(on_test.b0_expected, the_backup(&taken_on_test));

    switched_to(&started_on_test.sock, Profile::Prod).await?;

    let on_prod = status_of(&mut started_on_test.api, &plan).await?;
    assert_eq!(
        on_prod.plan.profile,
        Profile::Test,
        "the plan is of the profile it was made under"
    );
    assert_eq!(on_prod.gates.profile, Profile::Prod);
    assert!(on_prod.approval.required, "{:?}", on_prod.approval);
    assert_eq!(
        on_prod.gates.refused_by,
        Some(GateRefusal::LiveWritesNotApproved),
        "on prod live writes bind, and this daemon was started without them"
    );
    assert_eq!(
        on_prod.b0_expected,
        Some(B0Expected::Refused {
            refused: B0Refusal::NoProdProfileBackup
        }),
        "on prod a backup is asked for, and one taken under the test profile is not it"
    );
    Ok(())
}
