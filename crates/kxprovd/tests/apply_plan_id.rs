//! `apply_plan` and the name of a plan: a request that names a plan by anything but a
//! whole plan id is refused where it is read, under its own id, so a record put anywhere
//! but among the plans is never applied.

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, ApiError, ApplyPlanParams, ApplyStatusParams, DiffHash,
    FieldKindWire, PlanChangeParams, PlanChangeResult, PlanId, Profile, ReadFieldsParams,
    RequestBody, ResponseResult, SubmitApprovalParams,
};
use serde_json::json;
use std::path::Path;
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const DEADLINE: Duration = Duration::from_secs(20);
const BETWEEN_ASKS: Duration = Duration::from_millis(25);
const ENTRY: u16 = 2;
const CHANGED: &str = "CHANGED";

fn writer() -> Option<kxprov_api::RequestAuth> {
    Some(common::bearer_auth(common::WRITER_SECRET))
}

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
            writer(),
        )
        .await?;
    match planned {
        ResponseResult::PlanChange(plan) => Ok(plan),
        other => Err(format!("not a plan: {other:?}").into()),
    }
}

async fn apply(
    api: &mut ApiClient,
    plan_id: &PlanId,
    diff_hash: &DiffHash,
) -> Result<ResponseResult, ApiError> {
    api.call_auth(
        RequestBody::ApplyPlan {
            params: ApplyPlanParams {
                plan_id: plan_id.clone(),
                diff_hash: diff_hash.clone(),
                grant: None,
            },
        },
        writer(),
    )
    .await
}

/// The id an answer comes under, and the code and the message of its refusal.
type Answered = (String, Option<(String, String)>);

/// What the daemon answers to an `apply_plan` that names its plan by `name`, sent as a
/// line under the id `id`. The typed client cannot name a plan by anything but an id.
async fn apply_named(
    sock: &Path,
    id: &str,
    name: serde_json::Value,
    diff_hash: &DiffHash,
) -> Result<Answered, TestError> {
    let line = common::request_line(
        id,
        common::WRITER_SECRET,
        "apply_plan",
        json!({ "plan_id": name, "diff_hash": diff_hash }),
    );
    let answer = common::answer_to_the_line(sock, &line).await?;
    Ok((
        answer.id,
        answer.error.map(|error| (error.code, error.message)),
    ))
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
            [row] => Ok(row.value.clone()),
            rows => Err(format!("not one row: {rows:?}").into()),
        },
        other => Err(format!("not a read: {other:?}").into()),
    }
}

#[tokio::test]
async fn a_plan_record_put_outside_the_plans_directory_is_never_applied() -> TestResult {
    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, sock) = common::init_test_daemon(&root, uid, Profile::Test);
    common::wait_daemon_api_ready(&sock).await;
    let mut api = ApiClient::connect(&sock).await?;
    let plan = planned(&mut api).await?;
    let whole = plan.plan_id.as_str();

    let data = resolve_profile_data_dir(root.path(), Profile::Test);
    let stored = data.join("plans").join(format!("{whole}.json"));
    let mut planted: serde_json::Value = serde_json::from_slice(&std::fs::read(&stored)?)?;
    let outside = "../outside";
    *planted.get_mut("id").ok_or("the record has no id")? = outside.into();
    std::fs::write(
        data.join("outside.json"),
        serde_json::to_vec_pretty(&planted)?,
    )?;

    let not_a_plan_id = Some((
        "invalid_plan_id".to_owned(),
        "plan_id must be the plan's whole id: 32 hex digits in lower case".to_owned(),
    ));
    let for_the_planted_record =
        apply_named(&sock, "request-1", json!(outside), &plan.diff_hash).await?;
    assert_eq!(
        for_the_planted_record,
        ("request-1".to_owned(), not_a_plan_id.clone()),
        "the record names itself by the string that was sent, and is still no plan"
    );
    let for_nothing_there = apply_named(
        &sock,
        "request-1",
        json!("../nothing-there"),
        &plan.diff_hash,
    )
    .await?;
    assert_eq!(
        for_nothing_there, for_the_planted_record,
        "the refusal says nothing of what is at the path"
    );
    for not_an_id in [
        json!(""),
        json!(&whole[..8]),
        json!(whole.to_ascii_uppercase()),
        json!(7),
        json!(null),
    ] {
        let answered = apply_named(&sock, "request-2", not_an_id.clone(), &plan.diff_hash).await?;
        assert_eq!(
            answered,
            ("request-2".to_owned(), not_a_plan_id.clone()),
            "{not_an_id:?}"
        );
    }

    let with_no_diff_hash = common::request_line(
        "request-3",
        common::WRITER_SECRET,
        "apply_plan",
        json!({ "plan_id": whole }),
    );
    let answer = common::answer_to_the_line(&sock, &with_no_diff_hash).await?;
    assert_eq!(answer.id, "request-3", "{answer:?}");
    assert_eq!(
        answer.error.map(|error| error.code).as_deref(),
        Some("bad_request"),
        "params that do not read are not a plan id that does not"
    );
    let with_no_id = format!(
        r#"{{"method":"apply_plan","params":{{"plan_id":"{outside}","diff_hash":"{}"}}}}"#,
        plan.diff_hash.as_str()
    );
    let answer = common::answer_to_the_line(&sock, &with_no_id).await?;
    assert_eq!(answer.id, "0", "{answer:?}");
    assert_eq!(
        answer.error.map(|error| error.code).as_deref(),
        Some("bad_request"),
        "a line with no id to answer under"
    );

    for _ in 0..4 {
        assert_ne!(name_on_the_unit(&mut api).await?, CHANGED);
        tokio::time::sleep(BETWEEN_ASKS).await;
    }

    let by_its_id = apply(&mut api, &plan.plan_id, &plan.diff_hash).await;
    assert!(
        matches!(by_its_id, Ok(ResponseResult::Job(_))),
        "the plan itself still applies: {by_its_id:?}"
    );
    let deadline = Instant::now() + DEADLINE;
    while name_on_the_unit(&mut api).await? != CHANGED {
        if Instant::now() >= deadline {
            return Err("the plan was not applied".into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }
    Ok(())
}

fn refused_as(answer: &Result<ResponseResult, ApiError>) -> Option<(&str, &str)> {
    match answer {
        Err(ApiError::Remote { code, message, .. }) => Some((code.as_str(), message.as_str())),
        _ => None,
    }
}

#[tokio::test]
async fn a_plan_the_daemon_does_not_hold_is_told_by_a_code_of_its_own() -> TestResult {
    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, sock) = common::init_test_daemon(&root, uid, Profile::Test);
    common::wait_daemon_api_ready(&sock).await;
    let mut api = ApiClient::connect(&sock).await?;
    let plan = planned(&mut api).await?;
    let not_held = PlanId::from_bytes([0; 16]);
    assert_ne!(not_held, plan.plan_id);
    let not_found = Some(("plan_not_found", "plan not found"));

    let applied = apply(&mut api, &not_held, &plan.diff_hash).await;
    assert_eq!(refused_as(&applied), not_found, "{applied:?}");

    let asked = api
        .call_auth(
            RequestBody::ApplyStatus {
                params: ApplyStatusParams {
                    plan_id: not_held.clone(),
                },
            },
            writer(),
        )
        .await;
    assert_eq!(refused_as(&asked), not_found, "{asked:?}");

    let no_prefix_of_it = if plan.plan_id.as_str().starts_with("00000000") {
        "11111111"
    } else {
        "00000000"
    };
    for reference in [not_held.as_str(), no_prefix_of_it] {
        let approved = api
            .call_auth(
                RequestBody::SubmitApproval {
                    params: SubmitApprovalParams {
                        plan_id: reference.to_owned(),
                        diff_hash: plan.diff_hash.clone(),
                        profile: Profile::Test,
                        grant: None,
                    },
                },
                Some(common::bearer_auth(common::APPROVER_SECRET)),
            )
            .await;
        assert_eq!(
            refused_as(&approved),
            not_found,
            "{reference}: {approved:?}"
        );
    }

    let held = apply(&mut api, &plan.plan_id, &DiffHash("0".repeat(64))).await;
    assert_eq!(
        refused_as(&held).map(|(code, _)| code),
        Some(kxprov_api::ApiErrorCode::PlanHashMismatch.as_str()),
        "a plan that is held and is not given is another code: {held:?}"
    );
    Ok(())
}

async fn plan_of(api: &mut ApiClient, index: u16, value: &str) -> Result<ResponseResult, ApiError> {
    api.call_auth(
        RequestBody::PlanChange {
            params: PlanChangeParams {
                kind: FieldKindWire::CidName,
                index,
                value: value.into(),
            },
        },
        writer(),
    )
    .await
}

/// The plans directory is made read-only for one plan, which stops an unprivileged user
/// and not root: run as root, that plan is made and the test fails, as it should rather
/// than pass.
#[tokio::test]
async fn a_plan_refused_is_told_why_by_its_code_and_a_store_that_cannot_be_written_as_internal(
) -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, sock) = common::init_test_daemon(&root, uid, Profile::Test);
    common::wait_daemon_api_ready(&sock).await;
    let mut api = ApiClient::connect(&sock).await?;

    let out_of_range = plan_of(&mut api, u16::MAX, CHANGED).await;
    assert_eq!(
        refused_as(&out_of_range).map(|(code, _)| code),
        Some("range"),
        "a record the table has not is a range, not a value: {out_of_range:?}"
    );
    let too_long = plan_of(&mut api, ENTRY, &"N".repeat(200)).await;
    assert_eq!(
        refused_as(&too_long).map(|(code, _)| code),
        Some(kxprov_api::ApiErrorCode::BadValue.as_str()),
        "{too_long:?}"
    );

    planned(&mut api).await?;
    let plans = resolve_profile_data_dir(root.path(), Profile::Test).join("plans");
    let was = std::fs::metadata(&plans)?.permissions();
    std::fs::set_permissions(&plans, std::fs::Permissions::from_mode(0o555))?;
    let unwritten = plan_of(&mut api, ENTRY, CHANGED).await;
    std::fs::set_permissions(&plans, was)?;
    assert_eq!(
        refused_as(&unwritten),
        Some((
            kxprov_api::ApiErrorCode::Internal.as_str(),
            "the plan store could not be read or written"
        )),
        "{unwritten:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_plan_whose_records_another_apply_changed_is_told_so_and_writes_nothing() -> TestResult {
    const OTHER: &str = "OTHER";

    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, sock) = common::init_test_daemon(&root, uid, Profile::Test);
    common::wait_daemon_api_ready(&sock).await;
    let mut api = ApiClient::connect(&sock).await?;

    let first = planned(&mut api).await?;
    let second = match plan_of(&mut api, ENTRY, OTHER).await? {
        ResponseResult::PlanChange(plan) => plan,
        other => return Err(format!("not a plan: {other:?}").into()),
    };
    let queued = apply(&mut api, &second.plan_id, &second.diff_hash).await;
    assert!(matches!(queued, Ok(ResponseResult::Job(_))), "{queued:?}");
    let deadline = Instant::now() + DEADLINE;
    while name_on_the_unit(&mut api).await? != OTHER {
        if Instant::now() >= deadline {
            return Err("the second plan was not applied".into());
        }
        tokio::time::sleep(BETWEEN_ASKS).await;
    }

    let stale = apply(&mut api, &first.plan_id, &first.diff_hash).await;
    assert_eq!(
        refused_as(&stale).map(|(code, _)| code),
        Some(kxprov_api::ApiErrorCode::LiveBaseChanged.as_str()),
        "{stale:?}"
    );
    let status = api
        .call_auth(
            RequestBody::ApplyStatus {
                params: ApplyStatusParams {
                    plan_id: first.plan_id.clone(),
                },
            },
            writer(),
        )
        .await?;
    let ResponseResult::ApplyStatus(status) = status else {
        return Err(format!("not an apply status: {status:?}").into());
    };
    assert_eq!(
        status.job, None,
        "the stale plan was refused before any job was queued"
    );
    assert_eq!(
        name_on_the_unit(&mut api).await?,
        OTHER,
        "nothing was written"
    );
    Ok(())
}
