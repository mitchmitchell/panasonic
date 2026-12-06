//! `apply_plan` and the name of a plan: only a whole plan id is ever looked for, so a
//! record put anywhere but among the plans is never applied.

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, ApiError, ApplyPlanParams, DiffHash, FieldKindWire,
    PlanChangeParams, PlanChangeResult, PlanId, Profile, ReadFieldsParams, RequestBody,
    ResponseResult,
};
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

async fn apply_named(
    api: &mut ApiClient,
    name: &str,
    diff_hash: &DiffHash,
) -> Result<ResponseResult, ApiError> {
    api.call_auth(
        RequestBody::ApplyPlan {
            params: ApplyPlanParams {
                plan_id: PlanId(name.to_owned()),
                diff_hash: diff_hash.clone(),
            },
        },
        writer(),
    )
    .await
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

fn refusal(answer: &Result<ResponseResult, ApiError>) -> Option<(String, String)> {
    match answer {
        Err(ApiError::Remote { code, message }) => Some((code.clone(), message.clone())),
        _ => None,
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

    let for_the_planted_record = refusal(&apply_named(&mut api, outside, &plan.diff_hash).await);
    assert_eq!(
        for_the_planted_record
            .as_ref()
            .map(|(code, _)| code.as_str()),
        Some("invalid_plan_id"),
        "the record names itself by the string that was sent, and is still no plan"
    );
    let for_nothing_there =
        refusal(&apply_named(&mut api, "../nothing-there", &plan.diff_hash).await);
    assert_eq!(
        for_nothing_there, for_the_planted_record,
        "the refusal says nothing of what is at the path"
    );
    let in_upper_case = whole.to_ascii_uppercase();
    for not_an_id in ["", &whole[..8], in_upper_case.as_str()] {
        let answer = apply_named(&mut api, not_an_id, &plan.diff_hash).await;
        assert_eq!(
            refusal(&answer),
            for_the_planted_record,
            "{not_an_id:?}: {answer:?}"
        );
    }
    for _ in 0..4 {
        assert_ne!(name_on_the_unit(&mut api).await?, CHANGED);
        tokio::time::sleep(BETWEEN_ASKS).await;
    }

    let by_its_id = apply_named(&mut api, whole, &plan.diff_hash).await;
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
