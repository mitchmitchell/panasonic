//! A plan id is only ever 32 lower-case hex digits, and a request line is read in two
//! steps: the envelope, then the request in it.

use kxprov_api::{
    read_request, ApplyPlanParams, ApplyStatusParams, DiffHash, NotAPlanId, PlanId, Profile,
    RequestBody, RequestEnvelope, RequestRefused, SessionHash, StepUpParams, StepUpPassword,
    StepUpPurpose, PLAN_ID_HEX_DIGITS,
};
use serde_json::{json, Value};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PLAN: &str = "0123456789abcdef0123456789abcdef";

fn the_plan() -> PlanId {
    PlanId::from_bytes([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ])
}

fn a_diff_hash() -> DiffHash {
    DiffHash("d".repeat(64))
}

fn not_plan_ids() -> Vec<String> {
    vec![
        String::new(),
        PLAN[..8].to_owned(),
        PLAN[..31].to_owned(),
        format!("{PLAN}0"),
        PLAN.to_ascii_uppercase(),
        format!("{}g", &PLAN[..31]),
        format!(" {}", &PLAN[..31]),
        format!("{}\n", &PLAN[..31]),
        format!("../{}", &PLAN[..29]),
        "../../outside".to_owned(),
        ".".to_owned(),
        "\u{ff10}".repeat(PLAN_ID_HEX_DIGITS),
    ]
}

#[test]
fn a_plan_id_is_32_lower_case_hex_digits_and_nothing_else_is_one() -> TestResult {
    assert_eq!(PLAN.parse::<PlanId>()?, the_plan());
    assert_eq!(PlanId::try_from(PLAN.to_owned())?, the_plan());
    assert_eq!(the_plan().as_str(), PLAN);
    assert_eq!(the_plan().to_string(), PLAN);
    assert_eq!(String::from(the_plan()), PLAN);
    assert_eq!("f".repeat(32).parse::<PlanId>()?.as_str(), "f".repeat(32));

    for not_one in not_plan_ids() {
        assert_eq!(not_one.parse::<PlanId>(), Err(NotAPlanId), "{not_one:?}");
        assert_eq!(
            PlanId::try_from(not_one.clone()),
            Err(NotAPlanId),
            "{not_one:?}"
        );
    }
    Ok(())
}

#[test]
fn a_plan_id_that_is_made_is_one_that_parses() -> TestResult {
    let no_random_bytes = |refused: getrandom::Error| format!("no random bytes: {refused}");
    let made = PlanId::new_random().map_err(no_random_bytes)?;
    assert_eq!(made.as_str().parse::<PlanId>()?, made);
    assert_ne!(PlanId::new_random().map_err(no_random_bytes)?, made);
    assert_eq!(PlanId::from_bytes([0; 16]).as_str(), "0".repeat(32));
    assert_eq!(
        PlanId::from_bytes(1u128.to_be_bytes()).as_str(),
        format!("{}1", "0".repeat(31))
    );
    Ok(())
}

#[test]
fn a_plan_id_is_a_string_on_the_wire_and_only_a_plan_id_reads_as_one() -> TestResult {
    assert_eq!(serde_json::to_value(the_plan())?, json!(PLAN));
    assert_eq!(serde_json::from_value::<PlanId>(json!(PLAN))?, the_plan());

    for not_one in not_plan_ids() {
        let read = serde_json::from_value::<PlanId>(json!(not_one));
        assert!(read.is_err(), "{not_one:?}: {read:?}");
    }
    for not_a_string in [json!(7), json!(null), json!([PLAN]), json!({ "id": PLAN })] {
        let read = serde_json::from_value::<PlanId>(not_a_string.clone());
        assert!(read.is_err(), "{not_a_string}: {read:?}");
    }
    Ok(())
}

fn enveloped(id: &str, body: RequestBody) -> RequestEnvelope {
    RequestEnvelope {
        id: id.to_owned(),
        auth: None,
        audit: None,
        body,
    }
}

/// The requests that name a plan by its whole id, one of each.
fn that_name_a_plan() -> Vec<RequestBody> {
    vec![
        RequestBody::ApplyPlan {
            params: ApplyPlanParams {
                plan_id: the_plan(),
                diff_hash: a_diff_hash(),
                grant: None,
            },
        },
        RequestBody::ApplyStatus {
            params: ApplyStatusParams {
                plan_id: the_plan(),
            },
        },
        RequestBody::StepUp {
            params: StepUpParams {
                plan_id: the_plan(),
                diff_hash: a_diff_hash(),
                profile: Profile::Prod,
                purpose: StepUpPurpose::Apply,
                password: StepUpPassword::new("a password"),
                session: SessionHash::of_session_id("a session"),
            },
        },
    ]
}

/// Whether `body` names a plan by its whole id. Every request is named here, so that a
/// new one cannot be added without saying which it is. One that does also belongs in
/// [`that_name_a_plan`], and in the reader's own list of them
/// (`NamesAPlan` in `read_request.rs`).
fn names_a_plan(body: &RequestBody) -> bool {
    match body {
        RequestBody::ApplyPlan { .. }
        | RequestBody::ApplyStatus { .. }
        | RequestBody::StepUp { .. } => true,
        RequestBody::Status
        | RequestBody::ReadFields { .. }
        | RequestBody::PlanChange { .. }
        | RequestBody::SetMode { .. }
        | RequestBody::BackupNow { .. }
        | RequestBody::ListBackups
        | RequestBody::Unlock { .. }
        | RequestBody::Restore { .. }
        | RequestBody::StepUpReset
        | RequestBody::Whoami
        | RequestBody::SmdrQuery { .. }
        | RequestBody::SmdrStatus
        | RequestBody::SmdrSubscribe { .. } => false,
        #[cfg(feature = "sim-fault-triggers")]
        RequestBody::SimTriggerBusy { .. } | RequestBody::SimTriggerGoliathCopyFail => false,
    }
}

fn line_naming(body: &RequestBody, id: &str, named: Value) -> Result<String, serde_json::Error> {
    let mut line = serde_json::to_value(enveloped(id, body.clone()))?;
    if let Some(plan_id) = line.pointer_mut("/params/plan_id") {
        *plan_id = named;
    }
    Ok(line.to_string())
}

#[test]
fn a_request_that_reads_is_read_as_the_typed_envelope() -> TestResult {
    for body in that_name_a_plan() {
        assert!(names_a_plan(&body), "{body:?}");
        let sent = enveloped("request-7", body);
        assert_eq!(read_request(&serde_json::to_string(&sent)?)?, sent);
    }
    let status = enveloped("request-8", RequestBody::Status);
    assert!(!names_a_plan(&status.body));
    assert_eq!(read_request(&serde_json::to_string(&status)?)?, status);
    Ok(())
}

#[test]
fn a_plan_named_by_no_plan_id_is_refused_as_that_under_the_id_of_its_request() -> TestResult {
    for body in that_name_a_plan() {
        let mut named: Vec<Value> = not_plan_ids().into_iter().map(Value::from).collect();
        named.extend([json!(7), json!(null), json!([PLAN]), json!({ "id": PLAN })]);
        for not_an_id in named {
            let line = line_naming(&body, "request-7", not_an_id.clone())?;
            match read_request(&line) {
                Err(RequestRefused::PlanId { id, refused }) => {
                    assert_eq!(id, "request-7", "{line}");
                    assert_eq!(refused, NotAPlanId, "{line}");
                }
                other => return Err(format!("{line}: {other:?}").into()),
            }
        }
    }
    Ok(())
}

#[test]
fn a_request_that_does_not_read_for_another_reason_is_refused_under_its_id() -> TestResult {
    let with_a_plan_id_and_nothing_else =
        json!({ "id": "request-7", "method": "apply_plan", "params": { "plan_id": PLAN } });
    let with_no_plan_id = json!({ "id": "request-7", "method": "apply_status", "params": {} });
    let with_no_params = json!({ "id": "request-7", "method": "apply_status" });
    let with_params_that_are_no_object =
        json!({ "id": "request-7", "method": "apply_status", "params": 7 });
    let of_no_known_method =
        json!({ "id": "request-7", "method": "apply_everything", "params": { "plan_id": ".." } });
    let with_no_method = json!({ "id": "request-7", "params": { "plan_id": ".." } });
    for line in [
        with_a_plan_id_and_nothing_else,
        with_no_plan_id,
        with_no_params,
        with_params_that_are_no_object,
        of_no_known_method,
        with_no_method,
    ] {
        match read_request(&line.to_string()) {
            Err(refused @ RequestRefused::Request { .. }) => {
                assert_eq!(refused.id(), Some("request-7"), "{line}");
            }
            other => return Err(format!("{line}: {other:?}").into()),
        }
    }
    Ok(())
}

/// `submit_approval` is gone since #224: its line is refused as a method no build
/// reads, the same way, and under the id it came with.
#[test]
fn submit_approval_is_read_as_a_method_that_is_not_one() {
    let line = |method: &str| {
        json!({
            "id": "request-7",
            "method": method,
            "params": { "plan_id": &PLAN[..8], "diff_hash": "d".repeat(64), "profile": "prod" },
        })
        .to_string()
    };
    let approval = read_request(&line("submit_approval"));
    let unknown = read_request(&line("no_such_method"));
    match (&approval, &unknown) {
        (Err(approval), Err(unknown)) => {
            assert_eq!(
                std::mem::discriminant(approval),
                std::mem::discriminant(unknown)
            );
            assert_eq!(approval.id(), unknown.id());
            assert_eq!(approval.id(), Some("request-7"));
        }
        other => panic!("not refused alike: {other:?}"),
    }
}

#[test]
fn a_line_with_no_id_to_answer_under_is_no_envelope() {
    for line in [
        r#"{"method":"apply_status","params":{"plan_id":"../outside"}}"#,
        r#"{"id":7,"method":"apply_status","params":{"plan_id":"../outside"}}"#,
        r#"{"id":null,"method":"status"}"#,
        r#"["id","request-7"]"#,
        r#""request-7""#,
        "not json",
        "",
    ] {
        let read = read_request(line);
        assert!(
            matches!(&read, Err(refused @ RequestRefused::Envelope(_)) if refused.id().is_none()),
            "{line:?}: {read:?}"
        );
    }
}
