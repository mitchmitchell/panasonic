//! The step-up on the wire: what is sent, what comes back, and what is never printed.

use kxprov_api::{
    read_request, ApiErrorBody, ApplyPlanParams, CarriedApprovalGrant, CarriedGrant, DiffHash,
    GrantToken, JobRef, PlanId, Profile, RequestBody, RequestEnvelope, RequestRefused, Response,
    ResponseResult, SessionHash, StatusResponse, StepUpParams, StepUpPassword, StepUpPurpose,
    StepUpResetResult, StepUpResult, SubmitApprovalParams, UnlockResult, WebApply, WebApplyOff,
};
use serde_json::{json, Value};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PLAN: &str = "0123456789abcdef0123456789abcdef";
const PASSWORD: &str = "the-web-login-password-of-this-test";
const GRANT: &str = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";

fn the_session() -> SessionHash {
    SessionHash::of_session_id("a session of this test")
}

fn a_diff_hash() -> DiffHash {
    DiffHash("d".repeat(64))
}

fn a_step_up(purpose: StepUpPurpose) -> Result<RequestBody, Box<dyn std::error::Error>> {
    Ok(RequestBody::StepUp {
        params: StepUpParams {
            plan_id: PLAN.parse::<PlanId>()?,
            diff_hash: a_diff_hash(),
            profile: Profile::Prod,
            purpose,
            password: StepUpPassword::new(PASSWORD),
            session: the_session(),
        },
    })
}

fn the_grant_carried() -> CarriedGrant {
    CarriedGrant {
        token: GrantToken::new(GRANT),
        session: the_session(),
    }
}

fn the_grant_carried_to_approve() -> CarriedApprovalGrant {
    CarriedApprovalGrant {
        token: GrantToken::new(GRANT),
        session: the_session(),
        typed_diff_prefix: "DDDDdddd".into(),
    }
}

fn enveloped(body: RequestBody) -> RequestEnvelope {
    RequestEnvelope {
        id: "request-7".into(),
        auth: None,
        audit: None,
        body,
    }
}

#[test]
fn the_codes_are_the_ones_a_caller_goes_by() {
    assert_eq!(
        kxprov_api::ApiErrorCode::StepUpUnavailable.as_str(),
        "step_up_unavailable"
    );
    assert_eq!(
        kxprov_api::ApiErrorCode::WrongPassword.as_str(),
        "wrong_password"
    );
    assert_eq!(
        kxprov_api::ApiErrorCode::RateLimited.as_str(),
        "rate_limited"
    );
    assert_eq!(kxprov_api::ApiErrorCode::Busy.as_str(), "busy");
    assert_eq!(
        kxprov_api::ApiErrorCode::GrantInvalid.as_str(),
        "grant_invalid"
    );
}

#[test]
fn a_step_up_is_sent_as_its_act_its_plan_its_password_and_its_whole_session() -> TestResult {
    for (purpose, word) in [
        (StepUpPurpose::Approve, "approve"),
        (StepUpPurpose::Apply, "apply"),
    ] {
        let body = a_step_up(purpose)?;
        assert_eq!(
            serde_json::to_value(&body)?,
            json!({
                "method": "step_up",
                "params": {
                    "plan_id": PLAN,
                    "diff_hash": "d".repeat(64),
                    "profile": "prod",
                    "purpose": word,
                    "password": PASSWORD,
                    "session": the_session().as_str(),
                }
            })
        );
        let sent = enveloped(body);
        assert_eq!(read_request(&serde_json::to_string(&sent)?)?, sent);
        assert!(sent.body.is_mutating(), "it is not sent a second time");
    }
    assert_eq!(the_session().as_str().len(), 64, "the whole hash");

    assert_eq!(
        serde_json::to_value(RequestBody::StepUpReset)?,
        json!({ "method": "step_up_reset" })
    );
    assert!(RequestBody::StepUpReset.is_mutating());
    Ok(())
}

#[test]
fn a_step_up_for_another_act_or_from_no_session_does_not_read() -> TestResult {
    let good = serde_json::to_value(enveloped(a_step_up(StepUpPurpose::Apply)?))?;
    let changed = |pointer: &str, value: Value| -> Result<String, Box<dyn std::error::Error>> {
        let mut line = good.clone();
        *line.pointer_mut(pointer).ok_or("no such field")? = value;
        Ok(line.to_string())
    };
    let without = |field: &str| -> Result<String, Box<dyn std::error::Error>> {
        let mut line = good.clone();
        line.pointer_mut("/params")
            .and_then(Value::as_object_mut)
            .ok_or("no params")?
            .remove(field)
            .ok_or("no such field")?;
        Ok(line.to_string())
    };
    let shown = the_session().shown().to_owned();
    for line in [
        changed("/params/purpose", json!("approve_and_apply"))?,
        changed("/params/purpose", json!("APPLY"))?,
        changed("/params/session", json!(shown))?,
        changed("/params/session", json!(""))?,
        changed("/params/session", json!("web-session:0123456789abcdef"))?,
        changed("/params/profile", json!("production"))?,
        without("purpose")?,
        without("password")?,
        without("session")?,
        without("diff_hash")?,
        without("profile")?,
    ] {
        match read_request(&line) {
            Err(refused @ RequestRefused::Request { .. }) => {
                assert_eq!(refused.id(), Some("request-7"), "{line}");
                let said = format!("{refused} {refused:?}");
                assert!(
                    !said.contains(PASSWORD),
                    "a refusal repeats nothing of the password: {said}"
                );
            }
            other => return Err(format!("{line}: {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
fn a_password_and_a_grant_print_as_nothing() -> TestResult {
    let step_up = enveloped(a_step_up(StepUpPurpose::Apply)?);
    let apply = enveloped(RequestBody::ApplyPlan {
        params: ApplyPlanParams {
            plan_id: PLAN.parse()?,
            diff_hash: a_diff_hash(),
            grant: Some(the_grant_carried()),
        },
    });
    let approval = enveloped(RequestBody::SubmitApproval {
        params: SubmitApprovalParams {
            plan_id: PLAN.into(),
            diff_hash: a_diff_hash(),
            profile: Profile::Prod,
            grant: Some(the_grant_carried_to_approve()),
        },
    });
    let answer = Response {
        id: "request-7".into(),
        ok: true,
        result: Some(ResponseResult::StepUp(StepUpResult {
            grant: GrantToken::new(GRANT),
            expires_in_secs: 120,
        })),
        error: None,
    };
    for printed in [
        format!("{step_up:?}"),
        format!("{step_up:#?}"),
        format!("{apply:?}"),
        format!("{approval:?}"),
        format!("{answer:?}"),
        format!("{:?}", StepUpPassword::new(PASSWORD)),
        format!("{:?}", GrantToken::new(GRANT)),
        format!("{:?}", the_grant_carried()),
        format!("{:?}", the_grant_carried_to_approve()),
    ] {
        assert!(!printed.contains(PASSWORD), "{printed}");
        assert!(!printed.contains(GRANT), "{printed}");
        assert!(
            !printed.contains(&GRANT[..8]) && !printed.contains(&PASSWORD[..8]),
            "nor the start of either: {printed}"
        );
    }
    assert!(format!("{step_up:?}").contains(the_session().as_str()));
    assert_eq!(StepUpPassword::new(PASSWORD).expose(), PASSWORD);
    assert_eq!(GrantToken::new(GRANT).expose(), GRANT);
    Ok(())
}

#[test]
fn a_request_with_no_grant_is_on_the_wire_what_it_was_and_one_with_a_grant_names_its_session(
) -> TestResult {
    let apply = ApplyPlanParams {
        plan_id: PLAN.parse()?,
        diff_hash: a_diff_hash(),
        grant: None,
    };
    assert_eq!(
        serde_json::to_value(&apply)?,
        json!({ "plan_id": PLAN, "diff_hash": "d".repeat(64) })
    );
    let approval = SubmitApprovalParams {
        plan_id: PLAN[..8].into(),
        diff_hash: a_diff_hash(),
        profile: Profile::Prod,
        grant: None,
    };
    assert_eq!(
        serde_json::to_value(&approval)?,
        json!({ "plan_id": &PLAN[..8], "diff_hash": "d".repeat(64), "profile": "prod" })
    );
    assert_eq!(
        serde_json::from_value::<ApplyPlanParams>(serde_json::to_value(&apply)?)?,
        apply,
        "a request from before there were grants reads as one with none"
    );
    assert_eq!(
        serde_json::from_value::<SubmitApprovalParams>(serde_json::to_value(&approval)?)?,
        approval
    );

    let with_a_grant = ApplyPlanParams {
        grant: Some(the_grant_carried()),
        ..apply
    };
    let on_the_wire = json!({
        "plan_id": PLAN,
        "diff_hash": "d".repeat(64),
        "grant": { "token": GRANT, "session": the_session().as_str() },
    });
    assert_eq!(serde_json::to_value(&with_a_grant)?, on_the_wire);
    assert_eq!(
        serde_json::from_value::<ApplyPlanParams>(on_the_wire.clone())?,
        with_a_grant
    );

    let approved_from_the_web = SubmitApprovalParams {
        grant: Some(the_grant_carried_to_approve()),
        ..approval
    };
    let approval_on_the_wire = json!({
        "plan_id": &PLAN[..8],
        "diff_hash": "d".repeat(64),
        "profile": "prod",
        "grant": {
            "token": GRANT,
            "session": the_session().as_str(),
            "typed_diff_prefix": "DDDDdddd",
        },
    });
    assert_eq!(
        serde_json::to_value(&approved_from_the_web)?,
        approval_on_the_wire
    );
    assert_eq!(
        serde_json::from_value::<SubmitApprovalParams>(approval_on_the_wire.clone())?,
        approved_from_the_web
    );
    let mut nothing_typed = approval_on_the_wire;
    nothing_typed
        .pointer_mut("/grant")
        .and_then(Value::as_object_mut)
        .ok_or("no grant")?
        .remove("typed_diff_prefix")
        .ok_or("nothing typed to take out")?;
    assert!(
        serde_json::from_value::<SubmitApprovalParams>(nothing_typed).is_err(),
        "an approval by a grant always says what was typed"
    );

    let mut a_string_for_a_grant = on_the_wire.clone();
    *a_string_for_a_grant
        .pointer_mut("/grant")
        .ok_or("no grant")? = json!(GRANT);
    assert!(
        serde_json::from_value::<ApplyPlanParams>(a_string_for_a_grant).is_err(),
        "a grant with no session is no grant to carry"
    );
    let mut a_shown_session = on_the_wire.clone();
    *a_shown_session
        .pointer_mut("/grant/session")
        .ok_or("no session")? = json!(the_session().shown());
    assert!(
        serde_json::from_value::<ApplyPlanParams>(a_shown_session).is_err(),
        "the start of a session's hash is not its hash"
    );
    let mut any_string = on_the_wire;
    *any_string.pointer_mut("/grant/token").ok_or("no token")? = json!("not a grant at all");
    assert_eq!(
        serde_json::from_value::<ApplyPlanParams>(any_string)?
            .grant
            .map(|carried| carried.token.expose().to_owned()),
        Some("not a grant at all".to_owned()),
        "whether a string is a grant is for the daemon to say"
    );
    Ok(())
}

fn read_back(result: ResponseResult) -> Result<ResponseResult, Box<dyn std::error::Error>> {
    let sent = Response {
        id: "request-7".into(),
        ok: true,
        result: Some(result),
        error: None,
    };
    let read: Response = serde_json::from_str(&serde_json::to_string(&sent)?)?;
    Ok(read.into_result().map_err(|e| e.message)?)
}

#[test]
fn an_answer_to_a_step_up_reads_back_as_one_and_no_other_answer_does() -> TestResult {
    let granted = ResponseResult::StepUp(StepUpResult {
        grant: GrantToken::new(GRANT),
        expires_in_secs: 120,
    });
    assert_eq!(
        serde_json::to_value(&granted)?,
        json!({ "grant": GRANT, "expires_in_secs": 120 })
    );
    assert_eq!(read_back(granted.clone())?, granted);

    for was_latched in [true, false] {
        let reset = ResponseResult::StepUpReset(StepUpResetResult { was_latched });
        assert_eq!(
            serde_json::to_value(&reset)?,
            json!({ "was_latched": was_latched })
        );
        assert_eq!(read_back(reset.clone())?, reset);
    }

    for other in [
        ResponseResult::Unlock(UnlockResult { unlocked: true }),
        ResponseResult::Job(JobRef {
            job_id: "job-1".into(),
        }),
    ] {
        assert_eq!(read_back(other.clone())?, other);
    }
    Ok(())
}

#[test]
fn an_error_says_how_long_to_wait_only_where_there_is_a_wait() -> TestResult {
    let wrong = ApiErrorBody {
        code: kxprov_api::ApiErrorCode::WrongPassword.as_str().into(),
        message: "the password is not the web login's".into(),
        retry_after_secs: None,
    };
    assert_eq!(
        serde_json::to_value(&wrong)?,
        json!({ "code": "wrong_password", "message": "the password is not the web login's" }),
        "an error with no wait is on the wire what an error always was"
    );
    assert_eq!(
        serde_json::from_value::<ApiErrorBody>(json!({ "code": "forbidden", "message": "no" }))?
            .retry_after_secs,
        None,
        "and an error from a daemon that knows no waits reads"
    );

    let limited = ApiErrorBody {
        code: kxprov_api::ApiErrorCode::RateLimited.as_str().into(),
        message: "too many wrong passwords".into(),
        retry_after_secs: Some(900),
    };
    let on_the_wire = json!({
        "code": "rate_limited",
        "message": "too many wrong passwords",
        "retry_after_secs": 900,
    });
    assert_eq!(serde_json::to_value(&limited)?, on_the_wire);
    assert_eq!(
        serde_json::from_value::<ApiErrorBody>(on_the_wire)?,
        limited
    );

    let refused = Response {
        id: "request-7".into(),
        ok: false,
        result: None,
        error: Some(limited.clone()),
    };
    let read: Response = serde_json::from_str(&serde_json::to_string(&refused)?)?;
    assert_eq!(read.into_result(), Err(limited));
    Ok(())
}

#[test]
fn status_says_whether_web_apply_is_on_and_why_not() -> TestResult {
    assert_eq!(
        serde_json::to_value(WebApply::On)?,
        json!({ "state": "on" })
    );
    for (reason, word) in [
        (WebApplyOff::NoGatewayToken, "no_gateway_token"),
        (WebApplyOff::NoAdminHash, "no_admin_hash"),
        (WebApplyOff::StepUpLatched, "step_up_latched"),
    ] {
        let off = WebApply::Off { reason };
        let on_the_wire = json!({ "state": "off", "reason": word });
        assert_eq!(serde_json::to_value(off)?, on_the_wire);
        assert_eq!(serde_json::from_value::<WebApply>(on_the_wire)?, off);
    }
    assert_eq!(
        serde_json::from_value::<WebApply>(json!({ "state": "off", "reason": "a_newer_reason" }))?,
        WebApply::Off {
            reason: WebApplyOff::Unknown
        },
        "a reason from a newer daemon still reads as off"
    );
    assert!(
        serde_json::from_value::<WebApply>(json!({ "state": "off" })).is_err(),
        "off always has a reason"
    );

    let from_before = json!({
        "profile": "sim",
        "mode": "simulator",
        "operational_mode": "testing",
        "transport": "sim",
        "gates": { "locked": false },
        "queue_depth": 0,
        "active_job": null,
    });
    let status: StatusResponse = serde_json::from_value(from_before.clone())?;
    assert_eq!(
        status.web_apply, None,
        "a daemon from before there was a step-up does not say"
    );
    assert_eq!(
        serde_json::to_value(&status)?,
        from_before,
        "and a status that does not say is on the wire what it was"
    );

    let says = StatusResponse {
        web_apply: Some(WebApply::Off {
            reason: WebApplyOff::NoGatewayToken,
        }),
        ..status
    };
    assert_eq!(
        serde_json::to_value(&says)?.pointer("/web_apply"),
        Some(&json!({ "state": "off", "reason": "no_gateway_token" }))
    );
    Ok(())
}

/// A status from a daemon from before #224 still says `live_writes_approved` in its
/// gates. It still reads: the field is ignored.
#[test]
fn a_status_that_still_says_live_writes_approved_reads() -> TestResult {
    let from_before = json!({
        "profile": "sim",
        "mode": "simulator",
        "operational_mode": "testing",
        "transport": "sim",
        "gates": { "live_writes_approved": true, "locked": false },
        "queue_depth": 0,
        "active_job": null,
    });
    let status: StatusResponse = serde_json::from_value(from_before)?;
    assert!(!status.gates.locked);
    Ok(())
}
