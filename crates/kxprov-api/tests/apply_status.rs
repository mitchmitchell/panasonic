//! `apply_status` on the wire: the request, every part of the reply by the name it is
//! sent under, and the whole of what a reply can carry.

use std::collections::BTreeSet;

use kxprov_api::{
    ApplyApprovalRequiredResult, ApplyEnd, ApplyGates, ApplyJobState, ApplyJobStatus,
    ApplyPlanAwaitingStatus, ApplyStatusParams, ApplyStatusResult, ApprovalState, ApprovalStatus,
    B0Backup, BackupLine, DiffHash, GateRefusal, JobRef, PlanId, PlanStatus, Profile, RequestBody,
    RequestEnvelope, Response, ResponseResult,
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
const DIFF: &str = "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface";

fn asking() -> RequestEnvelope {
    RequestEnvelope {
        id: "7".into(),
        auth: None,
        audit: None,
        body: RequestBody::ApplyStatus {
            params: ApplyStatusParams {
                plan_id: the_plan(),
            },
        },
    }
}

/// A plan nothing has been done with, on a daemon where nothing refuses and no backup is
/// asked for: the least a reply holds.
fn untouched() -> ApplyStatusResult {
    ApplyStatusResult {
        plan: PlanStatus {
            plan_id: the_plan(),
            diff_hash: DiffHash(DIFF.into()),
            profile: Profile::Test,
            expires_at_ms: 1_700_000_900_000,
            applied_at_ms: None,
        },
        gates: ApplyGates {
            locked: false,
            transition_blocked: false,
            line: BackupLine::Simulator,
            profile: Profile::Test,
            refused_by: None,
        },
        approval: ApprovalStatus {
            required: false,
            state: ApprovalState::None,
        },
        b0_expected: None,
        b0_unlisted: false,
        job: None,
    }
}

/// A plan with every part of the reply present.
fn applied() -> ApplyStatusResult {
    let least = untouched();
    ApplyStatusResult {
        plan: PlanStatus {
            profile: Profile::Prod,
            applied_at_ms: Some(1_700_000_100_000),
            ..least.plan
        },
        gates: ApplyGates {
            locked: true,
            profile: Profile::Prod,
            refused_by: Some(GateRefusal::Locked),
            ..least.gates
        },
        approval: ApprovalStatus {
            required: true,
            state: ApprovalState::Active {
                expires_at_ms: 1_700_000_600_000,
            },
        },
        b0_expected: Some(B0Backup {
            backup_id: "00112233aabbccdd".into(),
            taken_at_ms: 1_700_000_000_000,
            label: Some("BEFORE THE MOVE".into()),
        }),
        b0_unlisted: false,
        job: Some(ApplyJobStatus {
            apply_id: None,
            job_id: "j4".into(),
            state: ApplyJobState::Ended,
            end: Some(ApplyEnd::RolledBack),
            code: Some("apply".into()),
            b0_recorded: Some("00112233aabbccdd".into()),
        }),
    }
}

fn reply_with(status: ApplyStatusResult) -> Response {
    Response {
        id: "7".into(),
        ok: true,
        result: Some(ResponseResult::ApplyStatus(status)),
        error: None,
    }
}

/// Every key of `value`, by its path from the top.
fn keys_of(value: &Value, under: &str, into: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            for (name, inner) in fields {
                let path = if under.is_empty() {
                    name.clone()
                } else {
                    format!("{under}.{name}")
                };
                keys_of(inner, &path, into);
                into.insert(path);
            }
        }
        Value::Array(items) => {
            for item in items {
                keys_of(item, under, into);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[test]
fn the_request_names_one_plan_and_is_not_one_that_changes_anything() -> TestResult {
    let sent = serde_json::to_string(&asking())?;
    assert_eq!(
        sent,
        format!(r#"{{"id":"7","method":"apply_status","params":{{"plan_id":"{PLAN}"}}}}"#)
    );
    let parsed: RequestEnvelope = serde_json::from_str(&sent)?;
    assert_eq!(parsed, asking());
    assert!(!parsed.body.is_mutating());
    Ok(())
}

#[test]
fn a_request_that_names_no_plan_is_not_a_request() {
    for not_one in [
        r#"{"id":"7","method":"apply_status"}"#,
        r#"{"id":"7","method":"apply_status","params":{}}"#,
        r#"{"id":"7","method":"apply_status","params":{"plan_id":7}}"#,
    ] {
        let parsed = serde_json::from_str::<RequestEnvelope>(not_one);
        assert!(parsed.is_err(), "{not_one}: {parsed:?}");
    }
}

#[test]
fn a_plan_id_is_thirty_two_hex_digits_in_lower_case_and_nothing_else() {
    let is_plan_id = |text: &str| text.parse::<kxprov_api::PlanId>().is_ok();
    assert!(is_plan_id(PLAN));
    assert!(is_plan_id("ffffffffffffffffffffffffffffffff"));
    for not_one in [
        "",
        "0123abcd",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcdeg",
        "../../../../etc/passwd/0123456789",
        "0123456789abcdef/123456789abcdef",
        "0123456789abcdef0123456789abcde\n",
        " 123456789abcdef0123456789abcdef",
    ] {
        assert!(!is_plan_id(not_one), "{not_one:?}");
    }
}

#[test]
fn the_least_reply_is_sent_with_no_backup_and_no_job_and_comes_back_as_itself() -> TestResult {
    let sent = serde_json::to_value(reply_with(untouched()))?;
    assert_eq!(
        sent,
        json!({
            "id": "7",
            "ok": true,
            "result": {
                "plan": {
                    "plan_id": PLAN,
                    "diff_hash": DIFF,
                    "profile": "test",
                    "expires_at_ms": 1_700_000_900_000_u64,
                },
                "gates": {
                    "locked": false,
                    "transition_blocked": false,
                    "line": "simulator",
                    "profile": "test",
                },
                "approval": { "required": false, "state": "none" },
            },
        })
    );
    assert_eq!(
        serde_json::from_value::<Response>(sent)?,
        reply_with(untouched()),
        "of the kinds of reply, it is read back as this one"
    );
    Ok(())
}

/// The least reply of a daemon from before #224, which still says
/// `gates.live_writes_approved`, reads as the same reply: the field is ignored.
#[test]
fn a_reply_that_still_says_live_writes_approved_reads_as_the_least_reply() -> TestResult {
    let from_before = json!({
        "id": "7",
        "ok": true,
        "result": {
            "plan": {
                "plan_id": PLAN,
                "diff_hash": DIFF,
                "profile": "test",
                "expires_at_ms": 1_700_000_900_000_u64,
            },
            "gates": {
                "locked": false,
                "live_writes_approved": true,
                "transition_blocked": false,
                "line": "simulator",
                "profile": "test",
            },
            "approval": { "required": false, "state": "none" },
        },
    });
    assert_eq!(
        serde_json::from_value::<Response>(from_before)?,
        reply_with(untouched())
    );
    Ok(())
}

#[test]
fn the_fullest_reply_is_sent_under_these_names_and_comes_back_as_itself() -> TestResult {
    let sent = serde_json::to_value(reply_with(applied()))?;
    assert_eq!(
        sent,
        json!({
            "id": "7",
            "ok": true,
            "result": {
                "plan": {
                    "plan_id": PLAN,
                    "diff_hash": DIFF,
                    "profile": "prod",
                    "expires_at_ms": 1_700_000_900_000_u64,
                    "applied_at_ms": 1_700_000_100_000_u64,
                },
                "gates": {
                    "locked": true,
                    "transition_blocked": false,
                    "line": "simulator",
                    "profile": "prod",
                    "refused_by": "locked",
                },
                "approval": {
                    "required": true,
                    "state": { "active": { "expires_at_ms": 1_700_000_600_000_u64 } },
                },
                "b0_expected": {
                    "backup_id": "00112233aabbccdd",
                    "taken_at_ms": 1_700_000_000_000_u64,
                    "label": "BEFORE THE MOVE",
                },
                "job": {
                    "job_id": "j4",
                    "state": "ended",
                    "end": "rolled_back",
                    "code": "apply",
                    "b0_recorded": "00112233aabbccdd",
                },
            },
        })
    );
    assert_eq!(
        serde_json::from_value::<Response>(sent)?,
        reply_with(applied())
    );
    Ok(())
}

#[test]
fn a_reply_carries_these_fields_and_no_others() -> TestResult {
    let mut carried = BTreeSet::new();
    for status in [
        applied(),
        ApplyStatusResult {
            b0_expected: None,
            b0_unlisted: true,
            ..applied()
        },
    ] {
        keys_of(&serde_json::to_value(status)?, "", &mut carried);
    }
    let allowed: BTreeSet<String> = [
        "approval",
        "approval.required",
        "approval.state",
        "approval.state.active",
        "approval.state.active.expires_at_ms",
        "b0_expected",
        "b0_expected.backup_id",
        "b0_expected.label",
        "b0_expected.taken_at_ms",
        "b0_unlisted",
        "gates",
        "gates.line",
        "gates.locked",
        "gates.profile",
        "gates.refused_by",
        "gates.transition_blocked",
        "job",
        "job.b0_recorded",
        "job.code",
        "job.end",
        "job.job_id",
        "job.state",
        "plan",
        "plan.applied_at_ms",
        "plan.diff_hash",
        "plan.expires_at_ms",
        "plan.plan_id",
        "plan.profile",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(
        carried, allowed,
        "a reply names no token, no session, no path, no frame and no byte of a field; a \
         field added to it is added here on purpose"
    );
    Ok(())
}

#[test]
fn where_the_approval_stands_is_sent_as_one_of_three() -> TestResult {
    for (state, sent) in [
        (ApprovalState::None, json!("none")),
        (
            ApprovalState::Active { expires_at_ms: 9 },
            json!({ "active": { "expires_at_ms": 9 } }),
        ),
        (ApprovalState::Consumed, json!("consumed")),
    ] {
        assert_eq!(serde_json::to_value(state)?, sent);
        assert_eq!(serde_json::from_value::<ApprovalState>(sent)?, state);
    }
    Ok(())
}

#[test]
fn b0_is_a_backup_and_b0_unlisted_is_sent_only_when_true() -> TestResult {
    let with_no_label = B0Backup {
        backup_id: "00112233aabbccdd".into(),
        taken_at_ms: 5,
        label: None,
    };
    let sent = serde_json::to_value(&with_no_label)?;
    assert_eq!(
        sent,
        json!({ "backup_id": "00112233aabbccdd", "taken_at_ms": 5 })
    );
    assert_eq!(serde_json::from_value::<B0Backup>(sent)?, with_no_label);

    let unlisted = ApplyStatusResult {
        b0_unlisted: true,
        ..untouched()
    };
    let sent = serde_json::to_value(&unlisted)?;
    assert_eq!(sent["b0_unlisted"], json!(true));
    assert_eq!(sent.get("b0_expected"), None);
    assert_eq!(serde_json::from_value::<ApplyStatusResult>(sent)?, unlisted);
    let listed = serde_json::to_value(untouched())?;
    assert_eq!(listed.get("b0_unlisted"), None, "false is not sent");
    assert!(!serde_json::from_value::<ApplyStatusResult>(listed)?.b0_unlisted);
    Ok(())
}

/// The daemon and the gateway are deployed together. A reply from a daemon from before
/// #224 that still spells a refusal of B0 does not read as a backup or as no B0: it
/// fails, so a mismatched deploy is seen.
#[test]
fn a_b0_refusal_from_an_older_daemon_fails_to_read() -> TestResult {
    let mut older = serde_json::to_value(untouched())?;
    older["b0_expected"] = json!({ "refused": "no_backup" });
    assert!(serde_json::from_value::<ApplyStatusResult>(older).is_err());
    Ok(())
}

#[test]
fn a_gate_a_job_state_and_an_end_are_each_sent_by_name() -> TestResult {
    for (gate, name) in [
        (GateRefusal::Locked, "locked"),
        (GateRefusal::TransitionBlocked, "transition_blocked"),
    ] {
        assert_eq!(serde_json::to_value(gate)?, json!(name));
        assert_eq!(serde_json::from_value::<GateRefusal>(json!(name))?, gate);
    }
    for (state, name) in [
        (ApplyJobState::Queued, "queued"),
        (ApplyJobState::Running, "running"),
        (ApplyJobState::Ended, "ended"),
    ] {
        assert_eq!(serde_json::to_value(state)?, json!(name));
        assert_eq!(serde_json::from_value::<ApplyJobState>(json!(name))?, state);
    }
    for (end, name) in [
        (ApplyEnd::Applied, "applied"),
        (ApplyEnd::NothingSent, "nothing_sent"),
        (ApplyEnd::MayHaveSent, "may_have_sent"),
        (ApplyEnd::RolledBack, "rolled_back"),
        (ApplyEnd::CutShort, "cut_short"),
        (ApplyEnd::Unterminated, "unterminated"),
    ] {
        assert_eq!(serde_json::to_value(end)?, json!(name));
        assert_eq!(serde_json::from_value::<ApplyEnd>(json!(name))?, end);
    }
    Ok(())
}

#[test]
fn a_job_that_waits_is_sent_with_no_end_no_code_and_no_backup() -> TestResult {
    let waiting = ApplyJobStatus {
        apply_id: None,
        job_id: "j9".into(),
        state: ApplyJobState::Queued,
        end: None,
        code: None,
        b0_recorded: None,
    };
    let sent = serde_json::to_value(&waiting)?;
    assert_eq!(sent, json!({ "job_id": "j9", "state": "queued" }));
    assert_eq!(serde_json::from_value::<ApplyJobStatus>(sent)?, waiting);
    Ok(())
}

#[test]
fn the_replies_an_apply_already_had_are_still_read_as_what_they_are() -> TestResult {
    let queued = Response {
        id: "7".into(),
        ok: true,
        result: Some(ResponseResult::Job(JobRef {
            job_id: "j4".into(),
        })),
        error: None,
    };
    let awaits = Response {
        id: "7".into(),
        ok: true,
        result: Some(ResponseResult::ApplyApprovalRequired(
            ApplyApprovalRequiredResult {
                plan_id: the_plan(),
                diff_hash: DiffHash(DIFF.into()),
                status: ApplyPlanAwaitingStatus::ApprovalRequired,
            },
        )),
        error: None,
    };
    for reply in [queued, awaits] {
        let sent = serde_json::to_string(&reply)?;
        assert_eq!(serde_json::from_str::<Response>(&sent)?, reply, "{sent}");
    }
    Ok(())
}
