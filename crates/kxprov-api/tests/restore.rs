//! `restore` on the wire: the request a caller sends and the reply it reads.

use kxprov_api::{
    ApplyJobState, ApplyJobStatus, RequestBody, RequestEnvelope, ResponseResult, RestoreParams,
    RestoreResult,
};
use serde_json::json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_restore_request_is_spelled_with_its_backup_and_the_applies_it_puts_back() -> TestResult {
    let request = RequestEnvelope {
        id: "r1".into(),
        auth: None,
        audit: None,
        body: RequestBody::Restore {
            params: RestoreParams {
                backup_id: "b0".into(),
                apply_ids: vec!["a1".into(), "a2".into()],
            },
        },
    };
    let spelled = serde_json::to_value(&request)?;
    assert_eq!(
        spelled,
        json!({
            "id": "r1",
            "method": "restore",
            "params": { "backup_id": "b0", "apply_ids": ["a1", "a2"] },
        })
    );
    assert_eq!(serde_json::from_value::<RequestEnvelope>(spelled)?, request);
    assert!(request.body.is_mutating(), "a restore is never resent");
    Ok(())
}

#[test]
fn a_restore_reply_reads_as_a_restore_and_as_nothing_else() -> TestResult {
    let reply = json!({ "restored_from": "b0", "restore_id": "r", "frames": 3 });
    let read: ResponseResult = serde_json::from_value(reply.clone())?;
    assert_eq!(
        read,
        ResponseResult::Restore(RestoreResult {
            restored_from: "b0".into(),
            restore_id: "r".into(),
            frames: 3,
        })
    );
    assert_eq!(serde_json::to_value(&read)?, reply);
    Ok(())
}

#[test]
fn a_job_s_apply_id_is_told_when_known_and_a_reply_without_one_still_reads() -> TestResult {
    let told = ApplyJobStatus {
        job_id: "j1".into(),
        state: ApplyJobState::Ended,
        end: None,
        code: None,
        b0_recorded: None,
        apply_id: Some("a1".into()),
    };
    let spelled = serde_json::to_value(&told)?;
    assert_eq!(spelled["apply_id"], json!("a1"));
    assert_eq!(serde_json::from_value::<ApplyJobStatus>(spelled)?, told);

    let older = json!({ "job_id": "j1", "state": "ended" });
    let read: ApplyJobStatus = serde_json::from_value(older)?;
    assert_eq!(read.apply_id, None);
    let unknown = ApplyJobStatus {
        apply_id: None,
        ..told
    };
    assert_eq!(serde_json::to_value(&unknown)?.get("apply_id"), None);
    Ok(())
}
