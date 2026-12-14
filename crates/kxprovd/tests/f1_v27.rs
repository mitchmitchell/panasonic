#![allow(clippy::unwrap_used)]

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, FieldKindWire, OperationalMode, Profile, RequestBody,
    ResponseResult, SetModeParams,
};
use kxprovd::audit::AuditKind;
use kxprovd::mode::{ModeFileBody, ModeStore, ProfileFileBody};
use kxprovd::sim_mark::SimMarkStore;
use std::time::Duration;

fn write_mode(dir: &std::path::Path, mode: OperationalMode) {
    std::fs::write(
        dir.join("mode.json"),
        serde_json::to_vec_pretty(&ModeFileBody { mode, counter: 0 }).unwrap(),
    )
    .unwrap();
}

fn write_profile(dir: &std::path::Path, profile: Profile) {
    std::fs::write(
        dir.join("profile.json"),
        serde_json::to_vec_pretty(&ProfileFileBody {
            profile,
            counter: 0,
        })
        .unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn mode_missing_fail_closed_with_audit() {
    let tmp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let (_d, sock) = common::init_test_daemon(&tmp, uid, Profile::Sim);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut c = ApiClient::connect(&sock).await.unwrap();
    let ResponseResult::Status(st) = c.call(RequestBody::Status).await.unwrap() else {
        panic!("status");
    };
    assert_eq!(st.operational_mode, OperationalMode::Production);
    let audit = ModeStore::new(tmp.path(), Profile::Sim)
        .audit()
        .load()
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == AuditKind::ModeMissing));
}

#[tokio::test]
async fn mode_set_via_root_socket_increments_counter() {
    let tmp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let (_d, sock) = common::init_test_daemon(&tmp, uid, Profile::Sim);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut admin = ApiClient::connect(&sock).await.unwrap();
    let ResponseResult::SetMode(r) = admin
        .call(RequestBody::SetMode {
            params: SetModeParams {
                mode: OperationalMode::Testing,
                profile: Profile::Test,
            },
        })
        .await
        .unwrap()
    else {
        panic!("set_mode");
    };
    assert_eq!(r.counter, 1);
    assert_eq!(r.mode, OperationalMode::Testing);
    assert_eq!(r.profile, Profile::Test);
    assert!(kxprovd::config::profile_epoch_counter_path(tmp.path(), Profile::Test).exists());
    let sim_root = resolve_profile_data_dir(tmp.path(), Profile::Sim);
    let raw = std::fs::read_to_string(sim_root.join("mode.json")).unwrap();
    assert!(raw.contains("counter"));
}

#[test]
fn mode_set_rejected_when_not_idle() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ModeStore::new(tmp.path(), Profile::Sim);
    let err = store
        .set_operational(OperationalMode::Production, Profile::Sim, false)
        .unwrap_err();
    assert!(err.to_string().contains("idle"));
}

#[tokio::test]
async fn sim_profile_skips_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let sim_root = resolve_profile_data_dir(tmp.path(), Profile::Sim);
    std::fs::create_dir_all(&sim_root).unwrap();
    write_mode(&sim_root, OperationalMode::Production);
    write_profile(&sim_root, Profile::Sim);
    let uid = nix::unistd::getuid().as_raw();
    let (_d, sock) = common::init_test_daemon(&tmp, uid, Profile::Sim);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut gw = ApiClient::connect(&sock).await.unwrap();
    let ResponseResult::PlanChange(plan) = gw
        .call_auth(
            RequestBody::PlanChange {
                params: kxprov_api::PlanChangeParams {
                    kind: FieldKindWire::CidName,
                    index: 2,
                    value: "Z".into(),
                },
            },
            Some(common::bearer_auth(common::WRITER_SECRET)),
        )
        .await
        .unwrap()
    else {
        panic!("plan");
    };
    let ResponseResult::BackupNow(_) = gw
        .call_auth(
            RequestBody::BackupNow {
                params: Default::default(),
            },
            Some(common::bearer_auth(common::WRITER_SECRET)),
        )
        .await
        .unwrap()
    else {
        panic!("backup");
    };
    let ResponseResult::Job(job) = gw
        .call_auth(
            RequestBody::ApplyPlan {
                params: kxprov_api::ApplyPlanParams {
                    plan_id: plan.plan_id.clone(),
                    diff_hash: plan.diff_hash.clone(),
                    grant: None,
                },
            },
            Some(common::bearer_auth(common::WRITER_SECRET)),
        )
        .await
        .unwrap()
    else {
        panic!("apply job");
    };
    assert!(job.job_id.starts_with('j'));
}

/// `submit_approval` is gone since #224. Asked for, it is answered as any method the
/// daemon does not know is, and nothing else. The unknown name here is as long as
/// `submit_approval`, so that the column the answer names is the same.
#[tokio::test]
async fn submit_approval_is_answered_as_a_method_the_daemon_does_not_know() {
    let tmp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let (_d, sock) = common::init_test_daemon(&tmp, uid, Profile::Sim);
    common::wait_daemon_api_ready(&sock).await;
    let params = serde_json::json!({
        "plan_id": "00112233",
        "diff_hash": "0".repeat(64),
        "profile": "sim",
    });
    let unknown = common::answer_to_the_line(
        &sock,
        &common::request_line(
            "r1",
            common::APPROVER_SECRET,
            "no_such_method_",
            params.clone(),
        ),
    )
    .await
    .unwrap();
    let approval = common::answer_to_the_line(
        &sock,
        &common::request_line("r1", common::APPROVER_SECRET, "submit_approval", params),
    )
    .await
    .unwrap();
    assert!(!approval.ok, "{approval:?}");
    assert_eq!(approval.result, None);
    let (Some(unknown), Some(approval)) = (unknown.error, approval.error) else {
        panic!("an unknown method is answered with an error");
    };
    assert_eq!(approval.code, unknown.code);
    assert_eq!(approval.message, unknown.message);
}

#[test]
fn sim_mark_cleared_on_build_change() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SimMarkStore::new(tmp.path());
    let stale = serde_json::json!({"build_hash":"old-build","marked_at_ms":1});
    std::fs::write(tmp.path().join("sim-passed.json"), stale.to_string()).unwrap();
    assert!(store.load_valid().unwrap().is_none());
}
