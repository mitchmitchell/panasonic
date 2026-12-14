//! A plan of a secret table is scrubbed by the daemon itself: by the sweep when the
//! daemon starts, by the sweep that runs at intervals, and by the worker when an apply
//! of it ends, even one that fails. No secret table is editable yet, so the plans are
//! put into the store as a table PR's plans would be.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test setup failures should abort the test"
)]

mod common;

use std::path::Path;
use std::time::Duration;

use kxprov_api::{
    ApiClient, ApplyPlanParams, FieldKindWire, PlanChangeParams, PlanId, Profile, RequestBody,
    ResponseResult, TokenId,
};
use kxprovd::plan_store::{PlanSnapshot, PlanStore, StoredWrite};
use kxtd1232::FieldKind;

fn a_secret_snapshot() -> PlanSnapshot {
    PlanSnapshot {
        table: FieldKind::PasswordUser.table(),
        record_size: 16,
        writes: vec![StoredWrite {
            table: FieldKind::PasswordUser.table(),
            record: 0,
            word: 4,
            base: vec![0; 4],
            new: FieldKind::PasswordUser.encode("3602859").unwrap(),
        }],
        diff: vec!["user password: changed".into()],
    }
}

async fn scrubbed_within(store: &PlanStore, id: &PlanId, wait: Duration) -> bool {
    let until = tokio::time::Instant::now() + wait;
    loop {
        if store.get(id).unwrap().scrubbed {
            return true;
        }
        if tokio::time::Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn plans_of(root: &Path) -> PlanStore {
    let data = kxprovd::config::profile_data_dir(root, Profile::Sim);
    PlanStore::new(data.join("plans")).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_scrubs_secret_plans_at_start_at_intervals_and_after_an_apply() {
    let tmp = tempfile::tempdir().unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let planted = TokenId("someone".into());

    let before_start = plans_of(tmp.path())
        .put(Profile::Sim, &planted, &a_secret_snapshot(), 0)
        .unwrap();

    let (mut config, sock) =
        kxprovd::Daemon::sim_test_config(tmp.path(), uid, Profile::Sim, uid.wrapping_add(1), uid);
    config.plan_sweep_every = Duration::from_millis(200);
    let _daemon = kxprovd::Daemon::try_for_tests_on(config).unwrap();
    common::wait_daemon_api_ready(&sock).await;
    let store = plans_of(tmp.path());

    assert!(
        store.get(&before_start.id).unwrap().scrubbed,
        "scrubbed by the sweep at start"
    );

    let after_start = store
        .put(Profile::Sim, &planted, &a_secret_snapshot(), 0)
        .unwrap();
    assert!(
        scrubbed_within(&store, &after_start.id, Duration::from_secs(5)).await,
        "scrubbed by the sweep at intervals"
    );

    let writer = || Some(common::bearer_auth(common::WRITER_SECRET));
    let mut api = ApiClient::connect(&sock).await.unwrap();
    let ResponseResult::PlanChange(public) = api
        .call_auth(
            RequestBody::PlanChange {
                params: PlanChangeParams {
                    kind: FieldKindWire::CidName,
                    index: 3,
                    value: "SCRUB TEST".into(),
                },
            },
            writer(),
        )
        .await
        .unwrap()
    else {
        panic!("not a plan");
    };
    let writer_token = store.get(&public.plan_id).unwrap().creator_token;

    let live = store
        .put(
            Profile::Sim,
            &writer_token,
            &a_secret_snapshot(),
            kxprovd::time::now_ms(),
        )
        .unwrap();
    let applied = api
        .call_auth(
            RequestBody::ApplyPlan {
                params: ApplyPlanParams {
                    plan_id: live.id.clone(),
                    diff_hash: live.diff_hash.clone(),
                    grant: None,
                },
            },
            writer(),
        )
        .await;
    assert!(
        scrubbed_within(&store, &live.id, Duration::from_secs(10)).await,
        "scrubbed by the worker once its apply ended: {applied:?}"
    );
    let after = store.get(&live.id).unwrap();
    assert!(
        after.applied_at_ms.is_none(),
        "the apply failed: no table is editable"
    );
    assert!(after.salt.is_none());
    assert!(after.writes.iter().all(|w| w.new.iter().all(|b| *b == 0)));
}
