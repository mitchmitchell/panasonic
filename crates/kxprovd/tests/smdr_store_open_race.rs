use chrono::Utc;
use kxprov_api::{QueryLimit, SmdrApiError, SmdrQueryParams};
use kxprovd::smdr_api::{db_path, lease_journal_path, max_call_id, query};
use kxprovd::smdr_store::{
    SmdrStore, SMDR_DB_BUILD_LOCK_NAME, SMDR_DB_NAME, SMDR_DB_STAGING_NAME, SMDR_DIR_NAME,
};
use kxtd1232::smdr::DateOrder;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Barrier;

const ROUNDS: usize = 300;

fn params() -> SmdrQueryParams {
    SmdrQueryParams {
        limit: QueryLimit::new(50).expect("limit"),
        ..SmdrQueryParams::with_defaults(None, None, Utc::now().timestamp_millis() + 60_000)
    }
}

fn open_store(dir: &Path) -> SmdrStore {
    SmdrStore::open(dir, &[&dir.join("backups")], DateOrder::Mdy).expect("open")
}

struct RoundOutcome {
    failures: usize,
    queries: usize,
}

fn query_while_opening(dir: &Path) -> RoundOutcome {
    let start = Barrier::new(2);
    let opened = AtomicBool::new(false);
    let db = db_path(dir);
    let journal = lease_journal_path(dir);
    let p = params();
    std::thread::scope(|s| {
        s.spawn(|| {
            start.wait();
            drop(open_store(dir));
            opened.store(true, Ordering::Release);
        });
        start.wait();
        let mut outcome = RoundOutcome {
            failures: 0,
            queries: 0,
        };
        loop {
            let done = opened.load(Ordering::Acquire);
            outcome.queries += 1;
            if query(&db, &journal, &p) == Err(SmdrApiError::StoreFailed) {
                outcome.failures += 1;
            }
            if done {
                return outcome;
            }
        }
    })
}

#[test]
fn a_query_racing_the_first_open_never_sees_a_half_built_store() {
    let mut failures = 0;
    let mut queries = 0;
    for _ in 0..ROUNDS {
        let tmp = tempfile::tempdir().expect("tmp");
        let round = query_while_opening(tmp.path());
        failures += round.failures;
        queries += round.queries;
    }
    assert_eq!(
        failures, 0,
        "{failures} of {queries} call-log queries during SmdrStore::open returned StoreFailed"
    );
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_store_left_half_built_by_a_crash_is_never_shown_and_is_rebuilt() {
    let tmp = tempfile::tempdir().expect("tmp");
    let smdr = tmp.path().join(SMDR_DIR_NAME);
    std::fs::create_dir_all(&smdr).expect("dir");
    std::fs::write(smdr.join(SMDR_DB_STAGING_NAME), b"torn").expect("staging");
    std::fs::write(
        smdr.join(format!("{SMDR_DB_STAGING_NAME}-journal")),
        b"torn",
    )
    .expect("staging journal");
    let db = db_path(tmp.path());
    assert_eq!(
        query(&db, &lease_journal_path(tmp.path()), &params()).map(|p| p.calls.len()),
        Ok(0),
        "a store that never finished building reads as an empty call log"
    );
    drop(open_store(tmp.path()));
    assert_eq!(
        names_in(&smdr),
        vec![
            SMDR_DB_NAME.to_string(),
            SMDR_DB_BUILD_LOCK_NAME.to_string()
        ]
    );
    assert_eq!(max_call_id(&db), Ok(0));
}

#[test]
fn opens_racing_each_other_all_succeed_on_one_store() {
    const OPENERS: usize = 4;
    for _ in 0..50 {
        let tmp = tempfile::tempdir().expect("tmp");
        let start = Barrier::new(OPENERS);
        std::thread::scope(|s| {
            for _ in 0..OPENERS {
                s.spawn(|| {
                    start.wait();
                    SmdrStore::open(tmp.path(), &[&tmp.path().join("backups")], DateOrder::Mdy)
                        .map(drop)
                        .expect("every concurrent open succeeds");
                });
            }
        });
        assert_eq!(max_call_id(&db_path(tmp.path())), Ok(0));
    }
}

#[test]
fn reopening_a_store_keeps_its_calls_visible_throughout() {
    let tmp = tempfile::tempdir().expect("tmp");
    drop(open_store(tmp.path()));
    let db = db_path(tmp.path());
    assert_eq!(max_call_id(&db), Ok(0));
    let round = query_while_opening(tmp.path());
    assert_eq!(round.failures, 0, "a reopen must never hide the store");
    assert_eq!(max_call_id(&db), Ok(0));
}
