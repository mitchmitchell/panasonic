//! A request line the client did not end with its newline, cut off by the end of the
//! connection, is never acted on: a client whose write failed part way may say truly
//! that nothing it sent was carried out.

mod common;

use kxprov_api::{resolve_profile_data_dir, Profile};
use serde_json::json;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type TestError = Box<dyn std::error::Error + Send + Sync>;
type TestResult = Result<(), TestError>;

/// A plan for the caller ID name of entry 2, as a client would send it, without its
/// newline.
fn a_plan_change() -> String {
    common::request_line(
        "1",
        common::WRITER_SECRET,
        "plan_change",
        json!({ "kind": "cid_name", "index": 2, "value": "CHANGED" }),
    )
}

/// How many plans the daemon holds on disk.
fn plans_held(data: &Path) -> Result<usize, TestError> {
    let plans = data.join("plans");
    if !plans.exists() {
        return Ok(0);
    }
    let entries = std::fs::read_dir(plans)?.collect::<Result<Vec<_>, _>>()?;
    Ok(entries
        .iter()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .count())
}

#[tokio::test]
async fn a_plan_change_cut_off_before_its_newline_is_not_answered_and_plans_nothing() -> TestResult
{
    let root = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, sock) = common::init_test_daemon(&root, uid, Profile::Test);
    common::wait_daemon_api_ready(&sock).await;
    let data = resolve_profile_data_dir(root.path(), Profile::Test);

    let (mut read, mut write) = tokio::net::UnixStream::connect(&sock).await?.into_split();
    write.write_all(a_plan_change().as_bytes()).await?;
    write.shutdown().await?;
    let mut answered = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read.read_to_end(&mut answered),
    )
    .await??;
    assert!(
        answered.is_empty(),
        "{}",
        String::from_utf8_lossy(&answered)
    );
    assert_eq!(plans_held(&data)?, 0);

    let whole = common::answer_to_the_line(&sock, &a_plan_change()).await?;
    assert!(whole.ok, "{whole:?}");
    assert_eq!(plans_held(&data)?, 1, "the same line, whole, is a plan");
    Ok(())
}
