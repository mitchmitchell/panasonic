//! `kxprov backup verify` on the files the daemon writes for a backup.

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, GoliathCopyStatus, Profile, RequestBody, ResponseResult,
};
use kxprovd::backup::{image_from_wire, table_manifest, BackupMeta, BackupStore};
use kxprovd::goliath::GoliathQueue;
use kxtd1232_sim::synthetic_db;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

fn verify(file: &Path, against: Option<&Path>) -> std::io::Result<Output> {
    let mut command = std::process::Command::new(common::kxprov_binary());
    command.args(["backup", "verify"]).arg(file);
    if let Some(other) = against {
        command.arg("--against").arg(other);
    }
    command.output()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn manifest_of_the_simulator() -> Result<Vec<String>, TestError> {
    Ok(table_manifest(&synthetic_db())?
        .iter()
        .map(|entry| format!("{:#04x} {} {}", entry.table, entry.bytes, entry.sha256))
        .collect())
}

async fn backup_now(client: &mut ApiClient) -> Result<kxprov_api::BackupInfo, TestError> {
    let reply = client
        .call_auth(
            RequestBody::BackupNow,
            Some(common::bearer_auth(common::WRITER_SECRET)),
        )
        .await?;
    match reply {
        ResponseResult::BackupNow(done) => Ok(done.backup),
        other => Err(format!("unexpected reply: {other:?}").into()),
    }
}

fn saved_meta(backups: &Path, id: &str) -> Result<BackupMeta, TestError> {
    let text = std::fs::read(backups.join(format!("{id}.meta")))?;
    Ok(serde_json::from_slice(&text)?)
}

fn headerless_backup_of_the_simulator(dir: &Path) -> Result<(BackupMeta, GoliathQueue), TestError> {
    let store = BackupStore::new(dir.join("headerless"))?;
    let copies = GoliathQueue::new(dir.join("headerless-copies"))?;
    let image = image_from_wire(&synthetic_db(), None)?;
    let meta = store.save_verified(&image, &copies, None, kxprov_api::OperationalMode::Testing)?;
    Ok((meta, copies))
}

const COPY_WAIT: Duration = Duration::from_secs(10);
const COPY_POLL: Duration = Duration::from_millis(25);

async fn off_site_copy(copies: &GoliathQueue, meta: &BackupMeta) -> Result<PathBuf, TestError> {
    let deadline = Instant::now() + COPY_WAIT;
    while Instant::now() < deadline {
        match copies.status(&meta.id) {
            GoliathCopyStatus::Ok => {
                let name = meta.path.file_name().ok_or("the backup has no file name")?;
                return Ok(copies.target().join(name));
            }
            GoliathCopyStatus::Failed => return Err("the off-site copy failed".into()),
            GoliathCopyStatus::Pending => tokio::time::sleep(COPY_POLL).await,
        }
    }
    Err("the off-site copy did not finish".into())
}

#[tokio::test]
async fn a_backup_taken_by_the_daemon_verifies_and_matches_its_metadata() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let backups = resolve_profile_data_dir(tmp.path(), Profile::Sim).join("backups");
    let uid = nix::unistd::getuid().as_raw();
    let (_daemon, socket) = common::init_test_daemon(&tmp, uid, Profile::Sim);
    common::wait_daemon_api_ready(&socket).await;
    let mut client = ApiClient::connect(&socket).await?;

    let first = backup_now(&mut client).await?;
    let second = backup_now(&mut client).await?;
    assert!(first.has_header && second.has_header);
    assert_eq!(
        first.id, second.id,
        "an unchanged unit gives the same backup"
    );
    let meta = saved_meta(&backups, &first.id)?;

    let output = verify(&meta.path, None)?;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let printed = stdout(&output);
    let lines: Vec<&str> = printed.lines().collect();
    let expected = manifest_of_the_simulator()?;
    let listed: Vec<&str> = lines.iter().copied().take(expected.len()).collect();
    assert_eq!(listed, expected);
    let after_the_tables: Vec<&str> = lines.iter().copied().skip(expected.len()).collect();
    assert_eq!(
        after_the_tables,
        [
            format!("file dbh {} {}", meta.bytes, meta.sha256).as_str(),
            "meta matches"
        ]
    );

    let again = verify(&meta.path, Some(&meta.path))?;
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert!(stdout(&again).ends_with("against meta matches\nagainst identical\n"));

    let (headerless, copies) = headerless_backup_of_the_simulator(tmp.path())?;
    let across_kinds = verify(&meta.path, Some(&headerless.path))?;
    assert_eq!(across_kinds.status.code(), Some(0), "{across_kinds:?}");
    assert!(stdout(&across_kinds).ends_with("against meta matches\nagainst identical\n"));
    assert!(stdout(&across_kinds).contains("\nagainst file wire "));

    let copy = off_site_copy(&copies, &headerless).await?;
    let of_the_copy = verify(&copy, Some(&headerless.path))?;
    assert_eq!(of_the_copy.status.code(), Some(0), "{of_the_copy:?}");
    assert!(
        stdout(&of_the_copy).contains("\nmeta file-hash-only\n"),
        "the metadata beside an off-site copy holds the whole-file hash only: {of_the_copy:?}"
    );
    assert!(stdout(&of_the_copy).ends_with("against meta matches\nagainst identical\n"));
    Ok(())
}
