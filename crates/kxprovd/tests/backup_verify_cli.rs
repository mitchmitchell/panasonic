//! `kxprov backup verify` on the files the daemon writes for a backup.

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, GoliathCopyStatus, Profile, RequestBody, ResponseResult,
};
use kxprovd::backup::{image_from_wire, table_manifest, BackupHeader, BackupMeta, BackupStore};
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

fn verify_requiring_meta(file: &Path) -> std::io::Result<Output> {
    std::process::Command::new(common::kxprov_binary())
        .args(["backup", "verify", "--require-meta"])
        .arg(file)
        .output()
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
            RequestBody::BackupNow {
                params: Default::default(),
            },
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

fn a_backup_of_the_serial_line(dir: &Path) -> Result<(BackupMeta, GoliathQueue), TestError> {
    let store = BackupStore::new(dir.join("serial"), kxprov_api::Profile::Test)?;
    let copies = GoliathQueue::new(dir.join("serial-copies"))?;
    let image = image_from_wire(&synthetic_db(), &kxtd1232::dbh_header::Label::default())?;
    let meta = store.save_verified(
        &image,
        &copies,
        kxprovd::backup::Taken {
            line: kxprovd::backup::BackupLine::Serial,
            operational_mode: kxprov_api::OperationalMode::Testing,
            profile: kxprov_api::Profile::Test,
        },
    )?;
    Ok((meta, copies))
}

/// The tables of `generated` as a `.wire` file in `dir`, with the metadata a daemon
/// wrote beside one before headers were generated: the same record, of that file.
fn as_a_wire_backup(dir: &Path, generated: &BackupMeta) -> Result<BackupMeta, TestError> {
    use sha2::{Digest, Sha256};
    let wire = synthetic_db();
    let bytes = kxtd1232::wire_image::encode(|id| wire.get(&id).map(Vec::as_slice))?;
    std::fs::create_dir_all(dir)?;
    let meta = BackupMeta {
        path: dir.join(format!("{}.wire", generated.id)),
        bytes: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(&bytes)),
        header: BackupHeader::None,
        generator: None,
        ..generated.clone()
    };
    std::fs::write(&meta.path, &bytes)?;
    std::fs::write(
        dir.join(format!("{}.meta", meta.id)),
        serde_json::to_vec(&meta)?,
    )?;
    Ok(meta)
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
    let meta = saved_meta(&backups, &first.id)?;
    let after_the_first = verify_requiring_meta(&meta.path)?;
    assert_eq!(
        after_the_first.status.code(),
        Some(0),
        "{after_the_first:?}"
    );
    let of_its_tables = first
        .tables_sha256
        .clone()
        .ok_or("the daemon did not say the digest of the tables")?;
    let file_and_id_lines = format!(
        "\nfile dbh {} {}\nid {} {of_its_tables}\nmeta matches\n",
        first.bytes, first.sha256, first.id
    );
    assert!(
        stdout(&after_the_first).contains(&file_and_id_lines),
        "step 1 prints the hash, the id and the digest the daemon returned: {after_the_first:?}"
    );

    let second = backup_now(&mut client).await?;
    assert!(first.has_header && second.has_header);
    assert_eq!(
        second.tables_sha256,
        Some(of_its_tables.clone()),
        "step 2: a second full read of an unchanged unit holds the same tables, by their \
         full digest"
    );
    assert_eq!(second.id, first.id);
    assert_eq!(
        second.sha256, first.sha256,
        "and it is the same backup: the file saved first stands"
    );
    let rewritten = saved_meta(&backups, &first.id)?;
    assert!(
        rewritten.created_at_ms >= meta.created_at_ms && rewritten.sha256 == meta.sha256,
        "the second save writes the metadata again"
    );
    let after_the_second = verify_requiring_meta(&meta.path)?;
    assert_eq!(
        stdout(&after_the_second),
        stdout(&after_the_first),
        "step 3: the same file line and `meta matches` after the second save"
    );
    assert_eq!(after_the_second.status.code(), Some(0));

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
            format!("id {} {of_its_tables}", meta.id).as_str(),
            "meta matches",
            "meta header generated"
        ]
    );

    let other_id = format!("{:0>16}", "1");
    assert_ne!(other_id, meta.id);
    let renamed = tmp.path().join(format!("{other_id}.dbh"));
    std::fs::copy(&meta.path, &renamed)?;
    let under_another_id = verify(&renamed, None)?;
    assert_eq!(
        under_another_id.status.code(),
        Some(1),
        "an image under an id that is not the start of its hash is refused: {under_another_id:?}"
    );
    assert_eq!(
        meta.path.file_stem().and_then(|stem| stem.to_str()),
        Some(meta.id.as_str()),
        "the daemon names a backup by its id, which is what `verify` holds the hash to"
    );
    assert_eq!(meta.tables_sha256, Some(of_its_tables.clone()));
    assert!(of_its_tables.starts_with(&meta.id) && meta.id.len() == 16);
    assert!(
        !meta.sha256.starts_with(&meta.id),
        "the id of a .dbh is cut from the digest of its tables and not from its own hash"
    );

    let again = verify(&meta.path, Some(&meta.path))?;
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert!(stdout(&again)
        .ends_with("against meta matches\nagainst meta header generated\nagainst identical\n"));

    let (of_the_serial_line, copies) = a_backup_of_the_serial_line(tmp.path())?;
    assert_eq!(
        (
            of_the_serial_line.id.as_str(),
            of_the_serial_line.sha256.as_str(),
            of_the_serial_line.header
        ),
        (
            meta.id.as_str(),
            meta.sha256.as_str(),
            BackupHeader::Generated
        ),
        "the same tables make the same file on the serial line as on the simulator"
    );
    let across_lines = verify(&meta.path, Some(&of_the_serial_line.path))?;
    assert_eq!(across_lines.status.code(), Some(0), "{across_lines:?}");
    let generated_and_identical =
        "against meta matches\nagainst meta header generated\nagainst identical\n";
    assert!(stdout(&across_lines).ends_with(generated_and_identical));

    let headerless = as_a_wire_backup(&tmp.path().join("headerless"), &meta)?;
    assert_eq!(
        headerless.sha256, of_its_tables,
        "for a wire image the digest of the tables is the file's own hash"
    );
    let across_kinds = verify(&meta.path, Some(&headerless.path))?;
    assert_eq!(across_kinds.status.code(), Some(0), "{across_kinds:?}");
    assert!(
        stdout(&across_kinds)
            .ends_with("against meta matches\nagainst meta header none\nagainst identical\n"),
        "a .wire that an older daemon stored and a generated .dbh of the same tables are \
         identical: {across_kinds:?}"
    );
    assert!(stdout(&across_kinds).contains("\nagainst file wire "));

    let copy = off_site_copy(&copies, &of_the_serial_line).await?;
    let of_the_copy = verify(&copy, Some(&of_the_serial_line.path))?;
    assert_eq!(of_the_copy.status.code(), Some(0), "{of_the_copy:?}");
    assert!(
        stdout(&of_the_copy).contains("\nmeta file-hash-only\nmeta header unstated\n"),
        "the metadata beside an off-site copy holds the whole-file hash only: {of_the_copy:?}"
    );
    assert!(stdout(&of_the_copy).ends_with(generated_and_identical));
    let copy_required = verify_requiring_meta(&copy)?;
    assert_eq!(
        copy_required.status.code(),
        Some(1),
        "the metadata beside a copy lists no tables: {copy_required:?}"
    );

    let as_the_unit = BackupMeta {
        header: BackupHeader::Unit,
        ..meta.clone()
    };
    std::fs::write(
        backups.join(format!("{}.meta", meta.id)),
        serde_json::to_vec(&as_the_unit)?,
    )?;
    let of_the_unit = verify(&meta.path, None)?;
    assert_eq!(of_the_unit.status.code(), Some(0), "{of_the_unit:?}");
    assert!(
        stdout(&of_the_unit).ends_with("meta matches\nmeta header unit\n"),
        "the word is the one the daemon writes: {of_the_unit:?}"
    );
    Ok(())
}
