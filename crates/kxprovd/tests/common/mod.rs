#![allow(dead_code, unused_imports, clippy::unwrap_used)]

use kxprov_api::{OperationalMode, Profile, RequestAuth};
use kxprovd::test_util::write_integration_tokens;
use std::path::Path;

pub use kxprovd::test_util::{APPROVER_SECRET, COMM_SECRET, READER_SECRET, WRITER_SECRET};

pub fn kxprov_binary() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_kxprov") {
        return std::path::PathBuf::from(p);
    }
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target")
        });
    let bin = target.join("debug/kxprov");
    if !bin.is_file() {
        let status = std::process::Command::new(env!("CARGO"))
            .args(["build", "-p", "kxprov", "--bin", "kxprov"])
            .env("CARGO_TARGET_DIR", &target)
            .status()
            .expect("spawn cargo build -p kxprov");
        assert!(status.success(), "cargo build -p kxprov failed");
    }
    assert!(
        bin.is_file(),
        "kxprov not at {}; run via cargo test",
        bin.display()
    );
    bin
}

pub fn bearer_auth(secret: &str) -> RequestAuth {
    RequestAuth {
        bearer: secret.to_string(),
    }
}

pub fn init_test_daemon(
    tmp: &tempfile::TempDir,
    uid: u32,
    profile: Profile,
) -> (kxprovd::Daemon, std::path::PathBuf) {
    write_integration_tokens(&tmp.path().join("tokens.json"));
    kxprovd::Daemon::sim_for_tests_profile(tmp.path(), uid, profile)
}

/// Poll until the daemon Unix socket accepts API connections (avoids fixed sleeps in integration tests).
pub async fn wait_daemon_api_ready(sock: &std::path::Path) {
    use kxprov_api::ApiClient;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if sock.exists() {
            if let Ok(mut c) = ApiClient::connect(sock).await {
                if c.call(kxprov_api::RequestBody::Status).await.is_ok() {
                    return;
                }
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "daemon socket {} not ready for Status within 10s",
                sock.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Daemon where `local_uid` connects as read-only (not admin/gateway).
pub fn init_test_daemon_local_readonly(
    tmp: &tempfile::TempDir,
    local_uid: u32,
    profile: Profile,
) -> (kxprovd::Daemon, std::path::PathBuf) {
    kxprovd::Daemon::sim_for_tests_profile_peers(
        tmp.path(),
        local_uid,
        profile,
        local_uid.wrapping_add(9002),
        local_uid.wrapping_add(9001),
    )
}

/// A stand-in backup the daemon counts: a whole `.dbh` image of the simulator's
/// synthetic tables whose header, after its label, is all `header_fill`, and metadata
/// that describes it truly, as a daemon wrote it for a simulator's `.dbh` before the
/// digest of the tables was recorded and before headers were generated: its id is the
/// start of the file's own hash. So two stand-ins with different fills are two
/// backups. It stands in only for when it was taken, in which mode, and with which
/// caller-ID digest.
fn write_stand_in_backup(
    backups_dir: &Path,
    header_fill: u8,
    created_at_ms: u64,
    digest: &str,
    operational_mode: OperationalMode,
) {
    use kxprovd::backup::{image_from_wire, BackupHeader, BackupLine, BackupMeta};
    use kxtd1232::dbh_header::{Label, LABEL_LEN};
    use kxtd1232::dbh_image::HEADER_LEN;
    use sha2::{Digest, Sha256};
    let image = image_from_wire(&kxtd1232_sim::synthetic_db(), &Label::default()).unwrap();
    let mut bytes = image.bytes().to_vec();
    bytes[LABEL_LEN..HEADER_LEN].fill(header_fill);
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let id: String = sha256
        .chars()
        .take(kxprov_api::BACKUP_ID_HEX_DIGITS)
        .collect();
    let meta = BackupMeta {
        id: id.clone(),
        created_at_ms,
        bytes: bytes.len() as u64,
        sha256,
        tables_sha256: None,
        path: backups_dir.join(format!("{id}.dbh")),
        caller_id_digest: Some(digest.into()),
        operational_mode: Some(operational_mode),
        header: BackupHeader::Simulator,
        generator: None,
        tables: image.tables().to_vec(),
        line: Some(BackupLine::Simulator),
        profile: Some(match operational_mode {
            OperationalMode::Production => kxprov_api::Profile::Prod,
            OperationalMode::Testing => kxprov_api::Profile::Test,
        }),
        saves: Vec::new(),
    };
    std::fs::write(
        backups_dir.join(format!("{id}.meta")),
        serde_json::to_vec_pretty(&meta).unwrap(),
    )
    .unwrap();
    kxprovd::test_util::write_bytes_best_effort(&meta.path, bytes);
}

pub fn write_testing_mode_backup_meta(backups_dir: &Path, digest: &str) {
    write_stand_in_backup(
        backups_dir,
        0xAA,
        9_000_000,
        digest,
        OperationalMode::Testing,
    );
}

pub fn write_prod_mode_backup_meta(backups_dir: &Path, digest: &str) {
    write_stand_in_backup(
        backups_dir,
        0xBB,
        10_000_000,
        digest,
        OperationalMode::Production,
    );
}

use kxprov_api::{ApiClient, DiffHash, RequestBody};

/// Satisfies prod apply gates; the approval RPC body is not part of fixture assertions.
pub async fn submit_test_approval(
    approver: &mut ApiClient,
    plan_id: &str,
    diff_hash: DiffHash,
    profile: Profile,
) {
    approver
        .call_auth(
            RequestBody::SubmitApproval {
                params: kxprov_api::SubmitApprovalParams {
                    plan_id: plan_id.to_string(),
                    diff_hash,
                    profile,
                    grant: None,
                },
            },
            Some(bearer_auth(APPROVER_SECRET)),
        )
        .await
        .expect("submit approval");
}

/// What the daemon at `sock` answers to `line`, sent as it is on a connection of its
/// own. For a request the typed client cannot make, and for the id an answer comes
/// under, which the typed client does not show.
pub async fn answer_to_the_line(
    sock: &Path,
    line: &str,
) -> Result<kxprov_api::Response, Box<dyn std::error::Error + Send + Sync>> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let (read, mut write) = tokio::net::UnixStream::connect(sock).await?.into_split();
    write.write_all(line.as_bytes()).await?;
    write.write_all(b"\n").await?;
    let mut answer = String::new();
    BufReader::new(read).read_line(&mut answer).await?;
    Ok(serde_json::from_str(&answer)?)
}

/// A request line as a client would send it: `method` with `params`, under the id
/// `id` and the bearer `secret`.
pub fn request_line(id: &str, secret: &str, method: &str, params: serde_json::Value) -> String {
    serde_json::json!({
        "id": id,
        "auth": { "bearer": secret },
        "method": method,
        "params": params,
    })
    .to_string()
}
