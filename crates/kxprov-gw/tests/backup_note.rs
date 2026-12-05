//! A backup note through the gateway's `DaemonClient` to a real `kxprovd`: the note
//! goes out, the label comes back, and a refusal comes back as one.

use std::path::Path;
use std::time::{Duration, Instant};

use kxprov_api::{Profile, Scope, TokenId};
use kxprov_gw::daemon_client::DaemonClient;
use kxprov_mock::{
    BackendError, BackupInfo, BackupNowRequest, CallerIdentity, DaemonBackend, McpTokenIdentity,
    ScopeSet,
};
use kxprovd::test_util::{GATEWAY_SECRET, WRITER_SECRET};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const SOCKET_WAIT: Duration = Duration::from_secs(10);
const SOCKET_POLL: Duration = Duration::from_millis(20);

struct Running {
    _daemon: kxprovd::Daemon,
    _dir: tempfile::TempDir,
    client: std::sync::Arc<DaemonClient>,
}

async fn socket_is_there(socket: &Path) -> TestResult {
    let deadline = Instant::now() + SOCKET_WAIT;
    while !socket.exists() {
        if Instant::now() >= deadline {
            return Err(format!("no daemon socket at {}", socket.display()).into());
        }
        tokio::time::sleep(SOCKET_POLL).await;
    }
    Ok(())
}

async fn a_gateway_on_a_daemon() -> Result<Running, TestError> {
    let dir = tempfile::tempdir()?;
    let uid = nix::unistd::getuid().as_raw();
    let (daemon, socket) =
        kxprovd::Daemon::sim_for_tests_as_gateway_profile(dir.path(), uid, Profile::Sim);
    socket_is_there(&socket).await?;
    let client = DaemonClient::connect(&socket, GATEWAY_SECRET.to_string()).await?;
    Ok(Running {
        _daemon: daemon,
        _dir: dir,
        client,
    })
}

fn a_writer() -> CallerIdentity {
    CallerIdentity::Mcp(McpTokenIdentity {
        token_id: TokenId("writer".into()),
        agent_name: "writer".into(),
        scopes: ScopeSet::empty()
            .with(Scope::Read)
            .with(Scope::Plan)
            .with(Scope::Write),
        bearer: WRITER_SECRET.into(),
    })
}

fn noted(note: &str) -> BackupNowRequest {
    BackupNowRequest {
        note: Some(note.to_owned()),
    }
}

async fn listed(running: &Running) -> Result<Vec<BackupInfo>, BackendError> {
    Ok(running.client.list_backups(&a_writer()).await?.backups)
}

#[tokio::test]
async fn a_note_sent_through_the_gateway_is_the_label_the_daemon_tells_of_the_backup() -> TestResult
{
    let running = a_gateway_on_a_daemon().await?;
    let taken = running
        .client
        .backup_now(&a_writer(), noted("BEFORE THE MOVE"))
        .await?;
    assert_eq!(taken.label.as_deref(), Some("BEFORE THE MOVE"));
    assert_eq!(listed(&running).await?, vec![taken]);
    Ok(())
}

#[tokio::test]
async fn a_backup_asked_for_with_no_note_comes_back_with_the_default_label() -> TestResult {
    let running = a_gateway_on_a_daemon().await?;
    let taken = running
        .client
        .backup_now(&a_writer(), BackupNowRequest::default())
        .await?;
    assert_eq!(
        taken.label.as_deref(),
        Some(kxtd1232::dbh_header::DEFAULT_LABEL)
    );
    Ok(())
}

#[tokio::test]
async fn a_note_the_daemon_refuses_comes_back_as_a_bad_note_and_no_backup_is_taken() -> TestResult {
    let running = a_gateway_on_a_daemon().await?;
    for not_a_label in ["1234567890123456789012345678901", "TWO\nLINES", "CAF\u{c9}"] {
        let refused = running
            .client
            .backup_now(&a_writer(), noted(not_a_label))
            .await;
        assert!(
            matches!(refused, Err(BackendError::BadNote)),
            "{not_a_label:?}: {refused:?}"
        );
        assert_eq!(listed(&running).await?, Vec::new(), "{not_a_label:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_later_note_for_the_same_tables_comes_back_as_the_label_the_stored_file_has() -> TestResult
{
    let running = a_gateway_on_a_daemon().await?;
    let first = running
        .client
        .backup_now(&a_writer(), noted("FIRST"))
        .await?;
    let again = running
        .client
        .backup_now(&a_writer(), noted("SECOND"))
        .await?;
    assert_eq!(again.id, first.id);
    assert_eq!(
        again.label.as_deref(),
        Some("FIRST"),
        "the gateway passes on the label the daemon read from the file, and not the note"
    );
    Ok(())
}
