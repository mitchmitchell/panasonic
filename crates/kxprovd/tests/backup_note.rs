//! The note a caller may send with `backup_now`, over the daemon's socket: what is
//! made of it, what is told of it, and what is refused.

mod common;

use kxprov_api::{
    resolve_profile_data_dir, ApiClient, ApiError, BackupInfo, BackupNowParams, Profile,
    RequestAuth, RequestBody, ResponseResult,
};
use kxtd1232::dbh_header::{DEFAULT_LABEL, LABEL_LEN};
use std::path::PathBuf;

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

struct Running {
    _daemon: kxprovd::Daemon,
    _dir: tempfile::TempDir,
    backups: PathBuf,
    client: ApiClient,
}

async fn a_daemon() -> Result<Running, TestError> {
    let dir = tempfile::tempdir()?;
    let backups = resolve_profile_data_dir(dir.path(), Profile::Sim).join("backups");
    let uid = nix::unistd::getuid().as_raw();
    let (daemon, socket) = common::init_test_daemon(&dir, uid, Profile::Sim);
    common::wait_daemon_api_ready(&socket).await;
    Ok(Running {
        client: ApiClient::connect(&socket).await?,
        _daemon: daemon,
        _dir: dir,
        backups,
    })
}

fn writer() -> RequestAuth {
    common::bearer_auth(common::WRITER_SECRET)
}

fn with_note(note: Option<&str>) -> RequestBody {
    RequestBody::BackupNow {
        params: BackupNowParams {
            note: note.map(str::to_owned),
        },
    }
}

async fn backup_now(
    client: &mut ApiClient,
    note: Option<&str>,
    auth: RequestAuth,
) -> Result<BackupInfo, ApiError> {
    match client.call_auth(with_note(note), Some(auth)).await? {
        ResponseResult::BackupNow(done) => Ok(done.backup),
        _ => Err(ApiError::WrongResultKind),
    }
}

async fn listed(client: &mut ApiClient) -> Result<Vec<BackupInfo>, TestError> {
    match client
        .call_auth(RequestBody::ListBackups, Some(writer()))
        .await?
    {
        ResponseResult::ListBackups(list) => Ok(list.backups),
        other => Err(format!("unexpected reply: {other:?}").into()),
    }
}

fn files_in(dir: &std::path::Path) -> Result<Vec<String>, TestError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(none) if none.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(other) => return Err(other.into()),
    };
    let mut names = Vec::new();
    for entry in entries {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

#[tokio::test]
async fn a_backup_asked_for_with_a_note_has_it_as_its_label_in_the_reply_the_list_and_the_file(
) -> TestResult {
    let mut running = a_daemon().await?;
    let taken = backup_now(&mut running.client, Some("BEFORE THE MOVE"), writer()).await?;
    assert_eq!(taken.label.as_deref(), Some("BEFORE THE MOVE"));
    assert!(taken.has_header);

    let file = std::fs::read(running.backups.join(format!("{}.dbh", taken.id)))?;
    assert_eq!(
        file.get(..LABEL_LEN),
        Some(b"BEFORE THE MOVE               ".as_slice())
    );
    assert_eq!(listed(&mut running.client).await?, vec![taken]);
    Ok(())
}

#[tokio::test]
async fn no_note_an_empty_note_and_a_note_of_spaces_all_ask_for_the_default_label() -> TestResult {
    let mut ids = Vec::new();
    for no_note in [None, Some(""), Some(" "), Some("      ")] {
        let mut running = a_daemon().await?;
        let taken = backup_now(&mut running.client, no_note, writer()).await?;
        assert_eq!(taken.label.as_deref(), Some(DEFAULT_LABEL), "{no_note:?}");
        let file = std::fs::read(running.backups.join(format!("{}.dbh", taken.id)))?;
        assert_eq!(
            file.get(..LABEL_LEN),
            Some(b"KX-PROVISION BACKUP           ".as_slice()),
            "{no_note:?}: the file has the default label and not a blank one"
        );
        ids.push((taken.id, taken.sha256));
    }
    ids.dedup();
    assert_eq!(ids.len(), 1, "they are all one file: {ids:?}");
    Ok(())
}

#[tokio::test]
async fn a_note_that_is_not_a_label_is_refused_and_no_backup_is_taken() -> TestResult {
    let one_too_long = "1234567890123456789012345678901";
    assert_eq!(one_too_long.len(), LABEL_LEN + 1);
    let all_spaces_and_too_long = " ".repeat(LABEL_LEN + 1);
    let mut running = a_daemon().await?;
    for (note, why) in [
        (one_too_long, "a label is at most 30 bytes, this is 31"),
        (
            all_spaces_and_too_long.as_str(),
            "a label is at most 30 bytes, this is 31",
        ),
        (
            "TWO\nLINES",
            "a label is printable ASCII only, and byte 3 of this one is not",
        ),
        (
            "TAB\tBED",
            "a label is printable ASCII only, and byte 3 of this one is not",
        ),
        (
            "CAF\u{c9}",
            "a label is printable ASCII only, and byte 3 of this one is not",
        ),
        (
            "\u{0}",
            "a label is printable ASCII only, and byte 0 of this one is not",
        ),
    ] {
        let refused = backup_now(&mut running.client, Some(note), writer()).await;
        let Err(ApiError::Remote { code, message, .. }) = refused else {
            return Err(format!("{note:?} was not refused: {refused:?}").into());
        };
        assert_eq!(code, kxprov_api::ApiErrorCode::BadNote.as_str(), "{note:?}");
        assert_eq!(
            message,
            format!("the note is not a label, and no backup was taken: {why}"),
            "{note:?}"
        );
        assert_eq!(listed(&mut running.client).await?, Vec::new(), "{note:?}");
        assert_eq!(
            files_in(&running.backups)?,
            Vec::<String>::new(),
            "{note:?}: nothing was written for a backup that was refused"
        );
    }

    let after = backup_now(&mut running.client, Some("A LABEL"), writer()).await?;
    assert_eq!(
        after.label.as_deref(),
        Some("A LABEL"),
        "the daemon takes a backup as before once the note is one"
    );
    Ok(())
}

#[tokio::test]
async fn a_refusal_never_repeats_the_note() -> TestResult {
    let not_for_a_log = "NOT-TO-BE-REPEATED-ANYWHERE-AT-ALL";
    assert!(not_for_a_log.len() > LABEL_LEN);
    let mut running = a_daemon().await?;
    let refused = backup_now(&mut running.client, Some(not_for_a_log), writer()).await;
    let Err(refusal) = refused else {
        return Err("a note longer than a label was taken".into());
    };
    let said = refusal.to_string();
    assert!(
        said.contains(kxprov_api::ApiErrorCode::BadNote.as_str()),
        "{said}"
    );
    assert!(!said.contains("NOT-TO-BE-REPEATED"), "{said}");
    Ok(())
}

#[tokio::test]
async fn a_note_is_looked_at_only_once_the_caller_may_take_a_backup() -> TestResult {
    let mut running = a_daemon().await?;
    let reader = common::bearer_auth(common::READER_SECRET);
    for note in [Some("A LABEL"), Some("NOT\nA LABEL"), None] {
        let refused = backup_now(&mut running.client, note, reader.clone()).await;
        let Err(ApiError::Remote { code, .. }) = refused else {
            return Err(format!("a reader took a backup: {refused:?}").into());
        };
        assert_ne!(
            code,
            kxprov_api::ApiErrorCode::BadNote.as_str(),
            "{note:?}: a caller that may not take a backup is not told what its note is"
        );
    }
    assert_eq!(listed(&mut running.client).await?, Vec::new());
    Ok(())
}

#[tokio::test]
async fn a_later_note_for_the_same_tables_is_not_told_as_applied() -> TestResult {
    let mut running = a_daemon().await?;
    let first = backup_now(&mut running.client, Some("FIRST"), writer()).await?;
    let stored = running.backups.join(format!("{}.dbh", first.id));
    let as_stored = std::fs::read(&stored)?;

    for later in [Some("SECOND"), None, Some("")] {
        let again = backup_now(&mut running.client, later, writer()).await?;
        assert_eq!(again.id, first.id, "{later:?}: a note never changes the id");
        assert_eq!(
            again.label.as_deref(),
            Some("FIRST"),
            "{later:?}: the reply gives the label the stored file has"
        );
        assert_eq!(again.sha256, first.sha256, "{later:?}");
        assert_eq!(std::fs::read(&stored)?, as_stored, "{later:?}");
    }
    let list = listed(&mut running.client).await?;
    let labels: Vec<Option<&str>> = list.iter().map(|backup| backup.label.as_deref()).collect();
    assert_eq!(labels, vec![Some("FIRST")]);
    Ok(())
}
