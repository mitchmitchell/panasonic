//! The mock daemon and a backup's note: it stands in for the real one by the same
//! rules, so a client built against it meets the same answers.

use kxprov_api::{Scope, TokenId};
use kxprov_mock::{
    BackendError, BackupInfo, BackupNowRequest, CallerIdentity, DaemonBackend, McpTokenIdentity,
    MockDaemon, ScopeSet,
};
use kxtd1232::dbh_header::DEFAULT_LABEL;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn with(scopes: ScopeSet) -> CallerIdentity {
    CallerIdentity::Mcp(McpTokenIdentity {
        token_id: TokenId("tester-token-id".into()),
        agent_name: "Tester".into(),
        scopes,
        bearer: String::new(),
    })
}

fn a_planner() -> CallerIdentity {
    with(ScopeSet::empty().with(Scope::Read).with(Scope::Plan))
}

fn a_reader() -> CallerIdentity {
    with(ScopeSet::empty().with(Scope::Read))
}

fn asking(note: Option<&str>) -> BackupNowRequest {
    BackupNowRequest {
        note: note.map(str::to_owned),
    }
}

async fn labels(daemon: &MockDaemon) -> Result<Vec<Option<String>>, BackendError> {
    let listed = daemon.list_backups(&a_planner()).await?.backups;
    Ok(listed.into_iter().map(|backup| backup.label).collect())
}

#[tokio::test]
async fn a_note_is_the_label_of_the_backup_and_no_note_gives_the_default_label() -> TestResult {
    let daemon = MockDaemon::new();
    let before = labels(&daemon).await?;

    let noted = daemon
        .backup_now(&a_planner(), asking(Some("BEFORE THE MOVE")))
        .await?;
    assert_eq!(noted.label.as_deref(), Some("BEFORE THE MOVE"));
    let padded = daemon
        .backup_now(&a_planner(), asking(Some("  A B  ")))
        .await?;
    assert_eq!(
        padded.label.as_deref(),
        Some("  A B"),
        "the spaces that pad a label are not told as part of it"
    );
    for no_note in [None, Some(""), Some("   ")] {
        let plain = daemon.backup_now(&a_planner(), asking(no_note)).await?;
        assert_eq!(plain.label.as_deref(), Some(DEFAULT_LABEL), "{no_note:?}");
    }

    let after = labels(&daemon).await?;
    let default_label = Some(DEFAULT_LABEL.to_owned());
    let taken_here = [
        Some("BEFORE THE MOVE".to_owned()),
        Some("  A B".to_owned()),
        default_label.clone(),
        default_label.clone(),
        default_label,
    ];
    assert_eq!(after, [before, taken_here.to_vec()].concat());
    Ok(())
}

#[tokio::test]
async fn a_note_that_is_not_a_label_is_refused_and_no_backup_is_taken() -> TestResult {
    let daemon = MockDaemon::new();
    let before = labels(&daemon).await?;
    for not_a_label in [
        "1234567890123456789012345678901",
        "TWO\nLINES",
        "CAF\u{c9}",
        "\u{7f}",
    ] {
        let refused = daemon
            .backup_now(&a_planner(), asking(Some(not_a_label)))
            .await;
        assert!(
            matches!(refused, Err(BackendError::BadNote)),
            "{not_a_label:?}: {refused:?}"
        );
        assert_eq!(labels(&daemon).await?, before, "{not_a_label:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_caller_that_may_not_take_a_backup_is_not_told_what_its_note_is() -> TestResult {
    let daemon = MockDaemon::new();
    for note in [Some("A LABEL"), Some("NOT\nA LABEL"), None] {
        let refused = daemon.backup_now(&a_reader(), asking(note)).await;
        assert!(
            matches!(refused, Err(BackendError::ForbiddenScope)),
            "{note:?}: {refused:?}"
        );
    }
    Ok(())
}

#[test]
fn the_refusal_says_the_rule_and_that_nothing_was_taken() {
    assert_eq!(
        BackendError::BadNote.to_string(),
        "the note is not a label, and no backup was taken: \
         a note is at most 30 bytes of printable ASCII"
    );
}

#[test]
fn a_backup_with_no_label_told_of_it_is_passed_on_without_one() -> TestResult {
    let from_before: BackupInfo =
        serde_json::from_str(r#"{"id":"a","created_at":"2026-01-01T00:00:00Z"}"#)?;
    assert_eq!(from_before.label, None);
    assert_eq!(
        serde_json::to_string(&from_before)?,
        r#"{"id":"a","created_at":"2026-01-01T00:00:00Z"}"#
    );
    let labelled = BackupInfo {
        label: Some("A LABEL".into()),
        ..from_before
    };
    assert_eq!(
        serde_json::to_string(&labelled)?,
        r#"{"id":"a","created_at":"2026-01-01T00:00:00Z","label":"A LABEL"}"#
    );
    Ok(())
}
