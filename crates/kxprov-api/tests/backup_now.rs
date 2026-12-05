//! `backup_now` on the wire, with and without a note, and the label in what is told of
//! a backup, across client and daemon versions.

use kxprov_api::{BackupInfo, BackupNowParams, RequestBody, RequestEnvelope};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const AS_SENT_BEFORE_THERE_WERE_NOTES: &str = r#"{"id":"7","method":"backup_now"}"#;

fn asking(note: Option<&str>) -> RequestEnvelope {
    RequestEnvelope {
        id: "7".into(),
        auth: None,
        audit: None,
        body: RequestBody::BackupNow {
            params: BackupNowParams {
                note: note.map(str::to_owned),
            },
        },
    }
}

#[test]
fn a_request_from_before_there_were_notes_asks_for_a_backup_with_none() -> TestResult {
    let parsed: RequestEnvelope = serde_json::from_str(AS_SENT_BEFORE_THERE_WERE_NOTES)?;
    assert_eq!(parsed, asking(None));
    assert!(parsed.body.is_mutating());
    Ok(())
}

#[test]
fn a_request_with_no_note_is_sent_as_it_was_before_there_were_notes() -> TestResult {
    assert_eq!(
        serde_json::to_string(&asking(None))?,
        AS_SENT_BEFORE_THERE_WERE_NOTES,
        "a daemon from before there were notes is sent nothing it does not know"
    );
    Ok(())
}

#[test]
fn a_note_goes_in_the_params_and_comes_back_as_it_was_sent() -> TestResult {
    let sent = serde_json::to_string(&asking(Some("BEFORE THE MOVE")))?;
    assert_eq!(
        sent,
        r#"{"id":"7","method":"backup_now","params":{"note":"BEFORE THE MOVE"}}"#
    );
    assert_eq!(
        serde_json::from_str::<RequestEnvelope>(&sent)?,
        asking(Some("BEFORE THE MOVE"))
    );

    for (note, on_the_wire) in [
        (
            "",
            r#"{"id":"7","method":"backup_now","params":{"note":""}}"#,
        ),
        (
            "  ",
            r#"{"id":"7","method":"backup_now","params":{"note":"  "}}"#,
        ),
    ] {
        assert_eq!(serde_json::to_string(&asking(Some(note)))?, on_the_wire);
        assert_eq!(
            serde_json::from_str::<RequestEnvelope>(on_the_wire)?,
            asking(Some(note)),
            "{note:?}: the daemon decides what a note of nothing is, and is sent it as it is"
        );
    }
    Ok(())
}

#[test]
fn params_with_no_note_in_them_ask_for_a_backup_with_none() -> TestResult {
    for no_note in [
        r#"{"id":"7","method":"backup_now","params":{}}"#,
        r#"{"id":"7","method":"backup_now","params":{"note":null}}"#,
    ] {
        assert_eq!(
            serde_json::from_str::<RequestEnvelope>(no_note)?,
            asking(None),
            "{no_note}"
        );
    }
    Ok(())
}

#[test]
fn a_note_that_is_not_a_string_is_not_a_request() {
    for not_a_note in [
        r#"{"id":"7","method":"backup_now","params":{"note":7}}"#,
        r#"{"id":"7","method":"backup_now","params":{"note":["A"]}}"#,
        r#"{"id":"7","method":"backup_now","params":"A"}"#,
    ] {
        assert!(
            serde_json::from_str::<RequestEnvelope>(not_a_note).is_err(),
            "{not_a_note}"
        );
    }
}

const REPLY_WITHOUT_A_LABEL: &str =
    r#"{"id":"a","created_at_ms":1,"bytes":2,"sha256":"s","goliath":"ok"}"#;

#[test]
fn a_reply_from_a_daemon_that_tells_no_label_has_none() -> TestResult {
    let info: BackupInfo = serde_json::from_str(REPLY_WITHOUT_A_LABEL)?;
    assert_eq!(info.label, None);
    assert!(
        !serde_json::to_string(&info)?.contains("label"),
        "and no label is made up for it when it is passed on"
    );
    Ok(())
}

#[test]
fn a_label_is_told_as_it_is_and_a_blank_one_is_not_left_out() -> TestResult {
    for label in ["BEFORE THE MOVE", "", "  A B"] {
        let info = BackupInfo {
            label: Some(label.to_owned()),
            ..serde_json::from_str(REPLY_WITHOUT_A_LABEL)?
        };
        let text = serde_json::to_string(&info)?;
        assert!(
            text.contains(&format!(r#""label":{}"#, serde_json::to_string(label)?)),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<BackupInfo>(&text)?, info);
    }
    Ok(())
}
