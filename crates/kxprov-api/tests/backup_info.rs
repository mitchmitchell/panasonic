//! `BackupInfo::has_header` across daemon versions.

use kxprov_api::{BackupInfo, GoliathCopyStatus};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const REPLY_WITHOUT_THE_FIELD: &str =
    r#"{"id":"a","created_at_ms":1,"bytes":2,"sha256":"s","goliath":"ok"}"#;

#[test]
fn a_reply_written_before_the_field_existed_is_a_backup_with_a_header() -> TestResult {
    let info: BackupInfo = serde_json::from_str(REPLY_WITHOUT_THE_FIELD)?;
    assert!(info.has_header);
    assert_eq!(info.goliath, GoliathCopyStatus::Ok);
    Ok(())
}

#[test]
fn a_headerless_backup_says_so_on_the_wire() -> TestResult {
    let headerless = BackupInfo {
        has_header: false,
        ..serde_json::from_str(REPLY_WITHOUT_THE_FIELD)?
    };
    let text = serde_json::to_string(&headerless)?;
    assert!(text.contains(r#""has_header":false"#), "{text}");
    assert_eq!(serde_json::from_str::<BackupInfo>(&text)?, headerless);
    Ok(())
}
