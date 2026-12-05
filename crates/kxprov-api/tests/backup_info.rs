//! `BackupInfo::has_header`, `BackupInfo::line`, `BackupInfo::profiles` and
//! `BackupInfo::tables_sha256` across daemon versions.

use kxprov_api::{BackupInfo, BackupLine, GoliathCopyStatus, Profile};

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

#[test]
fn a_reply_that_does_not_say_the_digest_of_the_tables_reads_as_not_saying() -> TestResult {
    let info: BackupInfo = serde_json::from_str(REPLY_WITHOUT_THE_FIELD)?;
    assert_eq!(info.tables_sha256, None);
    let text = serde_json::to_string(&info)?;
    assert!(!text.contains("tables_sha256"), "{text}");
    Ok(())
}

#[test]
fn the_digest_of_the_tables_is_on_the_wire_beside_the_hash_of_the_file() -> TestResult {
    let of_the_tables = "ab".repeat(32);
    let info = BackupInfo {
        tables_sha256: Some(of_the_tables.clone()),
        ..serde_json::from_str(REPLY_WITHOUT_THE_FIELD)?
    };
    assert_ne!(info.sha256, of_the_tables);
    let text = serde_json::to_string(&info)?;
    assert!(
        text.contains(&format!(r#""tables_sha256":"{of_the_tables}""#)),
        "{text}"
    );
    assert!(
        text.contains(&format!(r#""sha256":"{}""#, info.sha256)),
        "the hash of the file is still said, under its own name: {text}"
    );
    assert_eq!(serde_json::from_str::<BackupInfo>(&text)?, info);
    Ok(())
}

#[test]
fn a_reply_that_does_not_say_the_line_reads_as_not_saying() -> TestResult {
    let info: BackupInfo = serde_json::from_str(REPLY_WITHOUT_THE_FIELD)?;
    assert_eq!(info.line, None);
    let text = serde_json::to_string(&info)?;
    assert!(!text.contains("line"), "{text}");
    Ok(())
}

#[test]
fn the_line_a_backup_was_taken_on_is_a_word_on_the_wire() -> TestResult {
    for (line, word) in [
        (BackupLine::Simulator, r#""line":"simulator""#),
        (BackupLine::Serial, r#""line":"serial""#),
    ] {
        let info = BackupInfo {
            line: Some(line),
            ..serde_json::from_str(REPLY_WITHOUT_THE_FIELD)?
        };
        let text = serde_json::to_string(&info)?;
        assert!(text.contains(word), "{text}");
        assert_eq!(serde_json::from_str::<BackupInfo>(&text)?, info);
    }
    let unknown = REPLY_WITHOUT_THE_FIELD.replace('}', r#","line":"wire"}"#);
    assert!(serde_json::from_str::<BackupInfo>(&unknown).is_err());
    Ok(())
}

#[test]
fn a_reply_that_does_not_say_the_profiles_reads_as_not_saying() -> TestResult {
    let info: BackupInfo = serde_json::from_str(REPLY_WITHOUT_THE_FIELD)?;
    assert!(info.profiles.is_empty());
    let text = serde_json::to_string(&info)?;
    assert!(!text.contains("profiles"), "{text}");
    Ok(())
}

#[test]
fn the_profiles_a_backup_was_taken_under_are_words_on_the_wire_in_their_order() -> TestResult {
    for (profiles, words) in [
        (vec![Profile::Prod], r#""profiles":["prod"]"#),
        (
            vec![Profile::Test, Profile::Prod],
            r#""profiles":["test","prod"]"#,
        ),
        (
            vec![Profile::Sim, Profile::Test, Profile::Prod],
            r#""profiles":["sim","test","prod"]"#,
        ),
    ] {
        let info = BackupInfo {
            profiles,
            ..serde_json::from_str(REPLY_WITHOUT_THE_FIELD)?
        };
        let text = serde_json::to_string(&info)?;
        assert!(text.contains(words), "{text}");
        assert_eq!(serde_json::from_str::<BackupInfo>(&text)?, info);
    }
    let unknown = REPLY_WITHOUT_THE_FIELD.replace('}', r#","profiles":["staging"]}"#);
    assert!(serde_json::from_str::<BackupInfo>(&unknown).is_err());
    Ok(())
}

#[test]
fn a_backup_id_is_sixteen_hex_digits_in_lower_case() {
    assert_eq!(kxprov_api::BACKUP_ID_HEX_DIGITS, 16);
    assert!(kxprov_api::is_backup_id("0123456789abcdef"));
    for not_an_id in [
        "",
        "0123456789abcde",
        "0123456789abcdef0",
        "0123456789ABCDEF",
        "0123456789abcdeg",
        "0123456789abcde ",
        "../../../../etc/x",
    ] {
        assert!(!kxprov_api::is_backup_id(not_an_id), "{not_an_id:?}");
    }
}
