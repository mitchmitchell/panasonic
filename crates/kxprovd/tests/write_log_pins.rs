use kxprov_api::{BackupLine, Profile};
use kxprovd::write_log::{RestorePoint, WriteEvent, WriteLog, WriteTarget};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SHA: &str = "0000000000000000000000000000000000000000000000000000000000000001";

fn target() -> WriteTarget {
    WriteTarget {
        table: 0x25,
        record: 0,
        word: 0,
        words: 80,
    }
}

#[test]
fn a_b1_digest_pins_nothing_even_in_the_apply_it_is_logged_with() -> TestResult {
    let dir = tempfile::tempdir()?;
    let log = WriteLog::new(dir.path());
    let apply = log.start_apply("job", Profile::Prod, BackupLine::Serial)?;
    apply.record(WriteEvent::ApplyIntent {
        plan_id: "p".into(),
        diff_hash: "d".into(),
        by: None,
        approved_by: None,
        b0: Some(RestorePoint {
            backup_id: "aaaaaaaaaaaaaaaa".into(),
            sha256: SHA.into(),
            tables_sha256: None,
            profile: Profile::Prod,
            line: BackupLine::Serial,
        }),
    })?;
    apply.record(WriteEvent::B1Digest {
        b0_id: "cccccccccccccccc".into(),
        b1_id: "bbbbbbbbbbbbbbbb".into(),
        b0_sha256: SHA.into(),
        b1_sha256: SHA.into(),
        b0_tables_sha256: None,
        b1_tables_sha256: None,
        equal: true,
    })?;
    assert_eq!(log.backups_in_use(false)?, ["aaaaaaaaaaaaaaaa"]);
    Ok(())
}

#[test]
fn logged_applies_lists_a_repeated_frame_once() -> TestResult {
    let dir = tempfile::tempdir()?;
    let log = WriteLog::new(dir.path());
    let apply = log.start_apply("job", Profile::Prod, BackupLine::Serial)?;
    apply.record(WriteEvent::ApplyIntent {
        plan_id: "p".into(),
        diff_hash: "d".into(),
        by: None,
        approved_by: None,
        b0: None,
    })?;
    apply.record(WriteEvent::WriteIntent { target: target() })?;
    apply.record(WriteEvent::WriteIntent { target: target() })?;
    assert_eq!(log.logged_applies()?[0].frames, [target()]);
    Ok(())
}
