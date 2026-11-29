//! `kxprov backup verify` on files, end to end. Exit codes: 0 passed, 1 not a good
//! backup or the two differ, 2 usage.

use kxtd1232::dbh_image::{self, HEADER_LEN};
use kxtd1232::tables::{HALF_TABLE_THRESHOLD, TABLES};
use kxtd1232::wire_image;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;
type Tables = BTreeMap<u8, Vec<u8>>;

const HEADER_FILL: u8 = 0x5A;
const CALLER_ID_NAMES: u8 = 0x25;
const SENTINEL: &[u8] = b"Zq7#SENTINEL-NAME";

fn filled_tables() -> Tables {
    TABLES
        .iter()
        .map(|spec| {
            let bytes = (0..spec.wire_bytes())
                .map(|i| spec.id.wrapping_add(i as u8) | 0x01)
                .collect();
            (spec.id, bytes)
        })
        .collect()
}

fn with_the_sentinel() -> Result<Tables, TestError> {
    let mut tables = filled_tables();
    let names = tables.get_mut(&CALLER_ID_NAMES).ok_or("no names table")?;
    let len = names.len();
    *names = SENTINEL.iter().copied().cycle().take(len).collect();
    Ok(tables)
}

fn wire_file(tables: &Tables) -> Result<Vec<u8>, TestError> {
    Ok(wire_image::encode(|id| tables.get(&id).map(Vec::as_slice))?)
}

fn dbh_file(tables: &Tables) -> Result<Vec<u8>, TestError> {
    let mut file = vec![HEADER_FILL; HEADER_LEN];
    for spec in dbh_image::file_order() {
        dbh_image::append_table(&mut file, spec, tables.get(&spec.id).map(Vec::as_slice))?;
    }
    Ok(file)
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn manifest(tables: &Tables) -> Vec<String> {
    tables
        .iter()
        .map(|(id, bytes)| format!("{id:#04x} {} {}", bytes.len(), sha256(bytes)))
        .collect()
}

struct Files {
    dir: tempfile::TempDir,
}

impl Files {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            dir: tempfile::tempdir()?,
        })
    }

    fn put(&self, name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
        let path = self.dir.path().join(name);
        std::fs::write(&path, bytes)?;
        Ok(path)
    }
}

fn run(args: &[&str], paths: &[&Path]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_kxprov"))
        .args(args)
        .args(paths)
        .output()
}

fn verify(path: &Path) -> std::io::Result<Output> {
    run(&["backup", "verify"], &[path])
}

fn verify_against(path: &Path, other: &Path) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_kxprov"))
        .args(["backup", "verify"])
        .arg(path)
        .arg("--against")
        .arg(other)
        .output()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn rejected(output: &Output, why: &str) {
    assert_eq!(output.status.code(), Some(1), "{}", stderr(output));
    assert_eq!(stdout(output), "", "nothing is listed for a bad file");
    let said = stderr(output);
    assert!(said.starts_with("kxprov: error: "), "{said}");
    assert!(said.contains(why), "{said}");
}

fn meta_json(file: &[u8], tables: &Tables) -> String {
    let listed: Vec<serde_json::Value> = tables
        .iter()
        .map(|(id, bytes)| {
            serde_json::json!({"table": id, "bytes": bytes.len(), "sha256": sha256(bytes)})
        })
        .collect();
    serde_json::json!({"id": "x", "sha256": sha256(file), "tables": listed}).to_string()
}

#[test]
fn both_kinds_of_backup_list_every_table_by_length_and_hash() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    for (name, bytes, kind) in [
        ("a.wire", wire_file(&tables)?, "wire"),
        ("a.dbh", dbh_file(&tables)?, "dbh"),
    ] {
        let output = verify(&files.put(name, &bytes)?)?;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(stderr(&output), "");
        let mut expected = manifest(&tables);
        assert_eq!(expected.len(), 75);
        expected.push(format!("file {kind} {} {}", bytes.len(), sha256(&bytes)));
        expected.push("meta absent".to_string());
        let printed = stdout(&output);
        let lines: Vec<&str> = printed.lines().collect();
        assert_eq!(lines, expected);
    }
    Ok(())
}

#[test]
fn the_simulator_database_is_listed_and_its_all_zero_tables_are_a_warning() -> TestResult {
    let files = Files::new()?;
    let database: Tables = kxtd1232_sim::synthetic_db().into_iter().collect();
    let path = files.put("sim.wire", &wire_file(&database)?)?;

    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed = stdout(&output);
    let listed: Vec<&str> = printed.lines().take(75).collect();
    assert_eq!(listed, manifest(&database));
    let warned = stderr(&output);
    assert!(
        warned.starts_with("kxprov: warning: ") && warned.contains("all zeros: 0x01 "),
        "{warned}"
    );

    let strict = run(&["backup", "verify", "--strict"], &[&path])?;
    assert_eq!(strict.status.code(), Some(1));
    assert!(stderr(&strict).contains("kxprov: error: tables that are all zeros: 0x01 "));
    Ok(())
}

#[test]
fn a_dbh_and_a_wire_backup_of_the_same_tables_compare_as_identical() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let wire = files.put("a.wire", &wire_file(&tables)?)?;
    let dbh = files.put("b.dbh", &dbh_file(&tables)?)?;
    for (one, other) in [(&wire, &dbh), (&dbh, &wire), (&wire, &wire)] {
        let output = verify_against(one, other)?;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let printed = stdout(&output);
        assert!(
            printed.ends_with("against meta absent\nagainst identical\n"),
            "{printed}"
        );
    }
    Ok(())
}

#[test]
fn one_changed_byte_names_its_table_and_fails_the_comparison() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let mut changed = tables.clone();
    let names = changed.get_mut(&CALLER_ID_NAMES).ok_or("no names table")?;
    *names.last_mut().ok_or("empty table")? ^= 0x80;
    let first = TABLES.first().ok_or("no tables")?.id;
    *changed
        .get_mut(&first)
        .and_then(|bytes| bytes.first_mut())
        .ok_or("empty first table")? ^= 0x80;

    let one = files.put("a.wire", &wire_file(&tables)?)?;
    for other in [
        files.put("b.wire", &wire_file(&changed)?)?,
        files.put("b.dbh", &dbh_file(&changed)?)?,
    ] {
        let output = verify_against(&one, &other)?;
        assert_eq!(output.status.code(), Some(1));
        let differs = format!("against differs {first:#04x} {CALLER_ID_NAMES:#04x}\n");
        assert!(stdout(&output).ends_with(&differs), "{}", stdout(&output));
        assert_eq!(
            stderr(&output),
            format!(
                "kxprov: error: the two backups differ in tables {first:#04x} {CALLER_ID_NAMES:#04x}\n"
            )
        );
    }
    Ok(())
}

#[test]
fn a_damaged_wire_image_is_rejected() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let whole = wire_file(&tables)?;

    let cut = whole.get(..whole.len() - 1).ok_or("empty image")?;
    rejected(
        &verify(&files.put("cut.wire", cut)?)?,
        "ends inside the table",
    );

    let mut long = whole.clone();
    long.push(0);
    rejected(
        &verify(&files.put("long.wire", &long)?)?,
        "1 bytes after the last table",
    );

    let first = TABLES.first().ok_or("no tables")?;
    let first_entry = 1 + 4 + first.wire_bytes();
    let magic = wire_image::MAGIC.len();
    let mut without_first = whole.get(..magic).ok_or("no magic")?.to_vec();
    without_first.extend_from_slice(whole.get(magic + first_entry..).ok_or("too short")?);
    rejected(
        &verify(&files.put("missing.wire", &without_first)?)?,
        &format!("expected {:#04x}", first.id),
    );

    let mut wrong_length = whole.clone();
    *wrong_length.get_mut(magic + 1).ok_or("too short")? ^= 0x01;
    rejected(
        &verify(&files.put("length.wire", &wrong_length)?)?,
        &format!("table {:#04x} is ", first.id),
    );
    Ok(())
}

#[test]
fn a_damaged_dbh_file_is_rejected() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let whole = dbh_file(&tables)?;
    assert_eq!(whole.len(), 60_692);

    let cut = whole.get(..whole.len() - 1).ok_or("empty file")?;
    rejected(
        &verify(&files.put("cut.dbh", cut)?)?,
        "a .DBH file is 60692 bytes, this is 60691",
    );

    let mut long = whole.clone();
    long.push(0xFF);
    rejected(&verify(&files.put("long.dbh", &long)?)?, "this is 60693");

    let mut without_first = vec![HEADER_FILL; HEADER_LEN];
    for spec in dbh_image::file_order().skip(1) {
        dbh_image::append_table(
            &mut without_first,
            spec,
            tables.get(&spec.id).map(Vec::as_slice),
        )?;
    }
    rejected(
        &verify(&files.put("missing.dbh", &without_first)?)?,
        "a .DBH file is 60692 bytes",
    );

    let last = dbh_image::file_order().last().ok_or("no tables")?;
    assert!(last.id >= HALF_TABLE_THRESHOLD);
    let mut not_blank = whole.clone();
    *not_blank.last_mut().ok_or("empty file")? = 0x00;
    rejected(
        &verify(&files.put("half.dbh", &not_blank)?)?,
        &format!(
            "the second half of table {:#04x} is not blank at byte 60691",
            last.id
        ),
    );

    rejected(&verify(&files.put("empty.dbh", b"")?)?, "this is 0");
    let cut_inside_its_first_bytes = wire_file(&tables)?;
    let cut_inside_its_first_bytes = cut_inside_its_first_bytes.get(..4).ok_or("empty")?;
    for (name, bytes) in [
        ("cut.wire", cut_inside_its_first_bytes),
        ("empty", b"".as_slice()),
        ("cut-again.dbh", cut),
    ] {
        rejected(
            &verify(&files.put(name, bytes)?)?,
            &format!(
                "neither a wire image nor a .DBH file: it does not start as a wire image \
                 does, and a .DBH file is 60692 bytes, this is {}",
                bytes.len()
            ),
        );
    }
    rejected(
        &verify(&files.dir.path().join("no-such-file.wire"))?,
        "cannot read",
    );
    Ok(())
}

fn assert_no_payload(what: &str, output: &Output) {
    let text = format!("{}{}", stdout(output), stderr(output)).to_lowercase();
    let sentinel = String::from_utf8_lossy(SENTINEL).to_lowercase();
    assert!(!text.contains(&sentinel), "{what} prints table content");
    assert!(
        !text.contains(&hex::encode(SENTINEL)),
        "{what} prints table content in hex"
    );
    for piece in SENTINEL.windows(6) {
        assert!(
            !text.contains(&hex::encode(piece)),
            "{what} prints part of a table in hex"
        );
        assert!(
            !text.contains(&String::from_utf8_lossy(piece).to_lowercase()),
            "{what} prints part of a table"
        );
    }
}

#[test]
fn no_table_content_is_printed_on_any_path() -> TestResult {
    let files = Files::new()?;
    let tables = with_the_sentinel()?;
    let plain = filled_tables();
    let wire = files.put("a.wire", &wire_file(&tables)?)?;
    let dbh = files.put("a.dbh", &dbh_file(&tables)?)?;
    let other = files.put("b.wire", &wire_file(&plain)?)?;

    assert_no_payload("verify of a wire image", &verify(&wire)?);
    assert_no_payload("verify of a .DBH file", &verify(&dbh)?);
    let differs = verify_against(&wire, &other)?;
    assert_eq!(differs.status.code(), Some(1));
    assert_no_payload("a comparison that differs", &differs);

    let whole = dbh_file(&tables)?;
    let mut not_blank = whole.clone();
    *not_blank.last_mut().ok_or("empty file")? = 0x00;
    assert_no_payload(
        "a rejected .DBH file",
        &verify(&files.put("half.dbh", &not_blank)?)?,
    );
    let cut = wire_file(&tables)?;
    assert_no_payload(
        "a rejected wire image",
        &verify(&files.put("cut.wire", cut.get(..cut.len() / 2).ok_or("empty")?)?)?,
    );

    files.put("a.meta", meta_json(&wire_file(&plain)?, &plain).as_bytes())?;
    let wrong_meta = verify(&wire)?;
    assert_eq!(wrong_meta.status.code(), Some(1));
    assert_no_payload("a metadata mismatch", &wrong_meta);
    Ok(())
}

#[test]
fn the_metadata_beside_a_backup_is_checked_against_it() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let image = wire_file(&tables)?;
    let path = files.put("a.wire", &image)?;
    let meta = |text: &str| files.put("a.meta", text.as_bytes());

    meta(&meta_json(&image, &tables))?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("meta matches\n"));

    meta(&serde_json::json!({"sha256": sha256(&image)}).to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("meta file-hash-only\n"));

    let mut changed = tables.clone();
    *changed
        .get_mut(&CALLER_ID_NAMES)
        .and_then(|bytes| bytes.first_mut())
        .ok_or("empty names table")? ^= 0x80;
    meta(&meta_json(&image, &changed))?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains(&format!("differs for tables {CALLER_ID_NAMES:#04x}\n")));

    let mut fewer = tables.clone();
    fewer.remove(&CALLER_ID_NAMES);
    meta(&meta_json(&image, &fewer))?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains(&format!("differs for tables {CALLER_ID_NAMES:#04x}\n")));

    let mut wrong_length: serde_json::Value = serde_json::from_str(&meta_json(&image, &tables))?;
    let names = wrong_length
        .get_mut("tables")
        .and_then(serde_json::Value::as_array_mut)
        .and_then(|listed| {
            listed
                .iter_mut()
                .find(|entry| entry["table"] == u64::from(CALLER_ID_NAMES))
        })
        .ok_or("the names table is not listed")?;
    names["bytes"] = serde_json::json!(1);
    meta(&wrong_length.to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains(&format!("differs for tables {CALLER_ID_NAMES:#04x}\n")));

    meta(&meta_json(b"another file", &tables))?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("different whole-file sha256"));

    for not_metadata in ["not json", "{}", r#"{"sha256": 5}"#] {
        meta(not_metadata)?;
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(1), "{not_metadata}");
        assert!(stderr(&output).contains("the metadata beside the file: "));
    }
    meta("{\n  \"sha256\": oops\n}")?;
    let output = verify(&path)?;
    assert!(
        stderr(&output).contains("it is not JSON (line 2, column 13)"),
        "{}",
        stderr(&output)
    );
    Ok(())
}

#[test]
fn the_metadata_beside_an_off_site_copy_is_checked_too() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let image = dbh_file(&tables)?;
    let path = files.put("copy.dbh", &image)?;
    let beside_a_copy = |text: String| files.put("copy.meta.json", text.as_bytes());

    beside_a_copy(serde_json::json!({"backup_id": "x", "sha256": sha256(&image)}).to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("meta file-hash-only\n"));

    beside_a_copy(serde_json::json!({"backup_id": "x", "sha256": sha256(b"another")}).to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("different whole-file sha256"));

    files.put("copy.meta", meta_json(&image, &tables).as_bytes())?;
    let output = verify(&path)?;
    assert_eq!(
        output.status.code(),
        Some(1),
        "both are there, and the copy's own still disagrees"
    );
    beside_a_copy(serde_json::json!({"backup_id": "x", "sha256": sha256(&image)}).to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("meta matches\n"));
    Ok(())
}

#[test]
fn a_table_that_only_one_backup_lists_counts_as_differing() -> TestResult {
    use kxprov::backup_verify::{differing_tables, verify as verify_bytes};
    let tables = filled_tables();
    let whole = verify_bytes(&wire_file(&tables)?)?;
    assert!(differing_tables(&whole, &whole).is_empty());

    let mut shorter = whole.clone();
    let dropped = shorter.tables.pop().ok_or("no tables")?;
    assert_eq!(differing_tables(&whole, &shorter), [dropped.table]);
    assert_eq!(differing_tables(&shorter, &whole), [dropped.table]);

    let mut without_the_first = whole.clone();
    let first = without_the_first.tables.remove(0);
    assert_eq!(differing_tables(&whole, &without_the_first), [first.table]);
    Ok(())
}

#[test]
fn a_file_that_cannot_be_read_keeps_the_error_that_stopped_it() -> TestResult {
    use kxprov::backup_verify::{verify_file, VerifyError};
    use std::error::Error;
    let files = Files::new()?;
    let Err(failed) = verify_file(&files.dir.path().join("absent.wire")) else {
        return Err("a file that is not there was verified".into());
    };
    assert!(matches!(failed, VerifyError::Read { .. }));
    let beneath = failed.source().ok_or("the error beneath is lost")?;
    let beneath = beneath
        .downcast_ref::<std::io::Error>()
        .ok_or("the error beneath is not the io error")?;
    assert_eq!(beneath.kind(), std::io::ErrorKind::NotFound);
    Ok(())
}

#[test]
fn the_second_file_gets_the_same_checks_as_the_first() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let good = files.put("a.wire", &wire_file(&tables)?)?;
    let whole = dbh_file(&tables)?;
    let bad = files.put("b.dbh", whole.get(..whole.len() - 2).ok_or("empty")?)?;
    let output = verify_against(&good, &bad)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("this is 60690"));
    assert!(!stdout(&output).contains("against identical"));
    Ok(())
}

#[test]
fn a_missing_file_argument_is_a_usage_error() -> TestResult {
    let output = run(&["backup", "verify"], &[])?;
    assert_eq!(output.status.code(), Some(2));
    Ok(())
}
