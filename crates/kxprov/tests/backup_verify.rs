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

/// The digest the daemon cuts a backup's id from: the SHA-256 of the canonical wire
/// image of the tables, whatever kind of file holds them.
fn tables_sha256(tables: &Tables) -> Result<String, TestError> {
    Ok(sha256(&wire_file(tables)?))
}

/// The id the daemon gives a backup of `tables`.
fn id_of(tables: &Tables) -> Result<String, TestError> {
    Ok(tables_sha256(tables)?
        .get(..16)
        .ok_or("a short digest")?
        .to_string())
}

/// A `.DBH` file of `tables` under a header filled with `fill`.
fn dbh_file_under(tables: &Tables, fill: u8) -> Result<Vec<u8>, TestError> {
    let mut file = dbh_file(tables)?;
    file.get_mut(..HEADER_LEN)
        .ok_or("a file shorter than its header")?
        .fill(fill);
    Ok(file)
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
    serde_json::json!({"sha256": sha256(file), "tables": listed}).to_string()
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
        expected.push(format!(
            "id {} {}",
            id_of(&tables)?,
            tables_sha256(&tables)?
        ));
        expected.push("meta absent".to_string());
        let printed = stdout(&output);
        let lines: Vec<&str> = printed.lines().collect();
        assert_eq!(lines, expected);
    }
    Ok(())
}

/// The `id` line of what `backup verify` prints for `path`.
fn id_line_for(path: &Path) -> Result<String, TestError> {
    let output = verify(path)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed = stdout(&output);
    let mut id_lines = printed.lines().filter(|line| line.starts_with("id "));
    let only = id_lines.next().ok_or("no id line")?.to_string();
    assert_eq!(id_lines.next(), None, "one id line: {printed}");
    Ok(only)
}

#[test]
fn a_dbh_and_a_wire_of_the_same_tables_verify_to_one_id() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let as_wire = wire_file(&tables)?;
    let as_dbh = dbh_file(&tables)?;
    let under_another_header = dbh_file_under(&tables, !HEADER_FILL)?;
    assert_ne!(sha256(&as_wire), sha256(&as_dbh));
    assert_ne!(sha256(&as_dbh), sha256(&under_another_header));

    let of_the_wire = id_line_for(&files.put("a.wire", &as_wire)?)?;
    assert_eq!(
        of_the_wire,
        format!("id {} {}", id_of(&tables)?, sha256(&as_wire)),
        "for a wire image the digest of the tables is the file's own hash"
    );
    assert_eq!(id_line_for(&files.put("a.dbh", &as_dbh)?)?, of_the_wire);
    assert_eq!(
        id_line_for(&files.put("b.dbh", &under_another_header)?)?,
        of_the_wire,
        "the header is no part of the id"
    );

    let other_tables = with_the_sentinel()?;
    let of_other_tables = id_line_for(&files.put("c.dbh", &dbh_file(&other_tables)?)?)?;
    assert_ne!(of_other_tables, of_the_wire);
    assert_eq!(
        of_other_tables,
        format!(
            "id {} {}",
            id_of(&other_tables)?,
            tables_sha256(&other_tables)?
        )
    );
    Ok(())
}

const SYNTHETIC_TABLES_SHA256: &str =
    "22a228eee7bf55301a5351404087a2a1e1b911d9e1b4d78a4d7edcebecc85133";
const SYNTHETIC_TABLES_REASON: &str = "the daemon's tests pin the same digest for the same \
    tables (kxprovd, backup.rs), so the daemon and this command cannot come to cut ids from \
    different digests. A change to the simulator's synthetic tables moves both";

#[test]
fn the_id_of_the_simulator_database_is_cut_from_the_digest_the_daemon_gives() -> TestResult {
    let files = Files::new()?;
    let database: Tables = kxtd1232_sim::synthetic_db().into_iter().collect();
    let its_id = SYNTHETIC_TABLES_SHA256.get(..16).ok_or("a short digest")?;
    for (name, file) in [
        ("sim.wire", wire_file(&database)?),
        ("sim.dbh", dbh_file(&database)?),
    ] {
        assert_eq!(
            id_line_for(&files.put(name, &file)?)?,
            format!("id {its_id} {SYNTHETIC_TABLES_SHA256}"),
            "{name}: {SYNTHETIC_TABLES_REASON}"
        );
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
    rejected(
        &verify(&files.put("long.dbh", &long)?)?,
        "it is longer than 60692 bytes",
    );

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
            "table {:#04x} does not have the blank second half this tool writes: byte 60691 \
             of the file is not 0xFF",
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
    assert!(stdout(&output).ends_with("meta matches\nmeta header unstated\n"));

    let mut in_upper_case: serde_json::Value = serde_json::from_str(&meta_json(&image, &tables))?;
    in_upper_case["sha256"] = serde_json::json!(sha256(&image).to_uppercase());
    for entry in in_upper_case
        .get_mut("tables")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("no table list")?
    {
        let digits = entry["sha256"].as_str().ok_or("no digest")?.to_uppercase();
        entry["sha256"] = serde_json::json!(digits);
    }
    meta(&in_upper_case.to_string())?;
    let output = verify(&path)?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "a digest is the same digest in either case: {}",
        stderr(&output)
    );
    assert!(stdout(&output).ends_with("meta matches\nmeta header unstated\n"));

    let one_short = sha256(&image).get(1..).ok_or("empty digest")?.to_string();
    let not_hex = format!("g{one_short}");
    let one_more = format!("{}0", sha256(&image));
    let twice = format!("{0}{0}", sha256(&image));
    for (not_a_digest, names) in [
        (one_short.as_str(), ""),
        (one_more.as_str(), ""),
        (twice.as_str(), ""),
        (not_hex.as_str(), "'g'"),
        ("", ""),
        (not_hex.replace('g', "x").as_str(), "'x'"),
    ] {
        meta(&serde_json::json!({"sha256": not_a_digest}).to_string())?;
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(1), "{not_a_digest:?}");
        let why = stderr(&output);
        let why = why
            .split_once(": its sha256 is not 64 hex digits: ")
            .map(|(_, why)| why)
            .ok_or("the file's hash is not named as the trouble")?;
        assert!(
            why.len() > 1 && why.contains(names),
            "the reason is given, with the character that is not a hex digit: {why}"
        );

        let mut in_a_table: serde_json::Value = serde_json::from_str(&meta_json(&image, &tables))?;
        let names = in_a_table
            .get_mut("tables")
            .and_then(serde_json::Value::as_array_mut)
            .and_then(|listed| {
                listed
                    .iter_mut()
                    .find(|entry| entry["table"] == u64::from(CALLER_ID_NAMES))
            })
            .ok_or("the names table is not listed")?;
        names["sha256"] = serde_json::json!(not_a_digest);
        meta(&in_a_table.to_string())?;
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(1), "{not_a_digest:?}");
        assert!(
            stderr(&output).ends_with(&format!(
                ": the sha256 of table {CALLER_ID_NAMES:#04x} is not 64 hex digits: {why}"
            )),
            "{}",
            stderr(&output)
        );
    }

    let last_digit_changed = |digits: &str| -> Result<String, &'static str> {
        let (all_but_the_last, last) = digits.split_at_checked(63).ok_or("short digest")?;
        Ok(format!(
            "{all_but_the_last}{}",
            if last == "0" { "1" } else { "0" }
        ))
    };
    for name in ["a.meta", "a.meta.json"] {
        let nearly = serde_json::json!({"sha256": last_digit_changed(&sha256(&image))?});
        let beside = files.put(name, nearly.to_string().as_bytes())?;
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(1), "{name}");
        assert!(
            stderr(&output).ends_with(": it has a different whole-file sha256\n"),
            "a hash that differs only in its last digit is a different hash: {}",
            stderr(&output)
        );
        std::fs::remove_file(beside)?;
    }
    let mut one_table_nearly: serde_json::Value =
        serde_json::from_str(&meta_json(&image, &tables))?;
    let names = one_table_nearly
        .get_mut("tables")
        .and_then(serde_json::Value::as_array_mut)
        .and_then(|listed| {
            listed
                .iter_mut()
                .find(|entry| entry["table"] == u64::from(CALLER_ID_NAMES))
        })
        .ok_or("the names table is not listed")?;
    let nearly = last_digit_changed(names["sha256"].as_str().ok_or("no digest")?)?;
    names["sha256"] = serde_json::json!(nearly);
    meta(&one_table_nearly.to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).ends_with(&format!(": it differs for tables {CALLER_ID_NAMES:#04x}\n")),
        "{}",
        stderr(&output)
    );

    for lists_no_tables in [
        serde_json::json!({"sha256": sha256(&image)}),
        serde_json::json!({"sha256": sha256(&image), "tables": []}),
    ] {
        meta(&lists_no_tables.to_string())?;
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(
            stdout(&output).ends_with("meta file-hash-only\nmeta header unstated\n"),
            "{lists_no_tables}"
        );
    }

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
        assert!(
            stderr(&output).contains(&format!(
                "the metadata in {}: it ",
                path.with_extension("meta").display()
            )),
            "{}",
            stderr(&output)
        );
    }
    let mut twice: serde_json::Value = serde_json::from_str(&meta_json(&image, &tables))?;
    let listed = twice
        .get_mut("tables")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("no table list")?;
    let again = listed
        .iter()
        .find(|entry| entry["table"] == u64::from(CALLER_ID_NAMES))
        .cloned()
        .ok_or("the names table is not listed")?;
    listed.push(again);
    meta(&twice.to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains(&format!("it differs for tables {CALLER_ID_NAMES:#04x}\n")),
        "a table listed twice: {}",
        stderr(&output)
    );

    let mut out_of_order: serde_json::Value = serde_json::from_str(&meta_json(&image, &tables))?;
    out_of_order
        .get_mut("tables")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or("no table list")?
        .reverse();
    meta(&out_of_order.to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("its tables are not in table order"));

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

    beside_a_copy(serde_json::json!({"backup_id": "copy", "sha256": sha256(&image)}).to_string())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("meta file-hash-only\nmeta header unstated\n"));

    let disagrees = |name: &str| {
        format!(
            "the metadata in {}: it has a different whole-file sha256\n",
            files.dir.path().join(name).display()
        )
    };
    beside_a_copy(
        serde_json::json!({"backup_id": "copy", "sha256": sha256(b"another")}).to_string(),
    )?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).ends_with(&disagrees("copy.meta.json")));

    files.put("copy.meta", meta_json(&image, &tables).as_bytes())?;
    let output = verify(&path)?;
    assert_eq!(
        output.status.code(),
        Some(1),
        "both are there, and the copy's own still disagrees"
    );
    assert!(stderr(&output).ends_with(&disagrees("copy.meta.json")));

    beside_a_copy(serde_json::json!({"backup_id": "copy", "sha256": sha256(&image)}).to_string())?;
    files.put("copy.meta", meta_json(b"another", &tables).as_bytes())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).ends_with(&disagrees("copy.meta")),
        "the file that disagrees is the one named: {}",
        stderr(&output)
    );

    files.put("copy.meta", meta_json(&image, &tables).as_bytes())?;
    let output = verify(&path)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("meta matches\nmeta header unstated\n"));
    Ok(())
}

#[test]
fn a_file_named_as_a_backup_must_hash_to_its_name() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let image = wire_file(&tables)?;
    let hash = sha256(&image);
    let id = hash.get(..16).ok_or("short hash")?;
    let not_its_name = |output: &Output, id: &str| {
        rejected(
            output,
            &format!(
                "the file is named as backup {id}, and that starts neither the digest of its \
                 tables nor its sha256: it has been changed or renamed"
            ),
        );
    };

    let saved = files.put(&format!("{id}.wire"), &image)?;
    let output = verify(&saved)?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("meta absent\n"));

    let mut changed = tables.clone();
    *changed
        .get_mut(&CALLER_ID_NAMES)
        .and_then(|bytes| bytes.first_mut())
        .ok_or("empty names table")? ^= 0x80;
    let damaged = files.put(&format!("{id}.wire"), &wire_file(&changed)?)?;
    not_its_name(&verify(&damaged)?, id);

    let last_digit = if id.ends_with('0') { "1" } else { "0" };
    let all_but_the_last = format!("{}{last_digit}", id.get(..15).ok_or("short id")?);
    let nearly = files.put(&format!("{all_but_the_last}.wire"), &image)?;
    not_its_name(&verify(&nearly)?, &all_but_the_last);

    let first_digit = if id.starts_with('0') { "1" } else { "0" };
    let another_id = format!("{first_digit}{}", id.get(1..).ok_or("short id")?);
    let renamed = files.put(&format!("{another_id}.wire"), &image)?;
    not_its_name(&verify(&renamed)?, &another_id);
    let as_the_second = verify_against(&files.put("a.wire", &image)?, &renamed)?;
    assert_eq!(
        as_the_second.status.code(),
        Some(1),
        "the second file's name is checked too"
    );

    let as_dbh = dbh_file(&tables)?;
    let by_its_tables = files.put(&format!("{id}.dbh"), &as_dbh)?;
    assert_eq!(
        verify(&by_its_tables)?.status.code(),
        Some(0),
        "a .dbh is named by the digest of its tables, which is the wire image's hash"
    );
    let under_another_header = dbh_file_under(&tables, !HEADER_FILL)?;
    assert_eq!(
        verify(&files.put(&format!("{id}.dbh"), &under_another_header)?)?
            .status
            .code(),
        Some(0),
        "and stays so named whatever its header holds"
    );
    not_its_name(
        &verify(&files.put(&format!("{id}.dbh"), &dbh_file(&changed)?)?)?,
        id,
    );
    let own_hash = sha256(&as_dbh);
    let by_its_own_hash = own_hash.get(..16).ok_or("short hash")?;
    assert_ne!(by_its_own_hash, id);
    assert_eq!(
        verify(&files.put(&format!("{by_its_own_hash}.dbh"), &as_dbh)?)?
            .status
            .code(),
        Some(0),
        "a .dbh from before ids were cut from the tables is named by its own hash"
    );
    not_its_name(
        &verify(&files.put(&format!("{by_its_own_hash}.dbh"), &under_another_header)?)?,
        by_its_own_hash,
    );

    let fifteen = another_id.get(1..).ok_or("short id")?.to_string();
    for not_an_id in [
        "backup".to_string(),
        fifteen,
        format!("{another_id}0"),
        another_id.to_uppercase().replace(char::is_numeric, "A"),
        format!("{}g", another_id.get(1..).ok_or("short id")?),
    ] {
        let output = verify(&files.put(&format!("{not_an_id}.wire"), &image)?)?;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{not_an_id} is not a backup id, so it is not held to the hash: {}",
            stderr(&output)
        );
    }
    Ok(())
}

#[test]
fn an_id_in_the_metadata_is_held_to_the_digest_the_metadata_says_it_is_cut_from() -> TestResult {
    let tables = filled_tables();
    let image = dbh_file(&tables)?;
    let digest = tables_sha256(&tables)?;
    let by_its_tables = id_of(&tables)?;
    let own_hash = sha256(&image);
    let by_its_own_hash = own_hash.get(..16).ok_or("short hash")?.to_string();
    assert_ne!(by_its_tables, by_its_own_hash);
    let of_other_tables = tables_sha256(&with_the_sentinel()?)?;

    for (extension, key) in [("meta", "id"), ("meta.json", "backup_id")] {
        let files = Files::new()?;
        let beside =
            |name: &str, recorded: Option<serde_json::Value>| -> std::io::Result<PathBuf> {
                let mut meta = serde_json::json!({"sha256": own_hash, key: name});
                if let (Some(recorded), Some(fields)) = (recorded, meta.as_object_mut()) {
                    fields.insert("tables_sha256".to_string(), recorded);
                }
                files.put(&format!("{name}.{extension}"), meta.to_string().as_bytes())?;
                files.put(&format!("{name}.dbh"), &image)
            };
        let passes = |path: &Path, which: &str| -> TestResult {
            let output = verify(path)?;
            assert_eq!(
                output.status.code(),
                Some(0),
                "{which} ({key}): {}",
                stderr(&output)
            );
            assert!(
                stdout(&output).contains("meta file-hash-only\n"),
                "{which} ({key}): {}",
                stdout(&output)
            );
            Ok(())
        };

        passes(
            &beside(&by_its_tables, Some(digest.clone().into()))?,
            "as the daemon writes it now: the id starts the digest of the tables",
        )?;
        passes(
            &beside(&by_its_own_hash, None)?,
            "as a daemon wrote it before: the id starts the file's own hash",
        )?;
        passes(
            &beside(&by_its_own_hash, Some(serde_json::Value::Null))?,
            "null records no digest of the tables, as the daemon reads it",
        )?;

        rejected(
            &verify(&beside(
                &by_its_tables,
                Some(of_other_tables.clone().into()),
            )?)?,
            "it has a different tables_sha256",
        );
        rejected(
            &verify(&beside(&by_its_tables, Some(7.into()))?)?,
            "its tables_sha256 is not text",
        );
        rejected(
            &verify(&beside(&by_its_tables, Some("abc".into()))?)?,
            "its tables_sha256 is not 64 hex digits",
        );
        rejected(
            &verify(&beside(&by_its_own_hash, Some(digest.clone().into()))?)?,
            "the id it gives is not the start of its tables_sha256, which that id is cut from",
        );
        rejected(
            &verify(&beside(&by_its_tables, None)?)?,
            "the id it gives is not the start of its sha256, which that id is cut from",
        );
        rejected(
            &verify(&beside(&by_its_tables, Some(serde_json::Value::Null))?)?,
            "the id it gives is not the start of its sha256, which that id is cut from",
        );
    }
    Ok(())
}

#[test]
fn metadata_that_gives_another_id_is_refused() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let image = dbh_file(&tables)?;
    let path = files.put("mine.dbh", &image)?;
    let with = |name: &str, id: serde_json::Value, key: &str| {
        files.put(
            name,
            serde_json::json!({"sha256": sha256(&image), key: id})
                .to_string()
                .as_bytes(),
        )
    };
    let another = |name: &str| {
        format!(
            "the metadata in {}: it is for another backup: the id it gives is not this file's \
             name\n",
            files.dir.path().join(name).display()
        )
    };

    for (name, key) in [("mine.meta", "id"), ("mine.meta.json", "backup_id")] {
        let beside = with(name, serde_json::json!("mine"), key)?;
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

        with(name, serde_json::json!("yours"), key)?;
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(1), "{key} in {name}");
        assert!(
            stderr(&output).ends_with(&another(name)),
            "{}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains("yours"),
            "what the metadata says the id is does not go into the message"
        );

        with(name, serde_json::json!(7), key)?;
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).ends_with(": its id is not text\n"));
        std::fs::remove_file(beside)?;
    }
    Ok(())
}

#[test]
fn metadata_that_is_there_and_cannot_be_read_is_an_error_and_never_absent() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let image = wire_file(&tables)?;
    let path = files.put("a.wire", &image)?;
    let cannot_read = |beside: &Path, why: &str| -> TestResult {
        let output = verify(&path)?;
        assert_eq!(output.status.code(), Some(1), "{why}");
        assert_eq!(
            stdout(&output),
            "",
            "nothing is listed, and above all not `meta absent`"
        );
        assert_eq!(
            stderr(&output),
            format!("kxprov: error: cannot read {}: {why}\n", beside.display())
        );
        Ok(())
    };

    for name in ["a.meta", "a.meta.json"] {
        let beside = files.put(name, b"{}\xFF\xFE")?;
        cannot_read(&beside, "it is not text (not UTF-8 from byte 2)")?;
        std::fs::remove_file(&beside)?;

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(files.dir.path().join("gone"), &beside)?;
            cannot_read(&beside, "it is a link, and what it links to is not there")?;
            std::fs::remove_file(&beside)?;

            nix::unistd::mkfifo(&beside, nix::sys::stat::Mode::S_IRWXU)?;
            cannot_read(&beside, "it is not a regular file")?;
            std::fs::remove_file(&beside)?;
        }

        std::fs::create_dir(&beside)?;
        cannot_read(&beside, "it is not a regular file")?;
        std::fs::remove_dir(&beside)?;

        files.put(name, &vec![b' '; (1 << 20) + 1])?;
        cannot_read(&beside, "it is longer than 1048576 bytes")?;
        std::fs::remove_file(&beside)?;
    }

    files.put("a.meta", meta_json(&image, &tables).as_bytes())?;
    assert_eq!(verify(&path)?.status.code(), Some(0));
    let unreadable = files.put("a.meta.json", &[0xFF])?;
    cannot_read(&unreadable, "it is not text (not UTF-8 from byte 0)")?;
    Ok(())
}

#[test]
fn a_path_that_is_not_a_regular_file_or_is_too_long_is_refused_unread() -> TestResult {
    let files = Files::new()?;
    let a_directory = files.dir.path().join("dir.wire");
    std::fs::create_dir(&a_directory)?;
    rejected(
        &verify(&a_directory)?,
        &format!(
            "cannot read {}: it is not a regular file",
            a_directory.display()
        ),
    );
    let never_ends = Path::new("/dev/zero");
    if never_ends.exists() {
        rejected(
            &verify(never_ends)?,
            "cannot read /dev/zero: it is not a regular file",
        );
    }

    #[cfg(unix)]
    {
        let a_link_to_nothing = files.dir.path().join("link.wire");
        std::os::unix::fs::symlink(files.dir.path().join("gone"), &a_link_to_nothing)?;
        rejected(
            &verify(&a_link_to_nothing)?,
            &format!(
                "cannot read {}: it is a link, and what it links to is not there",
                a_link_to_nothing.display()
            ),
        );
        let a_fifo = files.dir.path().join("fifo.wire");
        nix::unistd::mkfifo(&a_fifo, nix::sys::stat::Mode::S_IRWXU)?;
        rejected(
            &verify(&a_fifo)?,
            &format!("cannot read {}: it is not a regular file", a_fifo.display()),
        );
    }

    let longer_than_any_backup = files.put("big.wire", &vec![0u8; 60_693])?;
    rejected(
        &verify(&longer_than_any_backup)?,
        &format!(
            "cannot read {}: it is longer than 60692 bytes",
            longer_than_any_backup.display()
        ),
    );
    let good = files.put("a.wire", &wire_file(&filled_tables())?)?;
    let as_the_second = verify_against(&good, &a_directory)?;
    assert_eq!(as_the_second.status.code(), Some(1));
    assert!(stderr(&as_the_second).contains("it is not a regular file"));
    Ok(())
}

#[test]
fn require_meta_fails_unless_the_metadata_confirms_every_table() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let image = wire_file(&tables)?;
    let path = files.put("a.wire", &image)?;
    let required = || run(&["backup", "verify", "--require-meta"], &[&path]);
    let not_confirmed = |output: &Output, meta: &str| {
        assert_eq!(output.status.code(), Some(1), "{meta}");
        assert!(
            stdout(output).contains(&format!("\nmeta {meta}\n")),
            "the file is still listed: {}",
            stdout(output)
        );
        assert!(
            stderr(output).ends_with(&format!(
                "the metadata beside the file does not confirm every table: meta {meta}\n"
            )),
            "{}",
            stderr(output)
        );
    };

    not_confirmed(&required()?, "absent");
    assert_eq!(
        verify(&path)?.status.code(),
        Some(0),
        "not without the flag"
    );

    files.put(
        "a.meta",
        serde_json::json!({"sha256": sha256(&image)})
            .to_string()
            .as_bytes(),
    )?;
    not_confirmed(&required()?, "file-hash-only");

    files.put("a.meta", meta_json(&image, &tables).as_bytes())?;
    let output = required()?;
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).ends_with("meta matches\nmeta header unstated\n"));

    let other = files.put("b.wire", &image)?;
    let second_unconfirmed = run(
        &["backup", "verify", "--require-meta"],
        &[&path, Path::new("--against"), &other],
    )?;
    assert_eq!(
        second_unconfirmed.status.code(),
        Some(1),
        "the rule is for each file checked"
    );
    assert!(stdout(&second_unconfirmed).ends_with("against meta absent\n"));
    Ok(())
}

#[test]
fn the_header_the_metadata_states_is_printed_and_must_go_with_the_file() -> TestResult {
    let files = Files::new()?;
    let tables = filled_tables();
    let wire = wire_file(&tables)?;
    let dbh = dbh_file(&tables)?;
    let wire_path = files.put("a.wire", &wire)?;
    let dbh_path = files.put("b.dbh", &dbh)?;
    let states = |name: &str, file: &[u8], header: serde_json::Value| {
        files.put(
            name,
            serde_json::json!({"sha256": sha256(file), "header": header})
                .to_string()
                .as_bytes(),
        )
    };

    for (meta, file, path, header) in [
        ("a.meta", &wire, &wire_path, "none"),
        ("b.meta", &dbh, &dbh_path, "simulator"),
        ("b.meta", &dbh, &dbh_path, "generated"),
        ("b.meta", &dbh, &dbh_path, "unit"),
    ] {
        states(meta, file, serde_json::json!(header))?;
        let output = verify(path)?;
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(
            stdout(&output).ends_with(&format!("meta file-hash-only\nmeta header {header}\n")),
            "{}",
            stdout(&output)
        );
    }
    let both = verify_against(&wire_path, &dbh_path)?;
    assert!(
        stdout(&both).contains("\nagainst meta header unit\nagainst identical\n"),
        "{}",
        stdout(&both)
    );
    let beside_a_copy = files.put(
        "b.meta.json",
        serde_json::json!({"sha256": sha256(&dbh)})
            .to_string()
            .as_bytes(),
    )?;
    let with_both = verify(&dbh_path)?;
    assert!(
        stdout(&with_both).ends_with("meta file-hash-only\nmeta header unit\n"),
        "a second metadata file that states no header does not take the first one's away: {}",
        stdout(&with_both)
    );
    states("b.meta.json", &dbh, serde_json::json!("unit"))?;
    assert_eq!(verify(&dbh_path)?.status.code(), Some(0), "both say unit");
    for another in ["simulator", "generated"] {
        states("b.meta.json", &dbh, serde_json::json!(another))?;
        let two_headers = verify(&dbh_path)?;
        assert_eq!(two_headers.status.code(), Some(1), "{another}");
        assert!(
            stderr(&two_headers).ends_with(&format!(
                "the metadata in {}: it states header {another}, and the other metadata \
                 beside the file states unit\n",
                beside_a_copy.display()
            )),
            "{}",
            stderr(&two_headers)
        );
    }
    std::fs::remove_file(beside_a_copy)?;

    for (meta, file, path, header, kind) in [
        ("a.meta", &wire, &wire_path, "simulator", "wire"),
        ("a.meta", &wire, &wire_path, "unit", "wire"),
        ("a.meta", &wire, &wire_path, "generated", "wire"),
        ("b.meta", &dbh, &dbh_path, "none", "dbh"),
    ] {
        states(meta, file, serde_json::json!(header))?;
        let output = verify(path)?;
        assert_eq!(output.status.code(), Some(1), "{header} beside a {kind}");
        assert!(
            stderr(&output).ends_with(&format!(
                ": it states header {header}, which does not go with a {kind} file\n"
            )),
            "{}",
            stderr(&output)
        );
    }

    for not_a_header in [serde_json::json!("other"), serde_json::json!(5)] {
        states("a.meta", &wire, not_a_header)?;
        let output = verify(&wire_path)?;
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output)
            .ends_with(": its header is not one of simulator, unit, none, generated\n"));
    }

    files.put(
        "a.meta",
        serde_json::json!({"sha256": sha256(&wire)})
            .to_string()
            .as_bytes(),
    )?;
    let unstated = verify(&wire_path)?;
    assert_eq!(unstated.status.code(), Some(0));
    assert!(
        stdout(&unstated).ends_with("meta file-hash-only\nmeta header unstated\n"),
        "metadata that states no header says so: {}",
        stdout(&unstated)
    );

    std::fs::remove_file(files.dir.path().join("a.meta"))?;
    let no_metadata = verify(&wire_path)?;
    assert!(stdout(&no_metadata).ends_with("meta absent\n"));
    assert!(
        !stdout(&no_metadata).contains("meta header"),
        "with no metadata there is nothing to state a header"
    );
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

    let mut with_one_twice = whole.clone();
    with_one_twice.tables.push(first.clone());
    assert_eq!(differing_tables(&whole, &with_one_twice), [first.table]);
    assert_eq!(differing_tables(&with_one_twice, &whole), [first.table]);
    assert_eq!(
        differing_tables(&with_one_twice, &with_one_twice),
        [first.table],
        "a list with a table twice is not the same as anything, itself included"
    );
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
