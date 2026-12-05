//! The `.DBH` header this tool generates, checked against the table list and against
//! where `dbh_image` puts the tables. What a table takes in the file is worked out here
//! from the table list alone, so the generator is not checked against itself.

use kxtd1232::dbh_header::{
    file, header, Label, LabelError, DEFAULT_LABEL, GENERATOR_VERSION, LABEL_LEN,
};
use kxtd1232::dbh_image::{file_len, swap_word_bytes, tables, HEADER_LEN};
use kxtd1232::tables::{TableSpec, CID_NAMES, CID_NUMBERS, HALF_TABLE_THRESHOLD, TABLES};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const DIRECTORY_START: usize = 0x26;
const DIRECTORY_END: usize = 0xFE;
const ENTRY_LEN: usize = 3;
const DIRECTORY_ENTRIES: usize = 72;
const LAST_DIRECTORY_TABLE: u8 = 81;
const AFTER_THE_DIRECTORY: [u8; 3] = [82, 167, 195];
const FILE_LEN: usize = 60_692;

/// One row for each version of the generator: the version, the SHA-256 of the header
/// it makes for the default label, and the SHA-256 of the whole file it makes under
/// that label from the simulator's synthetic tables.
///
/// The list only grows. A change that moves either digest adds a row and raises
/// `GENERATOR_VERSION`, and no row that is already here is edited. Such a change needs
/// Reverse Engineer's approval, with a file of the new version opened in the vendor's
/// tool (the Architect's rulings on issue 155). A change to the simulator's synthetic
/// tables moves the second digest too, and is a new row like any other.
const PINS: [(u32, &str, &str); 1] = [(
    1,
    "9fc991fbaae1205f0ba5050852d8162596abbcfed0867e5c42ec7c0707ab1888",
    "0ef78925f8b1cf774e4650982426bdd69cbad09903a95e1f1e8dd23d23e23e2c",
)];

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn file_bytes(spec: &TableSpec) -> usize {
    if spec.id >= HALF_TABLE_THRESHOLD {
        2 * spec.wire_bytes()
    } else {
        spec.wire_bytes()
    }
}

fn spec_of(table: u8) -> Result<&'static TableSpec, TestError> {
    TABLES
        .iter()
        .find(|spec| spec.id == table)
        .ok_or_else(|| format!("no table {table:#04x} in the table list").into())
}

fn after_the_directory() -> impl Iterator<Item = &'static TableSpec> {
    TABLES.iter().filter(|spec| spec.id > LAST_DIRECTORY_TABLE)
}

struct Entry {
    table: u8,
    length: usize,
}

fn directory(header: &[u8; HEADER_LEN]) -> Result<Vec<Entry>, TestError> {
    header
        .get(DIRECTORY_START..DIRECTORY_END)
        .ok_or("the header is too short to hold the directory")?
        .chunks(ENTRY_LEN)
        .map(|entry| match entry {
            [table, low, high] => Ok(Entry {
                table: *table,
                length: usize::from(u16::from_le_bytes([*low, *high])),
            }),
            _ => Err("the directory does not divide into entries".into()),
        })
        .collect()
}

fn length_in_the_directory_of(table: u8) -> Result<usize, TestError> {
    directory(&header(&Label::default()))?
        .into_iter()
        .find(|entry| entry.table == table)
        .map(|entry| entry.length)
        .ok_or_else(|| format!("no entry for table {table:#04x}").into())
}

fn tables_that_tell_themselves_apart() -> BTreeMap<u8, Vec<u8>> {
    TABLES
        .iter()
        .map(|spec| {
            let bytes = (0..spec.wire_bytes())
                .map(|i| spec.id.wrapping_mul(31).wrapping_add((i % 256) as u8))
                .collect();
            (spec.id, bytes)
        })
        .collect()
}

fn generated(label: &Label, wire: &BTreeMap<u8, Vec<u8>>) -> Result<Vec<u8>, TestError> {
    Ok(file(label, |id| wire.get(&id).map(Vec::as_slice))?)
}

#[test]
fn the_label_two_zero_bytes_and_the_format_stamp_come_before_the_directory() -> TestResult {
    assert_eq!(HEADER_LEN, 0x100);
    assert_eq!(LABEL_LEN, 0x1E);
    let label = Label::new("a note")?;
    let header = header(&label);

    assert_eq!(header.get(..0x1E), Some(label.as_bytes().as_slice()));
    assert_eq!(header.get(0x1E..0x20), Some([0, 0].as_slice()));
    assert_eq!(header.get(0x20..0x25), Some(b"3.11K".as_slice()));
    assert_eq!(header.get(0x25..DIRECTORY_START), Some([0].as_slice()));
    Ok(())
}

#[test]
fn the_directory_has_one_entry_for_each_directory_table_in_ascending_order() -> TestResult {
    let in_the_directory: Vec<u8> = directory(&header(&Label::default()))?
        .iter()
        .map(|entry| entry.table)
        .collect();
    let directory_tables: Vec<u8> = TABLES
        .iter()
        .map(|spec| spec.id)
        .filter(|id| *id <= LAST_DIRECTORY_TABLE)
        .collect();

    assert_eq!(in_the_directory, directory_tables);
    assert_eq!(in_the_directory.len(), DIRECTORY_ENTRIES);
    assert!(
        in_the_directory
            .windows(2)
            .all(|pair| matches!(pair, [earlier, later] if earlier < later)),
        "ascending, and none twice: {in_the_directory:?}"
    );
    for table in AFTER_THE_DIRECTORY {
        spec_of(table)?;
        assert!(
            !in_the_directory.contains(&table),
            "table {table} is in the file and has no entry"
        );
    }
    assert_eq!(
        after_the_directory()
            .map(|spec| spec.id)
            .collect::<Vec<u8>>(),
        AFTER_THE_DIRECTORY
    );
    Ok(())
}

#[test]
fn an_entry_gives_the_bytes_its_table_takes_in_the_file_and_the_caller_id_tables_twice_that(
) -> TestResult {
    let twice = [CID_NUMBERS, CID_NAMES];
    assert_eq!(twice, [36, 37]);
    for entry in directory(&header(&Label::default()))? {
        let spec = spec_of(entry.table)?;
        let expected = if twice.contains(&spec.id) {
            2 * file_bytes(spec)
        } else {
            file_bytes(spec)
        };
        assert_eq!(entry.length, expected, "table {:#04x}", spec.id);
        assert!(
            expected <= usize::from(u16::MAX),
            "table {:#04x}: the length fits the two bytes an entry has for it",
            spec.id
        );
    }

    let below_64 = TABLES
        .iter()
        .find(|spec| spec.id < HALF_TABLE_THRESHOLD && !twice.contains(&spec.id))
        .ok_or("no plain table below 64")?;
    assert_eq!(
        length_in_the_directory_of(below_64.id)?,
        below_64.wire_bytes(),
        "a table below 64: its wire bytes"
    );
    for table in twice {
        assert_eq!(
            length_in_the_directory_of(table)?,
            2 * spec_of(table)?.wire_bytes(),
            "table {table}: twice its wire bytes, though the file holds them once"
        );
    }
    let from_64_up = TABLES
        .iter()
        .find(|spec| (HALF_TABLE_THRESHOLD..=LAST_DIRECTORY_TABLE).contains(&spec.id))
        .ok_or("no directory table from 64 up")?;
    assert_eq!(
        length_in_the_directory_of(from_64_up.id)?,
        2 * from_64_up.wire_bytes(),
        "a table from 64 up: its bytes in the file once, which is twice its wire bytes \
         and not four times"
    );
    Ok(())
}

#[test]
fn the_offsets_the_directory_gives_are_where_the_tables_are_and_end_at_the_end_of_the_file(
) -> TestResult {
    let wire = tables_that_tell_themselves_apart();
    let label = Label::default();
    let generated = generated(&label, &wire)?;
    let stored_at = |at: usize, spec: &TableSpec| -> TestResult {
        let read = wire.get(&spec.id).ok_or("a table is absent")?;
        assert_eq!(
            generated.get(at..at + spec.wire_bytes()),
            Some(swap_word_bytes(read).as_slice()),
            "table {:#04x} is at byte {at}",
            spec.id
        );
        Ok(())
    };

    let mut at = HEADER_LEN;
    for entry in directory(&header(&label))? {
        let spec = spec_of(entry.table)?;
        stored_at(at, spec)?;
        at += if [CID_NUMBERS, CID_NAMES].contains(&spec.id) {
            entry.length / 2
        } else {
            entry.length
        };
    }
    for spec in after_the_directory() {
        stored_at(at, spec)?;
        at += file_bytes(spec);
    }

    assert_eq!(at, FILE_LEN);
    assert_eq!(file_len(), FILE_LEN);
    assert_eq!(generated.len(), FILE_LEN);
    Ok(())
}

#[test]
fn the_header_ends_inside_the_entry_of_the_table_after_the_directory_tables() -> TestResult {
    assert_eq!(
        DIRECTORY_START + DIRECTORY_ENTRIES * ENTRY_LEN,
        DIRECTORY_END,
        "the entries of the directory tables end two bytes before the header does"
    );
    assert_eq!(DIRECTORY_END + 2, HEADER_LEN);
    let next = after_the_directory()
        .next()
        .ok_or("no table after the directory tables")?;
    assert_eq!(next.id, 82);
    let [low, high, ..] = file_bytes(next).to_le_bytes();
    assert_ne!(
        high, 0,
        "its length has a high byte, and the header ends before it"
    );

    let header = header(&Label::default());
    assert_eq!(
        header.get(DIRECTORY_END..),
        Some([next.id, low].as_slice()),
        "the last two bytes are the start of an entry, and not padding"
    );
    Ok(())
}

#[test]
fn nothing_but_the_label_changes_with_the_note() -> TestResult {
    let one = header(&Label::new("ONE")?);
    let another = header(&Label::new("ANOTHER")?);

    assert_ne!(one.get(..LABEL_LEN), another.get(..LABEL_LEN));
    assert_eq!(one.get(LABEL_LEN..), another.get(LABEL_LEN..));
    assert_eq!(header(&Label::new("ONE")?), one);
    Ok(())
}

#[test]
fn a_label_is_its_note_padded_with_spaces_to_30_bytes() -> TestResult {
    assert_eq!(LABEL_LEN, 30);
    assert_eq!(Label::new("")?.as_bytes(), &[b' '; LABEL_LEN]);
    assert_eq!(
        Label::new("BEFORE THE MOVE")?.as_bytes(),
        b"BEFORE THE MOVE               "
    );
    let fills_it = "123456789012345678901234567890";
    assert_eq!(fills_it.len(), LABEL_LEN);
    assert_eq!(
        Label::new(fills_it)?.as_bytes().as_slice(),
        fills_it.as_bytes()
    );

    assert_eq!(
        Label::new("A")?,
        Label::new("A   ")?,
        "spaces at the end of a note are the padding"
    );
    assert_ne!(
        Label::new("A")?,
        Label::new(" A")?,
        "spaces at the start are kept"
    );
    Ok(())
}

#[test]
fn every_printable_ascii_byte_can_be_in_a_label() -> TestResult {
    let printable: Vec<u8> = (0x20..=0x7E).collect();
    assert_eq!(printable.len(), 95);
    for chunk in printable.chunks(LABEL_LEN) {
        let note = std::str::from_utf8(chunk)?;
        let label = Label::new(note)?;
        assert_eq!(label.as_bytes().get(..chunk.len()), Some(chunk), "{note:?}");
    }
    Ok(())
}

#[test]
fn a_note_longer_than_30_bytes_is_refused_and_never_cut_short() {
    let one_too_many = "1234567890123456789012345678901";
    assert_eq!(one_too_many.len(), LABEL_LEN + 1);
    assert_eq!(
        Label::new(one_too_many),
        Err(LabelError::TooLong { bytes: 31 })
    );
    assert_eq!(
        Label::new(&"A".repeat(300)),
        Err(LabelError::TooLong { bytes: 300 })
    );
    assert_eq!(
        LabelError::TooLong { bytes: 31 }.to_string(),
        "a label is at most 30 bytes, this is 31"
    );

    let long_and_not_printable = format!("{}\n", "A".repeat(LABEL_LEN));
    assert_eq!(
        Label::new(&long_and_not_printable),
        Err(LabelError::TooLong { bytes: 31 }),
        "a note that breaks both rules is refused for its length"
    );
    let thirty_bytes_in_fewer_characters = "é".repeat(LABEL_LEN / 2 + 1);
    assert_eq!(
        Label::new(&thirty_bytes_in_fewer_characters),
        Err(LabelError::TooLong { bytes: 32 }),
        "the length is in bytes"
    );
}

#[test]
fn a_note_with_a_byte_that_is_not_printable_ascii_is_refused_and_never_stripped() {
    let not_printable = (0x00..0x20).chain([0x7F]).map(char::from);
    for unprintable in not_printable {
        for before in ["", "AB", "12345678901234567890123456789"] {
            let note = format!("{before}{unprintable}");
            assert_eq!(
                Label::new(&note),
                Err(LabelError::NotPrintable { at: before.len() }),
                "{note:?}"
            );
        }
        let in_the_middle = format!("AB{unprintable}CD");
        assert_eq!(
            Label::new(&in_the_middle),
            Err(LabelError::NotPrintable { at: 2 }),
            "{in_the_middle:?}"
        );
    }
    for (note, at) in [("é", 0), ("CAFÉ", 3), ("AB\u{a0}", 2), ("OK \u{1F600}", 3)] {
        assert_eq!(
            Label::new(note),
            Err(LabelError::NotPrintable { at }),
            "{note:?}: a character that is not ASCII is refused at its first byte"
        );
    }
    assert_eq!(
        Label::new("A\tB\nC"),
        Err(LabelError::NotPrintable { at: 1 }),
        "the first such byte is the one named"
    );
    assert_eq!(
        LabelError::NotPrintable { at: 2 }.to_string(),
        "a label is printable ASCII only, and byte 2 of this one is not"
    );
}

#[test]
fn a_file_asked_for_with_no_note_gets_the_default_label_and_never_a_blank_one() -> TestResult {
    let blank = Label::new("")?;
    assert_ne!(Label::default(), blank);
    for no_note in [None, Some(""), Some(" "), Some("   ")] {
        assert_eq!(Label::for_note(no_note)?, Label::default(), "{no_note:?}");
    }
    let all_of_it_spaces = " ".repeat(LABEL_LEN);
    assert_eq!(
        Label::for_note(Some(&all_of_it_spaces))?,
        Label::default(),
        "a note of nothing but spaces is no note, however many"
    );
    assert_eq!(
        Label::new(&all_of_it_spaces)?,
        blank,
        "a blank label can still be made, and only by asking for one"
    );

    for note in ["BEFORE THE MOVE", " A", "A ", "x", DEFAULT_LABEL] {
        assert_eq!(Label::for_note(Some(note))?, Label::new(note)?, "{note:?}");
    }
    assert_ne!(Label::for_note(Some(" A"))?, Label::default());
    Ok(())
}

#[test]
fn a_note_that_is_not_a_label_is_refused_where_no_note_need_be_given() {
    let one_space_too_many = " ".repeat(LABEL_LEN + 1);
    assert_eq!(
        Label::for_note(Some(&one_space_too_many)),
        Err(LabelError::TooLong { bytes: 31 }),
        "a note that is too long is not taken for no note because it is all spaces"
    );
    for (note, refused) in [
        (
            "1234567890123456789012345678901",
            LabelError::TooLong { bytes: 31 },
        ),
        ("\n", LabelError::NotPrintable { at: 0 }),
        ("  \t", LabelError::NotPrintable { at: 2 }),
        ("CAF\u{c9}", LabelError::NotPrintable { at: 3 }),
    ] {
        assert_eq!(Label::for_note(Some(note)), Err(refused), "{note:?}");
    }
}

#[test]
fn the_text_of_a_label_is_its_note_without_the_padding() -> TestResult {
    assert_eq!(Label::new("BEFORE THE MOVE")?.text(), "BEFORE THE MOVE");
    assert_eq!(Label::default().text(), DEFAULT_LABEL);
    assert_eq!(Label::new("")?.text(), "");
    assert_eq!(
        Label::new("A   ")?.text(),
        "A",
        "spaces at the end of a note are the padding"
    );
    assert_eq!(
        Label::new("  A B")?.text(),
        "  A B",
        "spaces at the start and inside are kept"
    );
    let fills_it = "123456789012345678901234567890";
    assert_eq!(Label::new(fills_it)?.text(), fills_it);

    let printable: Vec<u8> = (0x20..=0x7E).collect();
    for chunk in printable.chunks(LABEL_LEN) {
        let note = std::str::from_utf8(chunk)?;
        let label = Label::new(note)?;
        assert_eq!(label.text(), note.trim_end_matches(' '), "{note:?}");
        assert_eq!(
            Label::new(&label.text())?,
            label,
            "the text of a label makes the label again"
        );
    }
    Ok(())
}

#[test]
fn the_default_label_is_a_label_by_the_same_rules_and_names_no_unit() -> TestResult {
    assert_eq!(DEFAULT_LABEL, "KX-PROVISION BACKUP");
    assert_eq!(Label::default(), Label::new(DEFAULT_LABEL)?);
    assert_eq!(
        Label::default().as_bytes(),
        b"KX-PROVISION BACKUP           "
    );
    Ok(())
}

#[test]
fn a_generated_file_is_the_header_and_then_every_table() -> TestResult {
    let wire = tables_that_tell_themselves_apart();
    let label = Label::new("A FILE")?;
    let made = generated(&label, &wire)?;

    assert_eq!(made.len(), FILE_LEN);
    assert_eq!(made.get(..HEADER_LEN), Some(header(&label).as_slice()));
    assert_eq!(tables(&made)?, wire);
    assert_eq!(generated(&label, &wire)?, made, "the same bytes every time");

    let under_another_label = generated(&Label::default(), &wire)?;
    assert_ne!(under_another_label.get(..LABEL_LEN), made.get(..LABEL_LEN));
    assert_eq!(under_another_label.get(LABEL_LEN..), made.get(LABEL_LEN..));
    Ok(())
}

#[test]
fn no_file_is_made_from_a_table_that_is_missing_or_short() -> TestResult {
    let whole = tables_that_tell_themselves_apart();
    let label = Label::default();
    let first_in_the_file = spec_of(1)?;
    let last_in_the_file = spec_of(195)?;

    let mut missing = whole.clone();
    missing.remove(&last_in_the_file.id);
    let refused = file(&label, |id| missing.get(&id).map(Vec::as_slice));
    let refused = refused.err().ok_or("a file was made without a table")?;
    assert_eq!(
        (refused.table, refused.expected, refused.got),
        (last_in_the_file.id, last_in_the_file.wire_bytes(), None)
    );

    let mut short = missing;
    short
        .get_mut(&first_in_the_file.id)
        .ok_or("the first table is absent")?
        .pop();
    let refused = file(&label, |id| short.get(&id).map(Vec::as_slice));
    let refused = refused.err().ok_or("a file was made from a short table")?;
    assert_eq!(
        (refused.table, refused.expected, refused.got),
        (
            first_in_the_file.id,
            first_in_the_file.wire_bytes(),
            Some(first_in_the_file.wire_bytes() - 1)
        ),
        "the first table in file order that is wrong is the one named"
    );
    Ok(())
}

#[test]
fn the_newest_pin_is_what_the_generator_makes_now() -> TestResult {
    let (version, of_the_header, of_the_file) = PINS.last().copied().ok_or("no pin")?;
    assert_eq!(
        version, GENERATOR_VERSION,
        "a change that moves a pin adds a row and raises GENERATOR_VERSION"
    );

    let label = Label::default();
    assert_eq!(sha256(&header(&label)), of_the_header);
    let synthetic = kxtd1232_sim::synthetic_db();
    let made = file(&label, |id| synthetic.get(&id).map(Vec::as_slice))?;
    assert_eq!(sha256(&made), of_the_file);
    Ok(())
}

#[test]
fn the_pins_are_numbered_from_one_with_none_left_out() -> TestResult {
    for (row, (version, of_the_header, of_the_file)) in PINS.iter().enumerate() {
        assert_eq!(*version, u32::try_from(row + 1)?);
        for digest in [of_the_header, of_the_file] {
            assert_eq!(digest.len(), 64, "version {version}");
            assert!(
                digest
                    .bytes()
                    .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit)),
                "version {version}: lowercase hex"
            );
        }
    }
    Ok(())
}
