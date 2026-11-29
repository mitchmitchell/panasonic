use kxtd1232::dbh_image::{
    append_table, file_len, file_order, swap_word_bytes, tables, DbhImageError, HEADER_LEN,
};
use kxtd1232::tables::{TableSpec, HALF_TABLE_THRESHOLD, TABLES};
use std::collections::BTreeMap;

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const HEADER_FILL: u8 = 0x5A;

fn wire_tables() -> BTreeMap<u8, Vec<u8>> {
    TABLES
        .iter()
        .map(|spec| {
            let bytes = (0..spec.wire_bytes())
                .map(|i| spec.id.wrapping_add(i as u8))
                .collect();
            (spec.id, bytes)
        })
        .collect()
}

fn file_with_header(wire: &BTreeMap<u8, Vec<u8>>, header_fill: u8) -> Result<Vec<u8>, TestError> {
    let mut file = vec![header_fill; HEADER_LEN];
    for spec in file_order() {
        append_table(&mut file, spec, wire.get(&spec.id).map(Vec::as_slice))?;
    }
    Ok(file)
}

fn file(wire: &BTreeMap<u8, Vec<u8>>) -> Result<Vec<u8>, TestError> {
    file_with_header(wire, HEADER_FILL)
}

fn offset_of(table: &TableSpec) -> usize {
    HEADER_LEN
        + file_order()
            .take_while(|spec| spec.id != table.id)
            .map(|spec| {
                if spec.id >= HALF_TABLE_THRESHOLD {
                    2 * spec.wire_bytes()
                } else {
                    spec.wire_bytes()
                }
            })
            .sum::<usize>()
}

fn a_table_with_a_second_half() -> Result<&'static TableSpec, &'static str> {
    file_order()
        .find(|spec| spec.id >= HALF_TABLE_THRESHOLD)
        .ok_or("no table has a second half")
}

#[test]
fn the_file_holds_all_75_tables_once_and_is_60692_bytes() {
    let in_file: Vec<u8> = file_order().map(|spec| spec.id).collect();
    let all: Vec<u8> = TABLES.iter().map(|spec| spec.id).collect();
    assert_eq!(in_file, all);
    assert_eq!(in_file.len(), 75);
    assert_eq!(file_len(), 60_692);
}

#[test]
fn the_tables_of_a_file_come_back_as_they_went_in() -> TestResult {
    let wire = wire_tables();
    let file = file(&wire)?;
    assert_eq!(file.len(), file_len());
    assert_eq!(tables(&file)?, wire);
    Ok(())
}

#[test]
fn a_table_is_stored_with_the_bytes_of_each_word_swapped() -> TestResult {
    assert_eq!(swap_word_bytes(&[1, 2, 3, 4]), [2, 1, 4, 3]);
    assert_eq!(swap_word_bytes(&[1, 2, 3]), [2, 1, 3]);
    assert_eq!(swap_word_bytes(&[]), [0u8; 0]);
    let odd = [9, 8, 7, 6, 5];
    assert_eq!(swap_word_bytes(&swap_word_bytes(&odd)), odd);

    let wire = wire_tables();
    let file = file(&wire)?;
    let first = file_order().next().ok_or("no tables")?;
    let stored = file
        .get(HEADER_LEN..HEADER_LEN + first.wire_bytes())
        .ok_or("file too short")?;
    let read = wire.get(&first.id).ok_or("first table absent")?;
    assert_eq!(stored, swap_word_bytes(read));
    assert_ne!(stored, read.as_slice());
    Ok(())
}

#[test]
fn the_header_is_not_read() -> TestResult {
    let wire = wire_tables();
    let one = file_with_header(&wire, 0x00)?;
    let other = file_with_header(&wire, 0xFF)?;
    assert_ne!(one, other);
    assert_eq!(tables(&one)?, tables(&other)?);
    Ok(())
}

#[test]
fn a_file_of_any_other_length_is_refused() -> TestResult {
    let whole = file(&wire_tables())?;
    let mut long = whole.clone();
    long.push(0xFF);
    let short = whole.get(..whole.len() - 1).ok_or("empty file")?;
    for (bytes, got) in [
        (short, whole.len() - 1),
        (long.as_slice(), whole.len() + 1),
        (&[][..], 0),
    ] {
        assert_eq!(
            tables(bytes),
            Err(DbhImageError::WrongLength {
                got,
                expected: file_len()
            })
        );
    }
    Ok(())
}

#[test]
fn a_file_with_a_table_left_out_is_refused() -> TestResult {
    let wire = wire_tables();
    let mut file = vec![HEADER_FILL; HEADER_LEN];
    for spec in file_order().skip(1) {
        append_table(&mut file, spec, wire.get(&spec.id).map(Vec::as_slice))?;
    }
    assert!(matches!(
        tables(&file),
        Err(DbhImageError::WrongLength { .. })
    ));
    Ok(())
}

#[test]
fn a_second_half_that_is_not_blank_is_refused_and_located() -> TestResult {
    let table = a_table_with_a_second_half()?;
    let whole = file(&wire_tables())?;
    let second_half = offset_of(table) + table.wire_bytes();
    for into in [0, table.wire_bytes() - 1] {
        let mut file = whole.clone();
        *file.get_mut(second_half + into).ok_or("file too short")? = 0x00;
        let error = tables(&file).err().ok_or("no error")?;
        assert_eq!(
            error,
            DbhImageError::SecondHalfNotBlank {
                table: table.id,
                at: second_half + into
            }
        );
        assert!(error.to_string().contains(&format!("{:#04x}", table.id)));
    }
    Ok(())
}

#[test]
fn a_table_below_the_threshold_has_no_second_half() -> TestResult {
    let small = file_order()
        .find(|spec| spec.id < HALF_TABLE_THRESHOLD)
        .ok_or("no table below the threshold")?;
    let mut out = Vec::new();
    append_table(&mut out, small, Some(&vec![0x11; small.wire_bytes()]))?;
    assert_eq!(out.len(), small.wire_bytes());

    let big = a_table_with_a_second_half()?;
    let mut out = Vec::new();
    append_table(&mut out, big, Some(&vec![0x11; big.wire_bytes()]))?;
    assert_eq!(out.len(), 2 * big.wire_bytes());
    assert!(out
        .get(big.wire_bytes()..)
        .ok_or("no second half")?
        .iter()
        .all(|&byte| byte == 0xFF));
    Ok(())
}

#[test]
fn a_short_or_missing_table_is_not_appended() -> TestResult {
    let spec = file_order().next().ok_or("no tables")?;
    let mut out = vec![1, 2, 3];
    let short = vec![0u8; spec.wire_bytes() - 1];
    for wire in [None, Some(short.as_slice())] {
        let error = append_table(&mut out, spec, wire).err().ok_or("no error")?;
        assert_eq!(error.table, spec.id);
        assert_eq!(error.expected, spec.wire_bytes());
        assert_eq!(out, [1, 2, 3]);
    }
    Ok(())
}
