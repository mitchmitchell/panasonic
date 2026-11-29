//! Change-list tests: shape checks on untrusted input, the stale check, and proof that
//! the write guards still apply to a plan built from a change list.

use kxtd1232::error::{ChangeError, NotAllowed};
use kxtd1232::fields::encode_cid_name;
use kxtd1232::{build_plan, Change, ChangeList, Error, Granularity};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const CID_NUMBERS: u8 = 0x24;
const CID_NAMES: u8 = 0x25;
const CID_NAME_BYTES: usize = 16;
const CID_NAMES_SIZE: usize = 500 * CID_NAME_BYTES;
const RENAMED_RECORD: usize = 23;
const RENAMED_OFFSET: usize = RENAMED_RECORD * CID_NAME_BYTES;
const NOT_IN_SPEC: u8 = 0x0B;
const NOT_ON_ALLOW_LIST: u8 = 0x07;
const NOT_ON_ALLOW_LIST_SIZE: usize = 162;
const HALF_TABLE: u8 = 0x4D;
const HALF_TABLE_SIZE: usize = 24 * 64;

fn blank_cid_names() -> Result<Vec<u8>, TestError> {
    let blank = encode_cid_name("")?;
    Ok((0..500).flat_map(|_| blank.clone()).collect())
}

fn change(table: u8, offset: usize, before: &[u8], after: &[u8]) -> Change {
    Change {
        table,
        offset,
        before: before.to_vec(),
        after: after.to_vec(),
    }
}

fn rename_as_an_editor_reports_it(base: &[u8]) -> Result<ChangeList, TestError> {
    let seen = &base[RENAMED_OFFSET..RENAMED_OFFSET + CID_NAME_BYTES];
    let wanted = encode_cid_name("HELLO")?;
    Ok(ChangeList::new(vec![change(
        CID_NAMES,
        RENAMED_OFFSET,
        seen,
        &wanted,
    )])?)
}

#[test]
fn valid_list_becomes_a_plan() -> TestResult {
    let base = blank_cid_names()?;
    let list = rename_as_an_editor_reports_it(&base)?;
    assert_eq!(list.tables(), vec![CID_NAMES]);
    let patches = list.patches(CID_NAMES, &base)?;
    let plan = build_plan(CID_NAMES, &base, &patches, Granularity::Chunk)?;
    assert_eq!(plan.writes.len(), 1);
    let frame = &plan.writes[0];
    assert_eq!((frame.table, frame.record, frame.word), (CID_NAMES, 20, 0));
    assert_eq!(plan.changed_bytes(), "HELLO".len());
    Ok(())
}

#[test]
fn changes_are_sorted_and_tables_listed_once() -> TestResult {
    let list = ChangeList::new(vec![
        change(CID_NAMES, 32, &[0, 0], &[1, 1]),
        change(CID_NUMBERS, 6, &[0, 0], &[2, 2]),
        change(CID_NAMES, 0, &[0, 0], &[3, 3]),
    ])?;
    assert_eq!(list.tables(), vec![CID_NUMBERS, CID_NAMES]);
    let order: Vec<(u8, usize)> = list.changes().iter().map(|c| (c.table, c.offset)).collect();
    assert_eq!(
        order,
        vec![(CID_NUMBERS, 6), (CID_NAMES, 0), (CID_NAMES, 32)]
    );
    Ok(())
}

#[test]
fn empty_list_is_refused() {
    assert_eq!(ChangeList::new(vec![]), Err(ChangeError::Empty));
}

#[test]
fn unknown_table_is_refused_with_its_position() {
    let valid = change(CID_NAMES, 0, &[0, 0], &[1, 1]);
    assert_eq!(
        ChangeList::new(vec![valid, change(NOT_IN_SPEC, 0, &[0], &[1])]),
        Err(ChangeError::UnknownTable {
            at: 1,
            table: NOT_IN_SPEC
        })
    );
}

#[test]
fn before_and_after_must_be_the_same_length() {
    assert_eq!(
        ChangeList::new(vec![change(CID_NAMES, 0, &[0, 0], &[1])]),
        Err(ChangeError::LengthMismatch {
            at: 0,
            before: 2,
            after: 1
        })
    );
}

#[test]
fn empty_span_is_refused() {
    assert_eq!(
        ChangeList::new(vec![change(CID_NAMES, 0, &[], &[])]),
        Err(ChangeError::EmptySpan { at: 0 })
    );
}

#[test]
fn change_that_changes_nothing_is_refused() {
    assert_eq!(
        ChangeList::new(vec![change(CID_NAMES, 0, &[7, 7], &[7, 7])]),
        Err(ChangeError::NoChange { at: 0 })
    );
}

#[test]
fn last_bytes_of_the_table_are_accepted() {
    let last_word = change(CID_NAMES, CID_NAMES_SIZE - 2, &[0, 0], &[1, 1]);
    assert!(ChangeList::new(vec![last_word]).is_ok());
}

#[test]
fn span_one_byte_past_the_end_is_refused() {
    assert_eq!(
        ChangeList::new(vec![change(
            CID_NAMES,
            CID_NAMES_SIZE - 1,
            &[0, 0],
            &[1, 1]
        )]),
        Err(ChangeError::SpanOutsideTable {
            at: 0,
            table: CID_NAMES,
            size: CID_NAMES_SIZE
        })
    );
}

#[test]
fn offset_that_overflows_is_refused_without_panic() {
    assert_eq!(
        ChangeList::new(vec![change(CID_NAMES, usize::MAX, &[0], &[1])]),
        Err(ChangeError::SpanOutsideTable {
            at: 0,
            table: CID_NAMES,
            size: CID_NAMES_SIZE
        })
    );
}

#[test]
fn touching_spans_are_accepted() {
    assert!(ChangeList::new(vec![
        change(CID_NAMES, 0, &[0; 4], &[1; 4]),
        change(CID_NAMES, 4, &[0; 4], &[1; 4]),
    ])
    .is_ok());
}

#[test]
fn spans_sharing_a_byte_are_refused_in_either_order() {
    for (first, second) in [(0, 2), (2, 0)] {
        assert_eq!(
            ChangeList::new(vec![
                change(CID_NAMES, first, &[0; 4], &[1; 4]),
                change(CID_NAMES, second, &[0; 4], &[1; 4]),
            ]),
            Err(ChangeError::Overlap {
                table: CID_NAMES,
                first: 0,
                second: 1
            })
        );
    }
}

#[test]
fn overlap_names_both_positions_in_the_list_as_given() {
    let unrelated = change(CID_NUMBERS, 0, &[0; 2], &[1; 2]);
    assert_eq!(
        ChangeList::new(vec![
            change(CID_NAMES, 6, &[0; 4], &[1; 4]),
            unrelated,
            change(CID_NAMES, 4, &[0; 4], &[1; 4]),
        ]),
        Err(ChangeError::Overlap {
            table: CID_NAMES,
            first: 0,
            second: 2
        })
    );
}

#[test]
fn same_offsets_in_different_tables_do_not_overlap() {
    assert!(ChangeList::new(vec![
        change(CID_NAMES, 0, &[0; 4], &[1; 4]),
        change(CID_NUMBERS, 0, &[0; 4], &[1; 4]),
    ])
    .is_ok());
}

#[test]
fn stale_before_is_refused() -> TestResult {
    let base = blank_cid_names()?;
    let list = rename_as_an_editor_reports_it(&base)?;
    let mut changed_by_someone_else = base.clone();
    changed_by_someone_else[RENAMED_OFFSET + CID_NAME_BYTES - 1] ^= 0x5A;
    assert_eq!(
        list.patches(CID_NAMES, &changed_by_someone_else),
        Err(ChangeError::Stale {
            table: CID_NAMES,
            offset: RENAMED_OFFSET
        })
    );
    Ok(())
}

fn two_edits_to_the_first_two_names(base: &[u8]) -> Result<ChangeList, TestError> {
    let wanted = encode_cid_name("HELLO")?;
    Ok(ChangeList::new(vec![
        change(
            CID_NAMES,
            CID_NAME_BYTES,
            &base[CID_NAME_BYTES..2 * CID_NAME_BYTES],
            &wanted,
        ),
        change(CID_NAMES, 0, &base[..CID_NAME_BYTES], &wanted),
    ])?)
}

#[test]
fn several_changes_in_one_table_give_patches_in_offset_order() -> TestResult {
    let base = blank_cid_names()?;
    let patches = two_edits_to_the_first_two_names(&base)?.patches(CID_NAMES, &base)?;
    let offsets: Vec<usize> = patches.iter().map(|p| p.offset).collect();
    assert_eq!(offsets, vec![0, CID_NAME_BYTES]);
    Ok(())
}

#[test]
fn stale_second_change_is_caught_after_the_first_matched() -> TestResult {
    let base = blank_cid_names()?;
    let list = two_edits_to_the_first_two_names(&base)?;
    let mut second_name_changed_by_someone_else = base.clone();
    second_name_changed_by_someone_else[CID_NAME_BYTES] ^= 0x5A;
    assert_eq!(
        list.patches(CID_NAMES, &second_name_changed_by_someone_else),
        Err(ChangeError::Stale {
            table: CID_NAMES,
            offset: CID_NAME_BYTES
        })
    );
    Ok(())
}

#[test]
fn overlap_message_names_both_changes() {
    let overlap = ChangeError::Overlap {
        table: CID_NAMES,
        first: 0,
        second: 2,
    };
    assert_eq!(overlap.to_string(), "changes 0 and 2 overlap in table 0x25");
}

#[test]
fn stale_message_gives_the_position_and_no_table_bytes() {
    let stale = ChangeError::Stale {
        table: CID_NAMES,
        offset: RENAMED_OFFSET,
    };
    assert_eq!(
        stale.to_string(),
        "table 0x25 changed since the edit was made (offset 0x0170)"
    );
}

#[test]
fn base_must_be_the_whole_table() -> TestResult {
    let base = blank_cid_names()?;
    let list = rename_as_an_editor_reports_it(&base)?;
    let one_record_short = &base[..CID_NAMES_SIZE - CID_NAME_BYTES];
    assert_eq!(
        list.patches(CID_NAMES, one_record_short),
        Err(ChangeError::BaseSize {
            table: CID_NAMES,
            expected: CID_NAMES_SIZE,
            got: CID_NAMES_SIZE - CID_NAME_BYTES
        })
    );
    Ok(())
}

#[test]
fn table_outside_the_spec_gives_no_patches() -> TestResult {
    let base = blank_cid_names()?;
    let list = rename_as_an_editor_reports_it(&base)?;
    assert_eq!(list.patches(NOT_IN_SPEC, &base), Ok(Vec::new()));
    Ok(())
}

#[test]
fn table_the_list_does_not_edit_gives_no_patches_and_is_not_checked() -> TestResult {
    let base = blank_cid_names()?;
    let list = rename_as_an_editor_reports_it(&base)?;
    let image_of_the_wrong_size: &[u8] = &[];
    assert_eq!(
        list.patches(CID_NUMBERS, image_of_the_wrong_size),
        Ok(Vec::new())
    );
    Ok(())
}

#[test]
fn allow_list_still_refuses_a_plan_from_a_change_list() -> TestResult {
    let base = vec![0u8; NOT_ON_ALLOW_LIST_SIZE];
    let list = ChangeList::new(vec![change(NOT_ON_ALLOW_LIST, 2, &[0, 0], &[0x41, 0x42])])?;
    let patches = list.patches(NOT_ON_ALLOW_LIST, &base)?;
    assert!(matches!(
        build_plan(NOT_ON_ALLOW_LIST, &base, &patches, Granularity::Chunk),
        Err(Error::NotAllowed(NotAllowed::NotEditable(
            NOT_ON_ALLOW_LIST
        )))
    ));
    Ok(())
}

#[test]
fn half_table_rule_still_refuses_a_plan_from_a_change_list() -> TestResult {
    let base = vec![0u8; HALF_TABLE_SIZE];
    let list = ChangeList::new(vec![change(HALF_TABLE, 0, &[0, 0], &[0x08, 0x00])])?;
    let patches = list.patches(HALF_TABLE, &base)?;
    assert!(matches!(
        build_plan(HALF_TABLE, &base, &patches, Granularity::Chunk),
        Err(Error::NotAllowed(NotAllowed::HalfTable(HALF_TABLE)))
    ));
    Ok(())
}
