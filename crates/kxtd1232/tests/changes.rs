//! Change-list tests: shape checks on untrusted input, the stale check, and proof that
//! the write guards still apply to a plan built from a change list.

#![allow(clippy::unwrap_used)] // tests: a panic is the failure report

use kxtd1232::error::{ChangeError, NotAllowed};
use kxtd1232::fields::encode_cid_name;
use kxtd1232::{build_plan, Change, ChangeList, Error, Granularity};

const CID_NUMBERS: u8 = 0x24; // 500 records of 6 bytes
const CID_NAMES: u8 = 0x25; // 500 records of 16 bytes
const CID_NAMES_SIZE: usize = 500 * 16;

fn cid_names() -> Vec<u8> {
    (0..500)
        .flat_map(|_| encode_cid_name("").unwrap())
        .collect()
}

fn change(table: u8, offset: usize, before: &[u8], after: &[u8]) -> Change {
    Change {
        table,
        offset,
        before: before.to_vec(),
        after: after.to_vec(),
    }
}

/// Record 23 of the caller-ID names renamed to HELLO, as an editor would report it.
fn rename_23(base: &[u8]) -> Change {
    let hello = encode_cid_name("HELLO").unwrap();
    change(CID_NAMES, 23 * 16, &base[23 * 16..24 * 16], &hello)
}

#[test]
fn valid_list_becomes_a_plan() {
    let base = cid_names();
    let list = ChangeList::new(vec![rename_23(&base)]).unwrap();
    assert_eq!(list.tables(), vec![CID_NAMES]);
    let patches = list.patches(CID_NAMES, &base).unwrap();
    let plan = build_plan(CID_NAMES, &base, &patches, Granularity::Chunk).unwrap();
    assert_eq!(plan.writes.len(), 1);
    let w = &plan.writes[0];
    assert_eq!((w.table, w.record, w.word), (CID_NAMES, 20, 0));
    assert_eq!(plan.changed_bytes(), 5);
}

#[test]
fn changes_are_sorted_and_tables_listed_once() {
    let list = ChangeList::new(vec![
        change(CID_NAMES, 32, &[0, 0], &[1, 1]),
        change(CID_NUMBERS, 6, &[0, 0], &[2, 2]),
        change(CID_NAMES, 0, &[0, 0], &[3, 3]),
    ])
    .unwrap();
    assert_eq!(list.tables(), vec![CID_NUMBERS, CID_NAMES]);
    let order: Vec<(u8, usize)> = list.changes().iter().map(|c| (c.table, c.offset)).collect();
    assert_eq!(
        order,
        vec![(CID_NUMBERS, 6), (CID_NAMES, 0), (CID_NAMES, 32)]
    );
}

#[test]
fn shape_errors_name_the_change() {
    let ok = change(CID_NAMES, 0, &[0, 0], &[1, 1]);
    assert_eq!(ChangeList::new(vec![]), Err(ChangeError::Empty));
    // 0x0B is one of the ids the vendor tool never touches; it is not in the spec.
    assert_eq!(
        ChangeList::new(vec![ok.clone(), change(0x0B, 0, &[0], &[1])]),
        Err(ChangeError::UnknownTable { at: 1, table: 0x0B })
    );
    assert_eq!(
        ChangeList::new(vec![change(CID_NAMES, 0, &[0, 0], &[1])]),
        Err(ChangeError::LengthMismatch {
            at: 0,
            before: 2,
            after: 1
        })
    );
    assert_eq!(
        ChangeList::new(vec![change(CID_NAMES, 0, &[], &[])]),
        Err(ChangeError::EmptySpan { at: 0 })
    );
    assert_eq!(
        ChangeList::new(vec![change(CID_NAMES, 0, &[7, 7], &[7, 7])]),
        Err(ChangeError::NoChange { at: 0 })
    );
}

#[test]
fn span_must_lie_inside_the_table() {
    let outside = ChangeError::SpanOutsideTable {
        at: 0,
        table: CID_NAMES,
        size: CID_NAMES_SIZE,
    };
    // The last two bytes are fine; one byte further is not.
    assert!(ChangeList::new(vec![change(
        CID_NAMES,
        CID_NAMES_SIZE - 2,
        &[0, 0],
        &[1, 1]
    )])
    .is_ok());
    assert_eq!(
        ChangeList::new(vec![change(
            CID_NAMES,
            CID_NAMES_SIZE - 1,
            &[0, 0],
            &[1, 1]
        )]),
        Err(outside.clone())
    );
    // An offset that overflows when the length is added must not panic.
    assert_eq!(
        ChangeList::new(vec![change(CID_NAMES, usize::MAX, &[0], &[1])]),
        Err(outside)
    );
}

#[test]
fn overlapping_changes_are_refused() {
    // Touching spans are two separate edits.
    assert!(ChangeList::new(vec![
        change(CID_NAMES, 0, &[0; 4], &[1; 4]),
        change(CID_NAMES, 4, &[0; 4], &[1; 4]),
    ])
    .is_ok());
    // Sharing a byte is not, in either order.
    for (first, second) in [(0, 2), (2, 0)] {
        assert_eq!(
            ChangeList::new(vec![
                change(CID_NAMES, first, &[0; 4], &[1; 4]),
                change(CID_NAMES, second, &[0; 4], &[1; 4]),
            ]),
            Err(ChangeError::Overlap {
                table: CID_NAMES,
                offset: 2
            })
        );
    }
    // The same offsets in different tables do not overlap.
    assert!(ChangeList::new(vec![
        change(CID_NAMES, 0, &[0; 4], &[1; 4]),
        change(CID_NUMBERS, 0, &[0; 4], &[1; 4]),
    ])
    .is_ok());
}

#[test]
fn stale_before_is_refused_without_leaking_bytes() {
    let base = cid_names();
    let list = ChangeList::new(vec![rename_23(&base)]).unwrap();
    // Someone else changed the last byte of record 23 after the editor read it.
    let mut now = base.clone();
    now[24 * 16 - 1] ^= 0x5A;
    let err = list.patches(CID_NAMES, &now).unwrap_err();
    assert_eq!(
        err,
        ChangeError::Stale {
            table: CID_NAMES,
            offset: 23 * 16
        }
    );
    assert_eq!(
        err.to_string(),
        "table 0x25 changed since the edit was made (offset 0x0170)"
    );
}

#[test]
fn base_must_be_the_whole_table() {
    let base = cid_names();
    let list = ChangeList::new(vec![rename_23(&base)]).unwrap();
    assert_eq!(
        list.patches(CID_NAMES, &base[..CID_NAMES_SIZE - 16]),
        Err(ChangeError::BaseSize {
            table: CID_NAMES,
            expected: CID_NAMES_SIZE,
            got: CID_NAMES_SIZE - 16
        })
    );
}

#[test]
fn table_without_changes_gives_no_patches() {
    let base = cid_names();
    let list = ChangeList::new(vec![rename_23(&base)]).unwrap();
    // Not consulted, so the image is not checked either.
    assert_eq!(list.patches(CID_NUMBERS, &[]), Ok(Vec::new()));
}

#[test]
fn write_guards_still_apply() {
    // 0x07 is in the spec but not on the write allow-list.
    let base = vec![0u8; 162];
    let list = ChangeList::new(vec![change(0x07, 2, &[0, 0], &[0x41, 0x42])]).unwrap();
    let patches = list.patches(0x07, &base).unwrap();
    assert!(matches!(
        build_plan(0x07, &base, &patches, Granularity::Chunk),
        Err(Error::NotAllowed(NotAllowed::NotEditable(0x07)))
    ));
    // 0x4D is at or above 0x40: refused by the half-table rule.
    let base = vec![0u8; 24 * 64];
    let list = ChangeList::new(vec![change(0x4D, 0, &[0, 0], &[0x08, 0x00])]).unwrap();
    let patches = list.patches(0x4D, &base).unwrap();
    assert!(matches!(
        build_plan(0x4D, &base, &patches, Granularity::Chunk),
        Err(Error::NotAllowed(NotAllowed::HalfTable(0x4D)))
    ));
}
