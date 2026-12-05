//! Where the tables sit in a `.DBH` file.
//!
//! A `.DBH` file is a header of [`HEADER_LEN`] bytes followed by every table in
//! [`file_order`]. A table is stored with the two bytes of each word swapped. A table
//! from [`HALF_TABLE_THRESHOLD`] up is followed by as many `0xFF` bytes again: the half
//! that never goes over the wire. Nothing here reads, writes or interprets the header:
//! [`crate::dbh_header`] makes the one this tool writes, from the layout here.

use crate::tables::{TableSpec, HALF_TABLE_THRESHOLD, NEVER_WRITTEN, TABLES};
use crate::wire_image::{full_table, TableImageError};
use std::collections::BTreeMap;
use std::fmt;

/// Bytes before the first table.
pub const HEADER_LEN: usize = 0x100;

const LAST_DIRECTORY_TABLE: u8 = 0x51;
const BLANK: u8 = 0xFF;

/// Why bytes are not the tables of a `.DBH` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DbhImageError {
    /// The file is not the one length a `.DBH` file has.
    WrongLength { got: usize, expected: usize },
    /// The half of a table that never goes over the wire holds something other than
    /// `0xFF`. `at` is the offset of the first such byte in the file.
    SecondHalfNotBlank { table: u8, at: usize },
}

impl fmt::Display for DbhImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength { got, expected } => {
                write!(f, "a .DBH file is {expected} bytes, this is {got}")
            }
            Self::SecondHalfNotBlank { table, at } => write!(
                f,
                "table {table:#04x} does not have the blank second half this tool writes: \
                 byte {at} of the file is not 0xFF"
            ),
        }
    }
}

impl std::error::Error for DbhImageError {}

/// Every table in the order a `.DBH` file holds them: the directory tables in
/// ascending order, then the three after them.
///
/// The never-written ids are left out of the directory tables as a second guard:
/// [`TABLES`] lists none of them today, so that filter removes nothing.
pub fn file_order() -> impl Iterator<Item = &'static TableSpec> {
    let in_directory =
        |spec: &&TableSpec| spec.id <= LAST_DIRECTORY_TABLE && !NEVER_WRITTEN.contains(&spec.id);
    let after_directory = |spec: &&TableSpec| spec.id > LAST_DIRECTORY_TABLE;
    TABLES
        .iter()
        .filter(in_directory)
        .chain(TABLES.iter().filter(after_directory))
}

const fn has_second_half(spec: &TableSpec) -> bool {
    spec.id >= HALF_TABLE_THRESHOLD
}

/// The bytes a table takes in a `.DBH` file: its wire bytes, and as many again for a
/// table that has a second half.
pub(crate) const fn bytes_in_file(spec: &TableSpec) -> usize {
    if has_second_half(spec) {
        2 * spec.wire_bytes()
    } else {
        spec.wire_bytes()
    }
}

/// The length of a `.DBH` file.
pub fn file_len() -> usize {
    HEADER_LEN + file_order().map(bytes_in_file).sum::<usize>()
}

/// Swaps the two bytes of each word. A last odd byte stays where it is. The same call
/// turns wire order into file order and back.
pub fn swap_word_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut words = bytes.chunks_exact(2);
    for word in words.by_ref() {
        out.extend(word.iter().rev());
    }
    out.extend_from_slice(words.remainder());
    out
}

/// Appends one table as a `.DBH` file holds it.
///
/// # Errors
///
/// [`TableImageError`] when `wire` is absent or not the table's full wire length.
/// Nothing is appended in that case.
pub fn append_table(
    out: &mut Vec<u8>,
    spec: &TableSpec,
    wire: Option<&[u8]>,
) -> Result<(), TableImageError> {
    let wire = full_table(spec, wire)?;
    out.extend(swap_word_bytes(wire));
    if has_second_half(spec) {
        out.extend(std::iter::repeat_n(BLANK, wire.len()));
    }
    Ok(())
}

/// The wire bytes of every table in a `.DBH` file. The header is skipped unread.
///
/// # Errors
///
/// - [`DbhImageError::WrongLength`]: the file is not [`file_len`] bytes, so a table is
///   cut short, missing or followed by something.
/// - [`DbhImageError::SecondHalfNotBlank`]: the half of a table that never goes over
///   the wire is not all `0xFF`.
pub fn tables(file: &[u8]) -> Result<BTreeMap<u8, Vec<u8>>, DbhImageError> {
    let wrong_length = DbhImageError::WrongLength {
        got: file.len(),
        expected: file_len(),
    };
    if file.len() != file_len() {
        return Err(wrong_length);
    }
    let mut rest = file.get(HEADER_LEN..).ok_or(wrong_length)?;
    let mut found = BTreeMap::new();
    for spec in file_order() {
        let at = file.len() - rest.len();
        let (stored, after) = rest
            .split_at_checked(spec.wire_bytes())
            .ok_or(wrong_length)?;
        rest = after;
        if has_second_half(spec) {
            let (second_half, after) = rest
                .split_at_checked(spec.wire_bytes())
                .ok_or(wrong_length)?;
            rest = after;
            if let Some(not_blank) = second_half.iter().position(|&byte| byte != BLANK) {
                return Err(DbhImageError::SecondHalfNotBlank {
                    table: spec.id,
                    at: at + spec.wire_bytes() + not_blank,
                });
            }
        }
        found.insert(spec.id, swap_word_bytes(stored));
    }
    Ok(found)
}
