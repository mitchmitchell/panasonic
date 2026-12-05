//! The header this tool writes at the start of a `.DBH` file, and a whole file under it.
//!
//! All [`HEADER_LEN`] bytes of the header follow from a label and from the table
//! layout in [`crate::dbh_image`]. No byte is copied from a unit, from a file another
//! tool wrote or from an earlier backup.
//!
//! | Bytes | What they hold |
//! |---|---|
//! | `0x00..0x1E` | The label: [`LABEL_LEN`] bytes of printable ASCII, padded with spaces. |
//! | `0x1E..0x20` | Two zero bytes. |
//! | `0x20..0x26` | The format stamp, then a zero byte. |
//! | `0x26..0xFE` | The directory: one entry for each directory table, in file order. |
//! | `0xFE..0x100` | The start of the next table's entry, cut off by the end of the header. |
//!
//! A directory entry is three bytes: the table's id, then a length with its low byte
//! first. The length is the bytes the table takes in the file, except for the two
//! caller-ID tables, whose entries give twice that. The entries do not end where the
//! header does: the entry of the first table after the directory tables is begun, and
//! the header ends after that table's id and the low byte of its length. No byte of the
//! header is padding.
//!
//! The header made here is that of a master cabinet's file, which is what the vendor's
//! tool takes a generated file for. In the vendor's files that Reverse Engineer
//! compared (PR 188), the byte at `0x1E` is zero in every master file and is not zero
//! in a slave cabinet's. It is taken, and not proven, to be a cabinet or model flag.
//! This module writes zero there and makes no other kind of file.
//!
//! A header made here says nothing about the unit the tables were read from, and
//! nothing here reads a header.

use crate::dbh_image::{append_table, bytes_in_file, file_len, file_order, HEADER_LEN};
use crate::tables::{TableSpec, CID_NAMES, CID_NUMBERS, TABLES};
use crate::wire_image::TableImageError;
use std::fmt;

/// The length of a label in the header.
pub const LABEL_LEN: usize = 30;

/// The label of a file that was saved with no note. It names no host, unit or date, so
/// the same tables always make the same file.
pub const DEFAULT_LABEL: &str = "KX-PROVISION BACKUP";

/// Which generator made a file. Any change that changes a byte of a header or of a
/// file made here raises it. It is recorded beside a file and never in it.
pub const GENERATOR_VERSION: u32 = 1;

const PADDING: u8 = b' ';
const FIRST_PRINTABLE: u8 = b' ';
const LAST_PRINTABLE: u8 = b'~';
const FORMAT_STAMP: &[u8; 5] = b"3.11K";

/// Whether a table's directory entry gives twice the bytes the table takes in the
/// file. Every file of the vendor's tool that Reverse Engineer checked has the two
/// caller-ID tables so (issue 155). Why is not known.
const fn is_twice_in_the_directory(table: u8) -> bool {
    matches!(table, CID_NUMBERS | CID_NAMES)
}

/// Why a note cannot be the label of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LabelError {
    /// The note is longer than [`LABEL_LEN`] bytes.
    TooLong { bytes: usize },
    /// The byte at offset `at` of the note is not printable ASCII.
    NotPrintable { at: usize },
}

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { bytes } => {
                write!(f, "a label is at most {LABEL_LEN} bytes, this is {bytes}")
            }
            Self::NotPrintable { at } => write!(
                f,
                "a label is printable ASCII only, and byte {at} of this one is not"
            ),
        }
    }
}

impl std::error::Error for LabelError {}

/// The label of a `.DBH` file: what a person wrote to tell one file from another.
///
/// A label is printable ASCII, `0x20` to `0x7E`, and at most [`LABEL_LEN`] bytes. It
/// is held padded with spaces to that length, as the header holds it. A note that
/// breaks either rule is refused whole: it is never cut short, and no byte of it is
/// dropped or replaced. The padding cannot be told from spaces at the end of a note,
/// so two notes that differ only in those are one label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label([u8; LABEL_LEN]);

impl Label {
    /// The label a note makes.
    ///
    /// # Errors
    ///
    /// - [`LabelError::TooLong`]: the note is longer than [`LABEL_LEN`] bytes. This is
    ///   looked at first, so a note that is too long is refused for its length
    ///   whatever it holds.
    /// - [`LabelError::NotPrintable`]: a byte of the note is outside `0x20..=0x7E`.
    ///   `at` is the offset of the first such byte. A character that is not ASCII is
    ///   refused at its first byte.
    pub fn new(note: &str) -> Result<Self, LabelError> {
        let note = note.as_bytes();
        if note.len() > LABEL_LEN {
            return Err(LabelError::TooLong { bytes: note.len() });
        }
        let printable = FIRST_PRINTABLE..=LAST_PRINTABLE;
        match note.iter().position(|byte| !printable.contains(byte)) {
            Some(at) => Err(LabelError::NotPrintable { at }),
            None => Ok(Self(padded(note))),
        }
    }

    /// The label of a file asked for with `note`, where no note need be given.
    ///
    /// A note that is absent, empty or all spaces is no note, and the label is
    /// [`DEFAULT_LABEL`]: a file does not get a blank label because a field was sent
    /// empty. Any other note makes the label [`Label::new`] makes of it, and
    /// [`Label::new`] is still the way to a blank label.
    ///
    /// # Errors
    ///
    /// As [`Label::new`]. A note that is too long is refused for its length even
    /// where it is all spaces.
    pub fn for_note(note: Option<&str>) -> Result<Self, LabelError> {
        let given = Self::new(note.unwrap_or_default())?;
        Ok(if given.is_blank() {
            Self::default()
        } else {
            given
        })
    }

    /// The label as the header holds it.
    pub const fn as_bytes(&self) -> &[u8; LABEL_LEN] {
        &self.0
    }

    /// The label as text, without the spaces that pad it. Spaces at the end of the
    /// note it was made from cannot be told from the padding and are gone with it.
    /// Spaces at the start are kept.
    ///
    /// Every byte of a label is printable ASCII ([`Label::new`] lets no other in), so
    /// each byte is one character of the text. A label that could hold any other byte
    /// could not be turned into text this way.
    pub fn text(&self) -> String {
        let padded: String = self.0.iter().copied().map(char::from).collect();
        padded.trim_end_matches(char::from(PADDING)).to_owned()
    }

    fn is_blank(&self) -> bool {
        self.0.iter().all(|byte| *byte == PADDING)
    }
}

impl Default for Label {
    /// [`DEFAULT_LABEL`].
    fn default() -> Self {
        Self(padded(DEFAULT_LABEL.as_bytes()))
    }
}

fn padded(note: &[u8]) -> [u8; LABEL_LEN] {
    let mut label = [PADDING; LABEL_LEN];
    for (place, byte) in label.iter_mut().zip(note) {
        *place = *byte;
    }
    label
}

const fn length_in_directory(spec: &TableSpec) -> usize {
    if is_twice_in_the_directory(spec.id) {
        2 * bytes_in_file(spec)
    } else {
        bytes_in_file(spec)
    }
}

/// A directory entry has two bytes for a length. The build stops here if the length of
/// any table would not fit them, so [`directory_entry`] never drops a byte of one.
const _: () = {
    let mut next = 0;
    while next < TABLES.len() {
        assert!(
            length_in_directory(&TABLES[next]) <= u16::MAX as usize,
            "a table's directory length does not fit the two bytes of its entry"
        );
        next += 1;
    }
};

fn directory_entry(spec: &TableSpec) -> [u8; 3] {
    let [low, high, ..] = length_in_directory(spec).to_le_bytes();
    [spec.id, low, high]
}

/// The header of a file with this label.
///
/// The label, the two zero bytes, the format stamp and its zero byte are followed by
/// the directory entry of every table in file order, and the header is the first
/// [`HEADER_LEN`] bytes of that. So it ends inside the entry of the first table after
/// the directory tables, and that is what its last two bytes are.
///
/// The entries of the tables are more than enough to reach the end of the header. If
/// they ever were not, the bytes after them would be zeros. The tests here and in
/// `tests/dbh_header.rs` hold that this does not happen.
pub fn header(label: &Label) -> [u8; HEADER_LEN] {
    let bytes = label
        .as_bytes()
        .iter()
        .copied()
        .chain([0, 0])
        .chain(FORMAT_STAMP.iter().copied())
        .chain([0])
        .chain(file_order().flat_map(directory_entry));
    let mut header = [0; HEADER_LEN];
    for (place, byte) in header.iter_mut().zip(bytes) {
        *place = byte;
    }
    header
}

/// A whole `.DBH` file: the [`header`] for `label`, then every table in file order as
/// [`append_table`] stores it. `table` returns the wire bytes read for an id.
///
/// The same label and the same tables always make the same bytes.
///
/// # Errors
///
/// The [`TableImageError`] of the first table, in file order, that `table` does not
/// return at its full wire length. No file is made in that case.
pub fn file<'a>(
    label: &Label,
    mut table: impl FnMut(u8) -> Option<&'a [u8]>,
) -> Result<Vec<u8>, TableImageError> {
    let mut file = Vec::with_capacity(file_len());
    file.extend_from_slice(&header(label));
    for spec in file_order() {
        append_table(&mut file, spec, table(spec.id))?;
    }
    Ok(file)
}

/// Tests of what only this module can see. They do not use `kxtd1232_sim`: it is a
/// dev-dependency that links this crate as it is built without its tests, so its types
/// are not the types here. Only `tests/` and `examples/` use it.
#[cfg(test)]
mod tests {
    use super::{directory_entry, FORMAT_STAMP, LABEL_LEN};
    use crate::dbh_image::{file_order, HEADER_LEN};

    #[test]
    fn the_entries_of_the_tables_reach_the_end_of_the_header() {
        let before_the_directory = LABEL_LEN + 2 + FORMAT_STAMP.len() + 1;
        let entries: usize = file_order().map(|spec| directory_entry(spec).len()).sum();
        assert!(
            before_the_directory + entries >= HEADER_LEN,
            "the header would end in zeros: {before_the_directory} bytes and {entries} bytes \
             of entries do not fill {HEADER_LEN}"
        );
    }
}
