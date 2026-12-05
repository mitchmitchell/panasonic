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
//! A header made here says nothing about the unit the tables were read from, and
//! nothing here reads a header.

use crate::dbh_image::{append_table, bytes_in_file, file_len, file_order, HEADER_LEN};
use crate::tables::{TableSpec, CID_NAMES, CID_NUMBERS};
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

/// The tables whose directory entries give twice the bytes they take in the file. Every
/// file of the vendor's tool that Reverse Engineer checked has them so (issue 155). Why
/// is not known.
const TWICE_IN_THE_DIRECTORY: [u8; 2] = [CID_NUMBERS, CID_NAMES];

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

    /// The label as the header holds it.
    pub const fn as_bytes(&self) -> &[u8; LABEL_LEN] {
        &self.0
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

fn length_in_directory(spec: &TableSpec) -> usize {
    if TWICE_IN_THE_DIRECTORY.contains(&spec.id) {
        2 * bytes_in_file(spec)
    } else {
        bytes_in_file(spec)
    }
}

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
    table: impl Fn(u8) -> Option<&'a [u8]>,
) -> Result<Vec<u8>, TableImageError> {
    let mut file = Vec::with_capacity(file_len());
    file.extend_from_slice(&header(label));
    for spec in file_order() {
        append_table(&mut file, spec, table(spec.id))?;
    }
    Ok(file)
}
