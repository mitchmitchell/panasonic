//! A full read of the PBX kept as raw tables in wire order, with no `.DBH` header.
//!
//! The image is [`MAGIC`], then every table in [`TABLES`] order as its id (one byte), its
//! length (four bytes, little-endian) and its bytes exactly as read. Nothing in it is
//! made up: a table that is missing or has the wrong length is an error, never padding.

use crate::tables::{TableSpec, TABLES};
use std::collections::BTreeMap;
use std::fmt;

/// The first bytes of a wire image.
pub const MAGIC: &[u8; 8] = b"KXWIRE1\n";

const ID_BYTES: usize = 1;
const LENGTH_BYTES: usize = 4;

/// A table image that cannot go into a backup: absent, or not its full wire length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TableImageError {
    pub table: u8,
    pub expected: usize,
    /// `None` when the table is absent.
    pub got: Option<usize>,
}

impl fmt::Display for TableImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.got {
            Some(got) => write!(
                f,
                "table {:#04x} is {got} bytes, expected {}",
                self.table, self.expected
            ),
            None => write!(
                f,
                "table {:#04x} is missing, expected {} bytes",
                self.table, self.expected
            ),
        }
    }
}

impl std::error::Error for TableImageError {}

/// Why bytes are not a wire image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireImageError {
    /// The image does not start with [`MAGIC`].
    BadMagic,
    /// The image ends inside the table that starts at byte `at`.
    Truncated { at: usize },
    /// The table at byte `at` is not the next one in [`TABLES`] order.
    UnexpectedTable { at: usize, expected: u8, got: u8 },
    /// A table is absent or not its full wire length.
    Table(TableImageError),
    /// Bytes follow the last table.
    TrailingBytes { extra: usize },
}

impl fmt::Display for WireImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "not a wire image: wrong first bytes"),
            Self::Truncated { at } => write!(f, "wire image ends inside the table at byte {at}"),
            Self::UnexpectedTable { at, expected, got } => write!(
                f,
                "wire image has table {got:#04x} at byte {at}, expected {expected:#04x}"
            ),
            Self::Table(e) => write!(f, "{e}"),
            Self::TrailingBytes { extra } => {
                write!(f, "wire image has {extra} bytes after the last table")
            }
        }
    }
}

impl std::error::Error for WireImageError {}

impl From<TableImageError> for WireImageError {
    fn from(e: TableImageError) -> Self {
        Self::Table(e)
    }
}

/// The bytes of one table, if they are present at the table's full wire length.
///
/// # Errors
///
/// [`TableImageError`] with `got: None` when `image` is `None`, and with the length
/// found when it is not `spec.wire_bytes()`.
pub fn full_table<'a>(
    spec: &TableSpec,
    image: Option<&'a [u8]>,
) -> Result<&'a [u8], TableImageError> {
    let expected = spec.wire_bytes();
    match image {
        Some(bytes) if bytes.len() == expected => Ok(bytes),
        Some(bytes) => Err(TableImageError {
            table: spec.id,
            expected,
            got: Some(bytes.len()),
        }),
        None => Err(TableImageError {
            table: spec.id,
            expected,
            got: None,
        }),
    }
}

/// Encodes every table in [`TABLES`] order. `table` returns the bytes read for an id.
///
/// # Errors
///
/// The [`TableImageError`] of the first table, in [`TABLES`] order, that `table` does
/// not return at its full wire length. Nothing is encoded in that case.
pub fn encode<'a>(table: impl Fn(u8) -> Option<&'a [u8]>) -> Result<Vec<u8>, TableImageError> {
    let mut out = MAGIC.to_vec();
    for spec in TABLES.iter() {
        let bytes = full_table(spec, table(spec.id))?;
        let length = u32::try_from(bytes.len()).map_err(|_| TableImageError {
            table: spec.id,
            expected: spec.wire_bytes(),
            got: Some(bytes.len()),
        })?;
        out.push(spec.id);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// Decodes a wire image into its tables, checking order, lengths and that nothing follows.
///
/// # Errors
///
/// - [`WireImageError::BadMagic`]: the image does not start with [`MAGIC`].
/// - [`WireImageError::Truncated`]: the image ends inside a table's id, length or
///   bytes, or before the last table; `at` is where that table starts.
/// - [`WireImageError::UnexpectedTable`]: the id at `at` is not the next one in
///   [`TABLES`] order, so a table is missing, repeated or out of order.
/// - [`WireImageError::Table`]: a table's length field is not its full wire length.
/// - [`WireImageError::TrailingBytes`]: bytes follow the last table.
pub fn decode(image: &[u8]) -> Result<BTreeMap<u8, Vec<u8>>, WireImageError> {
    let mut rest = image
        .strip_prefix(MAGIC.as_slice())
        .ok_or(WireImageError::BadMagic)?;
    let mut tables = BTreeMap::new();
    for spec in TABLES.iter() {
        let at = image.len() - rest.len();
        let truncated = WireImageError::Truncated { at };
        let (id, after_id) = rest.split_first().ok_or(truncated)?;
        if *id != spec.id {
            return Err(WireImageError::UnexpectedTable {
                at,
                expected: spec.id,
                got: *id,
            });
        }
        let (length, after_length) = after_id
            .split_first_chunk::<LENGTH_BYTES>()
            .ok_or(truncated)?;
        let length = usize::try_from(u32::from_le_bytes(*length)).unwrap_or(usize::MAX);
        if length != spec.wire_bytes() {
            return Err(WireImageError::Table(TableImageError {
                table: spec.id,
                expected: spec.wire_bytes(),
                got: Some(length),
            }));
        }
        let (bytes, after_table) = after_length.split_at_checked(length).ok_or(truncated)?;
        tables.insert(spec.id, bytes.to_vec());
        rest = after_table;
    }
    if !rest.is_empty() {
        return Err(WireImageError::TrailingBytes { extra: rest.len() });
    }
    Ok(tables)
}

/// The size of a complete wire image.
pub fn encoded_len() -> usize {
    TABLES
        .iter()
        .map(|spec| ID_BYTES + LENGTH_BYTES + spec.wire_bytes())
        .sum::<usize>()
        + MAGIC.len()
}
