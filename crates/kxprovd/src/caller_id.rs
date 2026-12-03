//! The caller-ID tables and their digest.

use kxtd1232::tables::TABLES;
use kxtd1232::wire_image::{full_table, TableImageError};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// The two tables that hold caller-ID names and numbers.
pub(crate) const CALLER_ID_TABLES: [u8; 2] = [0x24, 0x25];

/// The digest of the caller-ID tables, from their wire bytes only.
///
/// # Errors
///
/// [`TableImageError`] when a caller-ID table is absent from `wire` or is not its full
/// wire length. Such a table is never left out of the digest.
pub fn caller_id_wire_digest(wire: &HashMap<u8, Vec<u8>>) -> Result<String, TableImageError> {
    let mut h = Sha256::new();
    for table in TABLES
        .iter()
        .filter(|table| CALLER_ID_TABLES.contains(&table.id))
    {
        h.update(full_table(table, wire.get(&table.id).map(Vec::as_slice))?);
    }
    Ok(hex::encode(h.finalize()))
}
