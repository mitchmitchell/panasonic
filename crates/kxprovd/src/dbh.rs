//! Synthetic TD1232 `.DBH` assembly from wire table images (clean-room).
//!
//! v2.4: bytes **0x1E–0xFF** are never embedded in the repo. They are copied at runtime
//! from the latest verified backup, or from the PBX/sim upload before the first backup.

use kxtd1232::dbh_image;
use kxtd1232::wire_image::TableImageError;
use thiserror::Error;

pub const DBH_SIZE: usize = 60_692;
pub const HEADER_TAIL_START: usize = 0x1E;
pub const HEADER_TAIL_LEN: usize = dbh_image::HEADER_LEN - HEADER_TAIL_START;

const LABEL: &[u8; HEADER_TAIL_START] = b"SYNTHETIC KX-TD1232 BACKUP    ";

#[derive(Debug, Error)]
pub enum DbhError {
    #[error("wrong size: got {0}, want {DBH_SIZE}")]
    Size(usize),
    #[error("layout: {0}")]
    Layout(String),
    #[error("header tail must be {HEADER_TAIL_LEN} bytes")]
    BadHeaderTail,
    #[error("{0}")]
    Table(#[from] TableImageError),
}

pub fn copy_header_tail_from_dbh(dbh: &[u8]) -> Result<[u8; HEADER_TAIL_LEN], DbhError> {
    if dbh.len() != DBH_SIZE {
        return Err(DbhError::Size(dbh.len()));
    }
    let mut tail = [0u8; HEADER_TAIL_LEN];
    tail.copy_from_slice(&dbh[HEADER_TAIL_START..dbh_image::HEADER_LEN]);
    Ok(tail)
}

fn write_header_prefix(out: &mut [u8; dbh_image::HEADER_LEN], tail: &[u8; HEADER_TAIL_LEN]) {
    out[..HEADER_TAIL_START].copy_from_slice(LABEL);
    out[HEADER_TAIL_START..].copy_from_slice(tail);
}

/// Build a full `.DBH` from wire images and a runtime header tail (0x1E–0xFF).
pub fn assemble_with_tail(
    wire_by_table: &std::collections::HashMap<u8, Vec<u8>>,
    header_tail: &[u8; HEADER_TAIL_LEN],
) -> Result<Vec<u8>, DbhError> {
    let mut header = [0u8; dbh_image::HEADER_LEN];
    write_header_prefix(&mut header, header_tail);

    let mut out = Vec::with_capacity(DBH_SIZE);
    out.extend_from_slice(&header);
    for spec in dbh_image::file_order() {
        let wire = wire_by_table.get(&spec.id).map(Vec::as_slice);
        dbh_image::append_table(&mut out, spec, wire)?;
    }

    if out.len() != DBH_SIZE {
        return Err(DbhError::Size(out.len()));
    }
    Ok(out)
}

pub fn parse_size(data: &[u8]) -> Result<(), DbhError> {
    if data.len() != DBH_SIZE {
        Err(DbhError::Size(data.len()))
    } else {
        Ok(())
    }
}

#[cfg(all(test, feature = "inprocess-sim"))]
mod tests {
    use super::*;
    use kxtd1232_sim::synthetic_db;

    #[test]
    fn synthetic_dbh_size_with_sim_upload_tail() {
        let db = synthetic_db();
        let sim = kxtd1232_sim::SimPbx::default();
        let tail = sim.dbh_header_tail();
        let mut fixed = [0u8; HEADER_TAIL_LEN];
        fixed.copy_from_slice(tail);
        let bh = assemble_with_tail(&db, &fixed).expect("assemble");
        parse_size(&bh).expect("60692");
    }
}

#[cfg(all(test, feature = "inprocess-sim"))]
mod wrong_length_tests {
    use super::{assemble_with_tail, DbhError, DBH_SIZE, HEADER_TAIL_LEN};
    use kxtd1232::dbh_image;
    use kxtd1232_sim::synthetic_db;

    const TAIL: [u8; HEADER_TAIL_LEN] = [0x5A; HEADER_TAIL_LEN];

    type TableLengthExpectedAndFound = (u8, usize, Option<usize>);

    fn table_error(
        db: &std::collections::HashMap<u8, Vec<u8>>,
    ) -> Option<TableLengthExpectedAndFound> {
        match assemble_with_tail(db, &TAIL) {
            Err(DbhError::Table(e)) => Some((e.table, e.expected, e.got)),
            Ok(_) | Err(_) => None,
        }
    }

    fn one_from_each_group() -> [u8; 2] {
        let directory = dbh_image::file_order().next().map_or(0, |spec| spec.id);
        let after_it = dbh_image::file_order().last().map_or(0, |spec| spec.id);
        [directory, after_it]
    }

    #[test]
    fn the_two_tables_are_the_first_and_the_last_in_the_file() {
        assert_eq!(one_from_each_group(), [0x01, 0xC3]);
        assert_eq!(dbh_image::file_len(), DBH_SIZE);
    }

    #[test]
    fn a_table_one_byte_short_fails_assembly_and_is_named() {
        for id in one_from_each_group() {
            let mut db = synthetic_db();
            let expected = db.get(&id).map_or(0, Vec::len);
            db.entry(id).and_modify(|bytes| {
                bytes.pop();
            });
            assert_eq!(table_error(&db), Some((id, expected, Some(expected - 1))));
        }
    }

    #[test]
    fn a_missing_table_fails_assembly_and_is_named() {
        for id in one_from_each_group() {
            let mut db = synthetic_db();
            let expected = db.remove(&id).map_or(0, |bytes| bytes.len());
            assert_eq!(table_error(&db), Some((id, expected, None)));
        }
    }

    const PATTERNED_FILE_SHA256: &str =
        "bfe1144e3952171c00e2a81ccf968624713d16c771052b210f626a2c0eea6501";
    const PATTERNED_FILE_REASON: &str = "the hash was taken before the layout moved to \
        kxtd1232::dbh_image, so a change to the order, the byte swap or the blank half shows";

    #[test]
    fn the_file_assembled_from_a_patterned_database_has_not_changed() -> Result<(), DbhError> {
        use sha2::{Digest, Sha256};
        let mut db = synthetic_db();
        for (id, bytes) in db.iter_mut() {
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = id.wrapping_mul(31).wrapping_add(i as u8);
            }
        }
        let file = assemble_with_tail(&db, &TAIL)?;
        assert_eq!(
            hex::encode(Sha256::digest(&file)),
            PATTERNED_FILE_SHA256,
            "{PATTERNED_FILE_REASON}"
        );
        Ok(())
    }

    #[test]
    fn every_table_at_full_length_still_assembles() {
        assert!(assemble_with_tail(&synthetic_db(), &TAIL).is_ok());
    }
}
