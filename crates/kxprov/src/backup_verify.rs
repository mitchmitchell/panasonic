//! `kxprov backup verify`: checks a backup file offline and lists its tables.
//!
//! It reads files and nothing else: no transport and no socket. It prints a table's id,
//! length and SHA-256, never a byte of what the table holds.

use kxtd1232::dbh_image::{self, DbhImageError};
use kxtd1232::tables::TABLES;
use kxtd1232::wire_image::{self, full_table, TableImageError, WireImageError, MAGIC};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

const META_EXTENSION: &str = "meta";

/// Which of the two backup formats a file is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A headerless wire image.
    Wire,
    /// A `.DBH` file.
    Dbh,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Wire => "wire",
            Self::Dbh => "dbh",
        }
    }
}

/// One table of a backup: never its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDigest {
    pub table: u8,
    pub bytes: usize,
    pub sha256: String,
}

/// What a backup file holds, by digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub kind: Kind,
    pub file_bytes: usize,
    pub file_sha256: String,
    /// Every table, in table order.
    pub tables: Vec<TableDigest>,
    /// Tables whose every byte is zero.
    pub all_zero: Vec<u8>,
}

/// Why a file is not a backup this command accepts.
#[derive(Debug)]
#[non_exhaustive]
pub enum VerifyError {
    Read {
        path: PathBuf,
        error: std::io::Error,
    },
    Wire(WireImageError),
    Dbh(DbhImageError),
    Table(TableImageError),
    /// The metadata beside the file could not be parsed.
    MetaUnreadable(String),
    /// The metadata beside the file describes a different whole-file hash.
    MetaFileHash,
    /// The metadata beside the file describes these tables differently.
    MetaTables(Vec<u8>),
    /// `--strict`, and these tables are all zeros.
    AllZero(Vec<u8>),
}

/// Table ids as `0x24 0x25`, for a message.
pub fn table_ids(tables: &[u8]) -> String {
    let named: Vec<String> = tables.iter().map(|id| format!("{id:#04x}")).collect();
    named.join(" ")
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, error } => {
                write!(f, "cannot read {}: {:?}", path.display(), error.kind())
            }
            Self::Wire(e) => write!(f, "{e}"),
            Self::Dbh(e) => write!(f, "{e}"),
            Self::Table(e) => write!(f, "{e}"),
            Self::MetaUnreadable(why) => write!(f, "the metadata beside the file: {why}"),
            Self::MetaFileHash => write!(
                f,
                "the metadata beside the file has a different whole-file sha256"
            ),
            Self::MetaTables(tables) => write!(
                f,
                "the metadata beside the file differs for tables {}",
                table_ids(tables)
            ),
            Self::AllZero(tables) => {
                write!(f, "tables that are all zeros: {}", table_ids(tables))
            }
        }
    }
}

impl std::error::Error for VerifyError {}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Checks the bytes of a backup file: a wire image if it starts with the wire image's
/// first bytes, a `.DBH` file otherwise.
///
/// # Errors
///
/// The format's own error for a file that is cut short, has a table missing, out of
/// order or of the wrong length, has bytes after the last table, or (`.DBH`) has a
/// second half that is not blank.
pub fn verify(file: &[u8]) -> Result<Verified, VerifyError> {
    let (kind, found): (Kind, BTreeMap<u8, Vec<u8>>) = if file.starts_with(MAGIC) {
        (
            Kind::Wire,
            wire_image::decode(file).map_err(VerifyError::Wire)?,
        )
    } else {
        (
            Kind::Dbh,
            dbh_image::tables(file).map_err(VerifyError::Dbh)?,
        )
    };
    let mut tables = Vec::with_capacity(TABLES.len());
    let mut all_zero = Vec::new();
    for spec in TABLES.iter() {
        let bytes =
            full_table(spec, found.get(&spec.id).map(Vec::as_slice)).map_err(VerifyError::Table)?;
        if bytes.iter().all(|&byte| byte == 0) {
            all_zero.push(spec.id);
        }
        tables.push(TableDigest {
            table: spec.id,
            bytes: bytes.len(),
            sha256: sha256(bytes),
        });
    }
    Ok(Verified {
        kind,
        file_bytes: file.len(),
        file_sha256: sha256(file),
        tables,
        all_zero,
    })
}

/// Reads and checks a backup file.
pub fn verify_file(path: &Path) -> Result<Verified, VerifyError> {
    let file = std::fs::read(path).map_err(|error| VerifyError::Read {
        path: path.to_path_buf(),
        error,
    })?;
    verify(&file)
}

/// The ids of the tables that differ between two backups, in table order.
pub fn differing_tables(one: &Verified, other: &Verified) -> Vec<u8> {
    one.tables
        .iter()
        .zip(&other.tables)
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a.table)
        .collect()
}

/// What the metadata beside a backup file said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaCheck {
    /// No metadata file beside the backup.
    Absent,
    /// The whole-file hash matches. The metadata lists no tables (it was written
    /// before backups carried a table list).
    FileHashOnly,
    /// The whole-file hash and every table match.
    Matches,
}

impl MetaCheck {
    pub fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::FileHashOnly => "file-hash-only",
            Self::Matches => "matches",
        }
    }
}

fn meta_table(entry: &serde_json::Value) -> Option<TableDigest> {
    Some(TableDigest {
        table: u8::try_from(entry.get("table")?.as_u64()?).ok()?,
        bytes: usize::try_from(entry.get("bytes")?.as_u64()?).ok()?,
        sha256: entry.get("sha256")?.as_str()?.to_string(),
    })
}

/// Compares a checked backup with the text of the metadata the daemon wrote for it.
///
/// # Errors
///
/// [`VerifyError::MetaUnreadable`] for text that is not that metadata,
/// [`VerifyError::MetaFileHash`] for a different whole-file hash, and
/// [`VerifyError::MetaTables`] naming each table whose length or hash differs, or which
/// only one of the two lists has.
pub fn check_meta(verified: &Verified, meta: &str) -> Result<MetaCheck, VerifyError> {
    let unreadable = |why: &str| VerifyError::MetaUnreadable(why.to_string());
    let meta: serde_json::Value =
        serde_json::from_str(meta).map_err(|_| unreadable("it is not JSON"))?;
    let file_sha256 = meta
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| unreadable("it has no sha256"))?;
    if file_sha256 != verified.file_sha256 {
        return Err(VerifyError::MetaFileHash);
    }
    let listed = match meta.get("tables") {
        None => return Ok(MetaCheck::FileHashOnly),
        Some(tables) => tables
            .as_array()
            .ok_or_else(|| unreadable("its tables are not a list"))?,
    };
    if listed.is_empty() {
        return Ok(MetaCheck::FileHashOnly);
    }
    let listed: Vec<TableDigest> = listed
        .iter()
        .map(meta_table)
        .collect::<Option<_>>()
        .ok_or_else(|| unreadable("a table entry lacks its id, length or sha256"))?;
    if listed == verified.tables {
        return Ok(MetaCheck::Matches);
    }
    let by_id = |tables: &[TableDigest]| -> BTreeMap<u8, TableDigest> {
        tables
            .iter()
            .map(|entry| (entry.table, entry.clone()))
            .collect()
    };
    let (in_file, in_meta) = (by_id(&verified.tables), by_id(&listed));
    let mut differing: Vec<u8> = in_file
        .keys()
        .chain(in_meta.keys())
        .filter(|id| in_file.get(id) != in_meta.get(id))
        .copied()
        .collect();
    differing.sort_unstable();
    differing.dedup();
    if differing.is_empty() {
        Err(unreadable(
            "its tables are not each listed once, in table order",
        ))
    } else {
        Err(VerifyError::MetaTables(differing))
    }
}

/// Compares a checked backup with the metadata file beside it, if there is one.
pub fn check_meta_beside(path: &Path, verified: &Verified) -> Result<MetaCheck, VerifyError> {
    let beside = path.with_extension(META_EXTENSION);
    match std::fs::read_to_string(&beside) {
        Ok(meta) => check_meta(verified, &meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(MetaCheck::Absent),
        Err(error) => Err(VerifyError::Read {
            path: beside,
            error,
        }),
    }
}

/// The lines `backup verify` prints for one file: a line per table, then the file.
pub fn manifest_lines(verified: &Verified) -> Vec<String> {
    let mut lines: Vec<String> = verified
        .tables
        .iter()
        .map(|entry| format!("{:#04x} {} {}", entry.table, entry.bytes, entry.sha256))
        .collect();
    lines.push(format!(
        "file {} {} {}",
        verified.kind.name(),
        verified.file_bytes,
        verified.file_sha256
    ));
    lines
}

/// The `--strict` rule: a table that is all zeros is an error.
pub fn refuse_all_zero(verified: &Verified) -> Result<(), VerifyError> {
    if verified.all_zero.is_empty() {
        Ok(())
    } else {
        Err(VerifyError::AllZero(verified.all_zero.clone()))
    }
}
