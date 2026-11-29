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

/// The metadata the daemon writes beside a backup, and the one it writes beside an
/// off-site copy. Each is looked for beside the file being checked.
const META_EXTENSIONS: [&str; 2] = ["meta", "meta.json"];

/// Which of the two backup formats a file is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A headerless wire image.
    Wire,
    /// A `.DBH` file.
    Dbh,
}

impl Kind {
    /// The word for this kind in the command's output. It is part of the output
    /// format, so it does not change.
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
    /// The file is neither kind of backup: it does not start as a wire image does, and
    /// it is `got` bytes where a `.DBH` file is `dbh`.
    NeitherKind {
        got: usize,
        dbh: usize,
    },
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
            Self::NeitherKind { got, dbh } => write!(
                f,
                "neither a wire image nor a .DBH file: it does not start as a wire image \
                 does, and a .DBH file is {dbh} bytes, this is {got}"
            ),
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

impl std::error::Error for VerifyError {
    /// The error underneath. The three format errors are shown as themselves, so what
    /// lies beneath this one is what lies beneath them.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { error, .. } => Some(error),
            Self::Wire(e) => e.source(),
            Self::Dbh(e) => e.source(),
            Self::Table(e) => e.source(),
            Self::NeitherKind { .. }
            | Self::MetaUnreadable(_)
            | Self::MetaFileHash
            | Self::MetaTables(_)
            | Self::AllZero(_) => None,
        }
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Why a file that does not start as a wire image does is not a `.DBH` file either.
/// Length is all there is to know a `.DBH` file by, so a wrong length means the file
/// may be neither kind.
fn not_a_dbh(error: DbhImageError) -> VerifyError {
    match error {
        DbhImageError::WrongLength { got, expected } => {
            VerifyError::NeitherKind { got, dbh: expected }
        }
        other => VerifyError::Dbh(other),
    }
}

/// Checks the bytes of a backup file: a wire image if it starts with the wire image's
/// first bytes, a `.DBH` file otherwise.
///
/// # Errors
///
/// - [`VerifyError::NeitherKind`]: the file does not start as a wire image does and is
///   not the length of a `.DBH` file. A `.DBH` file has nothing else to know it by, so
///   one that is cut short or has a table missing is reported this way too, and so is
///   a wire image cut off inside its first bytes.
/// - Otherwise the format's own error: a wire image that is cut short, has a table
///   missing, out of order or of the wrong length, or has bytes after the last table;
///   a `.DBH` file with a second half that is not blank.
pub fn verify(file: &[u8]) -> Result<Verified, VerifyError> {
    let (kind, found): (Kind, BTreeMap<u8, Vec<u8>>) = if file.starts_with(MAGIC) {
        (
            Kind::Wire,
            wire_image::decode(file).map_err(VerifyError::Wire)?,
        )
    } else {
        (Kind::Dbh, dbh_image::tables(file).map_err(not_a_dbh)?)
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

/// The ids of the tables that two lists describe differently, ascending: a different
/// length or hash, or a table only one of the lists has.
fn differing(one: &[TableDigest], other: &[TableDigest]) -> Vec<u8> {
    let by_id = |tables: &[TableDigest]| -> BTreeMap<u8, TableDigest> {
        tables
            .iter()
            .map(|entry| (entry.table, entry.clone()))
            .collect()
    };
    let (in_one, in_other) = (by_id(one), by_id(other));
    let mut differing: Vec<u8> = in_one
        .keys()
        .chain(in_other.keys())
        .filter(|id| in_one.get(id) != in_other.get(id))
        .copied()
        .collect();
    differing.sort_unstable();
    differing.dedup();
    differing
}

/// The ids of the tables that differ between two backups, in table order. A table that
/// only one of the two has counts as differing.
pub fn differing_tables(one: &Verified, other: &Verified) -> Vec<u8> {
    differing(&one.tables, &other.tables)
}

/// What the metadata beside a backup file said, from least confirmed to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
    /// The word for this outcome in the command's output. It is part of the output
    /// format, so it does not change.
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
    let meta: serde_json::Value = serde_json::from_str(meta).map_err(|e| {
        unreadable(&format!(
            "it is not JSON (line {}, column {})",
            e.line(),
            e.column()
        ))
    })?;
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
    let differing = differing(&verified.tables, &listed);
    if differing.is_empty() {
        Err(unreadable(
            "its tables are not each listed once, in table order",
        ))
    } else {
        Err(VerifyError::MetaTables(differing))
    }
}

/// Compares a checked backup with the metadata beside it: the daemon's `<name>.meta`,
/// and the `<name>.meta.json` that goes with an off-site copy and holds the whole-file
/// hash only. Every one that is there must agree, and the answer is the most that any
/// of them confirmed.
pub fn check_meta_beside(path: &Path, verified: &Verified) -> Result<MetaCheck, VerifyError> {
    let mut confirmed = MetaCheck::Absent;
    for extension in META_EXTENSIONS {
        let beside = path.with_extension(extension);
        let found = match std::fs::read_to_string(&beside) {
            Ok(meta) => check_meta(verified, &meta)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => MetaCheck::Absent,
            Err(error) => {
                return Err(VerifyError::Read {
                    path: beside,
                    error,
                })
            }
        };
        confirmed = confirmed.max(found);
    }
    Ok(confirmed)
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
