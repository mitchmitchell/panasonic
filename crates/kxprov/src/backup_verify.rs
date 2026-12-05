//! `kxprov backup verify`: checks a backup file offline and lists its tables.
//!
//! It reads files and nothing else: no transport and no socket. It prints a table's id,
//! length and SHA-256, never a byte of what the table holds.

use kxprov_api::bounded_read::{read_regular_file, ReadRefused};
use kxtd1232::dbh_image::{self, DbhImageError};
use kxtd1232::tables::TABLES;
use kxtd1232::wire_image::{self, full_table, TableImageError, WireImageError, MAGIC};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// The metadata the daemon writes beside a backup, and the one it writes beside an
/// off-site copy. Each is looked for beside the file being checked.
const META_EXTENSIONS: [&str; 2] = ["meta", "meta.json"];

/// The key the daemon's metadata gives a backup's id under, and the one the off-site
/// copier's does.
const ID_KEYS: [&str; 2] = ["id", "backup_id"];

/// The most of a metadata file that is read. The daemon's metadata, with all 75 tables
/// listed, is a few kilobytes.
const META_LIMIT: usize = 1 << 20;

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

/// A SHA-256, held as its 32 bytes and shown as 64 lower-case hex digits. Two are equal
/// when their bytes are, whatever case either was written in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sha256Sum([u8; 32]);

impl Sha256Sum {
    /// The SHA-256 of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Reads exactly 64 hex digits, in either case.
    ///
    /// # Errors
    ///
    /// Why `digits` is not that: its length, or the first character that is not a hex
    /// digit and where it is.
    pub fn from_hex(digits: &str) -> Result<Self, hex::FromHexError> {
        let mut sum = [0u8; 32];
        hex::decode_to_slice(digits, &mut sum)?;
        Ok(Self(sum))
    }

    /// The 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Sha256Sum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl fmt::Debug for Sha256Sum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// One table of a backup: never its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDigest {
    pub table: u8,
    pub bytes: usize,
    pub sha256: Sha256Sum,
}

/// What a backup file holds, by digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub kind: Kind,
    pub file_bytes: usize,
    pub file_sha256: Sha256Sum,
    /// The SHA-256 of the canonical wire image of the tables. A `.wire` file and a
    /// `.DBH` file of the same tables have the same one, and the daemon cuts a backup's
    /// id from it.
    pub tables_sha256: Sha256Sum,
    /// Every table, in table order.
    pub tables: Vec<TableDigest>,
    /// Tables whose every byte is zero.
    pub all_zero: Vec<u8>,
}

impl Verified {
    /// The id the daemon gives a backup of these tables: the first
    /// [`kxprov_api::BACKUP_ID_HEX_DIGITS`] hex digits of [`Verified::tables_sha256`].
    pub fn id(&self) -> String {
        self.tables_sha256
            .to_string()
            .chars()
            .take(kxprov_api::BACKUP_ID_HEX_DIGITS)
            .collect()
    }

    /// Whether a file named `id` can be this backup: the id starts the digest of its
    /// tables, as the daemon names a backup, or the file's own SHA-256, as a daemon
    /// named one before ids were cut from the tables. Either way the name holds the
    /// file to what it contains.
    fn can_be_named(&self, id: &str) -> bool {
        self.tables_sha256.to_string().starts_with(id)
            || self.file_sha256.to_string().starts_with(id)
    }
}

/// Why a file is not a backup this command accepts.
#[derive(Debug)]
#[non_exhaustive]
pub enum VerifyError {
    Read {
        path: PathBuf,
        error: std::io::Error,
    },
    /// The path is a directory, a FIFO, a device or anything else that is not a regular
    /// file. It is refused before it is opened: reading one may never end.
    NotAFile {
        path: PathBuf,
    },
    /// The file is longer than `limit` bytes, which is the most that is read of it.
    TooLong {
        path: PathBuf,
        limit: usize,
    },
    /// The path is a link, and what it links to is not there.
    TargetGone {
        path: PathBuf,
    },
    /// A metadata file is not text: its bytes stop being UTF-8 at `valid_up_to`.
    NotText {
        path: PathBuf,
        valid_up_to: usize,
    },
    Wire(WireImageError),
    Dbh(DbhImageError),
    /// The file is neither kind of backup: it does not start as a wire image does, and
    /// it is `got` bytes where a `.DBH` file is `dbh`.
    NeitherKind {
        got: usize,
        dbh: usize,
    },
    /// The file is named as the backup `id`, and neither the digest of its tables nor
    /// its own SHA-256 starts with that: it is not the image that was saved under that
    /// name.
    NotItsName {
        id: String,
    },
    Table(TableImageError),
    /// The metadata file at `path` does not agree with the backup beside it.
    Meta {
        path: PathBuf,
        why: MetaMismatch,
    },
    /// `--require-meta`, and the metadata beside the file confirmed no more than this.
    MetaNotConfirmed(MetaCheck),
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
            Self::NotAFile { path } => {
                write!(
                    f,
                    "cannot read {}: it is not a regular file",
                    path.display()
                )
            }
            Self::TooLong { path, limit } => write!(
                f,
                "cannot read {}: it is longer than {limit} bytes",
                path.display()
            ),
            Self::TargetGone { path } => write!(
                f,
                "cannot read {}: it is a link, and what it links to is not there",
                path.display()
            ),
            Self::NotText { path, valid_up_to } => write!(
                f,
                "cannot read {}: it is not text (not UTF-8 from byte {valid_up_to})",
                path.display()
            ),
            Self::Wire(e) => write!(f, "{e}"),
            Self::Dbh(e) => write!(f, "{e}"),
            Self::NeitherKind { got, dbh } => write!(
                f,
                "neither a wire image nor a .DBH file: it does not start as a wire image \
                 does, and a .DBH file is {dbh} bytes, this is {got}"
            ),
            Self::NotItsName { id } => write!(
                f,
                "the file is named as backup {id}, and that starts neither the digest of \
                 its tables nor its sha256: it has been changed or renamed"
            ),
            Self::Table(e) => write!(f, "{e}"),
            Self::Meta { path, why } => write!(f, "the metadata in {}: {why}", path.display()),
            Self::MetaNotConfirmed(found) => write!(
                f,
                "the metadata beside the file does not confirm every table: meta {}",
                found.name()
            ),
            Self::AllZero(tables) => {
                write!(f, "tables that are all zeros: {}", table_ids(tables))
            }
        }
    }
}

/// Why a metadata file does not agree with the backup beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MetaMismatch {
    /// It could not be read as the daemon's metadata. The text says why.
    Unreadable(String),
    /// It describes a different whole-file hash.
    FileHash,
    /// It records a different digest of the tables.
    TablesHash,
    /// The id it gives is not the start of the digest that id is cut from: the digest
    /// of the tables where the metadata records one, and the whole-file hash where it
    /// does not.
    IdNotCutFrom(IdCutFrom),
    /// It describes these tables differently.
    Tables(Vec<u8>),
    /// It gives the backup an id that is not the name of the file it sits beside.
    Id,
    /// It states a header that a file of this kind cannot carry: a `.DBH` file always
    /// has one, a wire image never does.
    Header { stated: HeaderKind, kind: Kind },
    /// It states one header and the other metadata file beside the backup states
    /// another.
    HeadersDiffer {
        stated: HeaderKind,
        other: HeaderKind,
    },
}

impl fmt::Display for MetaMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(why) => write!(f, "{why}"),
            Self::FileHash => write!(f, "it has a different whole-file sha256"),
            Self::TablesHash => write!(f, "it has a different tables_sha256"),
            Self::IdNotCutFrom(digest) => write!(
                f,
                "the id it gives is not the start of its {}, which that id is cut from",
                digest.name()
            ),
            Self::Tables(tables) => write!(f, "it differs for tables {}", table_ids(tables)),
            Self::Id => write!(
                f,
                "it is for another backup: the id it gives is not this file's name"
            ),
            Self::Header { stated, kind } => write!(
                f,
                "it states header {}, which does not go with a {} file",
                stated.name(),
                kind.name()
            ),
            Self::HeadersDiffer { stated, other } => write!(
                f,
                "it states header {}, and the other metadata beside the file states {}",
                stated.name(),
                other.name()
            ),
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
            Self::NotAFile { .. }
            | Self::TooLong { .. }
            | Self::TargetGone { .. }
            | Self::NotText { .. }
            | Self::NeitherKind { .. }
            | Self::NotItsName { .. }
            | Self::Meta { .. }
            | Self::MetaNotConfirmed(_)
            | Self::AllZero(_) => None,
        }
    }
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
    let canonical =
        wire_image::encode(|id| found.get(&id).map(Vec::as_slice)).map_err(VerifyError::Table)?;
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
            sha256: Sha256Sum::of(bytes),
        });
    }
    Ok(Verified {
        kind,
        file_bytes: file.len(),
        file_sha256: Sha256Sum::of(file),
        tables_sha256: Sha256Sum::of(&canonical),
        tables,
        all_zero,
    })
}

/// The name of a backup file without its extension, which is what the daemon's
/// metadata calls the backup's id.
fn name_of(path: &Path) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The length of the longer kind of backup. No backup is longer.
fn longest_backup() -> usize {
    dbh_image::file_len().max(wire_image::encoded_len())
}

/// Reads a regular file that is at most `limit` bytes long, through
/// [`kxprov_api::bounded_read`].
///
/// # Errors
///
/// - [`VerifyError::Read`]: the file is not there or cannot be read.
/// - [`VerifyError::TargetGone`]: the path is a link to something that is not there.
/// - [`VerifyError::NotAFile`]: the path is not a regular file.
/// - [`VerifyError::TooLong`]: the file is longer than `limit` bytes.
fn read_at_most(path: &Path, limit: usize) -> Result<Vec<u8>, VerifyError> {
    let owned = || path.to_path_buf();
    read_regular_file(path, limit).map_err(|refused| match refused {
        ReadRefused::TargetGone => VerifyError::TargetGone { path: owned() },
        ReadRefused::NotAFile => VerifyError::NotAFile { path: owned() },
        ReadRefused::TooLong { limit } => VerifyError::TooLong {
            path: owned(),
            limit,
        },
        ReadRefused::Unreadable(error) => VerifyError::Read {
            path: owned(),
            error,
        },
        not_yet_known => VerifyError::Read {
            path: owned(),
            error: std::io::Error::other(not_yet_known.to_string()),
        },
    })
}

/// Reads the text of a metadata file, or `None` if nothing at all is at `path`. A
/// link whose target is gone is something at the path, so it is not `None`.
///
/// # Errors
///
/// A metadata file that is there and cannot be read as text is an error, never an
/// absent one: as [`read_at_most`], and [`VerifyError::NotText`] for bytes that are
/// not UTF-8.
fn read_meta(path: &Path) -> Result<Option<String>, VerifyError> {
    let nothing_there = matches!(
        std::fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    );
    if nothing_there {
        return Ok(None);
    }
    let bytes = read_at_most(path, META_LIMIT)?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|error| VerifyError::NotText {
            path: path.to_path_buf(),
            valid_up_to: error.utf8_error().valid_up_to(),
        })
}

/// Reads and checks a backup file.
///
/// # Errors
///
/// As [`verify`], and:
///
/// - [`VerifyError::Read`]: the file is not there or cannot be read.
/// - [`VerifyError::NotAFile`]: the path is not a regular file.
/// - [`VerifyError::TooLong`]: the file is longer than any backup.
/// - [`VerifyError::NotItsName`]: the file is named as a backup id, and that id starts
///   neither the digest of its tables nor its own SHA-256. A file with any other name
///   is not checked this way.
pub fn verify_file(path: &Path) -> Result<Verified, VerifyError> {
    let file = read_at_most(path, longest_backup())?;
    let verified = verify(&file)?;
    let named = name_of(path);
    if kxprov_api::is_backup_id(&named) && !verified.can_be_named(&named) {
        return Err(VerifyError::NotItsName { id: named });
    }
    Ok(verified)
}

/// Every entry of a list under its table id, in the order listed.
fn by_id(tables: &[TableDigest]) -> BTreeMap<u8, Vec<&TableDigest>> {
    let mut found: BTreeMap<u8, Vec<&TableDigest>> = BTreeMap::new();
    for entry in tables {
        found.entry(entry.table).or_default().push(entry);
    }
    found
}

/// The ids of the tables that two lists describe differently, ascending. A table is
/// the same in both only if each list has it exactly once and the two entries are
/// equal. So a different length or hash, a table only one list has, and a table either
/// list has twice all count as differing.
fn differing(one: &[TableDigest], other: &[TableDigest]) -> Vec<u8> {
    let (in_one, in_other) = (by_id(one), by_id(other));
    let same = |id: &u8| {
        matches!(
            (
                in_one.get(id).map(Vec::as_slice),
                in_other.get(id).map(Vec::as_slice)
            ),
            (Some([a]), Some([b])) if a == b
        )
    };
    let ids: BTreeSet<u8> = in_one.keys().chain(in_other.keys()).copied().collect();
    ids.into_iter().filter(|id| !same(id)).collect()
}

/// The ids of the tables that differ between two backups, in table order. A table that
/// only one of the two has, or that either has twice, counts as differing.
pub fn differing_tables(one: &Verified, other: &Verified) -> Vec<u8> {
    differing(&one.tables, &other.tables)
}

/// The digest a backup's id is the start of, by what its metadata records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdCutFrom {
    /// The digest of the tables: the metadata records `tables_sha256`.
    Tables,
    /// The whole-file hash: the metadata was written before the digest of the tables
    /// was recorded.
    File,
}

impl IdCutFrom {
    /// The metadata's own name for the digest.
    pub fn name(self) -> &'static str {
        match self {
            Self::Tables => "tables_sha256",
            Self::File => "sha256",
        }
    }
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

/// The `.DBH` header a backup's metadata says it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderKind {
    /// A `.DBH` file with the simulator's placeholder header.
    Simulator,
    /// A `.DBH` file with the real unit's own header.
    Unit,
    /// A wire image: no header.
    None,
    /// A `.DBH` file whose header the daemon generated. Every backup it saves now is
    /// one, on the simulator and on the serial line alike.
    Generated,
}

impl HeaderKind {
    const ALL: [Self; 4] = [Self::Simulator, Self::Unit, Self::None, Self::Generated];

    /// The word the daemon writes for this in a backup's metadata, which is also the
    /// word in the command's output. It is part of both formats, so it does not change.
    pub fn name(self) -> &'static str {
        match self {
            Self::Simulator => "simulator",
            Self::Unit => "unit",
            Self::None => "none",
            Self::Generated => "generated",
        }
    }

    fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// Whether a file of `kind` can carry it: a `.DBH` file always has a header, a wire
    /// image never does.
    pub fn goes_with(self, kind: Kind) -> bool {
        matches!(
            (self, kind),
            (Self::None, Kind::Wire) | (Self::Simulator | Self::Unit | Self::Generated, Kind::Dbh)
        )
    }
}

/// What metadata confirmed about the backup beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaFound {
    pub check: MetaCheck,
    /// The header the metadata says the backup carries, if it says. It has been
    /// checked against the kind of file.
    pub header: Option<HeaderKind>,
}

impl MetaFound {
    const NOTHING: Self = Self {
        check: MetaCheck::Absent,
        header: None,
    };

    /// The most that this and `other` confirmed between them. If each states a header,
    /// the two have to be the same.
    fn with(self, other: Self) -> Result<Self, MetaMismatch> {
        match (self.header, other.header) {
            (Some(first), Some(stated)) if first != stated => Err(MetaMismatch::HeadersDiffer {
                stated,
                other: first,
            }),
            _ => Ok(Self {
                check: self.check.max(other.check),
                header: self.header.or(other.header),
            }),
        }
    }
}

/// One entry of the metadata's table list.
///
/// # Errors
///
/// [`MetaMismatch::Unreadable`] for an entry without its id, length or SHA-256, and,
/// naming the table, for a SHA-256 that is not 64 hex digits.
fn meta_table(entry: &serde_json::Value) -> Result<TableDigest, MetaMismatch> {
    let lacks =
        || MetaMismatch::Unreadable("a table entry lacks its id, length or sha256".to_string());
    let number = |key: &str| entry.get(key).and_then(serde_json::Value::as_u64);
    let table = number("table")
        .and_then(|id| u8::try_from(id).ok())
        .ok_or_else(lacks)?;
    let bytes = number("bytes")
        .and_then(|length| usize::try_from(length).ok())
        .ok_or_else(lacks)?;
    let digits = entry
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(lacks)?;
    let sha256 = Sha256Sum::from_hex(digits).map_err(|why| {
        MetaMismatch::Unreadable(format!(
            "the sha256 of table {table:#04x} is not 64 hex digits: {why}"
        ))
    })?;
    Ok(TableDigest {
        table,
        bytes,
        sha256,
    })
}

/// The header the metadata states, if it states one, checked against the kind of file.
fn stated_header(meta: &serde_json::Value, kind: Kind) -> Result<Option<HeaderKind>, MetaMismatch> {
    let Some(stated) = meta.get("header") else {
        return Ok(None);
    };
    let stated = stated.as_str().and_then(HeaderKind::named).ok_or_else(|| {
        MetaMismatch::Unreadable(
            "its header is not one of simulator, unit, none, generated".to_string(),
        )
    })?;
    if stated.goes_with(kind) {
        Ok(Some(stated))
    } else {
        Err(MetaMismatch::Header { stated, kind })
    }
}

/// An id the metadata gives the backup, under either key, has to be `named`.
fn stated_id_is(meta: &serde_json::Value, named: &str) -> Result<(), MetaMismatch> {
    for key in ID_KEYS {
        let Some(stated) = meta.get(key) else {
            continue;
        };
        let stated = stated
            .as_str()
            .ok_or_else(|| MetaMismatch::Unreadable("its id is not text".to_string()))?;
        if stated != named {
            return Err(MetaMismatch::Id);
        }
    }
    Ok(())
}

/// Which digest the metadata says the backup's id is cut from. Metadata that records
/// `tables_sha256` says the digest of the tables, and what it records has to be that
/// digest. Metadata that records none was written before ids were cut from the tables,
/// and says the whole-file hash. `null` records none, as the daemon reads it.
fn stated_cut_from(
    meta: &serde_json::Value,
    verified: &Verified,
) -> Result<IdCutFrom, MetaMismatch> {
    let unreadable = |why: String| MetaMismatch::Unreadable(why);
    let stated = match meta.get("tables_sha256") {
        None | Some(serde_json::Value::Null) => return Ok(IdCutFrom::File),
        Some(stated) => stated,
    };
    let stated = stated
        .as_str()
        .ok_or_else(|| unreadable("its tables_sha256 is not text".to_string()))?;
    let stated = Sha256Sum::from_hex(stated)
        .map_err(|why| unreadable(format!("its tables_sha256 is not 64 hex digits: {why}")))?;
    if stated == verified.tables_sha256 {
        Ok(IdCutFrom::Tables)
    } else {
        Err(MetaMismatch::TablesHash)
    }
}

/// A backup id the metadata gives, under either key, has to be the start of the digest
/// it is cut from. The two digests are never mixed: metadata that records the digest
/// of the tables is not let off because its id starts the whole-file hash, nor the
/// reverse. An id that does not have the form of a backup id is not one the daemon
/// gave, and is held only to the file's name.
fn stated_id_starts(
    meta: &serde_json::Value,
    verified: &Verified,
    cut_from: IdCutFrom,
) -> Result<(), MetaMismatch> {
    let digest = match cut_from {
        IdCutFrom::Tables => verified.tables_sha256,
        IdCutFrom::File => verified.file_sha256,
    }
    .to_string();
    let ids = ID_KEYS
        .iter()
        .filter_map(|key| meta.get(key).and_then(serde_json::Value::as_str))
        .filter(|stated| kxprov_api::is_backup_id(stated));
    for stated in ids {
        if !digest.starts_with(stated) {
            return Err(MetaMismatch::IdNotCutFrom(cut_from));
        }
    }
    Ok(())
}

/// Compares a checked backup with the text of the metadata the daemon wrote for it.
/// `named` is the backup file's name without its extension.
///
/// # Errors
///
/// - [`MetaMismatch::Unreadable`]: the text is not that metadata.
/// - [`MetaMismatch::FileHash`]: a different whole-file hash.
/// - [`MetaMismatch::Id`]: an id that is not `named`.
/// - [`MetaMismatch::TablesHash`]: a different digest of the tables.
/// - [`MetaMismatch::IdNotCutFrom`]: a backup id that is not the start of the digest
///   the metadata says it is cut from.
/// - [`MetaMismatch::Header`]: a stated header that a file of this kind cannot carry.
/// - [`MetaMismatch::Tables`]: names each table whose length or hash differs, which
///   only one of the two lists has, or which the metadata lists twice.
pub fn check_meta(verified: &Verified, named: &str, meta: &str) -> Result<MetaFound, MetaMismatch> {
    let unreadable = |why: &str| MetaMismatch::Unreadable(why.to_string());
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
    let file_sha256 = Sha256Sum::from_hex(file_sha256)
        .map_err(|why| unreadable(&format!("its sha256 is not 64 hex digits: {why}")))?;
    if file_sha256 != verified.file_sha256 {
        return Err(MetaMismatch::FileHash);
    }
    stated_id_is(&meta, named)?;
    let cut_from = stated_cut_from(&meta, verified)?;
    stated_id_starts(&meta, verified, cut_from)?;
    let header = stated_header(&meta, verified.kind)?;
    let found = |check: MetaCheck| MetaFound { check, header };
    let listed = match meta.get("tables") {
        None => return Ok(found(MetaCheck::FileHashOnly)),
        Some(tables) => tables
            .as_array()
            .ok_or_else(|| unreadable("its tables are not a list"))?,
    };
    if listed.is_empty() {
        return Ok(found(MetaCheck::FileHashOnly));
    }
    let listed: Vec<TableDigest> = listed.iter().map(meta_table).collect::<Result<_, _>>()?;
    if listed == verified.tables {
        return Ok(found(MetaCheck::Matches));
    }
    let differing = differing(&verified.tables, &listed);
    if differing.is_empty() {
        Err(unreadable("its tables are not in table order"))
    } else {
        Err(MetaMismatch::Tables(differing))
    }
}

/// Compares a checked backup with the metadata beside it: the daemon's `<name>.meta`,
/// and the `<name>.meta.json` that goes with an off-site copy and holds the whole-file
/// hash only. Every one that is there must agree, and the answer is the most that they
/// confirmed between them.
///
/// # Errors
///
/// [`VerifyError::Meta`] names the metadata file that does not agree, with the backup
/// or with the other metadata file, and says why. A metadata file that is there and
/// cannot be read is an error too ([`VerifyError::Read`], [`VerifyError::NotAFile`],
/// [`VerifyError::TooLong`], [`VerifyError::NotText`]): it is never taken for an absent
/// one.
pub fn check_meta_beside(path: &Path, verified: &Verified) -> Result<MetaFound, VerifyError> {
    let mut confirmed = MetaFound::NOTHING;
    for extension in META_EXTENSIONS {
        let beside = path.with_extension(extension);
        let Some(text) = read_meta(&beside)? else {
            continue;
        };
        confirmed = check_meta(verified, &name_of(path), &text)
            .and_then(|found| confirmed.with(found))
            .map_err(|why| VerifyError::Meta { path: beside, why })?;
    }
    Ok(confirmed)
}

/// The word for metadata that is there and does not say which header the backup
/// carries. It is part of the output format, so it does not change.
const HEADER_UNSTATED: &str = "unstated";

/// The lines `backup verify` prints for what the metadata confirmed: `meta <outcome>`,
/// and, if there is metadata, `meta header <kind>`. Metadata that does not state the
/// header gives `meta header unstated`, so that a missing line is never read as an
/// answer.
pub fn meta_lines(found: MetaFound) -> Vec<String> {
    let mut lines = vec![format!("meta {}", found.check.name())];
    if found.check != MetaCheck::Absent {
        let header = found.header.map_or(HEADER_UNSTATED, HeaderKind::name);
        lines.push(format!("meta header {header}"));
    }
    lines
}

/// The `--require-meta` rule: the metadata beside the file must confirm every table.
pub fn require_every_table_confirmed(found: MetaFound) -> Result<(), VerifyError> {
    match found.check {
        MetaCheck::Matches => Ok(()),
        MetaCheck::Absent | MetaCheck::FileHashOnly => {
            Err(VerifyError::MetaNotConfirmed(found.check))
        }
    }
}

/// The lines `backup verify` prints for one file: a line per table, then the file, then
/// the id the daemon gives a backup of these tables with the digest it is cut from.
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
    lines.push(format!("id {} {}", verified.id(), verified.tables_sha256));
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

#[cfg(test)]
mod tests {
    use super::Sha256Sum;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn a_digest_is_exactly_64_hex_digits_in_either_case() -> TestResult {
        let digest = Sha256Sum::of(b"any bytes");
        let digits = digest.to_string();
        assert_eq!(digits.len(), 64);
        assert_eq!(Sha256Sum::from_hex(&digits)?, digest);
        assert_eq!(Sha256Sum::from_hex(&digits.to_uppercase())?, digest);
        assert_eq!(Sha256Sum::from_hex(&digits)?.as_bytes(), digest.as_bytes());

        let one_short = digits.get(1..).ok_or("empty digest")?;
        let one_more = format!("{digits}0");
        let two_more = format!("{digits}00");
        let twice = format!("{digits}{digits}");
        let not_hex = format!("{one_short}g");
        for not_a_digest in [
            one_short,
            one_more.as_str(),
            two_more.as_str(),
            twice.as_str(),
            not_hex.as_str(),
            "",
        ] {
            assert!(
                Sha256Sum::from_hex(not_a_digest).is_err(),
                "{} digits were read as a digest",
                not_a_digest.len()
            );
        }
        Ok(())
    }
}
