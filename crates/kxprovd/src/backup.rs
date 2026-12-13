use crate::atomic_write::Removal;
use crate::config::{Config, TransportKind};
use crate::goliath::GoliathQueue;
use crate::time::now_ms;
use crate::transport::AnyTransport;
use kxprov_api::bounded_read::{read_regular_file_not_a_link, ReadRefused};
use kxprov_api::DEFAULT_BACKUP_KEEP;
use kxprov_api::{GoliathCopyStatus, OperationalMode, Profile};
use kxtd1232::attempts::{read_tables, AttemptRecord, Disposition, ReadFailure};
use kxtd1232::dbh_header::{self, Label, GENERATOR_VERSION};
use kxtd1232::dbh_image;
use kxtd1232::tables::TABLES;
use kxtd1232::wire_image::{self, full_table, TableImageError, WireImageError};
use kxtd1232::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DBH_EXTENSION: &str = "dbh";
pub const WIRE_EXTENSION: &str = "wire";

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("protocol: {0}")]
    Protocol(#[from] kxtd1232::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("verify failed")]
    Verify,
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no verified backup is here to stand behind a write")]
    NoBackupForWrite,
    #[error("{0}")]
    Table(#[from] TableImageError),
    #[error("wire image: {0}")]
    WireImage(#[from] WireImageError),
    #[error("dbh image: {0}")]
    DbhImage(#[from] dbh_image::DbhImageError),
    #[error("an image that lists no tables is not saved")]
    NoTablesListed,
    #[error("no backup that counts has the id {id:?}: it is not an id, is not here, or its image is not the one that was saved")]
    NotAVerifiedBackup { id: String },
    #[error("read gave up after {attempts} attempts; the last one ended with {}", last.kind())]
    RetriesExhausted {
        attempts: usize,
        #[source]
        last: kxtd1232::Error,
    },
    #[error("another backup's image is already saved under id {id}")]
    IdInUse { id: String },
    #[error(
        "no backup here was taken on the serial line, and a backup taken on the simulator \
         never stands for the unit"
    )]
    NoSerialBackup,
    #[error(
        "no backup here was taken on the simulator, and a backup of a real unit never \
         stands for the simulator; point the simulator at its own data directory, or take \
         a backup on the simulator"
    )]
    NoSimulatorBackup,
    #[error(
        "none of the backups on this line was taken on the prod profile (one taken only on \
         another profile does not stand for a write on prod); take a backup on the prod \
         profile"
    )]
    NoProdProfileBackup,
    #[error(
        "the backup already saved under id {id} was not read ({cause}), so the record of \
         its saves cannot be kept; nothing was written. Take the backup again, and if \
         this comes back look at the files of that id in the backups directory"
    )]
    SavedBackupUnread { id: String, cause: UnreadBackup },
    #[error(
        "the backup already saved under id {id} counts, and the tables in its image could \
         not be made out ({cause}), so it cannot be told whether this is the same backup; \
         nothing was written. Look at the files of that id in the backups directory"
    )]
    SavedBackupUndecodable { id: String, cause: Box<BackupError> },
}

/// Which file of a backup already saved was not read, and how its read was refused.
///
/// As a sentence it names the file and what kept it from being read, and never a path.
/// The sentence holds the whole cause, so nothing here is given as a `source()` as
/// well: an error is said once when its sources are walked. The refusal of the read,
/// and the I/O error in it where there was one, are reached by matching.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum UnreadBackup {
    /// The metadata file.
    Metadata(ReadRefused),
    /// The image file.
    Image(ReadRefused),
}

impl UnreadBackup {
    /// Whether this is the image, and what kept it from being read is that no file is
    /// at its path.
    fn is_an_image_that_is_not_there(&self) -> bool {
        matches!(
            self,
            Self::Image(ReadRefused::Unreadable(gone))
                if gone.kind() == std::io::ErrorKind::NotFound
        )
    }
}

impl std::fmt::Display for UnreadBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Metadata(ReadRefused::Unreadable(error)) => {
                write!(f, "its metadata cannot be read: {error}")
            }
            Self::Metadata(refused) => write!(f, "its metadata was not read: {refused}"),
            Self::Image(ReadRefused::Unreadable(gone))
                if gone.kind() == std::io::ErrorKind::NotFound =>
            {
                write!(f, "its image is not there")
            }
            Self::Image(ReadRefused::NotAFile | ReadRefused::TargetGone) => {
                write!(f, "its image is not a regular file")
            }
            Self::Image(ReadRefused::TooLong { .. }) => {
                write!(f, "its image is longer than any backup of its kind")
            }
            Self::Image(ReadRefused::Unreadable(error)) => {
                write!(f, "its image cannot be read: {error}")
            }
            Self::Image(refused) => write!(f, "its image was not read: {refused}"),
        }
    }
}

pub use kxprov_api::BackupLine;

impl From<TransportKind> for BackupLine {
    fn from(line: TransportKind) -> Self {
        match line {
            TransportKind::Sim => Self::Simulator,
            TransportKind::Serial => Self::Serial,
        }
    }
}

/// The kind of file a backup's image is: whether it carries a `.DBH` header, and what
/// made the header. A save writes [`BackupHeader::Generated`] and no other kind. The
/// other three are what a daemon from before headers were generated stored. They are
/// still read and still count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupHeader {
    /// A `.dbh` file with the simulator's placeholder header. Older metadata, which has
    /// no such field, is this: nothing written before the field existed could hold a
    /// real unit's header.
    #[default]
    Simulator,
    /// A `.dbh` file of the real unit: its own header, and tables read from it over the
    /// serial transport. No daemon saved one, because nothing ever supplied a unit's
    /// header.
    Unit,
    /// A `.wire` file of raw tables, as an older daemon saved on the serial line.
    None,
    /// A `.dbh` file whose header this tool generated from a label and the table
    /// layout. Every backup saved since headers were generated is one, on the
    /// simulator and on the serial line alike, so this kind says nothing about the
    /// line or the unit. [`BackupMeta::line`] says where the tables were read.
    Generated,
}

impl BackupHeader {
    /// True for a `.dbh` backup, whoever its header belongs to.
    pub fn is_present(self) -> bool {
        match self {
            Self::Simulator | Self::Unit | Self::Generated => true,
            Self::None => false,
        }
    }

    /// Whether this is a kind from before headers were generated: a header that was
    /// copied, or none. No save makes one any more. A stored backup of such a kind
    /// keeps counting, and gives way to a generated `.dbh` of the same tables when
    /// they are next saved.
    fn is_from_before_headers_were_generated(self) -> bool {
        match self {
            Self::Simulator | Self::Unit | Self::None => true,
            Self::Generated => false,
        }
    }
}

/// One table of a backup: its id, its length and the SHA-256 of its wire bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDigest {
    pub table: u8,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupMeta {
    /// The first [`kxprov_api::BACKUP_ID_HEX_DIGITS`] digits of the digest of the
    /// backup's tables: [`BackupMeta::tables_sha256`] where that is recorded, and
    /// `sha256` in metadata written before it was.
    pub id: String,
    pub created_at_ms: u64,
    pub bytes: u64,
    /// The SHA-256 of the image file, whole.
    pub sha256: String,
    /// The SHA-256 of the canonical wire image of the tables the image holds: the same
    /// for every file that holds the same tables, whatever its kind and whatever its
    /// header says. The id is its start. Absent in metadata written before it was
    /// recorded, when the id was the start of `sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tables_sha256: Option<String>,
    pub path: PathBuf,
    /// SHA-256 of 0x24+0x25 wire bytes at backup time (v2.8 N2).
    #[serde(default)]
    pub caller_id_digest: Option<String>,
    /// Operational mode when the backup was taken (N2: prod transition uses prod backups only).
    #[serde(default)]
    pub operational_mode: Option<OperationalMode>,
    #[serde(default)]
    pub header: BackupHeader,
    /// Which generator made the image's header, when the header is generated: the
    /// [`GENERATOR_VERSION`] of the save that wrote the file. Absent for every other
    /// kind of image. It is recorded here and is never in the file or in the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generator: Option<u32>,
    /// Every table in table order. Empty in metadata written before this field existed.
    #[serde(default)]
    pub tables: Vec<TableDigest>,
    /// The line the tables were read from. Absent in metadata written before this field
    /// existed; [`BackupMeta::taken_on`] says what it was then.
    #[serde(default)]
    pub line: Option<BackupLine>,
    /// The profile the daemon was on at the latest save of this image. Absent in
    /// metadata written before this field existed; [`BackupStore::saves_of`] says what
    /// it was then.
    #[serde(default)]
    pub profile: Option<Profile>,
    /// Every way this image was saved, in the order each last happened, so the latest
    /// save is the last. A second backup of an unchanged unit has the same id, and its
    /// save writes this metadata again:
    /// `created_at_ms`, `operational_mode`, `line` and `profile` above are those of the
    /// latest save, and this is the record of them all. The write gate and the switch to
    /// Production go by it, because one mode and one profile cannot say what an image
    /// was saved as before its latest save. Empty, and absent from the file, in metadata
    /// written before this field existed; [`BackupStore::saves_of`] says what the one
    /// save was then.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub saves: Vec<Save>,
}

/// One way a backup's image was saved: on which line, in which mode and under which
/// profile, and when it was last saved that way. These are facts about a save and not
/// about the image, which is the same bytes at every save.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Save {
    /// When the image was last saved this way.
    pub at_ms: u64,
    /// The line the tables were read from.
    pub line: BackupLine,
    /// The operational mode. `None` only for the one save of metadata written before
    /// the mode was recorded.
    #[serde(default)]
    pub operational_mode: Option<OperationalMode>,
    /// The profile the daemon was on.
    pub profile: Profile,
}

impl Save {
    /// Whether `other` was saved the same way: on the same line, in the same mode and
    /// under the same profile.
    fn is_the_same_way_as(&self, other: &Save) -> bool {
        self.line == other.line
            && self.operational_mode == other.operational_mode
            && self.profile == other.profile
    }
}

/// What the write gate found for one write: the backup that stands behind it, if there
/// is one. Only [`BackupStore::require_backup_for_write`] and
/// [`BackupStore::backup_named_for_write`] make one. One made by the first holds a backup
/// on the prod profile; one made by the second may hold none on any profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupForWrite {
    profile: Profile,
    line: BackupLine,
    backup: Option<BackupMeta>,
    label: Option<String>,
}

/// Why no backup stands behind a write: what
/// [`BackupStore::search_backup_for_write`] says when it finds none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MissingBackup {
    /// None counts at all.
    AtAll,
    /// Some count, and none was ever saved on the write's line.
    OnTheLine,
    /// Some were saved on the line, and none of them under the write's profile.
    UnderTheProfile,
}

impl MissingBackup {
    /// How a gate that asks for a backup on `line` refuses the write.
    fn refusal(self, line: BackupLine) -> BackupError {
        match (self, line) {
            (MissingBackup::AtAll, _) => BackupError::NoBackupForWrite,
            (MissingBackup::OnTheLine, BackupLine::Serial) => BackupError::NoSerialBackup,
            (MissingBackup::OnTheLine, BackupLine::Simulator) => BackupError::NoSimulatorBackup,
            (MissingBackup::UnderTheProfile, _) => BackupError::NoProdProfileBackup,
        }
    }
}

impl BackupForWrite {
    /// A write that no backup stands behind.
    fn none(profile: Profile, line: BackupLine) -> Self {
        BackupForWrite {
            profile,
            line,
            backup: None,
            label: None,
        }
    }

    /// The backup the gate accepted: of those that count and were saved under the
    /// write's profile on its line, the one most lately saved on that line. `None` where
    /// none of that description is there.
    pub fn backup(&self) -> Option<&BackupMeta> {
        self.backup.as_ref()
    }

    /// The label the accepted backup's file holds ([`label_in`]), read from the image
    /// as the gate read and checked it to count the backup. `None` where the gate
    /// accepted no backup, and for a backup whose header this tool did not generate.
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// The profile of the write the gate was passed for. The backup was saved under it.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The line of the write the gate was passed for. The backup was saved on it, under
    /// [`Self::profile`], whatever line it was last saved on.
    pub fn line(&self) -> BackupLine {
        self.line
    }

    /// Whether the gate was passed for a write on `profile` and `line`.
    pub fn is_for(&self, profile: Profile, line: TransportKind) -> bool {
        self.profile == profile && self.line == BackupLine::from(line)
    }
}

/// Why metadata in the backup directory does not stand for a backup, once it and its
/// image have been read. A backup counts only while its image is at the path its
/// metadata records and is still the image that was saved.
///
/// Every reason here is one found by reading. A file whose read was refused is not
/// among them: nothing is known of what it holds, and that is an [`UnreadBackup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
enum NotCounted {
    #[error("its file is not named for its id")]
    NotItsName,
    #[error("its id is not 16 hex digits that start the digest it is cut from")]
    NotItsId,
    #[error("the path it records is not its image's place in this directory")]
    NotItsPath,
    #[error("its image is shorter than a backup of its kind")]
    ImageTooShort,
    #[error("its image is not the one that was saved")]
    ImageChanged,
    #[error("its image does not decode as a backup of its kind")]
    ImageUndecodable,
    #[error("its image does not hold the tables its metadata lists")]
    NotItsTables,
    #[error("the tables in its image do not hash to the digest its id is cut from")]
    NotItsTablesDigest,
    #[error("its image does not hold the caller-ID tables whose digest its metadata records")]
    DigestNotItsImage,
    #[error(
        "it records a header of the other line's, and no digest of its tables, which no \
         save ever wrote"
    )]
    HeaderOfTheOtherLine,
    #[error(
        "its header is recorded as generated, and it does not record its line and the \
         digest of its tables, as every save of such a backup does"
    )]
    GeneratedNotAsSaved,
}

/// The most that is read of a backup's metadata file. Metadata is a few kilobytes.
const META_LIMIT: usize = 1 << 20;

/// The length of an image of this kind. No image is read past it.
fn image_len(header: BackupHeader) -> usize {
    match header {
        BackupHeader::Simulator | BackupHeader::Unit | BackupHeader::Generated => {
            dbh_image::file_len()
        }
        BackupHeader::None => wire_image::encoded_len(),
    }
}

/// The extension of an image of this kind.
fn extension_of(header: BackupHeader) -> &'static str {
    match header {
        BackupHeader::Simulator | BackupHeader::Unit | BackupHeader::Generated => DBH_EXTENSION,
        BackupHeader::None => WIRE_EXTENSION,
    }
}

/// The two digests a backup is known by: of its file, and of the tables in it.
///
/// The first changes when the same tables are stored again as another kind of file.
/// The second does not, so two backups are compared by it where both record it. A
/// record from before it was kept has only the first, which for a `.wire` file is the
/// digest of its tables as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupDigests<'a> {
    /// The SHA-256 of the file, whole.
    pub sha256: &'a str,
    /// The SHA-256 of the canonical wire image of the tables, where it is recorded.
    pub tables_sha256: Option<&'a str>,
}

impl BackupMeta {
    /// The digests this backup is known by.
    pub fn digests(&self) -> BackupDigests<'_> {
        BackupDigests {
            sha256: &self.sha256,
            tables_sha256: self.tables_sha256.as_deref(),
        }
    }

    /// The line this backup was taken on. Metadata written before the line was recorded
    /// says it through its header: only the simulator ever saved a backup with the
    /// simulator's header, and only the serial line saved one with no header or with the
    /// unit's own.
    ///
    /// `None` only for metadata with a generated header and no line. A generated header
    /// says nothing of the line, and every save of one records the line, so no line is
    /// made up for metadata that lacks it. Such metadata does not count
    /// ([`NotCounted::GeneratedNotAsSaved`]), so a backup that counts always has a
    /// line.
    pub fn taken_on(&self) -> Option<BackupLine> {
        self.line.or(match self.header {
            BackupHeader::Simulator => Some(BackupLine::Simulator),
            BackupHeader::None | BackupHeader::Unit => Some(BackupLine::Serial),
            BackupHeader::Generated => None,
        })
    }

    /// Whether this is metadata from before tables were listed: it has the simulator's
    /// header, lists no tables and records no line. Only the simulator ever saved a
    /// backup so described. `line` is the newer field of the two, so metadata that
    /// records a line and lists no tables was written by no daemon and is not let off,
    /// whichever line it names.
    fn is_from_before_tables_were_listed(&self) -> bool {
        self.header == BackupHeader::Simulator && self.tables.is_empty() && self.line.is_none()
    }
}

/// Why an image is not the one that its header kind and its list of tables describe.
#[derive(Debug)]
enum NotAsListed {
    /// The image does not decode as an image of its kind, and this is why.
    Undecodable(BackupError),
    /// The image decodes, and its tables are not the ones listed.
    OtherTables,
}

impl NotAsListed {
    fn undecodable(cause: impl Into<BackupError>) -> Self {
        Self::Undecodable(cause.into())
    }
}

impl From<NotAsListed> for BackupError {
    fn from(not_as_listed: NotAsListed) -> Self {
        match not_as_listed {
            NotAsListed::Undecodable(cause) => cause,
            NotAsListed::OtherTables => Self::Verify,
        }
    }
}

/// The manifest check: an image of this kind decodes, and holds the tables listed.
///
/// An image that lists no tables fails it, because every image holds tables. The one
/// kind of backup that is let off its tables never comes here: see
/// [`BackupStore::image_of`].
///
/// # Errors
///
/// [`NotAsListed::Undecodable`] when the image does not decode as an image of its kind,
/// with the cause. [`NotAsListed::OtherTables`] when it decodes and its tables are not
/// the ones listed.
fn check_manifest(
    bytes: &[u8],
    header: BackupHeader,
    tables: &[TableDigest],
) -> Result<(), NotAsListed> {
    let held = tables_in(bytes, header).map_err(NotAsListed::Undecodable)?;
    if table_manifest(&held).map_err(NotAsListed::undecodable)? == tables {
        Ok(())
    } else {
        Err(NotAsListed::OtherTables)
    }
}

/// A backup that counted, as a restore reads it: its metadata and the wire bytes of every
/// table in its image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBackup {
    pub meta: BackupMeta,
    pub tables: HashMap<u8, Vec<u8>>,
}

/// The tables that an image of the kind `header` holds, by id.
///
/// # Errors
///
/// The image does not decode as an image of its kind.
fn tables_in(bytes: &[u8], header: BackupHeader) -> Result<HashMap<u8, Vec<u8>>, BackupError> {
    Ok(match header {
        BackupHeader::Simulator | BackupHeader::Unit | BackupHeader::Generated => {
            dbh_image::tables(bytes)?.into_iter().collect()
        }
        BackupHeader::None => wire_image::decode(bytes)?.into_iter().collect(),
    })
}

/// The caller-ID digest of an image of the kind `header`, worked out from the tables it
/// holds. It is the one digest of a backup: what metadata records of it is only ever
/// compared with this.
///
/// # Errors
///
/// The image does not decode as an image of its kind. An image that decodes holds every
/// table at its full wire length, so the digest of its caller-ID tables cannot then fail.
fn caller_id_digest_in(bytes: &[u8], header: BackupHeader) -> Result<String, BackupError> {
    Ok(crate::caller_id::caller_id_wire_digest(&tables_in(
        bytes, header,
    )?)?)
}

/// The digest of the tables that an image of the kind `header` holds: the SHA-256 of
/// their canonical wire image, as 64 hex digits. Every file that holds the same tables
/// has the same one, whatever its kind and whatever its header says, and a backup's id
/// is its start.
///
/// # Errors
///
/// The image does not decode as an image of its kind.
fn tables_sha256_in(bytes: &[u8], header: BackupHeader) -> Result<String, BackupError> {
    Ok(tables_sha256(&tables_in(bytes, header)?)?)
}

/// The digest of a unit's tables: the SHA-256 of their canonical wire image, as 64 hex
/// digits. A backup of them has its first [`kxprov_api::BACKUP_ID_HEX_DIGITS`] digits
/// as its id, whatever kind of file it is saved as.
///
/// # Errors
///
/// A table is absent or not its full wire length.
fn tables_sha256(wire: &HashMap<u8, Vec<u8>>) -> Result<String, TableImageError> {
    let canonical = wire_image::encode(|id| wire.get(&id).map(Vec::as_slice))?;
    Ok(hex::encode(Sha256::digest(canonical)))
}

/// What a backup's metadata records about how it was taken. The caller-ID digest is not
/// among these: a save works it out from the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taken {
    /// The line the tables were read from.
    pub line: BackupLine,
    pub operational_mode: OperationalMode,
    /// The profile the daemon was on.
    pub profile: Profile,
}

/// The image of a backup about to be saved, with the digest of each table in it.
///
/// Only [`image_from_wire`] makes one, so every image a save is given is a `.dbh` under
/// a header this tool generated. A save has no way to ask for another kind of file,
/// and none to say that a header is the simulator's or a unit's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupImage {
    bytes: Vec<u8>,
    tables: Vec<TableDigest>,
}

impl BackupImage {
    /// The kind of every image a save is given.
    const HEADER: BackupHeader = BackupHeader::Generated;

    /// The file, whole.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The digest of every table in the file, in table order.
    pub fn tables(&self) -> &[TableDigest] {
        &self.tables
    }
}

/// The digest of every table in table order. A table that is absent or not its full wire
/// length is an error that names it.
pub fn table_manifest(wire: &HashMap<u8, Vec<u8>>) -> Result<Vec<TableDigest>, TableImageError> {
    TABLES
        .iter()
        .map(|spec| {
            let bytes = full_table(spec, wire.get(&spec.id).map(Vec::as_slice))?;
            Ok(TableDigest {
                table: spec.id,
                bytes: bytes.len() as u64,
                sha256: hex::encode(Sha256::digest(bytes)),
            })
        })
        .collect()
}

/// Builds the backup image for a full read: a `.dbh` file under the header this tool
/// generates for `label`. No byte of the header comes from the line the tables were
/// read on, from an earlier backup or from the simulator, so the same tables under the
/// same label make the same file wherever they were read.
///
/// # Errors
///
/// A table is absent or not its full wire length. No image is made of the rest.
pub fn image_from_wire(
    wire: &HashMap<u8, Vec<u8>>,
    label: &Label,
) -> Result<BackupImage, BackupError> {
    let tables = table_manifest(wire)?;
    let bytes = dbh_header::file(label, |id| wire.get(&id).map(Vec::as_slice))?;
    Ok(BackupImage { bytes, tables })
}

/// The label that an image of the kind `header` holds, with the spaces that pad it
/// taken off.
///
/// `None` for an image whose header this tool did not generate: nothing is said here
/// of what the first bytes of another header are. `None` too where the first bytes of
/// a generated image are not a label by the rules of [`Label`], which no file made
/// here has.
pub fn label_in(bytes: &[u8], header: BackupHeader) -> Option<String> {
    if !matches!(header, BackupHeader::Generated) {
        return None;
    }
    let text = std::str::from_utf8(bytes.get(..dbh_header::LABEL_LEN)?).ok()?;
    Label::new(text).ok().map(|label| label.text())
}

const FAILED_IN_SIGN_ON: &str = "sign-on";

fn log_failed_attempts(records: &[AttemptRecord]) {
    for record in records {
        let Some((basis, error_kind)) = record.failure else {
            continue;
        };
        let failed_at = record.table.map_or_else(
            || FAILED_IN_SIGN_ON.to_string(),
            |table| format!("table {table:#04x}"),
        );
        tracing::warn!(
            attempt = record.attempt,
            failed_at = %failed_at,
            basis = ?basis,
            error_kind,
            backoff_ms_before = record.backoff_ms_before,
            release_error = ?record.release_error,
            "backup read attempt failed"
        );
    }
}

fn failed_in_sign_on(failure: &ReadFailure) -> bool {
    failure
        .attempts
        .last()
        .is_some_and(|attempt| attempt.table.is_none())
}

const ID_HEX_DIGITS: usize = kxprov_api::BACKUP_ID_HEX_DIGITS;

/// What is already at a backup's data path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnDisk {
    Nothing,
    /// The same image, saved by an earlier backup of an unchanged unit.
    ThisImage,
    /// A file that is neither this image nor another backup's: a damaged copy, or
    /// other bytes that hold these same tables. No save stands behind it by itself.
    Stray,
}

/// A file found at a backup's data path: its own hash and, if it decodes as an image of
/// the kind being saved, the digest of its tables.
#[derive(Debug, Clone, Copy)]
struct FoundOnDisk<'a> {
    hash: &'a str,
    tables_sha256: Option<&'a str>,
}

impl OnDisk {
    /// `found` is the file, if there is one, at the path of an image whose hash is
    /// `hash` and whose tables have the digest `tables_sha256`.
    ///
    /// # Errors
    ///
    /// [`BackupError::IdInUse`] when the file holds other tables whose digest starts
    /// with the same id: it is another backup's image.
    fn of(
        found: Option<FoundOnDisk<'_>>,
        hash: &str,
        tables_sha256: &str,
    ) -> Result<Self, BackupError> {
        let id = id_of(tables_sha256);
        match found {
            None => Ok(Self::Nothing),
            Some(found) if found.hash == hash => Ok(Self::ThisImage),
            Some(FoundOnDisk {
                tables_sha256: Some(its_tables),
                ..
            }) if its_tables != tables_sha256 && its_tables.starts_with(&id) => {
                Err(BackupError::IdInUse { id })
            }
            Some(_) => Ok(Self::Stray),
        }
    }
}

/// The id of the backup whose tables have the digest `tables_sha256`: its first
/// [`ID_HEX_DIGITS`] digits.
fn id_of(tables_sha256: &str) -> String {
    tables_sha256.chars().take(ID_HEX_DIGITS).collect()
}

/// Waits between read attempts, for [`BackupStore::read_full_backup`].
pub fn wait_between_attempts(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

/// How a save reads the backup it writes over, writes its files and takes them back.
/// The store passes [`Files::committed`]; a test passes one whose reads, writes or
/// directory syncs fail.
struct Files<'a> {
    read: &'a ReadAFile<'a>,
    write: &'a dyn Fn(&Path, &[u8]) -> std::io::Result<()>,
    remove_committed: &'a dyn Fn(&Path) -> Removal,
}

/// Reads no more than so many bytes of the file at a path, as
/// [`read_regular_file_not_a_link`] does.
type ReadAFile<'a> = dyn Fn(&Path, usize) -> Result<Vec<u8>, ReadRefused> + 'a;

impl Files<'static> {
    fn committed() -> Self {
        Self {
            read: &read_regular_file_not_a_link,
            write: &crate::atomic_write::write_committed,
            remove_committed: &crate::atomic_write::remove_committed,
        }
    }
}

/// Why the metadata file at a path gives no backup.
#[derive(Debug)]
enum NoBackupAt {
    /// There is no metadata file there.
    NoMetadata,
    /// The metadata was read and is not a backup's, or its image was read and is not
    /// the backup's.
    DoesNotCount,
    /// The metadata could not be read, or its image was not read: it was not there, was
    /// not a file, was too long to be one or could not be read. That says nothing of
    /// what they hold. They may well be a backup that counts.
    ///
    /// `names` is the kind of file the metadata names for its image, where the metadata
    /// was read and the image was not. The kind says where in the directory that image
    /// is kept.
    Unread {
        cause: UnreadBackup,
        names: Option<BackupHeader>,
    },
}

/// What kept a backup's image from being given.
#[derive(Debug)]
enum ImageNotGiven {
    /// Its read was refused, so nothing is known of what it holds.
    Refused(ReadRefused),
    /// The metadata, or the image, was read and is not the backup's.
    Wanting(NotCounted),
}

impl From<NotCounted> for ImageNotGiven {
    fn from(why: NotCounted) -> Self {
        Self::Wanting(why)
    }
}

/// The generated image that a backup's metadata describes after a save: how long it
/// is, what it hashes to and which generator made its header. Where it is follows from
/// its id and its kind ([`BackupStore::image_path`]), and is not carried here.
struct StoredImage {
    bytes: u64,
    sha256: String,
    generator: Option<u32>,
    /// The label it holds ([`label_in`]). The metadata does not record it.
    label: Option<String>,
}

/// A backup that counts and is already stored under the id a save is about to use:
/// its record, and the label its image holds, read from the image as it was read and
/// checked to count the backup.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredBackup {
    meta: BackupMeta,
    label: Option<String>,
}

/// A backup as a save left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// The record the save wrote.
    pub meta: BackupMeta,
    /// The label in the header of the stored file ([`label_in`]).
    ///
    /// Where the save wrote the file, it is the label of the image the save was given.
    /// Where a generated file was already stored and stood, it is that file's label,
    /// read from the file as the save read and checked it, and the label of the image
    /// the save was given is not it. The save has the bytes in hand either way, so no
    /// file is read again for this.
    pub label: Option<String>,
}

/// The backup a save is writing: its id, and where its image and its metadata go.
struct Saving<'a> {
    id: &'a str,
    path: &'a Path,
    meta_path: &'a Path,
}

/// Whether the directory has no entry at `path`: no file, no link, nothing. A path that
/// cannot be looked at is not known to be empty.
fn nothing_is_at(path: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(gone) if gone.kind() == std::io::ErrorKind::NotFound
    )
}

/// The key that sorts backups newest first.
fn newest_first(meta: &BackupMeta) -> std::cmp::Reverse<u64> {
    std::cmp::Reverse(meta.created_at_ms)
}

#[derive(Clone)]
pub struct BackupStore {
    dir: PathBuf,
    home: Profile,
}

impl BackupStore {
    /// A store in `dir`, which is in the data directory of the profile `home`. No two
    /// profiles have the same data directory: [`Config::validate`] refuses a setup where
    /// they do.
    pub fn new(dir: PathBuf, home: Profile) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir, home })
    }

    /// The store of a daemon that runs on `config`: `backups` in its data directory,
    /// which is the data directory of the profile the config names. The profile the
    /// daemon is switched to while it runs plays no part in where its backups are.
    pub fn for_daemon(config: &Config) -> std::io::Result<Self> {
        Self::new(
            config.data_dir.join(crate::config::BACKUPS_DIR_NAME),
            config.profile,
        )
    }

    /// Every way `meta`'s image was saved, in the order each last happened, so the latest
    /// save is the last. Metadata written before saves were recorded stands for one
    /// save, the one its own fields describe: taken
    /// on the line its header says, in the mode it records if it records one, and under
    /// the profile it records or, failing that, the profile whose data directory it is
    /// in. A daemon saves backups nowhere else.
    ///
    /// Metadata that records no saves and gives no line ([`BackupMeta::taken_on`])
    /// stands for no save at all. Only metadata that does not count is like that.
    pub fn saves_of<'a>(&self, meta: &'a BackupMeta) -> Cow<'a, [Save]> {
        if !meta.saves.is_empty() {
            return Cow::Borrowed(&meta.saves);
        }
        let its_one_save = meta.taken_on().map(|line| Save {
            at_ms: meta.created_at_ms,
            line,
            operational_mode: meta.operational_mode,
            profile: meta.profile.unwrap_or(self.home),
        });
        Cow::Owned(its_one_save.into_iter().collect())
    }

    /// Every profile `meta` was taken under, the one it was last saved under first and
    /// each once.
    pub fn profiles_of(&self, meta: &BackupMeta) -> Vec<Profile> {
        let mut profiles = Vec::new();
        for save in self.saves_of(meta).iter().rev() {
            if !profiles.contains(&save.profile) {
                profiles.push(save.profile);
            }
        }
        profiles
    }

    /// Whether `meta` was taken under `profile`, at its latest save or at one before it.
    /// A backup has one id for one image, so every save of it was of the same bytes, and
    /// a later save under another profile takes nothing away from an earlier one.
    pub fn was_taken_under(&self, meta: &BackupMeta, profile: Profile) -> bool {
        self.saves_of(meta)
            .iter()
            .any(|save| save.profile == profile)
    }

    /// Whether `meta` was taken under `profile` on `line`, in one and the same save. A
    /// backup never stands for the other line, so a save under prod on the simulator
    /// says nothing for a write on prod to the unit. Nor does a later save on the other
    /// line take anything from a save on this one.
    pub fn was_taken_under_on(
        &self,
        meta: &BackupMeta,
        profile: Profile,
        line: BackupLine,
    ) -> bool {
        self.saves_of(meta)
            .iter()
            .any(|save| save.profile == profile && save.line == line)
    }

    /// When `meta` was last saved on `line`, under any profile and in any mode, if it
    /// ever was.
    fn last_saved_on(&self, meta: &BackupMeta, line: BackupLine) -> Option<u64> {
        self.saves_of(meta)
            .iter()
            .filter(|save| save.line == line)
            .map(|save| save.at_ms)
            .max()
    }

    /// When `meta` was last saved in Production mode on `line`, if it ever was.
    fn last_saved_in_production_on(&self, meta: &BackupMeta, line: BackupLine) -> Option<u64> {
        self.saves_of(meta)
            .iter()
            .filter(|save| {
                save.operational_mode == Some(OperationalMode::Production) && save.line == line
            })
            .map(|save| save.at_ms)
            .max()
    }

    /// The saves that a save writes down when a backup of the same tables is already
    /// stored: those of `stored`, and then `this`. A save on the same line, in the same
    /// mode and under the same profile as `this` is replaced by it, so the record holds
    /// each such way once, with the time it last happened, and never grows past the few
    /// ways there are.
    fn saves_after(&self, stored: &BackupMeta, this: Save) -> Vec<Save> {
        let mut saves: Vec<Save> = self
            .saves_of(stored)
            .iter()
            .filter(|earlier| !earlier.is_the_same_way_as(&this))
            .copied()
            .collect();
        saves.push(this);
        saves
    }

    /// The backup that counts and is already stored under the id a save is about to
    /// use, if there is one. One id names one image: a backup of the same tables is
    /// the same backup, whatever kind of file it was saved as, so the save adds to its
    /// record and never starts another. `None` when there is no record, when the
    /// record does not count, or when the image it names is gone: nothing is taken
    /// from a backup that does not count. It was not a backup, and what it says of
    /// earlier saves is not believed.
    ///
    /// # Errors
    ///
    /// - [`BackupError::IdInUse`]: the backup stored under the id holds other tables.
    ///   The first [`ID_HEX_DIGITS`] digits are the same and the backups are not.
    /// - [`BackupError::SavedBackupUndecodable`]: the backup stored under the id counts
    ///   and the tables in its image cannot be made out, so it is not known whether it
    ///   is this backup or another. Only an image from before tables were listed counts
    ///   without being decoded.
    /// - [`BackupError::SavedBackupUnread`]: the record, or the image it names, was not
    ///   read, for a reason that says nothing of what they hold. The saves on record
    ///   are then not known, and a save that went on would write over them. An image
    ///   that is not there is such a reason only while the directory has a file at its
    ///   place: then the read and the directory disagree. The place is the record's
    ///   own, which is not the path being saved to when the record names a file of
    ///   another kind.
    fn stored_under(
        &self,
        saving: &Saving<'_>,
        tables_sha256: &str,
        read: &ReadAFile<'_>,
    ) -> Result<Option<StoredBackup>, BackupError> {
        match self.looked_at(saving.meta_path, read) {
            Ok((stored, its_image)) => match tables_sha256_in(&its_image, stored.header) {
                Ok(its_tables) if its_tables == tables_sha256 => Ok(Some(StoredBackup {
                    label: label_in(&its_image, stored.header),
                    meta: stored,
                })),
                Ok(_) => Err(BackupError::IdInUse {
                    id: saving.id.to_string(),
                }),
                Err(cause) => Err(BackupError::SavedBackupUndecodable {
                    id: saving.id.to_string(),
                    cause: Box::new(cause),
                }),
            },
            Err(NoBackupAt::NoMetadata | NoBackupAt::DoesNotCount) => Ok(None),
            Err(NoBackupAt::Unread { cause, names }) => {
                let its_image_is_gone = cause.is_an_image_that_is_not_there()
                    && names.is_some_and(|kind| nothing_is_at(&self.image_path(saving.id, kind)));
                if its_image_is_gone {
                    Ok(None)
                } else {
                    Err(BackupError::SavedBackupUnread {
                        id: saving.id.to_string(),
                        cause,
                    })
                }
            }
        }
    }

    /// The backups that count, newest first: metadata that can be read and whose image
    /// is at its path and is still the image that was saved. Metadata that does not
    /// count is logged with its name and the reason, and left where it is. Only a
    /// directory that cannot be listed is an error.
    pub fn list(&self) -> Result<Vec<BackupMeta>, std::io::Error> {
        let mut out: Vec<BackupMeta> = self.counted_each()?.map(|(meta, _image)| meta).collect();
        out.sort_by_key(newest_first);
        Ok(out)
    }

    /// As [`BackupStore::list`], each backup with the label its image holds
    /// ([`label_in`]). The label is read from the image as it was read and checked to
    /// count the backup. No record of a label is kept beside the file, so what is given
    /// here is what the file holds. A backup whose files cannot be read does not count
    /// and is not listed, and why is said in the log: no backup is listed without the
    /// label its file has.
    pub fn list_with_labels(&self) -> Result<Vec<(BackupMeta, Option<String>)>, std::io::Error> {
        Ok(self
            .counted()?
            .into_iter()
            .map(|(meta, image)| {
                let label = label_in(&image, meta.header);
                (meta, label)
            })
            .collect())
    }

    /// Where this store keeps the image of the backup `id` whose header is `header`. It
    /// is the only place an image is ever written to, read from or removed from: the id
    /// and the kind of image decide it, and nothing a metadata file says can move it.
    fn image_path(&self, id: &str, header: BackupHeader) -> PathBuf {
        self.dir.join(format!("{id}.{}", extension_of(header)))
    }

    /// Every place this store can have an image of the backup `id`: one for each kind
    /// of file. A backup's metadata names one of them. A file of another kind can be
    /// beside it, left where a save of the same tables moved the record to a generated
    /// `.dbh`, and prune removes them all.
    fn image_paths(&self, id: &str) -> [PathBuf; 2] {
        [BackupHeader::Generated, BackupHeader::None].map(|kind| self.image_path(id, kind))
    }

    /// Where this store keeps the metadata of the backup `id`.
    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.meta"))
    }

    /// The image `meta` records, read by `read` from this store's own place for it: the
    /// bytes that were saved, or what kept them from being given. That is either the
    /// refusal of the image's read, after which nothing is known of the image, or the
    /// reason the metadata does not stand for a backup. The id has
    /// to be an id and the start of the digest it is cut from, the recorded path has to
    /// be the image's place in this directory, and the file there, which may not be a
    /// link, has to be exactly as long as an image of its kind, hash to the recorded
    /// hash and hold the tables the metadata lists. So wire bytes under a `.dbh` name,
    /// or the reverse, never count, whatever the metadata says of them.
    ///
    /// A record of a generated `.dbh` has to record its line and the digest of its
    /// tables, as every save of one does: its header says nothing of the line, and no
    /// such file was ever named by its own hash. A record of a `.dbh` under the
    /// simulator's header on the serial line, or under a unit's on the simulator, has
    /// to record the digest of its tables: a save of the same tables on the other line
    /// wrote such a pair once ids were cut from tables, and nothing wrote one before.
    ///
    /// Which digest the id is cut from is one rule for one backup, and the two are
    /// never mixed. Metadata that records [`BackupMeta::tables_sha256`] is read by it:
    /// the id is its start, and the tables in the image have to hash to it, besides
    /// the file hashing to `sha256`. Metadata written before that was recorded is read
    /// as it was written: the id is the start of `sha256`, the file's own hash.
    ///
    /// One kind of backup is let off its tables: a `.dbh` the simulator saved before
    /// tables were listed, whose metadata has the simulator's header, lists no tables and
    /// records no line. Its length and its hash, checked above, are all that is asked of
    /// it. A `.dbh` recorded as a unit's, a `.wire`, or metadata that records a line is
    /// never let off. No save writes such metadata any more:
    /// [`BackupStore::save_verified`] refuses an image that lists no tables.
    fn image_read_by(
        &self,
        meta: &BackupMeta,
        read: &ReadAFile<'_>,
    ) -> Result<Vec<u8>, ImageNotGiven> {
        let cut_from = meta.tables_sha256.as_ref().unwrap_or(&meta.sha256);
        if !kxprov_api::is_backup_id(&meta.id) || !cut_from.starts_with(&meta.id) {
            return Err(NotCounted::NotItsId.into());
        }
        match (meta.header, meta.line, &meta.tables_sha256) {
            (BackupHeader::Generated, None, _) | (BackupHeader::Generated, _, None) => {
                return Err(NotCounted::GeneratedNotAsSaved.into());
            }
            (BackupHeader::Simulator, Some(BackupLine::Serial), None)
            | (BackupHeader::Unit, Some(BackupLine::Simulator), None) => {
                return Err(NotCounted::HeaderOfTheOtherLine.into());
            }
            _ => {}
        }
        let its_place = self.image_path(&meta.id, meta.header);
        if meta.path != its_place {
            return Err(NotCounted::NotItsPath.into());
        }
        let bytes = read(&its_place, image_len(meta.header)).map_err(ImageNotGiven::Refused)?;
        if bytes.len() != image_len(meta.header) {
            return Err(NotCounted::ImageTooShort.into());
        }
        if hex::encode(Sha256::digest(&bytes)) != meta.sha256 {
            return Err(NotCounted::ImageChanged.into());
        }
        let as_described = if meta.is_from_before_tables_were_listed() {
            Ok(())
        } else {
            check_manifest(&bytes, meta.header, &meta.tables)
        };
        match as_described {
            Ok(()) => {}
            Err(NotAsListed::OtherTables) => return Err(NotCounted::NotItsTables.into()),
            Err(NotAsListed::Undecodable(_)) => {
                return Err(NotCounted::ImageUndecodable.into());
            }
        }
        if let Some(recorded) = &meta.tables_sha256 {
            match tables_sha256_in(&bytes, meta.header) {
                Ok(of_the_image) if of_the_image == *recorded => {}
                Ok(_) => return Err(NotCounted::NotItsTablesDigest.into()),
                Err(_) => return Err(NotCounted::ImageUndecodable.into()),
            }
        }
        if let Some(recorded) = &meta.caller_id_digest {
            match caller_id_digest_in(&bytes, meta.header) {
                Ok(of_the_image) if of_the_image == *recorded => {}
                Ok(_) => return Err(NotCounted::DigestNotItsImage.into()),
                Err(_) => return Err(NotCounted::ImageUndecodable.into()),
            }
        }
        Ok(bytes)
    }

    /// The backup `id`, if it counts, with the wire bytes of every table in its image. It
    /// has to pass every check [`BackupStore::list`] makes: its image is there, hashes
    /// to its id and its recorded hash, and holds the tables its metadata lists.
    ///
    /// # Errors
    ///
    /// [`BackupError::NotAVerifiedBackup`] when `id` is not a backup id or no backup that
    /// counts has it. [`BackupError::NotAVerifiedBackup`] again when its image does not
    /// decode, which no backup that counts does.
    pub fn verified(&self, id: &str) -> Result<VerifiedBackup, BackupError> {
        let not_verified = || BackupError::NotAVerifiedBackup { id: id.to_string() };
        if !kxprov_api::is_backup_id(id) {
            return Err(not_verified());
        }
        let (meta, image) = self
            .counted_at(&self.meta_path(id))
            .ok_or_else(not_verified)?;
        let tables = tables_in(&image, meta.header).map_err(|_| not_verified())?;
        Ok(VerifiedBackup { meta, tables })
    }

    /// Every metadata file in the directory, whether or not it counts.
    fn meta_paths(&self) -> Result<Vec<PathBuf>, std::io::Error> {
        let mut found = Vec::new();
        for ent in std::fs::read_dir(&self.dir)? {
            let path = ent?.path();
            if path.extension().is_some_and(|e| e == "meta") {
                found.push(path);
            }
        }
        Ok(found)
    }

    /// Each backup that counts, in no order, with its image as it was read and checked.
    /// An image lives only as long as the caller holds on to it.
    fn counted_each(
        &self,
    ) -> Result<impl Iterator<Item = (BackupMeta, Vec<u8>)> + '_, std::io::Error> {
        Ok(self
            .meta_paths()?
            .into_iter()
            .filter_map(|path| self.counted_at(&path)))
    }

    /// The backups that count, newest first, each with its image as it was read and
    /// checked. A caller that needs the image uses these bytes and does not read the
    /// file again.
    fn counted(&self) -> Result<Vec<(BackupMeta, Vec<u8>)>, std::io::Error> {
        let mut out: Vec<(BackupMeta, Vec<u8>)> = self.counted_each()?.collect();
        out.sort_by_key(|(meta, _)| newest_first(meta));
        Ok(out)
    }

    /// The backup that the metadata file at `meta_path` stands for, with its image, if
    /// it counts. A link at the metadata path is not followed and does not count.
    fn counted_at(&self, meta_path: &Path) -> Option<(BackupMeta, Vec<u8>)> {
        self.looked_at(meta_path, &read_regular_file_not_a_link)
            .ok()
    }

    /// The backup that the metadata file at `meta_path` stands for, with its image, or
    /// what kept it from being one. Files are read by `read`. What keeps metadata that
    /// is there from counting is said in the log; that there is none is not.
    ///
    /// A file that could not be read is kept apart from one that was read and found
    /// wanting. The second is known not to be a backup. The first is not known to be
    /// anything.
    fn looked_at(
        &self,
        meta_path: &Path,
        read: &ReadAFile<'_>,
    ) -> Result<(BackupMeta, Vec<u8>), NoBackupAt> {
        let named = meta_path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        let data = match read(meta_path, META_LIMIT) {
            Ok(data) => data,
            Err(ReadRefused::Unreadable(gone)) if gone.kind() == std::io::ErrorKind::NotFound => {
                return Err(NoBackupAt::NoMetadata);
            }
            Err(refused) => {
                tracing::warn!(
                    metadata = %named,
                    reason = %refused,
                    "backup metadata is skipped: it could not be read"
                );
                return Err(match refused {
                    ReadRefused::NotAFile
                    | ReadRefused::TargetGone
                    | ReadRefused::TooLong { .. } => NoBackupAt::DoesNotCount,
                    unreadable_or_not_yet_known => NoBackupAt::Unread {
                        cause: UnreadBackup::Metadata(unreadable_or_not_yet_known),
                        names: None,
                    },
                });
            }
        };
        let Ok(meta) = serde_json::from_slice::<BackupMeta>(&data) else {
            tracing::warn!(metadata = %named, "backup metadata is skipped: it does not parse");
            return Err(NoBackupAt::DoesNotCount);
        };
        let checked = if named == meta.id {
            self.image_read_by(&meta, read)
        } else {
            Err(NotCounted::NotItsName.into())
        };
        match checked {
            Ok(image) => Ok((meta, image)),
            Err(ImageNotGiven::Refused(refused)) => {
                let cause = UnreadBackup::Image(refused);
                tracing::warn!(
                    metadata = %named,
                    backup_id = %meta.id,
                    reason = %cause,
                    "backup metadata does not count as a backup"
                );
                Err(NoBackupAt::Unread {
                    cause,
                    names: Some(meta.header),
                })
            }
            Err(ImageNotGiven::Wanting(why)) => {
                tracing::warn!(
                    metadata = %named,
                    backup_id = %meta.id,
                    reason = %why,
                    "backup metadata does not count as a backup"
                );
                Err(NoBackupAt::DoesNotCount)
            }
        }
    }

    /// Pre-write backup gate for a write on `profile` and `line`. The backup that stands
    /// behind such a write counts and has a save under that profile on that line. Of
    /// those, it is the one most lately saved on that line. Only the prod profile needs
    /// one (v2.9); on the others the write goes ahead without, and the backup is still
    /// named when there is one.
    ///
    /// The gate asks one thing of the saves on record ([`BackupMeta::saves`]): is there
    /// one under `profile` on `line`. A backup taken on the simulator never stands for
    /// the unit, and a backup of a unit never stands for the simulator. A backup taken
    /// only under other profiles never stands for a write on prod, so a backup from
    /// before a switch to prod is not enough. What a backup was saved as later, under
    /// another profile or on the other line, takes nothing from such a save: the bytes
    /// are the same at every save. The fields of the latest save play no part.
    /// Whether a backup has a header plays no part either, because no write sends one.
    /// The gate takes no backup itself.
    ///
    /// # Errors
    ///
    /// On every profile: whatever [`BackupStore::list`] returns when the directory cannot
    /// be listed. On the prod profile only: [`BackupError::NoBackupForWrite`] when no
    /// backup counts; [`BackupError::NoSerialBackup`] or [`BackupError::NoSimulatorBackup`]
    /// when none that counts was ever saved on `line`; [`BackupError::NoProdProfileBackup`]
    /// when some were, and none of them under the prod profile on that line.
    pub fn require_backup_for_write(
        &self,
        profile: Profile,
        line: TransportKind,
    ) -> Result<BackupForWrite, BackupError> {
        let wanted = BackupLine::from(line);
        match self.search_backup_for_write(profile, wanted)? {
            Ok(found) => Ok(found),
            Err(_) if profile != Profile::Prod => Ok(BackupForWrite::none(profile, wanted)),
            Err(why) => Err(why.refusal(wanted)),
        }
    }

    /// The backup a write on `profile` and `line` names: the one
    /// [`Self::require_backup_for_write`] accepts, or none where none counts. No write
    /// needs a backup (#197: the owner keeps full backups of the unit and asked for the
    /// slowdowns to go), so the lack of one refuses nothing.
    ///
    /// # Errors
    ///
    /// Whatever [`BackupStore::list`] returns when the directory cannot be listed.
    pub fn backup_named_for_write(
        &self,
        profile: Profile,
        line: TransportKind,
    ) -> Result<BackupForWrite, BackupError> {
        let wanted = BackupLine::from(line);
        Ok(self
            .search_backup_for_write(profile, wanted)?
            .unwrap_or_else(|_| BackupForWrite::none(profile, wanted)))
    }

    /// The search both [`Self::require_backup_for_write`] and
    /// [`Self::backup_named_for_write`] make: of the backups that count and have a save
    /// under `profile` on `wanted`, the one most lately saved on that line, or why there
    /// is none. Whether the lack of one refuses the write is for the caller to say. The
    /// outer error is a failure to list the backups.
    fn search_backup_for_write(
        &self,
        profile: Profile,
        wanted: BackupLine,
    ) -> Result<Result<BackupForWrite, MissingBackup>, BackupError> {
        let counted = self.list_with_labels()?;
        let none_at_all = counted.is_empty();
        let mut on_the_line: Vec<(u64, BackupMeta, Option<String>)> = counted
            .into_iter()
            .filter_map(|(meta, label)| Some((self.last_saved_on(&meta, wanted)?, meta, label)))
            .collect();
        on_the_line.sort_by_key(|(saved_at, _meta, _label)| std::cmp::Reverse(*saved_at));
        let none_on_the_line = on_the_line.is_empty();
        let accepted = on_the_line
            .into_iter()
            .map(|(_saved_at, meta, label)| (meta, label))
            .find(|(meta, _label)| self.was_taken_under_on(meta, profile, wanted));
        Ok(match accepted {
            Some((backup, label)) => Ok(BackupForWrite {
                profile,
                line: wanted,
                backup: Some(backup),
                label,
            }),
            None if none_at_all => Err(MissingBackup::AtAll),
            None if none_on_the_line => Err(MissingBackup::OnTheLine),
            None => Err(MissingBackup::UnderTheProfile),
        })
    }

    /// The caller-ID digest of the latest Production backup taken on `line`, worked out
    /// from that backup's image and never taken from its metadata. It is of table bodies
    /// only, so a headerless backup can supply it. `None` when there is no Production
    /// backup of that line.
    ///
    /// The latest Production backup is the one that was last saved in Production mode
    /// on `line`, by the time of that save. A later save of the same image in Testing
    /// mode does not take it away, and does not make it newer either: an image that was
    /// saved in Production mode long ago and again in Testing mode today is still as old
    /// a Production backup as it was. A save on the other line is passed over, however
    /// new it is: its tables were not read from this line. The profile plays no part.
    ///
    /// # Errors
    ///
    /// [`BackupError::Io`] when the directory cannot be read: that is not the same as
    /// having no backup. When the latest such backup's image does not decode, the error
    /// is why: an older backup never answers for it.
    pub fn latest_prod_caller_id_digest(
        &self,
        line: TransportKind,
    ) -> Result<Option<String>, BackupError> {
        let wanted = BackupLine::from(line);
        let latest = self
            .counted()?
            .into_iter()
            .filter_map(|(meta, image)| {
                let saved_at = self.last_saved_in_production_on(&meta, wanted)?;
                Some((saved_at, meta, image))
            })
            .min_by_key(|(saved_at, _meta, _image)| std::cmp::Reverse(*saved_at));
        latest
            .map(|(_saved_at, meta, image)| caller_id_digest_in(&image, meta.header))
            .transpose()
    }

    /// Reads every table, with whole-attempt retries on transient failures. `sleep` waits
    /// between attempts, in milliseconds; the daemon passes [`wait_between_attempts`].
    pub fn read_full_backup(
        client: &mut Client<AnyTransport>,
        password: &str,
        sleep: &mut dyn FnMut(u64),
    ) -> Result<HashMap<u8, Vec<u8>>, BackupError> {
        let ids: Vec<u8> = TABLES.iter().map(|spec| spec.id).collect();
        match read_tables(client, password, &ids, sleep) {
            Ok(read) => {
                log_failed_attempts(&read.attempts);
                if let Err(e) = client.end_binary() {
                    tracing::warn!(
                        error_kind = e.kind(),
                        "end-binary after the backup read failed; the lease release ends the session"
                    );
                }
                Ok(read.tables.into_iter().collect())
            }
            Err(failure) => {
                log_failed_attempts(&failure.attempts);
                if failed_in_sign_on(&failure) {
                    crate::transport::log_login_failure(client, &failure.error);
                }
                tracing::warn!(
                    attempts = failure.attempts.len(),
                    basis = ?failure.basis,
                    error_kind = failure.error.kind(),
                    "backup read failed"
                );
                let attempts = failure.attempts.len();
                Err(match failure.disposition() {
                    Disposition::Transient => BackupError::RetriesExhausted {
                        attempts,
                        last: failure.error,
                    },
                    Disposition::Definitive => BackupError::Protocol(failure.error),
                })
            }
        }
    }

    /// What is at `path` before an image of the kind `header` is saved there, whose
    /// hash is `hash` and whose tables have the digest `tables_sha256`.
    fn on_disk(
        path: &Path,
        header: BackupHeader,
        hash: &str,
        tables_sha256: &str,
    ) -> Result<OnDisk, BackupError> {
        match std::fs::read(path) {
            Ok(found) => {
                let its_tables = tables_sha256_in(&found, header).ok();
                let found = FoundOnDisk {
                    hash: &hex::encode(Sha256::digest(&found)),
                    tables_sha256: its_tables.as_deref(),
                };
                OnDisk::of(Some(found), hash, tables_sha256)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                OnDisk::of(None, hash, tables_sha256)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Takes back what a failed save may have left, when nothing was at the data path
    /// before it. A write can fail after its file is already in place (the directory
    /// sync that follows the rename), so both files are taken back whichever of them
    /// failed. The order is fixed: the metadata is removed, the directory is synced, and
    /// only then is the image removed. If the metadata cannot be removed, or its removal
    /// cannot be made to last, the image is kept: metadata that may come back must find
    /// its image. [`BackupStore::list`] does not count metadata without its image in
    /// any case; this order means none is left to find. An image that an earlier save
    /// committed is never touched, and neither is its metadata.
    fn take_back(before: OnDisk, saving: &Saving<'_>, files: &Files<'_>) {
        if before != OnDisk::Nothing {
            return;
        }
        match (files.remove_committed)(saving.meta_path) {
            Removal::Gone => crate::discard::remove_leftover_best_effort(saving.path),
            Removal::MayRemain => tracing::warn!(
                backup_id = saving.id,
                "the metadata of a failed save could not be removed for good, so its image is kept"
            ),
        }
    }

    /// Saves a verified image and its metadata, under the id cut from the digest of its
    /// tables. A backup of the same tables that is already saved and counts is the same
    /// backup, and its metadata is written again: the time, the line, the mode and the
    /// profile are those of this save, and the saves before it are kept beside them (see
    /// [`BackupMeta::saves`]). What becomes of its image depends on its kind:
    ///
    /// - A stored image whose header is generated stands. It is not written again, and
    ///   the metadata goes on describing the stored file.
    /// - A stored image of a kind from before headers were generated gives way to this
    ///   one. The generated `.dbh` is written and made to last first, and only then is
    ///   the metadata written, which moves the record to it. The old file is not
    ///   rewritten, and where it has another name it is not removed either: prune
    ///   removes every image file named for an id. A save that is cut short between
    ///   the two writes leaves the backup counting by its old file, and the next save
    ///   of the same tables finishes the move. Where the old file is a `.dbh` too, the
    ///   new one takes its place, and a save cut short there leaves a record that does
    ///   not count until the next save starts it again with that save alone.
    ///
    /// A failure never removes an image that an earlier save committed. A save that
    /// fails with nothing saved before it leaves neither an image nor metadata behind.
    ///
    /// # Errors
    ///
    /// - [`BackupError::SavedBackupUnread`] when the record already under the id, or the
    ///   image it names, cannot be read for a reason that says nothing of what they
    ///   hold. The saves on record are then not known, and nothing is written rather
    ///   than write over them. The error says which of the two files was not read and
    ///   why. Metadata that is not there, or that was read and does not count, does not
    ///   stop a save, and neither does a record whose image is gone.
    /// - [`BackupError::IdInUse`] when what is already under the id is a backup of other
    ///   tables.
    /// - [`BackupError::SavedBackupUndecodable`] when what is already under the id counts
    ///   and its tables cannot be made out. Only an image from before tables were listed
    ///   counts without being decoded, so this takes such an image whose id is also the
    ///   start of this digest.
    pub fn save_verified(
        &self,
        image: &BackupImage,
        goliath: &GoliathQueue,
        taken: Taken,
    ) -> Result<BackupMeta, BackupError> {
        self.save_with(image, goliath, taken, &Files::committed())
    }

    /// As [`BackupStore::save_verified`], and the backups named in `in_use` are not pruned
    /// to make room, whatever their age. They are kept in addition to the newest
    /// [`DEFAULT_BACKUP_KEEP`], so that a restore that goes by a recorded id finds it.
    ///
    /// It gives the record with the label the stored file holds ([`Saved`]), which is
    /// what a caller that asked for the backup is told.
    pub fn save_verified_keeping(
        &self,
        image: &BackupImage,
        goliath: &GoliathQueue,
        taken: Taken,
        in_use: &[String],
    ) -> Result<Saved, BackupError> {
        self.save_with_keeping(image, goliath, taken, &Files::committed(), in_use)
    }

    fn save_with(
        &self,
        image: &BackupImage,
        goliath: &GoliathQueue,
        taken: Taken,
        files: &Files<'_>,
    ) -> Result<BackupMeta, BackupError> {
        self.save_with_keeping(image, goliath, taken, files, &[])
            .map(|saved| saved.meta)
    }

    fn save_with_keeping(
        &self,
        image: &BackupImage,
        goliath: &GoliathQueue,
        taken: Taken,
        files: &Files<'_>,
        in_use: &[String],
    ) -> Result<Saved, BackupError> {
        if image.tables.is_empty() {
            return Err(BackupError::NoTablesListed);
        }
        check_manifest(&image.bytes, BackupImage::HEADER, &image.tables)?;
        let caller_id_digest = caller_id_digest_in(&image.bytes, BackupImage::HEADER)?;
        let tables_sha256 = tables_sha256_in(&image.bytes, BackupImage::HEADER)?;
        let id = id_of(&tables_sha256);
        let hash = hex::encode(Sha256::digest(&image.bytes));
        let path = self.image_path(&id, BackupImage::HEADER);
        let meta_path = self.meta_path(&id);
        let saving = Saving {
            id: &id,
            path: &path,
            meta_path: &meta_path,
        };
        let before = Self::on_disk(&path, BackupImage::HEADER, &hash, &tables_sha256)?;
        let stored = self.stored_under(&saving, &tables_sha256, files.read)?;
        let created_at_ms = now_ms();
        let this = Save {
            at_ms: created_at_ms,
            line: taken.line,
            operational_mode: Some(taken.operational_mode),
            profile: taken.profile,
        };
        let stands = stored
            .as_ref()
            .filter(|stored| !stored.meta.header.is_from_before_headers_were_generated());
        if stands.is_none() && before != OnDisk::ThisImage {
            if let Err(e) = (files.write)(&path, &image.bytes) {
                match (&stored, before) {
                    (None, _) => Self::take_back(before, &saving, files),
                    (Some(_), OnDisk::Nothing) => {
                        crate::discard::remove_leftover_best_effort(&path);
                    }
                    (Some(_), OnDisk::ThisImage | OnDisk::Stray) => {}
                }
                return Err(e.into());
            }
        }
        let its_image = match stands {
            Some(stored) => StoredImage {
                bytes: stored.meta.bytes,
                sha256: stored.meta.sha256.clone(),
                generator: stored.meta.generator,
                label: stored.label.clone(),
            },
            None => StoredImage {
                bytes: image.bytes.len() as u64,
                sha256: hash,
                generator: Some(GENERATOR_VERSION),
                label: label_in(&image.bytes, BackupImage::HEADER),
            },
        };
        let saves = match &stored {
            Some(stored) => self.saves_after(&stored.meta, this),
            None => vec![this],
        };
        let meta = BackupMeta {
            id: id.clone(),
            created_at_ms,
            bytes: its_image.bytes,
            sha256: its_image.sha256,
            tables_sha256: Some(tables_sha256),
            path: path.clone(),
            caller_id_digest: Some(caller_id_digest),
            operational_mode: Some(taken.operational_mode),
            header: BackupImage::HEADER,
            generator: its_image.generator,
            tables: image.tables.clone(),
            line: Some(taken.line),
            profile: Some(taken.profile),
            saves,
        };
        let saved = serde_json::to_vec_pretty(&meta)
            .map_err(BackupError::from)
            .and_then(|json| Ok((files.write)(&meta_path, &json)?));
        if let Err(e) = saved {
            if stored.is_none() {
                Self::take_back(before, &saving, files);
            }
            return Err(e);
        }
        goliath.enqueue_copy(&meta, &path);
        self.prune_to_keep(DEFAULT_BACKUP_KEEP, in_use)?;
        Ok(Saved {
            meta,
            label: its_image.label,
        })
    }

    fn prune_to_keep(&self, keep: usize, in_use: &[String]) -> Result<(), BackupError> {
        let list = self.list()?;
        let mut kept = 0;
        for old in list {
            if kept < keep {
                kept += 1;
                continue;
            }
            if in_use.contains(&old.id) {
                continue;
            }
            crate::discard::remove_pruned_backup_best_effort(
                &self.image_paths(&old.id),
                &self.meta_path(&old.id),
            );
        }
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

pub fn goliath_status(meta: &BackupMeta, goliath: &GoliathQueue) -> GoliathCopyStatus {
    goliath.status(&meta.id)
}

#[cfg(all(test, feature = "inprocess-sim"))]
mod save_tests {
    use super::{
        id_of, image_from_wire, label_in, tables_sha256, tables_sha256_in, BackupError,
        BackupHeader, BackupImage, BackupLine, BackupMeta, BackupStore, Files, FoundOnDisk,
        ImageNotGiven, NoBackupAt, NotCounted, OnDisk, ReadRefused, Save, Saved, Saving,
        StoredBackup, TableDigest, Taken, UnreadBackup, DBH_EXTENSION, ID_HEX_DIGITS,
        WIRE_EXTENSION,
    };
    use crate::atomic_write::Removal;
    use crate::config::TransportKind;
    use crate::goliath::GoliathQueue;
    use crate::test_chain::chain_walk;
    use kxprov_api::{OperationalMode, Profile};
    use kxtd1232::dbh_header::{self, Label, DEFAULT_LABEL, GENERATOR_VERSION, LABEL_LEN};
    use kxtd1232::{dbh_image, wire_image};
    use kxtd1232_sim::synthetic_db;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    type TestError = Box<dyn std::error::Error>;
    type TestResult = Result<(), TestError>;

    struct Fixture {
        _dir: tempfile::TempDir,
        store: BackupStore,
        goliath: GoliathQueue,
    }

    fn fixture() -> Result<Fixture, TestError> {
        fixture_at_home_on(Profile::Prod)
    }

    /// How a read was refused, in a form two of which can be compared. A refusal can
    /// hold an I/O error, which cannot be compared; here it is told by its kind.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Refused {
        Unreadable(ErrorKind),
        TargetGone,
        NotAFile,
        TooLong,
        NotKnownHere,
    }

    impl From<&ReadRefused> for Refused {
        fn from(refused: &ReadRefused) -> Self {
            match refused {
                ReadRefused::Unreadable(error) => Self::Unreadable(error.kind()),
                ReadRefused::TargetGone => Self::TargetGone,
                ReadRefused::NotAFile => Self::NotAFile,
                ReadRefused::TooLong { .. } => Self::TooLong,
                _ => Self::NotKnownHere,
            }
        }
    }

    /// What a look at a backup found, in a form two of which can be compared.
    #[derive(Debug, PartialEq, Eq)]
    enum Found {
        ABackup(Box<BackupMeta>, Vec<u8>),
        NoMetadata,
        DoesNotCount,
        MetadataNotRead(Refused),
        ImageNotRead(Refused),
    }

    impl From<Result<(BackupMeta, Vec<u8>), NoBackupAt>> for Found {
        fn from(looked: Result<(BackupMeta, Vec<u8>), NoBackupAt>) -> Self {
            match looked {
                Ok((meta, image)) => Self::ABackup(Box::new(meta), image),
                Err(NoBackupAt::NoMetadata) => Self::NoMetadata,
                Err(NoBackupAt::DoesNotCount) => Self::DoesNotCount,
                Err(NoBackupAt::Unread {
                    cause: UnreadBackup::Metadata(refused),
                    ..
                }) => Self::MetadataNotRead(Refused::from(&refused)),
                Err(NoBackupAt::Unread {
                    cause: UnreadBackup::Image(refused),
                    ..
                }) => Self::ImageNotRead(Refused::from(&refused)),
            }
        }
    }

    impl BackupStore {
        /// The image `meta` records, as the store reads it when it lists its backups, or
        /// the reason it was read and found wanting.
        ///
        /// # Errors
        ///
        /// The refusal, when the read of the image was refused. That is no reason of
        /// that kind: nothing is known of an image that was not read.
        fn image_of(&self, meta: &BackupMeta) -> Result<Result<Vec<u8>, NotCounted>, ReadRefused> {
            match self.image_read_by(meta, &super::read_regular_file_not_a_link) {
                Ok(image) => Ok(Ok(image)),
                Err(ImageNotGiven::Wanting(why)) => Ok(Err(why)),
                Err(ImageNotGiven::Refused(refused)) => Err(refused),
            }
        }

        /// How the read of the image `meta` records was refused, if it was.
        fn image_refused_of(&self, meta: &BackupMeta) -> Option<Refused> {
            self.image_of(meta).err().as_ref().map(Refused::from)
        }
    }

    /// A store in the data directory of a daemon whose config names `home`.
    fn fixture_at_home_on(home: Profile) -> Result<Fixture, TestError> {
        let dir = tempfile::tempdir()?;
        Ok(Fixture {
            store: BackupStore::new(dir.path().join("backups"), home)?,
            goliath: GoliathQueue::new(dir.path().join("goliath"))?,
            _dir: dir,
        })
    }

    /// The image a save is given of the synthetic unit's tables.
    fn image() -> Result<BackupImage, TestError> {
        Ok(image_from_wire(&synthetic_db(), &Label::default())?)
    }

    /// A file a store keeps a unit's tables in: its bytes, the kind of file it is, and
    /// the tables in it. A save writes the generated kind and no other. The other three
    /// are what a daemon from before headers were generated stored, and are still read.
    #[derive(Debug, Clone)]
    struct Kept {
        bytes: Vec<u8>,
        header: BackupHeader,
        tables: Vec<TableDigest>,
    }

    /// What stands in these tests for a header this tool did not generate: every byte
    /// of the header after the label is this one.
    const A_HEADER_BYTE_NOT_GENERATED: u8 = 0x5A;

    /// The tables `wire` as a file of the kind `header`. A `.dbh` of a kind from before
    /// headers were generated is the generated file with another header: the tables in
    /// a `.dbh` are read from behind its header, whatever the header says.
    fn kept_of(wire: &HashMap<u8, Vec<u8>>, header: BackupHeader) -> Result<Kept, TestError> {
        let generated = image_from_wire(wire, &Label::default())?;
        let bytes = match header {
            BackupHeader::Generated => generated.bytes,
            BackupHeader::Simulator | BackupHeader::Unit => {
                let mut bytes = generated.bytes;
                bytes
                    .get_mut(LABEL_LEN..dbh_image::HEADER_LEN)
                    .ok_or("a file shorter than its header")?
                    .fill(A_HEADER_BYTE_NOT_GENERATED);
                bytes
            }
            BackupHeader::None => wire_image::encode(|id| wire.get(&id).map(Vec::as_slice))?,
        };
        Ok(Kept {
            bytes,
            header,
            tables: generated.tables,
        })
    }

    /// The synthetic unit's tables as a file of the kind `header`.
    fn kept(header: BackupHeader) -> Result<Kept, TestError> {
        kept_of(&synthetic_db(), header)
    }

    const KINDS_FROM_BEFORE_HEADERS_WERE_GENERATED: [BackupHeader; 3] = [
        BackupHeader::Simulator,
        BackupHeader::None,
        BackupHeader::Unit,
    ];

    /// The tables of a unit that is not the synthetic one: the first byte of `table`
    /// is another. Its backups are other backups, under another id. Units changed in
    /// different tables differ from each other as well.
    fn tables_changed_in(table: u8) -> Result<HashMap<u8, Vec<u8>>, TestError> {
        let mut wire = synthetic_db();
        let changed = wire.get_mut(&table).ok_or("no such table")?;
        *changed.first_mut().ok_or("an empty table")? ^= 0xFF;
        Ok(wire)
    }

    fn is_metadata(path: &Path) -> bool {
        path.extension()
            .is_some_and(|extension| extension == "meta")
    }

    fn no_room_for_the_metadata(path: &Path, data: &[u8]) -> std::io::Result<()> {
        if is_metadata(path) {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        }
        crate::atomic_write::write_committed(path, data)
    }

    const NOT_DURABLE_REASON: &str = "this is what a committed write reports when its \
        rename succeeded and the directory sync after it failed: an error, with the new \
        file already in place";

    fn not_durable() -> std::io::Error {
        std::io::Error::other(NOT_DURABLE_REASON)
    }

    fn no_room_for_the_image(path: &Path, data: &[u8]) -> std::io::Result<()> {
        if is_metadata(path) {
            return crate::atomic_write::write_committed(path, data);
        }
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
    }

    fn the_metadata_lands_but_is_not_durable(path: &Path, data: &[u8]) -> std::io::Result<()> {
        crate::atomic_write::write_committed(path, data)?;
        if is_metadata(path) {
            return Err(not_durable());
        }
        Ok(())
    }

    fn the_image_lands_but_is_not_durable(path: &Path, data: &[u8]) -> std::io::Result<()> {
        crate::atomic_write::write_committed(path, data)?;
        if is_metadata(path) {
            return Ok(());
        }
        Err(not_durable())
    }

    /// The line the saves of these tests are taken on where a test does not say. A
    /// generated image is the same file on either line, so the line is the save's to
    /// say and not the image's.
    const THE_LINE: BackupLine = BackupLine::Simulator;

    /// The line a file of this kind was stored from by the daemon that stored it: the
    /// simulator's header on the simulator, no header or the unit's on the serial
    /// line. A generated file says nothing of its line, and is on [`THE_LINE`] here.
    fn line_of(kept: &Kept) -> BackupLine {
        match kept.header {
            BackupHeader::Simulator => BackupLine::Simulator,
            BackupHeader::None | BackupHeader::Unit => BackupLine::Serial,
            BackupHeader::Generated => THE_LINE,
        }
    }

    fn taken(mode: OperationalMode) -> Taken {
        Taken {
            line: THE_LINE,
            operational_mode: mode,
            profile: Profile::Prod,
        }
    }

    /// Puts `kept` in the store as the daemon that stored files of its kind did, saved
    /// the way `taken` says, and gives its metadata.
    ///
    /// A generated file is saved, as any backup is now. A file of another kind is put
    /// there by hand, because no save writes one any more: its metadata is what a save
    /// of the same tables records, with the path, the length, the hash and the kind of
    /// that file and no generator. That is the record of a daemon from after the digest
    /// of the tables was recorded and before headers were generated.
    fn stored(fx: &Fixture, kept: &Kept, taken: Taken) -> Result<BackupMeta, TestError> {
        let as_a_save_is_given_it = BackupImage {
            bytes: kept.bytes.clone(),
            tables: kept.tables.clone(),
        };
        if kept.header == BackupHeader::Generated {
            return Ok(fx
                .store
                .save_verified(&as_a_save_is_given_it, &fx.goliath, taken)?);
        }
        let elsewhere = fixture_at_home_on(fx.store.home)?;
        let generated = image_from_wire(
            &super::tables_in(&kept.bytes, kept.header)?,
            &Label::default(),
        )?;
        let as_saved_now = elsewhere
            .store
            .save_verified(&generated, &elsewhere.goliath, taken)?;
        let meta = BackupMeta {
            path: fx.store.image_path(&as_saved_now.id, kept.header),
            bytes: u64::try_from(kept.bytes.len())?,
            sha256: hex::encode(Sha256::digest(&kept.bytes)),
            header: kept.header,
            generator: None,
            ..as_saved_now
        };
        std::fs::write(&meta.path, &kept.bytes)?;
        rewritten(fx, &meta)?;
        Ok(meta)
    }

    fn stored_for_production(fx: &Fixture, kept: &Kept) -> Result<BackupMeta, TestError> {
        stored(
            fx,
            kept,
            Taken {
                line: line_of(kept),
                operational_mode: OperationalMode::Production,
                profile: Profile::Prod,
            },
        )
    }

    fn save_through(
        fx: &Fixture,
        image: &BackupImage,
        write: &dyn Fn(&Path, &[u8]) -> std::io::Result<()>,
    ) -> Result<BackupMeta, BackupError> {
        fx.store.save_with(
            image,
            &fx.goliath,
            taken(OperationalMode::Production),
            &Files {
                write,
                ..Files::committed()
            },
        )
    }

    fn save(fx: &Fixture, image: &BackupImage) -> Result<BackupMeta, BackupError> {
        fx.store
            .save_verified(image, &fx.goliath, taken(OperationalMode::Testing))
    }

    fn save_with_no_room_for_the_metadata(
        fx: &Fixture,
        image: &BackupImage,
    ) -> Result<BackupMeta, BackupError> {
        fx.store.save_with(
            image,
            &fx.goliath,
            taken(OperationalMode::Production),
            &Files {
                write: &no_room_for_the_metadata,
                ..Files::committed()
            },
        )
    }

    fn nothing_counts(fx: &Fixture) -> TestResult {
        assert!(fx.store.list()?.is_empty());
        for line in [TransportKind::Sim, TransportKind::Serial] {
            assert_eq!(
                fx.store.latest_prod_caller_id_digest(line)?,
                None,
                "{line:?}"
            );
            let gate = fx.store.require_backup_for_write(Profile::Prod, line);
            assert!(
                matches!(gate, Err(BackupError::NoBackupForWrite)),
                "{line:?}: {gate:?}"
            );
        }
        Ok(())
    }

    fn nothing_is_left_or_listed(fx: &Fixture) -> TestResult {
        assert_eq!(std::fs::read_dir(fx.store.dir())?.count(), 0);
        nothing_counts(fx)
    }

    fn meta_path_of(fx: &Fixture, saved: &BackupMeta) -> std::path::PathBuf {
        fx.store.dir().join(format!("{}.meta", saved.id))
    }

    fn save_for_production(fx: &Fixture, image: &BackupImage) -> Result<BackupMeta, BackupError> {
        fx.store
            .save_verified(image, &fx.goliath, taken(OperationalMode::Production))
    }

    /// The synthetic unit's tables as every kind of file a store can hold them in: the
    /// one a save writes, and the three an older daemon stored.
    fn every_kind_of_image() -> Result<[Kept; 4], TestError> {
        Ok([
            kept(BackupHeader::Generated)?,
            kept(BackupHeader::Simulator)?,
            kept(BackupHeader::None)?,
            kept(BackupHeader::Unit)?,
        ])
    }

    fn last_byte_changed(bytes: &[u8]) -> Result<Vec<u8>, TestError> {
        let mut changed = bytes.to_vec();
        *changed.last_mut().ok_or("an empty image")? ^= 0x01;
        Ok(changed)
    }

    #[test]
    fn a_first_save_whose_metadata_landed_but_is_not_durable_leaves_no_backup_listed() -> TestResult
    {
        let image = image()?;
        let fx = fixture()?;
        let failed = save_through(&fx, &image, &the_metadata_lands_but_is_not_durable);
        assert!(matches!(failed, Err(BackupError::Io(_))), "{failed:?}");
        nothing_is_left_or_listed(&fx)?;
        Ok(())
    }

    #[test]
    fn a_first_save_whose_image_landed_but_is_not_durable_leaves_nothing() -> TestResult {
        let image = image()?;
        let fx = fixture()?;
        let failed = save_through(&fx, &image, &the_image_lands_but_is_not_durable);
        assert!(matches!(failed, Err(BackupError::Io(_))), "{failed:?}");
        nothing_is_left_or_listed(&fx)?;
        Ok(())
    }

    #[test]
    fn an_identical_second_save_whose_metadata_landed_but_is_not_durable_keeps_the_backup_whole(
    ) -> TestResult {
        let image = image()?;
        let fx = fixture()?;
        let first = save(&fx, &image)?;
        let inode = std::fs::metadata(&first.path)?.ino();

        let failed = save_through(&fx, &image, &the_metadata_lands_but_is_not_durable);
        assert!(matches!(failed, Err(BackupError::Io(_))), "{failed:?}");
        let listed = fx.store.list()?;
        let [kept] = listed.as_slice() else {
            return Err(format!("expected one backup, found {}", listed.len()).into());
        };
        assert_eq!(kept.id, first.id);
        assert_eq!(std::fs::read(&kept.path)?, image.bytes);
        assert_eq!(std::fs::metadata(&kept.path)?.ino(), inode);
        Ok(())
    }

    #[test]
    fn a_failed_first_save_takes_an_orphaned_metadata_file_with_it() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let saved = save(&fx, &image)?;
        std::fs::remove_file(&saved.path)?;
        assert!(
            fx.store.list()?.is_empty(),
            "metadata with no image behind it is not listed"
        );
        assert!(meta_path_of(&fx, &saved).exists());

        assert!(save_through(&fx, &image, &the_image_lands_but_is_not_durable).is_err());
        nothing_is_left_or_listed(&fx)?;
        Ok(())
    }

    #[test]
    fn a_backup_counts_while_its_image_is_the_one_that_was_saved() -> TestResult {
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            assert_eq!(fx.store.image_of(&saved)?, Ok(image.bytes.clone()));
            let of_its_tables = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
            assert_eq!(saved.caller_id_digest.as_ref(), Some(&of_its_tables));
            assert_eq!(fx.store.list()?, vec![saved]);
            for line in [TransportKind::Sim, TransportKind::Serial] {
                assert_eq!(
                    fx.store.latest_prod_caller_id_digest(line)?,
                    (BackupLine::from(line) == line_of(&image)).then(|| of_its_tables.clone()),
                    "{:?} {line:?}: on the line it was taken on and on no other",
                    image.header
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_backup_whose_image_is_gone_counts_for_nothing() -> TestResult {
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            std::fs::remove_file(&saved.path)?;
            assert_eq!(
                fx.store.image_refused_of(&saved),
                Some(Refused::Unreadable(ErrorKind::NotFound))
            );
            nothing_counts(&fx)?;
            assert!(
                meta_path_of(&fx, &saved).exists(),
                "metadata that does not count is left where it is"
            );
        }
        Ok(())
    }

    #[test]
    fn a_backup_whose_image_was_changed_counts_for_nothing() -> TestResult {
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            std::fs::write(&saved.path, last_byte_changed(&image.bytes)?)?;
            assert_eq!(fx.store.image_of(&saved)?, Err(NotCounted::ImageChanged));
            nothing_counts(&fx)?;

            std::fs::write(&saved.path, &image.bytes)?;
            assert_eq!(
                fx.store.list()?,
                vec![saved],
                "and counts again once it is back"
            );
        }
        Ok(())
    }

    #[test]
    fn what_is_at_the_image_path_says_why_a_backup_does_not_count() -> TestResult {
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            let whole = image.bytes.as_slice();
            let (_, cut) = whole.split_last().ok_or("an empty image")?;
            let longer = [whole, [0u8].as_slice()].concat();

            std::fs::write(&saved.path, cut)?;
            assert_eq!(
                fx.store.image_of(&saved)?,
                Err(NotCounted::ImageTooShort),
                "cut short"
            );
            std::fs::write(&saved.path, &longer)?;
            assert_eq!(
                fx.store.image_refused_of(&saved),
                Some(Refused::TooLong),
                "one byte more"
            );
            std::fs::remove_file(&saved.path)?;
            assert_eq!(
                fx.store.image_refused_of(&saved),
                Some(Refused::Unreadable(ErrorKind::NotFound)),
                "removed"
            );
            std::os::unix::fs::symlink(fx.store.dir().join("nothing-here"), &saved.path)?;
            assert_eq!(
                fx.store.image_refused_of(&saved),
                Some(Refused::NotAFile),
                "a link to nothing"
            );
            std::fs::remove_file(&saved.path)?;
            let elsewhere = fx.store.dir().join("the-image-under-another-name");
            std::fs::write(&elsewhere, whole)?;
            std::os::unix::fs::symlink(&elsewhere, &saved.path)?;
            assert_eq!(
                fx.store.image_refused_of(&saved),
                Some(Refused::NotAFile),
                "a link to the very image that was saved"
            );
            std::fs::remove_file(&saved.path)?;
            std::fs::create_dir(&saved.path)?;
            assert_eq!(
                fx.store.image_refused_of(&saved),
                Some(Refused::NotAFile),
                "a directory"
            );
            nothing_counts(&fx)?;
        }
        Ok(())
    }

    #[test]
    fn an_image_path_that_cannot_be_looked_at_is_not_a_missing_image() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let saved = save_for_production(&fx, &image)?;
        let not_a_directory = BackupStore {
            dir: saved.path.clone(),
            home: Profile::Prod,
        };
        let kept_under_a_file = BackupMeta {
            path: not_a_directory.image_path(&saved.id, saved.header),
            ..saved
        };
        let refused = not_a_directory.image_refused_of(&kept_under_a_file);
        assert!(
            matches!(refused, Some(Refused::Unreadable(kind)) if kind != ErrorKind::NotFound),
            "{refused:?}"
        );
        Ok(())
    }

    #[test]
    fn an_unread_backup_says_which_file_it_was_and_what_kept_it_from_being_read() {
        let io = |kind: ErrorKind| ReadRefused::Unreadable(std::io::Error::from(kind));
        let denied = std::io::Error::from(ErrorKind::PermissionDenied);
        let said: [(UnreadBackup, String); 8] = [
            (
                UnreadBackup::Metadata(io(ErrorKind::PermissionDenied)),
                format!("its metadata cannot be read: {denied}"),
            ),
            (
                UnreadBackup::Metadata(ReadRefused::NotAFile),
                format!("its metadata was not read: {}", ReadRefused::NotAFile),
            ),
            (
                UnreadBackup::Image(io(ErrorKind::NotFound)),
                "its image is not there".into(),
            ),
            (
                UnreadBackup::Image(ReadRefused::NotAFile),
                "its image is not a regular file".into(),
            ),
            (
                UnreadBackup::Image(ReadRefused::TargetGone),
                "its image is not a regular file".into(),
            ),
            (
                UnreadBackup::Image(ReadRefused::TooLong { limit: 1 }),
                "its image is longer than any backup of its kind".into(),
            ),
            (
                UnreadBackup::Image(io(ErrorKind::PermissionDenied)),
                format!("its image cannot be read: {denied}"),
            ),
            (
                UnreadBackup::Image(io(ErrorKind::UnexpectedEof)),
                format!(
                    "its image cannot be read: {}",
                    std::io::Error::from(ErrorKind::UnexpectedEof)
                ),
            ),
        ];
        for (cause, in_these_words) in said {
            assert_eq!(cause.to_string(), in_these_words, "{cause:?}");
        }
    }

    fn rewritten(fx: &Fixture, meta: &BackupMeta) -> TestResult {
        std::fs::write(meta_path_of(fx, meta), serde_json::to_vec_pretty(meta)?)?;
        Ok(())
    }

    /// Puts `bytes` in the store by hand as an image of the kind `header`, in its own
    /// place, under metadata that hashes to those bytes and lists `tables`. The
    /// metadata is as a daemon wrote it before the digest of the tables was recorded:
    /// its id is the start of the file's own hash.
    fn placed_by_hand(
        fx: &Fixture,
        bytes: &[u8],
        header: BackupHeader,
        tables: &[TableDigest],
    ) -> Result<BackupMeta, TestError> {
        let sha256 = hex::encode(Sha256::digest(bytes));
        let id: String = sha256.chars().take(ID_HEX_DIGITS).collect();
        let meta = BackupMeta {
            path: fx.store.image_path(&id, header),
            id,
            created_at_ms: 1,
            bytes: u64::try_from(bytes.len())?,
            sha256,
            tables_sha256: None,
            caller_id_digest: None,
            operational_mode: Some(OperationalMode::Production),
            header,
            generator: None,
            tables: tables.to_vec(),
            line: None,
            profile: None,
            saves: Vec::new(),
        };
        std::fs::write(&meta.path, bytes)?;
        rewritten(fx, &meta)?;
        Ok(meta)
    }

    #[test]
    fn an_image_of_the_other_kind_does_not_count_whatever_its_metadata_says() -> TestResult {
        let with_a_header = kept(BackupHeader::Simulator)?;
        let headerless = kept(BackupHeader::None)?;
        assert!(headerless.bytes.len() < with_a_header.bytes.len());

        for header in KINDS_FROM_BEFORE_HEADERS_WERE_GENERATED {
            let image = kept(header)?;
            let fx = fixture()?;
            let of_its_own_kind = placed_by_hand(&fx, &image.bytes, image.header, &image.tables)?;
            assert_eq!(
                fx.store.image_of(&of_its_own_kind)?,
                Ok(image.bytes.clone()),
                "{:?}: what is placed by hand counts when it is what it says",
                image.header
            );
            assert_eq!(fx.store.list()?, vec![of_its_own_kind]);

            let fx = fixture()?;
            let whole = image.bytes.as_slice();
            let (_, cut) = whole.split_last().ok_or("an empty image")?;
            let cut_and_described_truly = placed_by_hand(&fx, cut, image.header, &image.tables)?;
            assert_eq!(
                fx.store.image_of(&cut_and_described_truly)?,
                Err(NotCounted::ImageTooShort),
                "{:?}: one byte short, under metadata that hashes to it",
                image.header
            );
            nothing_counts(&fx)?;
        }

        for header in [BackupHeader::Simulator, BackupHeader::Unit] {
            let fx = fixture()?;
            let wire_bytes_called_a_dbh =
                placed_by_hand(&fx, &headerless.bytes, header, &headerless.tables)?;
            assert_eq!(
                wire_bytes_called_a_dbh.path.extension(),
                Some(std::ffi::OsStr::new(DBH_EXTENSION))
            );
            assert_eq!(
                fx.store.image_of(&wire_bytes_called_a_dbh)?,
                Err(NotCounted::ImageTooShort),
                "{header:?}"
            );
            nothing_counts(&fx)?;
        }

        for header in [
            BackupHeader::Simulator,
            BackupHeader::Unit,
            BackupHeader::Generated,
        ] {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &headerless)?;
            let only_the_header_changed = BackupMeta {
                header,
                ..saved.clone()
            };
            rewritten(&fx, &only_the_header_changed)?;
            assert_eq!(
                fx.store.image_of(&only_the_header_changed)?,
                Err(NotCounted::NotItsPath),
                "{header:?}: a .wire whose metadata is edited to claim a header"
            );
            nothing_counts(&fx)?;

            let fx = fixture()?;
            let saved = stored_for_production(&fx, &headerless)?;
            let its_path_changed_too = BackupMeta {
                header,
                path: fx.store.image_path(&saved.id, header),
                ..saved.clone()
            };
            std::fs::rename(&saved.path, &its_path_changed_too.path)?;
            rewritten(&fx, &its_path_changed_too)?;
            assert_eq!(
                fx.store.image_of(&its_path_changed_too)?,
                Err(NotCounted::ImageTooShort),
                "{header:?}: and whose file is renamed to match is still wire bytes"
            );
            nothing_counts(&fx)?;
        }

        for of_a_dbh in [BackupHeader::Simulator, BackupHeader::Generated] {
            let fx = fixture()?;
            let dbh = kept(of_a_dbh)?;
            let dbh_bytes_called_a_wire =
                placed_by_hand(&fx, &dbh.bytes, BackupHeader::None, &dbh.tables)?;
            assert_eq!(
                dbh_bytes_called_a_wire.path.extension(),
                Some(std::ffi::OsStr::new(WIRE_EXTENSION))
            );
            assert_eq!(
                fx.store.image_refused_of(&dbh_bytes_called_a_wire),
                Some(Refused::TooLong),
                "{of_a_dbh:?}"
            );
            nothing_counts(&fx)?;
        }
        Ok(())
    }

    #[test]
    fn metadata_that_records_another_path_does_not_count_wherever_the_image_is() -> TestResult {
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            let outside = tempfile::tempdir()?;
            let file_name = saved.path.file_name().ok_or("the image has no name")?;
            let a_copy_outside = outside.path().join(file_name);
            std::fs::write(&a_copy_outside, &image.bytes)?;
            let another_name_inside = fx.store.dir().join("a-copy-of-the-image");
            std::fs::write(&another_name_inside, &image.bytes)?;

            for elsewhere in [
                a_copy_outside.clone(),
                another_name_inside.clone(),
                std::path::PathBuf::from(file_name),
                fx.store.dir().join("..").join("backups").join(file_name),
            ] {
                let records_elsewhere = BackupMeta {
                    path: elsewhere.clone(),
                    ..saved.clone()
                };
                assert_eq!(
                    fx.store.image_of(&records_elsewhere)?,
                    Err(NotCounted::NotItsPath),
                    "{}: with the image in its place",
                    elsewhere.display()
                );
                rewritten(&fx, &records_elsewhere)?;
                let (listed, log) = logged(|| fx.store.list());
                assert!(listed?.is_empty(), "{}", elsewhere.display());
                let expected = format!(
                    "backup_id={} reason=the path it records is not its image's place in this \
                     directory",
                    saved.id
                );
                assert!(log.contains(&expected), "{expected:?} is not in:\n{log}");
                assert!(
                    !log.contains(outside.path().to_string_lossy().as_ref()),
                    "{log}"
                );
                nothing_counts(&fx)?;
            }

            std::fs::remove_file(&saved.path)?;
            let records_the_copy_outside = BackupMeta {
                path: a_copy_outside.clone(),
                ..saved.clone()
            };
            assert_eq!(
                fx.store.image_of(&records_the_copy_outside)?,
                Err(NotCounted::NotItsPath),
                "with the image only where the metadata says"
            );
            assert_eq!(std::fs::read(&a_copy_outside)?, image.bytes);
        }
        Ok(())
    }

    /// A backup of the synthetic unit's tables in a store of its own, under each of the
    /// two rules for what an id is cut from: as a save writes it now, from the digest of
    /// its tables, and as a daemon wrote it before that digest was recorded, from the
    /// hash of its file. The second is a `.dbh` of the simulator's, which is what such
    /// a daemon stored.
    fn saved_under_each_rule() -> Result<[(Fixture, BackupMeta, Kept); 2], TestError> {
        let image = kept(BackupHeader::Generated)?;
        let now = fixture()?;
        let saved_now = stored_for_production(&now, &image)?;
        assert!(saved_now.tables_sha256.is_some());
        let older_image = kept(BackupHeader::Simulator)?;
        let before = fixture()?;
        let saved_before = placed_by_hand(
            &before,
            &older_image.bytes,
            older_image.header,
            &older_image.tables,
        )?;
        assert!(saved_before.tables_sha256.is_none());
        Ok([(now, saved_now, image), (before, saved_before, older_image)])
    }

    #[test]
    fn metadata_whose_id_is_not_the_start_of_the_digest_it_is_cut_from_does_not_count() -> TestResult
    {
        for (fx, saved, image) in saved_under_each_rule()? {
            let cut_from = the_digest_its_id_is_cut_from(&saved).to_string();
            let rule = match saved.tables_sha256 {
                Some(_) => "cut from the digest of its tables",
                None => "cut from the hash of its file",
            };
            assert!(cut_from.starts_with(&saved.id), "{rule}");
            assert_eq!(
                fx.store.image_of(&saved)?,
                Ok(image.bytes.clone()),
                "{rule}"
            );

            let one_short: String = cut_from.chars().take(ID_HEX_DIGITS - 1).collect();
            let one_more: String = cut_from.chars().take(ID_HEX_DIGITS + 1).collect();
            let last_digit_changed = format!(
                "{one_short}{}",
                if saved.id.ends_with('0') { '1' } else { '0' }
            );
            for id in [String::new(), one_short, one_more, last_digit_changed] {
                let renamed = BackupMeta {
                    id: id.clone(),
                    ..saved.clone()
                };
                assert_eq!(
                    fx.store.image_of(&renamed)?,
                    Err(NotCounted::NotItsId),
                    "{rule}: {id:?}"
                );
            }
            for not_hex in ["z".repeat(ID_HEX_DIGITS), saved.id.to_uppercase()] {
                let starts_its_own_digest = BackupMeta {
                    id: not_hex.clone(),
                    ..with_the_digest_its_id_is_cut_from(
                        &saved,
                        format!("{not_hex}{}", "0".repeat(64 - ID_HEX_DIGITS)),
                    )
                };
                assert_eq!(
                    fx.store.image_of(&starts_its_own_digest)?,
                    Err(NotCounted::NotItsId),
                    "{rule}: {not_hex:?}"
                );
            }
            assert!(
                saved.id.chars().any(|digit| digit.is_ascii_lowercase()),
                "the upper-case case above needs an id with a letter in it: {}",
                saved.id
            );

            let another_digest_with_this_id = with_the_digest_its_id_is_cut_from(
                &saved,
                format!("{}{}", saved.id, "0".repeat(64 - ID_HEX_DIGITS)),
            );
            assert_ne!(
                the_digest_its_id_is_cut_from(&another_digest_with_this_id),
                cut_from
            );
            let not_what_it_records = match saved.tables_sha256 {
                Some(_) => NotCounted::NotItsTablesDigest,
                None => NotCounted::ImageChanged,
            };
            assert_eq!(
                fx.store.image_of(&another_digest_with_this_id)?,
                Err(not_what_it_records),
                "{rule}: the id starts the digest, and the digest is not the image's"
            );

            let from_inside_the_digest = cut_from.get(1..=ID_HEX_DIGITS);
            let from_its_end = cut_from.get(cut_from.len() - ID_HEX_DIGITS..);
            for from_elsewhere in [from_inside_the_digest, from_its_end] {
                let id = from_elsewhere.ok_or("a digest too short")?.to_owned();
                assert!(cut_from.contains(&id) && id != saved.id, "{id}");
                let its_image = fx.store.image_path(&id, saved.header);
                std::fs::copy(&saved.path, &its_image)?;
                let named_from_elsewhere_in_its_digest = BackupMeta {
                    id: id.clone(),
                    path: its_image,
                    ..saved.clone()
                };
                rewritten(&fx, &named_from_elsewhere_in_its_digest)?;
                assert_eq!(
                    fx.store.image_of(&named_from_elsewhere_in_its_digest)?,
                    Err(NotCounted::NotItsId),
                    "{rule}, {id}: an id is the start of the digest, not any 16 digits of it"
                );
                assert_eq!(fx.store.list()?, vec![saved.clone()], "{rule}, {id}");
            }
        }
        Ok(())
    }

    #[test]
    fn metadata_that_gives_the_digest_of_its_tables_as_null_records_none() -> TestResult {
        let image = kept(BackupHeader::Simulator)?;
        let fx = fixture()?;
        let saved_before = placed_by_hand(&fx, &image.bytes, image.header, &image.tables)?;
        let meta_path = meta_path_of(&fx, &saved_before);
        let mut written: serde_json::Value = serde_json::from_slice(&std::fs::read(&meta_path)?)?;
        written
            .as_object_mut()
            .ok_or("metadata that is not an object")?
            .insert("tables_sha256".to_string(), serde_json::Value::Null);
        std::fs::write(&meta_path, serde_json::to_vec(&written)?)?;

        assert_eq!(
            fx.store.list()?,
            vec![saved_before],
            "null records none: the backup is read by the hash of its file, as \
             `kxprov backup verify` reads it"
        );
        Ok(())
    }

    #[test]
    fn the_two_digests_an_id_can_be_cut_from_are_never_mixed() -> TestResult {
        let [(now, saved_now, _image), (before, saved_before, _older_image)] =
            saved_under_each_rule()?;
        let of_its_tables = saved_now
            .tables_sha256
            .clone()
            .ok_or("a save records the digest of its tables")?;
        let (by_its_file, by_its_tables) = (id_of(&saved_now.sha256), id_of(&of_its_tables));
        assert_ne!(by_its_file, by_its_tables);
        assert_eq!(saved_now.id, by_its_tables);
        assert_eq!(saved_before.id, id_of(&saved_before.sha256));
        assert_ne!(
            saved_before.id, by_its_tables,
            "the same tables, under the id of the file they were stored in"
        );

        let its_image = now.store.image_path(&by_its_file, saved_now.header);
        std::fs::copy(&saved_now.path, &its_image)?;
        let records_its_tables_and_is_named_by_its_file = BackupMeta {
            id: by_its_file,
            path: its_image,
            ..saved_now.clone()
        };
        rewritten(&now, &records_its_tables_and_is_named_by_its_file)?;
        assert_eq!(
            now.store
                .image_of(&records_its_tables_and_is_named_by_its_file)?,
            Err(NotCounted::NotItsId),
            "metadata that records the digest of its tables is read by that digest alone"
        );
        assert_eq!(now.store.list()?, vec![saved_now]);

        let its_image = before.store.image_path(&by_its_tables, saved_before.header);
        std::fs::copy(&saved_before.path, &its_image)?;
        let records_no_tables_digest_and_is_named_by_one = BackupMeta {
            id: by_its_tables,
            path: its_image,
            ..saved_before.clone()
        };
        rewritten(&before, &records_no_tables_digest_and_is_named_by_one)?;
        assert_eq!(
            before
                .store
                .image_of(&records_no_tables_digest_and_is_named_by_one)?,
            Err(NotCounted::NotItsId),
            "metadata from before the digest of the tables was recorded is read as it was \
             written, by the hash of its file"
        );
        assert_eq!(before.store.list()?, vec![saved_before]);
        Ok(())
    }

    #[test]
    fn metadata_in_a_file_not_named_for_its_id_does_not_count() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let saved = save_for_production(&fx, &image)?;
        let its_own_name = meta_path_of(&fx, &saved);
        let another_name = fx.store.dir().join("0123456789abcdef.meta");
        std::fs::rename(&its_own_name, &another_name)?;
        assert_eq!(
            fx.store.image_of(&saved)?,
            Ok(image.bytes),
            "the image itself is whole"
        );

        let (listed, log) = logged(|| fx.store.list());
        assert!(listed?.is_empty());
        let expected = format!(
            "metadata=0123456789abcdef backup_id={} reason=its file is not named for its id",
            saved.id
        );
        assert!(log.contains(&expected), "{expected:?} is not in:\n{log}");
        nothing_counts(&fx)?;

        std::fs::rename(&another_name, &its_own_name)?;
        assert_eq!(fx.store.list()?, vec![saved.clone()]);

        for stem in [
            format!("{}-copy", saved.id),
            format!("copy-{}", saved.id),
            format!("{}.bak", saved.id),
        ] {
            let a_copy = fx.store.dir().join(format!("{stem}.meta"));
            std::fs::copy(&its_own_name, &a_copy)?;
            let (listed, log) = logged(|| fx.store.list());
            assert_eq!(
                listed?,
                vec![saved.clone()],
                "{stem}: a name that only has the id in it is not the id's own name"
            );
            let expected = format!(
                "metadata={stem} backup_id={} reason=its file is not named for its id",
                saved.id
            );
            assert!(log.contains(&expected), "{expected:?} is not in:\n{log}");
            std::fs::remove_file(&a_copy)?;
        }
        Ok(())
    }

    #[test]
    fn the_line_of_a_transport_is_the_line_a_backup_records() {
        assert_eq!(BackupLine::from(TransportKind::Sim), BackupLine::Simulator);
        assert_eq!(BackupLine::from(TransportKind::Serial), BackupLine::Serial);
    }

    #[test]
    fn a_saved_backup_records_the_line_it_was_taken_on() -> TestResult {
        for line in [BackupLine::Simulator, BackupLine::Serial] {
            for image in every_kind_of_image()? {
                let fx = fixture()?;
                let saved = stored(
                    &fx,
                    &image,
                    Taken {
                        line,
                        operational_mode: OperationalMode::Testing,
                        profile: Profile::Prod,
                    },
                )?;
                assert_eq!(saved.line, Some(line));
                assert_eq!(saved.taken_on(), Some(line));
                let [read_back] = fx.store.list()?.try_into().map_err(|_| "not one backup")?;
                assert_eq!(read_back, saved);
            }
        }
        Ok(())
    }

    #[test]
    fn metadata_from_before_the_line_was_recorded_says_it_through_its_header() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let saved = save(&fx, &image)?;
        for (header, line) in [
            (BackupHeader::Simulator, BackupLine::Simulator),
            (BackupHeader::None, BackupLine::Serial),
            (BackupHeader::Unit, BackupLine::Serial),
        ] {
            let older = BackupMeta {
                header,
                line: None,
                ..saved.clone()
            };
            assert_eq!(older.taken_on(), Some(line), "{header:?}");
            for recorded in [BackupLine::Simulator, BackupLine::Serial] {
                let newer = BackupMeta {
                    line: Some(recorded),
                    ..older.clone()
                };
                assert_eq!(
                    newer.taken_on(),
                    Some(recorded),
                    "{header:?}: the recorded line is the line, whatever the header"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn the_line_is_written_in_words_and_metadata_without_one_still_reads() -> TestResult {
        for (header, line, word) in [
            (BackupHeader::Generated, BackupLine::Simulator, "simulator"),
            (BackupHeader::Generated, BackupLine::Serial, "serial"),
            (BackupHeader::Simulator, BackupLine::Simulator, "simulator"),
            (BackupHeader::None, BackupLine::Serial, "serial"),
            (BackupHeader::Unit, BackupLine::Serial, "serial"),
        ] {
            let fx = fixture()?;
            let saved = stored(
                &fx,
                &kept(header)?,
                Taken {
                    line,
                    operational_mode: OperationalMode::Testing,
                    profile: Profile::Prod,
                },
            )?;
            let written: serde_json::Value =
                serde_json::from_slice(&std::fs::read(meta_path_of(&fx, &saved))?)?;
            assert_eq!(written["line"], word, "{header:?}");

            let mut without = written.clone();
            without
                .as_object_mut()
                .ok_or("metadata is not an object")?
                .remove("line");
            let older: BackupMeta = serde_json::from_value(without)?;
            assert_eq!(older.line, None);
            if header == BackupHeader::Generated {
                assert_eq!(
                    older.taken_on(),
                    None,
                    "{line:?}: no line is made up for it"
                );
                assert!(
                    fx.store
                        .saves_of(&BackupMeta {
                            saves: Vec::new(),
                            ..older.clone()
                        })
                        .is_empty(),
                    "{line:?}: and with no saves on record either, it stands for no save"
                );
                assert_eq!(
                    fx.store.image_of(&older)?,
                    Err(NotCounted::GeneratedNotAsSaved),
                    "{line:?}: a generated header says nothing of the line, and no save of \
                     one leaves the line out"
                );
            } else {
                assert_eq!(older.taken_on(), saved.taken_on(), "{header:?}");
                assert_eq!(fx.store.image_of(&older)?, Ok(kept(header)?.bytes));
            }
        }
        Ok(())
    }

    fn with_the_first_table_listed_wrongly(saved: &BackupMeta) -> Result<BackupMeta, TestError> {
        let mut tables = saved.tables.clone();
        let first = tables.first_mut().ok_or("no tables listed")?;
        first.sha256 = "0".repeat(first.sha256.len());
        Ok(BackupMeta {
            tables,
            ..saved.clone()
        })
    }

    #[test]
    fn a_backup_counts_only_if_its_image_holds_the_tables_its_metadata_lists() -> TestResult {
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            assert_eq!(saved.tables.len(), 75);
            let listed_wrongly = with_the_first_table_listed_wrongly(&saved)?;
            assert_eq!(listed_wrongly.sha256, saved.sha256);
            assert_eq!(
                fx.store.image_of(&listed_wrongly)?,
                Err(NotCounted::NotItsTables)
            );

            std::fs::write(
                meta_path_of(&fx, &saved),
                serde_json::to_vec_pretty(&listed_wrongly)?,
            )?;
            nothing_counts(&fx)?;
        }
        Ok(())
    }

    #[test]
    fn an_image_that_does_not_decode_is_told_apart_from_one_with_other_tables() -> TestResult {
        let with_a_header = kept(BackupHeader::Simulator)?;
        let headerless = kept(BackupHeader::None)?;

        let (first, rest) = headerless.bytes.split_first().ok_or("an empty image")?;
        let wire_with_another_first_byte = [[!first].as_slice(), rest].concat();
        assert!(wire_image::decode(&wire_with_another_first_byte).is_err());
        let fx = fixture()?;
        let placed = placed_by_hand(
            &fx,
            &wire_with_another_first_byte,
            BackupHeader::None,
            &headerless.tables,
        )?;
        assert_eq!(
            fx.store.image_of(&placed)?,
            Err(NotCounted::ImageUndecodable)
        );
        nothing_counts(&fx)?;

        let (last, rest) = with_a_header.bytes.split_last().ok_or("an empty image")?;
        let dbh_with_its_second_half_written_on = [rest, [!last].as_slice()].concat();
        assert!(matches!(
            dbh_image::tables(&dbh_with_its_second_half_written_on),
            Err(dbh_image::DbhImageError::SecondHalfNotBlank { .. })
        ));
        for header in [BackupHeader::Simulator, BackupHeader::Unit] {
            let fx = fixture()?;
            let placed = placed_by_hand(
                &fx,
                &dbh_with_its_second_half_written_on,
                header,
                &with_a_header.tables,
            )?;
            assert_eq!(
                fx.store.image_of(&placed)?,
                Err(NotCounted::ImageUndecodable),
                "{header:?}"
            );
            nothing_counts(&fx)?;
        }

        let fx = fixture()?;
        let generated = kept(BackupHeader::Generated)?;
        let saved = stored_for_production(&fx, &generated)?;
        let (last, rest) = generated.bytes.split_last().ok_or("an empty image")?;
        let written_on = [rest, [!last].as_slice()].concat();
        std::fs::write(&saved.path, &written_on)?;
        let hashes_to_it = BackupMeta {
            sha256: hex::encode(Sha256::digest(&written_on)),
            ..saved
        };
        rewritten(&fx, &hashes_to_it)?;
        assert_eq!(
            fx.store.image_of(&hashes_to_it)?,
            Err(NotCounted::ImageUndecodable),
            "a generated .dbh is decoded like any other"
        );
        nothing_counts(&fx)?;

        let fx = fixture()?;
        let saved = stored_for_production(&fx, &headerless)?;
        let listed_wrongly = with_the_first_table_listed_wrongly(&saved)?;
        assert_eq!(
            fx.store.image_of(&listed_wrongly)?,
            Err(NotCounted::NotItsTables),
            "an image that decodes and holds other tables is the other reason"
        );
        Ok(())
    }

    /// A digest that is no image's: the right length and alphabet, and all zeros.
    fn a_digest_of_other_tables() -> String {
        "0".repeat(64)
    }

    #[test]
    fn a_backup_whose_recorded_digest_is_not_its_images_does_not_count() -> TestResult {
        let of_its_tables = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        assert_ne!(of_its_tables, a_digest_of_other_tables());
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            assert_eq!(saved.caller_id_digest.as_ref(), Some(&of_its_tables));
            let records_another = BackupMeta {
                caller_id_digest: Some(a_digest_of_other_tables()),
                ..saved.clone()
            };
            rewritten(&fx, &records_another)?;

            assert_eq!(
                fx.store.image_of(&records_another)?,
                Err(NotCounted::DigestNotItsImage),
                "{:?}: the image is untouched, and still it is not the one described",
                image.header
            );
            nothing_counts(&fx)?;

            rewritten(&fx, &saved)?;
            assert_eq!(fx.store.list()?, vec![saved], "{:?}", image.header);
        }
        Ok(())
    }

    #[test]
    fn metadata_that_records_no_digest_counts_and_the_digest_is_worked_out() -> TestResult {
        let of_its_tables = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            let records_none = BackupMeta {
                caller_id_digest: None,
                ..saved
            };
            rewritten(&fx, &records_none)?;

            assert_eq!(
                fx.store.image_of(&records_none)?,
                Ok(image.bytes.clone()),
                "{:?}: metadata from before the digest was recorded is not refused for that",
                image.header
            );
            assert_eq!(fx.store.list()?, vec![records_none], "{:?}", image.header);
            let its_line = match line_of(&image) {
                BackupLine::Simulator => TransportKind::Sim,
                BackupLine::Serial => TransportKind::Serial,
            };
            assert_eq!(
                fx.store.latest_prod_caller_id_digest(its_line)?,
                Some(of_its_tables.clone()),
                "{:?}: from the image, since the metadata has none to give",
                image.header
            );
        }
        Ok(())
    }

    #[test]
    fn a_recorded_digest_is_checked_even_where_the_tables_are_not() -> TestResult {
        let fx = fixture()?;
        let image = kept(BackupHeader::Simulator)?;
        let saved = stored_for_production(&fx, &image)?;
        let lists_none_and_records_another = BackupMeta {
            tables: Vec::new(),
            line: None,
            caller_id_digest: Some(a_digest_of_other_tables()),
            ..saved
        };
        assert!(lists_none_and_records_another.is_from_before_tables_were_listed());
        rewritten(&fx, &lists_none_and_records_another)?;
        assert_eq!(
            fx.store.image_of(&lists_none_and_records_another)?,
            Err(NotCounted::DigestNotItsImage)
        );
        nothing_counts(&fx)?;

        let fx = fixture()?;
        let written_on = last_byte_changed(&image.bytes)?;
        assert!(dbh_image::tables(&written_on).is_err());
        let placed = placed_by_hand(&fx, &written_on, BackupHeader::Simulator, &[])?;
        assert_eq!(placed.caller_id_digest, None);
        assert_eq!(
            fx.store.image_of(&placed)?,
            Ok(written_on.clone()),
            "it lists no tables and records no digest, so it counts on its length alone"
        );
        let no_digest_to_give = fx.store.latest_prod_caller_id_digest(TransportKind::Sim);
        assert!(
            matches!(no_digest_to_give, Err(BackupError::DbhImage(_))),
            "and it has no digest to give, because it does not decode, which is what the \
             lookup says: {no_digest_to_give:?}"
        );
        let records_one = BackupMeta {
            caller_id_digest: Some(a_digest_of_other_tables()),
            ..placed
        };
        rewritten(&fx, &records_one)?;
        assert_eq!(
            fx.store.image_of(&records_one)?,
            Err(NotCounted::ImageUndecodable),
            "a digest that is recorded has to be confirmed, and this image cannot confirm it"
        );
        nothing_counts(&fx)?;
        Ok(())
    }

    #[test]
    fn an_older_backup_never_answers_for_the_latest_one_that_has_no_digest() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let older = save_for_production(&fx, &image)?;
        assert!(fx
            .store
            .latest_prod_caller_id_digest(TransportKind::Sim)?
            .is_some());

        let written_on = last_byte_changed(&image.bytes)?;
        let placed = placed_by_hand(&fx, &written_on, BackupHeader::Simulator, &[])?;
        let latest = BackupMeta {
            created_at_ms: older.created_at_ms + 1,
            ..placed
        };
        rewritten(&fx, &latest)?;
        let listed: Vec<String> = fx.store.list()?.into_iter().map(|meta| meta.id).collect();
        assert_eq!(
            listed,
            [latest.id, older.id],
            "both count, the placed one first"
        );

        let of_the_latest = fx.store.latest_prod_caller_id_digest(TransportKind::Sim);
        assert!(
            matches!(of_the_latest, Err(BackupError::DbhImage(_))),
            "the latest one does not decode, and the answer is that, not the older one's \
             digest and not that there is no backup: {of_the_latest:?}"
        );
        Ok(())
    }

    #[test]
    fn a_directory_that_cannot_be_listed_is_not_a_store_with_no_production_backup() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let saved = save_for_production(&fx, &image)?;
        for line in [TransportKind::Sim, TransportKind::Serial] {
            let with_nothing_of_that_line_or_with_one =
                fx.store.latest_prod_caller_id_digest(line)?;
            assert_eq!(
                with_nothing_of_that_line_or_with_one.is_some(),
                line == TransportKind::Sim,
                "{line:?}: a store that can be listed answers with a digest or with none"
            );
        }
        let not_a_directory = BackupStore {
            dir: saved.path.clone(),
            home: Profile::Prod,
        };
        for line in [TransportKind::Sim, TransportKind::Serial] {
            let unlistable = not_a_directory.latest_prod_caller_id_digest(line);
            assert!(
                matches!(unlistable, Err(BackupError::Io(_))),
                "{line:?}: {unlistable:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_newer_backup_of_the_other_line_does_not_answer_for_this_one() -> TestResult {
        let mut other_numbers = synthetic_db();
        let table = other_numbers.get_mut(&0x24).ok_or("no table 0x24")?;
        *table.first_mut().ok_or("table 0x24 is empty")? ^= 0x01;
        let of_the_simulators = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        let of_the_units = crate::caller_id::caller_id_wire_digest(&other_numbers)?;
        assert_ne!(of_the_simulators, of_the_units);

        let fx = fixture()?;
        let on_the_simulator = image()?;
        let older = save_for_production(&fx, &on_the_simulator)?;
        let newer = save_as(
            &fx,
            &image_from_wire(&other_numbers, &Label::default())?,
            BackupLine::Serial,
            OperationalMode::Production,
            Profile::Prod,
        )?;
        let newer = BackupMeta {
            created_at_ms: older.created_at_ms + 1,
            ..newer
        };
        rewritten(&fx, &newer)?;
        assert_eq!(
            (older.taken_on(), newer.taken_on()),
            (Some(BackupLine::Simulator), Some(BackupLine::Serial))
        );
        let listed: Vec<String> = fx.store.list()?.into_iter().map(|meta| meta.id).collect();
        assert_eq!(listed, [newer.id, older.id]);

        assert_eq!(
            fx.store.latest_prod_caller_id_digest(TransportKind::Sim)?,
            Some(of_the_simulators),
            "the newer backup is of the serial line, and is passed over"
        );
        assert_eq!(
            fx.store
                .latest_prod_caller_id_digest(TransportKind::Serial)?,
            Some(of_the_units)
        );
        Ok(())
    }

    #[test]
    fn verified_refuses_a_counted_image_that_does_not_decode() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let written_on = last_byte_changed(&image.bytes)?;
        assert!(dbh_image::tables(&written_on).is_err());
        let placed = placed_by_hand(&fx, &written_on, BackupHeader::Simulator, &[])?;
        assert_eq!(fx.store.image_of(&placed)?, Ok(written_on));
        assert!(fx.store.verified(&placed.id).is_err());
        Ok(())
    }

    #[test]
    fn a_dbh_from_before_tables_were_listed_counts_on_its_length_alone() -> TestResult {
        let fx = fixture()?;
        let image = kept(BackupHeader::Simulator)?;
        let headerless = kept(BackupHeader::None)?;
        let saved = stored_for_production(&fx, &image)?;
        assert_eq!(saved.line, Some(BackupLine::Simulator));
        let from_before = BackupMeta {
            tables: Vec::new(),
            line: None,
            ..saved.clone()
        };
        assert_eq!(fx.store.image_of(&from_before)?, Ok(image.bytes.clone()));

        for named in [BackupLine::Serial, BackupLine::Simulator] {
            let fx = fixture()?;
            let lists_none_and_records_a_line = BackupMeta {
                tables: Vec::new(),
                line: Some(named),
                ..stored_for_production(&fx, &image)?
            };
            rewritten(&fx, &lists_none_and_records_a_line)?;
            assert_eq!(
                fx.store.image_of(&lists_none_and_records_a_line)?,
                Err(NotCounted::NotItsTables),
                "{named:?}: the line was recorded only after tables were listed, so this is \
                 not metadata from before, and it is not let off"
            );
            nothing_counts(&fx)?;
        }

        let wire = stored_for_production(&fx, &headerless)?;
        let a_wire_that_lists_none = BackupMeta {
            tables: Vec::new(),
            ..wire
        };
        assert_eq!(
            fx.store.image_of(&a_wire_that_lists_none)?,
            Err(NotCounted::NotItsTables),
            "a wire image was never saved without its tables listed"
        );

        let fx = fixture()?;
        let generated = stored_for_production(&fx, &kept(BackupHeader::Generated)?)?;
        let a_generated_dbh_that_lists_none = BackupMeta {
            tables: Vec::new(),
            ..generated
        };
        assert_eq!(
            fx.store.image_of(&a_generated_dbh_that_lists_none)?,
            Err(NotCounted::NotItsTables),
            "no generated .dbh was ever saved without its tables listed"
        );

        let fx = fixture()?;
        let units = stored_for_production(&fx, &kept(BackupHeader::Unit)?)?;
        assert_eq!(units.header, BackupHeader::Unit);
        let a_units_dbh_that_lists_none = BackupMeta {
            tables: Vec::new(),
            line: None,
            ..units
        };
        assert_eq!(
            a_units_dbh_that_lists_none.taken_on(),
            Some(BackupLine::Serial)
        );
        rewritten(&fx, &a_units_dbh_that_lists_none)?;
        assert_eq!(
            fx.store.image_of(&a_units_dbh_that_lists_none)?,
            Err(NotCounted::NotItsTables),
            "no .dbh with a unit's header was ever saved without its tables listed"
        );
        nothing_counts(&fx)?;

        let fx = fixture()?;
        let units_image = kept(BackupHeader::Unit)?;
        let written_on = last_byte_changed(&units_image.bytes)?;
        assert!(dbh_image::tables(&written_on).is_err());
        let recorded_on_the_serial_line = BackupMeta {
            line: Some(BackupLine::Serial),
            ..placed_by_hand(&fx, &written_on, BackupHeader::Unit, &[])?
        };
        rewritten(&fx, &recorded_on_the_serial_line)?;
        assert_eq!(
            fx.store.image_of(&recorded_on_the_serial_line)?,
            Err(NotCounted::ImageUndecodable),
            "a unit's .dbh that lists none is decoded like any other, whatever line it records"
        );
        nothing_counts(&fx)?;

        let fx = fixture()?;
        let simulators = stored_for_production(&fx, &image)?;
        let the_simulators_dbh_that_lists_none = BackupMeta {
            tables: Vec::new(),
            line: None,
            ..simulators
        };
        rewritten(&fx, &the_simulators_dbh_that_lists_none)?;
        assert_eq!(
            fx.store.list()?,
            vec![the_simulators_dbh_that_lists_none],
            "through the listing too, the simulator's own counts"
        );
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
        Ok(())
    }

    #[test]
    fn a_newer_backup_that_does_not_count_leaves_the_older_one_in_charge() -> TestResult {
        let fx = fixture()?;
        let older = save_for_production(&fx, &image()?)?;
        let newer_image = image_from_wire(&tables_changed_in(0x01)?, &Label::default())?;
        let saved_second = save_for_production(&fx, &newer_image)?;
        assert_ne!(saved_second.id, older.id);
        let newer = as_if_saved_at(&fx, &saved_second, older.created_at_ms + 1)?;
        assert_eq!(
            for_a_write_on(&fx, Profile::Prod, THE_LINE)?,
            Some(newer.clone()),
            "while it counts, the newer one stands behind a write"
        );

        std::fs::write(&newer.path, last_byte_changed(&newer_image.bytes)?)?;
        assert_eq!(fx.store.list()?, vec![older.clone()]);
        assert_eq!(for_a_write_on(&fx, Profile::Prod, THE_LINE)?, Some(older));
        Ok(())
    }

    fn a_fifo_at(path: &Path) -> TestResult {
        nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRWXU)?;
        Ok(())
    }

    const LISTING_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

    /// Lists `dir` on another thread. If the listing has not ended by the deadline,
    /// every FIFO in `fifos` gets a writer so that a listing stuck opening one ends, and
    /// the test fails.
    fn listed_within_the_deadline(
        dir: &Path,
        fifos: &[std::path::PathBuf],
    ) -> Result<Vec<BackupMeta>, TestError> {
        use std::os::unix::fs::OpenOptionsExt;
        let (done, listed) = std::sync::mpsc::channel();
        let store = BackupStore::new(dir.to_path_buf(), Profile::Prod)?;
        let listing = std::thread::spawn(move || done.send(store.list()));
        let outcome = listed.recv_timeout(LISTING_DEADLINE);
        if outcome.is_err() {
            for fifo in fifos {
                std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(nix::libc::O_NONBLOCK)
                    .open(fifo)?;
            }
        }
        listing
            .join()
            .map_err(|_| "the listing thread panicked")?
            .map_err(|_| "the listing's answer was not taken")?;
        Ok(outcome.map_err(|_| "the listing did not end: it waited on a FIFO")??)
    }

    #[test]
    fn metadata_that_cannot_be_read_or_parsed_is_skipped_and_the_rest_is_listed() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let good = save_for_production(&fx, &image)?;
        let dir = fx.store.dir();
        std::fs::write(dir.join("not-json.meta"), b"not json")?;
        std::fs::create_dir(dir.join("a-directory.meta"))?;
        std::os::unix::fs::symlink(dir.join("nothing-here"), dir.join("a-link-to-nothing.meta"))?;
        let fifo = dir.join("a-fifo.meta");
        let of_another_unit = image_from_wire(&tables_changed_in(0x01)?, &Label::default())?;
        let behind_a_link = save_for_production(&fx, &of_another_unit)?;
        assert_ne!(behind_a_link.id, good.id);
        let its_metadata = meta_path_of(&fx, &behind_a_link);
        let moved_out = fx._dir.path().join("metadata-kept-elsewhere");
        std::fs::rename(&its_metadata, &moved_out)?;
        std::os::unix::fs::symlink(&moved_out, &its_metadata)?;
        a_fifo_at(&fifo)?;

        assert_eq!(listed_within_the_deadline(dir, &[fifo])?, vec![good]);
        Ok(())
    }

    #[test]
    fn metadata_is_read_up_to_its_length_limit_and_not_past_it() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let saved = save_for_production(&fx, &image)?;
        let meta_path = meta_path_of(&fx, &saved);
        let mut padded = std::fs::read(&meta_path)?;
        padded.resize(super::META_LIMIT, b' ');
        std::fs::write(&meta_path, &padded)?;
        assert_eq!(fx.store.list()?, vec![saved], "at the limit");

        padded.push(b' ');
        std::fs::write(&meta_path, &padded)?;
        nothing_counts(&fx)?;
        Ok(())
    }

    #[derive(Clone, Default)]
    struct LogLines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogLines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Keeps one dispatcher that does nothing registered for as long as the tests run, so
    /// that a capture is never the only dispatcher registered. While only one is
    /// registered, `tracing` works out a new callsite's interest from the default of
    /// whichever thread meets the callsite first, and a test thread with no subscriber
    /// answers "never". That answer is cached for the callsite, and the thread that is
    /// capturing then loses the event. With more than one registered, `tracing` asks
    /// every one of them. One kept dispatcher is enough for that, and it has to stay
    /// alive: a dispatcher that has been dropped no longer counts.
    fn a_capture_is_never_the_only_dispatcher() {
        static KEPT: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEPT.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
    }

    /// What `run` logs on this thread, as text without timestamps or colours.
    fn logged<T>(run: impl FnOnce() -> T) -> (T, String) {
        a_capture_is_never_the_only_dispatcher();
        let lines = LogLines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();
        let ran = tracing::subscriber::with_default(subscriber, run);
        let text = String::from_utf8_lossy(
            &lines
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned();
        (ran, text)
    }

    #[test]
    fn metadata_that_does_not_count_is_logged_by_name_with_the_reason_and_no_path() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let gone = save_for_production(&fx, &image)?;
        std::fs::remove_file(&gone.path)?;
        let headerless = kept_of(&tables_changed_in(0x01)?, BackupHeader::None)?;
        let changed = stored_for_production(&fx, &headerless)?;
        std::fs::write(&changed.path, last_byte_changed(&headerless.bytes)?)?;
        let a_third_image = kept_of(&tables_changed_in(0x02)?, BackupHeader::Unit)?;
        let records_another_digest = BackupMeta {
            caller_id_digest: Some(a_digest_of_other_tables()),
            ..stored_for_production(&fx, &a_third_image)?
        };
        rewritten(&fx, &records_another_digest)?;
        let dir = fx.store.dir();
        std::fs::write(dir.join("not-json.meta"), b"not json")?;
        std::fs::create_dir(dir.join("a-directory.meta"))?;

        let (listed, log) = logged(|| fx.store.list());
        assert!(listed?.is_empty());
        for expected in [
            format!("backup_id={} reason=its image is not there", gone.id),
            format!(
                "backup_id={} reason=its image is not the one that was saved",
                changed.id
            ),
            format!(
                "backup_id={} reason=its image does not hold the caller-ID tables whose digest \
                 its metadata records",
                records_another_digest.id
            ),
            "backup metadata is skipped: it does not parse metadata=not-json".to_string(),
            "backup metadata is skipped: it could not be read metadata=a-directory \
             reason=it is not a regular file"
                .to_string(),
        ] {
            assert!(log.contains(&expected), "{expected:?} is not in:\n{log}");
        }
        let host_path = dir.to_string_lossy();
        assert!(!log.contains(host_path.as_ref()), "{log}");
        Ok(())
    }

    #[test]
    fn a_listing_of_backups_that_all_count_logs_nothing() -> TestResult {
        let fx = fixture()?;
        let of_four_units = [
            (BackupHeader::Generated, 0x01),
            (BackupHeader::Simulator, 0x02),
            (BackupHeader::None, 0x24),
            (BackupHeader::Unit, 0x25),
        ];
        for (header, table) in of_four_units {
            stored_for_production(&fx, &kept_of(&tables_changed_in(table)?, header)?)?;
        }
        let (listed, log) = logged(|| fx.store.list());
        assert_eq!(listed?.len(), of_four_units.len());
        assert_eq!(log, "");
        Ok(())
    }

    fn removed_but_not_for_good(path: &Path) -> Removal {
        match std::fs::remove_file(path) {
            Ok(()) | Err(_) => Removal::MayRemain,
        }
    }

    #[test]
    fn a_failed_save_keeps_its_image_when_its_metadata_may_come_back() -> TestResult {
        let image = image()?;
        let fx = fixture()?;
        let failed = fx.store.save_with(
            &image,
            &fx.goliath,
            taken(OperationalMode::Production),
            &Files {
                write: &the_metadata_lands_but_is_not_durable,
                remove_committed: &removed_but_not_for_good,
                ..Files::committed()
            },
        );
        assert!(matches!(failed, Err(BackupError::Io(_))), "{failed:?}");
        let mut left = Vec::new();
        for entry in std::fs::read_dir(fx.store.dir())? {
            left.push(entry?.path());
        }
        let [kept] = left.as_slice() else {
            return Err(format!("expected only the image, found {}", left.len()).into());
        };
        assert!(!is_metadata(kept));
        assert_eq!(std::fs::read(kept)?, image.bytes);
        nothing_counts(&fx)?;
        Ok(())
    }

    #[test]
    fn the_warning_for_an_image_kept_without_metadata_names_the_backup() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let (failed, log) = logged(|| {
            fx.store.save_with(
                &image,
                &fx.goliath,
                taken(OperationalMode::Testing),
                &Files {
                    write: &the_metadata_lands_but_is_not_durable,
                    remove_committed: &removed_but_not_for_good,
                    ..Files::committed()
                },
            )
        });
        assert!(matches!(failed, Err(BackupError::Io(_))), "{failed:?}");
        let mut kept = Vec::new();
        for entry in std::fs::read_dir(fx.store.dir())? {
            kept.push(entry?.path());
        }
        let [image_path] = kept.as_slice() else {
            return Err(format!("expected only the image, found {}", kept.len()).into());
        };
        let id = image_path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or("the image has no name")?;
        assert_eq!(id.len(), ID_HEX_DIGITS);
        let expected = format!(
            "the metadata of a failed save could not be removed for good, so its image is kept \
             backup_id=\"{id}\""
        );
        assert!(log.contains(&expected), "{expected:?} is not in:\n{log}");
        Ok(())
    }

    #[test]
    fn taking_a_save_back_removes_the_metadata_for_good_before_the_image() -> TestResult {
        let image = image()?;
        let fx = fixture()?;
        let images_there_when_the_metadata_went = std::cell::Cell::new(None);
        let dir = fx.store.dir().to_path_buf();
        let watched = |meta_path: &Path| {
            let images = std::fs::read_dir(&dir).map_or(0, |entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| !is_metadata(&entry.path()))
                    .count()
            });
            images_there_when_the_metadata_went.set(Some(images));
            crate::atomic_write::remove_committed(meta_path)
        };
        let syncs_before = crate::atomic_write::observed::directory_syncs(&dir);
        let failed = fx.store.save_with(
            &image,
            &fx.goliath,
            taken(OperationalMode::Testing),
            &Files {
                write: &the_metadata_lands_but_is_not_durable,
                remove_committed: &watched,
                ..Files::committed()
            },
        );
        assert!(matches!(failed, Err(BackupError::Io(_))), "{failed:?}");
        assert_eq!(
            images_there_when_the_metadata_went.get(),
            Some(1),
            "the image is still there while the metadata is removed"
        );
        assert_eq!(
            crate::atomic_write::observed::directory_syncs(&dir) - syncs_before,
            3,
            "one sync for each of the two writes, and one after the metadata is removed"
        );
        nothing_is_left_or_listed(&fx)?;
        Ok(())
    }

    #[test]
    fn the_store_takes_a_save_back_with_the_removal_that_syncs() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("backup.meta");
        std::fs::write(&path, b"metadata")?;
        let before = crate::atomic_write::observed::directory_syncs(dir.path());
        assert_eq!((Files::committed().remove_committed)(&path), Removal::Gone);
        assert_eq!(
            crate::atomic_write::observed::directory_syncs(dir.path()),
            before + 1
        );
        Ok(())
    }

    #[test]
    fn an_identical_second_save_whose_metadata_fails_leaves_the_first_backup_as_it_was(
    ) -> TestResult {
        let image = image()?;
        let fx = fixture()?;
        let first = save(&fx, &image)?;
        let inode = std::fs::metadata(&first.path)?.ino();

        let second = save_with_no_room_for_the_metadata(&fx, &image);
        assert!(
            matches!(&second, Err(BackupError::Io(e)) if e.kind() == std::io::ErrorKind::StorageFull),
            "{second:?}"
        );
        assert_eq!(fx.store.list()?, vec![first.clone()]);
        assert_eq!(std::fs::read(&first.path)?, image.bytes);
        assert_eq!(std::fs::metadata(&first.path)?.ino(), inode);
        Ok(())
    }

    #[test]
    fn the_backup_behind_a_write_survives_a_failed_second_save() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let first = save(&fx, &image)?;
        assert!(save_with_no_room_for_the_metadata(&fx, &image).is_err());
        assert_eq!(for_a_write_on(&fx, Profile::Prod, THE_LINE)?, Some(first));
        Ok(())
    }

    #[test]
    fn a_first_save_whose_metadata_fails_removes_the_image_it_created() -> TestResult {
        let image = image()?;
        let fx = fixture()?;
        assert!(save_with_no_room_for_the_metadata(&fx, &image).is_err());
        assert_eq!(std::fs::read_dir(fx.store.dir())?.count(), 0);
        Ok(())
    }

    #[test]
    fn an_identical_second_save_keeps_the_image_and_replaces_the_metadata() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let first = as_if_saved_at(&fx, &save(&fx, &image)?, 1_000)?;
        let inode = std::fs::metadata(&first.path)?.ino();
        let second =
            fx.store
                .save_verified(&image, &fx.goliath, taken(OperationalMode::Production))?;
        assert_eq!(second.id, first.id);
        assert!(second.created_at_ms > first.created_at_ms);
        assert_eq!(std::fs::metadata(&first.path)?.ino(), inode);
        assert_eq!(fx.store.list()?, vec![second]);
        Ok(())
    }

    #[test]
    fn a_damaged_copy_under_the_same_name_is_replaced_and_then_kept() -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let saved = save(&fx, &image)?;
        std::fs::remove_file(fx.store.dir().join(format!("{}.meta", saved.id)))?;
        std::fs::write(&saved.path, b"cut short")?;

        assert!(save_with_no_room_for_the_metadata(&fx, &image).is_err());
        assert_eq!(std::fs::read(&saved.path)?, image.bytes);
        Ok(())
    }

    #[test]
    fn what_is_on_disk_is_told_apart_by_its_hash_and_by_the_digest_of_its_tables() -> TestResult {
        let hash = "ab".repeat(32);
        let tables = "12".repeat(32);
        let id = id_of(&tables);
        assert_eq!(id.len(), ID_HEX_DIGITS);
        let other_tables_with_this_id = format!("{id}{}", "cd".repeat(24));
        let other_tables = "ef".repeat(32);
        let another_file = "98".repeat(32);
        let named_by_its_own_hash = format!("{id}{}", "77".repeat(24));
        let found = |hash, tables_sha256| {
            Some(FoundOnDisk {
                hash,
                tables_sha256,
            })
        };
        let told = |found| OnDisk::of(found, &hash, &tables);

        assert_eq!(told(None)?, OnDisk::Nothing);
        assert_eq!(told(found(&hash, Some(&tables)))?, OnDisk::ThisImage);
        assert_eq!(told(found(&hash, None))?, OnDisk::ThisImage);
        let strays = [
            ("it does not decode", found(&another_file, None)),
            (
                "other tables, under another id",
                found(&another_file, Some(&other_tables)),
            ),
            (
                "these tables in another file",
                found(&another_file, Some(&tables)),
            ),
            (
                "a file whose own hash starts with the id is not thereby another backup",
                found(&named_by_its_own_hash, Some(&other_tables)),
            ),
            (
                "nor is one that does not decode",
                found(&named_by_its_own_hash, None),
            ),
        ];
        for (which, stray) in strays {
            assert_eq!(told(stray)?, OnDisk::Stray, "{which}");
        }
        let in_use = told(found(&another_file, Some(&other_tables_with_this_id)));
        assert!(
            matches!(&in_use, Err(BackupError::IdInUse { id: in_use }) if *in_use == id),
            "{in_use:?}"
        );
        Ok(())
    }

    #[test]
    fn the_wait_between_attempts_lasts_as_long_as_it_is_asked_to() {
        const ASKED_MS: u64 = 40;
        let began = std::time::Instant::now();
        super::wait_between_attempts(ASKED_MS);
        assert!(began.elapsed() >= std::time::Duration::from_millis(ASKED_MS));
    }

    #[test]
    fn a_read_that_gave_up_keeps_the_error_that_ended_it() {
        let gave_up = BackupError::RetriesExhausted {
            attempts: 3,
            last: kxtd1232::Error::Timeout,
        };
        assert_eq!(
            gave_up.to_string(),
            "read gave up after 3 attempts; the last one ended with Timeout"
        );
        let source = std::error::Error::source(&gave_up).map(ToString::to_string);
        assert_eq!(source, Some(kxtd1232::Error::Timeout.to_string()));
    }

    fn save_as(
        fx: &Fixture,
        image: &BackupImage,
        line: BackupLine,
        operational_mode: OperationalMode,
        profile: Profile,
    ) -> Result<BackupMeta, BackupError> {
        fx.store.save_verified(
            image,
            &fx.goliath,
            Taken {
                line,
                operational_mode,
                profile,
            },
        )
    }

    /// [`stored`], saved the one way these words say.
    fn stored_as(
        fx: &Fixture,
        kept: &Kept,
        line: BackupLine,
        operational_mode: OperationalMode,
        profile: Profile,
    ) -> Result<BackupMeta, TestError> {
        stored(
            fx,
            kept,
            Taken {
                line,
                operational_mode,
                profile,
            },
        )
    }

    /// What a record becomes when its tables are saved again by this daemon: the
    /// generated `.dbh` of those tables is its image. A record that had one already is
    /// as it was.
    fn with_a_generated_image(fx: &Fixture, stored: &BackupMeta) -> Result<BackupMeta, TestError> {
        let generated = image_from_wire(
            &super::tables_in(&std::fs::read(&stored.path)?, stored.header)?,
            &Label::default(),
        )?;
        Ok(BackupMeta {
            path: fx.store.image_path(&stored.id, BackupHeader::Generated),
            bytes: u64::try_from(generated.bytes.len())?,
            sha256: hex::encode(Sha256::digest(&generated.bytes)),
            header: BackupHeader::Generated,
            generator: Some(GENERATOR_VERSION),
            ..stored.clone()
        })
    }

    fn way(at_ms: u64, line: BackupLine, mode: OperationalMode, profile: Profile) -> Save {
        Save {
            at_ms,
            line,
            operational_mode: Some(mode),
            profile,
        }
    }

    fn transport_of(line: BackupLine) -> TransportKind {
        match line {
            BackupLine::Simulator => TransportKind::Sim,
            BackupLine::Serial => TransportKind::Serial,
        }
    }

    fn the_other_line(line: BackupLine) -> BackupLine {
        match line {
            BackupLine::Simulator => BackupLine::Serial,
            BackupLine::Serial => BackupLine::Simulator,
        }
    }

    fn for_a_write_on(
        fx: &Fixture,
        profile: Profile,
        line: BackupLine,
    ) -> Result<Option<BackupMeta>, BackupError> {
        Ok(fx
            .store
            .require_backup_for_write(profile, transport_of(line))?
            .backup()
            .cloned())
    }

    fn production_digest_on(fx: &Fixture, line: BackupLine) -> Result<Option<String>, BackupError> {
        fx.store.latest_prod_caller_id_digest(transport_of(line))
    }

    /// Writes `saved`'s metadata again as if every save of it had happened at `ms`, and
    /// gives it as it now reads. A test that needs one backup to be older than another
    /// says so with the times it sets.
    fn as_if_saved_at(fx: &Fixture, saved: &BackupMeta, ms: u64) -> Result<BackupMeta, TestError> {
        let at = BackupMeta {
            created_at_ms: ms,
            saves: saved
                .saves
                .iter()
                .map(|save| Save { at_ms: ms, ..*save })
                .collect(),
            ..saved.clone()
        };
        rewritten(fx, &at)?;
        Ok(at)
    }

    /// Writes `saved`'s metadata again as a daemon from before saves were recorded wrote
    /// it: with no `saves`, and without the fields named in `nor`. Gives the one backup
    /// in the store as it now reads.
    fn as_an_older_daemon_wrote_it(
        fx: &Fixture,
        saved: &BackupMeta,
        nor: &[&str],
    ) -> Result<BackupMeta, TestError> {
        let meta_path = meta_path_of(fx, saved);
        let mut older: serde_json::Value = serde_json::from_slice(&std::fs::read(&meta_path)?)?;
        let fields = older.as_object_mut().ok_or("metadata is not an object")?;
        for gone in ["saves"].iter().chain(nor) {
            fields
                .remove(*gone)
                .ok_or_else(|| format!("the metadata had no {gone}"))?;
        }
        std::fs::write(&meta_path, serde_json::to_vec_pretty(&older)?)?;
        let [listed] = <[BackupMeta; 1]>::try_from(fx.store.list()?)
            .map_err(|listed| format!("not one backup: {listed:?}"))?;
        assert!(listed.saves.is_empty());
        Ok(listed)
    }

    /// An image of a unit whose caller-ID names are not the synthetic unit's, with the
    /// digest of its caller-ID tables.
    fn an_image_with_other_names() -> Result<(BackupImage, String), TestError> {
        let mut wire = synthetic_db();
        let names = wire.get_mut(&0x25).ok_or("no table 0x25")?;
        *names.first_mut().ok_or("table 0x25 is empty")? ^= 0xFF;
        let digest = crate::caller_id::caller_id_wire_digest(&wire)?;
        assert_ne!(
            digest,
            crate::caller_id::caller_id_wire_digest(&synthetic_db())?
        );
        Ok((image_from_wire(&wire, &Label::default())?, digest))
    }

    #[test]
    fn a_backup_taken_on_prod_stands_for_prod_after_it_is_taken_again_on_another_profile(
    ) -> TestResult {
        let generated = image()?;
        for (again_under, never_under) in
            [(Profile::Test, Profile::Sim), (Profile::Sim, Profile::Test)]
        {
            for image in every_kind_of_image()? {
                let fx = fixture_at_home_on(never_under)?;
                let line = line_of(&image);
                let on_prod = stored_as(
                    &fx,
                    &image,
                    line,
                    OperationalMode::Production,
                    Profile::Prod,
                )?;
                let first_save = way(
                    on_prod.created_at_ms,
                    line,
                    OperationalMode::Production,
                    Profile::Prod,
                );
                assert_eq!(on_prod.saves, [first_save]);

                let again = save_as(&fx, &generated, line, OperationalMode::Testing, again_under)?;
                let of_its_tables = tables_sha256_in(&image.bytes, image.header)?;
                assert_eq!(
                    Some(again.id.as_str()),
                    of_its_tables.get(..ID_HEX_DIGITS),
                    "the id is still the start of the digest of the image's tables"
                );
                assert_eq!(again.tables_sha256, Some(of_its_tables));
                assert_eq!(again.sha256, hex::encode(Sha256::digest(&generated.bytes)));
                assert_eq!(
                    again,
                    BackupMeta {
                        created_at_ms: again.created_at_ms,
                        operational_mode: Some(OperationalMode::Testing),
                        profile: Some(again_under),
                        saves: vec![
                            first_save,
                            way(
                                again.created_at_ms,
                                line,
                                OperationalMode::Testing,
                                again_under
                            ),
                        ],
                        ..with_a_generated_image(&fx, &on_prod)?
                    },
                    "{again_under:?}, {:?}: the same backup, with the fields of the later save \
                     and both saves on record, and with the generated .dbh for its image \
                     whatever kind of file it was stored as",
                    image.header
                );
                assert!(again.created_at_ms >= on_prod.created_at_ms);
                assert_eq!(
                    fx.store.list()?,
                    vec![again.clone()],
                    "it is read back as it was written"
                );
                assert_eq!(fx.store.profiles_of(&again), [again_under, Profile::Prod]);
                assert!(fx.store.was_taken_under(&again, Profile::Prod));
                assert!(!fx.store.was_taken_under(&again, never_under));
                assert_eq!(
                    for_a_write_on(&fx, Profile::Prod, line)?,
                    Some(again.clone()),
                    "{again_under:?}: prod still has its backup"
                );
                assert_eq!(for_a_write_on(&fx, again_under, line)?, Some(again.clone()));
                assert_eq!(
                    for_a_write_on(&fx, never_under, line)?,
                    None,
                    "{never_under:?}: it was never taken under that one"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_backup_taken_only_on_other_profiles_never_stands_for_prod_however_often_it_is_taken(
    ) -> TestResult {
        let fx = fixture_at_home_on(Profile::Test)?;
        let image = image()?;
        let line = THE_LINE;
        let mut latest = None;
        for under in [Profile::Test, Profile::Sim, Profile::Test, Profile::Sim] {
            latest = Some(save_as(
                &fx,
                &image,
                line,
                OperationalMode::Production,
                under,
            )?);
            let for_prod = for_a_write_on(&fx, Profile::Prod, line);
            assert!(
                matches!(for_prod, Err(BackupError::NoProdProfileBackup)),
                "{under:?}: {for_prod:?}"
            );
        }
        let latest = latest.ok_or("nothing was saved")?;
        assert_eq!(latest.profile, Some(Profile::Sim));
        assert_eq!(fx.store.profiles_of(&latest), [Profile::Sim, Profile::Test]);
        assert!(!fx.store.was_taken_under(&latest, Profile::Prod));
        let said = BackupError::NoProdProfileBackup.to_string();
        assert!(
            said.contains("one taken only on another profile")
                && said.contains("take a backup on the prod profile"),
            "the refusal says which backups it means, and what puts it right: {said}"
        );
        Ok(())
    }

    #[test]
    fn each_way_an_image_was_saved_is_on_record_once_with_the_time_it_last_happened() -> TestResult
    {
        let fx = fixture_at_home_on(Profile::Sim)?;
        let image = image()?;
        let line = THE_LINE;
        let in_production_on_prod =
            |at_ms| way(at_ms, line, OperationalMode::Production, Profile::Prod);
        let in_testing_on_test = |at_ms| way(at_ms, line, OperationalMode::Testing, Profile::Test);
        let in_production_on_test =
            |at_ms| way(at_ms, line, OperationalMode::Production, Profile::Test);

        let first = save_as(
            &fx,
            &image,
            line,
            OperationalMode::Production,
            Profile::Prod,
        )?;
        let first = as_if_saved_at(&fx, &first, 1_000)?;
        assert_eq!(first.saves, [in_production_on_prod(1_000)]);

        let second = save_as(&fx, &image, line, OperationalMode::Testing, Profile::Test)?;
        assert_eq!(
            second.saves,
            [
                in_production_on_prod(1_000),
                in_testing_on_test(second.created_at_ms)
            ]
        );
        assert_eq!(
            fx.store.profiles_of(&second),
            [Profile::Test, Profile::Prod]
        );

        let third = save_as(
            &fx,
            &image,
            line,
            OperationalMode::Production,
            Profile::Prod,
        )?;
        assert!(third.created_at_ms > 1_000);
        assert_eq!(
            third.saves,
            [
                in_testing_on_test(second.created_at_ms),
                in_production_on_prod(third.created_at_ms)
            ],
            "saved the same way again, it is on record once, with the later time, and last"
        );
        assert_eq!(fx.store.profiles_of(&third), [Profile::Prod, Profile::Test]);

        let fourth = save_as(
            &fx,
            &image,
            line,
            OperationalMode::Production,
            Profile::Test,
        )?;
        assert_eq!(
            fourth.saves,
            [
                in_testing_on_test(second.created_at_ms),
                in_production_on_prod(third.created_at_ms),
                in_production_on_test(fourth.created_at_ms)
            ]
        );
        assert_eq!(
            fx.store.profiles_of(&fourth),
            [Profile::Test, Profile::Prod],
            "each profile once, though two of the saves were under test"
        );

        let mut latest = fourth;
        for _ in 0..20 {
            latest = save_as(
                &fx,
                &image,
                line,
                OperationalMode::Production,
                Profile::Test,
            )?;
        }
        assert_eq!(
            latest.saves.len(),
            3,
            "the record does not grow with the number of saves: {latest:?}"
        );
        assert_eq!(fx.store.list()?, vec![latest]);
        Ok(())
    }

    #[test]
    fn metadata_from_before_saves_were_recorded_stands_for_the_one_save_its_fields_describe(
    ) -> TestResult {
        let generated = image()?;
        for (home, again_under) in [
            (Profile::Prod, Profile::Test),
            (Profile::Test, Profile::Sim),
            (Profile::Sim, Profile::Test),
        ] {
            for image in every_kind_of_image()? {
                let fx = fixture_at_home_on(home)?;
                let line = line_of(&image);
                let saved = stored_as(&fx, &image, line, OperationalMode::Production, again_under)?;
                let older = as_an_older_daemon_wrote_it(&fx, &saved, &["profile"])?;
                assert_eq!(older.profile, None);
                let its_one_save =
                    way(older.created_at_ms, line, OperationalMode::Production, home);
                assert_eq!(
                    fx.store.saves_of(&older).as_ref(),
                    [its_one_save],
                    "{home:?}"
                );
                assert_eq!(fx.store.profiles_of(&older), [home], "{home:?}");

                let again = save_as(&fx, &generated, line, OperationalMode::Testing, again_under)?;
                assert_eq!(again.header, BackupHeader::Generated, "{:?}", image.header);
                assert_eq!(
                    again.saves,
                    [
                        its_one_save,
                        way(
                            again.created_at_ms,
                            line,
                            OperationalMode::Testing,
                            again_under
                        )
                    ],
                    "{home:?}: the save the older metadata stood for is written down, under \
                     the profile of its directory"
                );
                let for_prod = for_a_write_on(&fx, Profile::Prod, line);
                if home == Profile::Prod {
                    assert_eq!(
                        for_prod?,
                        Some(again),
                        "prod's own directory, so prod's backup"
                    );
                } else {
                    assert!(
                        matches!(for_prod, Err(BackupError::NoProdProfileBackup)),
                        "{home:?}: {for_prod:?}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn metadata_from_before_saves_were_recorded_still_supplies_the_production_digest() -> TestResult
    {
        let of_its_tables = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        let generated = image()?;
        for image in every_kind_of_image()? {
            let line = line_of(&image);

            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            let older = as_an_older_daemon_wrote_it(&fx, &saved, &[])?;
            assert_eq!(older.operational_mode, Some(OperationalMode::Production));
            assert_eq!(
                production_digest_on(&fx, line)?,
                Some(of_its_tables.clone()),
                "{line:?}: a Production backup from an older daemon is one still"
            );
            assert_eq!(production_digest_on(&fx, the_other_line(line))?, None);
            let again = save_as(
                &fx,
                &generated,
                line,
                OperationalMode::Testing,
                Profile::Test,
            )?;
            assert_eq!(again.id, older.id);
            assert_eq!(
                production_digest_on(&fx, line)?,
                Some(of_its_tables.clone()),
                "{line:?}: and stays one when the image is saved again in Testing mode"
            );

            let fx = fixture()?;
            let saved = stored_for_production(&fx, &image)?;
            let records_no_mode = as_an_older_daemon_wrote_it(&fx, &saved, &["operational_mode"])?;
            assert_eq!(records_no_mode.operational_mode, None);
            assert_eq!(
                fx.store
                    .saves_of(&records_no_mode)
                    .iter()
                    .map(|save| save.operational_mode)
                    .collect::<Vec<_>>(),
                [None]
            );
            assert_eq!(
                production_digest_on(&fx, line)?,
                None,
                "{line:?}: metadata that records no mode was not saved in Production mode"
            );
        }
        Ok(())
    }

    #[test]
    fn a_testing_save_of_an_unchanged_image_does_not_take_its_production_backup_away() -> TestResult
    {
        let of_its_tables = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        let generated = image()?;
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let line = line_of(&image);
            let in_production = stored_as(
                &fx,
                &image,
                line,
                OperationalMode::Production,
                Profile::Prod,
            )?;
            assert_eq!(
                production_digest_on(&fx, line)?,
                Some(of_its_tables.clone())
            );

            let in_testing = save_as(
                &fx,
                &generated,
                line,
                OperationalMode::Testing,
                Profile::Test,
            )?;
            assert_eq!(in_testing.id, in_production.id, "the unit has not changed");
            assert_eq!(in_testing.operational_mode, Some(OperationalMode::Testing));
            assert_eq!(
                fx.store.list()?,
                vec![in_testing],
                "it still loads and counts"
            );
            assert_eq!(
                production_digest_on(&fx, line)?,
                Some(of_its_tables.clone()),
                "{line:?}: the image was saved in Production mode, and still was"
            );
            assert_eq!(production_digest_on(&fx, the_other_line(line))?, None);
        }
        Ok(())
    }

    #[test]
    fn the_latest_production_backup_is_the_one_last_saved_in_production_mode() -> TestResult {
        let fx = fixture()?;
        let unchanged = image()?;
        let (changed, of_the_changed) = an_image_with_other_names()?;
        let line = THE_LINE;
        let in_production =
            |image| save_as(&fx, image, line, OperationalMode::Production, Profile::Prod);

        let older = as_if_saved_at(&fx, &in_production(&unchanged)?, 1_000)?;
        let newer = as_if_saved_at(&fx, &in_production(&changed)?, 2_000)?;
        assert_eq!(fx.store.list()?, vec![newer.clone(), older.clone()]);
        assert_eq!(
            production_digest_on(&fx, line)?,
            Some(of_the_changed.clone())
        );

        let older_again = save_as(
            &fx,
            &unchanged,
            line,
            OperationalMode::Testing,
            Profile::Test,
        )?;
        assert_eq!(older_again.id, older.id);
        assert!(older_again.created_at_ms > newer.created_at_ms);
        assert_eq!(
            fx.store.list()?,
            vec![older_again.clone(), newer.clone()],
            "the list goes by when a backup was last saved, in any mode"
        );
        assert_eq!(
            production_digest_on(&fx, line)?,
            Some(of_the_changed),
            "saved again in Testing mode, the older Production backup is no newer a \
             Production backup than it was: the unit's last Production state is the other one"
        );

        Ok(())
    }

    #[test]
    fn a_later_production_save_of_an_image_makes_it_the_latest_production_backup() -> TestResult {
        let unchanged = image()?;
        let of_the_unchanged = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        let (changed, of_the_changed) = an_image_with_other_names()?;
        let line = THE_LINE;
        for again_under in [Profile::Prod, Profile::Test] {
            let fx = fixture()?;
            let in_production =
                |image, profile| save_as(&fx, image, line, OperationalMode::Production, profile);
            let older = as_if_saved_at(&fx, &in_production(&unchanged, Profile::Prod)?, 1_000)?;
            as_if_saved_at(&fx, &in_production(&changed, Profile::Prod)?, 2_000)?;
            assert_eq!(
                production_digest_on(&fx, line)?,
                Some(of_the_changed.clone())
            );

            let older_again = in_production(&unchanged, again_under)?;
            assert_eq!(older_again.id, older.id);
            assert!(older_again.created_at_ms > 2_000);
            assert_eq!(
                production_digest_on(&fx, line)?,
                Some(of_the_unchanged.clone()),
                "{again_under:?}: saved again in Production mode, it is the latest \
                 Production backup, whichever profile it is saved under this time"
            );
        }
        Ok(())
    }

    #[test]
    fn of_two_production_backups_saved_at_the_same_time_the_one_saved_last_is_taken() -> TestResult
    {
        let unchanged = image()?;
        let of_the_unchanged = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        let (changed, of_the_changed) = an_image_with_other_names()?;
        let line = THE_LINE;
        for (saved_again, its_digest) in
            [(&unchanged, &of_the_unchanged), (&changed, &of_the_changed)]
        {
            let fx = fixture()?;
            for image in [&unchanged, &changed] {
                let in_production =
                    save_as(&fx, image, line, OperationalMode::Production, Profile::Prod)?;
                as_if_saved_at(&fx, &in_production, 1_000)?;
            }
            save_as(
                &fx,
                saved_again,
                line,
                OperationalMode::Testing,
                Profile::Test,
            )?;
            assert_eq!(
                production_digest_on(&fx, line)?.as_ref(),
                Some(its_digest),
                "both were saved in Production mode at the same time, and this one was saved \
                 again since"
            );
        }
        Ok(())
    }

    #[test]
    fn pruning_goes_by_when_a_backup_was_last_saved_and_not_by_its_production_save() -> TestResult {
        let fx = fixture()?;
        let unchanged = image()?;
        let of_the_unchanged = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        let (changed, _of_the_changed) = an_image_with_other_names()?;
        let line = THE_LINE;
        let older = save_as(
            &fx,
            &unchanged,
            line,
            OperationalMode::Production,
            Profile::Prod,
        )?;
        as_if_saved_at(&fx, &older, 1_000)?;
        let newer = save_as(
            &fx,
            &changed,
            line,
            OperationalMode::Production,
            Profile::Prod,
        )?;
        as_if_saved_at(&fx, &newer, 2_000)?;
        let older_again = save_as(
            &fx,
            &unchanged,
            line,
            OperationalMode::Testing,
            Profile::Test,
        )?;

        fx.store.prune_to_keep(1, &[])?;

        assert_eq!(
            fx.store.list()?,
            vec![older_again],
            "the one last saved is the one that is kept"
        );
        assert_eq!(
            production_digest_on(&fx, line)?,
            Some(of_the_unchanged),
            "and its Production save, from before, is the latest there now is"
        );
        Ok(())
    }

    #[test]
    fn a_save_on_the_other_line_neither_gives_prod_a_backup_nor_takes_one_away() -> TestResult {
        let image = image()?;
        let of_its_tables = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        for first in [BackupLine::Simulator, BackupLine::Serial] {
            let then = the_other_line(first);
            let fx = fixture_at_home_on(Profile::Test)?;
            let on_prod = save_as(
                &fx,
                &image,
                first,
                OperationalMode::Production,
                Profile::Prod,
            )?;
            assert_eq!(for_a_write_on(&fx, Profile::Prod, first)?, Some(on_prod));
            let never_saved_there = for_a_write_on(&fx, Profile::Prod, then);
            assert!(
                matches!(
                    (then, &never_saved_there),
                    (BackupLine::Serial, Err(BackupError::NoSerialBackup))
                        | (BackupLine::Simulator, Err(BackupError::NoSimulatorBackup))
                ),
                "{first:?} only: {never_saved_there:?}"
            );

            let on_the_other_line =
                save_as(&fx, &image, then, OperationalMode::Testing, Profile::Test)?;
            assert_eq!(
                on_the_other_line.taken_on(),
                Some(then),
                "its fields are those of the later save"
            );
            assert_eq!(
                fx.store.profiles_of(&on_the_other_line),
                [Profile::Test, Profile::Prod],
                "both saves are on record"
            );

            let where_it_was = fx
                .store
                .require_backup_for_write(Profile::Prod, transport_of(first))?;
            assert_eq!(
                where_it_was.backup(),
                Some(&on_the_other_line),
                "{first:?} then {then:?}: a later save on the other line takes nothing from \
                 the save under prod on this one"
            );
            assert_eq!(
                (where_it_was.profile(), where_it_was.line()),
                (Profile::Prod, first),
                "and the gate says which save it went by, not which was the latest"
            );
            let for_prod = for_a_write_on(&fx, Profile::Prod, then);
            assert!(
                matches!(for_prod, Err(BackupError::NoProdProfileBackup)),
                "{first:?} then {then:?}: under prod it was saved on the other line only: \
                 {for_prod:?}"
            );
            assert_eq!(
                for_a_write_on(&fx, Profile::Test, then)?,
                Some(on_the_other_line)
            );
            assert_eq!(
                for_a_write_on(&fx, Profile::Test, first)?,
                None,
                "{first:?} then {then:?}: under test it was saved on the other line only"
            );
            assert_eq!(
                production_digest_on(&fx, first)?,
                Some(of_its_tables.clone()),
                "{first:?}: it was saved in Production mode on this line"
            );
            assert_eq!(
                production_digest_on(&fx, then)?,
                None,
                "{then:?}: and never on this one"
            );
        }
        Ok(())
    }

    #[test]
    fn of_the_backups_saved_under_prod_on_a_line_the_one_last_saved_on_that_line_stands(
    ) -> TestResult {
        let unchanged = image()?;
        let mut other_names = synthetic_db();
        let names = other_names.get_mut(&0x25).ok_or("no table 0x25")?;
        *names.first_mut().ok_or("table 0x25 is empty")? ^= 0xFF;
        let changed = image_from_wire(&other_names, &Label::default())?;
        for line in [BackupLine::Serial, BackupLine::Simulator] {
            let fx = fixture_at_home_on(Profile::Test)?;
            let on_prod =
                |image| save_as(&fx, image, line, OperationalMode::Production, Profile::Prod);
            let on_test_on =
                |image, on| save_as(&fx, image, on, OperationalMode::Testing, Profile::Test);
            let older = as_if_saved_at(&fx, &on_prod(&unchanged)?, 1_000)?;
            let newer = as_if_saved_at(&fx, &on_prod(&changed)?, 2_000)?;
            assert_eq!(
                for_a_write_on(&fx, Profile::Prod, line)?,
                Some(newer.clone())
            );

            let older_on_the_other_line = on_test_on(&unchanged, the_other_line(line))?;
            assert_eq!(older_on_the_other_line.id, older.id);
            assert_eq!(
                fx.store.list()?,
                vec![older_on_the_other_line, newer.clone()],
                "the older one was saved last, on the other line"
            );
            assert_eq!(
                for_a_write_on(&fx, Profile::Prod, line)?,
                Some(newer),
                "{line:?}: a save on the other line makes a backup no newer on this one"
            );

            let older_on_this_line = on_test_on(&unchanged, line)?;
            assert_eq!(
                for_a_write_on(&fx, Profile::Prod, line)?,
                Some(older_on_this_line),
                "{line:?}: saved on this line again, it is what the unit last held, and it \
                 was saved under prod on this line before"
            );
        }
        Ok(())
    }

    /// `hex` with its digit at `at` changed to another.
    fn with_the_digit_changed(hex: &str, at: usize) -> Result<String, TestError> {
        let mut digits: Vec<char> = hex.chars().collect();
        let digit = digits.get_mut(at).ok_or("no such digit")?;
        *digit = if *digit == '0' { '1' } else { '0' };
        Ok(digits.into_iter().collect())
    }

    /// The digest the id of `meta` is cut from: that of its tables where it is
    /// recorded, and the file's own hash in metadata written before it was.
    fn the_digest_its_id_is_cut_from(meta: &BackupMeta) -> &str {
        meta.tables_sha256.as_deref().unwrap_or(&meta.sha256)
    }

    /// `meta` with `digest` in the place of the digest its id is cut from.
    fn with_the_digest_its_id_is_cut_from(meta: &BackupMeta, digest: String) -> BackupMeta {
        match meta.tables_sha256 {
            Some(_) => BackupMeta {
                tables_sha256: Some(digest),
                ..meta.clone()
            },
            None => BackupMeta {
                sha256: digest,
                ..meta.clone()
            },
        }
    }

    /// What a look at the metadata file of `saved` finds, with files read as the store
    /// reads them.
    fn look_at(fx: &Fixture, saved: &BackupMeta) -> Found {
        fx.store
            .looked_at(
                &meta_path_of(fx, saved),
                &super::read_regular_file_not_a_link,
            )
            .into()
    }

    #[test]
    fn a_look_at_a_backup_tells_one_found_wanting_from_one_that_was_not_read() -> TestResult {
        type Spoil = fn(&Fixture, &BackupMeta, &BackupImage) -> Result<BackupMeta, TestError>;
        let image = image()?;
        let headerless = kept(BackupHeader::None)?;

        let fx = fixture()?;
        let saved = save_for_production(&fx, &image)?;
        assert_eq!(
            look_at(&fx, &saved),
            Found::ABackup(Box::new(saved), image.bytes.clone()),
            "a backup as it was saved"
        );

        let found_wanting: [(NotCounted, Spoil); 9] = [
            (NotCounted::GeneratedNotAsSaved, |fx, saved, _image| {
                let spoilt = BackupMeta {
                    line: None,
                    ..saved.clone()
                };
                rewritten(fx, &spoilt)?;
                Ok(spoilt)
            }),
            (NotCounted::NotItsId, |fx, saved, _image| {
                let spoilt = with_the_digest_its_id_is_cut_from(
                    saved,
                    with_the_digit_changed(the_digest_its_id_is_cut_from(saved), 0)?,
                );
                rewritten(fx, &spoilt)?;
                Ok(spoilt)
            }),
            (NotCounted::NotItsTablesDigest, |fx, saved, _image| {
                let spoilt = with_the_digest_its_id_is_cut_from(
                    saved,
                    with_the_digit_changed(the_digest_its_id_is_cut_from(saved), ID_HEX_DIGITS)?,
                );
                rewritten(fx, &spoilt)?;
                Ok(spoilt)
            }),
            (NotCounted::ImageChanged, |fx, saved, _image| {
                let spoilt = BackupMeta {
                    sha256: with_the_digit_changed(&saved.sha256, 0)?,
                    ..saved.clone()
                };
                rewritten(fx, &spoilt)?;
                Ok(spoilt)
            }),
            (NotCounted::NotItsPath, |fx, saved, _image| {
                let spoilt = BackupMeta {
                    path: saved.path.with_extension("elsewhere"),
                    ..saved.clone()
                };
                rewritten(fx, &spoilt)?;
                Ok(spoilt)
            }),
            (NotCounted::ImageTooShort, |_fx, saved, image| {
                let (_, cut) = image.bytes.split_last().ok_or("an empty image")?;
                std::fs::write(&saved.path, cut)?;
                Ok(saved.clone())
            }),
            (NotCounted::ImageChanged, |_fx, saved, image| {
                std::fs::write(&saved.path, last_byte_changed(&image.bytes)?)?;
                Ok(saved.clone())
            }),
            (NotCounted::NotItsTables, |fx, saved, _image| {
                let spoilt = with_the_first_table_listed_wrongly(saved)?;
                rewritten(fx, &spoilt)?;
                Ok(spoilt)
            }),
            (NotCounted::DigestNotItsImage, |fx, saved, _image| {
                let spoilt = BackupMeta {
                    caller_id_digest: Some(a_digest_of_other_tables()),
                    ..saved.clone()
                };
                rewritten(fx, &spoilt)?;
                Ok(spoilt)
            }),
        ];
        for (reason, spoil) in found_wanting {
            let fx = fixture()?;
            let spoilt = spoil(&fx, &save_for_production(&fx, &image)?, &image)?;
            assert_eq!(fx.store.image_of(&spoilt)?, Err(reason));
            assert_eq!(
                look_at(&fx, &spoilt),
                Found::DoesNotCount,
                "read and found wanting"
            );
        }

        let fx = fixture()?;
        let (first, rest) = headerless.bytes.split_first().ok_or("an empty image")?;
        let does_not_decode = placed_by_hand(
            &fx,
            &[[!first].as_slice(), rest].concat(),
            BackupHeader::None,
            &headerless.tables,
        )?;
        assert_eq!(
            fx.store.image_of(&does_not_decode)?,
            Err(NotCounted::ImageUndecodable)
        );
        assert_eq!(look_at(&fx, &does_not_decode), Found::DoesNotCount);

        let fx = fixture()?;
        let saved = save_for_production(&fx, &image)?;
        let another_name = fx.store.dir().join("0123456789abcdef.meta");
        std::fs::rename(meta_path_of(&fx, &saved), &another_name)?;
        assert_eq!(fx.store.image_of(&saved)?, Ok(image.bytes.clone()));
        assert_eq!(
            Found::from(
                fx.store
                    .looked_at(&another_name, &super::read_regular_file_not_a_link)
            ),
            Found::DoesNotCount,
            "metadata in a file not named for its id"
        );

        let fx = fixture()?;
        let saved = save_for_production(&fx, &image)?;
        std::fs::write(meta_path_of(&fx, &saved), b"not json")?;
        assert_eq!(
            look_at(&fx, &saved),
            Found::DoesNotCount,
            "metadata that does not parse"
        );

        let not_read: [(Refused, Spoil); 3] = [
            (
                Refused::Unreadable(ErrorKind::NotFound),
                |_fx, saved, _image| {
                    std::fs::remove_file(&saved.path)?;
                    Ok(saved.clone())
                },
            ),
            (Refused::NotAFile, |_fx, saved, _image| {
                std::fs::remove_file(&saved.path)?;
                std::fs::create_dir(&saved.path)?;
                Ok(saved.clone())
            }),
            (Refused::TooLong, |_fx, saved, image| {
                std::fs::write(
                    &saved.path,
                    [image.bytes.as_slice(), [0u8].as_slice()].concat(),
                )?;
                Ok(saved.clone())
            }),
        ];
        for (refused, spoil) in not_read {
            let fx = fixture()?;
            let spoilt = spoil(&fx, &save_for_production(&fx, &image)?, &image)?;
            assert_eq!(fx.store.image_refused_of(&spoilt), Some(refused));
            assert_eq!(look_at(&fx, &spoilt), Found::ImageNotRead(refused));
        }

        let fx = fixture()?;
        let saved = save_for_production(&fx, &image)?;
        let meta_path = meta_path_of(&fx, &saved);
        let with_the_image_refused = |path: &Path, limit: usize| {
            if path == saved.path {
                Err(ReadRefused::Unreadable(ErrorKind::PermissionDenied.into()))
            } else {
                super::read_regular_file_not_a_link(path, limit)
            }
        };
        assert_eq!(
            Found::from(fx.store.looked_at(&meta_path, &with_the_image_refused)),
            Found::ImageNotRead(Refused::Unreadable(ErrorKind::PermissionDenied))
        );

        type Refusal = fn(usize) -> ReadRefused;
        let the_metadata_is_refused_as: [(Refusal, Found); 6] = [
            (|_limit| ReadRefused::NotAFile, Found::DoesNotCount),
            (|_limit| ReadRefused::TargetGone, Found::DoesNotCount),
            (|limit| ReadRefused::TooLong { limit }, Found::DoesNotCount),
            (
                |_limit| ReadRefused::Unreadable(ErrorKind::NotFound.into()),
                Found::NoMetadata,
            ),
            (
                |_limit| ReadRefused::Unreadable(ErrorKind::PermissionDenied.into()),
                Found::MetadataNotRead(Refused::Unreadable(ErrorKind::PermissionDenied)),
            ),
            (
                |_limit| ReadRefused::Unreadable(ErrorKind::UnexpectedEof.into()),
                Found::MetadataNotRead(Refused::Unreadable(ErrorKind::UnexpectedEof)),
            ),
        ];
        for (refusal, found) in the_metadata_is_refused_as {
            let with_the_metadata_refused = |path: &Path, limit: usize| {
                if path == meta_path {
                    Err(refusal(limit))
                } else {
                    super::read_regular_file_not_a_link(path, limit)
                }
            };
            assert_eq!(
                Found::from(fx.store.looked_at(&meta_path, &with_the_metadata_refused)),
                found,
                "{:?}",
                refusal(super::META_LIMIT)
            );
        }
        Ok(())
    }

    #[test]
    fn a_save_over_a_backup_that_does_not_count_takes_nothing_from_it() -> TestResult {
        type Spoil = fn(&Fixture, &BackupMeta, &Kept) -> TestResult;
        let generated = image()?;
        let spoilt_in: [(&str, Spoil); 12] = [
            (
                "its metadata is longer than any metadata",
                |fx, saved, _image| {
                    Ok(std::fs::write(
                        meta_path_of(fx, saved),
                        vec![b' '; super::META_LIMIT + 1],
                    )?)
                },
            ),
            ("its metadata is a link", |fx, saved, _image| {
                let meta_path = meta_path_of(fx, saved);
                let moved = meta_path.with_extension("moved");
                std::fs::rename(&meta_path, &moved)?;
                Ok(std::os::unix::fs::symlink(&moved, &meta_path)?)
            }),
            ("its metadata is a link to nothing", |fx, saved, _image| {
                let meta_path = meta_path_of(fx, saved);
                std::fs::remove_file(&meta_path)?;
                Ok(std::os::unix::fs::symlink(
                    fx.store.dir().join("nothing-here"),
                    &meta_path,
                )?)
            }),
            ("its metadata records another id", |fx, saved, _image| {
                Ok(std::fs::write(
                    meta_path_of(fx, saved),
                    serde_json::to_vec_pretty(&BackupMeta {
                        id: with_the_digit_changed(&saved.id, 0)?,
                        ..saved.clone()
                    })?,
                )?)
            }),
            (
                "its metadata records a digest of its tables that its id does not start",
                |fx, saved, _image| {
                    rewritten(
                        fx,
                        &with_the_digest_its_id_is_cut_from(
                            saved,
                            with_the_digit_changed(the_digest_its_id_is_cut_from(saved), 0)?,
                        ),
                    )
                },
            ),
            (
                "its metadata records another digest of its tables that its id starts",
                |fx, saved, _image| {
                    rewritten(
                        fx,
                        &with_the_digest_its_id_is_cut_from(
                            saved,
                            with_the_digit_changed(
                                the_digest_its_id_is_cut_from(saved),
                                ID_HEX_DIGITS,
                            )?,
                        ),
                    )
                },
            ),
            (
                "its metadata records another hash of its file",
                |fx, saved, _image| {
                    rewritten(
                        fx,
                        &BackupMeta {
                            sha256: with_the_digit_changed(&saved.sha256, 0)?,
                            ..saved.clone()
                        },
                    )
                },
            ),
            ("its metadata lists other tables", |fx, saved, _image| {
                rewritten(fx, &with_the_first_table_listed_wrongly(saved)?)
            }),
            (
                "its metadata records another digest",
                |fx, saved, _image| {
                    rewritten(
                        fx,
                        &BackupMeta {
                            caller_id_digest: Some(a_digest_of_other_tables()),
                            ..saved.clone()
                        },
                    )
                },
            ),
            ("its metadata records another path", |fx, saved, _image| {
                rewritten(
                    fx,
                    &BackupMeta {
                        path: saved.path.with_extension("elsewhere"),
                        ..saved.clone()
                    },
                )
            }),
            ("its metadata does not parse", |fx, saved, _image| {
                Ok(std::fs::write(meta_path_of(fx, saved), b"not json")?)
            }),
            (
                "its image is not the one that was saved",
                |_fx, saved, image| {
                    Ok(std::fs::write(
                        &saved.path,
                        last_byte_changed(&image.bytes)?,
                    )?)
                },
            ),
        ];
        for (how, spoil) in spoilt_in {
            for image in every_kind_of_image()? {
                let fx = fixture_at_home_on(Profile::Test)?;
                let line = line_of(&image);
                let on_prod = stored_as(
                    &fx,
                    &image,
                    line,
                    OperationalMode::Production,
                    Profile::Prod,
                )?;
                spoil(&fx, &on_prod, &image)?;
                assert!(fx.store.list()?.is_empty(), "{how}: it no longer counts");

                let again = save_as(
                    &fx,
                    &generated,
                    line,
                    OperationalMode::Testing,
                    Profile::Test,
                )?;
                assert_eq!(again.id, on_prod.id, "{how}");
                assert_eq!(
                    again.saves,
                    [way(
                        again.created_at_ms,
                        line,
                        OperationalMode::Testing,
                        Profile::Test
                    )],
                    "{how}: its record begins with this save"
                );
                assert_eq!(fx.store.list()?, vec![again], "{how}: it counts again");
                let for_prod = for_a_write_on(&fx, Profile::Prod, line);
                assert!(
                    matches!(for_prod, Err(BackupError::NoProdProfileBackup)),
                    "{how}: what did not count was not a backup taken under prod: {for_prod:?}"
                );
                assert_eq!(
                    production_digest_on(&fx, line)?,
                    None,
                    "{how}: nor one saved in Production mode"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_refused_save_says_its_cause_once_in_a_chain_walk() {
        use std::error::Error;
        let text = std::io::Error::from(ErrorKind::PermissionDenied).to_string();
        let denied = || ReadRefused::Unreadable(ErrorKind::PermissionDenied.into());
        for cause in [
            UnreadBackup::Metadata(denied()),
            UnreadBackup::Image(denied()),
        ] {
            assert!(cause.source().is_none(), "{:?}", cause.source());
            assert_eq!(
                chain_walk(&cause).matches(&text).count(),
                1,
                "{}",
                chain_walk(&cause)
            );
            let refused = BackupError::SavedBackupUnread {
                id: "0123456789abcdef".into(),
                cause,
            };
            assert!(refused.source().is_none(), "{:?}", refused.source());
            assert_eq!(
                chain_walk(&refused).matches(&text).count(),
                1,
                "{}",
                chain_walk(&refused)
            );
        }
    }

    #[test]
    fn a_save_that_cannot_read_the_backup_it_writes_over_writes_nothing_and_loses_no_save(
    ) -> TestResult {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum File {
            Metadata,
            Image,
        }
        type Refusal = fn(usize) -> ReadRefused;
        let said_of = |file: &str, kind: ErrorKind| {
            format!("its {file} cannot be read: {}", std::io::Error::from(kind))
        };
        let not_read_because: [(String, File, Refusal); 6] = [
            (
                said_of("metadata", ErrorKind::PermissionDenied),
                File::Metadata,
                |_limit| ReadRefused::Unreadable(ErrorKind::PermissionDenied.into()),
            ),
            (
                said_of("metadata", ErrorKind::UnexpectedEof),
                File::Metadata,
                |_limit| ReadRefused::Unreadable(ErrorKind::UnexpectedEof.into()),
            ),
            (
                said_of("image", ErrorKind::PermissionDenied),
                File::Image,
                |_limit| ReadRefused::Unreadable(ErrorKind::PermissionDenied.into()),
            ),
            ("its image is not there".into(), File::Image, |_limit| {
                ReadRefused::Unreadable(ErrorKind::NotFound.into())
            }),
            (
                "its image is not a regular file".into(),
                File::Image,
                |_limit| ReadRefused::NotAFile,
            ),
            (
                "its image is longer than any backup of its kind".into(),
                File::Image,
                |limit| ReadRefused::TooLong { limit },
            ),
        ];
        let of_its_tables = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        let generated = image()?;
        for (why, which, refusal) in not_read_because {
            for image in every_kind_of_image()? {
                let fx = fixture_at_home_on(Profile::Test)?;
                let line = line_of(&image);
                let on_prod = stored_as(
                    &fx,
                    &image,
                    line,
                    OperationalMode::Production,
                    Profile::Prod,
                )?;
                let meta_path = meta_path_of(&fx, &on_prod);
                let as_it_was = std::fs::read(&meta_path)?;
                let files_as_they_were = files_in(&fx)?;
                let not_read = match which {
                    File::Metadata => meta_path.clone(),
                    File::Image => on_prod.path.clone(),
                };
                let all_but_that_one = |path: &Path, limit: usize| {
                    if path == not_read {
                        Err(refusal(limit))
                    } else {
                        super::read_regular_file_not_a_link(path, limit)
                    }
                };

                let refused = fx.store.save_with(
                    &generated,
                    &fx.goliath,
                    Taken {
                        line,
                        operational_mode: OperationalMode::Testing,
                        profile: Profile::Test,
                    },
                    &Files {
                        read: &all_but_that_one,
                        ..Files::committed()
                    },
                );

                let Err(refused) = refused else {
                    return Err(format!("{why}: the save was not refused").into());
                };
                let BackupError::SavedBackupUnread { id, cause } = &refused else {
                    return Err(format!("{why}: refused for another reason: {refused:?}").into());
                };
                assert_eq!(*id, on_prod.id, "{why}");
                let (file, how) = match cause {
                    UnreadBackup::Metadata(how) => (File::Metadata, how),
                    UnreadBackup::Image(how) => (File::Image, how),
                };
                let as_the_read_gave_it = refusal(0);
                assert_eq!(
                    (file, Refused::from(how)),
                    (which, Refused::from(&as_the_read_gave_it)),
                    "{why}: the cause is the file that was not read and the refusal of its \
                     read, with the I/O error in it where there was one"
                );
                let said = refused.to_string();
                assert!(
                    said.contains(&on_prod.id) && said.contains(&format!("({why})")),
                    "{why}: the refusal names the backup, the file and what kept it from \
                     being read: {said}"
                );
                assert!(
                    !said.contains(&fx.store.dir().display().to_string()),
                    "{why}: and no path: {said}"
                );
                if let Some(io_error) = why.split_once(": ").map(|(_file, io_error)| io_error) {
                    assert_eq!(
                        said.matches(io_error).count(),
                        1,
                        "{why}: the I/O error is said once: {said}"
                    );
                }
                assert_eq!(
                    std::fs::read(&meta_path)?,
                    as_it_was,
                    "{why}: the metadata is as it was"
                );
                assert_eq!(
                    files_in(&fx)?,
                    files_as_they_were,
                    "{why}, {:?}: no file was written beside its image",
                    image.header
                );
                assert_eq!(
                    std::fs::read(&on_prod.path)?,
                    image.bytes,
                    "{why}, {:?}: and none over it",
                    image.header
                );
                assert_eq!(fx.store.list()?, vec![on_prod.clone()]);
                assert_eq!(
                    for_a_write_on(&fx, Profile::Prod, line)?,
                    Some(on_prod.clone()),
                    "{why}: prod still has its backup"
                );
                assert_eq!(
                    production_digest_on(&fx, line)?,
                    Some(of_its_tables.clone()),
                    "{why}: and the switch to Production its digest"
                );

                let once_it_reads = save_as(
                    &fx,
                    &generated,
                    line,
                    OperationalMode::Testing,
                    Profile::Test,
                )?;
                assert_eq!(
                    fx.store.profiles_of(&once_it_reads),
                    [Profile::Test, Profile::Prod],
                    "{why}: taken again when it can be read, both saves are on record"
                );
            }
        }
        let said = BackupError::SavedBackupUnread {
            id: "0123456789abcdef".into(),
            cause: UnreadBackup::Image(ReadRefused::Unreadable(ErrorKind::NotFound.into())),
        }
        .to_string();
        assert!(
            said.contains("0123456789abcdef")
                && said.contains("(its image is not there)")
                && said.contains("nothing was written"),
            "the refusal names the backup, the file and what happened to the save: {said}"
        );
        Ok(())
    }

    #[test]
    fn a_save_of_an_image_whose_metadata_is_gone_begins_its_record_again_and_says_nothing(
    ) -> TestResult {
        let generated = image()?;
        for image in every_kind_of_image()? {
            let fx = fixture_at_home_on(Profile::Test)?;
            let line = line_of(&image);
            let on_prod = stored_as(
                &fx,
                &image,
                line,
                OperationalMode::Production,
                Profile::Prod,
            )?;
            std::fs::remove_file(meta_path_of(&fx, &on_prod))?;
            assert!(on_prod.path.exists());

            let (again, log) = logged(|| {
                save_as(
                    &fx,
                    &generated,
                    line,
                    OperationalMode::Testing,
                    Profile::Test,
                )
            });
            let again = again?;
            assert_eq!(again.id, on_prod.id);
            assert_eq!(
                again.saves,
                [way(
                    again.created_at_ms,
                    line,
                    OperationalMode::Testing,
                    Profile::Test
                )],
                "there was no metadata, so there was nothing to keep and nothing to lose"
            );
            assert_eq!(log, "", "and no metadata is not a fault");
            assert_eq!(fx.store.list()?, vec![again]);
        }
        Ok(())
    }

    #[test]
    fn the_gate_and_the_lookup_go_by_the_saves_on_record_and_not_by_the_fields_beside_them(
    ) -> TestResult {
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let line = line_of(&image);
            let saved = stored_as(&fx, &image, line, OperationalMode::Testing, Profile::Test)?;
            let fields_say_more = BackupMeta {
                operational_mode: Some(OperationalMode::Production),
                profile: Some(Profile::Prod),
                ..saved
            };
            rewritten(&fx, &fields_say_more)?;
            assert_eq!(fx.store.list()?, vec![fields_say_more.clone()]);
            assert_eq!(fx.store.profiles_of(&fields_say_more), [Profile::Test]);
            let for_prod = for_a_write_on(&fx, Profile::Prod, line);
            assert!(
                matches!(for_prod, Err(BackupError::NoProdProfileBackup)),
                "{line:?}: {for_prod:?}"
            );
            assert_eq!(production_digest_on(&fx, line)?, None, "{line:?}");
        }
        Ok(())
    }

    #[test]
    fn a_save_logs_nothing_about_the_backup_it_writes_over_when_there_is_none_or_it_counts(
    ) -> TestResult {
        let generated = image()?;
        let fx = fixture()?;
        let (first, log) = logged(|| {
            save_as(
                &fx,
                &generated,
                THE_LINE,
                OperationalMode::Production,
                Profile::Prod,
            )
        });
        first?;
        assert_eq!(
            log, "",
            "a first save finds no metadata, and that is not a fault"
        );
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let line = line_of(&image);
            stored_as(
                &fx,
                &image,
                line,
                OperationalMode::Production,
                Profile::Prod,
            )?;
            let (again, log) = logged(|| {
                save_as(
                    &fx,
                    &generated,
                    line,
                    OperationalMode::Production,
                    Profile::Test,
                )
            });
            assert_eq!(
                fx.store.profiles_of(&again?),
                [Profile::Test, Profile::Prod],
                "{:?}",
                image.header
            );
            assert_eq!(
                log, "",
                "{:?}: a backup that counts is added to, or moved to a generated .dbh, \
                 without a word",
                image.header
            );
        }
        Ok(())
    }

    #[test]
    fn a_production_save_on_one_line_is_not_replaced_by_the_same_way_of_saving_on_the_other(
    ) -> TestResult {
        let image = image()?;
        let of_its_tables = crate::caller_id::caller_id_wire_digest(&synthetic_db())?;
        for (first, then) in [
            (BackupLine::Serial, BackupLine::Simulator),
            (BackupLine::Simulator, BackupLine::Serial),
        ] {
            let fx = fixture()?;
            let on_first = save_as(
                &fx,
                &image,
                first,
                OperationalMode::Production,
                Profile::Prod,
            )?;
            let on_then = save_as(
                &fx,
                &image,
                then,
                OperationalMode::Production,
                Profile::Prod,
            )?;
            assert_eq!(on_first.id, on_then.id, "{first:?} then {then:?}");
            assert_eq!(
                on_then.saves.len(),
                2,
                "{first:?} then {then:?}: one save for each line is on record: {:?}",
                on_then.saves
            );
            for line in [first, then] {
                assert_eq!(
                    production_digest_on(&fx, line)?.as_ref(),
                    Some(&of_its_tables),
                    "{first:?} then {then:?}: the Production save on {line:?} is still there \
                     for the switch back to Production to compare the unit with"
                );
                assert_eq!(
                    for_a_write_on(&fx, Profile::Prod, line)?.map(|backup| backup.id),
                    Some(on_first.id.clone()),
                    "{first:?} then {then:?}: a write on prod on {line:?} still has its backup"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_save_over_metadata_that_does_not_count_for_any_one_reason_begins_its_record_again(
    ) -> TestResult {
        type Spoil = fn(&BackupMeta) -> BackupMeta;
        let generated = image()?;
        let in_the_metadata: [(&str, Spoil); 5] = [
            ("its file is not named for its id", |saved| BackupMeta {
                id: "0000000000000000".into(),
                ..saved.clone()
            }),
            ("its id does not start the digest it is cut from", |saved| {
                let cut_from = the_digest_its_id_is_cut_from(saved);
                let another = if cut_from.starts_with('f') { "0" } else { "f" };
                let mut changed = cut_from.to_string();
                changed.replace_range(0..1, another);
                with_the_digest_its_id_is_cut_from(saved, changed)
            }),
            (
                "its metadata records another digest of its tables",
                |saved| {
                    let cut_from = the_digest_its_id_is_cut_from(saved);
                    let another = if cut_from.ends_with('f') { "0" } else { "f" };
                    let mut changed = cut_from.to_string();
                    let last = changed.len() - 1;
                    changed.replace_range(last.., another);
                    with_the_digest_its_id_is_cut_from(saved, changed)
                },
            ),
            ("its metadata records another hash of its file", |saved| {
                BackupMeta {
                    sha256: {
                        let mut changed = saved.sha256.clone();
                        let last = changed.len() - 1;
                        changed.replace_range(
                            last..,
                            if saved.sha256.ends_with('f') {
                                "0"
                            } else {
                                "f"
                            },
                        );
                        changed
                    },
                    ..saved.clone()
                }
            }),
            ("its metadata lists other tables", |saved| {
                let mut tables = saved.tables.clone();
                if let Some(first) = tables.first_mut() {
                    first.bytes += 1;
                }
                BackupMeta {
                    tables,
                    ..saved.clone()
                }
            }),
        ];
        for (how, spoil) in in_the_metadata {
            for image in every_kind_of_image()? {
                let fx = fixture_at_home_on(Profile::Test)?;
                let line = line_of(&image);
                let on_prod = stored_as(
                    &fx,
                    &image,
                    line,
                    OperationalMode::Production,
                    Profile::Prod,
                )?;
                std::fs::write(
                    meta_path_of(&fx, &on_prod),
                    serde_json::to_vec_pretty(&spoil(&on_prod))?,
                )?;
                assert!(fx.store.list()?.is_empty(), "{how}: it no longer counts");
                let again = save_as(
                    &fx,
                    &generated,
                    line,
                    OperationalMode::Testing,
                    Profile::Test,
                )?;
                assert_eq!(
                    again.saves,
                    [way(
                        again.created_at_ms,
                        line,
                        OperationalMode::Testing,
                        Profile::Test
                    )],
                    "{how}: nothing is taken from it"
                );
                assert_eq!(production_digest_on(&fx, line)?, None, "{how}");
            }
        }

        type Reads = fn(&Path, &Path, usize) -> Result<Vec<u8>, ReadRefused>;
        let through_the_hook: [(&str, Reads); 2] = [
            (
                "its metadata is a link to nothing",
                |meta_path, path, limit| {
                    if path == meta_path {
                        Err(ReadRefused::TargetGone)
                    } else {
                        super::read_regular_file_not_a_link(path, limit)
                    }
                },
            ),
            (
                "its image reads shorter than any backup of its kind",
                |meta_path, path, limit| {
                    let mut read = super::read_regular_file_not_a_link(path, limit)?;
                    if path != meta_path {
                        read.pop();
                    }
                    Ok(read)
                },
            ),
        ];
        for (how, reads) in through_the_hook {
            for image in every_kind_of_image()? {
                let fx = fixture_at_home_on(Profile::Test)?;
                let line = line_of(&image);
                let on_prod = stored_as(
                    &fx,
                    &image,
                    line,
                    OperationalMode::Production,
                    Profile::Prod,
                )?;
                let meta_path = meta_path_of(&fx, &on_prod);
                let as_read = |path: &Path, limit: usize| reads(&meta_path, path, limit);
                let again = fx.store.save_with(
                    &generated,
                    &fx.goliath,
                    Taken {
                        line,
                        operational_mode: OperationalMode::Testing,
                        profile: Profile::Test,
                    },
                    &Files {
                        read: &as_read,
                        ..Files::committed()
                    },
                )?;
                assert_eq!(
                    again.saves,
                    [way(
                        again.created_at_ms,
                        line,
                        OperationalMode::Testing,
                        Profile::Test
                    )],
                    "{how}: it did not count, so nothing is taken from it and the save is not refused"
                );
            }
        }
        Ok(())
    }

    const SYNTHETIC_TABLES_SHA256: &str =
        "22a228eee7bf55301a5351404087a2a1e1b911d9e1b4d78a4d7edcebecc85133";
    const SYNTHETIC_TABLES_REASON: &str = "the tests of `kxprov backup verify` pin the same \
        digest for the same tables, so the daemon and the command cannot come to cut ids from \
        different digests. A change to the simulator's synthetic tables moves both";

    #[test]
    fn the_digest_of_the_synthetic_tables_is_the_one_backup_verify_gives() -> TestResult {
        assert_eq!(
            tables_sha256(&synthetic_db())?,
            SYNTHETIC_TABLES_SHA256,
            "{SYNTHETIC_TABLES_REASON}"
        );
        for image in every_kind_of_image()? {
            assert_eq!(
                tables_sha256_in(&image.bytes, image.header)?,
                SYNTHETIC_TABLES_SHA256,
                "{:?}: every kind of file gives the digest of the tables it holds",
                image.header
            );
        }
        let headerless = kept(BackupHeader::None)?;
        assert_eq!(
            hex::encode(Sha256::digest(&headerless.bytes)),
            tables_sha256_in(&headerless.bytes, BackupHeader::None)?,
            "the hash of a .wire file is the digest of the tables in it. A restore point \
             that a log entry knows by the hash of its .wire alone is compared on the \
             strength of this (`write_log::compare_with_b0`)"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&headerless.bytes)),
            SYNTHETIC_TABLES_SHA256,
            "the digest of the tables is the hash of their wire image"
        );
        Ok(())
    }

    /// The names of the files in the store, sorted.
    fn files_in(fx: &Fixture) -> Result<Vec<String>, TestError> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(fx.store.dir())? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    #[test]
    fn tables_stored_as_a_file_of_an_older_kind_move_to_a_generated_dbh_and_keep_their_saves(
    ) -> TestResult {
        let of_these_tables = tables_sha256(&synthetic_db())?;
        let generated = image()?;
        for header in KINDS_FROM_BEFORE_HEADERS_WERE_GENERATED {
            for second_line in [BackupLine::Simulator, BackupLine::Serial] {
                let first = kept(header)?;
                let first_line = line_of(&first);
                let which = format!("{header:?} on {first_line:?}, and then on {second_line:?}");
                assert!(
                    first.bytes != generated.bytes,
                    "{which}: two files, of the same tables"
                );
                let fx = fixture_at_home_on(Profile::Test)?;
                let stored = as_if_saved_at(
                    &fx,
                    &stored_as(
                        &fx,
                        &first,
                        first_line,
                        OperationalMode::Production,
                        Profile::Prod,
                    )?,
                    1_000,
                )?;
                let its_inode = std::fs::metadata(&stored.path)?.ino();

                let again = save_as(
                    &fx,
                    &generated,
                    second_line,
                    OperationalMode::Testing,
                    Profile::Test,
                )?;

                assert_eq!(again.id, stored.id, "{which}: one id");
                assert_eq!(again.id, id_of(&of_these_tables), "{which}");
                assert_eq!(
                    again,
                    BackupMeta {
                        created_at_ms: again.created_at_ms,
                        operational_mode: Some(OperationalMode::Testing),
                        line: Some(second_line),
                        profile: Some(Profile::Test),
                        saves: vec![
                            way(
                                1_000,
                                first_line,
                                OperationalMode::Production,
                                Profile::Prod
                            ),
                            way(
                                again.created_at_ms,
                                second_line,
                                OperationalMode::Testing,
                                Profile::Test
                            ),
                        ],
                        ..with_a_generated_image(&fx, &stored)?
                    },
                    "{which}: the record is the stored backup's with this save added, and \
                     its length, its hash, its path and its kind are the generated file's"
                );
                assert_eq!(
                    (again.header, again.generator, again.bytes),
                    (
                        BackupHeader::Generated,
                        Some(GENERATOR_VERSION),
                        generated.bytes.len() as u64
                    ),
                    "{which}"
                );
                assert_eq!(again.path, fx.store.image_path(&again.id, again.header));
                assert_eq!(std::fs::read(&again.path)?, generated.bytes, "{which}");
                assert_eq!(fx.store.list()?, vec![again.clone()], "{which}: one record");
                let mut left = vec![format!("{}.dbh", again.id), format!("{}.meta", again.id)];
                if header == BackupHeader::None {
                    left.push(format!("{}.wire", again.id));
                    assert_eq!(
                        (
                            std::fs::metadata(&stored.path)?.ino(),
                            std::fs::read(&stored.path)?
                        ),
                        (its_inode, first.bytes.clone()),
                        "{which}: the old file is left as it was, for prune to remove"
                    );
                }
                assert_eq!(files_in(&fx)?, left, "{which}");
                assert_eq!(
                    fx.store.verified(&again.id)?.tables,
                    synthetic_db(),
                    "{which}"
                );
                assert_eq!(
                    for_a_write_on(&fx, Profile::Prod, first_line)?,
                    Some(again),
                    "{which}: the save under prod is still on record, so prod has its backup"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_wire_backup_from_before_the_digest_of_its_tables_was_recorded_moves_and_keeps_its_save(
    ) -> TestResult {
        let wire = kept(BackupHeader::None)?;
        let generated = image()?;
        let fx = fixture()?;
        let older = placed_by_hand(&fx, &wire.bytes, wire.header, &wire.tables)?;
        assert_eq!(
            (&older.tables_sha256, older.line, older.saves.len()),
            (&None, None, 0),
            "as a daemon wrote it before any of these were recorded"
        );
        assert_eq!(
            older.id,
            id_of(&tables_sha256(&synthetic_db())?),
            "a .wire file is the wire image of its tables, so the id cut from its hash is \
             the id a save cuts from the digest of the tables"
        );
        let its_one_save = way(
            older.created_at_ms,
            BackupLine::Serial,
            OperationalMode::Production,
            Profile::Prod,
        );
        assert_eq!(fx.store.saves_of(&older).as_ref(), [its_one_save]);

        let again = save_as(
            &fx,
            &generated,
            BackupLine::Serial,
            OperationalMode::Testing,
            Profile::Prod,
        )?;

        assert_eq!(again.id, older.id);
        assert_eq!(again.header, BackupHeader::Generated);
        assert_eq!(again.tables_sha256, Some(tables_sha256(&synthetic_db())?));
        assert_eq!(
            again.saves,
            [
                its_one_save,
                way(
                    again.created_at_ms,
                    BackupLine::Serial,
                    OperationalMode::Testing,
                    Profile::Prod
                )
            ],
            "the save its fields described is written down beside this one"
        );
        assert_eq!(fx.store.list()?, vec![again.clone()]);
        assert_eq!(std::fs::read(&again.path)?, generated.bytes);
        assert_eq!(
            std::fs::read(&older.path)?,
            wire.bytes,
            "the .wire file is left"
        );
        assert_eq!(
            production_digest_on(&fx, BackupLine::Serial)?,
            Some(crate::caller_id::caller_id_wire_digest(&synthetic_db())?),
            "its Production save still answers for the unit"
        );
        Ok(())
    }

    #[test]
    fn a_stored_backup_of_other_tables_under_the_id_is_another_backup() -> TestResult {
        let read = &super::read_regular_file_not_a_link;
        let of_these_tables = tables_sha256(&synthetic_db())?;
        let of_other_tables = tables_sha256(&tables_changed_in(0x01)?)?;
        assert_ne!(of_other_tables, of_these_tables);
        let image = image()?;

        let fx = fixture()?;
        let stored = save_for_production(&fx, &image)?;
        let meta_path = meta_path_of(&fx, &stored);
        let saving = Saving {
            id: &stored.id,
            path: &stored.path,
            meta_path: &meta_path,
        };
        assert_eq!(
            fx.store.stored_under(&saving, &of_these_tables, read)?,
            Some(StoredBackup {
                meta: stored.clone(),
                label: Some(DEFAULT_LABEL.to_owned()),
            }),
            "a backup of the same tables is the same backup, found with the label its file has"
        );
        let in_use = fx.store.stored_under(&saving, &of_other_tables, read);
        assert!(
            matches!(&in_use, Err(BackupError::IdInUse { id }) if *id == stored.id),
            "other tables under the same id are another backup: {in_use:?}"
        );
        Ok(())
    }

    #[test]
    fn a_stored_backup_whose_tables_cannot_be_made_out_refuses_the_save_and_says_why() -> TestResult
    {
        let read = &super::read_regular_file_not_a_link;
        let of_these_tables = tables_sha256(&synthetic_db())?;
        let image = image()?;
        let does_not_decode = last_byte_changed(&image.bytes)?;
        let Err(why_not) = tables_sha256_in(&does_not_decode, BackupHeader::Simulator) else {
            return Err("an image with its last byte changed decoded".into());
        };

        let fx = fixture()?;
        let counts_on_its_length_alone =
            placed_by_hand(&fx, &does_not_decode, BackupHeader::Simulator, &[])?;
        assert_eq!(
            fx.store.list()?,
            vec![counts_on_its_length_alone.clone()],
            "a .dbh from before tables were listed counts, though it does not decode"
        );
        let meta_path = meta_path_of(&fx, &counts_on_its_length_alone);
        let saving = Saving {
            id: &counts_on_its_length_alone.id,
            path: &counts_on_its_length_alone.path,
            meta_path: &meta_path,
        };
        let refused = match fx.store.stored_under(&saving, &of_these_tables, read) {
            Err(refused) => refused,
            Ok(taken_for) => {
                return Err(format!(
                    "a backup whose tables cannot be made out was taken for {taken_for:?}"
                )
                .into())
            }
        };
        let BackupError::SavedBackupUndecodable { id, cause } = &refused else {
            return Err(format!(
                "whether it is another backup is not known, and it is not said to be one: \
                 {refused:?}"
            )
            .into());
        };
        assert_eq!(*id, counts_on_its_length_alone.id);
        assert_eq!(
            cause.to_string(),
            why_not.to_string(),
            "the cause is why the image did not decode"
        );
        let walked = chain_walk(&refused);
        assert_eq!(
            walked.matches(&why_not.to_string()).count(),
            1,
            "the cause is said once when the sources are walked: {walked}"
        );
        assert!(
            walked.contains(&counts_on_its_length_alone.id)
                && walked.contains("nothing was written"),
            "the refusal names the backup and says what happened to the save: {walked}"
        );
        Ok(())
    }

    #[test]
    fn a_record_that_cannot_be_read_refuses_the_save_whatever_is_at_the_image_path() -> TestResult {
        type Spoil = fn(&BackupMeta) -> std::io::Result<()>;
        let at_the_image_path: [(&str, Spoil); 2] = [
            ("nothing", |saved| std::fs::remove_file(&saved.path)),
            ("a stray", |saved| {
                std::fs::write(&saved.path, b"not an image")
            }),
        ];
        let generated = image()?;
        for (what, spoil) in at_the_image_path {
            for image in every_kind_of_image()? {
                let fx = fixture_at_home_on(Profile::Test)?;
                let line = line_of(&image);
                let on_prod = stored_as(
                    &fx,
                    &image,
                    line,
                    OperationalMode::Production,
                    Profile::Prod,
                )?;
                spoil(&on_prod)?;
                let meta_path = meta_path_of(&fx, &on_prod);
                let record_as_it_was = std::fs::read(&meta_path)?;
                let at_the_path_as_it_was = std::fs::read(&on_prod.path).ok();
                let files_as_they_were = files_in(&fx)?;
                let all_but_the_record = |path: &Path, limit: usize| {
                    if path == meta_path {
                        Err(ReadRefused::Unreadable(ErrorKind::PermissionDenied.into()))
                    } else {
                        super::read_regular_file_not_a_link(path, limit)
                    }
                };
                let again = Taken {
                    line,
                    operational_mode: OperationalMode::Testing,
                    profile: Profile::Test,
                };

                let refused = fx.store.save_with(
                    &generated,
                    &fx.goliath,
                    again,
                    &Files {
                        read: &all_but_the_record,
                        ..Files::committed()
                    },
                );

                let Err(BackupError::SavedBackupUnread {
                    id,
                    cause: UnreadBackup::Metadata(how),
                }) = &refused
                else {
                    return Err(format!("{what}: {refused:?}").into());
                };
                assert_eq!(*id, on_prod.id, "{what}");
                assert_eq!(
                    Refused::from(how),
                    Refused::Unreadable(ErrorKind::PermissionDenied),
                    "{what}"
                );
                assert_eq!(
                    std::fs::read(&meta_path)?,
                    record_as_it_was,
                    "{what}: the record may name an image of another kind, and is not \
                     written over unread"
                );
                assert_eq!(
                    std::fs::read(&on_prod.path).ok(),
                    at_the_path_as_it_was,
                    "{what}: nothing is written at the image path"
                );
                assert_eq!(
                    files_in(&fx)?,
                    files_as_they_were,
                    "{what}, {:?}: nor beside it",
                    image.header
                );

                let read_as_it_is = fx.store.save_verified(&generated, &fx.goliath, again)?;
                assert_eq!(
                    read_as_it_is.saves,
                    [way(
                        read_as_it_is.created_at_ms,
                        line,
                        OperationalMode::Testing,
                        Profile::Test
                    )],
                    "{what}: once the record is read, its image is not the one it names, \
                     so it does not count and the save begins it again"
                );
                assert_eq!(
                    std::fs::read(&read_as_it_is.path)?,
                    generated.bytes,
                    "{what}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_stored_image_of_an_older_kind_refuses_the_save_when_it_is_not_read_and_not_when_it_is_gone(
    ) -> TestResult {
        let generated = image()?;
        for header in KINDS_FROM_BEFORE_HEADERS_WERE_GENERATED {
            let stored_image = kept(header)?;
            let line = line_of(&stored_image);
            let fx = fixture_at_home_on(Profile::Test)?;
            let on_prod = stored_as(
                &fx,
                &stored_image,
                line,
                OperationalMode::Production,
                Profile::Prod,
            )?;
            let meta_path = meta_path_of(&fx, &on_prod);
            let record_as_it_was = std::fs::read(&meta_path)?;
            let files_as_they_were = files_in(&fx)?;
            let again = Taken {
                line,
                operational_mode: OperationalMode::Testing,
                profile: Profile::Test,
            };
            type Refusal = fn() -> ReadRefused;
            let refusals: [(Refused, Refusal); 2] = [
                (Refused::Unreadable(ErrorKind::PermissionDenied), || {
                    ReadRefused::Unreadable(ErrorKind::PermissionDenied.into())
                }),
                (Refused::Unreadable(ErrorKind::NotFound), || {
                    ReadRefused::Unreadable(ErrorKind::NotFound.into())
                }),
            ];
            for (as_refused, refusal) in refusals {
                let which = format!("{header:?}, {as_refused:?}");
                let all_but_its_image = |path: &Path, limit: usize| {
                    if path == on_prod.path {
                        Err(refusal())
                    } else {
                        super::read_regular_file_not_a_link(path, limit)
                    }
                };

                let refused = fx.store.save_with(
                    &generated,
                    &fx.goliath,
                    again,
                    &Files {
                        read: &all_but_its_image,
                        ..Files::committed()
                    },
                );

                let Err(BackupError::SavedBackupUnread {
                    id,
                    cause: UnreadBackup::Image(how),
                }) = &refused
                else {
                    return Err(format!("{which}: {refused:?}").into());
                };
                assert_eq!(*id, on_prod.id, "{which}");
                assert_eq!(
                    Refused::from(how),
                    as_refused,
                    "{which}: a read that says the image is not there, while the directory \
                     has a file at its place, is a read that failed like any other"
                );
                assert_eq!(std::fs::read(&meta_path)?, record_as_it_was, "{which}");
                assert_eq!(
                    files_in(&fx)?,
                    files_as_they_were,
                    "{which}: no second image is written beside one that was not read"
                );
                assert_eq!(
                    std::fs::read(&on_prod.path)?,
                    stored_image.bytes,
                    "{which}: and none over it"
                );
            }

            std::fs::remove_file(&on_prod.path)?;
            let denied = |path: &Path, limit: usize| {
                if path == on_prod.path {
                    Err(ReadRefused::Unreadable(ErrorKind::PermissionDenied.into()))
                } else {
                    super::read_regular_file_not_a_link(path, limit)
                }
            };
            let refused = fx.store.save_with(
                &generated,
                &fx.goliath,
                again,
                &Files {
                    read: &denied,
                    ..Files::committed()
                },
            );
            assert!(
                matches!(refused, Err(BackupError::SavedBackupUnread { .. })),
                "{header:?}: with its image gone, a read that fails for another reason \
                 still says nothing of the image, and the save is refused: {refused:?}"
            );
            let begun_again = fx.store.save_verified(&generated, &fx.goliath, again)?;
            assert_eq!(begun_again.id, on_prod.id, "{header:?}");
            assert_eq!(begun_again.header, BackupHeader::Generated, "{header:?}");
            assert_eq!(
                std::fs::read(&begun_again.path)?,
                generated.bytes,
                "{header:?}"
            );
            assert_eq!(
                begun_again.saves,
                [way(
                    begun_again.created_at_ms,
                    line,
                    OperationalMode::Testing,
                    Profile::Test
                )],
                "{header:?}: nothing is taken from a record whose image is gone"
            );
            assert_eq!(fx.store.list()?, vec![begun_again], "{header:?}");
        }
        Ok(())
    }

    #[test]
    fn a_dbh_whose_header_was_changed_counts_for_nothing_though_its_tables_are_as_they_were(
    ) -> TestResult {
        let fx = fixture()?;
        let image = image()?;
        let saved = save_for_production(&fx, &image)?;
        let (first_of_the_header, rest) = image.bytes.split_first().ok_or("an empty image")?;
        let under_a_changed_header = [[!first_of_the_header].as_slice(), rest].concat();
        assert_eq!(
            tables_sha256_in(&under_a_changed_header, BackupHeader::Generated)?,
            tables_sha256_in(&image.bytes, BackupHeader::Generated)?,
            "the header is no part of the digest of the tables"
        );
        std::fs::write(&saved.path, &under_a_changed_header)?;

        assert_eq!(
            fx.store.image_of(&saved)?,
            Err(NotCounted::ImageChanged),
            "the file no longer hashes to what its metadata records, which is checked \
             beside the digest of its tables"
        );
        assert!(fx.store.list()?.is_empty());
        Ok(())
    }

    #[test]
    fn a_move_from_a_wire_file_that_fails_leaves_the_stored_backup_counting() -> TestResult {
        let generated = image()?;
        let wire = kept(BackupHeader::None)?;
        type Write = fn(&Path, &[u8]) -> std::io::Result<()>;
        let the_image_is_not_written: [(&str, Write); 2] = [
            ("no room for the image", no_room_for_the_image),
            (
                "the image lands and is not durable",
                the_image_lands_but_is_not_durable,
            ),
        ];
        for (how, write) in the_image_is_not_written {
            let fx = fixture()?;
            let stored = stored_for_production(&fx, &wire)?;
            let files_as_they_were = files_in(&fx)?;

            assert!(save_through(&fx, &generated, &write).is_err(), "{how}");

            assert_eq!(
                fx.store.list()?,
                vec![stored.clone()],
                "{how}: the record is as it was"
            );
            assert_eq!(
                files_in(&fx)?,
                files_as_they_were,
                "{how}: no generated file is left beside the stored one"
            );
            assert_eq!(std::fs::read(&stored.path)?, wire.bytes, "{how}");
        }

        let fx = fixture()?;
        let stored = stored_for_production(&fx, &wire)?;
        let its_generated_image = fx.store.image_path(&stored.id, BackupHeader::Generated);
        assert!(save_with_no_room_for_the_metadata(&fx, &generated).is_err());
        assert_eq!(
            fx.store.list()?,
            vec![stored.clone()],
            "cut short between the two writes, the backup counts by its old file"
        );
        assert_eq!(std::fs::read(&its_generated_image)?, generated.bytes);
        assert_eq!(std::fs::read(&stored.path)?, wire.bytes);
        let inode = std::fs::metadata(&its_generated_image)?.ino();

        let finished = save(&fx, &generated)?;
        assert_eq!(
            (
                finished.id.as_str(),
                finished.header,
                finished.path.as_path()
            ),
            (
                stored.id.as_str(),
                BackupHeader::Generated,
                its_generated_image.as_path()
            ),
            "the next save of the same tables finishes the move"
        );
        assert_eq!(
            std::fs::metadata(&its_generated_image)?.ino(),
            inode,
            "and does not write the generated file a second time"
        );
        assert_eq!(
            finished.saves,
            [
                way(
                    stored.created_at_ms,
                    BackupLine::Serial,
                    OperationalMode::Production,
                    Profile::Prod
                ),
                way(
                    finished.created_at_ms,
                    THE_LINE,
                    OperationalMode::Testing,
                    Profile::Prod
                )
            ],
            "the saves of the stored backup are kept, and the save that failed is not \
             among them"
        );
        assert_eq!(fx.store.list()?, vec![finished]);

        let fx = fixture()?;
        let stored = stored_for_production(&fx, &wire)?;
        assert!(save_through(&fx, &generated, &the_metadata_lands_but_is_not_durable).is_err());
        let listed = fx.store.list()?;
        let [moved] = listed.as_slice() else {
            return Err(format!("not one backup but {}", listed.len()).into());
        };
        assert_eq!(
            (moved.id.as_str(), moved.header, moved.saves.len()),
            (stored.id.as_str(), BackupHeader::Generated, 2),
            "the metadata that landed describes the generated file, which is there, and \
             keeps the saves"
        );
        assert_eq!(std::fs::read(&moved.path)?, generated.bytes);
        Ok(())
    }

    #[test]
    fn a_move_from_an_older_dbh_that_fails_never_leaves_a_record_that_counts_by_the_wrong_file(
    ) -> TestResult {
        let generated = image()?;
        for header in [BackupHeader::Simulator, BackupHeader::Unit] {
            let older = kept(header)?;

            let fx = fixture()?;
            let stored = stored_for_production(&fx, &older)?;
            assert_eq!(
                stored.path,
                fx.store.image_path(&stored.id, BackupHeader::Generated),
                "{header:?}: an older .dbh is where the generated one goes"
            );
            assert!(
                save_through(&fx, &generated, &no_room_for_the_image).is_err(),
                "{header:?}"
            );
            assert_eq!(
                fx.store.list()?,
                vec![stored.clone()],
                "{header:?}: a write that never took the old file's place leaves the \
                 backup as it was"
            );
            assert_eq!(std::fs::read(&stored.path)?, older.bytes, "{header:?}");

            type Write = fn(&Path, &[u8]) -> std::io::Result<()>;
            let the_new_file_is_in_place_and_the_record_is_not: [(&str, Write); 2] = [
                (
                    "the image lands and is not durable",
                    the_image_lands_but_is_not_durable,
                ),
                ("no room for the metadata", no_room_for_the_metadata),
            ];
            for (how, write) in the_new_file_is_in_place_and_the_record_is_not {
                let which = format!("{header:?}, {how}");
                let fx = fixture()?;
                let stored = stored_for_production(&fx, &older)?;
                assert!(save_through(&fx, &generated, &write).is_err(), "{which}");
                assert_eq!(
                    std::fs::read(&stored.path)?,
                    generated.bytes,
                    "{which}: the generated file took the old one's place"
                );
                assert_eq!(
                    fx.store.image_of(&stored)?,
                    Err(NotCounted::ImageChanged),
                    "{which}: the record still describes the old file, so it does not \
                     count: a record never counts by a file it does not describe"
                );
                nothing_counts(&fx)?;

                let begun_again = save(&fx, &generated)?;
                assert_eq!(begun_again.id, stored.id, "{which}");
                assert_eq!(
                    begun_again.saves,
                    [way(
                        begun_again.created_at_ms,
                        THE_LINE,
                        OperationalMode::Testing,
                        Profile::Prod
                    )],
                    "{which}: the next save begins the record again with itself alone, \
                     because nothing is taken from a record that does not count"
                );
                assert_eq!(fx.store.list()?, vec![begun_again], "{which}");
            }

            let fx = fixture()?;
            let stored = stored_for_production(&fx, &older)?;
            let both_land = fx.store.save_with(
                &generated,
                &fx.goliath,
                taken(OperationalMode::Testing),
                &Files {
                    write: &the_metadata_lands_but_is_not_durable,
                    ..Files::committed()
                },
            );
            assert!(both_land.is_err(), "{header:?}");
            let listed = fx.store.list()?;
            let [moved] = listed.as_slice() else {
                return Err(format!("{header:?}: not one backup but {}", listed.len()).into());
            };
            assert_eq!(
                (moved.id.as_str(), moved.header, moved.saves.len()),
                (stored.id.as_str(), BackupHeader::Generated, 2),
                "{header:?}: both writes landed, so the record is the generated file's \
                 and keeps the saves"
            );
        }
        Ok(())
    }

    #[test]
    fn a_header_of_the_other_line_counts_only_where_a_save_recorded_the_digest_of_its_tables(
    ) -> TestResult {
        for (header, the_other_line) in [
            (BackupHeader::Simulator, BackupLine::Serial),
            (BackupHeader::Unit, BackupLine::Simulator),
        ] {
            let image = kept(header)?;
            let its_own_line = line_of(&image);
            assert_ne!(its_own_line, the_other_line);

            let fx = fixture()?;
            let from_before = placed_by_hand(&fx, &image.bytes, header, &image.tables)?;
            assert_eq!(from_before.tables_sha256, None);
            let on_its_own_line = BackupMeta {
                line: Some(its_own_line),
                ..from_before.clone()
            };
            rewritten(&fx, &on_its_own_line)?;
            assert_eq!(
                fx.store.list()?,
                vec![on_its_own_line],
                "{header:?}: on its own line it counts, as it always did"
            );

            let on_the_other_line = BackupMeta {
                line: Some(the_other_line),
                ..from_before
            };
            rewritten(&fx, &on_the_other_line)?;
            assert_eq!(
                fx.store.image_of(&on_the_other_line)?,
                Err(NotCounted::HeaderOfTheOtherLine),
                "{header:?} on {the_other_line:?}, with no digest of its tables: no daemon \
                 wrote this"
            );
            let (listed, log) = logged(|| fx.store.list());
            assert!(listed?.is_empty(), "{header:?}");
            let expected = format!(
                "backup_id={} reason=it records a header of the other line's, and no digest \
                 of its tables, which no save ever wrote",
                on_the_other_line.id
            );
            assert!(log.contains(&expected), "{expected:?} is not in:\n{log}");
            nothing_counts(&fx)?;

            let fx = fixture()?;
            let as_a_save_wrote_it = stored_as(
                &fx,
                &image,
                the_other_line,
                OperationalMode::Production,
                Profile::Prod,
            )?;
            assert_eq!(
                (as_a_save_wrote_it.header, as_a_save_wrote_it.line),
                (header, Some(the_other_line))
            );
            assert!(as_a_save_wrote_it.tables_sha256.is_some());
            assert_eq!(
                fx.store.image_of(&as_a_save_wrote_it)?,
                Ok(image.bytes.clone()),
                "{header:?} on {the_other_line:?}, with the digest of its tables: a save of \
                 the same tables on the other line wrote this, and it counts"
            );
            assert_eq!(
                for_a_write_on(&fx, Profile::Prod, the_other_line)?,
                Some(as_a_save_wrote_it)
            );
        }

        let wire = kept(BackupHeader::None)?;
        for line in [BackupLine::Simulator, BackupLine::Serial] {
            let fx = fixture()?;
            let on_that_line = BackupMeta {
                line: Some(line),
                ..placed_by_hand(&fx, &wire.bytes, wire.header, &wire.tables)?
            };
            rewritten(&fx, &on_that_line)?;
            assert_eq!(
                fx.store.list()?,
                vec![on_that_line],
                "{line:?}: a .wire has no header to be of either line"
            );
        }
        Ok(())
    }

    #[test]
    fn a_record_of_a_generated_file_counts_only_with_its_line_and_the_digest_of_its_tables(
    ) -> TestResult {
        let image = kept(BackupHeader::Generated)?;
        let fx = fixture()?;
        let cut_from_its_file =
            placed_by_hand(&fx, &image.bytes, BackupHeader::Generated, &image.tables)?;
        assert_eq!(
            (cut_from_its_file.line, &cut_from_its_file.tables_sha256),
            (None, &None)
        );
        let with_its_line_alone = BackupMeta {
            line: Some(THE_LINE),
            ..cut_from_its_file.clone()
        };
        for (lacks, meta) in [
            ("its line and the digest of its tables", cut_from_its_file),
            ("the digest of its tables", with_its_line_alone),
        ] {
            rewritten(&fx, &meta)?;
            assert_eq!(
                fx.store.image_of(&meta)?,
                Err(NotCounted::GeneratedNotAsSaved),
                "it lacks {lacks}"
            );
            let (listed, log) = logged(|| fx.store.list());
            assert!(listed?.is_empty(), "it lacks {lacks}");
            let expected = format!(
                "backup_id={} reason=its header is recorded as generated, and it does not \
                 record its line and the digest of its tables, as every save of such a backup \
                 does",
                meta.id
            );
            assert!(log.contains(&expected), "{expected:?} is not in:\n{log}");
            nothing_counts(&fx)?;
        }

        let fx = fixture()?;
        let saved = stored_for_production(&fx, &image)?;
        let with_the_digest_alone = BackupMeta {
            line: None,
            ..saved.clone()
        };
        rewritten(&fx, &with_the_digest_alone)?;
        assert_eq!(
            fx.store.image_of(&with_the_digest_alone)?,
            Err(NotCounted::GeneratedNotAsSaved),
            "it lacks its line"
        );
        nothing_counts(&fx)?;

        rewritten(&fx, &saved)?;
        assert_eq!(fx.store.list()?, vec![saved], "with both, it counts");
        Ok(())
    }

    const SYNTHETIC_FILE_SHA256: &str =
        "0ef78925f8b1cf774e4650982426bdd69cbad09903a95e1f1e8dd23d23e23e2c";
    const SYNTHETIC_FILE_REASON: &str = "this is the file `kxtd1232::dbh_header` pins for the \
        simulator's synthetic tables under the default label. The daemon saves that very \
        file, so the same tables are the same file from every daemon with that generator. A \
        pin that moves there moves here";

    #[test]
    fn a_backup_of_the_synthetic_tables_is_the_file_the_generator_pins() -> TestResult {
        let db = synthetic_db();
        let image = image()?;
        assert_eq!(
            hex::encode(Sha256::digest(&image.bytes)),
            SYNTHETIC_FILE_SHA256,
            "{SYNTHETIC_FILE_REASON}"
        );
        assert_eq!(
            image.bytes,
            dbh_header::file(&Label::default(), |id| db.get(&id).map(Vec::as_slice))?,
            "the file is the generator's for the default label, whole"
        );

        let fx = fixture()?;
        let saved = save(&fx, &image)?;
        assert_eq!(saved.sha256, SYNTHETIC_FILE_SHA256);
        assert_eq!(
            (saved.header, saved.generator),
            (BackupHeader::Generated, Some(GENERATOR_VERSION))
        );
        assert_eq!(
            saved.id,
            id_of(SYNTHETIC_TABLES_SHA256),
            "the id is cut from the tables: neither the header nor which generator made it \
             is in it"
        );
        assert_eq!(std::fs::read(&saved.path)?, image.bytes);
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(meta_path_of(&fx, &saved))?)?;
        assert_eq!(written["header"], "generated");
        assert_eq!(written["generator"], GENERATOR_VERSION);

        let fx = fixture()?;
        let older = stored_for_production(&fx, &kept(BackupHeader::Simulator)?)?;
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(meta_path_of(&fx, &older))?)?;
        assert_eq!(
            (older.generator, written.get("generator")),
            (None, None),
            "a file this tool did not generate records no generator, and its metadata is \
             written as it was before there was one"
        );
        Ok(())
    }

    #[test]
    fn an_image_that_is_not_what_it_says_is_not_saved() -> TestResult {
        let fx = fixture()?;
        let good = image()?;
        let refused = |image: &BackupImage| save(&fx, image);

        let lists_other_tables = BackupImage {
            tables: image_from_wire(&tables_changed_in(0x01)?, &Label::default())?.tables,
            ..good.clone()
        };
        let why = refused(&lists_other_tables);
        assert!(matches!(why, Err(BackupError::Verify)), "{why:?}");

        let lists_none = BackupImage {
            tables: Vec::new(),
            ..good.clone()
        };
        let why = refused(&lists_none);
        assert!(matches!(why, Err(BackupError::NoTablesListed)), "{why:?}");

        let (_, cut) = good.bytes.split_last().ok_or("an empty image")?;
        for (which, not_a_dbh) in [
            ("one byte short", cut.to_vec()),
            ("a wire image", kept(BackupHeader::None)?.bytes),
        ] {
            let why = refused(&BackupImage {
                bytes: not_a_dbh,
                ..good.clone()
            });
            assert!(
                matches!(
                    why,
                    Err(BackupError::DbhImage(
                        dbh_image::DbhImageError::WrongLength { .. }
                    ))
                ),
                "{which}: every image a save is given is a .dbh, and is read as one: {why:?}"
            );
        }

        let why = refused(&BackupImage {
            bytes: last_byte_changed(&good.bytes)?,
            ..good.clone()
        });
        assert!(
            matches!(
                why,
                Err(BackupError::DbhImage(
                    dbh_image::DbhImageError::SecondHalfNotBlank { .. }
                ))
            ),
            "a .dbh that does not decode says why, and is not \"verify failed\": {why:?}"
        );
        assert_eq!(std::fs::read_dir(fx.store.dir())?.count(), 0);
        Ok(())
    }

    #[test]
    fn a_stored_generated_image_stands_and_its_record_goes_on_describing_it() -> TestResult {
        let db = synthetic_db();
        let image = image()?;

        let fx = fixture()?;
        let first = save_for_production(&fx, &image)?;
        let by_another_generator = BackupMeta {
            generator: Some(GENERATOR_VERSION + 1),
            ..first.clone()
        };
        rewritten(&fx, &by_another_generator)?;
        assert_eq!(
            fx.store.list()?,
            vec![by_another_generator.clone()],
            "which generator made a file is on record, and a backup does not count by it"
        );
        let records_none = BackupMeta {
            generator: None,
            ..first.clone()
        };
        assert_eq!(fx.store.image_of(&records_none)?, Ok(image.bytes.clone()));
        let inode = std::fs::metadata(&first.path)?.ino();
        let again = save(&fx, &image)?;
        assert_eq!(
            (again.generator, again.saves.len()),
            (Some(GENERATOR_VERSION + 1), 2),
            "the stored file stands, so the record still says what made it"
        );
        assert_eq!(std::fs::metadata(&again.path)?.ino(), inode);

        let fx = fixture()?;
        let under_another_label = dbh_header::file(&Label::new("NOT THE DEFAULT LABEL")?, |id| {
            db.get(&id).map(Vec::as_slice)
        })?;
        assert_ne!(under_another_label, image.bytes);
        let first = save_for_production(&fx, &image)?;
        std::fs::write(&first.path, &under_another_label)?;
        let labelled = BackupMeta {
            sha256: hex::encode(Sha256::digest(&under_another_label)),
            ..first
        };
        rewritten(&fx, &labelled)?;
        assert_eq!(fx.store.list()?, vec![labelled.clone()]);
        let again = save(&fx, &image)?;
        assert_eq!(
            (again.id.as_str(), again.sha256.as_str(), again.saves.len()),
            (labelled.id.as_str(), labelled.sha256.as_str(), 2),
            "the same tables under another label are the same backup"
        );
        assert_eq!(
            std::fs::read(&again.path)?,
            under_another_label,
            "and the stored file is not written again for the label of a later save"
        );
        Ok(())
    }

    fn image_under(note: &str) -> Result<BackupImage, TestError> {
        Ok(image_from_wire(&synthetic_db(), &Label::new(note)?)?)
    }

    fn told(label: &str) -> Option<String> {
        Some(label.to_owned())
    }

    #[test]
    fn the_label_of_an_image_is_read_from_a_generated_header_and_from_no_other() -> TestResult {
        let generated = BackupHeader::Generated;
        assert_eq!(label_in(&image()?.bytes, generated), told(DEFAULT_LABEL));
        for (note, its_label) in [
            ("BEFORE THE MOVE", "BEFORE THE MOVE"),
            ("", ""),
            ("  A B  ", "  A B"),
            (
                "123456789012345678901234567890",
                "123456789012345678901234567890",
            ),
        ] {
            assert_eq!(
                label_in(&image_under(note)?.bytes, generated),
                told(its_label),
                "{note:?}"
            );
        }

        for older in KINDS_FROM_BEFORE_HEADERS_WERE_GENERATED {
            let kept = kept(older)?;
            assert_eq!(label_in(&kept.bytes, kept.header), None, "{older:?}");
        }
        let starts_as_a_label_does = kept(BackupHeader::Simulator)?;
        assert_eq!(
            starts_as_a_label_does.bytes.get(..LABEL_LEN),
            Some(Label::default().as_bytes().as_slice())
        );
        assert_eq!(
            label_in(&starts_as_a_label_does.bytes, BackupHeader::Simulator),
            None,
            "nothing is said of a header this tool did not generate, whatever it starts with"
        );
        assert_eq!(label_in(&image()?.bytes, BackupHeader::Unit), None);

        for not_printable in [0x00, 0x1F, 0x7F, 0x80, 0xFF] {
            for at in [0, LABEL_LEN - 1] {
                let mut bytes = image()?.bytes;
                *bytes.get_mut(at).ok_or("an image shorter than a label")? = not_printable;
                assert_eq!(
                    label_in(&bytes, generated),
                    None,
                    "{not_printable:#04x} at {at} is in no label"
                );
            }
            let mut bytes = image()?.bytes;
            *bytes.get_mut(LABEL_LEN).ok_or("no header")? = not_printable;
            assert_eq!(
                label_in(&bytes, generated),
                told(DEFAULT_LABEL),
                "the label ends where the header says it does"
            );
        }

        let bytes = image()?.bytes;
        assert_eq!(
            label_in(bytes.get(..LABEL_LEN).ok_or("short")?, generated),
            told(DEFAULT_LABEL)
        );
        assert_eq!(
            label_in(bytes.get(..LABEL_LEN - 1).ok_or("short")?, generated),
            None,
            "a file shorter than a label holds none"
        );
        assert_eq!(label_in(&[], generated), None);
        Ok(())
    }

    /// Saves `image` as the backup job does, which is told the label the stored file
    /// holds.
    fn saved_telling(
        fx: &Fixture,
        image: &BackupImage,
        taken: Taken,
    ) -> Result<Saved, BackupError> {
        fx.store
            .save_verified_keeping(image, &fx.goliath, taken, &[])
    }

    /// The backups the store lists, by id, each with the label the list gives it.
    fn labels_listed(fx: &Fixture) -> Result<Vec<(String, Option<String>)>, TestError> {
        Ok(fx
            .store
            .list_with_labels()?
            .into_iter()
            .map(|(meta, label)| (meta.id, label))
            .collect())
    }

    #[test]
    fn a_note_changes_the_file_and_never_the_id() -> TestResult {
        let plain = image()?;
        let noted = image_under("BEFORE THE MOVE")?;
        assert_ne!(noted.bytes, plain.bytes);
        assert_eq!(noted.tables, plain.tables);

        let (one, other) = (fixture()?, fixture()?);
        let in_production = taken(OperationalMode::Production);
        let with_no_note = saved_telling(&one, &plain, in_production)?;
        let with_a_note = saved_telling(&other, &noted, in_production)?;
        assert_eq!(with_a_note.meta.id, with_no_note.meta.id);
        assert_eq!(with_a_note.meta.id, id_of(&tables_sha256(&synthetic_db())?));
        assert_eq!(
            with_a_note.meta.tables_sha256,
            with_no_note.meta.tables_sha256
        );
        assert_eq!(
            with_a_note.meta.caller_id_digest,
            with_no_note.meta.caller_id_digest
        );
        assert_ne!(
            with_a_note.meta.sha256, with_no_note.meta.sha256,
            "the hash of the file is of its label too"
        );
        assert_eq!(std::fs::read(&with_a_note.meta.path)?, noted.bytes);
        assert_eq!(with_a_note.label, told("BEFORE THE MOVE"));
        assert_eq!(with_no_note.label, told(DEFAULT_LABEL));
        assert_eq!(
            labels_listed(&other)?,
            vec![(with_a_note.meta.id, told("BEFORE THE MOVE"))]
        );
        assert_eq!(
            labels_listed(&one)?,
            vec![(with_no_note.meta.id, told(DEFAULT_LABEL))]
        );
        Ok(())
    }

    #[test]
    fn a_save_under_another_note_leaves_the_stored_file_and_tells_the_label_it_has() -> TestResult {
        let fx = fixture()?;
        let first = saved_telling(
            &fx,
            &image_under("FIRST")?,
            taken(OperationalMode::Production),
        )?;
        assert_eq!(first.label, told("FIRST"));
        let as_stored = std::fs::read(&first.meta.path)?;
        let inode = std::fs::metadata(&first.meta.path)?.ino();

        for later_note in ["SECOND", "", DEFAULT_LABEL, "FIRST"] {
            let again = saved_telling(
                &fx,
                &image_under(later_note)?,
                taken(OperationalMode::Testing),
            )?;
            assert_eq!(again.meta.id, first.meta.id, "{later_note:?}");
            assert_eq!(
                (again.meta.sha256.as_str(), again.meta.bytes),
                (first.meta.sha256.as_str(), first.meta.bytes),
                "{later_note:?}: the record goes on describing the stored file"
            );
            assert_eq!(
                std::fs::read(&again.meta.path)?,
                as_stored,
                "{later_note:?}"
            );
            assert_eq!(
                std::fs::metadata(&again.meta.path)?.ino(),
                inode,
                "{later_note:?}"
            );
            assert_eq!(
                again.label,
                told("FIRST"),
                "{later_note:?}: the save tells the stored file's label, and not the later note"
            );
        }
        assert_eq!(labels_listed(&fx)?, vec![(first.meta.id, told("FIRST"))]);
        Ok(())
    }

    #[test]
    fn a_backup_moved_to_a_generated_file_has_the_label_of_the_save_that_moved_it() -> TestResult {
        for older in KINDS_FROM_BEFORE_HEADERS_WERE_GENERATED {
            let fx = fixture()?;
            let kept = kept(older)?;
            let before = stored_for_production(&fx, &kept)?;
            assert_eq!(
                fx.store.list_with_labels()?,
                vec![(before.clone(), None)],
                "{older:?}: no label is told of a file of an older kind"
            );

            let moved = saved_telling(
                &fx,
                &image_under("AFTER THE UPGRADE")?,
                Taken {
                    line: line_of(&kept),
                    operational_mode: OperationalMode::Production,
                    profile: Profile::Prod,
                },
            )?;
            assert_eq!(moved.meta.id, before.id, "{older:?}");
            assert_eq!(moved.meta.header, BackupHeader::Generated, "{older:?}");
            assert_eq!(
                moved.label,
                told("AFTER THE UPGRADE"),
                "{older:?}: the save that wrote the generated file gave it its label"
            );
            assert_eq!(
                labels_listed(&fx)?,
                vec![(moved.meta.id, told("AFTER THE UPGRADE"))],
                "{older:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_save_tells_the_label_of_the_file_it_leaves_whatever_was_at_its_place() -> TestResult {
        let in_production = taken(OperationalMode::Production);
        let fx = fixture()?;
        let cut_short = image_under("CUT SHORT")?;
        let first = saved_telling(&fx, &cut_short, in_production)?;
        let path = first.meta.path.clone();
        let meta_path = meta_path_of(&fx, &first.meta);

        std::fs::remove_file(&meta_path)?;
        let inode = std::fs::metadata(&path)?.ino();
        let finished = saved_telling(&fx, &cut_short, in_production)?;
        assert_eq!(
            std::fs::metadata(&path)?.ino(),
            inode,
            "the very image that is there is not written again"
        );
        assert_eq!(finished.label, told("CUT SHORT"));

        std::fs::remove_file(&meta_path)?;
        let another = image_under("ANOTHER NOTE")?;
        let over_it = saved_telling(&fx, &another, in_production)?;
        assert_eq!(over_it.meta.id, first.meta.id);
        assert_eq!(
            std::fs::read(&path)?,
            another.bytes,
            "a file with no record is not a backup, and the save writes its own image"
        );
        assert_eq!(over_it.label, told("ANOTHER NOTE"));

        let mut changed = another.bytes.clone();
        *changed.first_mut().ok_or("an empty image")? = b'W';
        assert_eq!(
            label_in(&changed, BackupHeader::Generated),
            told("WNOTHER NOTE"),
            "the file put in its place holds a label of its own"
        );
        std::fs::write(&path, &changed)?;
        assert_eq!(
            fx.store.list_with_labels()?,
            Vec::new(),
            "a file that is not the one on record is not listed, whatever label it holds"
        );
        let after_it = saved_telling(&fx, &image_under("THIRD")?, in_production)?;
        assert_eq!(
            after_it.label,
            told("THIRD"),
            "a record that does not count does not stand, and the save tells what it wrote"
        );
        assert_eq!(labels_listed(&fx)?, vec![(first.meta.id, told("THIRD"))]);
        Ok(())
    }

    #[test]
    fn the_backups_are_listed_with_their_labels_newest_first() -> TestResult {
        let fx = fixture()?;
        let of_another_unit = tables_changed_in(0x01)?;
        let oldest = as_if_saved_at(
            &fx,
            &stored_for_production(
                &fx,
                &kept_of(&tables_changed_in(0x02)?, BackupHeader::None)?,
            )?,
            1_000,
        )?;
        let middle = as_if_saved_at(
            &fx,
            &save_for_production(
                &fx,
                &image_from_wire(&of_another_unit, &Label::new("ANOTHER UNIT")?)?,
            )?,
            2_000,
        )?;
        let newest = as_if_saved_at(&fx, &save_for_production(&fx, &image()?)?, 3_000)?;

        let listed = fx.store.list_with_labels()?;
        assert_eq!(
            listed,
            vec![
                (newest, told(DEFAULT_LABEL)),
                (middle, told("ANOTHER UNIT")),
                (oldest, None),
            ]
        );
        let without_labels: Vec<BackupMeta> = listed.into_iter().map(|(meta, _)| meta).collect();
        assert_eq!(without_labels, fx.store.list()?);
        Ok(())
    }

    #[test]
    fn every_kind_of_image_is_kept_at_one_of_the_places_prune_clears() -> TestResult {
        let fx = fixture()?;
        let id = "0123456789abcdef";
        let places = fx.store.image_paths(id);
        for header in [
            BackupHeader::Generated,
            BackupHeader::Simulator,
            BackupHeader::Unit,
            BackupHeader::None,
        ] {
            assert!(
                places.contains(&fx.store.image_path(id, header)),
                "{header:?}"
            );
        }
        let names: Vec<String> = places
            .iter()
            .filter_map(|place| place.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                format!("{id}.{DBH_EXTENSION}"),
                format!("{id}.{WIRE_EXTENSION}")
            ]
        );
        Ok(())
    }

    fn files_of(id: &str, extensions: &[&str]) -> Vec<String> {
        extensions
            .iter()
            .map(|extension| format!("{id}.{extension}"))
            .collect()
    }

    fn sorted(mut names: Vec<String>) -> Vec<String> {
        names.sort();
        names
    }

    #[test]
    fn prune_removes_every_image_file_of_a_backup_with_its_metadata() -> TestResult {
        let generated = image()?;
        let wire = kept(BackupHeader::None)?;
        let of_another_unit = image_from_wire(&tables_changed_in(0x01)?, &Label::default())?;

        let fx = fixture()?;
        stored_for_production(&fx, &wire)?;
        let moved = as_if_saved_at(&fx, &save(&fx, &generated)?, 1_000)?;
        let newer = as_if_saved_at(&fx, &save(&fx, &of_another_unit)?, 2_000)?;
        let both_backups = sorted(
            [
                files_of(&moved.id, &["dbh", "meta", "wire"]),
                files_of(&newer.id, &["dbh", "meta"]),
            ]
            .concat(),
        );
        assert_eq!(
            files_in(&fx)?,
            both_backups,
            "the older backup moved from a .wire, which is still beside its .dbh"
        );

        fx.store.prune_to_keep(1, std::slice::from_ref(&moved.id))?;
        assert_eq!(
            files_in(&fx)?,
            both_backups,
            "a backup in use is kept whole, whatever its age"
        );
        fx.store.prune_to_keep(1, &[])?;
        assert_eq!(
            files_in(&fx)?,
            files_of(&newer.id, &["dbh", "meta"]),
            "the .wire goes with the .dbh and the metadata, and nothing of the newer backup"
        );
        assert_eq!(fx.store.list()?, vec![newer]);

        let fx = fixture()?;
        let damaged = stored_for_production(&fx, &wire)?;
        std::fs::write(&damaged.path, last_byte_changed(&wire.bytes)?)?;
        assert!(fx.store.list()?.is_empty(), "its .wire was written on");
        let begun_again = as_if_saved_at(&fx, &save(&fx, &generated)?, 1_000)?;
        assert_eq!(begun_again.id, damaged.id);
        assert_eq!(
            std::fs::read(&damaged.path)?,
            last_byte_changed(&wire.bytes)?,
            "the save that began the record again left the damaged file where it was"
        );
        let newer = as_if_saved_at(&fx, &save(&fx, &of_another_unit)?, 2_000)?;
        fx.store.prune_to_keep(1, &[])?;
        assert_eq!(
            files_in(&fx)?,
            files_of(&newer.id, &["dbh", "meta"]),
            "the damaged .wire is removed with the backup whose id it has"
        );
        Ok(())
    }

    #[test]
    fn nothing_is_at_a_path_only_when_the_directory_has_no_entry_there() -> TestResult {
        let dir = tempfile::tempdir()?;
        let absent = dir.path().join("absent");
        assert!(super::nothing_is_at(&absent));

        let a_file = dir.path().join("a-file");
        std::fs::write(&a_file, b"")?;
        assert!(!super::nothing_is_at(&a_file));

        let a_link_to_nothing = dir.path().join("a-link-to-nothing");
        std::os::unix::fs::symlink(&absent, &a_link_to_nothing)?;
        assert!(
            !super::nothing_is_at(&a_link_to_nothing),
            "a link is an entry, wherever it leads"
        );

        let under_a_file = a_file.join("child");
        assert!(
            !super::nothing_is_at(&under_a_file),
            "a path that cannot be looked at is not known to be empty"
        );
        Ok(())
    }
}
