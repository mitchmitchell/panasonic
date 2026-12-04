use crate::atomic_write::Removal;
use crate::config::{Config, TransportKind};
use crate::dbh::{self, parse_size, HEADER_TAIL_LEN};
use crate::goliath::GoliathQueue;
use crate::time::now_ms;
use crate::transport::AnyTransport;
use kxprov_api::bounded_read::{read_regular_file_not_a_link, ReadRefused};
use kxprov_api::DEFAULT_BACKUP_KEEP;
use kxprov_api::{GoliathCopyStatus, OperationalMode, Profile};
use kxtd1232::attempts::{read_tables, AttemptRecord, Disposition, ReadFailure};
use kxtd1232::dbh_image;
use kxtd1232::tables::TABLES;
use kxtd1232::wire_image::{self, full_table, TableImageError, WireImageError};
use kxtd1232::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
    #[error("dbh: {0}")]
    Dbh(#[from] dbh::DbhError),
    #[error("verify failed")]
    Verify,
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no verified backup; header tail unavailable for writes")]
    NoBackupForWrite,
    #[error("only headerless backups exist, so there is no header to copy")]
    HeaderlessOnly,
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
        "no backup has the unit's own header; on the serial transport a backup made with \
         the simulator's header cannot stand in for one"
    )]
    NoUnitHeader,
    #[error(
        "no backup here was made on the simulator, and a real unit's header is never used \
         on the simulator; point the simulator at its own data directory, or take a \
         backup on the simulator"
    )]
    NoSimulatorHeader,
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
        "none of the backups on this line was taken on the prod profile (one taken, or taken \
         again, on another profile does not stand for a write on prod); take a backup on \
         the prod profile"
    )]
    NoProdProfileBackup,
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

/// Whether a backup carries a `.DBH` header, and whose.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupHeader {
    /// A `.dbh` file with the simulator's placeholder header. Older metadata, which has
    /// no such field, is this: nothing written before the field existed could hold a
    /// real unit's header.
    #[default]
    Simulator,
    /// A `.dbh` file of the real unit: its own header, and tables read from it over the
    /// serial transport.
    Unit,
    /// A `.wire` file of raw tables. No write may take a header from it.
    None,
}

impl BackupHeader {
    /// True for a `.dbh` backup, whoever its header belongs to.
    pub fn is_present(self) -> bool {
        match self {
            Self::Simulator | Self::Unit => true,
            Self::None => false,
        }
    }

    /// Whose header this is when it is used on `line`, or `None` if it may not be used
    /// there, either to supply a header or to stand as the backup a write needs. A header
    /// is used only on the kind of line it came from: the unit's own on the serial
    /// transport, the simulator's on the simulator. So a backup taken on one never
    /// carries, or is recorded as having, the header of the other.
    fn source_on(self, line: TransportKind) -> Option<HeaderSource> {
        match (self, line) {
            (Self::Unit, TransportKind::Serial) => Some(HeaderSource::Unit),
            (Self::Simulator, TransportKind::Sim) => Some(HeaderSource::Simulator),
            (Self::Unit, TransportKind::Sim)
            | (Self::Simulator, TransportKind::Serial)
            | (Self::None, _) => None,
        }
    }
}

/// Whose header a header tail is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderSource {
    Simulator,
    Unit,
}

/// Header bytes 0x1E–0xFF, with where they came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderTail {
    pub bytes: [u8; HEADER_TAIL_LEN],
    pub source: HeaderSource,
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
    pub id: String,
    pub created_at_ms: u64,
    pub bytes: u64,
    pub sha256: String,
    pub path: PathBuf,
    /// SHA-256 of 0x24+0x25 wire bytes at backup time (v2.8 N2).
    #[serde(default)]
    pub caller_id_digest: Option<String>,
    /// Operational mode when the backup was taken (N2: prod transition uses prod backups only).
    #[serde(default)]
    pub operational_mode: Option<OperationalMode>,
    #[serde(default)]
    pub header: BackupHeader,
    /// Every table in table order. Empty in metadata written before this field existed.
    #[serde(default)]
    pub tables: Vec<TableDigest>,
    /// The line the tables were read from. Absent in metadata written before this field
    /// existed; [`BackupMeta::taken_on`] says what it was then.
    #[serde(default)]
    pub line: Option<BackupLine>,
    /// The profile the daemon was on when the backup was taken. Absent in metadata
    /// written before this field existed; [`BackupStore::taken_under`] says what it was
    /// then.
    #[serde(default)]
    pub profile: Option<Profile>,
}

/// What the write gate found for one write: the backup that stands behind it, if there
/// is one. On the prod profile there always is. Only
/// [`BackupStore::require_backup_for_write`] makes one, so to hold one is to have passed
/// the gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupForWrite {
    profile: Profile,
    line: BackupLine,
    backup: Option<BackupMeta>,
}

impl BackupForWrite {
    /// The backup the gate accepted: the newest that counts and was taken on the write's
    /// line and under its profile. `None` only off the prod profile, where none is asked
    /// for and none of that description is there.
    pub fn backup(&self) -> Option<&BackupMeta> {
        self.backup.as_ref()
    }

    /// Whether the gate was passed for a write on `profile` and `line`.
    pub fn is_for(&self, profile: Profile, line: TransportKind) -> bool {
        self.profile == profile && self.line == BackupLine::from(line)
    }
}

/// Why metadata in the backup directory does not stand for a backup. A backup counts
/// only while its image is at the path its metadata records and is still the image that
/// was saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
enum NotCounted {
    #[error("its file is not named for its id")]
    NotItsName,
    #[error("its id is not 16 hex digits that start its own hash")]
    NotItsId,
    #[error("the path it records is not its image's place in this directory")]
    NotItsPath,
    #[error("its image is not there")]
    ImageMissing,
    #[error("its image is not a regular file")]
    ImageNotAFile,
    #[error("its image is longer than any backup of its kind")]
    ImageTooLong,
    #[error("its image is shorter than a backup of its kind")]
    ImageTooShort,
    #[error("its image cannot be read")]
    ImageUnreadable,
    #[error("its image is not the one that was saved")]
    ImageChanged,
    #[error("its image does not decode as a backup of its kind")]
    ImageUndecodable,
    #[error("its image does not hold the tables its metadata lists")]
    NotItsTables,
    #[error("its image does not hold the caller-ID tables whose digest its metadata records")]
    DigestNotItsImage,
}

impl From<ReadRefused> for NotCounted {
    fn from(refused: ReadRefused) -> Self {
        match refused {
            ReadRefused::Unreadable(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::ImageMissing
            }
            ReadRefused::NotAFile | ReadRefused::TargetGone => Self::ImageNotAFile,
            ReadRefused::TooLong { .. } => Self::ImageTooLong,
            ReadRefused::Unreadable(_) => Self::ImageUnreadable,
            not_yet_known => {
                tracing::warn!(
                    reason = %not_yet_known,
                    "a backup image was refused for a reason this version does not know"
                );
                Self::ImageUnreadable
            }
        }
    }
}

/// The most that is read of a backup's metadata file. Metadata is a few kilobytes.
const META_LIMIT: usize = 1 << 20;

/// The length of an image of this kind. No image is read past it.
fn image_len(header: BackupHeader) -> usize {
    match header {
        BackupHeader::Simulator | BackupHeader::Unit => dbh_image::file_len(),
        BackupHeader::None => wire_image::encoded_len(),
    }
}

/// The extension of an image of this kind.
fn extension_of(header: BackupHeader) -> &'static str {
    match header {
        BackupHeader::Simulator | BackupHeader::Unit => DBH_EXTENSION,
        BackupHeader::None => WIRE_EXTENSION,
    }
}

impl BackupMeta {
    /// The line this backup was taken on. Metadata written before the line was recorded
    /// says it through its header: only the simulator ever saved a backup with the
    /// simulator's header, and only the serial line saved one with no header or with the
    /// unit's own.
    pub fn taken_on(&self) -> BackupLine {
        self.line.unwrap_or(match self.header {
            BackupHeader::Simulator => BackupLine::Simulator,
            BackupHeader::None | BackupHeader::Unit => BackupLine::Serial,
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
        BackupHeader::Simulator | BackupHeader::Unit => {
            parse_size(bytes)?;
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

/// The bytes of a backup about to be saved, with what describes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupImage {
    pub bytes: Vec<u8>,
    pub header: BackupHeader,
    pub tables: Vec<TableDigest>,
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

/// Builds the backup image for a full read. With a header tail it is a `.dbh` that
/// records whose header it has; without one it is a headerless wire image, and no
/// header is made up for it.
pub fn image_from_wire(
    wire: &HashMap<u8, Vec<u8>>,
    header_tail: Option<&HeaderTail>,
) -> Result<BackupImage, BackupError> {
    let tables = table_manifest(wire)?;
    let (bytes, header) = match header_tail {
        Some(tail) => (
            dbh::assemble_with_tail(wire, &tail.bytes)?,
            match tail.source {
                HeaderSource::Simulator => BackupHeader::Simulator,
                HeaderSource::Unit => BackupHeader::Unit,
            },
        ),
        None => (
            wire_image::encode(|id| wire.get(&id).map(Vec::as_slice))?,
            BackupHeader::None,
        ),
    };
    Ok(BackupImage {
        bytes,
        header,
        tables,
    })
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

fn line_of(transport: &AnyTransport) -> TransportKind {
    match transport {
        #[cfg(feature = "inprocess-sim")]
        AnyTransport::Sim(_) => TransportKind::Sim,
        AnyTransport::Serial(_) => TransportKind::Serial,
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
    /// A file whose content does not hash to its own name: not a backup any more.
    DamagedCopy,
}

impl OnDisk {
    /// `found` is the hash of the file at the path of the image with the hash `hash`
    /// and the id `id`, if there is a file.
    fn of(found: Option<&str>, hash: &str, id: &str) -> Result<Self, BackupError> {
        match found {
            None => Ok(Self::Nothing),
            Some(found) if found == hash => Ok(Self::ThisImage),
            Some(found) if found.starts_with(id) => {
                Err(BackupError::IdInUse { id: id.to_string() })
            }
            Some(_) => Ok(Self::DamagedCopy),
        }
    }
}

/// Waits between read attempts, for [`BackupStore::read_full_backup`].
pub fn wait_between_attempts(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

/// How a save writes its files and takes them back. The store passes
/// [`Files::committed`]; a test passes one whose writes or directory syncs fail.
struct Files<'a> {
    write: &'a dyn Fn(&Path, &[u8]) -> std::io::Result<()>,
    remove_committed: &'a dyn Fn(&Path) -> Removal,
}

impl Files<'static> {
    fn committed() -> Self {
        Self {
            write: &crate::atomic_write::write_committed,
            remove_committed: &crate::atomic_write::remove_committed,
        }
    }
}

/// The backup a save is writing: its id, and where its image and its metadata go.
struct Saving<'a> {
    id: &'a str,
    path: &'a Path,
    meta_path: &'a Path,
}

/// The key that sorts backups newest first.
fn newest_first(meta: &BackupMeta) -> std::cmp::Reverse<u64> {
    std::cmp::Reverse(meta.created_at_ms)
}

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
        Self::new(config.data_dir.join("backups"), config.profile)
    }

    /// The profile `meta` was taken under. Metadata written before the profile was
    /// recorded is taken to be of the profile whose data directory it is in: a daemon
    /// saves backups nowhere else.
    pub fn taken_under(&self, meta: &BackupMeta) -> Profile {
        meta.profile.unwrap_or(self.home)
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

    /// Where this store keeps the image of the backup `id` whose header is `header`. It
    /// is the only place an image is ever written to, read from or removed from: the id
    /// and the kind of image decide it, and nothing a metadata file says can move it.
    fn image_path(&self, id: &str, header: BackupHeader) -> PathBuf {
        self.dir.join(format!("{id}.{}", extension_of(header)))
    }

    /// Where this store keeps the metadata of the backup `id`.
    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.meta"))
    }

    /// The image `meta` records, read from this store's own place for it: the bytes that
    /// were saved, or why the metadata does not stand for a backup. The id has to be an
    /// id and the start of the recorded hash, the recorded path has to be the image's
    /// place in this directory, and the file there, which may not be a link, has to be
    /// exactly as long as an image of its kind, hash to the recorded hash and hold the
    /// tables the metadata lists. So wire bytes under a `.dbh` name, or the reverse, never
    /// count, whatever the metadata says of them.
    ///
    /// One kind of backup is let off its tables: a `.dbh` the simulator saved before
    /// tables were listed, whose metadata has the simulator's header, lists no tables and
    /// records no line. Its length and its hash, checked above, are all that is asked of
    /// it. A `.dbh` recorded as a unit's, a `.wire`, or metadata that records a line is
    /// never let off. No save writes such metadata any more:
    /// [`BackupStore::save_verified`] refuses an image that lists no tables.
    fn image_of(&self, meta: &BackupMeta) -> Result<Vec<u8>, NotCounted> {
        if !kxprov_api::is_backup_id(&meta.id) || !meta.sha256.starts_with(&meta.id) {
            return Err(NotCounted::NotItsId);
        }
        let its_place = self.image_path(&meta.id, meta.header);
        if meta.path != its_place {
            return Err(NotCounted::NotItsPath);
        }
        let bytes = read_regular_file_not_a_link(&its_place, image_len(meta.header))?;
        if bytes.len() != image_len(meta.header) {
            return Err(NotCounted::ImageTooShort);
        }
        if hex::encode(Sha256::digest(&bytes)) != meta.sha256 {
            return Err(NotCounted::ImageChanged);
        }
        let as_described = if meta.is_from_before_tables_were_listed() {
            Ok(())
        } else {
            check_manifest(&bytes, meta.header, &meta.tables)
        };
        match as_described {
            Ok(()) => {}
            Err(NotAsListed::OtherTables) => return Err(NotCounted::NotItsTables),
            Err(NotAsListed::Undecodable(_)) => return Err(NotCounted::ImageUndecodable),
        }
        if let Some(recorded) = &meta.caller_id_digest {
            match caller_id_digest_in(&bytes, meta.header) {
                Ok(of_the_image) if of_the_image == *recorded => {}
                Ok(_) => return Err(NotCounted::DigestNotItsImage),
                Err(_) => return Err(NotCounted::ImageUndecodable),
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
        let named = meta_path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        let data = match read_regular_file_not_a_link(meta_path, META_LIMIT) {
            Ok(data) => data,
            Err(refused) => {
                tracing::warn!(
                    metadata = %named,
                    reason = %refused,
                    "backup metadata is skipped: it could not be read"
                );
                return None;
            }
        };
        let Ok(meta) = serde_json::from_slice::<BackupMeta>(&data) else {
            tracing::warn!(metadata = %named, "backup metadata is skipped: it does not parse");
            return None;
        };
        let checked = if named == meta.id {
            self.image_of(&meta)
        } else {
            Err(NotCounted::NotItsName)
        };
        match checked {
            Ok(image) => Some((meta, image)),
            Err(why) => {
                tracing::warn!(
                    metadata = %named,
                    backup_id = %meta.id,
                    reason = %why,
                    "backup metadata does not count as a backup"
                );
                None
            }
        }
    }

    /// The image of the latest backup whose header may be used on `line`, with whose
    /// header it is.
    fn latest_header_for(
        &self,
        line: TransportKind,
    ) -> Result<(Vec<u8>, HeaderSource), BackupError> {
        let counted = self.counted()?;
        let none_at_all = counted.is_empty();
        let only_the_wrong_header = counted.iter().any(|(meta, _)| meta.header.is_present());
        counted
            .into_iter()
            .find_map(|(meta, image)| {
                let source = meta.header.source_on(line)?;
                Some((image, source))
            })
            .ok_or(if none_at_all {
                BackupError::NoBackupForWrite
            } else if only_the_wrong_header {
                match line {
                    TransportKind::Serial => BackupError::NoUnitHeader,
                    TransportKind::Sim => BackupError::NoSimulatorHeader,
                }
            } else {
                BackupError::HeaderlessOnly
            })
    }

    /// Header bytes 0x1E–0xFF from the latest backup whose header may be used on `line`.
    /// A headerless backup is never a source, however recent it is. Neither is a backup
    /// made with the simulator's header on the serial transport, nor one with the unit's
    /// own header on the simulator.
    pub fn header_tail_from_backup(&self, line: TransportKind) -> Result<HeaderTail, BackupError> {
        let (image, source) = self.latest_header_for(line)?;
        Ok(HeaderTail {
            bytes: dbh::copy_header_tail_from_dbh(&image)?,
            source,
        })
    }

    /// Header tail for a write: from a backup whose header may be used on this
    /// transport, or, on the simulator, from its upload image. On the serial transport
    /// nothing but a backup with the unit's own header may supply it, and on the
    /// simulator the unit's header is never used.
    pub fn pre_write_header_tail(
        &self,
        transport: &AnyTransport,
    ) -> Result<HeaderTail, BackupError> {
        match (self.header_tail_from_backup(line_of(transport)), transport) {
            (Ok(tail), _) => Ok(tail),
            #[cfg(feature = "inprocess-sim")]
            (Err(_), AnyTransport::Sim(sim)) => Ok(HeaderTail {
                bytes: sim.dbh_upload_header_tail(),
                source: HeaderSource::Simulator,
            }),
            (Err(e), AnyTransport::Serial(_)) => Err(e),
        }
    }

    /// Header tail for taking a backup. `None` means the backup will be headerless: the
    /// serial transport with no backup that has the unit's own header.
    ///
    /// The three errors turned into `None` are the ones the serial transport can give.
    /// `NoSimulatorHeader` is not among them because it cannot arrive here: on the
    /// simulator `pre_write_header_tail` answers every error with the simulator's own
    /// header.
    pub fn backup_header_tail(
        &self,
        transport: &AnyTransport,
    ) -> Result<Option<HeaderTail>, BackupError> {
        match self.pre_write_header_tail(transport) {
            Ok(tail) => Ok(Some(tail)),
            Err(
                BackupError::NoBackupForWrite
                | BackupError::HeaderlessOnly
                | BackupError::NoUnitHeader,
            ) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Pre-write backup gate for a write on `profile` and `line`. The backup that stands
    /// behind such a write is the newest that counts, was taken on that line and was taken
    /// under that profile. Only the prod profile needs one (v2.9); on the others the write
    /// goes ahead without, and the backup is still named when there is one.
    ///
    /// A backup taken on the simulator never stands for the unit, and a backup of a unit
    /// never stands for the simulator. A backup taken under another profile never stands
    /// for a write on prod, so a backup from before a switch to prod is not enough.
    /// Whether a backup has a header plays no part, because no write sends one. The gate
    /// takes no backup itself.
    ///
    /// # Errors
    ///
    /// On every profile: whatever [`BackupStore::list`] returns when the directory cannot
    /// be listed. On the prod profile only: [`BackupError::NoBackupForWrite`] when no
    /// backup counts; [`BackupError::NoSerialBackup`] or [`BackupError::NoSimulatorBackup`]
    /// when none that counts was taken on `line`; [`BackupError::NoProdProfileBackup`]
    /// when some were, and none of them under the prod profile.
    pub fn require_backup_for_write(
        &self,
        profile: Profile,
        line: TransportKind,
    ) -> Result<BackupForWrite, BackupError> {
        let wanted = BackupLine::from(line);
        let counted = self.list()?;
        let none_at_all = counted.is_empty();
        let mut on_the_line = counted
            .into_iter()
            .filter(|meta| meta.taken_on() == wanted)
            .peekable();
        let none_on_the_line = on_the_line.peek().is_none();
        let backup = on_the_line.find(|meta| self.taken_under(meta) == profile);
        if backup.is_some() || profile != Profile::Prod {
            return Ok(BackupForWrite {
                profile,
                line: wanted,
                backup,
            });
        }
        Err(match (none_at_all, none_on_the_line, wanted) {
            (true, _, _) => BackupError::NoBackupForWrite,
            (false, true, BackupLine::Serial) => BackupError::NoSerialBackup,
            (false, true, BackupLine::Simulator) => BackupError::NoSimulatorBackup,
            (false, false, _) => BackupError::NoProdProfileBackup,
        })
    }

    /// The caller-ID digest of the latest Production backup taken on `line`, worked out
    /// from that backup's image and never taken from its metadata. It is of table bodies
    /// only, so a headerless backup can supply it. A backup taken on the other line is
    /// passed over, however new it is: its tables are not this line's. `None` when
    /// there is no Production backup of that line.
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
        let latest = self.counted()?.into_iter().find(|(meta, _image)| {
            meta.operational_mode == Some(OperationalMode::Production) && meta.taken_on() == wanted
        });
        latest
            .map(|(meta, image)| caller_id_digest_in(&image, meta.header))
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

    /// What is at `path` before an image with the hash `hash` and the id `id` is saved.
    fn on_disk(path: &Path, hash: &str, id: &str) -> Result<OnDisk, BackupError> {
        match std::fs::read(path) {
            Ok(found) => OnDisk::of(Some(&hex::encode(Sha256::digest(&found))), hash, id),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => OnDisk::of(None, hash, id),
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

    /// Saves a verified image and its metadata. An image already saved (a second backup
    /// of an unchanged unit has the same id) is left as it is, and a failure never
    /// removes it. A save that fails with nothing saved before it leaves neither an
    /// image nor metadata behind.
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
    pub fn save_verified_keeping(
        &self,
        image: &BackupImage,
        goliath: &GoliathQueue,
        taken: Taken,
        in_use: &[String],
    ) -> Result<BackupMeta, BackupError> {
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
    }

    fn save_with_keeping(
        &self,
        image: &BackupImage,
        goliath: &GoliathQueue,
        taken: Taken,
        files: &Files<'_>,
        in_use: &[String],
    ) -> Result<BackupMeta, BackupError> {
        if image.tables.is_empty() {
            return Err(BackupError::NoTablesListed);
        }
        check_manifest(&image.bytes, image.header, &image.tables)?;
        let caller_id_digest = caller_id_digest_in(&image.bytes, image.header)?;
        let hash = hex::encode(Sha256::digest(&image.bytes));
        let id: String = hash.chars().take(ID_HEX_DIGITS).collect();
        let path = self.image_path(&id, image.header);
        let meta_path = self.meta_path(&id);
        let saving = Saving {
            id: &id,
            path: &path,
            meta_path: &meta_path,
        };
        let before = Self::on_disk(&path, &hash, &id)?;
        if before != OnDisk::ThisImage {
            if let Err(e) = (files.write)(&path, &image.bytes) {
                Self::take_back(before, &saving, files);
                return Err(e.into());
            }
        }
        let meta = BackupMeta {
            id: id.clone(),
            created_at_ms: now_ms(),
            bytes: image.bytes.len() as u64,
            sha256: hash,
            path: path.clone(),
            caller_id_digest: Some(caller_id_digest),
            operational_mode: Some(taken.operational_mode),
            header: image.header,
            tables: image.tables.clone(),
            line: Some(taken.line),
            profile: Some(taken.profile),
        };
        let saved = serde_json::to_vec_pretty(&meta)
            .map_err(BackupError::from)
            .and_then(|json| Ok((files.write)(&meta_path, &json)?));
        if let Err(e) = saved {
            Self::take_back(before, &saving, files);
            return Err(e);
        }
        goliath.enqueue_copy(&meta, &path);
        self.prune_to_keep(DEFAULT_BACKUP_KEEP, in_use)?;
        Ok(meta)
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
            crate::discard::remove_pruned_backup_pair_best_effort(
                &self.image_path(&old.id, old.header),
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
        image_from_wire, BackupError, BackupHeader, BackupImage, BackupLine, BackupMeta,
        BackupStore, Files, HeaderSource, HeaderTail, NotCounted, OnDisk, TableDigest, Taken,
        DBH_EXTENSION, ID_HEX_DIGITS,
    };
    use crate::atomic_write::Removal;
    use crate::config::TransportKind;
    use crate::dbh::HEADER_TAIL_LEN;
    use crate::goliath::GoliathQueue;
    use kxprov_api::{OperationalMode, Profile};
    use kxtd1232::{dbh_image, wire_image};
    use kxtd1232_sim::synthetic_db;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    type TestError = Box<dyn std::error::Error>;
    type TestResult = Result<(), TestError>;

    const TAIL: HeaderTail = HeaderTail {
        bytes: [0x5A; HEADER_TAIL_LEN],
        source: HeaderSource::Simulator,
    };

    struct Fixture {
        _dir: tempfile::TempDir,
        store: BackupStore,
        goliath: GoliathQueue,
    }

    fn fixture() -> Result<Fixture, TestError> {
        let dir = tempfile::tempdir()?;
        Ok(Fixture {
            store: BackupStore::new(dir.path().join("backups"), Profile::Prod)?,
            goliath: GoliathQueue::new(dir.path().join("goliath"))?,
            _dir: dir,
        })
    }

    fn images() -> Result<[BackupImage; 2], TestError> {
        let db = synthetic_db();
        Ok([
            image_from_wire(&db, Some(&TAIL))?,
            image_from_wire(&db, None)?,
        ])
    }

    fn image_with_the_units_own_header() -> Result<BackupImage, TestError> {
        let units_own = HeaderTail {
            source: HeaderSource::Unit,
            ..TAIL
        };
        Ok(image_from_wire(&synthetic_db(), Some(&units_own))?)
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

    /// The line an image of this kind comes from: the simulator saves its own header,
    /// and only the serial line saves an image with no header or with the unit's.
    fn line_of(image: &BackupImage) -> BackupLine {
        match image.header {
            BackupHeader::Simulator => BackupLine::Simulator,
            BackupHeader::None | BackupHeader::Unit => BackupLine::Serial,
        }
    }

    fn taken(image: &BackupImage, mode: OperationalMode) -> Taken {
        Taken {
            line: line_of(image),
            operational_mode: mode,
            profile: Profile::Prod,
        }
    }

    fn save_through(
        fx: &Fixture,
        image: &BackupImage,
        write: &dyn Fn(&Path, &[u8]) -> std::io::Result<()>,
    ) -> Result<BackupMeta, BackupError> {
        fx.store.save_with(
            image,
            &fx.goliath,
            taken(image, OperationalMode::Production),
            &Files {
                write,
                ..Files::committed()
            },
        )
    }

    fn save(fx: &Fixture, image: &BackupImage) -> Result<BackupMeta, BackupError> {
        fx.store
            .save_verified(image, &fx.goliath, taken(image, OperationalMode::Testing))
    }

    fn save_with_no_room_for_the_metadata(
        fx: &Fixture,
        image: &BackupImage,
    ) -> Result<BackupMeta, BackupError> {
        fx.store.save_with(
            image,
            &fx.goliath,
            taken(image, OperationalMode::Production),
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
            let tail = fx.store.header_tail_from_backup(line);
            assert!(
                matches!(tail, Err(BackupError::NoBackupForWrite)),
                "{line:?}: {tail:?}"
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
        fx.store.save_verified(
            image,
            &fx.goliath,
            taken(image, OperationalMode::Production),
        )
    }

    fn every_kind_of_image() -> Result<[BackupImage; 3], TestError> {
        let [made_on_the_simulator, headerless] = images()?;
        Ok([
            made_on_the_simulator,
            headerless,
            image_with_the_units_own_header()?,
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
        let [made_on_the_simulator, headerless] = images()?;
        for image in [
            made_on_the_simulator,
            headerless,
            image_with_the_units_own_header()?,
        ] {
            let fx = fixture()?;
            let failed = save_through(&fx, &image, &the_metadata_lands_but_is_not_durable);
            assert!(matches!(failed, Err(BackupError::Io(_))), "{failed:?}");
            nothing_is_left_or_listed(&fx)?;
        }
        Ok(())
    }

    #[test]
    fn a_first_save_whose_image_landed_but_is_not_durable_leaves_nothing() -> TestResult {
        for image in images()? {
            let fx = fixture()?;
            let failed = save_through(&fx, &image, &the_image_lands_but_is_not_durable);
            assert!(matches!(failed, Err(BackupError::Io(_))), "{failed:?}");
            nothing_is_left_or_listed(&fx)?;
        }
        Ok(())
    }

    #[test]
    fn an_identical_second_save_whose_metadata_landed_but_is_not_durable_keeps_the_backup_whole(
    ) -> TestResult {
        for image in images()? {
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
        }
        Ok(())
    }

    #[test]
    fn a_failed_first_save_takes_an_orphaned_metadata_file_with_it() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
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
            let saved = save_for_production(&fx, &image)?;
            assert_eq!(fx.store.image_of(&saved), Ok(image.bytes.clone()));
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
            let saved = save_for_production(&fx, &image)?;
            std::fs::remove_file(&saved.path)?;
            assert_eq!(fx.store.image_of(&saved), Err(NotCounted::ImageMissing));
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
            let saved = save_for_production(&fx, &image)?;
            std::fs::write(&saved.path, last_byte_changed(&image.bytes)?)?;
            assert_eq!(fx.store.image_of(&saved), Err(NotCounted::ImageChanged));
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
            let saved = save_for_production(&fx, &image)?;
            let whole = image.bytes.as_slice();
            let (_, cut) = whole.split_last().ok_or("an empty image")?;
            let longer = [whole, [0u8].as_slice()].concat();

            std::fs::write(&saved.path, cut)?;
            assert_eq!(
                fx.store.image_of(&saved),
                Err(NotCounted::ImageTooShort),
                "cut short"
            );
            std::fs::write(&saved.path, &longer)?;
            assert_eq!(
                fx.store.image_of(&saved),
                Err(NotCounted::ImageTooLong),
                "one byte more"
            );
            std::fs::remove_file(&saved.path)?;
            assert_eq!(
                fx.store.image_of(&saved),
                Err(NotCounted::ImageMissing),
                "removed"
            );
            std::os::unix::fs::symlink(fx.store.dir().join("nothing-here"), &saved.path)?;
            assert_eq!(
                fx.store.image_of(&saved),
                Err(NotCounted::ImageNotAFile),
                "a link to nothing"
            );
            std::fs::remove_file(&saved.path)?;
            let elsewhere = fx.store.dir().join("the-image-under-another-name");
            std::fs::write(&elsewhere, whole)?;
            std::os::unix::fs::symlink(&elsewhere, &saved.path)?;
            assert_eq!(
                fx.store.image_of(&saved),
                Err(NotCounted::ImageNotAFile),
                "a link to the very image that was saved"
            );
            std::fs::remove_file(&saved.path)?;
            std::fs::create_dir(&saved.path)?;
            assert_eq!(
                fx.store.image_of(&saved),
                Err(NotCounted::ImageNotAFile),
                "a directory"
            );
            nothing_counts(&fx)?;
        }
        Ok(())
    }

    #[test]
    fn an_image_path_that_cannot_be_looked_at_is_not_a_missing_image() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
        let saved = save_for_production(&fx, &image)?;
        let not_a_directory = BackupStore {
            dir: saved.path.clone(),
            home: Profile::Prod,
        };
        let kept_under_a_file = BackupMeta {
            path: not_a_directory.image_path(&saved.id, saved.header),
            ..saved
        };
        assert_eq!(
            not_a_directory.image_of(&kept_under_a_file),
            Err(NotCounted::ImageUnreadable)
        );
        Ok(())
    }

    #[test]
    fn every_refusal_of_a_read_has_its_own_reason_for_not_counting() {
        use kxprov_api::bounded_read::ReadRefused;
        let refused_as = |refused: ReadRefused| NotCounted::from(refused);
        let io = |kind: std::io::ErrorKind| ReadRefused::Unreadable(std::io::Error::from(kind));

        assert_eq!(
            refused_as(io(std::io::ErrorKind::NotFound)),
            NotCounted::ImageMissing
        );
        assert_eq!(
            refused_as(io(std::io::ErrorKind::PermissionDenied)),
            NotCounted::ImageUnreadable
        );
        assert_eq!(refused_as(ReadRefused::NotAFile), NotCounted::ImageNotAFile);
        assert_eq!(
            refused_as(ReadRefused::TargetGone),
            NotCounted::ImageNotAFile,
            "a link to nothing is a link, whichever read met it"
        );
        assert_eq!(
            refused_as(ReadRefused::TooLong { limit: 1 }),
            NotCounted::ImageTooLong
        );
    }

    fn rewritten(fx: &Fixture, meta: &BackupMeta) -> TestResult {
        std::fs::write(meta_path_of(fx, meta), serde_json::to_vec_pretty(meta)?)?;
        Ok(())
    }

    /// Puts `bytes` in the store by hand as an image of the kind `header`, in its own
    /// place, under metadata that hashes to those bytes and lists `tables`.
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
            caller_id_digest: None,
            operational_mode: Some(OperationalMode::Production),
            header,
            tables: tables.to_vec(),
            line: None,
            profile: None,
        };
        std::fs::write(&meta.path, bytes)?;
        rewritten(fx, &meta)?;
        Ok(meta)
    }

    #[test]
    fn an_image_of_the_other_kind_does_not_count_whatever_its_metadata_says() -> TestResult {
        let [with_a_header, headerless] = images()?;
        assert!(headerless.bytes.len() < with_a_header.bytes.len());

        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let of_its_own_kind = placed_by_hand(&fx, &image.bytes, image.header, &image.tables)?;
            assert_eq!(
                fx.store.image_of(&of_its_own_kind),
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
                fx.store.image_of(&cut_and_described_truly),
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
                fx.store.image_of(&wire_bytes_called_a_dbh),
                Err(NotCounted::ImageTooShort),
                "{header:?}"
            );
            nothing_counts(&fx)?;

            let fx = fixture()?;
            let saved = save_for_production(&fx, &headerless)?;
            let only_the_header_changed = BackupMeta {
                header,
                ..saved.clone()
            };
            rewritten(&fx, &only_the_header_changed)?;
            assert_eq!(
                fx.store.image_of(&only_the_header_changed),
                Err(NotCounted::NotItsPath),
                "{header:?}: a .wire whose metadata is edited to claim a header"
            );
            nothing_counts(&fx)?;
        }

        let fx = fixture()?;
        let dbh_bytes_called_a_wire = placed_by_hand(
            &fx,
            &with_a_header.bytes,
            BackupHeader::None,
            &with_a_header.tables,
        )?;
        assert_eq!(
            fx.store.image_of(&dbh_bytes_called_a_wire),
            Err(NotCounted::ImageTooLong)
        );
        nothing_counts(&fx)?;
        Ok(())
    }

    #[test]
    fn metadata_that_records_another_path_does_not_count_wherever_the_image_is() -> TestResult {
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let saved = save_for_production(&fx, &image)?;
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
                    fx.store.image_of(&records_elsewhere),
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
                fx.store.image_of(&records_the_copy_outside),
                Err(NotCounted::NotItsPath),
                "with the image only where the metadata says"
            );
            assert_eq!(std::fs::read(&a_copy_outside)?, image.bytes);
        }
        Ok(())
    }

    #[test]
    fn metadata_whose_id_is_not_the_start_of_its_hash_does_not_count() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
        let saved = save_for_production(&fx, &image)?;
        let one_short: String = saved.sha256.chars().take(ID_HEX_DIGITS - 1).collect();
        let one_more: String = saved.sha256.chars().take(ID_HEX_DIGITS + 1).collect();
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
                fx.store.image_of(&renamed),
                Err(NotCounted::NotItsId),
                "{id:?}"
            );
        }
        for not_hex in ["z".repeat(ID_HEX_DIGITS), saved.id.to_uppercase()] {
            let starts_its_own_hash = BackupMeta {
                id: not_hex.clone(),
                sha256: format!("{not_hex}{}", "0".repeat(64 - ID_HEX_DIGITS)),
                ..saved.clone()
            };
            assert_eq!(
                fx.store.image_of(&starts_its_own_hash),
                Err(NotCounted::NotItsId),
                "{not_hex:?}"
            );
        }
        assert!(
            saved.id.chars().any(|digit| digit.is_ascii_lowercase()),
            "the upper-case case above needs an id with a letter in it: {}",
            saved.id
        );
        let another_hash_with_this_id = BackupMeta {
            sha256: format!("{}{}", saved.id, "0".repeat(64 - ID_HEX_DIGITS)),
            ..saved.clone()
        };
        assert_ne!(another_hash_with_this_id.sha256, saved.sha256);
        assert_eq!(
            fx.store.image_of(&another_hash_with_this_id),
            Err(NotCounted::ImageChanged)
        );
        assert_eq!(fx.store.image_of(&saved), Ok(image.bytes));

        let from_inside_the_hash = saved.sha256.get(1..=ID_HEX_DIGITS);
        let from_its_end = saved.sha256.get(saved.sha256.len() - ID_HEX_DIGITS..);
        for from_elsewhere in [from_inside_the_hash, from_its_end] {
            let id = from_elsewhere.ok_or("a hash too short")?.to_owned();
            assert!(saved.sha256.contains(&id) && id != saved.id, "{id}");
            let its_image = fx.store.image_path(&id, saved.header);
            std::fs::copy(&saved.path, &its_image)?;
            let named_from_elsewhere_in_its_hash = BackupMeta {
                id: id.clone(),
                path: its_image,
                ..saved.clone()
            };
            rewritten(&fx, &named_from_elsewhere_in_its_hash)?;
            assert_eq!(
                fx.store.image_of(&named_from_elsewhere_in_its_hash),
                Err(NotCounted::NotItsId),
                "{id}: an id is the start of the hash, not any 16 digits of it"
            );
            assert_eq!(fx.store.list()?, vec![saved.clone()], "{id}");
        }
        Ok(())
    }

    #[test]
    fn metadata_in_a_file_not_named_for_its_id_does_not_count() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
        let saved = save_for_production(&fx, &image)?;
        let its_own_name = meta_path_of(&fx, &saved);
        let another_name = fx.store.dir().join("0123456789abcdef.meta");
        std::fs::rename(&its_own_name, &another_name)?;
        assert_eq!(
            fx.store.image_of(&saved),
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
                let saved = fx.store.save_verified(
                    &image,
                    &fx.goliath,
                    Taken {
                        line,
                        operational_mode: OperationalMode::Testing,
                        profile: Profile::Prod,
                    },
                )?;
                assert_eq!(saved.line, Some(line));
                assert_eq!(saved.taken_on(), line);
                let [read_back] = fx.store.list()?.try_into().map_err(|_| "not one backup")?;
                assert_eq!(read_back, saved);
            }
        }
        Ok(())
    }

    #[test]
    fn metadata_from_before_the_line_was_recorded_says_it_through_its_header() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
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
            assert_eq!(older.taken_on(), line, "{header:?}");
            for recorded in [BackupLine::Simulator, BackupLine::Serial] {
                let newer = BackupMeta {
                    line: Some(recorded),
                    ..older.clone()
                };
                assert_eq!(
                    newer.taken_on(),
                    recorded,
                    "{header:?}: the recorded line is the line, whatever the header"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn the_line_is_written_in_words_and_metadata_without_one_still_reads() -> TestResult {
        let fx = fixture()?;
        let [image, headerless] = images()?;
        for (image, word) in [(&image, "simulator"), (&headerless, "serial")] {
            let saved = save(&fx, image)?;
            let written: serde_json::Value =
                serde_json::from_slice(&std::fs::read(meta_path_of(&fx, &saved))?)?;
            assert_eq!(written["line"], word);

            let mut without = written.clone();
            without
                .as_object_mut()
                .ok_or("metadata is not an object")?
                .remove("line");
            let older: BackupMeta = serde_json::from_value(without)?;
            assert_eq!(older.line, None);
            assert_eq!(older.taken_on(), saved.taken_on());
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
            let saved = save_for_production(&fx, &image)?;
            assert_eq!(saved.tables.len(), 75);
            let listed_wrongly = with_the_first_table_listed_wrongly(&saved)?;
            assert_eq!(listed_wrongly.sha256, saved.sha256);
            assert_eq!(
                fx.store.image_of(&listed_wrongly),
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
        let [with_a_header, headerless] = images()?;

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
            fx.store.image_of(&placed),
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
                fx.store.image_of(&placed),
                Err(NotCounted::ImageUndecodable),
                "{header:?}"
            );
            nothing_counts(&fx)?;
        }

        let fx = fixture()?;
        let saved = save_for_production(&fx, &headerless)?;
        let listed_wrongly = with_the_first_table_listed_wrongly(&saved)?;
        assert_eq!(
            fx.store.image_of(&listed_wrongly),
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
            let saved = save_for_production(&fx, &image)?;
            assert_eq!(saved.caller_id_digest.as_ref(), Some(&of_its_tables));
            let records_another = BackupMeta {
                caller_id_digest: Some(a_digest_of_other_tables()),
                ..saved.clone()
            };
            rewritten(&fx, &records_another)?;

            assert_eq!(
                fx.store.image_of(&records_another),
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
            let saved = save_for_production(&fx, &image)?;
            let records_none = BackupMeta {
                caller_id_digest: None,
                ..saved
            };
            rewritten(&fx, &records_none)?;

            assert_eq!(
                fx.store.image_of(&records_none),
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
        let [image, _headerless] = images()?;
        let saved = save_for_production(&fx, &image)?;
        let lists_none_and_records_another = BackupMeta {
            tables: Vec::new(),
            line: None,
            caller_id_digest: Some(a_digest_of_other_tables()),
            ..saved
        };
        assert!(lists_none_and_records_another.is_from_before_tables_were_listed());
        rewritten(&fx, &lists_none_and_records_another)?;
        assert_eq!(
            fx.store.image_of(&lists_none_and_records_another),
            Err(NotCounted::DigestNotItsImage)
        );
        nothing_counts(&fx)?;

        let fx = fixture()?;
        let written_on = last_byte_changed(&image.bytes)?;
        assert!(dbh_image::tables(&written_on).is_err());
        let placed = placed_by_hand(&fx, &written_on, BackupHeader::Simulator, &[])?;
        assert_eq!(placed.caller_id_digest, None);
        assert_eq!(
            fx.store.image_of(&placed),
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
            fx.store.image_of(&records_one),
            Err(NotCounted::ImageUndecodable),
            "a digest that is recorded has to be confirmed, and this image cannot confirm it"
        );
        nothing_counts(&fx)?;
        Ok(())
    }

    #[test]
    fn an_older_backup_never_answers_for_the_latest_one_that_has_no_digest() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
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
        let [image, _headerless] = images()?;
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
        let [on_the_simulator, _headerless] = images()?;
        let older = save_for_production(&fx, &on_the_simulator)?;
        let newer = save_for_production(&fx, &image_from_wire(&other_numbers, None)?)?;
        let newer = BackupMeta {
            created_at_ms: older.created_at_ms + 1,
            ..newer
        };
        rewritten(&fx, &newer)?;
        assert_eq!(
            (older.taken_on(), newer.taken_on()),
            (BackupLine::Simulator, BackupLine::Serial)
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
        let [image, _headerless] = images()?;
        let written_on = last_byte_changed(&image.bytes)?;
        assert!(dbh_image::tables(&written_on).is_err());
        let placed = placed_by_hand(&fx, &written_on, BackupHeader::Simulator, &[])?;
        assert_eq!(fx.store.image_of(&placed), Ok(written_on));
        assert!(fx.store.verified(&placed.id).is_err());
        Ok(())
    }

    #[test]
    fn a_dbh_from_before_tables_were_listed_counts_on_its_length_alone() -> TestResult {
        let fx = fixture()?;
        let [image, headerless] = images()?;
        let saved = save_for_production(&fx, &image)?;
        assert_eq!(saved.line, Some(BackupLine::Simulator));
        let from_before = BackupMeta {
            tables: Vec::new(),
            line: None,
            ..saved.clone()
        };
        assert_eq!(fx.store.image_of(&from_before), Ok(image.bytes.clone()));

        for named in [BackupLine::Serial, BackupLine::Simulator] {
            let fx = fixture()?;
            let lists_none_and_records_a_line = BackupMeta {
                tables: Vec::new(),
                line: Some(named),
                ..save_for_production(&fx, &image)?
            };
            rewritten(&fx, &lists_none_and_records_a_line)?;
            assert_eq!(
                fx.store.image_of(&lists_none_and_records_a_line),
                Err(NotCounted::NotItsTables),
                "{named:?}: the line was recorded only after tables were listed, so this is \
                 not metadata from before, and it is not let off"
            );
            nothing_counts(&fx)?;
        }

        let wire = save_for_production(&fx, &headerless)?;
        let a_wire_that_lists_none = BackupMeta {
            tables: Vec::new(),
            ..wire
        };
        assert_eq!(
            fx.store.image_of(&a_wire_that_lists_none),
            Err(NotCounted::NotItsTables),
            "a wire image was never saved without its tables listed"
        );

        let fx = fixture()?;
        let units = save_for_production(&fx, &image_with_the_units_own_header()?)?;
        assert_eq!(units.header, BackupHeader::Unit);
        let a_units_dbh_that_lists_none = BackupMeta {
            tables: Vec::new(),
            line: None,
            ..units
        };
        assert_eq!(a_units_dbh_that_lists_none.taken_on(), BackupLine::Serial);
        rewritten(&fx, &a_units_dbh_that_lists_none)?;
        assert_eq!(
            fx.store.image_of(&a_units_dbh_that_lists_none),
            Err(NotCounted::NotItsTables),
            "no .dbh with a unit's header was ever saved without its tables listed"
        );
        nothing_counts(&fx)?;

        let fx = fixture()?;
        let units_image = image_with_the_units_own_header()?;
        let written_on = last_byte_changed(&units_image.bytes)?;
        assert!(dbh_image::tables(&written_on).is_err());
        let recorded_on_the_serial_line = BackupMeta {
            line: Some(BackupLine::Serial),
            ..placed_by_hand(&fx, &written_on, BackupHeader::Unit, &[])?
        };
        rewritten(&fx, &recorded_on_the_serial_line)?;
        assert_eq!(
            fx.store.image_of(&recorded_on_the_serial_line),
            Err(NotCounted::ImageUndecodable),
            "a unit's .dbh that lists none is decoded like any other, whatever line it records"
        );
        nothing_counts(&fx)?;

        let fx = fixture()?;
        let simulators = save_for_production(&fx, &image)?;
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
        const NEWER_TAIL: HeaderTail = HeaderTail {
            bytes: [0xA5; HEADER_TAIL_LEN],
            source: HeaderSource::Simulator,
        };
        let fx = fixture()?;
        let [older_image, _headerless] = images()?;
        let older = save_for_production(&fx, &older_image)?;
        let newer_image = image_from_wire(&synthetic_db(), Some(&NEWER_TAIL))?;
        let saved_second = save_for_production(&fx, &newer_image)?;
        assert_ne!(saved_second.id, older.id);
        let newer = BackupMeta {
            created_at_ms: older.created_at_ms + 1,
            ..saved_second
        };
        std::fs::write(
            meta_path_of(&fx, &newer),
            serde_json::to_vec_pretty(&newer)?,
        )?;
        assert_eq!(
            fx.store.header_tail_from_backup(TransportKind::Sim)?,
            NEWER_TAIL
        );

        std::fs::write(&newer.path, last_byte_changed(&newer_image.bytes)?)?;
        assert_eq!(fx.store.list()?, vec![older]);
        assert_eq!(fx.store.header_tail_from_backup(TransportKind::Sim)?, TAIL);
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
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
        let [image, _headerless] = images()?;
        let good = save_for_production(&fx, &image)?;
        let dir = fx.store.dir();
        std::fs::write(dir.join("not-json.meta"), b"not json")?;
        std::fs::create_dir(dir.join("a-directory.meta"))?;
        std::os::unix::fs::symlink(dir.join("nothing-here"), dir.join("a-link-to-nothing.meta"))?;
        let fifo = dir.join("a-fifo.meta");
        let [_with_header, headerless] = images()?;
        let behind_a_link = save_for_production(&fx, &headerless)?;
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
        let [image, _headerless] = images()?;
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
        let [image, headerless] = images()?;
        let gone = save_for_production(&fx, &image)?;
        std::fs::remove_file(&gone.path)?;
        let changed = save_for_production(&fx, &headerless)?;
        std::fs::write(&changed.path, last_byte_changed(&headerless.bytes)?)?;
        let a_third_image = image_from_wire(
            &synthetic_db(),
            Some(&HeaderTail {
                bytes: [0x3C; HEADER_TAIL_LEN],
                source: HeaderSource::Unit,
            }),
        )?;
        let records_another_digest = BackupMeta {
            caller_id_digest: Some(a_digest_of_other_tables()),
            ..save_for_production(&fx, &a_third_image)?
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
        let both = images()?;
        for image in &both {
            save_for_production(&fx, image)?;
        }
        let (listed, log) = logged(|| fx.store.list());
        assert_eq!(listed?.len(), both.len());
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
        for image in every_kind_of_image()? {
            let fx = fixture()?;
            let failed = fx.store.save_with(
                &image,
                &fx.goliath,
                taken(&image, OperationalMode::Production),
                &Files {
                    write: &the_metadata_lands_but_is_not_durable,
                    remove_committed: &removed_but_not_for_good,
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
        }
        Ok(())
    }

    #[test]
    fn the_warning_for_an_image_kept_without_metadata_names_the_backup() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
        let (failed, log) = logged(|| {
            fx.store.save_with(
                &image,
                &fx.goliath,
                taken(&image, OperationalMode::Testing),
                &Files {
                    write: &the_metadata_lands_but_is_not_durable,
                    remove_committed: &removed_but_not_for_good,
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
        for image in every_kind_of_image()? {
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
                taken(&image, OperationalMode::Testing),
                &Files {
                    write: &the_metadata_lands_but_is_not_durable,
                    remove_committed: &watched,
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
        }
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
        for image in images()? {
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
        }
        Ok(())
    }

    #[test]
    fn the_header_source_survives_a_failed_second_save() -> TestResult {
        let fx = fixture()?;
        let [with_header, _headerless] = images()?;
        save(&fx, &with_header)?;
        assert!(save_with_no_room_for_the_metadata(&fx, &with_header).is_err());
        assert_eq!(fx.store.header_tail_from_backup(TransportKind::Sim)?, TAIL);
        fx.store
            .require_backup_for_write(Profile::Prod, TransportKind::Sim)?;
        Ok(())
    }

    #[test]
    fn a_first_save_whose_metadata_fails_removes_the_image_it_created() -> TestResult {
        for image in images()? {
            let fx = fixture()?;
            assert!(save_with_no_room_for_the_metadata(&fx, &image).is_err());
            assert_eq!(std::fs::read_dir(fx.store.dir())?.count(), 0);
        }
        Ok(())
    }

    #[test]
    fn an_identical_second_save_keeps_the_image_and_replaces_the_metadata() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
        let first = save(&fx, &image)?;
        let inode = std::fs::metadata(&first.path)?.ino();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let second = fx.store.save_verified(
            &image,
            &fx.goliath,
            taken(&image, OperationalMode::Production),
        )?;
        assert_eq!(second.id, first.id);
        assert!(second.created_at_ms > first.created_at_ms);
        assert_eq!(std::fs::metadata(&first.path)?.ino(), inode);
        assert_eq!(fx.store.list()?, vec![second]);
        Ok(())
    }

    #[test]
    fn a_damaged_copy_under_the_same_name_is_replaced_and_then_kept() -> TestResult {
        let fx = fixture()?;
        let [image, _headerless] = images()?;
        let saved = save(&fx, &image)?;
        std::fs::remove_file(fx.store.dir().join(format!("{}.meta", saved.id)))?;
        std::fs::write(&saved.path, b"cut short")?;

        assert!(save_with_no_room_for_the_metadata(&fx, &image).is_err());
        assert_eq!(std::fs::read(&saved.path)?, image.bytes);
        Ok(())
    }

    #[test]
    fn what_is_on_disk_is_told_apart_by_its_hash() -> TestResult {
        let hash = "ab".repeat(32);
        let id: String = hash.chars().take(ID_HEX_DIGITS).collect();
        let other_image_same_id = format!("{id}{}", "cd".repeat(24));
        let damaged = "ef".repeat(32);
        assert_eq!(OnDisk::of(None, &hash, &id)?, OnDisk::Nothing);
        assert_eq!(OnDisk::of(Some(&hash), &hash, &id)?, OnDisk::ThisImage);
        assert_eq!(OnDisk::of(Some(&damaged), &hash, &id)?, OnDisk::DamagedCopy);
        assert!(matches!(
            OnDisk::of(Some(&other_image_same_id), &hash, &id),
            Err(BackupError::IdInUse { id: in_use }) if in_use == id
        ));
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
}
