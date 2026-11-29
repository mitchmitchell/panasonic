use crate::config::TransportKind;
use crate::dbh::{self, parse_size, HEADER_TAIL_LEN};
use crate::goliath::GoliathQueue;
use crate::time::now_ms;
use crate::transport::AnyTransport;
use kxprov_api::DEFAULT_BACKUP_KEEP;
use kxprov_api::{GoliathCopyStatus, OperationalMode, Profile};
use kxtd1232::attempts::{read_tables, AttemptRecord, Disposition, ReadFailure};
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
    #[error("only headerless backups exist; a write needs a backup that has the unit's header")]
    HeaderlessOnly,
    #[error("{0}")]
    Table(#[from] TableImageError),
    #[error("wire image: {0}")]
    WireImage(#[from] WireImageError),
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

pub struct BackupStore {
    dir: PathBuf,
}

impl BackupStore {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub fn list(&self) -> Result<Vec<BackupMeta>, std::io::Error> {
        let mut out = Vec::new();
        for ent in std::fs::read_dir(&self.dir)? {
            let ent = ent?;
            let path = ent.path();
            if path.extension().is_some_and(|e| e == "meta") {
                let data = std::fs::read(&path)?;
                if let Ok(m) = serde_json::from_slice::<BackupMeta>(&data) {
                    out.push(m);
                }
            }
        }
        out.sort_by_key(|b| std::cmp::Reverse(b.created_at_ms));
        Ok(out)
    }

    /// The latest backup whose header may be used on `line`, with whose header it is.
    fn latest_header_for(
        &self,
        line: TransportKind,
    ) -> Result<(BackupMeta, HeaderSource), BackupError> {
        let list = self.list()?;
        let none_at_all = list.is_empty();
        let only_the_wrong_header = list.iter().any(|meta| meta.header.is_present());
        list.into_iter()
            .find_map(|meta| {
                let source = meta.header.source_on(line)?;
                Some((meta, source))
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
        let (latest, source) = self.latest_header_for(line)?;
        let data = std::fs::read(&latest.path)?;
        Ok(HeaderTail {
            bytes: dbh::copy_header_tail_from_dbh(&data)?,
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

    /// Pre-write backup gate for a write on `line`. A write never proceeds when no
    /// backup has a header that may be used there: only headerless backups, or only
    /// backups from the other kind of line (the simulator's on the serial transport, the
    /// unit's on the simulator). On the prod profile it also needs a backup to exist
    /// (v2.9).
    pub fn require_backup_for_write(
        &self,
        profile: Profile,
        line: TransportKind,
    ) -> Result<(), BackupError> {
        match self.latest_header_for(line) {
            Ok(_) => Ok(()),
            Err(BackupError::NoBackupForWrite) if profile != Profile::Prod => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The caller-ID digest of the latest Production backup. It is computed from table
    /// bodies only, so a headerless backup can supply it.
    pub fn latest_prod_caller_id_digest(&self) -> Option<String> {
        self.list()
            .ok()?
            .into_iter()
            .find(|m| m.operational_mode == Some(OperationalMode::Production))
            .and_then(|m| m.caller_id_digest.clone())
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

    fn verify(image: &BackupImage) -> Result<(), BackupError> {
        match image.header {
            BackupHeader::Simulator | BackupHeader::Unit => Ok(parse_size(&image.bytes)?),
            BackupHeader::None => {
                let decoded: HashMap<u8, Vec<u8>> =
                    wire_image::decode(&image.bytes)?.into_iter().collect();
                if table_manifest(&decoded)? == image.tables {
                    Ok(())
                } else {
                    Err(BackupError::Verify)
                }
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
    /// before it: the metadata first and then the image, so that a backup is never
    /// listed without its image. A write can fail after its file is already in place
    /// (the directory sync that follows the rename), so both are removed whichever of
    /// them failed. If the metadata path cannot be cleared, the image is kept: metadata
    /// that may still be listed must keep its image. An image that an earlier save
    /// committed is never touched, and neither is its metadata.
    fn take_back(before: OnDisk, path: &Path, meta_path: &Path) {
        if before != OnDisk::Nothing {
            return;
        }
        if crate::atomic_write::remove_if_present(meta_path) {
            crate::atomic_write::remove_if_present(path);
        } else {
            tracing::warn!(
                "the metadata path of a failed save could not be cleared, so its image is kept"
            );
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
        caller_id_digest: Option<String>,
        operational_mode: OperationalMode,
    ) -> Result<BackupMeta, BackupError> {
        self.save_with(
            image,
            goliath,
            (caller_id_digest, operational_mode),
            &crate::atomic_write::write_committed,
        )
    }

    fn save_with(
        &self,
        image: &BackupImage,
        goliath: &GoliathQueue,
        (caller_id_digest, operational_mode): (Option<String>, OperationalMode),
        write: &dyn Fn(&Path, &[u8]) -> std::io::Result<()>,
    ) -> Result<BackupMeta, BackupError> {
        Self::verify(image)?;
        let hash = hex::encode(Sha256::digest(&image.bytes));
        let id: String = hash.chars().take(ID_HEX_DIGITS).collect();
        let extension = match image.header {
            BackupHeader::Simulator | BackupHeader::Unit => DBH_EXTENSION,
            BackupHeader::None => WIRE_EXTENSION,
        };
        let path = self.dir.join(format!("{id}.{extension}"));
        let meta_path = self.dir.join(format!("{id}.meta"));
        let before = Self::on_disk(&path, &hash, &id)?;
        if before != OnDisk::ThisImage {
            if let Err(e) = write(&path, &image.bytes) {
                Self::take_back(before, &path, &meta_path);
                return Err(e.into());
            }
        }
        let meta = BackupMeta {
            id: id.clone(),
            created_at_ms: now_ms(),
            bytes: image.bytes.len() as u64,
            sha256: hash,
            path: path.clone(),
            caller_id_digest,
            operational_mode: Some(operational_mode),
            header: image.header,
            tables: image.tables.clone(),
        };
        let saved = serde_json::to_vec_pretty(&meta)
            .map_err(BackupError::from)
            .and_then(|json| Ok(write(&meta_path, &json)?));
        if let Err(e) = saved {
            Self::take_back(before, &path, &meta_path);
            return Err(e);
        }
        goliath.enqueue_copy(&meta);
        self.prune_to_keep(DEFAULT_BACKUP_KEEP)?;
        Ok(meta)
    }

    fn prune_to_keep(&self, keep: usize) -> Result<(), BackupError> {
        let mut list = self.list()?;
        while list.len() > keep {
            let Some(old) = list.pop() else {
                break;
            };
            let meta_path = self.dir.join(format!("{}.meta", old.id));
            crate::discard::remove_pruned_backup_pair_best_effort(&old.path, &meta_path);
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
        image_from_wire, BackupError, BackupImage, BackupMeta, BackupStore, HeaderSource,
        HeaderTail, OnDisk, ID_HEX_DIGITS,
    };
    use crate::config::TransportKind;
    use crate::dbh::HEADER_TAIL_LEN;
    use crate::goliath::GoliathQueue;
    use kxprov_api::OperationalMode;
    use kxtd1232_sim::synthetic_db;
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
            store: BackupStore::new(dir.path().join("backups"))?,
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

    fn save_through(
        fx: &Fixture,
        image: &BackupImage,
        write: &dyn Fn(&Path, &[u8]) -> std::io::Result<()>,
    ) -> Result<BackupMeta, BackupError> {
        fx.store.save_with(
            image,
            &fx.goliath,
            (Some("digest".into()), OperationalMode::Production),
            write,
        )
    }

    fn save(fx: &Fixture, image: &BackupImage) -> Result<BackupMeta, BackupError> {
        fx.store
            .save_verified(image, &fx.goliath, None, OperationalMode::Testing)
    }

    fn save_with_no_room_for_the_metadata(
        fx: &Fixture,
        image: &BackupImage,
    ) -> Result<BackupMeta, BackupError> {
        fx.store.save_with(
            image,
            &fx.goliath,
            (None, OperationalMode::Production),
            &no_room_for_the_metadata,
        )
    }

    fn nothing_is_left_or_listed(fx: &Fixture) -> TestResult {
        assert_eq!(std::fs::read_dir(fx.store.dir())?.count(), 0);
        assert!(fx.store.list()?.is_empty());
        assert_eq!(fx.store.latest_prod_caller_id_digest(), None);
        for line in [TransportKind::Sim, TransportKind::Serial] {
            let gate = fx
                .store
                .require_backup_for_write(kxprov_api::Profile::Prod, line);
            assert!(
                matches!(gate, Err(BackupError::NoBackupForWrite)),
                "{line:?}: {gate:?}"
            );
        }
        Ok(())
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
        assert_eq!(fx.store.list()?.len(), 1, "listed, with no image behind it");

        assert!(save_through(&fx, &image, &the_image_lands_but_is_not_durable).is_err());
        nothing_is_left_or_listed(&fx)?;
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
            .require_backup_for_write(kxprov_api::Profile::Prod, TransportKind::Sim)?;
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
            Some("digest".into()),
            OperationalMode::Production,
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
