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
    #[error("read gave up after {attempts} attempts; the last one ended with {last}")]
    RetriesExhausted { attempts: usize, last: &'static str },
}

/// Whether a backup carries the unit's `.DBH` header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupHeader {
    /// A `.dbh` file with the header. Older metadata, which has no such field, is this.
    #[default]
    Present,
    /// A `.wire` file of raw tables. No write may take a header from it.
    None,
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

/// Builds the backup image for a full read. With a header tail it is a `.dbh`; without
/// one it is a headerless wire image, and no header is made up for it.
pub fn image_from_wire(
    wire: &HashMap<u8, Vec<u8>>,
    header_tail: Option<&[u8; HEADER_TAIL_LEN]>,
) -> Result<BackupImage, BackupError> {
    let tables = table_manifest(wire)?;
    let (bytes, header) = match header_tail {
        Some(tail) => (dbh::assemble_with_tail(wire, tail)?, BackupHeader::Present),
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

fn failed_in_sign_on(failure: &ReadFailure) -> bool {
    failure
        .attempts
        .last()
        .is_some_and(|attempt| attempt.table.is_none())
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

    fn latest_with_header(&self) -> Result<BackupMeta, BackupError> {
        let list = self.list()?;
        let none_at_all = list.is_empty();
        list.into_iter()
            .find(|meta| meta.header == BackupHeader::Present)
            .ok_or(if none_at_all {
                BackupError::NoBackupForWrite
            } else {
                BackupError::HeaderlessOnly
            })
    }

    /// Header bytes 0x1E–0xFF from the latest backup that has a header. A headerless
    /// backup is never a source, however recent it is.
    pub fn header_tail_from_backup(&self) -> Result<[u8; HEADER_TAIL_LEN], BackupError> {
        let latest = self.latest_with_header()?;
        let data = std::fs::read(&latest.path)?;
        Ok(dbh::copy_header_tail_from_dbh(&data)?)
    }

    /// Header tail for a write: from a backup that has a header, or from the simulator's
    /// upload image. On the serial transport nothing else may supply it.
    pub fn pre_write_header_tail(
        &self,
        transport: &AnyTransport,
    ) -> Result<[u8; HEADER_TAIL_LEN], BackupError> {
        match (self.header_tail_from_backup(), transport) {
            (Ok(tail), _) => Ok(tail),
            #[cfg(feature = "inprocess-sim")]
            (Err(_), AnyTransport::Sim(sim)) => Ok(sim.dbh_upload_header_tail()),
            (Err(e), AnyTransport::Serial(_)) => Err(e),
        }
    }

    /// Header tail for taking a backup. `None` means the backup will be headerless: the
    /// serial transport with no backup that has a header.
    pub fn backup_header_tail(
        &self,
        transport: &AnyTransport,
    ) -> Result<Option<[u8; HEADER_TAIL_LEN]>, BackupError> {
        match self.pre_write_header_tail(transport) {
            Ok(tail) => Ok(Some(tail)),
            Err(BackupError::NoBackupForWrite | BackupError::HeaderlessOnly) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Pre-write backup gate. A write never proceeds when the only backups are
    /// headerless. On the prod profile it also needs a backup to exist (v2.9).
    pub fn require_backup_for_write(&self, profile: Profile) -> Result<(), BackupError> {
        match self.latest_with_header() {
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

    /// Reads every table, with whole-attempt retries on transient failures.
    pub fn read_full_backup(
        client: &mut Client<AnyTransport>,
        password: &str,
    ) -> Result<HashMap<u8, Vec<u8>>, BackupError> {
        Self::read_full_backup_with(client, password, &mut backoff::wait)
    }

    /// As [`Self::read_full_backup`], waiting between attempts with `sleep` (milliseconds).
    pub fn read_full_backup_with(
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
                Err(match failure.disposition() {
                    Disposition::Transient => BackupError::RetriesExhausted {
                        attempts: failure.attempts.len(),
                        last: failure.error.kind(),
                    },
                    Disposition::Definitive => BackupError::Protocol(failure.error),
                })
            }
        }
    }

    fn verify(image: &BackupImage) -> Result<(), BackupError> {
        match image.header {
            BackupHeader::Present => Ok(parse_size(&image.bytes)?),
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

    pub fn save_verified(
        &self,
        image: &BackupImage,
        goliath: &GoliathQueue,
        caller_id_digest: Option<String>,
        operational_mode: OperationalMode,
    ) -> Result<BackupMeta, BackupError> {
        Self::verify(image)?;
        let hash = hex::encode(Sha256::digest(&image.bytes));
        let id = hash[..16].to_string();
        let extension = match image.header {
            BackupHeader::Present => DBH_EXTENSION,
            BackupHeader::None => WIRE_EXTENSION,
        };
        let path = self.dir.join(format!("{id}.{extension}"));
        crate::atomic_write::write(&path, &image.bytes)?;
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
        let meta_path = self.dir.join(format!("{id}.meta"));
        let saved = serde_json::to_vec_pretty(&meta)
            .map_err(BackupError::from)
            .and_then(|json| Ok(crate::atomic_write::write(&meta_path, &json)?));
        if let Err(e) = saved {
            crate::atomic_write::remove_if_present(&path);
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
            crate::atomic_write::remove_if_present(&old.path);
            crate::atomic_write::remove_if_present(&self.dir.join(format!("{}.meta", old.id)));
        }
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

mod backoff {
    #[cfg(any(test, feature = "test-util"))]
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(any(test, feature = "test-util"))]
    static SKIPPED: AtomicBool = AtomicBool::new(false);

    /// Makes the wait between read attempts return at once, for tests on the simulator.
    #[cfg(any(test, feature = "test-util"))]
    pub fn skip_in_tests() {
        SKIPPED.store(true, Ordering::SeqCst);
    }

    #[cfg(any(test, feature = "test-util"))]
    fn skipped() -> bool {
        SKIPPED.load(Ordering::SeqCst)
    }

    #[cfg(not(any(test, feature = "test-util")))]
    fn skipped() -> bool {
        false
    }

    pub(super) fn wait(ms: u64) {
        if !skipped() {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
pub use backoff::skip_in_tests as skip_read_backoff_in_tests;

pub fn goliath_status(meta: &BackupMeta, goliath: &GoliathQueue) -> GoliathCopyStatus {
    goliath.status(&meta.id)
}
