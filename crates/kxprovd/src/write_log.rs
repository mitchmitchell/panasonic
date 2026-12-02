//! Append-only write log (#130): every write an apply means to send, and what became of
//! it, in order.
//!
//! The journal is a crash-recovery record and is emptied once there is nothing left to
//! recover. This log is not: nothing here truncates, rotates or rewrites it. Each entry
//! is one JSON line, synced to disk before the call returns, in a file that is created
//! with mode 0600 and refused when anyone but its owner may read it. An entry names
//! tables, records, words and hashes, and never holds the bytes written or read back.

use crate::backup::BackupMeta;
use kxprov_api::{BackupLine, Profile};
use kxtd1232::plan::ChunkWrite;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// The file name of the write log in a daemon's data directory.
pub const WRITE_LOG_FILE: &str = "write-log.jsonl";

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WriteLogError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the write log may be read by others than its owner (mode {0:o})")]
    NotPrivate(u32),
}

/// The backup recorded as B0 for an apply: the one the backup gate accepted for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePoint {
    pub backup_id: String,
    /// The profile the backup was taken under.
    pub profile: Profile,
    /// The line its tables were read from.
    pub line: BackupLine,
}

impl RestorePoint {
    /// The restore point for `meta`, taken under `profile`.
    pub fn of(meta: &BackupMeta, profile: Profile) -> Self {
        Self {
            backup_id: meta.id.clone(),
            profile,
            line: meta.taken_on(),
        }
    }
}

/// Where one write lands: its table, record and first word, and how many words it
/// covers. The words themselves are not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteTarget {
    pub table: u8,
    pub record: u16,
    pub word: u16,
    pub words: u16,
}

impl From<&ChunkWrite> for WriteTarget {
    fn from(write: &ChunkWrite) -> Self {
        Self {
            table: write.table,
            record: write.record,
            word: write.word,
            words: u16::try_from(write.new.len() / 2).unwrap_or(u16::MAX),
        }
    }
}

/// How an apply ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyEnd {
    /// Every write was sent and read back as planned.
    Applied,
    /// It stopped before its first write frame. The unit is as it was.
    NothingSent,
    /// It stopped at a write frame or after one. What the unit holds is not known.
    MayHaveSent,
    /// The daemon stopped while the apply was open, and found it so at the next start.
    CutShort,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WriteEvent {
    /// An apply has passed its gates and is about to start. `b0` is the backup the
    /// gate accepted for it, `None` only off the prod profile when there was none.
    ApplyIntent {
        plan_id: String,
        diff_hash: String,
        profile: Profile,
        line: BackupLine,
        b0: Option<RestorePoint>,
    },
    /// The write is about to be sent.
    WriteIntent { target: WriteTarget },
    /// The write was sent and read back as planned.
    WriteVerified { target: WriteTarget },
    /// How the apply ended, with the code it reported when it did not apply.
    ApplyOutcome { end: ApplyEnd, code: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteLogEntry {
    pub at_ms: u64,
    pub job_id: String,
    #[serde(flatten)]
    pub event: WriteEvent,
}

pub struct WriteLog {
    path: PathBuf,
}

impl WriteLog {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join(WRITE_LOG_FILE),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The entries of job `job_id`, appended as they happen.
    pub fn for_job<'a>(&'a self, job_id: &'a str) -> JobWriteLog<'a> {
        JobWriteLog { log: self, job_id }
    }

    /// Appends `entry` and syncs it to disk. A log file this call creates is created
    /// with mode 0600 and its directory is synced too.
    ///
    /// # Errors
    ///
    /// [`WriteLogError::NotPrivate`] when the file may be read by anyone but its owner;
    /// nothing is appended then. Any failure to open, write or sync it.
    pub fn append(&self, entry: &WriteLogEntry) -> Result<(), WriteLogError> {
        let mut line = serde_json::to_string(entry)?;
        line.push('\n');
        if refused::is_refused(&self.path) {
            return Err(std::io::Error::other("a test refused this append").into());
        }
        let existed = self.path.exists();
        let mut file = open_for_append(&self.path)?;
        let mode = mode_of(&file)?;
        if mode & 0o077 != 0 {
            return Err(WriteLogError::NotPrivate(mode));
        }
        file.write_all(line.as_bytes())?;
        sync_entry(&file, &self.path)?;
        if !existed {
            sync_directory_of(&self.path)?;
        }
        Ok(())
    }

    /// Every entry so far, oldest first. A final line cut short by a crash is skipped.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or a line before the last is not an entry.
    pub fn load(&self) -> Result<Vec<WriteLogEntry>, WriteLogError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let data = std::fs::read_to_string(&self.path)?;
        let lines: Vec<&str> = data.lines().filter(|l| !l.trim().is_empty()).collect();
        let mut out = Vec::with_capacity(lines.len());
        for (at, line) in lines.iter().enumerate() {
            match serde_json::from_str(line) {
                Ok(entry) => out.push(entry),
                Err(_) if at + 1 == lines.len() && !data.ends_with('\n') => {
                    tracing::warn!("write log: ignoring a final line cut short");
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    }
}

/// The write log as one job writes to it.
#[derive(Clone, Copy)]
pub struct JobWriteLog<'a> {
    log: &'a WriteLog,
    job_id: &'a str,
}

impl JobWriteLog<'_> {
    /// Appends `event` for this job, stamped now.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::append`].
    pub fn record(&self, event: WriteEvent) -> Result<(), WriteLogError> {
        self.log.append(&WriteLogEntry {
            at_ms: crate::time::now_ms(),
            job_id: self.job_id.to_string(),
            event,
        })
    }

    /// Records how the apply ended.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::append`].
    pub fn ended(&self, end: ApplyEnd, code: Option<&str>) -> Result<(), WriteLogError> {
        self.record(WriteEvent::ApplyOutcome {
            end,
            code: code.map(str::to_string),
        })
    }
}

fn open_for_append(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(crate::atomic_write::PRIVATE_MODE);
    }
    opts.open(path)
}

#[cfg(unix)]
fn mode_of(file: &File) -> std::io::Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(file.metadata()?.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_of(_file: &File) -> std::io::Result<u32> {
    Ok(crate::atomic_write::PRIVATE_MODE)
}

/// Syncs the log file after an entry was written to it.
fn sync_entry(file: &File, path: &Path) -> std::io::Result<()> {
    file.sync_all()?;
    refused::synced(path);
    Ok(())
}

fn sync_directory_of(path: &Path) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    match File::open(dir).and_then(|d| d.sync_all()) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
        other => other,
    }
}

#[cfg(not(any(test, feature = "test-util")))]
mod refused {
    use std::path::Path;

    pub(super) fn is_refused(_path: &Path) -> bool {
        false
    }

    pub(super) fn synced(_path: &Path) {}
}

/// Lets a test make appends to one write log fail after a number of them succeeded, and
/// see how many times each log was synced after an entry.
#[cfg(any(test, feature = "test-util"))]
pub mod refused {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    static REFUSED: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());
    static SYNCED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// How many syncs are remembered. Older ones are dropped, so a long test run does
    /// not grow this without limit.
    const REMEMBERED: usize = 4096;

    pub(super) fn synced(path: &Path) {
        let mut synced = SYNCED.lock().unwrap_or_else(PoisonError::into_inner);
        if synced.len() >= REMEMBERED {
            synced.remove(0);
        }
        synced.push(path.to_path_buf());
    }

    /// How many entries of the write log at `path` were synced to disk.
    pub fn syncs_of(path: &Path) -> usize {
        SYNCED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|synced| synced.as_path() == path)
            .count()
    }

    /// While it lives, appends to the write log at its path fail once the given number
    /// of them has gone through.
    #[derive(Debug)]
    pub struct RefusedAppends(PathBuf);

    impl Drop for RefusedAppends {
        fn drop(&mut self) {
            let mut refused = REFUSED.lock().unwrap_or_else(PoisonError::into_inner);
            refused.retain(|(path, _)| *path != self.0);
        }
    }

    /// Lets `allowed` more appends to the write log at `path` through, and refuses the
    /// rest until the value returned is dropped.
    #[must_use]
    pub fn refuse_appends_after(path: &Path, allowed: usize) -> RefusedAppends {
        REFUSED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((path.to_path_buf(), allowed));
        RefusedAppends(path.to_path_buf())
    }

    pub(super) fn is_refused(path: &Path) -> bool {
        let mut refused = REFUSED.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((_, left)) = refused.iter_mut().find(|(p, _)| p == path) else {
            return false;
        };
        if *left == 0 {
            return true;
        }
        *left -= 1;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{ApplyEnd, WriteEvent, WriteLog, WriteLogError, WriteTarget, WRITE_LOG_FILE};
    use std::os::unix::fs::PermissionsExt;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn target() -> WriteTarget {
        WriteTarget {
            table: 0x25,
            record: 7,
            word: 0,
            words: 4,
        }
    }

    #[test]
    fn entries_are_appended_in_order_and_the_file_is_private_from_the_start() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let job = log.for_job("job-1");
        job.record(WriteEvent::WriteIntent { target: target() })?;
        job.record(WriteEvent::WriteVerified { target: target() })?;
        job.ended(ApplyEnd::Applied, None)?;

        assert_eq!(
            super::refused::syncs_of(log.path()),
            3,
            "each entry is synced"
        );
        let mode = std::fs::metadata(dir.path().join(WRITE_LOG_FILE))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let events: Vec<WriteEvent> = WriteLog::new(dir.path())
            .load()?
            .into_iter()
            .map(|entry| {
                assert_eq!(entry.job_id, "job-1");
                entry.event
            })
            .collect();
        assert_eq!(
            events,
            [
                WriteEvent::WriteIntent { target: target() },
                WriteEvent::WriteVerified { target: target() },
                WriteEvent::ApplyOutcome {
                    end: ApplyEnd::Applied,
                    code: None
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn a_log_others_may_read_is_refused_and_left_as_it_was() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(WRITE_LOG_FILE);
        let log = WriteLog::new(dir.path());
        log.for_job("job-1")
            .ended(ApplyEnd::NothingSent, Some("apply"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let before = std::fs::read(&path)?;

        let refused = log.for_job("job-2").ended(ApplyEnd::Applied, None);

        assert!(
            matches!(refused, Err(WriteLogError::NotPrivate(0o644))),
            "{refused:?}"
        );
        assert_eq!(std::fs::read(&path)?, before);
        Ok(())
    }

    #[test]
    fn a_final_line_cut_short_is_skipped_and_any_other_bad_line_is_an_error() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(WRITE_LOG_FILE);
        let log = WriteLog::new(dir.path());
        log.for_job("job-1").ended(ApplyEnd::Applied, None)?;
        let whole = std::fs::read_to_string(&path)?;

        std::fs::write(&path, format!("{whole}{{\"at_ms\":1,\"job"))?;
        assert_eq!(log.load()?.len(), 1);

        std::fs::write(&path, format!("not json\n{whole}"))?;
        assert!(log.load().is_err());
        Ok(())
    }

    #[test]
    fn appends_refused_by_a_test_fail_after_the_ones_let_through() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let refused = super::refused::refuse_appends_after(log.path(), 1);
        log.for_job("job-1").ended(ApplyEnd::Applied, None)?;
        assert!(log.for_job("job-2").ended(ApplyEnd::Applied, None).is_err());
        drop(refused);
        log.for_job("job-3").ended(ApplyEnd::Applied, None)?;
        let jobs: Vec<String> = log.load()?.into_iter().map(|e| e.job_id).collect();
        assert_eq!(jobs, ["job-1", "job-3"]);
        Ok(())
    }
}
