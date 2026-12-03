//! Append-only write log (#130): every write an apply means to send, and what became of
//! it, in order.
//!
//! The journal is a crash-recovery record and is emptied once there is nothing left to
//! recover. This log is not: nothing here truncates, rotates or rewrites it. Each entry
//! is one JSON line, synced to disk before the call returns, in a regular file of the
//! daemon's own that is created with mode 0600, never reached through a symlink, and
//! refused when anyone but its owner may read it. Every entry names the apply it belongs
//! to by a random apply id, with the job, the profile and the line. An entry names
//! tables, records, words and backup ids, and never holds the bytes written or read
//! back. The one value derived from them is the plan's diff hash, a SHA-256 over the
//! plan that the journal and the plan store already hold.
//!
//! Every `apply_intent` gets exactly one `apply_outcome`. An apply that could not record
//! its own end is given one by [`WriteLog::open_applies`] and [`WriteLog::close`], at the
//! next start and before the next apply.

use crate::backup::BackupMeta;
use kxprov_api::{BackupLine, Profile};
use kxtd1232::frame::MAX_WRITE_PAYLOAD;
use kxtd1232::plan::ChunkWrite;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// The file name of the write log in a daemon's data directory.
pub const WRITE_LOG_FILE: &str = "write-log.jsonl";

/// The largest word count a write frame can carry: payload bytes are at most
/// [`MAX_WRITE_PAYLOAD`], two per word. The frame has no word-count field; the count is
/// implied by the one-byte length.
pub const MAX_WRITE_WORDS: u16 = {
    let words = MAX_WRITE_PAYLOAD / 2;
    assert!(MAX_WRITE_PAYLOAD % 2 == 0 && words <= u16::MAX as usize);
    words as u16
};

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WriteLogError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the write log may be read by others than its owner (mode {0:o})")]
    NotPrivate(u32),
    #[error("the write log is not a regular file")]
    NotRegular,
    #[error("the write log is owned by uid {0}, not by the daemon")]
    NotOwned(u32),
    #[error("a write of {0} bytes is not a whole number of words")]
    OddLength(usize),
    #[error("a write of 0 words cannot be framed")]
    Empty,
    #[error("a write of {0} bytes covers more words than a write frame holds")]
    TooLong(usize),
    #[error("no apply id could be drawn: {0}")]
    ApplyId(String),
}

/// The backup recorded as B0 for an apply: the one the backup gate accepted for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePoint {
    pub backup_id: String,
    /// The full 64-character sha256 of the backup image, so a later B1 can be compared
    /// to this B0 by the hash, not only by the 16-hex id they can share.
    pub sha256: String,
    /// The profile the backup was taken under.
    pub profile: Profile,
    /// The line its tables were read from.
    pub line: BackupLine,
}

impl RestorePoint {
    /// The restore point for `meta`, as it was saved under `profile` on `line`. An image
    /// can have been saved more than one way, so the caller says which save it means.
    /// For an apply that is the profile and the line the write gate accepted the backup
    /// for, not those of its latest save.
    pub fn of(meta: &BackupMeta, profile: Profile, line: BackupLine) -> Self {
        Self {
            backup_id: meta.id.clone(),
            sha256: meta.sha256.clone(),
            profile,
            line,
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

impl TryFrom<&ChunkWrite> for WriteTarget {
    type Error = WriteLogError;

    /// The target of `write`. A write that cannot be framed has no true target and is
    /// refused: an odd number of bytes, no words, or more than [`MAX_WRITE_WORDS`].
    fn try_from(write: &ChunkWrite) -> Result<Self, Self::Error> {
        let bytes = write.new.len();
        if bytes % 2 != 0 {
            return Err(WriteLogError::OddLength(bytes));
        }
        let words = bytes / 2;
        let Ok(words) = u16::try_from(words) else {
            return Err(WriteLogError::TooLong(bytes));
        };
        if (1..=MAX_WRITE_WORDS).contains(&words) {
            Ok(Self {
                table: write.table,
                record: write.record,
                word: write.word,
                words,
            })
        } else if words == 0 {
            Err(WriteLogError::Empty)
        } else {
            Err(WriteLogError::TooLong(bytes))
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
    /// Its intent and at least one write intent were found with no end, at a start or
    /// before a later apply. What the unit holds is not known.
    CutShort,
    /// Its intent was found with no end and no write intent, so no frame of it can have
    /// been sent.
    Unterminated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WriteEvent {
    /// An apply has passed its gates and is about to start. `b0` is the backup the
    /// gate accepted for it, `None` only off the prod profile when there was none.
    ApplyIntent {
        plan_id: String,
        diff_hash: String,
        b0: Option<RestorePoint>,
    },
    /// The write is about to be sent.
    WriteIntent { target: WriteTarget },
    /// The write was sent and read back as planned.
    WriteVerified { target: WriteTarget },
    /// How the apply ended, with the code it reported when it did not apply.
    ApplyOutcome { end: ApplyEnd, code: Option<String> },
}

/// Whose an entry is: the apply, its job, and the profile and line it ran on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyOwner {
    /// Random, drawn once per apply, so that no two applies share it across starts.
    pub apply_id: String,
    pub job_id: String,
    pub profile: Profile,
    pub line: BackupLine,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteLogEntry {
    pub at_ms: u64,
    #[serde(flatten)]
    pub owner: ApplyOwner,
    #[serde(flatten)]
    pub event: WriteEvent,
}

/// An apply found in the log with an intent and no end, and the end it is to be given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApply {
    pub owner: ApplyOwner,
    pub end: ApplyEnd,
}

impl OpenApply {
    /// Whether the daemon must be locked before this apply is closed: a write intent of
    /// it was logged, so a frame may have been sent.
    pub fn locks(&self) -> bool {
        self.end == ApplyEnd::CutShort
    }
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

    /// The log as a new apply of job `job_id` on `profile` and `line` writes to it,
    /// under an apply id drawn now.
    ///
    /// # Errors
    ///
    /// [`WriteLogError::ApplyId`] when no random id can be drawn.
    pub fn start_apply(
        &self,
        job_id: &str,
        profile: Profile,
        line: BackupLine,
    ) -> Result<JobWriteLog<'_>, WriteLogError> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|e| WriteLogError::ApplyId(e.to_string()))?;
        Ok(JobWriteLog {
            log: self,
            owner: ApplyOwner {
                apply_id: hex::encode(id),
                job_id: job_id.to_string(),
                profile,
                line,
            },
        })
    }

    /// The log as it closes an apply found open.
    fn closing(&self, open: &OpenApply) -> JobWriteLog<'_> {
        JobWriteLog {
            log: self,
            owner: open.owner.clone(),
        }
    }

    /// Every apply with an `apply_intent` and no `apply_outcome`, oldest first, each
    /// with the end it is to be given: [`ApplyEnd::CutShort`] when a write intent of it
    /// was logged, else [`ApplyEnd::Unterminated`]. An apply that has an end is never
    /// here, so closing these twice adds nothing.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::load`].
    pub fn open_applies(&self) -> Result<Vec<OpenApply>, WriteLogError> {
        let mut order: Vec<String> = Vec::new();
        let mut found: HashMap<String, (ApplyOwner, bool, bool)> = HashMap::new();
        for entry in self.load()? {
            let id = entry.owner.apply_id.clone();
            match entry.event {
                WriteEvent::ApplyIntent { .. } => {
                    if !found.contains_key(&id) {
                        order.push(id.clone());
                    }
                    found.insert(id, (entry.owner, false, false));
                }
                WriteEvent::WriteIntent { .. } => {
                    if let Some(open) = found.get_mut(&id) {
                        open.1 = true;
                    }
                }
                WriteEvent::WriteVerified { .. } => {}
                WriteEvent::ApplyOutcome { .. } => {
                    if let Some(open) = found.get_mut(&id) {
                        open.2 = true;
                    }
                }
            }
        }
        Ok(order
            .into_iter()
            .filter_map(|id| found.remove(&id))
            .filter(|(_, _, ended)| !ended)
            .map(|(owner, wrote, _)| OpenApply {
                owner,
                end: if wrote {
                    ApplyEnd::CutShort
                } else {
                    ApplyEnd::Unterminated
                },
            })
            .collect())
    }

    /// Gives `open` its end. The caller locks first when [`OpenApply::locks`].
    ///
    /// # Errors
    ///
    /// As [`WriteLog::append`].
    pub fn close(&self, open: &OpenApply) -> Result<(), WriteLogError> {
        self.closing(open).ended(open.end, None)
    }

    /// Appends `entry` and syncs it to disk. The file is opened without following a
    /// symlink and must be a regular file owned by the daemon, readable by nobody else.
    /// An empty file has its directory synced before its first entry is written. When
    /// the file does not end in a newline, as after an append cut short, a newline is
    /// written first, so the fragment stays a line of its own and nothing is rewritten.
    ///
    /// # Errors
    ///
    /// [`WriteLogError::NotRegular`], [`WriteLogError::NotOwned`] or
    /// [`WriteLogError::NotPrivate`]; nothing is appended then. Any failure to open,
    /// write or sync it.
    pub fn append(&self, entry: &WriteLogEntry) -> Result<(), WriteLogError> {
        let mut line = serde_json::to_string(entry)?;
        line.push('\n');
        if refused::is_refused(&self.path) {
            return Err(std::io::Error::other("a test refused this append").into());
        }
        let mut file = open_for_append(&self.path)?;
        let len = checked_length(&file)?;
        if len == 0 {
            sync_directory_of(&self.path)?;
        } else if !ends_in_newline(&file, len)? {
            tracing::warn!(
                offset = len,
                "write log: the last line was cut short and is kept as a line of its own"
            );
            line.insert(0, '\n');
        }
        file.write_all(line.as_bytes())?;
        sync_entry(&file, &self.path)?;
        Ok(())
    }

    /// Every entry so far, oldest first. A line cut short by a crash mid-append is
    /// skipped with a warning naming it, wherever it is; any other line that is not an
    /// entry is an error.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or a line is not an entry and was not cut short.
    pub fn load(&self) -> Result<Vec<WriteLogEntry>, WriteLogError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let data = std::fs::read_to_string(&self.path)?;
        let mut out = Vec::new();
        for (at, line) in data.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str(line) {
                Ok(entry) => out.push(entry),
                Err(e) if e.is_eof() => {
                    tracing::warn!(line = at + 1, "write log: skipping a line cut short");
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    }
}

/// The write log as one apply writes to it.
pub struct JobWriteLog<'a> {
    log: &'a WriteLog,
    owner: ApplyOwner,
}

impl JobWriteLog<'_> {
    /// The apply's id.
    pub fn apply_id(&self) -> &str {
        &self.owner.apply_id
    }

    /// Appends `event` for this apply, stamped now.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::append`].
    pub fn record(&self, event: WriteEvent) -> Result<(), WriteLogError> {
        self.log.append(&WriteLogEntry {
            at_ms: crate::time::now_ms(),
            owner: self.owner.clone(),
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
    opts.read(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(crate::atomic_write::PRIVATE_MODE)
            .custom_flags(nix::libc::O_NOFOLLOW);
    }
    opts.open(path)
}

/// The length of the opened log, once it is known to be a regular file of the daemon's
/// that nobody else may read.
#[cfg(unix)]
fn checked_length(file: &File) -> Result<u64, WriteLogError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(WriteLogError::NotRegular);
    }
    if meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(WriteLogError::NotOwned(meta.uid()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(WriteLogError::NotPrivate(mode));
    }
    Ok(meta.len())
}

#[cfg(not(unix))]
fn checked_length(file: &File) -> Result<u64, WriteLogError> {
    Ok(file.metadata()?.len())
}

#[cfg(unix)]
fn ends_in_newline(file: &File, len: u64) -> std::io::Result<bool> {
    use std::os::unix::fs::FileExt;
    let mut last = [0u8; 1];
    file.read_exact_at(&mut last, len - 1)?;
    Ok(last[0] == b'\n')
}

#[cfg(not(unix))]
fn ends_in_newline(_file: &File, _len: u64) -> std::io::Result<bool> {
    Ok(true)
}

/// Syncs the log file after an entry was written to it.
fn sync_entry(file: &File, path: &Path) -> std::io::Result<()> {
    file.sync_all()?;
    refused::synced(path);
    Ok(())
}

fn sync_directory_of(path: &Path) -> std::io::Result<()> {
    if refused::directory_sync_is_refused(path) {
        return Err(std::io::Error::other("a test refused this directory sync"));
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let synced = match File::open(dir).and_then(|d| d.sync_all()) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
        other => other,
    };
    if synced.is_ok() {
        refused::directory_synced(path);
    }
    synced
}

#[cfg(not(any(test, feature = "test-util")))]
mod refused {
    use std::path::Path;

    pub(super) fn is_refused(_path: &Path) -> bool {
        false
    }

    pub(super) fn synced(_path: &Path) {}

    pub(super) fn directory_sync_is_refused(_path: &Path) -> bool {
        false
    }

    pub(super) fn directory_synced(_path: &Path) {}
}

/// Lets a test make appends to one write log fail after a number of them succeeded, and
/// see how many times each log was synced after an entry.
#[cfg(any(test, feature = "test-util"))]
pub mod refused {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    static REFUSED: Mutex<Vec<(PathBuf, usize)>> = Mutex::new(Vec::new());
    static SYNCED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static DIRECTORY_SYNCED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static DIRECTORY_REFUSED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// While it lives, syncing the directory of the write log at its path fails.
    #[derive(Debug)]
    pub struct RefusedDirectorySyncs(PathBuf);

    impl Drop for RefusedDirectorySyncs {
        fn drop(&mut self) {
            let mut refused = DIRECTORY_REFUSED
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            refused.retain(|path| *path != self.0);
        }
    }

    /// Makes every sync of the directory of the write log at `path` fail until the
    /// value returned is dropped.
    #[must_use]
    pub fn refuse_directory_syncs(path: &Path) -> RefusedDirectorySyncs {
        DIRECTORY_REFUSED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(path.to_path_buf());
        RefusedDirectorySyncs(path.to_path_buf())
    }

    pub(super) fn directory_sync_is_refused(path: &Path) -> bool {
        DIRECTORY_REFUSED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|refused| refused == path)
    }

    pub(super) fn directory_synced(path: &Path) {
        let mut synced = DIRECTORY_SYNCED
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if synced.len() >= REMEMBERED {
            synced.remove(0);
        }
        synced.push(path.to_path_buf());
    }

    /// How many times the directory of the write log at `path` was synced.
    pub fn directory_syncs_of(path: &Path) -> usize {
        DIRECTORY_SYNCED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|synced| synced.as_path() == path)
            .count()
    }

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
    use super::{
        refused, ApplyEnd, OpenApply, WriteEvent, WriteLog, WriteLogError, WriteTarget,
        WRITE_LOG_FILE,
    };
    use kxprov_api::{BackupLine, Profile};
    use kxtd1232::plan::ChunkWrite;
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

    fn intent() -> WriteEvent {
        WriteEvent::ApplyIntent {
            plan_id: "plan".into(),
            diff_hash: "hash".into(),
            b0: None,
        }
    }

    #[test]
    fn every_entry_carries_its_apply_and_is_appended_in_order_to_a_private_file() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let job = log.start_apply("job-1", Profile::Prod, BackupLine::Serial)?;
        job.record(WriteEvent::WriteIntent { target: target() })?;
        job.record(WriteEvent::WriteVerified { target: target() })?;
        job.ended(ApplyEnd::Applied, None)?;

        assert_eq!(refused::syncs_of(log.path()), 3, "each entry is synced");
        let mode = std::fs::metadata(dir.path().join(WRITE_LOG_FILE))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let entries = WriteLog::new(dir.path()).load()?;
        for entry in &entries {
            assert_eq!(entry.owner.apply_id, job.apply_id());
            assert_eq!(entry.owner.job_id, "job-1");
            assert_eq!(entry.owner.profile, Profile::Prod);
            assert_eq!(entry.owner.line, BackupLine::Serial);
        }
        let events: Vec<WriteEvent> = entries.into_iter().map(|e| e.event).collect();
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
    fn two_applies_of_the_same_job_id_have_different_apply_ids() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let first = log.start_apply("j1", Profile::Prod, BackupLine::Serial)?;
        let second = log.start_apply("j1", Profile::Prod, BackupLine::Serial)?;
        assert_ne!(first.apply_id(), second.apply_id());
        assert_eq!(first.apply_id().len(), 32);
        Ok(())
    }

    #[test]
    fn a_log_others_may_read_is_refused_and_left_as_it_was() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(WRITE_LOG_FILE);
        let log = WriteLog::new(dir.path());
        let job = log.start_apply("job-1", Profile::Sim, BackupLine::Simulator)?;
        job.ended(ApplyEnd::NothingSent, Some("apply"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let before = std::fs::read(&path)?;

        let refused = job.ended(ApplyEnd::Applied, None);

        assert!(
            matches!(refused, Err(WriteLogError::NotPrivate(0o644))),
            "{refused:?}"
        );
        assert_eq!(std::fs::read(&path)?, before);
        Ok(())
    }

    #[test]
    fn a_log_reached_through_a_symlink_or_not_a_file_is_refused() -> TestResult {
        let dir = tempfile::tempdir()?;
        let elsewhere = dir.path().join("elsewhere.jsonl");
        std::fs::write(&elsewhere, b"")?;
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600))?;
        std::os::unix::fs::symlink(&elsewhere, dir.path().join(WRITE_LOG_FILE))?;
        let log = WriteLog::new(dir.path());
        let job = log.start_apply("job-1", Profile::Sim, BackupLine::Simulator)?;
        assert!(job.ended(ApplyEnd::Applied, None).is_err());
        assert_eq!(std::fs::read(&elsewhere)?, b"");

        let other = tempfile::tempdir()?;
        std::fs::create_dir(other.path().join(WRITE_LOG_FILE))?;
        let log = WriteLog::new(other.path());
        let job = log.start_apply("job-1", Profile::Sim, BackupLine::Simulator)?;
        assert!(job.ended(ApplyEnd::Applied, None).is_err());

        let fifo = tempfile::tempdir()?;
        nix::unistd::mkfifo(
            &fifo.path().join(WRITE_LOG_FILE),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )?;
        let log = WriteLog::new(fifo.path());
        let job = log.start_apply("job-1", Profile::Sim, BackupLine::Simulator)?;
        let refused = job.ended(ApplyEnd::Applied, None);
        assert!(
            matches!(refused, Err(WriteLogError::NotRegular)),
            "{refused:?}"
        );
        Ok(())
    }

    #[test]
    fn appends_after_a_torn_last_line_keep_the_fragment_and_the_log_stays_readable() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(WRITE_LOG_FILE);
        let log = WriteLog::new(dir.path());
        let job = log.start_apply("job-1", Profile::Sim, BackupLine::Simulator)?;
        job.record(intent())?;
        let whole = std::fs::read_to_string(&path)?;
        let fragment = &whole[..whole.len() / 2];
        let torn = format!("{whole}{fragment}");
        std::fs::write(&path, &torn)?;

        job.record(WriteEvent::WriteIntent { target: target() })?;
        job.ended(ApplyEnd::NothingSent, Some("apply"))?;

        let text = std::fs::read_to_string(&path)?;
        assert!(text.starts_with(&format!("{torn}\n")), "{text}");
        assert_eq!(log.load()?.len(), 3);
        Ok(())
    }

    #[test]
    fn a_line_cut_short_is_skipped_and_any_other_bad_line_is_an_error() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(WRITE_LOG_FILE);
        let log = WriteLog::new(dir.path());
        log.start_apply("job-1", Profile::Sim, BackupLine::Simulator)?
            .ended(ApplyEnd::Applied, None)?;
        let whole = std::fs::read_to_string(&path)?;

        std::fs::write(&path, format!("{whole}{{\"at_ms\":1,\"job"))?;
        assert_eq!(log.load()?.len(), 1);

        std::fs::write(&path, format!("not json\n{whole}"))?;
        assert!(log.load().is_err());

        std::fs::write(&path, format!("{{\"at_ms\":1}}\n{whole}"))?;
        assert!(log.load().is_err(), "a whole line that is not an entry");
        Ok(())
    }

    #[test]
    fn the_directory_is_synced_before_the_first_entry_until_that_succeeds() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let job = log.start_apply("job-1", Profile::Sim, BackupLine::Simulator)?;

        let refused_syncs = refused::refuse_directory_syncs(log.path());
        assert!(job.record(intent()).is_err());
        drop(refused_syncs);
        assert!(
            log.load()?.is_empty(),
            "no entry before the directory is synced"
        );

        job.record(intent())?;
        job.ended(ApplyEnd::Applied, None)?;
        assert_eq!(refused::directory_syncs_of(log.path()), 1);
        assert_eq!(log.load()?.len(), 2);
        Ok(())
    }

    #[test]
    fn appends_refused_by_a_test_fail_after_the_ones_let_through() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let refused = refused::refuse_appends_after(log.path(), 1);
        let first = log.start_apply("job-1", Profile::Sim, BackupLine::Simulator)?;
        first.ended(ApplyEnd::Applied, None)?;
        let second = log.start_apply("job-2", Profile::Sim, BackupLine::Simulator)?;
        assert!(second.ended(ApplyEnd::Applied, None).is_err());
        drop(refused);
        let third = log.start_apply("job-3", Profile::Sim, BackupLine::Simulator)?;
        third.ended(ApplyEnd::Applied, None)?;
        let jobs: Vec<String> = log.load()?.into_iter().map(|e| e.owner.job_id).collect();
        assert_eq!(jobs, ["job-1", "job-3"]);
        Ok(())
    }

    #[test]
    fn an_intent_with_no_end_is_closed_once_by_what_it_logged() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let ended = log.start_apply("j1", Profile::Prod, BackupLine::Serial)?;
        ended.record(intent())?;
        ended.ended(ApplyEnd::Applied, None)?;
        let no_write = log.start_apply("j1", Profile::Prod, BackupLine::Serial)?;
        no_write.record(intent())?;
        let wrote = log.start_apply("j2", Profile::Test, BackupLine::Serial)?;
        wrote.record(intent())?;
        wrote.record(WriteEvent::WriteIntent { target: target() })?;

        let open = log.open_applies()?;
        let ends: Vec<(&str, ApplyEnd, bool)> = open
            .iter()
            .map(|o| (o.owner.apply_id.as_str(), o.end, o.locks()))
            .collect();
        assert_eq!(
            ends,
            [
                (no_write.apply_id(), ApplyEnd::Unterminated, false),
                (wrote.apply_id(), ApplyEnd::CutShort, true),
            ]
        );
        for o in &open {
            log.close(o)?;
        }
        assert_eq!(log.open_applies()?, Vec::<OpenApply>::new());
        let closed = log.load()?.pop().ok_or("empty")?;
        assert_eq!(closed.owner.profile, Profile::Test);
        assert_eq!(closed.owner.job_id, "j2");
        Ok(())
    }

    fn a_write_of_words(words: usize) -> ChunkWrite {
        let len = words * 2;
        ChunkWrite {
            table: 0x25,
            record: 1,
            word: 0,
            base: vec![0; len],
            new: vec![0; len],
        }
    }

    #[test]
    fn a_write_target_is_one_to_max_write_words() {
        let max = usize::from(super::MAX_WRITE_WORDS);
        assert_eq!(max, kxtd1232::frame::MAX_WRITE_PAYLOAD / 2);
        assert!(matches!(
            WriteTarget::try_from(&a_write_of_words(0)),
            Err(WriteLogError::Empty)
        ));
        assert!(matches!(
            WriteTarget::try_from(&a_write_of_words(1)),
            Ok(WriteTarget { words: 1, .. })
        ));
        assert!(matches!(
            WriteTarget::try_from(&a_write_of_words(max)),
            Ok(WriteTarget { words, .. }) if usize::from(words) == max
        ));
        assert!(matches!(
            WriteTarget::try_from(&a_write_of_words(max + 1)),
            Err(WriteLogError::TooLong(n)) if n == (max + 1) * 2
        ));
        assert!(matches!(
            WriteTarget::try_from(&ChunkWrite {
                table: 0x25,
                record: 1,
                word: 0,
                base: vec![0; 3],
                new: vec![0; 3],
            }),
            Err(WriteLogError::OddLength(3))
        ));
        let still_too_long_for_u16 = 2 * (usize::from(u16::MAX) + 1);
        assert!(matches!(
            WriteTarget::try_from(&ChunkWrite {
                table: 0x25,
                record: 1,
                word: 0,
                base: vec![0; still_too_long_for_u16],
                new: vec![0; still_too_long_for_u16],
            }),
            Err(WriteLogError::TooLong(n)) if n == still_too_long_for_u16
        ));
    }
}
