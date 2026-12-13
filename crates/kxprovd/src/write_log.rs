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
//! Writing data back (#157) has its own typed entries, never a `write_*` entry with a
//! marker: `restore_intent` and `restore_verified` for a restore from a verified backup,
//! `rollback_intent` and `rollback_verified` for an apply that puts its own frames back
//! from the plan's base bytes, and `b1_digest` for the comparison of a backup taken
//! afterwards with B0. Every match on [`WriteEvent`] names every kind.
//!
//! Every `apply_intent` gets exactly one `apply_outcome`. An apply that could not record
//! its own end is given one by [`WriteLog::open_applies`] and [`WriteLog::close`], at the
//! next start and before the next apply.

use crate::backup::{BackupDigests, BackupMeta};
use crate::principal::RecordedPrincipal;
use kxprov_api::{BackupLine, Profile};
use kxtd1232::frame::MAX_WRITE_PAYLOAD;
use kxtd1232::plan::ChunkWrite;
use serde::{Deserialize, Serialize};
use std::collections::hash_map::Entry;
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
    #[error("a line of the write log is longer than {limit} bytes")]
    LineTooLong { limit: usize },
}

impl From<crate::tail_read::BackwardsError> for WriteLogError {
    fn from(error: crate::tail_read::BackwardsError) -> Self {
        match error {
            crate::tail_read::BackwardsError::Io(io) => Self::Io(io),
            crate::tail_read::BackwardsError::LineTooLong { limit } => Self::LineTooLong { limit },
        }
    }
}

/// The backup recorded as B0 for an apply: the one the backup gate accepted for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePoint {
    pub backup_id: String,
    /// The full 64-character sha256 of the backup's file as it was when this was
    /// recorded.
    pub sha256: String,
    /// The full digest of the backup's tables, where the backup records one. A later
    /// B1, or the backup a restore names, is compared with this B0 by it and not only
    /// by the 16-hex id they can share. It is the digest that stays the same when the
    /// same tables are stored again as another kind of file. Absent in a record written
    /// before it was kept; `sha256` is then all there is to compare by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tables_sha256: Option<String>,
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
            tables_sha256: meta.tables_sha256.clone(),
            profile,
            line,
        }
    }

    /// The digests this B0 is compared by.
    pub fn digests(&self) -> BackupDigests<'_> {
        BackupDigests {
            sha256: &self.sha256,
            tables_sha256: self.tables_sha256.as_deref(),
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

/// How an apply ended. The type is the API's, so that what the write log records of an
/// end and what a caller is told of it are one thing.
pub use kxprov_api::ApplyEnd;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WriteEvent {
    /// An apply has passed its gates and is about to start. `b0` is the backup the
    /// gate accepted for it, `None` only off the prod profile when there was none.
    ///
    /// `by` is who the apply is by. It is absent in an intent logged before it was
    /// recorded, and such an intent reads as before. An intent logged before #224 may
    /// also hold `approved_by`, which is read and ignored.
    ApplyIntent {
        plan_id: String,
        diff_hash: String,
        b0: Option<RestorePoint>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<RecordedPrincipal>,
    },
    /// The write is about to be sent.
    WriteIntent { target: WriteTarget },
    /// The write was sent and read back as planned.
    WriteVerified { target: WriteTarget },
    /// How the apply ended, with the code it reported when it did not apply.
    ApplyOutcome { end: ApplyEnd, code: Option<String> },
    /// The frame's bytes from backup B0 are about to be written back to the unit by a
    /// restore job.
    RestoreIntent { target: WriteTarget, b0_id: String },
    /// The frame was written back by a restore job and read back as B0 holds it.
    RestoreVerified { target: WriteTarget, b0_id: String },
    /// The frame's base bytes from the plan are about to be written back, because the
    /// apply that wrote it failed. `b0_id` is the backup recorded as B0 for that apply.
    RollbackIntent {
        target: WriteTarget,
        b0_id: Option<String>,
    },
    /// The frame was written back from the plan's base bytes and read back as they are.
    RollbackVerified {
        target: WriteTarget,
        b0_id: Option<String>,
    },
    /// A backup B1 taken after a restore, compared with B0 ([`compare_with_b0`]). Only
    /// the two ids, the digests of each and whether the two are the same tables are
    /// here. The digest of the tables is absent for a backup that records none.
    B1Digest {
        b0_id: String,
        b1_id: String,
        b0_sha256: String,
        b1_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        b0_tables_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        b1_tables_sha256: Option<String>,
        equal: bool,
    },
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

/// An apply or a restore found in the log with an intent and no end, and the end it is
/// to be given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApply {
    pub owner: ApplyOwner,
    pub end: ApplyEnd,
    /// Which of the two it is.
    pub what: Opened,
}

/// What was left open in the write log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// An apply of a plan, with what its intent says of it. The apply audit is told the
    /// end of each one the daemon closes.
    Apply {
        plan_id: String,
        diff_hash: String,
        by: Option<RecordedPrincipal>,
        /// The id of the backup its intent recorded as B0, if it recorded one.
        b0: Option<String>,
    },
    /// A restore. It is no apply of a plan, and the apply audit holds nothing of it.
    Restore,
}

impl OpenApply {
    /// Whether the daemon must be locked before this apply is closed: a write intent of
    /// it was logged, so a frame may have been sent.
    pub fn locks(&self) -> bool {
        self.end == ApplyEnd::CutShort
    }
}

/// An apply as the log holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedApply {
    pub owner: ApplyOwner,
    /// The plan it applies, as its intent names it.
    pub plan_id: String,
    /// When its intent was logged.
    pub at_ms: u64,
    /// The backup recorded as B0 for it, if it had one.
    pub b0: Option<RestorePoint>,
    /// Every frame it logged a write intent for, once each, in the order first logged.
    pub frames: Vec<WriteTarget>,
    /// Its end, if it has one.
    pub end: Option<ApplyEnd>,
    /// The code logged with its end, for one that did not simply apply.
    pub code: Option<String>,
}

/// Where the applies of the write log stood when a plan was made: the newest apply the
/// log held then. No apply of that plan, and no entry of the apply audit written for it,
/// can stand before this in the log, so a reader that wants the plan's applies reads
/// the log back to here and no further.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteLogFloor {
    /// The id of the newest apply in the log when the plan was made. `None` where the
    /// log held no apply then: every apply in it is newer than the plan.
    #[serde(default)]
    pub newest_apply_id: Option<String>,
}

/// The applies of the write log from a floor on, as one reading found them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliesRead {
    /// The applies, oldest first, from the floor's apply (included) to the end the
    /// reading took. Where the floor was not found, every apply before that end.
    pub applies: Vec<LoggedApply>,
    /// Whether the reading stopped at the floor. `false` where the log was read to its
    /// start: there was no floor, the floor's apply was not in the log (the log was
    /// moved aside since the plan was made), or the floor is the start of the log.
    pub stopped_at_the_floor: bool,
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

    /// Every apply with an `apply_intent` and no `apply_outcome`, oldest first, and every
    /// restore job that logged a `restore_intent` and no `apply_outcome`, each with the
    /// end it is to be given: [`ApplyEnd::CutShort`] when a write intent of it
    /// was logged, else [`ApplyEnd::Unterminated`]. An apply that has an end is never
    /// here, so closing these twice adds nothing.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::load`].
    pub fn open_applies(&self) -> Result<Vec<OpenApply>, WriteLogError> {
        let mut order: Vec<String> = Vec::new();
        let mut found: HashMap<String, (ApplyOwner, Opened, bool, bool)> = HashMap::new();
        for entry in self.load()? {
            let id = entry.owner.apply_id.clone();
            match entry.event {
                WriteEvent::ApplyIntent {
                    plan_id,
                    diff_hash,
                    by,
                    b0,
                    ..
                } => {
                    if !found.contains_key(&id) {
                        order.push(id.clone());
                    }
                    let an_apply = Opened::Apply {
                        plan_id,
                        diff_hash,
                        by,
                        b0: b0.map(|b0| b0.backup_id),
                    };
                    found.insert(id, (entry.owner, an_apply, false, false));
                }
                WriteEvent::WriteIntent { .. } => {
                    if let Some(open) = found.get_mut(&id) {
                        open.2 = true;
                    }
                }
                WriteEvent::RestoreIntent { .. } => {
                    if let Entry::Vacant(slot) = found.entry(id.clone()) {
                        order.push(id);
                        slot.insert((entry.owner, Opened::Restore, true, false));
                    }
                }
                WriteEvent::WriteVerified { .. }
                | WriteEvent::RestoreVerified { .. }
                | WriteEvent::RollbackIntent { .. }
                | WriteEvent::RollbackVerified { .. }
                | WriteEvent::B1Digest { .. } => {}
                WriteEvent::ApplyOutcome { .. } => {
                    if let Some(open) = found.get_mut(&id) {
                        open.3 = true;
                    }
                }
            }
        }
        Ok(order
            .into_iter()
            .filter_map(|id| found.remove(&id))
            .filter(|(_, _, _, ended)| !ended)
            .map(|(owner, what, wrote, _)| OpenApply {
                owner,
                end: if wrote {
                    ApplyEnd::CutShort
                } else {
                    ApplyEnd::Unterminated
                },
                what,
            })
            .collect())
    }

    /// The id of the newest apply in the log: the one whose intent was logged last. A
    /// restore is no apply and is passed over. `None` for a log that holds no apply.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::load`].
    pub fn last_apply_id(&self) -> Result<Option<String>, WriteLogError> {
        Ok(self
            .logged_applies()?
            .pop()
            .map(|apply| apply.owner.apply_id))
    }

    /// Every apply in the log, oldest first, with the B0 it recorded, the frames it
    /// logged a write intent for and its end, if it has one. An apply with more than
    /// one end has the last.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::load`].
    pub fn logged_applies(&self) -> Result<Vec<LoggedApply>, WriteLogError> {
        Ok(applies_of(self.load()?))
    }

    /// The log as it is now: opened, with where it ends, for a reading that is to see it
    /// as it is at this moment and not what is appended, or put in its place, while the
    /// reading goes on. A log that is not there is taken as an empty one.
    ///
    /// # Errors
    ///
    /// [`WriteLogError::NotRegular`] where the path is a link or not a regular file;
    /// [`WriteLogError::Io`] where it cannot be read.
    pub fn snapshot(&self) -> Result<crate::tail_read::Snapshot, WriteLogError> {
        crate::tail_read::Snapshot::take(&self.path).map_err(not_read)
    }

    /// Where the applies of the log stand now: the newest apply it holds. Read from the
    /// end of the log back to the newest apply intent, and no further.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::applies_from`].
    pub fn floor_now(&self) -> Result<WriteLogFloor, WriteLogError> {
        let mut lines = self.snapshot()?.lines_backwards(crate::tail_read::BLOCK);
        while let Some(line) = lines.previous()? {
            if let Some(entry) = entry_of_line(&line)? {
                if let WriteEvent::ApplyIntent { .. } = entry.event {
                    return Ok(WriteLogFloor {
                        newest_apply_id: Some(entry.owner.apply_id),
                    });
                }
            }
        }
        Ok(WriteLogFloor {
            newest_apply_id: None,
        })
    }

    /// The applies of the log as `snapshot` took it, from `floor` on, read from its end
    /// backwards in blocks of `block` bytes. With no floor, or one whose apply the log does not
    /// hold, the log is read back to its start. Each line is taken as
    /// [`WriteLog::load`] takes it, and an apply is told as [`WriteLog::logged_applies`]
    /// tells it, from the entries read.
    ///
    /// # Errors
    ///
    /// [`WriteLogError::Io`] where a read fails or a line read is not text;
    /// [`WriteLogError::LineTooLong`] where a stretch longer than any entry has no
    /// newline; [`WriteLogError::Json`] where a whole line read is not an entry.
    pub fn applies_from(
        floor: Option<&WriteLogFloor>,
        snapshot: crate::tail_read::Snapshot,
        block: usize,
    ) -> Result<AppliesRead, WriteLogError> {
        let stop_at = floor.and_then(|floor| floor.newest_apply_id.as_deref());
        let mut lines = snapshot.lines_backwards(block);
        let mut newest_first = Vec::new();
        let mut stopped_at_the_floor = false;
        while let Some(line) = lines.previous()? {
            let Some(entry) = entry_of_line(&line)? else {
                continue;
            };
            let the_floor = matches!(
                (&entry.event, stop_at),
                (WriteEvent::ApplyIntent { .. }, Some(id)) if entry.owner.apply_id == id
            );
            newest_first.push(entry);
            if the_floor {
                stopped_at_the_floor = true;
                break;
            }
        }
        newest_first.reverse();
        Ok(AppliesRead {
            applies: applies_of(newest_first),
            stopped_at_the_floor,
        })
    }
}

/// How a reading backwards takes a line of the log, as [`WriteLog::load`] takes it: a
/// blank line is passed over, a line cut short is skipped with a warning, and any other
/// line that is not an entry is an error. Text that is not UTF-8 is an error, as it is
/// where the whole log is read as text.
fn entry_of_line(line: &[u8]) -> Result<Option<WriteLogEntry>, WriteLogError> {
    let text = std::str::from_utf8(line).map_err(|not_text| {
        WriteLogError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            not_text,
        ))
    })?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    match serde_json::from_str(text) {
        Ok(entry) => Ok(Some(entry)),
        Err(e) if e.is_eof() => {
            tracing::warn!("write log: skipping a line cut short");
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// The write log's error for a file that was not read.
fn not_read(refused: kxprov_api::bounded_read::ReadRefused) -> WriteLogError {
    match refused {
        kxprov_api::bounded_read::ReadRefused::Unreadable(io) => WriteLogError::Io(io),
        _not_a_regular_file => WriteLogError::NotRegular,
    }
}

/// Every apply of `entries`, oldest first, as [`WriteLog::logged_applies`] tells them.
fn applies_of(entries: impl IntoIterator<Item = WriteLogEntry>) -> Vec<LoggedApply> {
    let mut order: Vec<String> = Vec::new();
    let mut found: HashMap<String, LoggedApply> = HashMap::new();
    for entry in entries {
        let id = entry.owner.apply_id.clone();
        match entry.event {
            WriteEvent::ApplyIntent { plan_id, b0, .. } => {
                if !found.contains_key(&id) {
                    order.push(id.clone());
                }
                found.insert(
                    id,
                    LoggedApply {
                        owner: entry.owner,
                        plan_id,
                        at_ms: entry.at_ms,
                        b0,
                        frames: Vec::new(),
                        end: None,
                        code: None,
                    },
                );
            }
            WriteEvent::WriteIntent { target } => {
                if let Some(apply) = found.get_mut(&id) {
                    if !apply.frames.contains(&target) {
                        apply.frames.push(target);
                    }
                }
            }
            WriteEvent::ApplyOutcome { end, code } => {
                if let Some(apply) = found.get_mut(&id) {
                    apply.end = Some(end);
                    apply.code = code;
                }
            }
            WriteEvent::WriteVerified { .. }
            | WriteEvent::RestoreIntent { .. }
            | WriteEvent::RestoreVerified { .. }
            | WriteEvent::RollbackIntent { .. }
            | WriteEvent::RollbackVerified { .. }
            | WriteEvent::B1Digest { .. } => {}
        }
    }
    order
        .into_iter()
        .filter_map(|id| found.remove(&id))
        .collect()
}

impl WriteLog {
    /// The ids of the backups that must not be pruned: every backup an apply or a restore
    /// names as B0 (in its apply intent, restore intent or rollback entries) while it has
    /// no end, and, when `locked`, while it ended with the unit's state not known
    /// (`may_have_sent` or `cut_short`), because a restore goes by the recorded id. A
    /// `b1_digest` names two backups but records a comparison only, so it pins nothing.
    ///
    /// # Errors
    ///
    /// As [`WriteLog::load`].
    pub fn backups_in_use(&self, locked: bool) -> Result<Vec<String>, WriteLogError> {
        struct Writer {
            named: Vec<String>,
            end: Option<ApplyEnd>,
        }
        let mut order: Vec<String> = Vec::new();
        let mut found: HashMap<String, Writer> = HashMap::new();
        for entry in self.load()? {
            let id = entry.owner.apply_id;
            let named_here = |b0_id: Option<&String>, found: &mut HashMap<String, Writer>| {
                if let (Some(b0_id), Some(writer)) = (b0_id, found.get_mut(&id)) {
                    if !writer.named.contains(b0_id) {
                        writer.named.push(b0_id.clone());
                    }
                }
            };
            match &entry.event {
                WriteEvent::ApplyIntent { b0, .. } => {
                    if !found.contains_key(&id) {
                        order.push(id.clone());
                    }
                    found.insert(
                        id.clone(),
                        Writer {
                            named: Vec::new(),
                            end: None,
                        },
                    );
                    named_here(b0.as_ref().map(|b0| &b0.backup_id), &mut found);
                }
                WriteEvent::RestoreIntent { b0_id, .. } => {
                    if !found.contains_key(&id) {
                        order.push(id.clone());
                        found.insert(
                            id.clone(),
                            Writer {
                                named: Vec::new(),
                                end: None,
                            },
                        );
                    }
                    named_here(Some(b0_id), &mut found);
                }
                WriteEvent::RestoreVerified { b0_id, .. } => named_here(Some(b0_id), &mut found),
                WriteEvent::RollbackIntent { b0_id, .. }
                | WriteEvent::RollbackVerified { b0_id, .. } => {
                    named_here(b0_id.as_ref(), &mut found);
                }
                WriteEvent::ApplyOutcome { end, .. } => {
                    if let Some(writer) = found.get_mut(&id) {
                        writer.end = Some(*end);
                    }
                }
                WriteEvent::WriteIntent { .. }
                | WriteEvent::WriteVerified { .. }
                | WriteEvent::B1Digest { .. } => {}
            }
        }
        let mut ids: Vec<String> = Vec::new();
        for id in order {
            let Some(writer) = found.remove(&id) else {
                continue;
            };
            let in_use = match writer.end {
                None => true,
                Some(ApplyEnd::MayHaveSent | ApplyEnd::CutShort) => locked,
                Some(
                    ApplyEnd::Applied
                    | ApplyEnd::NothingSent
                    | ApplyEnd::RolledBack
                    | ApplyEnd::Unterminated,
                ) => false,
            };
            if in_use {
                for backup in writer.named {
                    if !ids.contains(&backup) {
                        ids.push(backup);
                    }
                }
            }
        }
        Ok(ids)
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
        Ok(append_line(&self.path, serde_json::to_string(entry)?)?)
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
    pub fn ended(
        &self,
        end: ApplyEnd,
        code: Option<kxprov_api::JobErrorCode>,
    ) -> Result<(), WriteLogError> {
        self.record(WriteEvent::ApplyOutcome {
            end,
            code: code.map(|code| code.as_str().to_owned()),
        })
    }
}

/// Why two backups cannot be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum NotComparable {
    #[error("there is no B0: a sha256 of it is empty or is not 64 lowercase hex digits")]
    NoB0,
    #[error("there is no B1: a sha256 of it is empty or is not 64 lowercase hex digits")]
    NoB1,
}

/// How two backups compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    /// They hold the same tables: the unit is as B0 had it.
    Equal,
    /// They do not, or it cannot be told that they do.
    Different,
}

/// Whether `sha256` is a full sha256 as this daemon writes one: 64 lowercase hex digits.
fn is_full_sha256(sha256: &str) -> bool {
    sha256.len() == SHA256_HEX_DIGITS
        && sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const SHA256_HEX_DIGITS: usize = 64;

/// Whether every digest here is a full sha256.
fn are_full(digests: BackupDigests<'_>) -> bool {
    is_full_sha256(digests.sha256) && digests.tables_sha256.is_none_or(is_full_sha256)
}

/// Compares B0 with another backup: B1, or the backup a restore was asked to use.
///
/// They are compared by the digest of their tables where both record one. That digest
/// does not change when the same tables are stored again as another kind of file, so a
/// B0 whose record has since moved to another file still compares equal to itself.
/// Where one of them records only the hash of its file, they are equal when the two
/// files are the same file, or when that hash is the other's digest of its tables: a
/// `.wire` file is the wire image of its tables, so its hash is their digest.
///
/// Every digest must be a full hash: an empty or other value is no backup at all (an
/// apply from before the hash was recorded has none), and nothing is compared then.
/// Strings are compared whole, with `==`, never by a prefix, because an empty string is
/// a prefix of every other and a backup id is a prefix of its own digest.
///
/// # Errors
///
/// [`NotComparable::NoB0`] when a digest of B0 is not a full sha256, checked first;
/// [`NotComparable::NoB1`] when one of the other's is not.
pub fn compare_with_b0(
    b0: BackupDigests<'_>,
    other: BackupDigests<'_>,
) -> Result<Comparison, NotComparable> {
    if !are_full(b0) {
        return Err(NotComparable::NoB0);
    }
    if !are_full(other) {
        return Err(NotComparable::NoB1);
    }
    let the_same_tables = match (b0.tables_sha256, other.tables_sha256) {
        (Some(of_b0), Some(of_the_other)) => of_b0 == of_the_other,
        (Some(tables), None) => tables == other.sha256 || b0.sha256 == other.sha256,
        (None, Some(tables)) => tables == b0.sha256 || b0.sha256 == other.sha256,
        (None, None) => b0.sha256 == other.sha256,
    };
    Ok(if the_same_tables {
        Comparison::Equal
    } else {
        Comparison::Different
    })
}

/// Why a line was not appended to a log the daemon keeps for itself.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AppendRefused {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("the file may be read by others than its owner (mode {0:o})")]
    NotPrivate(u32),
    #[error("it is not a regular file")]
    NotRegular,
    #[error("the file is owned by uid {0}, not by the daemon")]
    NotOwned(u32),
}

impl From<AppendRefused> for WriteLogError {
    fn from(refused: AppendRefused) -> Self {
        match refused {
            AppendRefused::Io(error) => Self::Io(error),
            AppendRefused::NotPrivate(mode) => Self::NotPrivate(mode),
            AppendRefused::NotRegular => Self::NotRegular,
            AppendRefused::NotOwned(uid) => Self::NotOwned(uid),
        }
    }
}

/// Appends `line` and a newline to the log at `path`, and syncs it. This is how the
/// write log is appended to, and any other log of lines the daemon keeps for itself is
/// appended to in the same way.
///
/// The file is made with no access for anyone but the daemon, and a link at its place
/// is not followed. The directory is synced before the first line. A last line that was
/// cut short (the daemon stopped in the middle of an append) is left as a line of its
/// own, so that the line appended now is whole and the log stays readable.
///
/// # Errors
///
/// [`AppendRefused::NotRegular`], [`AppendRefused::NotOwned`] or
/// [`AppendRefused::NotPrivate`] for a file that is not the daemon's own private one;
/// nothing is appended then. Any failure to open, write or sync it.
pub(crate) fn append_line(path: &Path, mut line: String) -> Result<(), AppendRefused> {
    line.push('\n');
    if refused::is_refused(path) {
        return Err(std::io::Error::other("a test refused this append").into());
    }
    let mut file = open_for_append(path)?;
    let len = checked_length(&file)?;
    if len == 0 {
        sync_directory_of(path)?;
    } else if !ends_in_newline(&file, len)? {
        tracing::warn!(
            offset = len,
            log = ?path.file_name(),
            "the last line of a log was cut short and is kept as a line of its own"
        );
        line.insert(0, '\n');
    }
    file.write_all(line.as_bytes())?;
    sync_entry(&file, path)?;
    Ok(())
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
fn checked_length(file: &File) -> Result<u64, AppendRefused> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(AppendRefused::NotRegular);
    }
    if meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(AppendRefused::NotOwned(meta.uid()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(AppendRefused::NotPrivate(mode));
    }
    Ok(meta.len())
}

#[cfg(not(unix))]
fn checked_length(file: &File) -> Result<u64, AppendRefused> {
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
        compare_with_b0, refused, ApplyEnd, Comparison, NotComparable, OpenApply, Opened,
        RestorePoint, WriteEvent, WriteLog, WriteLogError, WriteTarget, WRITE_LOG_FILE,
    };
    use crate::backup::BackupDigests;
    use crate::principal::RecordedPrincipal;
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
            by: None,
            b0: None,
        }
    }

    fn recorded(token: &str) -> RecordedPrincipal {
        RecordedPrincipal::from(&crate::principal::Principal::Token(kxprov_api::TokenId(
            token.into(),
        )))
    }

    fn the_one_line(log: &WriteLog) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let text = std::fs::read_to_string(log.path())?;
        match text.lines().collect::<Vec<_>>().as_slice() {
            [line] => Ok(serde_json::from_str(line)?),
            lines => Err(format!("not one line: {lines:?}").into()),
        }
    }

    #[test]
    fn the_floor_is_the_newest_intent_whatever_comes_after_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let first = log.start_apply("j1", Profile::Test, BackupLine::Simulator)?;
        first.record(intent())?;
        let newest = log.start_apply("j2", Profile::Test, BackupLine::Simulator)?;
        newest.record(intent())?;
        newest.record(WriteEvent::WriteIntent { target: target() })?;
        newest.ended(ApplyEnd::Applied, None)?;
        log.start_apply("restore", Profile::Test, BackupLine::Simulator)?
            .record(WriteEvent::RestoreIntent {
                target: target(),
                b0_id: "b0".into(),
            })?;
        assert_eq!(
            log.floor_now()?.newest_apply_id.as_deref(),
            Some(newest.apply_id())
        );
        Ok(())
    }

    #[test]
    fn a_log_that_is_not_there_or_holds_no_intent_gives_a_floor_at_its_start() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        assert_eq!(log.floor_now()?.newest_apply_id, None, "not there");
        std::fs::write(log.path(), "")?;
        std::fs::set_permissions(log.path(), std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(log.floor_now()?.newest_apply_id, None, "empty");
        log.start_apply("restore", Profile::Test, BackupLine::Simulator)?
            .record(WriteEvent::RestoreIntent {
                target: target(),
                b0_id: "b0".into(),
            })?;
        assert_eq!(log.floor_now()?.newest_apply_id, None, "no intent");
        Ok(())
    }

    #[test]
    fn the_floor_is_read_back_to_the_newest_intent_and_no_further() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        std::fs::write(log.path(), "{\"at_ms\":\"not a time\"}\n")?;
        std::fs::set_permissions(log.path(), std::fs::Permissions::from_mode(0o600))?;
        let newest = log.start_apply("j1", Profile::Test, BackupLine::Simulator)?;
        newest.record(intent())?;
        newest.ended(ApplyEnd::Applied, None)?;
        assert!(log.load().is_err(), "read whole, the log does not read");
        assert_eq!(
            log.floor_now()?.newest_apply_id.as_deref(),
            Some(newest.apply_id())
        );
        Ok(())
    }

    #[test]
    fn an_intent_says_who_the_apply_is_by() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let named = WriteEvent::ApplyIntent {
            plan_id: "plan".into(),
            diff_hash: "hash".into(),
            b0: None,
            by: Some(recorded("writer")),
        };
        log.start_apply("j1", Profile::Prod, BackupLine::Simulator)?
            .record(named.clone())?;

        let line = the_one_line(&log)?;
        assert_eq!(line["kind"], "apply_intent");
        assert_eq!(line["by"], "token:writer");
        let read: Vec<WriteEvent> = log.load()?.into_iter().map(|entry| entry.event).collect();
        assert_eq!(read, [named]);
        Ok(())
    }

    /// An intent logged before #224 may name who approved the apply. It still reads,
    /// and the name is dropped.
    #[test]
    fn an_intent_that_still_says_who_approved_it_reads() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        log.start_apply("j1", Profile::Prod, BackupLine::Simulator)?
            .record(WriteEvent::ApplyIntent {
                plan_id: "plan".into(),
                diff_hash: "hash".into(),
                b0: None,
                by: Some(recorded("writer")),
            })?;
        let as_logged = std::fs::read_to_string(log.path())?;
        let of_an_older_daemon = as_logged.replace(
            r#""by":"token:writer""#,
            r#""by":"token:writer","approved_by":"token:approver""#,
        );
        assert_ne!(of_an_older_daemon, as_logged);
        std::fs::write(log.path(), &of_an_older_daemon)?;
        assert_eq!(log.logged_applies()?.len(), 1);
        match log.load()?.into_iter().map(|entry| entry.event).next() {
            Some(WriteEvent::ApplyIntent { by, .. }) => assert_eq!(
                by.as_ref().map(RecordedPrincipal::as_str),
                Some("token:writer")
            ),
            other => return Err(format!("not an intent: {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn an_intent_logged_before_anyone_was_named_reads_and_one_that_names_no_one_writes_no_name(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        log.start_apply("j1", Profile::Test, BackupLine::Simulator)?
            .record(intent())?;

        let line = the_one_line(&log)?;
        let fields = line.as_object().ok_or("the line is no object")?;
        assert!(!fields.contains_key("by"), "{line}");
        let read: Vec<WriteEvent> = log.load()?.into_iter().map(|entry| entry.event).collect();
        assert_eq!(read, [intent()]);
        Ok(())
    }

    #[test]
    fn an_intent_that_names_a_kind_of_principal_this_daemon_does_not_know_still_reads() -> TestResult
    {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let apply = log.start_apply("j1", Profile::Prod, BackupLine::Simulator)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: "plan".into(),
            diff_hash: "hash".into(),
            b0: Some(point("b0")),
            by: Some(recorded("writer")),
        })?;
        let as_logged = std::fs::read_to_string(log.path())?;
        let of_a_later_daemon =
            as_logged.replace("token:writer", "some_later_kind:0123456789abcdef#89abcdef");
        assert_ne!(of_a_later_daemon, as_logged);
        std::fs::write(log.path(), &of_a_later_daemon)?;

        let applies = log.logged_applies()?;
        assert_eq!(applies.len(), 1, "{applies:?}");
        assert_eq!(
            applies[0].b0.as_ref().map(|b0| b0.backup_id.as_str()),
            Some("b0")
        );
        match log.load()?.into_iter().map(|entry| entry.event).next() {
            Some(WriteEvent::ApplyIntent { by, .. }) => {
                assert_eq!(
                    by.as_ref().map(RecordedPrincipal::as_str),
                    Some("some_later_kind:0123456789abcdef#89abcdef")
                );
            }
            other => return Err(format!("not an intent: {other:?}").into()),
        }
        Ok(())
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
        job.ended(ApplyEnd::NothingSent, Some(kxprov_api::JobErrorCode::Apply))?;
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
        job.ended(ApplyEnd::NothingSent, Some(kxprov_api::JobErrorCode::Apply))?;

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
    fn an_apply_is_told_with_the_plan_of_its_intent_when_that_was_logged_and_how_it_ended(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let of = |plan: &str| WriteEvent::ApplyIntent {
            plan_id: plan.into(),
            diff_hash: "hash".into(),
            by: None,
            b0: Some(point("b0")),
        };
        let rolled_back = log.start_apply("j1", Profile::Prod, BackupLine::Simulator)?;
        rolled_back.record(of("first"))?;
        rolled_back.record(WriteEvent::WriteIntent { target: target() })?;
        rolled_back.ended(ApplyEnd::RolledBack, Some(kxprov_api::JobErrorCode::Apply))?;
        let applied = log.start_apply("j2", Profile::Prod, BackupLine::Simulator)?;
        applied.record(of("second"))?;
        applied.ended(ApplyEnd::Applied, None)?;
        let open = log.start_apply("j3", Profile::Prod, BackupLine::Simulator)?;
        open.record(of("first"))?;

        let stamps: Vec<u64> = log
            .load()?
            .into_iter()
            .filter(|entry| matches!(entry.event, WriteEvent::ApplyIntent { .. }))
            .map(|entry| entry.at_ms)
            .collect();
        let told: Vec<_> = log
            .logged_applies()?
            .into_iter()
            .map(|apply| {
                (
                    apply.owner.job_id,
                    apply.plan_id,
                    apply.at_ms,
                    apply.b0.map(|b0| b0.backup_id),
                    apply.end,
                    apply.code,
                )
            })
            .collect();
        let b0 = || Some("b0".to_owned());
        let stamp = |nth: usize| stamps.get(nth).copied().ok_or("an intent has no stamp");
        assert!(stamp(0)? > 0, "{stamps:?}");
        assert_eq!(
            told,
            [
                (
                    "j1".to_owned(),
                    "first".to_owned(),
                    stamp(0)?,
                    b0(),
                    Some(ApplyEnd::RolledBack),
                    Some("apply".to_owned())
                ),
                (
                    "j2".to_owned(),
                    "second".to_owned(),
                    stamp(1)?,
                    b0(),
                    Some(ApplyEnd::Applied),
                    None
                ),
                (
                    "j3".to_owned(),
                    "first".to_owned(),
                    stamp(2)?,
                    b0(),
                    None,
                    None
                ),
            ]
        );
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

    const B0_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const B1_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";

    const TABLES_SHA: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const OTHER_TABLES_SHA: &str =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba987654321f";

    fn of_a_file(sha256: &str) -> BackupDigests<'_> {
        BackupDigests {
            sha256,
            tables_sha256: None,
        }
    }

    fn of_a_file_and_its_tables<'a>(sha256: &'a str, tables_sha256: &'a str) -> BackupDigests<'a> {
        BackupDigests {
            sha256,
            tables_sha256: Some(tables_sha256),
        }
    }

    #[test]
    fn full_hashes_compare_by_equality_of_every_digit() {
        assert_eq!(
            compare_with_b0(of_a_file(B0_SHA), of_a_file(B0_SHA)),
            Ok(Comparison::Equal)
        );
        assert_eq!(
            compare_with_b0(of_a_file(B0_SHA), of_a_file(B1_SHA)),
            Ok(Comparison::Different)
        );
        assert_eq!(
            compare_with_b0(of_a_file(B1_SHA), of_a_file(B0_SHA)),
            Ok(Comparison::Different)
        );
    }

    #[test]
    fn a_b1_that_only_begins_like_b0_is_not_equal_to_it() {
        let longer = format!("{B0_SHA}0");
        assert_eq!(
            compare_with_b0(of_a_file(B0_SHA), of_a_file(&longer)),
            Err(NotComparable::NoB1),
            "a 65-digit string is no hash"
        );
        assert_eq!(
            compare_with_b0(of_a_file(B0_SHA), of_a_file(&B0_SHA[..63])),
            Err(NotComparable::NoB1),
            "a prefix of B0 is no hash"
        );
        assert_eq!(
            compare_with_b0(of_a_file(B0_SHA), of_a_file(B1_SHA)),
            Ok(Comparison::Different)
        );
    }

    #[test]
    fn a_b0_that_is_empty_or_not_64_lowercase_hex_is_no_b0() {
        let capitals = B0_SHA.to_uppercase();
        let not_hex = format!("{}g", &B0_SHA[..63]);
        let padded = format!(" {B0_SHA}");
        let cases = [
            "",
            "0",
            &B0_SHA[..16],
            &B0_SHA[..63],
            &capitals,
            &not_hex,
            &padded,
        ];
        for b0 in cases {
            assert_eq!(
                compare_with_b0(of_a_file(b0), of_a_file(b0)),
                Err(NotComparable::NoB0),
                "{b0:?}"
            );
            assert_eq!(
                compare_with_b0(of_a_file(b0), of_a_file(B0_SHA)),
                Err(NotComparable::NoB0),
                "{b0:?}"
            );
        }
    }

    #[test]
    fn an_empty_b0_is_no_b0_even_when_b1_is_empty_too() {
        assert_eq!(
            compare_with_b0(of_a_file(""), of_a_file("")),
            Err(NotComparable::NoB0)
        );
    }

    #[test]
    fn a_b1_that_is_empty_or_not_64_lowercase_hex_is_no_b1() {
        for b1 in ["", &B0_SHA.to_uppercase(), &B0_SHA[..63]] {
            assert_eq!(
                compare_with_b0(of_a_file(B0_SHA), of_a_file(b1)),
                Err(NotComparable::NoB1),
                "{b1:?}"
            );
        }
    }

    #[test]
    fn two_backups_that_record_the_digest_of_their_tables_compare_by_it_alone() {
        assert_eq!(
            compare_with_b0(
                of_a_file_and_its_tables(B0_SHA, TABLES_SHA),
                of_a_file_and_its_tables(B1_SHA, TABLES_SHA)
            ),
            Ok(Comparison::Equal),
            "the same tables stored as two kinds of file"
        );
        assert_eq!(
            compare_with_b0(
                of_a_file_and_its_tables(B0_SHA, TABLES_SHA),
                of_a_file_and_its_tables(B1_SHA, OTHER_TABLES_SHA)
            ),
            Ok(Comparison::Different)
        );
        assert_eq!(
            compare_with_b0(
                of_a_file_and_its_tables(B0_SHA, TABLES_SHA),
                of_a_file_and_its_tables(B0_SHA, OTHER_TABLES_SHA)
            ),
            Ok(Comparison::Different),
            "one file does not hold two sets of tables, and two records that say it does \
             are not taken for the same backup"
        );
    }

    #[test]
    fn a_backup_that_records_only_its_file_is_equal_to_one_whose_tables_that_file_is() {
        let later = of_a_file_and_its_tables(B1_SHA, TABLES_SHA);
        let as_a_wire_file = of_a_file(TABLES_SHA);
        assert_eq!(
            compare_with_b0(as_a_wire_file, later),
            Ok(Comparison::Equal),
            "B0 from before the digest was kept, the other after"
        );
        assert_eq!(
            compare_with_b0(later, as_a_wire_file),
            Ok(Comparison::Equal),
            "and the other way about"
        );
        assert_eq!(
            compare_with_b0(of_a_file(B1_SHA), later),
            Ok(Comparison::Equal),
            "the same file is the same tables, whichever of the two records their digest"
        );
        assert_eq!(
            compare_with_b0(later, of_a_file(B1_SHA)),
            Ok(Comparison::Equal)
        );
        assert_eq!(
            compare_with_b0(of_a_file(B0_SHA), later),
            Ok(Comparison::Different),
            "neither the same file nor the file of those tables"
        );
        assert_eq!(
            compare_with_b0(later, of_a_file(B0_SHA)),
            Ok(Comparison::Different)
        );
    }

    #[test]
    fn a_digest_of_the_tables_that_is_not_a_full_hash_is_no_backup() {
        let capitals = TABLES_SHA.to_uppercase();
        for not_a_hash in ["", &TABLES_SHA[..16], &TABLES_SHA[..63], &capitals] {
            let with_it = of_a_file_and_its_tables(B0_SHA, not_a_hash);
            assert_eq!(
                compare_with_b0(with_it, of_a_file(B0_SHA)),
                Err(NotComparable::NoB0),
                "{not_a_hash:?}"
            );
            assert_eq!(
                compare_with_b0(of_a_file(B0_SHA), with_it),
                Err(NotComparable::NoB1),
                "{not_a_hash:?}"
            );
            assert_eq!(
                compare_with_b0(with_it, with_it),
                Err(NotComparable::NoB0),
                "B0 is looked at first: {not_a_hash:?}"
            );
        }
    }

    #[test]
    fn the_restore_rollback_and_b1_entries_are_typed_and_round_trip() -> TestResult {
        let events = [
            WriteEvent::RestoreIntent {
                target: target(),
                b0_id: "a".into(),
            },
            WriteEvent::RestoreVerified {
                target: target(),
                b0_id: "a".into(),
            },
            WriteEvent::RollbackIntent {
                target: target(),
                b0_id: None,
            },
            WriteEvent::RollbackVerified {
                target: target(),
                b0_id: Some("a".into()),
            },
            WriteEvent::B1Digest {
                b0_id: "a".into(),
                b1_id: "b".into(),
                b0_sha256: B0_SHA.into(),
                b1_sha256: B1_SHA.into(),
                b0_tables_sha256: None,
                b1_tables_sha256: None,
                equal: false,
            },
            WriteEvent::B1Digest {
                b0_id: "a".into(),
                b1_id: "b".into(),
                b0_sha256: B0_SHA.into(),
                b1_sha256: B1_SHA.into(),
                b0_tables_sha256: Some(TABLES_SHA.into()),
                b1_tables_sha256: Some(OTHER_TABLES_SHA.into()),
                equal: false,
            },
        ];
        let kinds = [
            "restore_intent",
            "restore_verified",
            "rollback_intent",
            "rollback_verified",
            "b1_digest",
            "b1_digest",
        ];
        for (event, kind) in events.into_iter().zip(kinds) {
            let json = serde_json::to_value(&event)?;
            assert_eq!(json["kind"], kind);
            assert_eq!(serde_json::from_value::<WriteEvent>(json)?, event);
        }
        let rolled_back = serde_json::to_value(ApplyEnd::RolledBack)?;
        assert_eq!(rolled_back, "rolled_back");
        Ok(())
    }

    fn point(id: &str) -> RestorePoint {
        RestorePoint {
            backup_id: id.into(),
            sha256: B0_SHA.into(),
            tables_sha256: None,
            profile: Profile::Prod,
            line: BackupLine::Serial,
        }
    }

    #[test]
    fn a_restore_point_from_before_the_digest_of_the_tables_was_kept_reads_as_it_was_written(
    ) -> TestResult {
        let from_before = point("a");
        assert_eq!(from_before.tables_sha256, None);
        let written = serde_json::to_value(&from_before)?;
        let mut its_fields: Vec<&str> = written
            .as_object()
            .ok_or("a restore point is not an object")?
            .keys()
            .map(String::as_str)
            .collect();
        its_fields.sort_unstable();
        assert_eq!(
            its_fields,
            ["backup_id", "line", "profile", "sha256"],
            "one that records no digest of its tables is written as it was before there was \
             one to record"
        );
        assert_eq!(
            serde_json::from_value::<RestorePoint>(written)?,
            from_before,
            "and such a line in the log reads as a point with none"
        );
        assert_eq!(from_before.digests(), of_a_file(B0_SHA));

        let with_it = RestorePoint {
            tables_sha256: Some(TABLES_SHA.into()),
            ..from_before
        };
        let written = serde_json::to_value(&with_it)?;
        assert_eq!(written["tables_sha256"], TABLES_SHA);
        assert_eq!(serde_json::from_value::<RestorePoint>(written)?, with_it);
        assert_eq!(
            with_it.digests(),
            of_a_file_and_its_tables(B0_SHA, TABLES_SHA)
        );
        Ok(())
    }

    #[test]
    fn a_b1_entry_from_before_the_digest_of_the_tables_was_kept_reads_as_it_was_written(
    ) -> TestResult {
        let from_before = WriteEvent::B1Digest {
            b0_id: "a".into(),
            b1_id: "b".into(),
            b0_sha256: B0_SHA.into(),
            b1_sha256: B1_SHA.into(),
            b0_tables_sha256: None,
            b1_tables_sha256: None,
            equal: false,
        };
        let written = serde_json::to_value(&from_before)?;
        let fields = written.as_object().ok_or("an entry is not an object")?;
        assert!(
            !fields.contains_key("b0_tables_sha256") && !fields.contains_key("b1_tables_sha256"),
            "{written}"
        );
        assert_eq!(serde_json::from_value::<WriteEvent>(written)?, from_before);
        Ok(())
    }

    fn an_apply_with_b0(
        log: &WriteLog,
        job: &str,
        b0: &str,
        end: Option<ApplyEnd>,
    ) -> Result<(), WriteLogError> {
        let apply = log.start_apply(job, Profile::Prod, BackupLine::Serial)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: "p".into(),
            diff_hash: "d".into(),
            by: None,
            b0: Some(point(b0)),
        })?;
        apply.record(WriteEvent::WriteIntent { target: target() })?;
        if let Some(end) = end {
            apply.ended(end, None)?;
        }
        Ok(())
    }

    #[test]
    fn a_backup_is_in_use_while_its_apply_is_open_or_while_locked_after_an_unknown_end(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        an_apply_with_b0(&log, "open", "open-b0", None)?;
        an_apply_with_b0(&log, "sent", "sent-b0", Some(ApplyEnd::MayHaveSent))?;
        an_apply_with_b0(&log, "cut", "cut-b0", Some(ApplyEnd::CutShort))?;
        for over in [
            ApplyEnd::Applied,
            ApplyEnd::NothingSent,
            ApplyEnd::RolledBack,
            ApplyEnd::Unterminated,
        ] {
            an_apply_with_b0(&log, "over", &format!("{over:?}-b0"), Some(over))?;
        }

        assert_eq!(log.backups_in_use(false)?, ["open-b0"]);
        assert_eq!(log.backups_in_use(true)?, ["open-b0", "sent-b0", "cut-b0"]);
        Ok(())
    }

    #[test]
    fn a_restore_with_no_outcome_is_an_open_apply_that_was_cut_short() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let restore = log.start_apply("restore", Profile::Test, BackupLine::Simulator)?;
        restore.record(WriteEvent::RestoreIntent {
            target: target(),
            b0_id: "b".into(),
        })?;
        let verified = log.start_apply("verified", Profile::Test, BackupLine::Simulator)?;
        verified.record(WriteEvent::RestoreIntent {
            target: target(),
            b0_id: "b".into(),
        })?;
        verified.record(WriteEvent::RestoreVerified {
            target: target(),
            b0_id: "b".into(),
        })?;

        let open = log.open_applies()?;

        assert_eq!(
            open.iter()
                .map(|o| o.owner.job_id.as_str())
                .collect::<Vec<_>>(),
            ["restore", "verified"]
        );
        Ok(())
    }

    #[test]
    fn what_was_left_open_is_an_apply_with_what_its_intent_says_or_a_restore() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let by = RecordedPrincipal::from(&crate::principal::Principal::Token(kxprov_api::TokenId(
            "writer".into(),
        )));
        let apply = log.start_apply("j1", Profile::Prod, BackupLine::Serial)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: "the plan".into(),
            diff_hash: "its hash".into(),
            by: Some(by.clone()),
            b0: None,
        })?;
        let restore = log.start_apply("j2", Profile::Prod, BackupLine::Serial)?;
        restore.record(WriteEvent::RestoreIntent {
            target: target(),
            b0_id: "b".into(),
        })?;

        let open: Vec<(String, Opened)> = log
            .open_applies()?
            .into_iter()
            .map(|open| (open.owner.apply_id, open.what))
            .collect();

        assert_eq!(
            open,
            [
                (
                    apply.apply_id().to_owned(),
                    Opened::Apply {
                        plan_id: "the plan".into(),
                        diff_hash: "its hash".into(),
                        by: Some(by),
                        b0: None,
                    }
                ),
                (restore.apply_id().to_owned(), Opened::Restore),
            ]
        );
        Ok(())
    }

    #[test]
    fn the_newest_apply_is_the_one_whose_intent_was_logged_last_and_never_a_restore() -> TestResult
    {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        assert_eq!(log.last_apply_id()?, None, "a log that is not there yet");

        let restore = log.start_apply("restore", Profile::Test, BackupLine::Simulator)?;
        restore.record(WriteEvent::RestoreIntent {
            target: target(),
            b0_id: "b".into(),
        })?;
        assert_eq!(log.last_apply_id()?, None, "a restore is no apply");

        let first = log.start_apply("j1", Profile::Test, BackupLine::Simulator)?;
        first.record(intent())?;
        assert_eq!(log.last_apply_id()?.as_deref(), Some(first.apply_id()));

        let second = log.start_apply("j2", Profile::Test, BackupLine::Simulator)?;
        second.record(intent())?;
        first.record(WriteEvent::WriteIntent { target: target() })?;
        first.ended(ApplyEnd::Applied, None)?;
        assert_eq!(
            log.last_apply_id()?.as_deref(),
            Some(second.apply_id()),
            "the intent that was logged last, whichever apply logged anything after it"
        );

        let a_later_restore = log.start_apply("restore", Profile::Test, BackupLine::Simulator)?;
        a_later_restore.record(WriteEvent::RestoreIntent {
            target: target(),
            b0_id: "b".into(),
        })?;
        a_later_restore.ended(ApplyEnd::Applied, None)?;
        assert_eq!(log.last_apply_id()?.as_deref(), Some(second.apply_id()));
        Ok(())
    }

    #[test]
    fn the_newest_apply_of_a_log_that_does_not_read_is_an_error() -> TestResult {
        use std::io::Write as _;
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        log.start_apply("j1", Profile::Test, BackupLine::Simulator)?
            .record(intent())?;
        let mut file = std::fs::OpenOptions::new().append(true).open(log.path())?;
        file.write_all(b"{\"at_ms\":\"not a time\"}\n")?;

        assert!(log.last_apply_id().is_err());
        Ok(())
    }

    #[test]
    fn a_backup_a_restore_names_is_in_use_like_one_an_apply_names() -> TestResult {
        for (end, unlocked, locked) in [
            (None, vec!["src"], vec!["src"]),
            (Some(ApplyEnd::MayHaveSent), vec![], vec!["src"]),
            (Some(ApplyEnd::CutShort), vec![], vec!["src"]),
            (Some(ApplyEnd::Applied), vec![], vec![]),
        ] {
            let dir = tempfile::tempdir()?;
            let log = WriteLog::new(dir.path());
            let restore = log.start_apply("restore", Profile::Test, BackupLine::Simulator)?;
            restore.record(WriteEvent::RestoreIntent {
                target: target(),
                b0_id: "src".into(),
            })?;
            if let Some(end) = end {
                restore.ended(end, None)?;
            }
            let digest = log.start_apply("b1", Profile::Test, BackupLine::Simulator)?;
            digest.record(WriteEvent::B1Digest {
                b0_id: "digest-b0".into(),
                b1_id: "digest-b1".into(),
                b0_sha256: B0_SHA.into(),
                b1_sha256: B1_SHA.into(),
                b0_tables_sha256: None,
                b1_tables_sha256: None,
                equal: false,
            })?;

            assert_eq!(log.backups_in_use(false)?, unlocked, "{end:?}");
            assert_eq!(log.backups_in_use(true)?, locked, "{end:?}");
        }
        Ok(())
    }

    #[test]
    fn a_backup_named_only_by_a_rollback_entry_is_in_use_while_its_apply_is() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let apply = log.start_apply("a", Profile::Test, BackupLine::Simulator)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: "p".into(),
            diff_hash: "d".into(),
            by: None,
            b0: None,
        })?;
        apply.record(WriteEvent::RollbackIntent {
            target: target(),
            b0_id: Some("rolled".into()),
        })?;

        assert_eq!(log.backups_in_use(false)?, ["rolled"]);
        Ok(())
    }
}
