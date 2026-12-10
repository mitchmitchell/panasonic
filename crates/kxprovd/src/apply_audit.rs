//! The end of every apply job, one line each, appended and never rewritten.
//!
//! The write log holds an apply from its intent on. A job that is refused before its
//! intent (at a gate, at its approval, or because its token was revoked while it waited)
//! leaves nothing there. This file holds the end of every apply job, those included, so
//! that `apply_status` can say how the latest apply of a plan went.
//!
//! An entry says which job, which plan, how it ended and the code it reported. It holds
//! no bytes of a field, no frame, no token and no session.

use std::path::{Path, PathBuf};

use kxprov_api::bounded_read::{read_regular_file_not_a_link, ReadRefused};
use kxprov_api::{ApplyEnd, BackupLine, DiffHash, PlanId, Profile};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::principal::RecordedPrincipal;
use crate::write_log::{append_line, AppendRefused, WriteLog};

/// The file's name in the daemon's data directory.
pub const APPLY_AUDIT_FILE: &str = "apply-audit.jsonl";

/// The most of the file that [`ApplyAudit::load`] reads. An entry is some 250 bytes, so
/// this holds the ends of about sixteen thousand apply jobs. A longer file is not read
/// whole at all, and it is still appended to. `apply_status` does not read it whole: it
/// reads it backwards from its end ([`AuditBackwards`]) only as far as it must, and no
/// length of the file refuses that.
pub const APPLY_AUDIT_READ_LIMIT: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ApplyAuditError {
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the apply audit was not appended to: {0}")]
    Append(#[from] AppendRefused),
    #[error("the apply audit was not read: {0}")]
    Read(#[source] ReadRefused),
    #[error("line {line} of the apply audit is not text: {cause}")]
    NotText {
        /// The line, counted from one.
        line: usize,
        #[source]
        cause: std::str::Utf8Error,
    },
    #[error("line {from_the_end} from the end of the apply audit is not text: {cause}")]
    NotTextFromTheEnd {
        /// The line, where the audit is read backwards: counted from one at its last
        /// line that is not blank, and counting no blank line.
        from_the_end: usize,
        #[source]
        cause: std::str::Utf8Error,
    },
    #[error("a line of the apply audit is longer than {limit} bytes")]
    LineTooLong { limit: usize },
}

/// How one apply job ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyJobEnded {
    pub at_ms: u64,
    /// The job's id. Job ids start again when the daemon does, so [`Self::apply_id`]
    /// and not this ties an entry to the write log.
    pub job_id: String,
    pub plan_id: PlanId,
    pub diff_hash: DiffHash,
    pub profile: Profile,
    pub line: BackupLine,
    pub end: ApplyEnd,
    /// The code the job reported, for one that did not simply apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The id the write log gave the apply. Absent for a job that ended before its
    /// intent was logged: the write log holds nothing of such a job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_id: Option<String>,
    /// For an entry that has no apply id, where it stands among the applies in the
    /// write log: the id of the newest apply the write log held when the entry was
    /// written. An entry that has an apply id is placed by that and has none of this.
    /// Absent also where the write log held no apply, or could not be read, when the
    /// entry was written, and in every entry written before this was recorded: such an
    /// entry counts as older than every apply in the write log.
    ///
    /// [`ApplyAudit::append_placed`] sets it, and nothing else does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Who the apply was by. Absent in an entry written before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<RecordedPrincipal>,
    /// The id of the backup the apply's intent recorded as B0, so that its status can
    /// name it without the write log. Absent for a job that ended before its intent, for
    /// an intent that recorded none, and in an entry written before this was recorded:
    /// the status then finds B0 in the write log by the apply id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b0_recorded: Option<String>,
}

pub struct ApplyAudit {
    path: PathBuf,
}

impl ApplyAudit {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join(APPLY_AUDIT_FILE),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends `entry` as one line and syncs the file, as the write log is appended to
    /// (`write_log::append_line`): the file is the daemon's alone, a link at its place is not
    /// followed, and a last line that was cut short is left as a line of its own, so
    /// that this entry is whole and the file stays readable.
    ///
    /// # Errors
    ///
    /// [`ApplyAuditError::Append`] with why nothing was appended.
    fn append(&self, entry: &ApplyJobEnded) -> Result<(), ApplyAuditError> {
        Ok(append_line(&self.path, serde_json::to_string(entry)?)?)
    }

    /// Every entry, oldest first. A line that was cut short is skipped with a warning,
    /// wherever it is, as the write log skips one. Such a line can be in the middle:
    /// the daemon stopped during an append, and the next append left the fragment on a
    /// line of its own. Each line is read by itself, so a line that is not an entry
    /// spoils no other. No more than
    /// [`APPLY_AUDIT_READ_LIMIT`] bytes are read, and only of a regular file that is
    /// not a link.
    ///
    /// # Errors
    ///
    /// [`ApplyAuditError::Read`] where the file is there and was not read: it is not a
    /// regular file, it is longer than the limit, or the read failed.
    /// [`ApplyAuditError::NotText`] or [`ApplyAuditError::Json`] where a whole line of
    /// it is not an entry.
    pub fn load(&self) -> Result<Vec<ApplyJobEnded>, ApplyAuditError> {
        let bytes = match read_regular_file_not_a_link(&self.path, APPLY_AUDIT_READ_LIMIT) {
            Ok(bytes) => bytes,
            Err(ReadRefused::Unreadable(none)) if none.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Vec::new())
            }
            Err(refused) => return Err(ApplyAuditError::Read(refused)),
        };
        let mut entries = Vec::new();
        for (at, bytes) in bytes.split(|byte| *byte == b'\n').enumerate() {
            let line = match std::str::from_utf8(bytes) {
                Ok(line) => line,
                Err(cut_short) if cut_short.error_len().is_none() => {
                    tracing::warn!(
                        line = at + 1,
                        "apply audit: skipping a line cut short in the middle of a character"
                    );
                    continue;
                }
                Err(cause) => {
                    return Err(ApplyAuditError::NotText {
                        line: at + 1,
                        cause,
                    })
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str(line) {
                Ok(entry) => entries.push(entry),
                Err(cut_short) if cut_short.is_eof() => {
                    tracing::warn!(line = at + 1, "apply audit: skipping a line cut short");
                }
                Err(other) => return Err(other.into()),
            }
        }
        Ok(entries)
    }

    /// Appends `entry` with its place among the applies of `write_log`.
    ///
    /// An entry that has an apply id is placed by it, and is written with no `after`.
    /// One that has none is given `after`: the id of the newest apply the write log
    /// holds now, read here and not when the job was queued. Where the write log holds
    /// no apply the entry has no `after`. Where the write log cannot be read, that is
    /// said in the log and the entry is appended with no `after` all the same: what the
    /// audit could not learn does not stop it from recording the end.
    ///
    /// The entry is appended as one line and the file is synced, as the write log is
    /// appended to: a link at the file's place is not followed, and a last line that
    /// was cut short is left as a line of its own.
    ///
    /// # Errors
    ///
    /// [`ApplyAuditError::Append`] with why nothing was appended.
    pub fn append_placed(
        &self,
        write_log: &WriteLog,
        mut entry: ApplyJobEnded,
    ) -> Result<(), ApplyAuditError> {
        entry.after = if entry.apply_id.is_some() {
            None
        } else {
            write_log.last_apply_id().unwrap_or_else(|cause| {
                tracing::error!(
                    error = %cause,
                    job_id = %entry.job_id,
                    "the write log could not be read to place an entry of the apply audit: \
                     the entry is written with no place"
                );
                None
            })
        };
        self.append(&entry)
    }

    /// The audit as it is now: opened, with where it ends, for a reading that is to see
    /// it as it is at this moment and not what is appended, or put in its place, while
    /// the reading goes on. An audit that is not there is taken as an empty one.
    ///
    /// # Errors
    ///
    /// [`ApplyAuditError::Read`] where the path is a link or not a regular file, or it
    /// cannot be read.
    pub fn snapshot(&self) -> Result<crate::tail_read::Snapshot, ApplyAuditError> {
        crate::tail_read::Snapshot::take(&self.path).map_err(ApplyAuditError::Read)
    }

    /// The ends of the apply jobs of the plan `plan_id`, oldest first.
    ///
    /// # Errors
    ///
    /// As [`ApplyAudit::load`].
    pub fn of_plan(&self, plan_id: &PlanId) -> Result<Vec<ApplyJobEnded>, ApplyAuditError> {
        Ok(self
            .load()?
            .into_iter()
            .filter(|ended| ended.plan_id == *plan_id)
            .collect())
    }
}

/// The entries of the audit as a [`ApplyAudit::snapshot`] took it, newest first, read
/// from its end backwards. Each line is taken as [`ApplyAudit::load`] takes it, and no
/// limit on the file's length applies: only what the caller reads is read.
pub struct AuditBackwards {
    lines: crate::tail_read::LinesBackwards,
    /// How many lines that are not blank were read so far.
    read: usize,
}

impl AuditBackwards {
    /// The entries of `snapshot`, read `block` bytes at a time.
    pub fn new(snapshot: crate::tail_read::Snapshot, block: usize) -> Self {
        Self {
            lines: snapshot.lines_backwards(block),
            read: 0,
        }
    }

    /// The entry before the last one given, or `None` at the start of the audit. A line
    /// cut short, in the middle of a character or not, is skipped with a warning, and a
    /// blank line is passed over, as [`ApplyAudit::load`] does.
    ///
    /// # Errors
    ///
    /// [`ApplyAuditError::Read`] where a read fails; [`ApplyAuditError::LineTooLong`]
    /// where a stretch longer than any entry has no newline;
    /// [`ApplyAuditError::NotTextFromTheEnd`] or [`ApplyAuditError::Json`] where a whole
    /// line is not an entry.
    pub fn previous(&mut self) -> Result<Option<ApplyJobEnded>, ApplyAuditError> {
        loop {
            let Some(bytes) = self.lines.previous().map_err(|error| match error {
                crate::tail_read::BackwardsError::LineTooLong { limit } => {
                    ApplyAuditError::LineTooLong { limit }
                }
                crate::tail_read::BackwardsError::Io(io) => {
                    ApplyAuditError::Read(ReadRefused::Unreadable(io))
                }
            })?
            else {
                return Ok(None);
            };
            let decoded = std::str::from_utf8(&bytes);
            if decoded.is_ok_and(|line| line.trim().is_empty()) {
                continue;
            }
            self.read += 1;
            let line = match decoded {
                Ok(line) => line,
                Err(cut_short) if cut_short.error_len().is_none() => {
                    tracing::warn!(
                        from_the_end = self.read,
                        "apply audit: skipping a line cut short in the middle of a character"
                    );
                    continue;
                }
                Err(cause) => {
                    return Err(ApplyAuditError::NotTextFromTheEnd {
                        from_the_end: self.read,
                        cause,
                    })
                }
            };
            match serde_json::from_str(line) {
                Ok(entry) => return Ok(Some(entry)),
                Err(cut_short) if cut_short.is_eof() => {
                    tracing::warn!(
                        from_the_end = self.read,
                        "apply audit: skipping a line cut short"
                    );
                }
                Err(other) => return Err(other.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::write_log::{WriteEvent, WriteLogError};
    use std::io::Write;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A way to read every entry of the audit, oldest first.
    type Reader = fn(&ApplyAudit) -> Result<Vec<ApplyJobEnded>, ApplyAuditError>;

    /// The audit read backwards, a few bytes at a time so that lines and characters
    /// straddle the blocks, and put back in file order.
    fn backwards_in_small_blocks(
        audit: &ApplyAudit,
    ) -> Result<Vec<ApplyJobEnded>, ApplyAuditError> {
        let mut entries = Vec::new();
        let mut back = AuditBackwards::new(audit.snapshot()?, 3);
        while let Some(entry) = back.previous()? {
            entries.push(entry);
        }
        entries.reverse();
        Ok(entries)
    }

    /// The tests of the file's rules run with each: the whole read and the backwards one.
    const READERS: [Reader; 2] = [ApplyAudit::load, backwards_in_small_blocks];

    fn plan(named: u8) -> PlanId {
        PlanId::from_bytes([named; 16])
    }

    fn ended(job_id: &str, plan_id: u8, end: ApplyEnd) -> ApplyJobEnded {
        ApplyJobEnded {
            at_ms: 1,
            job_id: job_id.to_owned(),
            plan_id: plan(plan_id),
            diff_hash: DiffHash("d".to_owned()),
            profile: Profile::Sim,
            line: BackupLine::Simulator,
            end,
            code: None,
            apply_id: None,
            after: None,
            by: None,
            b0_recorded: None,
        }
    }

    #[test]
    fn entries_come_back_in_the_order_they_were_appended() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        assert_eq!(audit.load()?, Vec::new(), "no file is no entries");

        let first = ended("j1", 0xa, ApplyEnd::NothingSent);
        let second = ApplyJobEnded {
            code: Some("gate".to_owned()),
            apply_id: Some("f00d".to_owned()),
            ..ended("j2", 0xb, ApplyEnd::RolledBack)
        };
        audit.append(&first)?;
        audit.append(&second)?;
        assert_eq!(audit.load()?, vec![first.clone(), second.clone()]);
        assert_eq!(ApplyAudit::new(dir.path()).load()?, vec![first, second]);
        Ok(())
    }

    #[test]
    fn the_ends_of_a_plan_are_its_own_in_the_order_they_were_appended() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        assert_eq!(audit.of_plan(&plan(0xa))?, []);

        audit.append(&ended("j1", 0xa, ApplyEnd::NothingSent))?;
        audit.append(&ended("j2", 0xb, ApplyEnd::Applied))?;
        audit.append(&ended("j3", 0xa, ApplyEnd::Applied))?;
        audit.append(&ended("j4", 0xb, ApplyEnd::MayHaveSent))?;
        assert_eq!(
            audit.of_plan(&plan(0xa))?,
            [
                ended("j1", 0xa, ApplyEnd::NothingSent),
                ended("j3", 0xa, ApplyEnd::Applied)
            ]
        );
        assert_eq!(
            audit.of_plan(&plan(0xb))?,
            [
                ended("j2", 0xb, ApplyEnd::Applied),
                ended("j4", 0xb, ApplyEnd::MayHaveSent)
            ]
        );
        assert_eq!(audit.of_plan(&plan(0xc))?, []);
        Ok(())
    }

    #[test]
    fn an_entry_is_one_line_with_nothing_but_its_fields() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        audit.append(&ended("j1", 0xa, ApplyEnd::NothingSent))?;
        audit.append(&ApplyJobEnded {
            code: Some("locked".to_owned()),
            apply_id: Some("f00d".to_owned()),
            ..ended("j2", 0xa, ApplyEnd::MayHaveSent)
        })?;
        audit.append(&ApplyJobEnded {
            code: Some("locked".to_owned()),
            after: Some("f00d".to_owned()),
            ..ended("j3", 0xa, ApplyEnd::NothingSent)
        })?;
        assert_eq!(
            std::fs::read_to_string(audit.path())?,
            concat!(
                r#"{"at_ms":1,"job_id":"j1","plan_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","#,
                r#""diff_hash":"d","profile":"sim","line":"simulator","end":"nothing_sent"}"#,
                "\n",
                r#"{"at_ms":1,"job_id":"j2","plan_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","#,
                r#""diff_hash":"d","profile":"sim","line":"simulator","end":"may_have_sent","#,
                r#""code":"locked","apply_id":"f00d"}"#,
                "\n",
                r#"{"at_ms":1,"job_id":"j3","plan_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","#,
                r#""diff_hash":"d","profile":"sim","line":"simulator","end":"nothing_sent","#,
                r#""code":"locked","after":"f00d"}"#,
                "\n",
            )
        );
        Ok(())
    }

    fn an_apply_logged_in(write_log: &WriteLog, job_id: &str) -> Result<String, WriteLogError> {
        let apply = write_log.start_apply(job_id, Profile::Sim, BackupLine::Simulator)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: plan(0xa).as_str().to_owned(),
            diff_hash: "d".to_owned(),
            by: None,
            approved_by: None,
            b0: None,
        })?;
        Ok(apply.apply_id().to_owned())
    }

    #[test]
    fn an_entry_with_no_apply_id_is_placed_after_the_newest_apply_and_one_with_an_id_is_not(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        let write_log = WriteLog::new(dir.path());
        let refused = |job_id: &str| ended(job_id, 0xa, ApplyEnd::NothingSent);

        audit.append_placed(&write_log, refused("j0"))?;
        let older = an_apply_logged_in(&write_log, "j1")?;
        let newer = an_apply_logged_in(&write_log, "j2")?;
        audit.append_placed(&write_log, refused("j3"))?;
        let of_the_older = ApplyJobEnded {
            apply_id: Some(older.clone()),
            ..ended("j1", 0xa, ApplyEnd::Applied)
        };
        audit.append_placed(&write_log, of_the_older.clone())?;
        audit.append_placed(
            &write_log,
            ApplyJobEnded {
                after: Some("a place it was handed in with".to_owned()),
                ..of_the_older.clone()
            },
        )?;
        audit.append_placed(
            &write_log,
            ApplyJobEnded {
                after: Some(older),
                ..refused("j4")
            },
        )?;

        assert_eq!(
            audit.load()?,
            [
                refused("j0"),
                ApplyJobEnded {
                    after: Some(newer.clone()),
                    ..refused("j3")
                },
                of_the_older.clone(),
                of_the_older,
                ApplyJobEnded {
                    after: Some(newer.clone()),
                    ..refused("j4")
                },
            ],
            "no place while the write log holds no apply; then the newest apply, whatever \
             place the entry came with; and none for an entry that has an apply id"
        );
        let text = std::fs::read_to_string(audit.path())?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.get(1).copied(),
            Some(
                format!(
                    concat!(
                        r#"{{"at_ms":1,"job_id":"j3","plan_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","#,
                        r#""diff_hash":"d","profile":"sim","line":"simulator","#,
                        r#""end":"nothing_sent","after":"{}"}}"#
                    ),
                    newer
                )
                .as_str()
            )
        );
        assert!(
            lines.get(2).is_some_and(|line| !line.contains("after")),
            "{lines:?}"
        );
        Ok(())
    }

    #[test]
    fn an_entry_is_written_with_no_place_when_the_write_log_does_not_read() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        let write_log = WriteLog::new(dir.path());
        an_apply_logged_in(&write_log, "j1")?;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(write_log.path())?;
        file.write_all(b"{\"at_ms\":\"not a time\"}\n")?;
        assert!(write_log.last_apply_id().is_err());

        let (appended, log) = crate::test_log::logged(|| {
            audit.append_placed(&write_log, ended("j2", 0xa, ApplyEnd::NothingSent))
        });

        appended?;
        assert_eq!(audit.load()?, [ended("j2", 0xa, ApplyEnd::NothingSent)]);
        assert!(
            log.contains("ERROR") && log.contains("the write log could not be read to place"),
            "{log}"
        );
        assert!(log.contains("job_id=j2"), "{log}");

        let (appended, log) = crate::test_log::logged(|| {
            audit.append_placed(
                &write_log,
                ApplyJobEnded {
                    apply_id: Some("f00d".to_owned()),
                    ..ended("j3", 0xa, ApplyEnd::Applied)
                },
            )
        });
        appended?;
        assert_eq!(
            log, "",
            "an entry that has an apply id asks the write log nothing"
        );
        Ok(())
    }

    #[test]
    fn a_line_written_before_places_were_recorded_reads_with_no_place() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        std::fs::write(
            audit.path(),
            concat!(
                r#"{"at_ms":1,"job_id":"j1","plan_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","#,
                r#""diff_hash":"d","profile":"sim","line":"simulator","end":"nothing_sent"}"#,
                "\n",
                r#"{"at_ms":1,"job_id":"j2","plan_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","#,
                r#""diff_hash":"d","profile":"sim","line":"simulator","end":"applied","#,
                r#""apply_id":"f00d"}"#,
                "\n",
            ),
        )?;
        std::fs::set_permissions(
            audit.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;

        assert_eq!(
            audit.load()?,
            [
                ended("j1", 0xa, ApplyEnd::NothingSent),
                ApplyJobEnded {
                    apply_id: Some("f00d".to_owned()),
                    ..ended("j2", 0xa, ApplyEnd::Applied)
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn an_entry_says_who_the_apply_was_by_and_one_written_before_that_reads_with_no_one(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        let by_the_writer = ApplyJobEnded {
            by: Some(RecordedPrincipal::from(
                &crate::principal::Principal::Token(kxprov_api::TokenId("writer".into())),
            )),
            ..ended("j2", 0xa, ApplyEnd::Applied)
        };
        std::fs::write(
            audit.path(),
            concat!(
                r#"{"at_ms":1,"job_id":"j1","plan_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","#,
                r#""diff_hash":"d","profile":"sim","line":"simulator","end":"nothing_sent"}"#,
                "\n",
            ),
        )?;
        std::fs::set_permissions(
            audit.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;
        audit.append(&by_the_writer)?;

        let text = std::fs::read_to_string(audit.path())?;
        let appended = text.lines().last().ok_or("nothing was appended")?;
        assert!(
            appended.ends_with(r#""end":"applied","by":"token:writer"}"#),
            "{appended}"
        );
        assert_eq!(
            audit.load()?,
            [ended("j1", 0xa, ApplyEnd::NothingSent), by_the_writer]
        );
        Ok(())
    }

    #[test]
    fn an_entry_appended_after_a_tail_cut_short_is_whole_and_the_audit_still_reads() -> TestResult {
        for read in READERS {
            an_entry_appended_after_a_tail_cut_short_is_whole_and_the_audit_still_reads_by(read)?;
        }
        Ok(())
    }

    fn an_entry_appended_after_a_tail_cut_short_is_whole_and_the_audit_still_reads_by(
        read: Reader,
    ) -> TestResult {
        const CUT_SHORT: &str = r#"{"at_ms":2,"job_id":"j2","pl"#;
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        let before = ended("j1", 0xa, ApplyEnd::Applied);
        audit.append(&before)?;
        std::fs::OpenOptions::new()
            .append(true)
            .open(audit.path())?
            .write_all(CUT_SHORT.as_bytes())?;
        assert_eq!(
            read(&audit)?,
            vec![before.clone()],
            "a last line cut short is skipped"
        );

        let after = ended("j3", 0xa, ApplyEnd::NothingSent);
        audit.append(&after)?;
        audit.append(&after)?;

        let text = std::fs::read_to_string(audit.path())?;
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert_eq!(
            lines.get(1),
            Some(&CUT_SHORT),
            "the fragment is kept as a line of its own"
        );
        assert_eq!(
            read(&audit)?,
            vec![before, after.clone(), after.clone()],
            "and every whole entry is still read, those after it included"
        );
        assert_eq!(audit.of_plan(&plan(0xa))?.last(), Some(&after));
        Ok(())
    }

    #[test]
    fn a_whole_line_that_is_no_entry_is_an_error_and_so_is_a_file_that_is_not_text() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        audit.append(&ended("j1", 0xa, ApplyEnd::Applied))?;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(audit.path())?;
        file.write_all(b"{\"at_ms\":\"not a time\"}\n")?;
        assert!(matches!(audit.load(), Err(ApplyAuditError::Json(_))));
        assert!(audit.of_plan(&plan(0xa)).is_err());

        Ok(())
    }

    /// Read backwards, a line is counted from the last that is not blank, and a line of
    /// only Unicode whitespace is blank as `load` takes it.
    #[test]
    fn read_backwards_a_line_that_is_not_text_is_counted_past_the_blank_ones() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        audit.append(&ended("j1", 0xa, ApplyEnd::Applied))?;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(audit.path())?;
        file.write_all(&[b'{', 0xff, b'}', b'\n'])?;
        file.write_all("\u{a0}\n \n".as_bytes())?;
        let mut back = AuditBackwards::new(audit.snapshot()?, 2);
        let unread = back.previous();
        assert!(
            matches!(
                &unread,
                Err(ApplyAuditError::NotTextFromTheEnd { from_the_end: 1, cause })
                    if cause.valid_up_to() == 1
            ),
            "{unread:?}"
        );
        Ok(())
    }

    #[test]
    fn a_line_that_is_not_text_is_an_error_that_says_which_line() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        audit.append(&ended("j1", 0xa, ApplyEnd::Applied))?;
        std::fs::OpenOptions::new()
            .append(true)
            .open(audit.path())?
            .write_all(&[b'{', 0xff, b'}', b'\n'])?;
        audit.append(&ended("j2", 0xa, ApplyEnd::Applied))?;

        let unread = audit.load();
        assert!(
            matches!(
                &unread,
                Err(ApplyAuditError::NotText { line: 2, cause }) if cause.valid_up_to() == 1
            ),
            "{unread:?}"
        );
        Ok(())
    }

    #[test]
    fn a_line_cut_short_in_the_middle_of_a_character_is_skipped_like_any_cut_short_line(
    ) -> TestResult {
        for read in READERS {
            a_line_cut_short_in_the_middle_of_a_character_is_skipped_like_any_cut_short_line_by(
                read,
            )?;
        }
        Ok(())
    }

    fn a_line_cut_short_in_the_middle_of_a_character_is_skipped_like_any_cut_short_line_by(
        read: Reader,
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        let before = ended("j1", 0xa, ApplyEnd::Applied);
        audit.append(&before)?;
        let half_a_character = "{\"at_ms\":2,\"job_id\":\"j\u{e9}".as_bytes();
        let (cut, _the_rest_of_it) = half_a_character.split_at(half_a_character.len() - 1);
        std::fs::OpenOptions::new()
            .append(true)
            .open(audit.path())?
            .write_all(cut)?;
        assert_eq!(read(&audit)?, vec![before.clone()]);

        let after = ended("j3", 0xa, ApplyEnd::NothingSent);
        audit.append(&after)?;
        assert_eq!(read(&audit)?, vec![before, after]);
        Ok(())
    }

    #[test]
    fn no_more_than_the_limit_is_read_and_a_longer_file_is_refused_whole() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        let only = ended("j1", 0xa, ApplyEnd::Applied);
        audit.append(&only)?;
        let so_far = usize::try_from(std::fs::metadata(audit.path())?.len())?;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(audit.path())?;
        file.write_all(&vec![b'\n'; APPLY_AUDIT_READ_LIMIT - so_far])?;
        assert_eq!(
            audit.load()?,
            vec![only.clone()],
            "a file of exactly the limit is read"
        );

        file.write_all(b"\n")?;
        let refused = audit.load();
        assert!(
            matches!(
                refused,
                Err(ApplyAuditError::Read(ReadRefused::TooLong {
                    limit: APPLY_AUDIT_READ_LIMIT
                }))
            ),
            "{refused:?}"
        );
        audit.append(&only)?;
        assert!(
            audit.load().is_err(),
            "it is still appended to, and still not read"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_the_daemons_alone_and_a_link_at_its_place_is_neither_written_nor_read(
    ) -> TestResult {
        for read in READERS {
            the_file_is_the_daemons_alone_and_a_link_at_its_place_is_neither_written_nor_read_by(
                read,
            )?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn the_file_is_the_daemons_alone_and_a_link_at_its_place_is_neither_written_nor_read_by(
        read: Reader,
    ) -> TestResult {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        let entry = ended("j1", 0xa, ApplyEnd::Applied);
        audit.append(&entry)?;
        let mode = std::fs::metadata(audit.path())?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let as_it_was = std::fs::read(audit.path())?;
        std::fs::set_permissions(audit.path(), std::fs::Permissions::from_mode(0o644))?;
        let refused = audit.append(&entry);
        assert!(
            matches!(
                refused,
                Err(ApplyAuditError::Append(AppendRefused::NotPrivate(0o644)))
            ),
            "{refused:?}"
        );
        assert_eq!(std::fs::read(audit.path())?, as_it_was);

        let elsewhere = tempfile::tempdir()?;
        let target = elsewhere.path().join("target");
        std::fs::write(&target, serde_json::to_string(&entry)?)?;
        let as_it_was = std::fs::read(&target)?;
        let linked = tempfile::tempdir()?;
        std::os::unix::fs::symlink(&target, linked.path().join(APPLY_AUDIT_FILE))?;
        let through_a_link = ApplyAudit::new(linked.path());
        assert!(through_a_link.append(&entry).is_err());
        assert_eq!(
            std::fs::read(&target)?,
            as_it_was,
            "nothing was written through it"
        );
        let read = read(&through_a_link);
        assert!(
            matches!(read, Err(ApplyAuditError::Read(ReadRefused::NotAFile))),
            "nothing is read through it: {read:?}"
        );
        Ok(())
    }
}
