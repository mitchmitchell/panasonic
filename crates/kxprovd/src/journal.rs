//! Write-ahead journal for crash recovery (replay before any job on startup).

use crate::apply_audit::ApplyAudit;
use crate::locked::LockedStore;
use crate::open_applies::NotClosed;
use crate::write_log::{WriteLog, WriteLogError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JournalError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("orphan temp backup")]
    OrphanTemp,
    #[error("an apply was cut short and LOCKED could not be recorded: {0}")]
    LockNotRecorded(#[source] crate::locked::LockedError),
    #[error("the write log could not be read, or an apply left open in it closed: {0}")]
    WriteLogNotReconciled(#[source] WriteLogError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JournalEntry {
    BackupStart {
        job_id: String,
        temp_path: String,
    },
    BackupCommit {
        job_id: String,
        backup_id: String,
    },
    ApplyStart {
        job_id: String,
        plan_id: String,
        diff_hash: String,
        backup_id: String,
        /// The full sha256 of the backup named by `backup_id`. Empty when there was no
        /// backup. Defaults when reading a journal written before this field existed.
        #[serde(default)]
        backup_sha256: String,
    },
    ApplyAbort {
        job_id: String,
    },
    /// A backup that ended without being saved, or that recovery found unfinished. It
    /// closes the backup's `BackupStart` and says nothing about any write.
    BackupAbort {
        job_id: String,
    },
}

/// What recovery found unfinished in a journal: the last backup and the last apply that
/// were started and never closed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Unfinished {
    /// The job id and the temporary file of a backup.
    backup: Option<(String, String)>,
    /// The job id of an apply.
    apply: Option<String>,
}

impl Unfinished {
    fn of(entries: &[JournalEntry]) -> Self {
        let mut found = Self::default();
        for e in entries {
            match e {
                JournalEntry::BackupStart { job_id, temp_path } => {
                    found.backup = Some((job_id.clone(), temp_path.clone()));
                }
                JournalEntry::BackupCommit { .. } | JournalEntry::BackupAbort { .. } => {
                    found.backup = None;
                }
                JournalEntry::ApplyStart { job_id, .. } => found.apply = Some(job_id.clone()),
                JournalEntry::ApplyAbort { .. } => found.apply = None,
            }
        }
        found
    }

    /// The entries recovery closes these with: a backup by [`JournalEntry::BackupAbort`]
    /// under its own job id, an apply by [`JournalEntry::ApplyAbort`].
    fn closing_entries(&self) -> Vec<JournalEntry> {
        let backup = self
            .backup
            .iter()
            .map(|(job_id, _)| JournalEntry::BackupAbort {
                job_id: job_id.clone(),
            });
        let apply = self.apply.iter().map(|job_id| JournalEntry::ApplyAbort {
            job_id: job_id.clone(),
        });
        backup.chain(apply).collect()
    }
}

pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("journal.jsonl"),
        }
    }

    pub fn append(&self, entry: &JournalEntry) -> Result<(), JournalError> {
        let line = serde_json::to_string(entry)?;
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        Ok(())
    }

    pub fn load(&self) -> Result<Vec<JournalEntry>, JournalError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let data = std::fs::read_to_string(&self.path)?;
        let mut out = Vec::new();
        for line in data.lines() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str(line) {
                Ok(e) => out.push(e),
                Err(e) => {
                    let is_last = data.lines().last() == Some(line);
                    if is_last {
                        tracing::warn!("journal: ignoring truncated final line");
                    } else {
                        return Err(e.into());
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn truncate(&self) -> Result<(), JournalError> {
        if self.path.exists() {
            std::fs::write(&self.path, b"")?;
        }
        Ok(())
    }

    /// Replays what was left unfinished, before any job is served.
    ///
    /// An apply that was started and never finished leaves the unit in a state nobody
    /// has checked. The daemon is then locked in `locked`, which has to be the store its
    /// write gates read. Then every apply the write log holds open (an intent with no
    /// end) is given its end, whatever the journal says, since a backup commit empties
    /// the journal: one that logged a write intent is cut short and locks the daemon
    /// first, one that did not is unterminated and locks nothing. The end of each apply
    /// that is closed is also put into `audit`, and a restore's is not
    /// ([`crate::open_applies::close_all`]). Only after that is the
    /// journal closed and emptied. A lock that is already in force keeps what it says,
    /// and is made durable again before the journal goes. A lock file that cannot be read
    /// is written anew. A backup that was never finished loses its temporary file and is
    /// closed as a backup, never as an apply.
    ///
    /// # Errors
    ///
    /// [`JournalError::LockNotRecorded`] when the lock cannot be written or cannot be
    /// made durable, and [`JournalError::WriteLogNotReconciled`] when the write log
    /// cannot be read or an open apply cannot be closed in it. Nothing is appended to the
    /// journal and nothing is removed then, so the next start meets it all again. A
    /// daemon that cannot record LOCKED does not go on to serve unlocked.
    pub fn replay(
        &self,
        locked: &LockedStore,
        write_log: &WriteLog,
        audit: &ApplyAudit,
    ) -> Result<(), JournalError> {
        let unfinished = Unfinished::of(&self.load()?);
        if let Some(job_id) = &unfinished.apply {
            locked
                .lock_for_cut_short_apply(job_id, crate::time::now_ms())
                .map_err(JournalError::LockNotRecorded)?;
        }
        crate::open_applies::close_all(write_log, audit, |apply| {
            locked.lock_for_cut_short_apply(&apply.owner.job_id, crate::time::now_ms())
        })
        .map_err(|not_closed| match not_closed {
            NotClosed::NotLocked(e) => JournalError::LockNotRecorded(e),
            NotClosed::WriteLog(e) => JournalError::WriteLogNotReconciled(e),
        })?;
        if let Some((_, temp)) = &unfinished.backup {
            let p = PathBuf::from(temp);
            if p.exists() {
                std::fs::remove_file(p)?;
            }
        }
        for closing in unfinished.closing_entries() {
            self.append(&closing)?;
        }
        self.truncate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Journal, JournalEntry, JournalError, Unfinished};
    use crate::apply_audit::{ApplyAudit, ApplyJobEnded};
    use crate::locked::LockedStore;
    use crate::principal::{Principal, RecordedPrincipal};
    use crate::write_log::{ApplyEnd, WriteEvent, WriteLog, WriteTarget};
    use kxprov_api::{BackupLine, DiffHash, PlanId, Profile, TokenId};
    use std::path::Path;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn apply_started(job_id: &str) -> JournalEntry {
        JournalEntry::ApplyStart {
            job_id: job_id.into(),
            plan_id: "plan".into(),
            diff_hash: "hash".into(),
            backup_id: "backup".into(),
            backup_sha256: "sha".into(),
        }
    }

    fn journal_text(dir: &Path) -> std::io::Result<String> {
        std::fs::read_to_string(dir.join("journal.jsonl"))
    }

    #[test]
    fn an_old_apply_start_without_backup_sha256_still_loads() -> TestResult {
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join("journal.jsonl"),
            r#"{"kind":"apply_start","job_id":"job-7","plan_id":"plan","diff_hash":"hash","backup_id":"backup"}
"#,
        )?;
        let loaded = Journal::new(dir.path()).load()?;
        assert_eq!(
            loaded,
            [JournalEntry::ApplyStart {
                job_id: "job-7".into(),
                plan_id: "plan".into(),
                diff_hash: "hash".into(),
                backup_id: "backup".into(),
                backup_sha256: String::new(),
            }]
        );
        Ok(())
    }

    #[test]
    fn an_apply_that_was_cut_short_locks_the_store_it_is_given() -> TestResult {
        let dir = tempfile::tempdir()?;
        let journal = Journal::new(dir.path());
        journal.append(&apply_started("job-7"))?;
        let locked = LockedStore::new(dir.path());
        assert!(!locked.load()?.locked);

        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;

        let state = locked.load()?;
        assert!(state.locked);
        assert_eq!(state.job_id.as_deref(), Some("job-7"));
        assert_eq!(state.reason, "recovered incomplete apply after restart");
        assert_eq!(journal_text(dir.path())?, "");
        Ok(())
    }

    #[test]
    fn the_last_apply_decides_and_an_apply_that_was_closed_locks_nothing() -> TestResult {
        let closed = [
            vec![],
            vec![
                apply_started("job-1"),
                JournalEntry::ApplyAbort {
                    job_id: "job-1".into(),
                },
            ],
        ];
        for entries in closed {
            let dir = tempfile::tempdir()?;
            let journal = Journal::new(dir.path());
            for entry in &entries {
                journal.append(entry)?;
            }
            let locked = LockedStore::new(dir.path());
            journal.replay(
                &locked,
                &WriteLog::new(dir.path()),
                &ApplyAudit::new(dir.path()),
            )?;
            assert!(!locked.load()?.locked, "{entries:?}");
            assert!(!dir.path().join("locked.json").exists(), "{entries:?}");
        }

        let dir = tempfile::tempdir()?;
        let journal = Journal::new(dir.path());
        journal.append(&apply_started("job-1"))?;
        journal.append(&JournalEntry::ApplyAbort {
            job_id: "job-1".into(),
        })?;
        journal.append(&apply_started("job-2"))?;
        let locked = LockedStore::new(dir.path());
        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;
        assert_eq!(locked.load()?.job_id.as_deref(), Some("job-2"));
        Ok(())
    }

    #[test]
    fn when_the_lock_cannot_be_written_nothing_is_appended_and_nothing_is_removed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let journal = Journal::new(dir.path());
        let temp = dir.path().join("backup.tmp");
        std::fs::write(&temp, b"half a backup")?;
        journal.append(&JournalEntry::BackupStart {
            job_id: "job-1".into(),
            temp_path: temp.to_string_lossy().into_owned(),
        })?;
        journal.append(&apply_started("job-2"))?;
        let before = journal_text(dir.path())?;
        std::fs::create_dir(dir.path().join("locked.json"))?;
        let locked = LockedStore::new(dir.path());

        let refused = journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        );

        assert!(
            matches!(refused, Err(JournalError::LockNotRecorded(_))),
            "{refused:?}"
        );
        assert_eq!(
            journal_text(dir.path())?,
            before,
            "the unfinished apply has to be there for the next start"
        );
        assert!(
            temp.exists(),
            "nothing is tidied before the lock is recorded"
        );

        std::fs::remove_dir(dir.path().join("locked.json"))?;
        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;
        assert_eq!(locked.load()?.job_id.as_deref(), Some("job-2"));
        assert_eq!(journal_text(dir.path())?, "");
        assert!(!temp.exists());
        Ok(())
    }

    #[test]
    fn a_lock_already_in_force_keeps_its_reason_when_an_apply_was_also_cut_short() -> TestResult {
        let dir = tempfile::tempdir()?;
        let journal = Journal::new(dir.path());
        journal.append(&apply_started("job-2"))?;
        let locked = LockedStore::new(dir.path());
        locked.set_locked("the rollback failed", Some("job-2"), 5)?;
        locked.mark_alert_sent()?;
        let before = locked.load()?;

        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;

        assert_eq!(
            locked.load()?,
            before,
            "the first reason, its job, its time and its alert"
        );
        assert_eq!(journal_text(dir.path())?, "");
        Ok(())
    }

    #[test]
    fn a_lock_that_was_cleared_or_cannot_be_read_is_written_anew() -> TestResult {
        let dir = tempfile::tempdir()?;
        let journal = Journal::new(dir.path());
        let locked = LockedStore::new(dir.path());
        locked.set_locked("an earlier failure", Some("job-1"), 5)?;
        locked.clear()?;
        journal.append(&apply_started("job-2"))?;
        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;
        assert!(locked.load()?.locked);
        assert_eq!(locked.load()?.job_id.as_deref(), Some("job-2"));

        std::fs::write(dir.path().join("locked.json"), b"not json")?;
        assert!(locked.load().is_err());
        journal.append(&apply_started("job-3"))?;
        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;
        assert_eq!(locked.load()?.job_id.as_deref(), Some("job-3"));
        Ok(())
    }

    #[test]
    fn a_lock_that_cannot_be_made_durable_leaves_the_journal_as_it_was() -> TestResult {
        for locked_already in [false, true] {
            let dir = tempfile::tempdir()?;
            let journal = Journal::new(dir.path());
            journal.append(&apply_started("job-2"))?;
            let locked = LockedStore::new(dir.path());
            if locked_already {
                locked.set_locked("the rollback failed", Some("job-2"), 5)?;
            }
            let before = journal_text(dir.path())?;

            let syncs_refused = crate::atomic_write::observed::refuse_syncs_of(dir.path());
            let refused = journal.replay(
                &locked,
                &WriteLog::new(dir.path()),
                &ApplyAudit::new(dir.path()),
            );
            drop(syncs_refused);

            assert!(
                matches!(refused, Err(JournalError::LockNotRecorded(_))),
                "locked already: {locked_already}: {refused:?}"
            );
            assert_eq!(
                journal_text(dir.path())?,
                before,
                "locked already: {locked_already}: the journal proves the apply was cut \
                 short, and stays until the lock is known to be durable"
            );

            journal.replay(
                &locked,
                &WriteLog::new(dir.path()),
                &ApplyAudit::new(dir.path()),
            )?;
            assert!(locked.load()?.locked);
            assert_eq!(journal_text(dir.path())?, "");
        }
        Ok(())
    }

    #[test]
    fn a_backup_that_was_cut_short_loses_its_temporary_file_and_locks_nothing() -> TestResult {
        let dir = tempfile::tempdir()?;
        let journal = Journal::new(dir.path());
        let temp = dir.path().join("backup.tmp");
        std::fs::write(&temp, b"half a backup")?;
        journal.append(&JournalEntry::BackupStart {
            job_id: "job-1".into(),
            temp_path: temp.to_string_lossy().into_owned(),
        })?;
        let locked = LockedStore::new(dir.path());

        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;

        assert!(!temp.exists());
        assert!(!locked.load()?.locked);
        assert_eq!(journal_text(dir.path())?, "");
        Ok(())
    }

    #[test]
    fn recovery_closes_a_backup_as_a_backup_and_an_apply_as_an_apply() {
        let backup_started = JournalEntry::BackupStart {
            job_id: "job-backup".into(),
            temp_path: "/nowhere/job-backup.partial".into(),
        };
        let only_a_backup = Unfinished::of(std::slice::from_ref(&backup_started));
        assert_eq!(
            only_a_backup.closing_entries(),
            [JournalEntry::BackupAbort {
                job_id: "job-backup".into()
            }],
            "an interrupted read is never recorded as a failed write"
        );

        let both = Unfinished::of(&[backup_started.clone(), apply_started("job-apply")]);
        assert_eq!(
            both.closing_entries(),
            [
                JournalEntry::BackupAbort {
                    job_id: "job-backup".into()
                },
                JournalEntry::ApplyAbort {
                    job_id: "job-apply".into()
                },
            ]
        );

        let closed = Unfinished::of(&[
            backup_started,
            JournalEntry::BackupAbort {
                job_id: "job-backup".into(),
            },
        ]);
        assert_eq!(closed, Unfinished::default());
        assert!(closed.closing_entries().is_empty());
    }

    fn the_plan() -> PlanId {
        PlanId::from_bytes([0x5a; 16])
    }

    fn the_writer() -> RecordedPrincipal {
        RecordedPrincipal::from(&Principal::Token(TokenId("writer".into())))
    }

    /// The one entry the apply audit is to hold: the end the daemon gave the apply
    /// `apply_id` that [`an_open_apply`] left open under `job_id`.
    fn the_one_end(
        dir: &Path,
        job_id: &str,
        apply_id: &str,
        end: ApplyEnd,
    ) -> Result<Vec<ApplyJobEnded>, Box<dyn std::error::Error>> {
        let at_ms = ApplyAudit::new(dir)
            .load()?
            .first()
            .map(|entry| entry.at_ms)
            .filter(|at_ms| *at_ms > 0)
            .ok_or("no entry with a time")?;
        Ok(vec![ApplyJobEnded {
            at_ms,
            job_id: job_id.to_owned(),
            plan_id: the_plan(),
            diff_hash: DiffHash("hash".into()),
            profile: Profile::Prod,
            line: BackupLine::Serial,
            end,
            code: None,
            apply_id: Some(apply_id.to_owned()),
            after: None,
            by: Some(the_writer()),
            b0_recorded: None,
        }])
    }

    fn an_open_apply(
        dir: &Path,
        job_id: &str,
        wrote: bool,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let log = WriteLog::new(dir);
        let apply = log.start_apply(job_id, Profile::Prod, BackupLine::Serial)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: the_plan().as_str().to_owned(),
            diff_hash: "hash".into(),
            by: Some(the_writer()),
            approved_by: None,
            b0: None,
        })?;
        if wrote {
            apply.record(WriteEvent::WriteIntent {
                target: WriteTarget {
                    table: 0x25,
                    record: 1,
                    word: 0,
                    words: 1,
                },
            })?;
        }
        Ok(apply.apply_id().to_string())
    }

    fn ends_of(dir: &Path, apply_id: &str) -> Result<Vec<ApplyEnd>, Box<dyn std::error::Error>> {
        Ok(WriteLog::new(dir)
            .load()?
            .into_iter()
            .filter(|entry| entry.owner.apply_id == apply_id)
            .filter_map(|entry| match entry.event {
                WriteEvent::ApplyOutcome { end, .. } => Some(end),
                WriteEvent::ApplyIntent { .. }
                | WriteEvent::WriteIntent { .. }
                | WriteEvent::WriteVerified { .. }
                | WriteEvent::RestoreIntent { .. }
                | WriteEvent::RestoreVerified { .. }
                | WriteEvent::RollbackIntent { .. }
                | WriteEvent::RollbackVerified { .. }
                | WriteEvent::B1Digest { .. } => None,
            })
            .collect())
    }

    #[test]
    fn an_open_apply_that_wrote_is_cut_short_and_locks_though_the_journal_was_emptied() -> TestResult
    {
        let dir = tempfile::tempdir()?;
        let apply_id = an_open_apply(dir.path(), "j1", true)?;
        let journal = Journal::new(dir.path());
        let locked = LockedStore::new(dir.path());
        assert!(journal.load()?.is_empty(), "as after a backup commit");

        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;
        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;

        assert_eq!(ends_of(dir.path(), &apply_id)?, [ApplyEnd::CutShort]);
        let state = locked.load()?;
        assert!(state.locked);
        assert_eq!(state.job_id.as_deref(), Some("j1"));
        assert_eq!(
            ApplyAudit::new(dir.path()).load()?,
            the_one_end(dir.path(), "j1", &apply_id, ApplyEnd::CutShort)?,
            "the audit holds its end once, with what its intent said, and the second \
             start added nothing"
        );
        Ok(())
    }

    #[test]
    fn an_open_intent_that_wrote_nothing_is_unterminated_and_locks_nothing() -> TestResult {
        let dir = tempfile::tempdir()?;
        let apply_id = an_open_apply(dir.path(), "j1", false)?;
        let journal = Journal::new(dir.path());
        let locked = LockedStore::new(dir.path());

        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;
        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;

        assert_eq!(ends_of(dir.path(), &apply_id)?, [ApplyEnd::Unterminated]);
        assert!(!locked.load()?.locked);
        assert_eq!(
            ApplyAudit::new(dir.path()).load()?,
            the_one_end(dir.path(), "j1", &apply_id, ApplyEnd::Unterminated)?
        );
        Ok(())
    }

    #[test]
    fn an_open_restore_is_closed_and_locks_and_the_audit_holds_nothing_of_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let write_log = WriteLog::new(dir.path());
        let restore = write_log.start_apply("j1", Profile::Prod, BackupLine::Serial)?;
        restore.record(WriteEvent::RestoreIntent {
            target: WriteTarget {
                table: 0x25,
                record: 1,
                word: 0,
                words: 1,
            },
            b0_id: "b".into(),
        })?;
        let journal = Journal::new(dir.path());
        let locked = LockedStore::new(dir.path());
        let audit = ApplyAudit::new(dir.path());

        journal.replay(&locked, &write_log, &audit)?;

        assert_eq!(
            ends_of(dir.path(), restore.apply_id())?,
            [ApplyEnd::CutShort]
        );
        assert!(locked.load()?.locked);
        assert!(
            !audit.path().exists(),
            "a restore is no apply of a plan, and the audit is not so much as made for it"
        );
        Ok(())
    }

    #[test]
    fn with_the_audit_out_of_reach_an_open_apply_is_closed_and_the_start_goes_on() -> TestResult {
        let dir = tempfile::tempdir()?;
        let apply_id = an_open_apply(dir.path(), "job-7", true)?;
        let journal = Journal::new(dir.path());
        journal.append(&apply_started("job-7"))?;
        let write_log = WriteLog::new(dir.path());
        let locked = LockedStore::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        std::fs::create_dir(audit.path())?;

        let (replayed, said) =
            crate::test_log::logged(|| journal.replay(&locked, &write_log, &audit));

        replayed?;
        assert_eq!(ends_of(dir.path(), &apply_id)?, [ApplyEnd::CutShort]);
        assert!(locked.load()?.locked);
        assert_eq!(journal_text(dir.path())?, "", "the journal was closed");
        assert!(audit.path().is_dir(), "and the audit has no entry");
        assert!(
            said.contains("ERROR") && said.contains("was not written to the apply audit"),
            "{said}"
        );
        let logged = write_log.logged_applies()?;
        assert_eq!(
            logged
                .iter()
                .map(|apply| (apply.owner.apply_id.as_str(), apply.end))
                .collect::<Vec<_>>(),
            [(apply_id.as_str(), Some(ApplyEnd::CutShort))],
            "what `apply_status` reads of it is in the write log"
        );
        Ok(())
    }

    #[test]
    fn when_the_write_log_cannot_close_an_open_apply_the_journal_stays() -> TestResult {
        let dir = tempfile::tempdir()?;
        let apply_id = an_open_apply(dir.path(), "job-7", true)?;
        let journal = Journal::new(dir.path());
        journal.append(&apply_started("job-7"))?;
        let before = journal_text(dir.path())?;
        let write_log = WriteLog::new(dir.path());
        let locked = LockedStore::new(dir.path());

        let refused_appends = crate::write_log::refused::refuse_appends_after(write_log.path(), 0);
        let refused = journal.replay(&locked, &write_log, &ApplyAudit::new(dir.path()));
        drop(refused_appends);

        assert!(
            matches!(refused, Err(JournalError::WriteLogNotReconciled(_))),
            "{refused:?}"
        );
        assert!(locked.load()?.locked, "the lock goes first");
        assert_eq!(journal_text(dir.path())?, before);
        assert!(
            !ApplyAudit::new(dir.path()).path().exists(),
            "the audit is told of no end the write log did not take"
        );

        journal.replay(&locked, &write_log, &ApplyAudit::new(dir.path()))?;
        assert_eq!(journal_text(dir.path())?, "");
        assert_eq!(ends_of(dir.path(), &apply_id)?, [ApplyEnd::CutShort]);
        assert_eq!(
            ApplyAudit::new(dir.path()).load()?,
            the_one_end(dir.path(), "job-7", &apply_id, ApplyEnd::CutShort)?
        );
        Ok(())
    }

    #[test]
    fn an_open_apply_that_wrote_stays_open_until_its_lock_is_recorded() -> TestResult {
        let dir = tempfile::tempdir()?;
        let apply_id = an_open_apply(dir.path(), "j1", true)?;
        let journal = Journal::new(dir.path());
        std::fs::create_dir(dir.path().join("locked.json"))?;
        let locked = LockedStore::new(dir.path());

        let refused = journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        );

        assert!(
            matches!(refused, Err(JournalError::LockNotRecorded(_))),
            "{refused:?}"
        );
        assert!(ends_of(dir.path(), &apply_id)?.is_empty());
        assert!(!ApplyAudit::new(dir.path()).path().exists());
        std::fs::remove_dir(dir.path().join("locked.json"))?;
        journal.replay(
            &locked,
            &WriteLog::new(dir.path()),
            &ApplyAudit::new(dir.path()),
        )?;
        assert_eq!(ends_of(dir.path(), &apply_id)?, [ApplyEnd::CutShort]);
        assert!(locked.load()?.locked);
        Ok(())
    }
}
