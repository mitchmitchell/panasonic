//! Closing what an earlier run of the daemon left open in the write log.
//!
//! An apply or a restore whose job was cut off has an intent in the write log and no
//! end. The daemon gives each its end in two places: when it starts, before it serves
//! a job, and in its worker, before a restore and before each apply, for a daemon that
//! runs on. Both do it here, so that both also tell the apply audit.

use kxprov_api::{DiffHash, PlanId};

use crate::apply_audit::{ApplyAudit, ApplyJobEnded};
use crate::time::now_ms;
use crate::write_log::{OpenApply, Opened, WriteLog, WriteLogError};

/// Why not everything the write log held open was closed. What was closed before the
/// failure stays closed, and the rest is open for the next attempt.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NotClosed<L> {
    /// The daemon could not be locked for an apply that logged a write. That apply is
    /// still open: it is not closed while the daemon is not locked for it.
    #[error("the daemon could not be locked for an apply that logged a write")]
    NotLocked(#[source] L),
    /// The write log could not be read, or an end could not be written to it.
    #[error("the write log could not be read, or an end could not be written to it")]
    WriteLog(#[source] WriteLogError),
}

/// Gives every apply and every restore the write log holds open its end, oldest first.
/// Says whether the daemon was locked for any of them.
///
/// For each one, in this order:
///
/// 1. `lock`, if it logged a write intent ([`OpenApply::locks`]): a frame of it may
///    have been sent, and the daemon is locked before anything says the apply is over.
/// 2. Its end in the write log.
/// 3. For an apply, its end in the apply audit, so that the audit holds the end of
///    every apply the daemon closed and `apply_status` can go by the audit's own order.
///    A restore is no apply of a plan, and the audit is told nothing of it.
///
/// The audit is told only once the write log has taken the end. As everywhere, an
/// entry that cannot be appended is said in the log and stops nothing: the apply is
/// then closed in the write log with no entry in the audit, and `apply_status` tells
/// it from the write log.
///
/// A closed apply is no longer open, so doing this twice adds nothing.
///
/// # Errors
///
/// [`NotClosed::NotLocked`] with what `lock` gave, and [`NotClosed::WriteLog`] where
/// the write log could not be read or did not take an end. Neither leaves an entry in
/// the audit for the apply it failed on.
pub fn close_all<L>(
    write_log: &WriteLog,
    audit: &ApplyAudit,
    mut lock: impl FnMut(&OpenApply) -> Result<(), L>,
) -> Result<bool, NotClosed<L>> {
    let open = write_log.open_applies().map_err(NotClosed::WriteLog)?;
    let mut locked = false;
    for apply in &open {
        if apply.locks() {
            lock(apply).map_err(NotClosed::NotLocked)?;
            locked = true;
        }
        write_log.close(apply).map_err(NotClosed::WriteLog)?;
        if let Some(ended) = the_end_of(apply) {
            crate::discard::apply_audit_append_best_effort(audit, write_log, ended);
        }
    }
    Ok(locked)
}

/// The entry the apply audit is to hold for `closed`, for an apply. `None` for a
/// restore. `None` also for an apply whose intent names its plan by something that is
/// not a plan id: the audit names a plan only by its id, and the gap is said in the log.
fn the_end_of(closed: &OpenApply) -> Option<ApplyJobEnded> {
    let Opened::Apply {
        plan_id,
        diff_hash,
        by,
        b0,
    } = &closed.what
    else {
        return None;
    };
    let Ok(plan_id) = plan_id.parse::<PlanId>() else {
        tracing::error!(
            job_id = %closed.owner.job_id,
            apply_id = %closed.owner.apply_id,
            "an apply was closed whose intent names no plan id: it is not in the apply audit"
        );
        return None;
    };
    Some(ApplyJobEnded {
        at_ms: now_ms(),
        job_id: closed.owner.job_id.clone(),
        plan_id,
        diff_hash: DiffHash(diff_hash.clone()),
        profile: closed.owner.profile,
        line: closed.owner.line,
        end: closed.end,
        code: None,
        apply_id: Some(closed.owner.apply_id.clone()),
        after: None,
        by: by.clone(),
        b0_recorded: b0.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::{close_all, NotClosed};
    use crate::apply_audit::{ApplyAudit, ApplyJobEnded};
    use crate::principal::{Principal, RecordedPrincipal};
    use crate::write_log::{ApplyEnd, WriteEvent, WriteLog, WriteLogError, WriteTarget};
    use kxprov_api::{BackupLine, DiffHash, PlanId, Profile, TokenId};
    use std::convert::Infallible;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn the_plan() -> PlanId {
        PlanId::from_bytes([0x5a; 16])
    }

    fn the_writer() -> RecordedPrincipal {
        RecordedPrincipal::from(&Principal::Token(TokenId("writer".into())))
    }

    fn target() -> WriteTarget {
        WriteTarget {
            table: 0x25,
            record: 1,
            word: 0,
            words: 1,
        }
    }

    /// An apply of the plan named `plan_id` that the job `job_id` began and did not end,
    /// with a write intent if it `wrote`. Gives the id the write log gave it.
    fn an_open_apply_of(
        log: &WriteLog,
        plan_id: &str,
        job_id: &str,
        wrote: bool,
    ) -> Result<String, WriteLogError> {
        let apply = log.start_apply(job_id, Profile::Prod, BackupLine::Serial)?;
        apply.record(WriteEvent::ApplyIntent {
            plan_id: plan_id.to_owned(),
            diff_hash: "the hash".to_owned(),
            by: Some(the_writer()),
            approved_by: None,
            b0: None,
        })?;
        if wrote {
            apply.record(WriteEvent::WriteIntent { target: target() })?;
        }
        Ok(apply.apply_id().to_owned())
    }

    fn an_open_apply(log: &WriteLog, job_id: &str, wrote: bool) -> Result<String, WriteLogError> {
        an_open_apply_of(log, the_plan().as_str(), job_id, wrote)
    }

    fn an_open_restore(log: &WriteLog, job_id: &str) -> Result<String, WriteLogError> {
        let restore = log.start_apply(job_id, Profile::Prod, BackupLine::Serial)?;
        restore.record(WriteEvent::RestoreIntent {
            target: target(),
            b0_id: "b".to_owned(),
        })?;
        Ok(restore.apply_id().to_owned())
    }

    /// The end each apply and each restore has in the write log, by the id of its job,
    /// in the order the ends were written.
    fn ends_in(log: &WriteLog) -> Result<Vec<(String, ApplyEnd)>, WriteLogError> {
        Ok(log
            .load()?
            .into_iter()
            .filter_map(|entry| match entry.event {
                WriteEvent::ApplyOutcome { end, .. } => Some((entry.owner.job_id, end)),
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

    /// The entry the audit is to hold for the apply of the plan that the job `job_id`
    /// left open and that was closed as `end`, with the time `at_ms`.
    fn closed_as(job_id: &str, apply_id: &str, end: ApplyEnd, at_ms: u64) -> ApplyJobEnded {
        ApplyJobEnded {
            at_ms,
            job_id: job_id.to_owned(),
            plan_id: the_plan(),
            diff_hash: DiffHash("the hash".to_owned()),
            profile: Profile::Prod,
            line: BackupLine::Serial,
            end,
            code: None,
            apply_id: Some(apply_id.to_owned()),
            after: None,
            by: Some(the_writer()),
            b0_recorded: None,
        }
    }

    fn no_lock_is_needed(apply: &crate::write_log::OpenApply) -> Result<(), String> {
        Err(format!("asked to lock for {}", apply.owner.job_id))
    }

    #[test]
    fn each_one_is_locked_for_if_it_wrote_then_closed_and_then_an_apply_is_told_to_the_audit(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        let wrote_nothing = an_open_apply(&log, "j1", false)?;
        let wrote = an_open_apply(&log, "j2", true)?;
        an_open_restore(&log, "j3")?;
        let mut locked_for: Vec<(String, usize, usize)> = Vec::new();

        let locked = close_all(&log, &audit, |apply| {
            locked_for.push((
                apply.owner.job_id.clone(),
                ends_in(&log)?.len(),
                audit.load()?.len(),
            ));
            Ok::<(), Box<dyn std::error::Error>>(())
        });

        assert!(matches!(locked, Ok(true)), "{locked:?}");
        assert_eq!(
            locked_for,
            [("j2".to_owned(), 1, 1), ("j3".to_owned(), 2, 2)],
            "the lock comes before the end of the one it is for, in the write log and \
             in the audit, and one that wrote nothing asks for none"
        );
        assert_eq!(
            ends_in(&log)?,
            [
                ("j1".to_owned(), ApplyEnd::Unterminated),
                ("j2".to_owned(), ApplyEnd::CutShort),
                ("j3".to_owned(), ApplyEnd::CutShort),
            ]
        );
        let entries = audit.load()?;
        let at: Vec<u64> = entries.iter().map(|entry| entry.at_ms).collect();
        assert!(at.iter().all(|at_ms| *at_ms > 0), "{entries:?}");
        assert_eq!(
            entries,
            [
                closed_as("j1", &wrote_nothing, ApplyEnd::Unterminated, at[0]),
                closed_as("j2", &wrote, ApplyEnd::CutShort, at[1]),
            ],
            "the two applies, each under its own id with what its intent said, and \
             nothing of the restore"
        );

        let again = close_all(&log, &audit, no_lock_is_needed);
        assert!(matches!(again, Ok(false)), "{again:?}");
        assert_eq!(ends_in(&log)?.len(), 3, "nothing is closed twice");
        assert_eq!(audit.load()?, entries, "and nothing is told twice");
        Ok(())
    }

    #[test]
    fn a_closed_apply_is_audited_with_the_b0_its_intent_recorded() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        let open = log.start_apply("j1", Profile::Prod, BackupLine::Serial)?;
        open.record(WriteEvent::ApplyIntent {
            plan_id: the_plan().as_str().to_owned(),
            diff_hash: "the hash".to_owned(),
            by: Some(the_writer()),
            approved_by: None,
            b0: Some(crate::write_log::RestorePoint {
                backup_id: "b-of-the-intent".to_owned(),
                sha256: "5".repeat(64),
                tables_sha256: None,
                profile: Profile::Prod,
                line: BackupLine::Serial,
            }),
        })?;
        let apply_id = open.apply_id().to_owned();

        assert!(matches!(
            close_all(&log, &audit, no_lock_is_needed),
            Ok(false)
        ));

        let entries = audit.load()?;
        let at_ms = entries.first().map_or(0, |entry| entry.at_ms);
        assert_eq!(
            entries,
            [ApplyJobEnded {
                b0_recorded: Some("b-of-the-intent".to_owned()),
                ..closed_as("j1", &apply_id, ApplyEnd::Unterminated, at_ms)
            }]
        );
        Ok(())
    }

    #[test]
    fn with_nothing_open_nothing_is_written() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        let ended = log.start_apply("j1", Profile::Prod, BackupLine::Serial)?;
        ended.record(WriteEvent::ApplyIntent {
            plan_id: the_plan().as_str().to_owned(),
            diff_hash: "the hash".to_owned(),
            by: None,
            approved_by: None,
            b0: None,
        })?;
        ended.ended(ApplyEnd::Applied, None)?;
        let before = std::fs::read_to_string(log.path())?;

        let locked = close_all(&log, &audit, no_lock_is_needed);

        assert!(matches!(locked, Ok(false)), "{locked:?}");
        assert_eq!(std::fs::read_to_string(log.path())?, before);
        assert!(!audit.path().exists());
        Ok(())
    }

    #[test]
    fn an_open_restore_alone_is_closed_and_the_audit_is_not_made() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        an_open_restore(&log, "j1")?;

        let locked = close_all(&log, &audit, |_| Ok::<(), Infallible>(()));

        assert!(matches!(locked, Ok(true)), "{locked:?}");
        assert_eq!(ends_in(&log)?, [("j1".to_owned(), ApplyEnd::CutShort)]);
        assert!(!audit.path().exists(), "a restore is no apply of a plan");
        Ok(())
    }

    #[test]
    fn one_that_cannot_be_locked_for_stays_open_and_is_not_in_the_audit() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        let before_it = an_open_apply(&log, "j1", false)?;
        an_open_apply(&log, "j2", true)?;
        an_open_apply(&log, "j3", false)?;

        let refused = close_all(&log, &audit, |_| Err("the lock was not recorded"));

        assert!(
            matches!(
                refused,
                Err(NotClosed::NotLocked("the lock was not recorded"))
            ),
            "{refused:?}"
        );
        assert_eq!(
            ends_in(&log)?,
            [("j1".to_owned(), ApplyEnd::Unterminated)],
            "the one before it was closed, and it and the one after it are open"
        );
        let entries = audit.load()?;
        assert_eq!(
            entries
                .iter()
                .map(|e| e.job_id.as_str())
                .collect::<Vec<_>>(),
            ["j1"]
        );
        assert_eq!(entries[0].apply_id.as_deref(), Some(before_it.as_str()));
        Ok(())
    }

    #[test]
    fn an_end_the_write_log_does_not_take_leaves_no_entry_in_the_audit() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        an_open_apply(&log, "j1", false)?;
        an_open_apply(&log, "j2", false)?;

        let refused_appends = crate::write_log::refused::refuse_appends_after(log.path(), 0);
        let refused = close_all(&log, &audit, no_lock_is_needed);
        drop(refused_appends);

        assert!(
            matches!(refused, Err(NotClosed::WriteLog(_))),
            "{refused:?}"
        );
        assert!(ends_in(&log)?.is_empty());
        assert!(
            !audit.path().exists(),
            "the audit is told of an end only once the write log holds it"
        );

        let refused_appends = crate::write_log::refused::refuse_appends_after(log.path(), 1);
        let refused = close_all(&log, &audit, no_lock_is_needed);
        drop(refused_appends);

        assert!(
            matches!(refused, Err(NotClosed::WriteLog(_))),
            "{refused:?}"
        );
        assert_eq!(ends_in(&log)?, [("j1".to_owned(), ApplyEnd::Unterminated)]);
        assert_eq!(
            audit
                .load()?
                .iter()
                .map(|e| e.job_id.as_str())
                .collect::<Vec<_>>(),
            ["j1"],
            "the one that was closed is told, and the one that was not is not"
        );
        Ok(())
    }

    #[test]
    fn a_write_log_that_does_not_read_closes_nothing_and_tells_the_audit_nothing() -> TestResult {
        use std::io::Write as _;
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        an_open_apply(&log, "j1", true)?;
        let mut file = std::fs::OpenOptions::new().append(true).open(log.path())?;
        file.write_all(b"{\"at_ms\":\"not a time\"}\n")?;
        let before = std::fs::read_to_string(log.path())?;

        let refused = close_all(&log, &audit, no_lock_is_needed);

        assert!(
            matches!(refused, Err(NotClosed::WriteLog(_))),
            "{refused:?}"
        );
        assert_eq!(std::fs::read_to_string(log.path())?, before);
        assert!(!audit.path().exists());
        Ok(())
    }

    #[test]
    fn an_entry_the_audit_does_not_take_stops_nothing_and_is_said_in_the_log() -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        an_open_apply(&log, "j1", true)?;
        an_open_apply(&log, "j2", false)?;
        std::fs::create_dir(audit.path())?;
        let mut locked_for = Vec::new();

        let (locked, said) = crate::test_log::logged(|| {
            close_all(&log, &audit, |apply| {
                locked_for.push(apply.owner.job_id.clone());
                Ok::<(), Infallible>(())
            })
        });

        assert!(matches!(locked, Ok(true)), "{locked:?}");
        assert_eq!(locked_for, ["j1"]);
        assert_eq!(
            ends_in(&log)?,
            [
                ("j1".to_owned(), ApplyEnd::CutShort),
                ("j2".to_owned(), ApplyEnd::Unterminated),
            ],
            "both are closed where the daemon reads what it may do next"
        );
        assert!(audit.path().is_dir());
        for job_id in ["j1", "j2"] {
            assert!(
                said.lines().any(|line| line.contains("ERROR")
                    && line.contains("was not written to the apply audit")
                    && line.contains(&format!("job_id={job_id}"))),
                "{job_id}: {said}"
            );
        }
        Ok(())
    }

    #[test]
    fn an_apply_whose_intent_names_no_plan_id_is_closed_and_said_to_be_out_of_the_audit(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let log = WriteLog::new(dir.path());
        let audit = ApplyAudit::new(dir.path());
        let named_otherwise = an_open_apply_of(&log, "not the id of a plan", "j1", false)?;
        let of_the_plan = an_open_apply(&log, "j2", false)?;

        let (locked, said) = crate::test_log::logged(|| close_all(&log, &audit, no_lock_is_needed));

        assert!(matches!(locked, Ok(false)), "{locked:?}");
        assert_eq!(
            ends_in(&log)?,
            [
                ("j1".to_owned(), ApplyEnd::Unterminated),
                ("j2".to_owned(), ApplyEnd::Unterminated),
            ]
        );
        let entries = audit.load()?;
        assert_eq!(
            entries
                .iter()
                .map(|e| e.apply_id.as_deref())
                .collect::<Vec<_>>(),
            [Some(of_the_plan.as_str())]
        );
        assert!(
            said.lines().any(|line| line.contains("ERROR")
                && line.contains("names no plan id")
                && line.contains(&format!("apply_id={named_otherwise}"))),
            "{said}"
        );
        assert!(
            !said.contains("not the id of a plan"),
            "what the intent held in place of an id is not put in the log: {said}"
        );
        Ok(())
    }
}
