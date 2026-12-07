//! Named discards for kxprovd (coding rule: every intentional drop states its reason).

use std::path::Path;
use std::sync::mpsc::SyncSender;

use tokio::sync::oneshot;

use crate::apply::lock_on_apply_failure;
use crate::atomic_write::Removal;
use crate::audit::{AuditEntry, AuditLog};
use crate::journal::{Journal, JournalEntry};
use crate::locked::LockedStore;
use crate::queue::JobOutcome;
use crate::sim_mark::SimMarkStore;
use crate::transition::TransitionBlockStore;
use kxtd1232::Client;

/// Process id still uniquifies the temp path if getrandom fails.
pub fn fill_atomic_temp_nonce(out: &mut [u8; 8]) {
    let _ = getrandom::fill(out);
}

/// After successful table I/O the port lease ends on drop; END BINARY is session hygiene.
pub fn end_kxtd_session_binary<T: kxtd1232::Transport>(client: &mut Client<T>) {
    let _ = client.end_binary();
}

/// Append-only audit; the caller already chose the operational outcome.
pub fn audit_append_nonblocking(audit: &AuditLog, entry: AuditEntry) {
    let _ = audit.append(&entry);
}

/// The apply job has ended as it has, whether or not that could be written down. An
/// entry that is not written is said in the log, and `apply_status` then tells of that
/// job only what the write log holds of it.
pub fn apply_audit_append_best_effort(
    audit: &crate::apply_audit::ApplyAudit,
    write_log: &crate::write_log::WriteLog,
    entry: crate::apply_audit::ApplyJobEnded,
) {
    let (job_id, end) = (entry.job_id.clone(), entry.end);
    if let Err(e) = audit.append_placed(write_log, entry) {
        tracing::error!(
            error = %e,
            job_id = %job_id,
            end = ?end,
            "the end of an apply job was not written to the apply audit"
        );
    }
}

/// Gives the end of an apply job to the apply audit, as
/// [`apply_audit_append_best_effort`] does, and gives what the job then leaves the
/// queue with. This is the one place an apply job's [`EndRecorded`] is made, so a job
/// cannot leave the queue before its end has been given to the audit.
///
/// [`EndRecorded`]: crate::queue::EndRecorded
pub fn the_end_of_an_apply_job_recorded(
    audit: &crate::apply_audit::ApplyAudit,
    write_log: &crate::write_log::WriteLog,
    entry: crate::apply_audit::ApplyJobEnded,
) -> crate::queue::EndRecorded {
    apply_audit_append_best_effort(audit, write_log, entry);
    crate::queue::EndRecorded::in_the_apply_audit()
}

/// Persist `alert_sent` after the warn line; status polling stays best-effort if disk fails.
pub fn mark_locked_alert_sent_best_effort(locked: &LockedStore) {
    let _ = locked.mark_alert_sent();
}

/// Live verify succeeded; a stale block file is harmless but clear is attempted.
pub fn transition_clear_after_verified_production(store: &TransitionBlockStore) {
    let _ = store.clear();
}

/// The HTTP client may disconnect before the worker finishes the job.
pub fn send_job_outcome_best_effort(tx: oneshot::Sender<JobOutcome>, outcome: JobOutcome) {
    let _ = tx.send(outcome);
}

/// LOCKED is recorded when apply post-steps fail; the job is already returning an error.
pub fn lock_on_apply_failure_best_effort(locked: &LockedStore, reason: &str, job_id: &str) {
    if let Err(e) = lock_on_apply_failure(locked, reason, job_id) {
        tracing::error!(
            reason = %reason,
            job_id,
            error = %e,
            "failed to persist LOCKED after apply post-step failure"
        );
    }
}

/// Backup proceeds when journal append fails; replay may not see this operation.
pub fn journal_append_best_effort(journal: &Journal, entry: JournalEntry) {
    let _ = journal.append(&entry);
}

/// Truncate after a successful backup; a full journal only affects replay diagnostics.
pub fn journal_truncate_best_effort(journal: &Journal) {
    let _ = journal.truncate();
}

/// Remove leftover paths when the primary error is already returned.
pub fn remove_file_best_effort(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Drop stale simulator mark files before serving; failure leaves a harmless marker.
pub fn sim_mark_clear_stale_on_boot(store: &SimMarkStore) {
    let _ = store.clear_if_stale();
}

/// Startup failed before ready; the parent may already have timed out.
pub fn daemon_ready_send_failure(tx: &SyncSender<Result<(), String>>, err: String) {
    let _ = tx.send(Err(err));
}

/// Transition alert fired; persisting `alert_sent` avoids duplicate warns only.
pub fn transition_alert_sent_persist_best_effort(path: &Path, bytes: &[u8]) {
    let _ = std::fs::write(path, bytes);
}

/// Prune keeps the newest backups. The metadata goes first, its directory is synced,
/// and the images go only once the metadata is gone for good, so a prune that stops
/// halfway, or a crash in the middle of one, never leaves metadata without its image.
/// `images` is every place an image of the backup's id can be: the one its metadata
/// names, and any file of another kind that an earlier save left beside it. A file
/// that stays is logged where its removal failed, and a backup that is still listed is
/// tried again by the next prune.
pub fn remove_pruned_backup_best_effort(images: &[std::path::PathBuf], meta: &Path) {
    if crate::atomic_write::remove_committed(meta) == Removal::Gone {
        for image in images {
            let _ = crate::atomic_write::remove_if_present(image);
        }
    }
}

/// The caller has already failed, or already has its answer. A file that could not be
/// removed is logged by `remove_if_present` and stays where it is; nothing reads it.
pub fn remove_leftover_best_effort(path: &Path) {
    let _ = crate::atomic_write::remove_if_present(path);
}

/// Drop closes the fifo read fd; EINTR/EBADF on close are harmless during probe teardown.
pub fn close_fifo_read_fd_best_effort(fd: nix::libc::c_int) {
    let _ = nix::unistd::close(fd);
}

/// Stale or wrong-build sim marks are removed best-effort during read/clear.
pub fn remove_stale_sim_mark_best_effort(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::remove_pruned_backup_best_effort;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn a_pruned_backup_is_removed_whole_with_every_image_of_its_id() -> TestResult {
        let dir = tempfile::tempdir()?;
        let images = [
            dir.path().join("0123456789abcdef.dbh"),
            dir.path().join("0123456789abcdef.wire"),
        ];
        let meta = dir.path().join("0123456789abcdef.meta");
        for image in &images {
            std::fs::write(image, b"image")?;
        }
        std::fs::write(&meta, b"metadata")?;
        let syncs_before = crate::atomic_write::observed::directory_syncs(dir.path());
        remove_pruned_backup_best_effort(&images, &meta);
        for image in &images {
            assert!(!image.exists(), "{}", image.display());
        }
        assert!(!meta.exists());
        assert_eq!(
            crate::atomic_write::observed::directory_syncs(dir.path()) - syncs_before,
            1,
            "the directory is synced once, after the metadata is removed"
        );
        Ok(())
    }

    #[test]
    fn a_pruned_backup_with_one_image_is_removed_whole() -> TestResult {
        let dir = tempfile::tempdir()?;
        let images = [
            dir.path().join("0123456789abcdef.dbh"),
            dir.path().join("0123456789abcdef.wire"),
        ];
        let meta = dir.path().join("0123456789abcdef.meta");
        let [_not_there, only_image] = &images;
        std::fs::write(only_image, b"image")?;
        std::fs::write(&meta, b"metadata")?;
        remove_pruned_backup_best_effort(&images, &meta);
        assert!(!only_image.exists());
        assert!(!meta.exists());
        Ok(())
    }

    #[test]
    fn pruned_images_stay_while_their_metadata_cannot_be_removed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let images = [
            dir.path().join("0123456789abcdef.dbh"),
            dir.path().join("0123456789abcdef.wire"),
        ];
        let cannot_be_removed = dir.path().join("0123456789abcdef.meta");
        for image in &images {
            std::fs::write(image, b"image")?;
        }
        std::fs::create_dir(&cannot_be_removed)?;
        remove_pruned_backup_best_effort(&images, &cannot_be_removed);
        for image in &images {
            assert_eq!(std::fs::read(image)?, b"image", "{}", image.display());
        }
        assert!(cannot_be_removed.is_dir());
        Ok(())
    }

    #[test]
    fn pruned_images_go_when_their_metadata_was_already_gone() -> TestResult {
        let dir = tempfile::tempdir()?;
        let images = [
            dir.path().join("0123456789abcdef.dbh"),
            dir.path().join("0123456789abcdef.wire"),
        ];
        for image in &images {
            std::fs::write(image, b"image")?;
        }
        remove_pruned_backup_best_effort(&images, &dir.path().join("0123456789abcdef.meta"));
        for image in &images {
            assert!(!image.exists(), "{}", image.display());
        }
        Ok(())
    }
}
