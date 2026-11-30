//! Persisted LOCKED state (cleared only via root `kxprov unlock`).

use kxprov_api::bounded_read::{read_regular_file_not_a_link, ReadRefused};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LockedError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the LOCKED state file was not read: {0}")]
    Refused(#[source] ReadRefused),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LockedState {
    pub locked: bool,
    pub since_ms: u64,
    pub reason: String,
    pub job_id: Option<String>,
    /// LOCKED alert not yet emitted (v2.4 quiet hours).
    #[serde(default)]
    pub alert_sent: bool,
}

/// The reason given for a lock that stands only because the lock file cannot be read.
pub const UNREADABLE_REASON: &str = "the LOCKED state file cannot be read";

/// The reason given for a lock set because an apply was started and never finished.
pub const CUT_SHORT_REASON: &str = "recovered incomplete apply after restart";

/// The most that is read of the lock file. A lock state is a few hundred bytes.
const STATE_LIMIT: usize = 64 * 1024;

pub struct LockedStore {
    path: PathBuf,
    /// Whether the last reading for [`LockedStore::in_force`] failed. A lock file that
    /// stays unreadable is reported once, not at every request that asks.
    unreadable: AtomicBool,
}

impl LockedStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("locked.json"),
            unreadable: AtomicBool::new(false),
        }
    }

    /// The state on file. Only a path with nothing at it is "no lock".
    ///
    /// # Errors
    ///
    /// Anything else that is not a lock state that can be read: a link, wherever it
    /// leads; a directory, a FIFO or a device, none of which is opened; a file longer
    /// than a lock state; a file that cannot be read; or one that is not a lock state.
    /// None of these may pass for "no lock", and [`LockedStore::in_force`] takes each as
    /// a lock.
    pub fn load(&self) -> Result<LockedState, LockedError> {
        match read_regular_file_not_a_link(&self.path, STATE_LIMIT) {
            Ok(data) => Ok(serde_json::from_slice(&data)?),
            Err(ReadRefused::Unreadable(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(LockedState::default())
            }
            Err(refused) => Err(LockedError::Refused(refused)),
        }
    }

    /// The LOCKED state as every write gate takes it. A lock file that cannot be read
    /// is a lock: nobody can say the daemon is free to write, so it is not. That state
    /// has [`UNREADABLE_REASON`] for its reason, and why the file could not be read is
    /// logged, so that whoever unlocks knows the file was bad and not what locked it.
    /// It is logged when the file first fails to read and not again until it has read
    /// well in between, because every request asks. So if the file goes on failing for
    /// another cause, that second cause is not logged.
    pub fn in_force(&self) -> LockedState {
        let read = self.load();
        let news = self.failure_is_news(read.is_err());
        match read {
            Ok(state) => state,
            Err(e) => {
                if news {
                    tracing::warn!(
                        error = %e,
                        "the LOCKED state cannot be read, so the daemon counts as locked"
                    );
                }
                LockedState {
                    locked: true,
                    reason: UNREADABLE_REASON.to_string(),
                    ..LockedState::default()
                }
            }
        }
    }

    /// Notes whether a reading failed, and says whether that is worth reporting: only a
    /// failure that follows a good reading, or is the first reading of all, is.
    fn failure_is_news(&self, failed: bool) -> bool {
        let was_failing = self.unreadable.swap(failed, Ordering::Relaxed);
        failed && !was_failing
    }

    /// Writes `state` so that it survives a crash, or fails. The rename and the sync of
    /// the directory both have to succeed: a lock that may not be there after a crash
    /// has not been recorded.
    fn commit(&self, state: &LockedState) -> Result<(), LockedError> {
        crate::atomic_write::write_committed(&self.path, &serde_json::to_vec_pretty(state)?)?;
        Ok(())
    }

    /// Records LOCKED, durably.
    ///
    /// # Errors
    ///
    /// When the state cannot be written or cannot be made durable. The lock may be on
    /// file all the same, but nothing may rely on it.
    pub fn set_locked(
        &self,
        reason: &str,
        job_id: Option<&str>,
        now_ms: u64,
    ) -> Result<(), LockedError> {
        self.commit(&LockedState {
            locked: true,
            since_ms: now_ms,
            reason: reason.to_string(),
            job_id: job_id.map(str::to_string),
            alert_sent: false,
        })
    }

    /// Records LOCKED for an apply that was started and never finished, durably. A lock
    /// that is already in force keeps its reason, its job, its time and its alert: the
    /// failure that set it says more than "an apply was cut short" does. It is written
    /// again all the same, because the caller is about to empty the journal that proves
    /// the apply was cut short, and a lock found on file is not known to be durable.
    ///
    /// # Errors
    ///
    /// As [`LockedStore::set_locked`].
    pub fn lock_for_cut_short_apply(&self, job_id: &str, now_ms: u64) -> Result<(), LockedError> {
        let state = match self.load() {
            Ok(in_force) if in_force.locked => in_force,
            Ok(_) | Err(_) => LockedState {
                locked: true,
                since_ms: now_ms,
                reason: CUT_SHORT_REASON.to_string(),
                job_id: Some(job_id.to_string()),
                alert_sent: false,
            },
        };
        self.commit(&state)
    }

    /// Clears LOCKED, durably.
    ///
    /// # Errors
    ///
    /// As [`LockedStore::set_locked`].
    pub fn clear(&self) -> Result<(), LockedError> {
        self.commit(&LockedState::default())
    }

    pub fn mark_alert_sent(&self) -> Result<(), LockedError> {
        let mut st = self.load()?;
        if !st.locked {
            return Ok(());
        }
        st.alert_sent = true;
        crate::atomic_write::write(&self.path, &serde_json::to_vec_pretty(&st)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{LockedState, LockedStore, CUT_SHORT_REASON, STATE_LIMIT, UNREADABLE_REASON};
    use crate::atomic_write::observed;
    use crate::test_log::logged;
    use std::path::Path;

    type TestError = Box<dyn std::error::Error>;
    type TestResult = Result<(), TestError>;

    /// Puts something at the lock file's path that is not a lock state.
    type MakeUnreadable = fn(&Path) -> std::io::Result<()>;

    #[test]
    fn the_lock_in_force_is_the_one_on_file_when_it_can_be_read() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = LockedStore::new(dir.path());
        assert_eq!(
            store.in_force(),
            LockedState::default(),
            "no lock file is no lock"
        );

        store.set_locked("the rollback failed", Some("job-1"), 5)?;
        let in_force = store.in_force();
        assert!(in_force.locked);
        assert_eq!(in_force.reason, "the rollback failed");
        assert_eq!(in_force.job_id.as_deref(), Some("job-1"));
        assert_eq!(in_force, store.load()?);

        store.clear()?;
        assert!(!store.in_force().locked);
        Ok(())
    }

    #[test]
    fn only_a_failed_reading_that_follows_a_good_one_is_news() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = LockedStore::new(dir.path());
        let readings = [true, true, false, true, true, false, false, true];
        let news = readings.map(|failed| store.failure_is_news(failed));
        assert_eq!(
            news,
            [true, false, false, true, false, false, false, true],
            "failed readings: {readings:?}"
        );
        Ok(())
    }

    fn warnings_in(log: &str) -> usize {
        log.matches("the LOCKED state cannot be read").count()
    }

    #[test]
    fn a_lock_file_that_stays_unreadable_is_logged_once_until_it_reads_again() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = LockedStore::new(dir.path());
        let lock_file = dir.path().join("locked.json");
        std::fs::write(&lock_file, b"not json")?;

        let (read_three_times, log) =
            logged(|| [store.in_force(), store.in_force(), store.in_force()]);
        assert!(read_three_times.iter().all(|state| state.locked));
        assert_eq!(warnings_in(&log), 1, "{log}");
        assert!(log.contains(" WARN "), "{log}");

        store.clear()?;
        let (readable_again, log) = logged(|| store.in_force());
        assert!(!readable_again.locked);
        assert_eq!(warnings_in(&log), 0, "{log}");

        std::fs::write(&lock_file, b"not json")?;
        let (read_twice, log) = logged(|| [store.in_force(), store.in_force()]);
        assert!(read_twice.iter().all(|state| state.locked));
        assert_eq!(
            warnings_in(&log),
            1,
            "a failure after a good reading is logged again, once: {log}"
        );
        Ok(())
    }

    const READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

    /// The lock in force for `data_dir`, read on another thread. A read that waits, as
    /// one that opened a FIFO would, fails the test and does not hang it.
    fn in_force_within_the_deadline(data_dir: &Path) -> Result<LockedState, TestError> {
        use std::os::unix::fs::OpenOptionsExt;
        let (done, read) = std::sync::mpsc::channel();
        let store = LockedStore::new(data_dir);
        let reading = std::thread::spawn(move || done.send(store.in_force()));
        let outcome = read.recv_timeout(READ_DEADLINE);
        if outcome.is_err() {
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(nix::libc::O_NONBLOCK)
                .open(data_dir.join("locked.json"))?;
        }
        reading
            .join()
            .map_err(|_| "the reading thread panicked")?
            .map_err(|_| "the reading's answer was not taken")?;
        Ok(outcome.map_err(|_| "the read did not end: it waited on what is at the lock path")?)
    }

    fn an_unlocked_state_at(path: &Path) -> std::io::Result<()> {
        std::fs::write(path, serde_json::to_vec(&LockedState::default())?)
    }

    #[test]
    fn a_lock_file_that_cannot_be_read_is_a_lock_and_says_so() -> TestResult {
        let unreadable: [(&str, MakeUnreadable); 8] = [
            ("not a lock state", |path| std::fs::write(path, b"not json")),
            ("an empty file", |path| std::fs::write(path, b"")),
            ("a directory", |path| std::fs::create_dir(path)),
            ("a link to nothing", |path| {
                std::os::unix::fs::symlink(path.with_file_name("nothing-here"), path)
            }),
            ("a link to an unlocked state", |path| {
                let elsewhere = path.with_file_name("an-unlocked-state.json");
                an_unlocked_state_at(&elsewhere)?;
                std::os::unix::fs::symlink(elsewhere, path)
            }),
            ("a FIFO", |path| {
                nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRWXU)
                    .map_err(std::io::Error::from)
            }),
            ("an unlocked state longer than any lock state", |path| {
                let mut padded = serde_json::to_vec(&LockedState::default())?;
                padded.resize(STATE_LIMIT + 1, b' ');
                std::fs::write(path, padded)
            }),
            ("an unlocked state that is not UTF-8 after it", |path| {
                let mut spoiled = serde_json::to_vec(&LockedState::default())?;
                spoiled.push(0xFF);
                std::fs::write(path, spoiled)
            }),
        ];
        for (what, make_unreadable) in unreadable {
            let dir = tempfile::tempdir()?;
            make_unreadable(&dir.path().join("locked.json"))?;

            let in_force = in_force_within_the_deadline(dir.path())?;

            assert!(in_force.locked, "{what}");
            assert_eq!(in_force.reason, UNREADABLE_REASON, "{what}");
            assert_eq!(in_force.job_id, None, "{what}");
            assert!(!in_force.alert_sent, "{what}");
        }
        Ok(())
    }

    #[test]
    fn only_a_path_with_nothing_at_it_is_no_lock() -> TestResult {
        let dir = tempfile::tempdir()?;
        assert!(!LockedStore::new(dir.path()).in_force().locked);
        assert!(
            !LockedStore::new(&dir.path().join("no-such-directory"))
                .in_force()
                .locked,
            "a data directory that is not there holds no lock"
        );

        let a_file = dir.path().join("a-file");
        std::fs::write(&a_file, b"in the way")?;
        let under_a_file = LockedStore::new(&a_file);
        assert!(under_a_file.load().is_err());
        let in_force = under_a_file.in_force();
        assert!(
            in_force.locked,
            "a path that cannot be looked at is not a path with nothing at it"
        );
        assert_eq!(in_force.reason, UNREADABLE_REASON);
        Ok(())
    }

    #[test]
    fn a_lock_that_cannot_be_made_durable_is_not_recorded() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = LockedStore::new(dir.path());

        let syncs_refused = observed::refuse_syncs_of(dir.path());
        assert!(store.set_locked("a failure", Some("job-1"), 1).is_err());
        assert!(store.lock_for_cut_short_apply("job-1", 1).is_err());
        drop(syncs_refused);
        store.set_locked("a failure", Some("job-1"), 1)?;
        assert!(store.load()?.locked);

        let syncs_refused = observed::refuse_syncs_of(dir.path());
        assert!(
            store.lock_for_cut_short_apply("job-2", 2).is_err(),
            "a lock found on file is written again, and that has to be durable too"
        );
        assert!(store.load()?.locked);
        store.mark_alert_sent()?;
        assert!(
            store.load()?.alert_sent,
            "marking the alert is best effort: it does not need the directory sync"
        );
        assert!(
            store.clear().is_err(),
            "an unlock that may not last is reported as one that failed"
        );
        drop(syncs_refused);
        store.clear()?;
        assert!(!store.load()?.locked);
        Ok(())
    }

    #[test]
    fn a_cut_short_apply_keeps_a_lock_in_force_and_replaces_any_other_state() -> TestResult {
        let dir = tempfile::tempdir()?;
        let store = LockedStore::new(dir.path());

        store.lock_for_cut_short_apply("job-1", 7)?;
        assert_eq!(
            store.load()?,
            LockedState {
                locked: true,
                since_ms: 7,
                reason: CUT_SHORT_REASON.to_string(),
                job_id: Some("job-1".to_string()),
                alert_sent: false,
            }
        );

        store.set_locked("the rollback failed", Some("job-2"), 9)?;
        store.mark_alert_sent()?;
        let in_force = store.load()?;
        store.lock_for_cut_short_apply("job-2", 11)?;
        assert_eq!(store.load()?, in_force);

        store.clear()?;
        store.lock_for_cut_short_apply("job-3", 13)?;
        assert_eq!(store.load()?.job_id.as_deref(), Some("job-3"));
        Ok(())
    }
}
