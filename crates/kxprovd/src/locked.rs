//! Persisted LOCKED state (cleared only via root `kxprov unlock`).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LockedError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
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

pub struct LockedStore {
    path: PathBuf,
}

impl LockedStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("locked.json"),
        }
    }

    pub fn load(&self) -> Result<LockedState, LockedError> {
        if !self.path.exists() {
            return Ok(LockedState::default());
        }
        Ok(serde_json::from_slice(&std::fs::read(&self.path)?)?)
    }

    /// The LOCKED state as every write gate takes it. A lock file that cannot be read
    /// is a lock: nobody can say the daemon is free to write, so it is not. That state
    /// has [`UNREADABLE_REASON`] for its reason, and why the file could not be read is
    /// logged, so that whoever unlocks knows the file was bad and not what locked it.
    pub fn in_force(&self) -> LockedState {
        match self.load() {
            Ok(state) => state,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "the LOCKED state cannot be read, so the daemon counts as locked"
                );
                LockedState {
                    locked: true,
                    reason: UNREADABLE_REASON.to_string(),
                    ..LockedState::default()
                }
            }
        }
    }

    pub fn set_locked(
        &self,
        reason: &str,
        job_id: Option<&str>,
        now_ms: u64,
    ) -> Result<(), LockedError> {
        let st = LockedState {
            locked: true,
            since_ms: now_ms,
            reason: reason.to_string(),
            job_id: job_id.map(str::to_string),
            alert_sent: false,
        };
        crate::atomic_write::write(&self.path, &serde_json::to_vec_pretty(&st)?)?;
        Ok(())
    }

    pub fn clear(&self) -> Result<(), LockedError> {
        crate::atomic_write::write(
            &self.path,
            &serde_json::to_vec_pretty(&LockedState::default())?,
        )?;
        Ok(())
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
    use super::{LockedState, LockedStore, UNREADABLE_REASON};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Puts something at the lock file's path that is not a lock state.
    type MakeUnreadable = fn(&std::path::Path) -> std::io::Result<()>;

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
    fn a_lock_file_that_cannot_be_read_is_a_lock_and_says_so() -> TestResult {
        let unreadable: [MakeUnreadable; 3] = [
            |path| std::fs::write(path, b"not json"),
            |path| std::fs::write(path, b""),
            |path| std::fs::create_dir(path),
        ];
        for make_unreadable in unreadable {
            let dir = tempfile::tempdir()?;
            let store = LockedStore::new(dir.path());
            make_unreadable(&dir.path().join("locked.json"))?;
            assert!(store.load().is_err());

            let in_force = store.in_force();

            assert!(in_force.locked);
            assert_eq!(in_force.reason, UNREADABLE_REASON);
            assert_eq!(in_force.job_id, None);
            assert!(!in_force.alert_sent);
        }
        Ok(())
    }
}
