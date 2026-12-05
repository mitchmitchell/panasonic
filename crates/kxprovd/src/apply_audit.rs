//! The end of every apply job, one line each, appended and never rewritten.
//!
//! The write log holds an apply from its intent on. A job that is refused before its
//! intent (at a gate, at its approval, or because its token was revoked while it waited)
//! leaves nothing there. This file holds the end of every apply job, those included, so
//! that `apply_status` can say how the latest apply of a plan went.
//!
//! An entry says which job, which plan, how it ended and the code it reported. It holds
//! no bytes of a field, no frame, no token and no session.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use kxprov_api::{ApplyEnd, BackupLine, Profile};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The file's name in the daemon's data directory.
pub const APPLY_AUDIT_FILE: &str = "apply-audit.jsonl";

#[derive(Debug, Error)]
pub enum ApplyAuditError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// How one apply job ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyJobEnded {
    pub at_ms: u64,
    /// The job's id. Job ids start again when the daemon does, so [`Self::apply_id`]
    /// and not this ties an entry to the write log.
    pub job_id: String,
    pub plan_id: String,
    pub diff_hash: String,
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

    /// Appends `entry` as one line and syncs the file. The file is the daemon's alone:
    /// it is made with no access for anyone else, and a symlink at its place is not
    /// followed.
    ///
    /// # Errors
    ///
    /// The file could not be opened, written or synced.
    pub fn append(&self, entry: &ApplyJobEnded) -> Result<(), ApplyAuditError> {
        let mut line = serde_json::to_string(entry)?;
        line.push('\n');
        let mut file = open_for_append(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    /// Every entry, oldest first. A last line that was cut short is skipped, as the
    /// write log skips one.
    ///
    /// # Errors
    ///
    /// The file is there and could not be read, or a whole line of it is not an entry.
    pub fn load(&self) -> Result<Vec<ApplyJobEnded>, ApplyAuditError> {
        let data = match std::fs::read_to_string(&self.path) {
            Ok(data) => data,
            Err(none) if none.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(other) => return Err(other.into()),
        };
        let mut entries = Vec::new();
        for (at, line) in data.lines().enumerate() {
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

    /// The end of the latest apply job of the plan `plan_id`, if any of its jobs has
    /// ended.
    ///
    /// # Errors
    ///
    /// As [`ApplyAudit::load`].
    pub fn latest_of(&self, plan_id: &str) -> Result<Option<ApplyJobEnded>, ApplyAuditError> {
        Ok(self
            .load()?
            .into_iter()
            .rev()
            .find(|ended| ended.plan_id == plan_id))
    }
}

fn open_for_append(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(crate::atomic_write::PRIVATE_MODE)
            .custom_flags(nix::libc::O_NOFOLLOW);
    }
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn ended(job_id: &str, plan_id: &str, end: ApplyEnd) -> ApplyJobEnded {
        ApplyJobEnded {
            at_ms: 1,
            job_id: job_id.to_owned(),
            plan_id: plan_id.to_owned(),
            diff_hash: "d".to_owned(),
            profile: Profile::Sim,
            line: BackupLine::Simulator,
            end,
            code: None,
            apply_id: None,
        }
    }

    #[test]
    fn entries_come_back_in_the_order_they_were_appended() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        assert_eq!(audit.load()?, Vec::new(), "no file is no entries");

        let first = ended("j1", "a", ApplyEnd::NothingSent);
        let second = ApplyJobEnded {
            code: Some("gate".to_owned()),
            apply_id: Some("f00d".to_owned()),
            ..ended("j2", "b", ApplyEnd::RolledBack)
        };
        audit.append(&first)?;
        audit.append(&second)?;
        assert_eq!(audit.load()?, vec![first.clone(), second.clone()]);
        assert_eq!(ApplyAudit::new(dir.path()).load()?, vec![first, second]);
        Ok(())
    }

    #[test]
    fn the_latest_end_of_a_plan_is_its_own_and_the_last_appended() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        assert_eq!(audit.latest_of("a")?, None);

        audit.append(&ended("j1", "a", ApplyEnd::NothingSent))?;
        audit.append(&ended("j2", "b", ApplyEnd::Applied))?;
        audit.append(&ended("j3", "a", ApplyEnd::Applied))?;
        audit.append(&ended("j4", "b", ApplyEnd::MayHaveSent))?;
        assert_eq!(
            audit.latest_of("a")?,
            Some(ended("j3", "a", ApplyEnd::Applied))
        );
        assert_eq!(
            audit.latest_of("b")?,
            Some(ended("j4", "b", ApplyEnd::MayHaveSent))
        );
        assert_eq!(audit.latest_of("c")?, None);
        assert_eq!(audit.latest_of("")?, None);
        Ok(())
    }

    #[test]
    fn an_entry_is_one_line_with_nothing_but_its_fields() -> TestResult {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        audit.append(&ended("j1", "a", ApplyEnd::NothingSent))?;
        audit.append(&ApplyJobEnded {
            code: Some("locked".to_owned()),
            apply_id: Some("f00d".to_owned()),
            ..ended("j2", "a", ApplyEnd::MayHaveSent)
        })?;
        assert_eq!(
            std::fs::read_to_string(audit.path())?,
            concat!(
                r#"{"at_ms":1,"job_id":"j1","plan_id":"a","diff_hash":"d","profile":"sim","#,
                r#""line":"simulator","end":"nothing_sent"}"#,
                "\n",
                r#"{"at_ms":1,"job_id":"j2","plan_id":"a","diff_hash":"d","profile":"sim","#,
                r#""line":"simulator","end":"may_have_sent","code":"locked","apply_id":"f00d"}"#,
                "\n",
            )
        );
        Ok(())
    }

    #[test]
    fn a_last_line_cut_short_is_skipped_and_a_whole_line_that_is_no_entry_is_an_error() -> TestResult
    {
        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        let whole = ended("j1", "a", ApplyEnd::Applied);
        audit.append(&whole)?;
        let mut file = OpenOptions::new().append(true).open(audit.path())?;
        file.write_all(br#"{"at_ms":2,"job_id":"j2","pl"#)?;
        assert_eq!(audit.load()?, vec![whole.clone()]);
        assert_eq!(audit.latest_of("a")?, Some(whole));

        file.write_all(b"\n{\"at_ms\":\"not a time\"}\n")?;
        assert!(matches!(audit.load(), Err(ApplyAuditError::Json(_))));
        assert!(audit.latest_of("a").is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_the_daemons_alone_and_a_symlink_at_its_place_is_not_followed() -> TestResult {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let audit = ApplyAudit::new(dir.path());
        audit.append(&ended("j1", "a", ApplyEnd::Applied))?;
        let mode = std::fs::metadata(audit.path())?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let elsewhere = tempfile::tempdir()?;
        let target = elsewhere.path().join("target");
        std::fs::write(&target, b"")?;
        let linked = tempfile::tempdir()?;
        std::os::unix::fs::symlink(&target, linked.path().join(APPLY_AUDIT_FILE))?;
        let through_a_link = ApplyAudit::new(linked.path());
        assert!(through_a_link
            .append(&ended("j1", "a", ApplyEnd::Applied))
            .is_err());
        assert_eq!(
            std::fs::read(&target)?,
            b"",
            "nothing was written through it"
        );
        Ok(())
    }
}
