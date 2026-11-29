//! Atomic, durable state writes (temp → fsync → rename).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

fn atomic_temp_path(dir: &Path, base: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    let _ = getrandom::fill(&mut rnd);
    dir.join(format!(
        ".{}.tmp.{}.{}",
        base,
        std::process::id(),
        hex::encode(rnd)
    ))
}

fn sync_dir(dir: &Path) {
    if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
        tracing::warn!(error_kind = ?e.kind(), "directory sync after a durable write failed");
    }
}

fn create_synced(at: &Path, recorded_as: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(PRIVATE_MODE);
    }
    let mut f = opts.open(at)?;
    observed::created(recorded_as, &f);
    f.write_all(data)?;
    f.sync_all()?;
    observed::synced(recorded_as);
    Ok(())
}

/// The mode every file written here has from the moment it exists.
pub const PRIVATE_MODE: u32 = 0o600;

/// Replaces `path` with `data`: a private temp file, synced, then renamed over it.
pub fn write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = atomic_temp_path(dir, base);
    if let Err(e) = create_synced(&tmp, path, data).and_then(|()| std::fs::rename(&tmp, path)) {
        remove_if_present(&tmp);
        return Err(e);
    }
    sync_dir(dir);
    Ok(())
}

/// Creates `path` with [`PRIVATE_MODE`] from the moment it exists, writes `data` and
/// syncs it. Fails if the file is already there; a file left half-written is removed.
pub fn create_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    if let Err(e) = create_synced(path, path, data) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            remove_if_present(path);
        }
        return Err(e);
    }
    sync_dir(dir);
    Ok(())
}

/// Removes a file that may not be there. Any other failure is logged, not returned.
pub fn remove_if_present(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error_kind = ?e.kind(), "a leftover file could not be removed"),
    }
}

#[cfg(not(any(test, feature = "test-util")))]
mod observed {
    use std::fs::File;
    use std::path::Path;

    pub(super) fn created(_path: &Path, _file: &File) {}

    pub(super) fn synced(_path: &Path) {}
}

/// What the writers here did, for tests that pin the mode at creation and the sync.
#[cfg(any(test, feature = "test-util"))]
pub mod observed {
    use std::fs::File;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Written {
        pub path: PathBuf,
        pub mode_at_creation: Option<u32>,
        pub synced: bool,
    }

    static WRITTEN: Mutex<Vec<Written>> = Mutex::new(Vec::new());

    fn mode(file: &File) -> Option<u32> {
        use std::os::unix::fs::PermissionsExt;
        file.metadata()
            .ok()
            .map(|meta| meta.permissions().mode() & 0o777)
    }

    pub(super) fn created(path: &Path, file: &File) {
        WRITTEN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Written {
                path: path.to_path_buf(),
                mode_at_creation: mode(file),
                synced: false,
            });
    }

    pub(super) fn synced(path: &Path) {
        let mut written = WRITTEN.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(last) = written.iter_mut().rev().find(|w| w.path == path) {
            last.synced = true;
        }
    }

    /// Every write recorded so far for a file under `dir`, oldest first.
    pub fn under(dir: &Path) -> Vec<Written> {
        WRITTEN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|w| w.path.starts_with(dir))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn stale_pid_temp_does_not_block_atomic_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let stale = dir
            .path()
            .join(format!(".state.json.tmp.{}", std::process::id()));
        std::fs::write(&stale, b"leftover").unwrap();
        write(&path, b"{}").expect("write despite stale temp");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
    }
}

#[cfg(test)]
mod private_file_tests {
    use super::{create_private, observed, remove_if_present, write, PRIVATE_MODE};
    use std::os::unix::fs::PermissionsExt;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn under_a_permissive_umask<T>(run: impl FnOnce() -> T) -> T {
        let permissive = nix::sys::stat::Mode::from_bits_truncate(0o022);
        let before = nix::sys::stat::umask(permissive);
        let out = run();
        nix::sys::stat::umask(before);
        out
    }

    #[test]
    fn both_writers_create_the_file_private_and_sync_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let replaced = dir.path().join("state.json");
        let created = dir.path().join("job.partial");
        under_a_permissive_umask(|| {
            write(&replaced, b"{}").and_then(|()| create_private(&created, b"image"))
        })?;
        for path in [&replaced, &created] {
            let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
            assert_eq!(mode, PRIVATE_MODE);
        }
        let seen = observed::under(dir.path());
        assert_eq!(seen.len(), 2);
        for written in seen {
            assert_eq!(written.mode_at_creation, Some(PRIVATE_MODE), "{written:?}");
            assert!(written.synced, "{written:?}");
        }
        Ok(())
    }

    #[test]
    fn create_private_refuses_a_file_that_exists_and_leaves_it_alone() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("job.partial");
        create_private(&path, b"first")?;
        let again = create_private(&path, b"second");
        assert_eq!(
            again.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists)
        );
        assert_eq!(std::fs::read(&path)?, b"first");
        remove_if_present(&path);
        remove_if_present(&path);
        assert!(!path.exists());
        Ok(())
    }
}
