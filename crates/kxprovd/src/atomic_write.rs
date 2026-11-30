//! Atomic, durable state writes (temp → fsync → rename).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

fn atomic_temp_path(dir: &Path, base: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    crate::discard::fill_atomic_temp_nonce(&mut rnd);
    dir.join(format!(
        ".{}.tmp.{}.{}",
        base,
        std::process::id(),
        hex::encode(rnd)
    ))
}

const NO_DIRECTORY_SYNC_REASON: &str = "some filesystems answer a directory sync with \
    EINVAL because they have none to do; the file itself is already synced";

/// Whether a write may report success when its directory could not be synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectorySync {
    /// A failure is logged. State files written this way were never made to fail on it.
    BestEffort,
    /// A failure fails the write: the caller is about to report the file as committed.
    Required,
}

fn directory_sync_outcome(synced: std::io::Result<()>, need: DirectorySync) -> std::io::Result<()> {
    match (synced, need) {
        (Ok(()), _) => Ok(()),
        (Err(e), _) if e.kind() == std::io::ErrorKind::InvalidInput => {
            tracing::debug!(
                reason = NO_DIRECTORY_SYNC_REASON,
                "directory sync not supported"
            );
            Ok(())
        }
        (Err(e), DirectorySync::BestEffort) => {
            tracing::warn!(error_kind = ?e.kind(), "directory sync after a durable write failed");
            Ok(())
        }
        (Err(e), DirectorySync::Required) => Err(e),
    }
}

/// Syncs `dir` itself, so that a file renamed or created in it survives a crash.
fn sync_directory(dir: &Path) -> std::io::Result<()> {
    File::open(dir).and_then(|mut dir| dir.make_durable())
}

/// How a writer syncs the directory it wrote into. The writers pass [`sync_directory`];
/// a test passes one that fails, to see what each writer does then.
type SyncDirectory<'a> = &'a dyn Fn(&Path) -> std::io::Result<()>;

/// Syncs `dir` with `sync` and applies `need` to a failure.
fn sync_directory_as(
    dir: &Path,
    need: DirectorySync,
    sync: SyncDirectory<'_>,
) -> std::io::Result<()> {
    let synced = if observed::sync_is_refused(dir) {
        Err(std::io::Error::other(
            "a test refused the sync of this directory",
        ))
    } else {
        sync(dir)
    };
    if synced.is_ok() {
        observed::directory_synced(dir);
    }
    directory_sync_outcome(synced, need)
}

/// A file that can be made durable. Tests put a recording stand-in behind it, so a
/// write that is never synced fails a test.
trait Durable: Write {
    fn make_durable(&mut self) -> std::io::Result<()>;
}

impl Durable for File {
    fn make_durable(&mut self) -> std::io::Result<()> {
        self.sync_all()
    }
}

fn write_durably(file: &mut impl Durable, data: &[u8]) -> std::io::Result<()> {
    file.write_all(data)?;
    file.make_durable()
}

/// Creates `at` with [`PRIVATE_MODE`]. An error means nothing was created.
fn open_private(at: &Path, recorded_as: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(PRIVATE_MODE);
    }
    let file = opts.open(at)?;
    observed::created(recorded_as, &file);
    Ok(file)
}

/// Fills a file this call created. If that fails the file is removed: it is ours, and
/// it is not whole.
fn fill_or_remove(
    mut file: impl Durable,
    at: &Path,
    recorded_as: &Path,
    data: &[u8],
) -> std::io::Result<()> {
    if let Err(e) = write_durably(&mut file, data) {
        crate::discard::remove_leftover_best_effort(at);
        return Err(e);
    }
    observed::synced(recorded_as);
    Ok(())
}

fn replace(
    path: &Path,
    data: &[u8],
    need: DirectorySync,
    sync: SyncDirectory<'_>,
) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = atomic_temp_path(dir, base);
    let file = open_private(&tmp, path)?;
    fill_or_remove(file, &tmp, path, data)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        crate::discard::remove_leftover_best_effort(&tmp);
        return Err(e);
    }
    sync_directory_as(dir, need, sync)
}

/// The mode every file written here has from the moment it exists.
pub const PRIVATE_MODE: u32 = 0o600;

/// Replaces `path` with `data`: a private temp file, synced, then renamed over it. A
/// directory sync that fails is logged, as it always was for the state files written
/// this way.
pub fn write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    write_with(path, data, &sync_directory)
}

fn write_with(path: &Path, data: &[u8], sync: SyncDirectory<'_>) -> std::io::Result<()> {
    replace(path, data, DirectorySync::BestEffort, sync)
}

/// As [`write`], for a file the caller is about to report as committed: a directory
/// sync that fails is an error, because the rename may not survive a crash.
///
/// After that error the new file is already at `path`, and whatever it replaced is
/// gone. The caller decides what that means for the files that go with it.
pub fn write_committed(path: &Path, data: &[u8]) -> std::io::Result<()> {
    write_committed_with(path, data, &sync_directory)
}

fn write_committed_with(path: &Path, data: &[u8], sync: SyncDirectory<'_>) -> std::io::Result<()> {
    replace(path, data, DirectorySync::Required, sync)
}

/// Creates `path` with [`PRIVATE_MODE`] from the moment it exists, writes `data` and
/// syncs it and its directory. Fails if anything is already at `path`, and then leaves
/// it alone. A file this call created is removed again if it could not be filled or
/// its directory could not be synced, so an error always means no file of this call's
/// is left.
pub fn create_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    create_private_with(path, data, &sync_directory)
}

fn create_private_with(path: &Path, data: &[u8], sync: SyncDirectory<'_>) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let file = open_private(path, path)?;
    fill_or_remove(file, path, path, data)?;
    if let Err(e) = sync_directory_as(dir, DirectorySync::Required, sync) {
        crate::discard::remove_leftover_best_effort(path);
        return Err(e);
    }
    Ok(())
}

/// What a caller may rely on after asking for a file to be removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "what may be removed next can depend on whether this file is gone"]
pub enum Removal {
    /// Nothing is at the path. After [`remove_committed`] that also holds after a crash.
    Gone,
    /// The file may be there: it could not be removed, or, after [`remove_committed`],
    /// its directory could not be synced and a crash may bring it back.
    MayRemain,
}

/// What `std::fs::remove_file` left at a path it was asked to clear.
enum Unlinked {
    Removed,
    WasNotThere,
    StillThere,
}

fn unlink(path: &Path) -> Unlinked {
    match std::fs::remove_file(path) {
        Ok(()) => Unlinked::Removed,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Unlinked::WasNotThere,
        Err(e) => {
            tracing::warn!(error_kind = ?e.kind(), "a leftover file could not be removed");
            Unlinked::StillThere
        }
    }
}

/// Removes a file that may not be there, and says whether the path is clear now:
/// [`Removal::Gone`] if the file was removed or was never there. Any other failure is
/// logged and gives [`Removal::MayRemain`], and whatever is at the path is still there.
pub fn remove_if_present(path: &Path) -> Removal {
    match unlink(path) {
        Unlinked::Removed | Unlinked::WasNotThere => Removal::Gone,
        Unlinked::StillThere => Removal::MayRemain,
    }
}

/// Removes a file that may not be there and syncs its directory, so that the file stays
/// gone after a crash. [`Removal::Gone`] only if the file was removed and the directory
/// synced, or if the file was never there, which leaves nothing to sync. A removal
/// whose directory could not be synced gives [`Removal::MayRemain`] although the path
/// is clear now, and the failed sync is logged.
pub fn remove_committed(path: &Path) -> Removal {
    remove_committed_with(path, &sync_directory)
}

fn remove_committed_with(path: &Path, sync: SyncDirectory<'_>) -> Removal {
    match unlink(path) {
        Unlinked::WasNotThere => Removal::Gone,
        Unlinked::StillThere => Removal::MayRemain,
        Unlinked::Removed => {
            let dir = path.parent().unwrap_or_else(|| Path::new("."));
            match sync_directory_as(dir, DirectorySync::Required, sync) {
                Ok(()) => Removal::Gone,
                Err(e) => {
                    tracing::warn!(
                        error_kind = ?e.kind(),
                        "the directory of a removed file could not be synced"
                    );
                    Removal::MayRemain
                }
            }
        }
    }
}

#[cfg(not(any(test, feature = "test-util")))]
mod observed {
    use std::fs::File;
    use std::path::Path;

    pub(super) fn created(_path: &Path, _file: &File) {}

    pub(super) fn synced(_path: &Path) {}

    pub(super) fn directory_synced(_dir: &Path) {}

    pub(super) fn sync_is_refused(_dir: &Path) -> bool {
        false
    }
}

/// What the writers here did, for tests that pin the mode at creation and the sync.
#[cfg(any(test, feature = "test-util"))]
pub mod observed {
    use std::collections::VecDeque;
    use std::fs::File;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Written {
        pub path: PathBuf,
        pub mode_at_creation: Option<u32>,
        pub synced: bool,
    }

    /// How many writes are remembered. Older ones are dropped, so a long test run does
    /// not grow this without limit.
    pub const REMEMBERED: usize = 4096;

    static WRITTEN: Mutex<VecDeque<Written>> = Mutex::new(VecDeque::new());
    static DIRECTORIES: Mutex<VecDeque<PathBuf>> = Mutex::new(VecDeque::new());
    static REFUSED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// While it lives, every sync of one directory fails, as on a disk that cannot make
    /// a rename durable. A test holds it to see what a writer does then.
    #[derive(Debug)]
    pub struct RefusedSyncs(PathBuf);

    impl Drop for RefusedSyncs {
        fn drop(&mut self) {
            let mut refused = REFUSED.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(at) = refused.iter().position(|dir| *dir == self.0) {
                refused.swap_remove(at);
            }
        }
    }

    /// Makes every sync of `dir` itself fail until the value returned is dropped. Only
    /// that directory is touched, so tests that each use a directory of their own do
    /// not disturb one another.
    #[must_use]
    pub fn refuse_syncs_of(dir: &Path) -> RefusedSyncs {
        REFUSED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(dir.to_path_buf());
        RefusedSyncs(dir.to_path_buf())
    }

    pub(super) fn sync_is_refused(dir: &Path) -> bool {
        REFUSED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|refused| refused == dir)
    }

    fn mode(file: &File) -> Option<u32> {
        use std::os::unix::fs::PermissionsExt;
        file.metadata()
            .ok()
            .map(|meta| meta.permissions().mode() & 0o777)
    }

    pub(super) fn created(path: &Path, file: &File) {
        let mut written = WRITTEN.lock().unwrap_or_else(PoisonError::into_inner);
        if written.len() >= REMEMBERED {
            written.pop_front();
        }
        written.push_back(Written {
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

    pub(super) fn directory_synced(dir: &Path) {
        let mut directories = DIRECTORIES.lock().unwrap_or_else(PoisonError::into_inner);
        if directories.len() >= REMEMBERED {
            directories.pop_front();
        }
        directories.push_back(dir.to_path_buf());
    }

    /// How many times `dir` itself was synced after a write into it.
    pub fn directory_syncs(dir: &Path) -> usize {
        DIRECTORIES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|synced| synced.as_path() == dir)
            .count()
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
    use super::{
        create_private, create_private_with, directory_sync_outcome, fill_or_remove, observed,
        remove_committed_with, remove_if_present, sync_directory, write, write_committed,
        write_committed_with, write_durably, write_with, DirectorySync, Durable, Removal,
        PRIVATE_MODE,
    };
    use std::os::unix::fs::PermissionsExt;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    type Writer = fn(&std::path::Path, &[u8]) -> std::io::Result<()>;

    #[derive(Default)]
    struct Recording {
        calls: Vec<&'static str>,
        written: Vec<u8>,
        sync_fails: bool,
    }

    impl std::io::Write for Recording {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.calls.push("write");
            self.written.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Durable for Recording {
        fn make_durable(&mut self) -> std::io::Result<()> {
            self.calls.push("sync");
            if self.sync_fails {
                return Err(std::io::Error::other("sync refused"));
            }
            Ok(())
        }
    }

    #[test]
    fn only_a_committed_write_fails_when_its_directory_cannot_be_synced() {
        let refused = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let unsupported = || Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        for need in [DirectorySync::BestEffort, DirectorySync::Required] {
            assert!(directory_sync_outcome(Ok(()), need).is_ok());
            assert!(
                directory_sync_outcome(unsupported(), need).is_ok(),
                "{need:?}"
            );
        }
        assert!(directory_sync_outcome(refused(), DirectorySync::BestEffort).is_ok());
        assert_eq!(
            directory_sync_outcome(refused(), DirectorySync::Required)
                .err()
                .map(|e| e.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn a_committed_write_replaces_the_file_privately() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("backup.meta");
        write_committed(&path, b"first")?;
        write_committed(&path, b"second")?;
        assert_eq!(std::fs::read(&path)?, b"second");
        let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
        assert_eq!(mode, PRIVATE_MODE);
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn a_file_that_could_not_be_filled_is_removed_and_a_filled_one_is_kept() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("job.partial");
        std::fs::write(&path, b"")?;
        let cannot_sync = Recording {
            sync_fails: true,
            ..Recording::default()
        };
        assert!(fill_or_remove(cannot_sync, &path, &path, b"image").is_err());
        assert!(!path.exists());

        std::fs::write(&path, b"")?;
        fill_or_remove(Recording::default(), &path, &path, b"image")?;
        assert!(path.exists());
        Ok(())
    }

    #[test]
    fn nothing_is_removed_when_something_is_already_at_the_path() -> TestResult {
        let dir = tempfile::tempdir()?;
        let a_directory = dir.path().join("taken");
        std::fs::create_dir(&a_directory)?;
        assert!(create_private(&a_directory, b"image").is_err());
        assert!(a_directory.is_dir());

        let a_link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &a_link)?;
        assert!(create_private(&a_link, b"image").is_err());
        assert!(a_link.is_symlink());
        Ok(())
    }

    #[test]
    fn the_data_is_written_and_then_synced() -> TestResult {
        let mut file = Recording::default();
        write_durably(&mut file, b"image")?;
        assert_eq!(file.calls, ["write", "sync"]);
        assert_eq!(file.written, b"image");
        Ok(())
    }

    #[test]
    fn a_sync_that_fails_fails_the_write() {
        let mut file = Recording {
            sync_fails: true,
            ..Recording::default()
        };
        let failed = write_durably(&mut file, b"image");
        assert_eq!(
            failed.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::Other)
        );
    }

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
    fn each_writer_syncs_the_directory_it_wrote_into() -> TestResult {
        let writers: [(&str, Writer); 3] = [
            ("write", write),
            ("write_committed", write_committed),
            ("create_private", create_private),
        ];
        for (name, writer) in writers {
            let dir = tempfile::tempdir()?;
            assert_eq!(observed::directory_syncs(dir.path()), 0, "{name}");
            writer(&dir.path().join("file"), b"data")?;
            assert_eq!(observed::directory_syncs(dir.path()), 1, "{name}");
        }
        Ok(())
    }

    fn refused(_dir: &std::path::Path) -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    #[test]
    fn a_directory_that_cannot_be_synced_fails_a_committed_write_and_not_a_state_write(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let state = dir.path().join("state.json");
        write_with(&state, b"{}", &refused)?;
        assert_eq!(std::fs::read(&state)?, b"{}");

        let committed = dir.path().join("backup.meta");
        let failed = write_committed_with(&committed, b"meta", &refused);
        assert_eq!(
            failed.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(
            std::fs::read(&committed)?,
            b"meta",
            "the rename had already happened when the directory sync failed"
        );
        assert_eq!(observed::directory_syncs(dir.path()), 0);
        Ok(())
    }

    #[test]
    fn a_private_file_whose_directory_cannot_be_synced_is_removed_again() -> TestResult {
        let dir = tempfile::tempdir()?;
        let partial = dir.path().join("job.partial");
        let failed = create_private_with(&partial, b"image", &refused);
        assert_eq!(
            failed.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    mod on_linux {
        use super::super::{sync_directory, Durable};
        use super::TestResult;

        const NULL_DEVICE: &str = "/dev/null";
        const NO_SYNC_ON_THE_NULL_DEVICE_REASON: &str = "Linux has no sync for the null \
            device and answers one with EINVAL, so an error here shows that a file is made \
            durable by asking the operating system and not by doing nothing";

        #[test]
        fn a_file_is_made_durable_by_the_operating_systems_sync() -> TestResult {
            let mut cannot_be_synced = std::fs::OpenOptions::new().write(true).open(NULL_DEVICE)?;
            assert_eq!(
                cannot_be_synced.make_durable().err().map(|e| e.kind()),
                Some(std::io::ErrorKind::InvalidInput),
                "{NO_SYNC_ON_THE_NULL_DEVICE_REASON}"
            );
            let dir = tempfile::tempdir()?;
            let mut can_be_synced = std::fs::File::create(dir.path().join("file"))?;
            can_be_synced.make_durable()?;
            Ok(())
        }

        #[test]
        fn a_directory_is_synced_itself_and_not_only_opened() -> TestResult {
            let opens_but_cannot_be_synced = std::path::Path::new(NULL_DEVICE);
            assert_eq!(
                sync_directory(opens_but_cannot_be_synced)
                    .err()
                    .map(|e| e.kind()),
                Some(std::io::ErrorKind::InvalidInput),
                "{NO_SYNC_ON_THE_NULL_DEVICE_REASON}"
            );
            let dir = tempfile::tempdir()?;
            sync_directory(dir.path())?;
            Ok(())
        }
    }

    #[test]
    fn a_write_that_cannot_replace_its_target_leaves_no_temporary_file() -> TestResult {
        let writers: [Writer; 2] = [write, write_committed];
        for writer in writers {
            let dir = tempfile::tempdir()?;
            let taken = dir.path().join("backup.meta");
            std::fs::create_dir(&taken)?;
            assert!(writer(&taken, b"{}").is_err());
            let left: Vec<_> = std::fs::read_dir(dir.path())?
                .map(|entry| entry.map(|e| e.file_name()))
                .collect::<Result<_, _>>()?;
            assert_eq!(left, ["backup.meta"]);
            assert!(taken.is_dir());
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
        assert_eq!(remove_if_present(&path), Removal::Gone);
        assert_eq!(
            remove_if_present(&path),
            Removal::Gone,
            "nothing there is also a clear path"
        );
        assert!(!path.exists());
        assert_eq!(
            remove_if_present(dir.path()),
            Removal::MayRemain,
            "a directory is not removed, and the answer says the path is not clear"
        );
        assert!(dir.path().is_dir());
        Ok(())
    }

    #[test]
    fn a_committed_removal_syncs_the_directory_the_file_was_in() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("backup.meta");
        std::fs::write(&path, b"metadata")?;
        let before = observed::directory_syncs(dir.path());
        assert_eq!(remove_committed_with(&path, &sync_directory), Removal::Gone);
        assert!(!path.exists());
        assert_eq!(observed::directory_syncs(dir.path()), before + 1);
        Ok(())
    }

    #[test]
    fn a_removal_whose_directory_cannot_be_synced_may_not_last() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("backup.meta");
        std::fs::write(&path, b"metadata")?;
        assert_eq!(remove_committed_with(&path, &refused), Removal::MayRemain);
        assert!(!path.exists(), "the file is removed all the same");
        Ok(())
    }

    #[test]
    fn a_file_that_was_never_there_is_gone_with_nothing_to_sync() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("backup.meta");
        assert_eq!(remove_committed_with(&path, &refused), Removal::Gone);
        Ok(())
    }

    #[test]
    fn a_committed_removal_that_removes_nothing_says_so_and_syncs_nothing() -> TestResult {
        let dir = tempfile::tempdir()?;
        let inside = dir.path().join("not-a-file");
        std::fs::create_dir(&inside)?;
        let before = observed::directory_syncs(dir.path());
        assert_eq!(
            remove_committed_with(&inside, &sync_directory),
            Removal::MayRemain
        );
        assert!(inside.is_dir());
        assert_eq!(observed::directory_syncs(dir.path()), before);
        Ok(())
    }
}
