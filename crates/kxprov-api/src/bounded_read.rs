//! Reading a file whose path somebody named, without trusting what is at the path.
//!
//! Only a regular file is read, and no more of it than the caller allows. A directory, a
//! FIFO or a device is refused before it is opened, because reading one may never end.

use std::fmt;
use std::io::Read;
use std::path::Path;

/// Why a file was not read. Nothing here holds any of the file's content.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadRefused {
    /// The file is not there or cannot be read. The io error says why.
    Unreadable(std::io::Error),
    /// The path is a link, and what it links to is not there.
    TargetGone,
    /// The path is a directory, a FIFO, a device or anything else that is not a regular
    /// file.
    NotAFile,
    /// The file is longer than `limit` bytes, which is the most that is read of it.
    TooLong { limit: usize },
}

impl fmt::Display for ReadRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(error) => write!(f, "it cannot be read: {error}"),
            Self::TargetGone => write!(f, "it is a link, and what it links to is not there"),
            Self::NotAFile => write!(f, "it is not a regular file"),
            Self::TooLong { limit } => write!(f, "it is longer than {limit} bytes"),
        }
    }
}

impl std::error::Error for ReadRefused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable(error) => Some(error),
            Self::TargetGone | Self::NotAFile | Self::TooLong { .. } => None,
        }
    }
}

/// Reads `from` to its end, if that is within `limit` bytes; `None` if there is more.
/// It never asks `from` for more than one byte past `limit`.
fn read_within(from: impl Read, limit: usize) -> std::io::Result<Option<Vec<u8>>> {
    let one_past = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    from.take(one_past).read_to_end(&mut bytes)?;
    Ok((bytes.len() <= limit).then_some(bytes))
}

/// Opens a file for reading without waiting for anything, and without taking it as
/// the controlling terminal. A FIFO with no writer is opened at once, where a plain
/// open would wait for one; a terminal or serial line that was swapped in for the file
/// does not become this process's terminal before the check on the open file refuses
/// it.
#[cfg(unix)]
fn open_without_waiting(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY)
        .open(path)
}

#[cfg(not(unix))]
fn open_without_waiting(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

fn is_a_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|at_the_path| at_the_path.file_type().is_symlink())
}

/// Reads a regular file that is at most `limit` bytes long, and no more than one byte
/// past that of a longer one.
///
/// The path is checked before it is opened, so that a device is never opened at all,
/// and the open file is checked again, so that nothing swapped in between the two is
/// read.
///
/// # Errors
///
/// - [`ReadRefused::Unreadable`]: the file is not there or cannot be read.
/// - [`ReadRefused::TargetGone`]: the path is a link to something that is not there.
/// - [`ReadRefused::NotAFile`]: the path is not a regular file.
/// - [`ReadRefused::TooLong`]: the file is longer than `limit` bytes.
pub fn read_regular_file(path: &Path, limit: usize) -> Result<Vec<u8>, ReadRefused> {
    let at_the_path = std::fs::metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound && is_a_link(path) {
            ReadRefused::TargetGone
        } else {
            ReadRefused::Unreadable(error)
        }
    })?;
    if !at_the_path.is_file() {
        return Err(ReadRefused::NotAFile);
    }
    let opened = open_without_waiting(path).map_err(ReadRefused::Unreadable)?;
    if !opened
        .metadata()
        .map_err(ReadRefused::Unreadable)?
        .is_file()
    {
        return Err(ReadRefused::NotAFile);
    }
    read_within(opened, limit)
        .map_err(ReadRefused::Unreadable)?
        .ok_or(ReadRefused::TooLong { limit })
}

#[cfg(test)]
mod tests {
    use super::{read_regular_file, read_within, ReadRefused};
    use std::io::Read;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A source that counts what it is asked for, and ends well past the limit so that a
    /// read that does not stop at the limit still ends.
    struct Counted {
        left: usize,
        served: usize,
    }

    impl Read for Counted {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            let now = into.len().min(self.left);
            into.iter_mut().take(now).for_each(|byte| *byte = 0);
            self.left -= now;
            self.served += now;
            Ok(now)
        }
    }

    #[test]
    fn no_more_than_one_byte_past_the_limit_is_ever_read() -> std::io::Result<()> {
        const LIMIT: usize = 1000;
        let mut far_longer = Counted {
            left: 100 * LIMIT,
            served: 0,
        };
        assert_eq!(read_within(&mut far_longer, LIMIT)?, None);
        assert_eq!(far_longer.served, LIMIT + 1);

        let exactly = vec![7u8; LIMIT];
        assert_eq!(
            read_within(exactly.as_slice(), LIMIT)?,
            Some(exactly.clone())
        );
        assert_eq!(read_within(exactly.as_slice(), LIMIT - 1)?, None);
        assert_eq!(read_within(std::io::empty(), 0)?, Some(Vec::new()));
        Ok(())
    }

    #[test]
    fn a_file_is_read_whole_up_to_the_limit_and_refused_past_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("file");
        std::fs::write(&path, [9u8; 16])?;
        assert_eq!(read_regular_file(&path, 16)?, [9u8; 16]);
        assert!(matches!(
            read_regular_file(&path, 15),
            Err(ReadRefused::TooLong { limit: 15 })
        ));
        assert!(matches!(
            read_regular_file(dir.path(), 16),
            Err(ReadRefused::NotAFile)
        ));
        assert!(matches!(
            read_regular_file(&dir.path().join("absent"), 16),
            Err(ReadRefused::Unreadable(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_nothing_and_a_fifo_are_refused_for_what_they_are() -> TestResult {
        let dir = tempfile::tempdir()?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("gone"), &link)?;
        assert!(matches!(
            read_regular_file(&link, 16),
            Err(ReadRefused::TargetGone)
        ));
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU)?;
        assert!(matches!(
            read_regular_file(&fifo, 16),
            Err(ReadRefused::NotAFile)
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_is_refused_at_its_path_before_anything_opens_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("socket");
        let _listening = std::os::unix::net::UnixListener::bind(&socket)?;
        let refused = read_regular_file(&socket, 16);
        assert!(
            matches!(refused, Err(ReadRefused::NotAFile)),
            "a socket cannot be opened as a file, so any other answer means an open was \
             tried: {refused:?}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_with_no_writer_is_opened_at_once() -> TestResult {
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::mpsc;
        use std::time::Duration;

        const AT_ONCE: Duration = Duration::from_secs(5);
        let dir = tempfile::tempdir()?;
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU)?;

        let (opened, when_opened) = mpsc::channel();
        let to_open = fifo.clone();
        let opening = std::thread::spawn(move || {
            let sent = opened.send(
                super::open_without_waiting(&to_open)
                    .and_then(|file| file.metadata())
                    .map(|open_file| open_file.is_file()),
            );
            drop(sent);
        });
        let outcome = when_opened.recv_timeout(AT_ONCE);
        if outcome.is_err() {
            let a_writer_lets_the_open_end = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(nix::libc::O_NONBLOCK)
                .open(&fifo);
            drop(a_writer_lets_the_open_end);
        }
        drop(opening.join());
        let is_a_regular_file = outcome.map_err(|_| "the open waited for a writer")??;
        assert!(
            !is_a_regular_file,
            "and the open file is seen for what it is"
        );
        Ok(())
    }
}
