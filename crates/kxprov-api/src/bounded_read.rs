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
///
/// With [`Links::Refused`] the open does not follow a link at the path either, so a link
/// put there after the path was checked fails the open and is never read through. That
/// holds on unix only: elsewhere the open is a plain one, and the check of the path
/// before it is all that refuses a link.
#[cfg(unix)]
fn open_without_waiting(path: &Path, links: Links) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let never_through_a_link = match links {
        Links::Followed => 0,
        Links::Refused => nix::libc::O_NOFOLLOW,
    };
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY | never_through_a_link)
        .open(path)
}

#[cfg(not(unix))]
fn open_without_waiting(path: &Path, _links: Links) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// What a read does with a link at the path it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Links {
    /// The link is followed, and the file it names is the file that is read.
    Followed,
    /// The link is refused, wherever it leads: only the file itself will do.
    Refused,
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
    read_file(path, limit, Links::Followed).map(|(_, bytes)| bytes)
}

/// As [`read_regular_file`], for a place that holds only files it wrote itself, such as
/// a backup directory. A link at the path is refused as [`ReadRefused::NotAFile`],
/// wherever it leads and whether or not anything is there. On unix it is not followed
/// even if it is put at the path between the check and the open, so nothing outside
/// the directory is ever read through a name inside it. On other systems only the check
/// before the open refuses a link, and one swapped in after it would be followed.
///
/// # Errors
///
/// As [`read_regular_file`], except that it never gives [`ReadRefused::TargetGone`]: a
/// link is not a regular file, and is refused as one.
pub fn read_regular_file_not_a_link(path: &Path, limit: usize) -> Result<Vec<u8>, ReadRefused> {
    read_file(path, limit, Links::Refused).map(|(_, bytes)| bytes)
}

/// As [`read_regular_file_not_a_link`], and with what the file that was read is: the
/// metadata of the open file itself, taken before a byte of it was read. A caller that
/// goes by whose the file is and who may read it learns that of the file whose bytes
/// it holds, and not of whatever is at the path a moment later.
///
/// # Errors
///
/// As [`read_regular_file_not_a_link`].
pub fn read_regular_file_not_a_link_with_metadata(
    path: &Path,
    limit: usize,
) -> Result<(std::fs::Metadata, Vec<u8>), ReadRefused> {
    read_file(path, limit, Links::Refused)
}

/// Opens a regular file that is not a link, for a caller that reads it in parts of its
/// own choosing, with the metadata of the open file. The checks are those of
/// [`read_regular_file_not_a_link`]: the path is checked before it is opened, the open
/// does not follow a link, and the open file is checked again.
///
/// # Errors
///
/// As [`read_regular_file_not_a_link`], but for [`ReadRefused::TooLong`], which this
/// never gives: how much is read is the caller's.
pub fn open_regular_file_not_a_link(
    path: &Path,
) -> Result<(std::fs::File, std::fs::Metadata), ReadRefused> {
    open_checked(path, Links::Refused)
}

fn open_checked(
    path: &Path,
    links: Links,
) -> Result<(std::fs::File, std::fs::Metadata), ReadRefused> {
    let at_the_path = match links {
        Links::Followed => std::fs::metadata(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound && is_a_link(path) {
                ReadRefused::TargetGone
            } else {
                ReadRefused::Unreadable(error)
            }
        })?,
        Links::Refused => std::fs::symlink_metadata(path).map_err(ReadRefused::Unreadable)?,
    };
    if !at_the_path.is_file() {
        return Err(ReadRefused::NotAFile);
    }
    let opened = open_without_waiting(path, links).map_err(ReadRefused::Unreadable)?;
    let of_the_open_file = opened.metadata().map_err(ReadRefused::Unreadable)?;
    if !of_the_open_file.is_file() {
        return Err(ReadRefused::NotAFile);
    }
    Ok((opened, of_the_open_file))
}

fn read_file(
    path: &Path,
    limit: usize,
    links: Links,
) -> Result<(std::fs::Metadata, Vec<u8>), ReadRefused> {
    let (opened, of_the_open_file) = open_checked(path, links)?;
    let bytes = read_within(opened, limit)
        .map_err(ReadRefused::Unreadable)?
        .ok_or(ReadRefused::TooLong { limit })?;
    Ok((of_the_open_file, bytes))
}

#[cfg(test)]
mod tests {
    use super::{
        read_regular_file, read_regular_file_not_a_link,
        read_regular_file_not_a_link_with_metadata, read_within, ReadRefused,
    };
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
    fn a_link_is_followed_only_by_the_read_that_follows_links() -> TestResult {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("file");
        std::fs::write(&file, b"whole")?;
        let to_the_file = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &to_the_file)?;
        let to_nothing = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("gone"), &to_nothing)?;

        assert_eq!(read_regular_file(&to_the_file, 16)?, b"whole");
        assert_eq!(read_regular_file_not_a_link(&file, 16)?, b"whole");
        for link in [&to_the_file, &to_nothing] {
            let refused = read_regular_file_not_a_link(link, 16);
            assert!(
                matches!(refused, Err(ReadRefused::NotAFile)),
                "{}: {refused:?}",
                link.display()
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_open_itself_does_not_go_through_a_link_when_links_are_refused() -> TestResult {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("file");
        std::fs::write(&file, b"whole")?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link)?;

        assert!(super::open_without_waiting(&link, super::Links::Followed).is_ok());
        assert!(super::open_without_waiting(&file, super::Links::Refused).is_ok());
        let through_the_link = super::open_without_waiting(&link, super::Links::Refused);
        assert!(
            through_the_link.is_err(),
            "a link put at the path after it was checked must fail the open"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_read_that_refuses_links_refuses_what_the_other_refuses() -> TestResult {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("file");
        std::fs::write(&file, [9u8; 16])?;
        assert!(matches!(
            read_regular_file_not_a_link(&file, 15),
            Err(ReadRefused::TooLong { limit: 15 })
        ));
        assert!(matches!(
            read_regular_file_not_a_link(dir.path(), 16),
            Err(ReadRefused::NotAFile)
        ));
        assert!(matches!(
            read_regular_file_not_a_link(&dir.path().join("absent"), 16),
            Err(ReadRefused::Unreadable(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
        let socket = dir.path().join("socket");
        let _listening = std::os::unix::net::UnixListener::bind(&socket)?;
        assert!(matches!(
            read_regular_file_not_a_link(&socket, 16),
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
        for links in [super::Links::Followed, super::Links::Refused] {
            let dir = tempfile::tempdir()?;
            let fifo = dir.path().join("fifo");
            nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU)?;

            let (opened, when_opened) = mpsc::channel();
            let to_open = fifo.clone();
            let opening = std::thread::spawn(move || {
                let sent = opened.send(
                    super::open_without_waiting(&to_open, links)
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
            let is_a_regular_file =
                outcome.map_err(|_| format!("{links:?}: the open waited for a writer"))??;
            assert!(
                !is_a_regular_file,
                "{links:?}: and the open file is seen for what it is"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_metadata_that_comes_with_the_bytes_is_that_of_the_file_that_was_read() -> TestResult {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("a-file");
        std::fs::write(&path, b"abc")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))?;

        let (of_the_file, bytes) = read_regular_file_not_a_link_with_metadata(&path, 8)?;

        assert_eq!(bytes, b"abc");
        assert_eq!(of_the_file.mode() & 0o7777, 0o640);
        assert_eq!(of_the_file.len(), 3);
        assert_eq!(of_the_file.ino(), std::fs::metadata(&path)?.ino());

        let link = dir.path().join("a-link");
        std::os::unix::fs::symlink(&path, &link)?;
        let through_the_link = read_regular_file_not_a_link_with_metadata(&link, 8);
        assert!(
            matches!(through_the_link, Err(ReadRefused::NotAFile)),
            "{through_the_link:?}"
        );
        let too_long = read_regular_file_not_a_link_with_metadata(&path, 2);
        assert!(
            matches!(too_long, Err(ReadRefused::TooLong { limit: 2 })),
            "{too_long:?}"
        );
        Ok(())
    }
}
