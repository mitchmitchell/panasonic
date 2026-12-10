//! Reading a file of lines from its end backwards, up to an end fixed beforehand.
//!
//! The apply audit and the write log are read this way where only their newest lines
//! are wanted: a block at a time from the end, so that what is read is what is needed
//! and not the whole file. The end is taken once, before the reading, so that lines
//! appended while it goes on are not seen: two files read this way are read as of the
//! moments their ends were taken.
//!
//! The file is opened as [`open_regular_file_not_a_link`] opens it: a link at its path
//! is not followed, and only a regular file is read.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use kxprov_api::bounded_read::{open_regular_file_not_a_link, ReadRefused};

/// How many bytes are read at a time. Tests set a smaller block, so that lines and the
/// characters in them straddle blocks.
pub const BLOCK: usize = 64 * 1024;

/// Where a file ends now: its length. `0` for a file that is not there.
///
/// # Errors
///
/// Where the path is there and is no regular file, or is a link, or cannot be read.
pub fn end_of(path: &Path) -> Result<u64, ReadRefused> {
    match open_regular_file_not_a_link(path) {
        Ok((_, metadata)) => Ok(metadata.len()),
        Err(ReadRefused::Unreadable(none)) if none.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(refused) => Err(refused),
    }
}

/// The lines of a file before an end taken beforehand, newest first.
///
/// A line is what lies between two newlines, without them. The bytes after the last
/// newline before the end are a line too: one cut short, or one being appended. The
/// first line of the file is given last.
pub struct LinesBackwards {
    file: Option<std::fs::File>,
    /// Where the bytes not yet read begin: what is before it is still to be read.
    unread_to: u64,
    /// Bytes read and not yet given, the start of a line whose start is not yet read.
    carry: Vec<u8>,
    block: usize,
    /// Whether the first line of the file has been given.
    done: bool,
}

impl LinesBackwards {
    /// The lines of the file at `path` before `end`, read `block` bytes at a time. A
    /// file that is not there has no lines. An `end` past the file's length is taken as
    /// its length.
    ///
    /// # Errors
    ///
    /// Where the path is there and is no regular file, or is a link, or cannot be read.
    pub fn open(path: &Path, end: u64, block: usize) -> Result<Self, ReadRefused> {
        let (file, end) = match open_regular_file_not_a_link(path) {
            Ok((file, metadata)) => (Some(file), end.min(metadata.len())),
            Err(ReadRefused::Unreadable(none)) if none.kind() == std::io::ErrorKind::NotFound => {
                (None, 0)
            }
            Err(refused) => return Err(refused),
        };
        Ok(Self {
            file,
            unread_to: end,
            carry: Vec::new(),
            block: block.max(1),
            done: false,
        })
    }

    /// The line before the last one given, or `None` once the first line of the file
    /// was given.
    ///
    /// # Errors
    ///
    /// Where a read of the file fails.
    pub fn previous(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(at) = self.carry.iter().rposition(|byte| *byte == b'\n') {
                let line = self.carry.split_off(at + 1);
                self.carry.truncate(at);
                return Ok(Some(line));
            }
            if self.unread_to == 0 {
                if self.done {
                    return Ok(None);
                }
                self.done = true;
                return Ok(Some(std::mem::take(&mut self.carry)));
            }
            self.read_the_block_before()?;
        }
    }

    fn read_the_block_before(&mut self) -> std::io::Result<()> {
        let Some(file) = self.file.as_mut() else {
            self.unread_to = 0;
            return Ok(());
        };
        let block = u64::try_from(self.block).unwrap_or(u64::MAX);
        let from = self.unread_to.saturating_sub(block);
        let len = usize::try_from(self.unread_to - from).unwrap_or(self.block);
        let mut bytes = vec![0u8; len];
        file.seek(SeekFrom::Start(from))?;
        file.read_exact(&mut bytes)?;
        bytes.extend_from_slice(&self.carry);
        self.carry = bytes;
        self.unread_to = from;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{end_of, LinesBackwards};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn all_backwards(
        path: &std::path::Path,
        end: u64,
        block: usize,
    ) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
        let mut lines = LinesBackwards::open(path, end, block)?;
        let mut out = Vec::new();
        while let Some(line) = lines.previous()? {
            out.push(line);
        }
        Ok(out)
    }

    #[test]
    fn the_lines_are_given_newest_first_whatever_the_block() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        let text = "one\ntwo\n\nfour \u{e9}\u{e9}\u{e9}\nfive";
        std::fs::write(&path, text)?;
        let mut forwards: Vec<Vec<u8>> = text.split('\n').map(|l| l.as_bytes().to_vec()).collect();
        forwards.reverse();
        for block in 1..=text.len() + 2 {
            assert_eq!(
                all_backwards(&path, end_of(&path)?, block)?,
                forwards,
                "block {block}"
            );
        }
        Ok(())
    }

    #[test]
    fn what_was_appended_after_the_end_was_taken_is_not_read() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        std::fs::write(&path, "one\ntwo\n")?;
        let end = end_of(&path)?;
        std::fs::write(&path, "one\ntwo\nthree\n")?;
        assert_eq!(
            all_backwards(&path, end, 3)?,
            vec![b"".to_vec(), b"two".to_vec(), b"one".to_vec()]
        );
        Ok(())
    }

    #[test]
    fn a_file_that_is_not_there_has_no_lines_and_ends_at_nought() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("absent");
        assert_eq!(end_of(&path)?, 0);
        assert_eq!(all_backwards(&path, 10, 4)?, vec![Vec::<u8>::new()]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_a_directory_at_the_path_is_not_read() -> TestResult {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("target");
        std::fs::write(&target, "secret\n")?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(end_of(&link).is_err());
        assert!(LinesBackwards::open(&link, 7, 4).is_err());
        assert!(LinesBackwards::open(dir.path(), 7, 4).is_err());
        Ok(())
    }
}
