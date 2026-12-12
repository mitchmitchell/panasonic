//! Reading a file of lines from its end backwards, up to an end fixed beforehand.
//!
//! The apply audit and the write log are read this way where only their newest lines
//! are wanted: a block at a time from the end, so that what is read is what is needed
//! and not the whole file. A [`Snapshot`] is taken first: the file is opened and its
//! end taken then, and the reading reads that open file up to that end. Lines appended
//! while it goes on are not seen, and a file moved aside or put in its place meanwhile
//! is not read: two files read this way are read as of the moments their snapshots
//! were taken.
//!
//! The file is opened as [`open_regular_file_not_a_link`] opens it: a link at its path
//! is not followed, and only a regular file is read.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use kxprov_api::bounded_read::{open_regular_file_not_a_link, ReadRefused};

/// How many bytes are read at a time. Tests set a smaller block, so that lines and the
/// characters in them straddle blocks.
pub const BLOCK: usize = 64 * 1024;

/// The longest line that is read. An entry of the apply audit or the write log is some
/// hundreds of bytes; a longer stretch with no newline is no line of either, and is
/// refused before more of it is held. This is the most the audit was ever read whole.
pub const MAX_LINE: usize = 4 * 1024 * 1024;

/// A file as it was when this was taken: the open file and its length then.
#[derive(Debug)]
pub struct Snapshot {
    /// The open file. `None` for a file that was not there.
    file: Option<std::fs::File>,
    end: u64,
}

impl Snapshot {
    /// Opens the file at `path` and takes its end. A file that is not there is taken
    /// as an empty one.
    ///
    /// # Errors
    ///
    /// Where the path is there and is no regular file, or is a link, or cannot be read.
    pub fn take(path: &Path) -> Result<Self, ReadRefused> {
        match open_regular_file_not_a_link(path) {
            Ok((file, metadata)) => Ok(Self {
                file: Some(file),
                end: metadata.len(),
            }),
            Err(ReadRefused::Unreadable(none)) if none.kind() == std::io::ErrorKind::NotFound => {
                Ok(Self { file: None, end: 0 })
            }
            Err(refused) => Err(refused),
        }
    }

    /// Where the file ended when this was taken.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// The lines of the file before its end, newest first, read `block` bytes at a
    /// time, no line longer than [`MAX_LINE`].
    pub fn lines_backwards(self, block: usize) -> LinesBackwards {
        self.lines_backwards_up_to(block, MAX_LINE)
    }

    fn lines_backwards_up_to(self, block: usize, max_line: usize) -> LinesBackwards {
        LinesBackwards {
            unread_to: self.end,
            file: self.file,
            carry: Vec::new(),
            block: block.max(1),
            max_line,
            done: false,
            failed: None,
        }
    }
}

/// Why a line was not read backwards.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BackwardsError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// More than `limit` bytes with no newline: no line of the file is that long.
    #[error("a line is longer than {limit} bytes")]
    LineTooLong { limit: usize },
}

/// The lines of a file before the end its [`Snapshot`] took, newest first.
///
/// A line is what lies between two newlines, without them. The bytes after the last
/// newline before the end are a line too: one cut short, or one being appended, and an
/// empty one in a file that ends with a newline. The first line of the file is given
/// last. A file that was not there, or is empty, reads as a single empty line.
pub struct LinesBackwards {
    file: Option<std::fs::File>,
    /// Where the bytes not yet read begin: what is before it is still to be read.
    unread_to: u64,
    /// Bytes read and not yet given, the start of a line whose start is not yet read.
    carry: Vec<u8>,
    block: usize,
    max_line: usize,
    /// Whether the first line of the file has been given.
    done: bool,
    /// How a call failed, where one has: every later call fails the same way.
    failed: Option<Failed>,
}

/// How a call of [`LinesBackwards::previous`] failed, kept so that every later call
/// fails the same way and none gives a line past the failure or `Ok(None)`, which would
/// read as the start of the file.
#[derive(Debug, Clone, Copy)]
enum Failed {
    TooLong,
    Io(std::io::ErrorKind),
}

impl Failed {
    fn of(error: &BackwardsError) -> Self {
        match error {
            BackwardsError::Io(error) => Self::Io(error.kind()),
            BackwardsError::LineTooLong { .. } => Self::TooLong,
        }
    }

    fn again(self, limit: usize) -> BackwardsError {
        match self {
            Self::TooLong => BackwardsError::LineTooLong { limit },
            Self::Io(kind) => BackwardsError::Io(std::io::Error::new(
                kind,
                "an earlier read of this file failed",
            )),
        }
    }
}

impl LinesBackwards {
    /// The line before the last one given, or `None` once the first line of the file
    /// was given.
    ///
    /// # Errors
    ///
    /// [`BackwardsError::Io`] where a read of the file fails, and
    /// [`BackwardsError::LineTooLong`] where the line is longer than [`MAX_LINE`]
    /// bytes, whatever the block; no more than [`MAX_LINE`] and one block is held.
    /// After an error the reader is done: every later call fails the same way (a
    /// failed read again as an error of the same kind), never with a line past it or
    /// `Ok(None)`.
    pub fn previous(&mut self) -> Result<Option<Vec<u8>>, BackwardsError> {
        if let Some(failed) = self.failed {
            return Err(failed.again(self.max_line));
        }
        let given = self.next_back();
        if let Err(error) = &given {
            self.failed = Some(Failed::of(error));
        }
        given
    }

    fn next_back(&mut self) -> Result<Option<Vec<u8>>, BackwardsError> {
        loop {
            if let Some(at) = self.carry.iter().rposition(|byte| *byte == b'\n') {
                let line = self.carry.split_off(at + 1);
                self.carry.truncate(at);
                return self.within_the_limit(line).map(Some);
            }
            if self.unread_to == 0 {
                if self.done {
                    return Ok(None);
                }
                self.done = true;
                let first = std::mem::take(&mut self.carry);
                return self.within_the_limit(first).map(Some);
            }
            if self.carry.len() > self.max_line {
                return Err(BackwardsError::LineTooLong {
                    limit: self.max_line,
                });
            }
            self.read_the_block_before()?;
        }
    }

    /// The line, or [`BackwardsError::LineTooLong`] where it is longer than the limit,
    /// so that the limit is the same whatever the block.
    fn within_the_limit(&self, line: Vec<u8>) -> Result<Vec<u8>, BackwardsError> {
        if line.len() > self.max_line {
            return Err(BackwardsError::LineTooLong {
                limit: self.max_line,
            });
        }
        Ok(line)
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
    use super::{BackwardsError, Snapshot};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn all_backwards(
        snapshot: Snapshot,
        block: usize,
    ) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
        let mut lines = snapshot.lines_backwards(block);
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
                all_backwards(Snapshot::take(&path)?, block)?,
                forwards,
                "block {block}"
            );
        }
        Ok(())
    }

    #[test]
    fn what_was_appended_after_the_snapshot_was_taken_is_not_read() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        std::fs::write(&path, "one\ntwo\n")?;
        let snapshot = Snapshot::take(&path)?;
        let mut more = std::fs::OpenOptions::new().append(true).open(&path)?;
        std::io::Write::write_all(&mut more, b"three\n")?;
        assert_eq!(
            all_backwards(snapshot, 3)?,
            vec![b"".to_vec(), b"two".to_vec(), b"one".to_vec()]
        );
        Ok(())
    }

    #[test]
    fn a_file_moved_aside_after_the_snapshot_is_the_one_read() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        std::fs::write(&path, "old one\nold two\n")?;
        let snapshot = Snapshot::take(&path)?;
        std::fs::rename(&path, dir.path().join("aside"))?;
        std::fs::write(&path, "a new file, longer than the old one was\n")?;
        assert_eq!(
            all_backwards(snapshot, 4)?,
            vec![b"".to_vec(), b"old two".to_vec(), b"old one".to_vec()]
        );
        Ok(())
    }

    #[test]
    fn a_file_that_is_not_there_reads_as_one_empty_line() -> TestResult {
        let dir = tempfile::tempdir()?;
        let snapshot = Snapshot::take(&dir.path().join("absent"))?;
        assert_eq!(snapshot.end(), 0);
        assert_eq!(all_backwards(snapshot, 4)?, vec![Vec::<u8>::new()]);
        Ok(())
    }

    #[test]
    fn a_stretch_longer_than_a_line_may_be_is_refused_not_held() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        let mut text = vec![b'x'; 100];
        text.extend_from_slice(b"\nlast\n");
        std::fs::write(&path, &text)?;
        let mut lines = Snapshot::take(&path)?.lines_backwards_up_to(8, 40);
        assert_eq!(lines.previous()?, Some(Vec::new()));
        assert_eq!(lines.previous()?, Some(b"last".to_vec()));
        assert!(matches!(
            lines.previous(),
            Err(BackwardsError::LineTooLong { limit: 40 })
        ));
        let mut short_enough = Snapshot::take(&path)?.lines_backwards_up_to(8, 200);
        let mut all = Vec::new();
        while let Some(line) = short_enough.previous()? {
            all.push(line);
        }
        assert_eq!(all.last().map(Vec::len), Some(100));
        Ok(())
    }

    #[test]
    fn the_limit_on_a_line_is_exact_whatever_the_block() -> TestResult {
        let dir = tempfile::tempdir()?;
        let limit = 40;
        for (name, text) in [
            (
                "middle",
                [b"a\n".to_vec(), vec![b'x'; limit + 1], b"\nlast\n".to_vec()].concat(),
            ),
            (
                "first",
                [vec![b'x'; limit + 1], b"\nlast\n".to_vec()].concat(),
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, &text)?;
            for block in 1..=limit + 3 {
                let mut lines = Snapshot::take(&path)?.lines_backwards_up_to(block, limit);
                assert_eq!(lines.previous()?, Some(Vec::new()), "{name}, block {block}");
                assert_eq!(
                    lines.previous()?,
                    Some(b"last".to_vec()),
                    "{name}, block {block}"
                );
                for call in ["first", "next"] {
                    assert!(
                        matches!(
                            lines.previous(),
                            Err(BackwardsError::LineTooLong { limit: 40 })
                        ),
                        "{name}, block {block}, {call} call after the line"
                    );
                }
                let mut room = Snapshot::take(&path)?.lines_backwards_up_to(block, limit + 1);
                let mut all = Vec::new();
                while let Some(line) = room.previous()? {
                    all.push(line);
                }
                assert!(
                    all.iter().any(|line| line.len() == limit + 1),
                    "{name}, block {block}"
                );
            }
        }
        Ok(())
    }

    /// A stretch with no newline is refused as soon as it is longer than the limit, and so
    /// no more than the limit and one block of it is held: the first count of whole
    /// blocks that passes the limit, whatever the block.
    #[test]
    fn a_stretch_with_no_newline_is_refused_with_no_more_than_a_block_past_the_limit_held(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        std::fs::write(&path, vec![b'x'; 300])?;
        for limit in [10_usize, 40] {
            for block in 1..=13_usize {
                let mut lines = Snapshot::take(&path)?.lines_backwards_up_to(block, limit);
                assert!(
                    matches!(
                        lines.previous(),
                        Err(BackwardsError::LineTooLong { limit: l }) if l == limit
                    ),
                    "limit {limit}, block {block}"
                );
                assert_eq!(
                    lines.carry.len(),
                    (limit / block + 1) * block,
                    "limit {limit}, block {block}: held past the first block over the limit"
                );
            }
        }
        Ok(())
    }

    /// A read that fails, here of a file cut short under its snapshot, fails again on
    /// every later call with an error of the same kind, even once the file could be read
    /// again: never with a line past the failure, nor `Ok(None)`, which would read as
    /// the start of the file.
    #[test]
    fn a_failed_read_fails_again_on_every_later_call() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        let text = b"first\nsecond\nthird\n";
        for block in [1, 4, 64] {
            std::fs::write(&path, text)?;
            let snapshot = Snapshot::take(&path)?;
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_len(0)?;
            let mut lines = snapshot.lines_backwards(block);
            let first = match lines.previous() {
                Err(BackwardsError::Io(error)) => error.kind(),
                other => return Err(format!("block {block}: {other:?}").into()),
            };
            std::fs::write(&path, text)?;
            for call in 0..2 {
                match lines.previous() {
                    Err(BackwardsError::Io(error)) => {
                        assert_eq!(
                            error.kind(),
                            first,
                            "block {block}, call {call} after the failure"
                        );
                        assert_eq!(
                            error.to_string(),
                            "an earlier read of this file failed",
                            "block {block}, call {call} says it echoes the first failure"
                        );
                    }
                    other => return Err(format!("block {block}, call {call}: {other:?}").into()),
                }
            }
        }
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
        assert!(Snapshot::take(&link).is_err());
        assert!(Snapshot::take(dir.path()).is_err());
        Ok(())
    }

    #[test]
    fn a_line_of_exactly_the_most_is_read_and_one_byte_more_is_refused() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        for length in [39, 40, 41, 42] {
            let mut text = b"head\n".to_vec();
            text.extend(vec![b'x'; length]);
            text.push(b'\n');
            std::fs::write(&path, &text)?;
            for block in [1, 8, 40, 64] {
                let mut lines = Snapshot::take(&path)?.lines_backwards_up_to(block, 40);
                assert_eq!(lines.previous()?, Some(Vec::new()), "block {block}");
                let line = lines.previous();
                if length <= 40 {
                    assert_eq!(
                        line?,
                        Some(vec![b'x'; length]),
                        "a line of {length} is read, block {block}"
                    );
                } else {
                    assert!(
                        matches!(line, Err(BackwardsError::LineTooLong { limit: 40 })),
                        "a line of {length} is refused, block {block}: {line:?}"
                    );
                }
            }
        }
        Ok(())
    }
}
