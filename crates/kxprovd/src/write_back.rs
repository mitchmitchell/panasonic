//! The one write-back path (#157): frames written back to the unit from bytes the daemon
//! holds, whether it is an apply taking its own writes back from the plan's base bytes
//! (a rollback) or a restore job putting frames back from a verified backup.
//!
//! Each frame goes the same way: its intent is logged, the frame is read, the original
//! bytes are written and acked, and the frame is read back and compared. A write that is
//! not acked is never sent again: the frame is read and compared, and the write counts
//! only if the unit holds the original bytes. A mismatch stops the write-back. A frame
//! whose intent cannot be logged is not sent.

use crate::transport::AnyTransport;
use crate::write_log::{JobWriteLog, WriteEvent, WriteLogError, WriteTarget};
use kxtd1232::client::VerifyOutcome;
use kxtd1232::plan::ChunkWrite;
use kxtd1232::Client;
use thiserror::Error;

/// A frame to write back: where it lands and the bytes it is to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    target: WriteTarget,
    bytes: Vec<u8>,
}

impl Frame {
    /// The frame of `bytes` at `table`, `record` and `word`.
    ///
    /// # Errors
    ///
    /// The errors of [`WriteTarget::try_from`]: an odd number of bytes, none, or more
    /// than a write frame holds.
    pub fn new(table: u8, record: u16, word: u16, bytes: Vec<u8>) -> Result<Self, WriteLogError> {
        let target = WriteTarget::try_from(&ChunkWrite {
            table,
            record,
            word,
            base: Vec::new(),
            new: bytes.clone(),
        })?;
        Ok(Self { target, bytes })
    }

    pub fn target(&self) -> WriteTarget {
        self.target
    }
}

/// What a write-back is for, and so which entries it logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteBackKind {
    /// A restore job. `b0_id` is the verified backup the bytes come from.
    Restore { b0_id: String },
    /// An apply that failed, taking its own writes back. `b0_id` is the backup recorded
    /// as B0 for that apply, if it had one.
    Rollback { b0_id: Option<String> },
}

impl WriteBackKind {
    fn intent(&self, target: WriteTarget) -> WriteEvent {
        match self {
            Self::Restore { b0_id } => WriteEvent::RestoreIntent {
                target,
                b0_id: b0_id.clone(),
            },
            Self::Rollback { b0_id } => WriteEvent::RollbackIntent {
                target,
                b0_id: b0_id.clone(),
            },
        }
    }

    fn verified(&self, target: WriteTarget) -> WriteEvent {
        match self {
            Self::Restore { b0_id } => WriteEvent::RestoreVerified {
                target,
                b0_id: b0_id.clone(),
            },
            Self::Rollback { b0_id } => WriteEvent::RollbackVerified {
                target,
                b0_id: b0_id.clone(),
            },
        }
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WriteBackError {
    #[error("protocol")]
    Protocol(#[from] kxtd1232::Error),
    #[error("write log")]
    WriteLog(#[from] WriteLogError),
    #[error("read-back mismatch at table {0:#x} record {1} word {2}")]
    ReadBackMismatch(u8, u16, u16),
    #[error(
        "the write at table {0:#x} record {1} word {2} was not acked and the unit does not hold it"
    )]
    NotWrittenBack(u8, u16, u16),
}

impl WriteBackError {
    /// What an operator is shown: the prefix, and the cause when it lives only in
    /// `source()`.
    pub fn report(&self) -> String {
        match self {
            Self::Protocol(e) => format!("protocol: {e}"),
            Self::WriteLog(e) => format!("write log: {e}"),
            Self::ReadBackMismatch(table, record, word) => {
                format!("read-back mismatch at table {table:#x} record {record} word {word}")
            }
            Self::NotWrittenBack(table, record, word) => format!(
                "the write at table {table:#x} record {record} word {word} was not acked and the unit does not hold it"
            ),
        }
    }
}

/// A write-back that stopped, and how far it had got.
#[derive(Debug, Error)]
#[error("{}", error.report())]
pub struct WriteBackFailed {
    pub error: WriteBackError,
    /// How many frames had their intent logged: the frames that may have been sent, the
    /// last of them included. Zero means no frame was sent.
    pub intended: usize,
}

/// Writes every frame of `frames` back, in order, on `client`, logging each one to `log`
/// as `kind`.
///
/// # Errors
///
/// [`WriteBackFailed`] at the first frame that cannot be logged, written or read back,
/// with the number of frames whose intent was logged.
pub fn write_back(
    client: &mut Client<AnyTransport>,
    log: &JobWriteLog<'_>,
    kind: &WriteBackKind,
    frames: &[Frame],
) -> Result<(), WriteBackFailed> {
    for (done, frame) in frames.iter().enumerate() {
        let failed = |error: WriteBackError, intended| WriteBackFailed { error, intended };
        log.record(kind.intent(frame.target))
            .map_err(|e| failed(e.into(), done))?;
        let intended = done + 1;
        write_back_frame(client, frame).map_err(|e| failed(e, intended))?;
        log.record(kind.verified(frame.target))
            .map_err(|e| failed(e.into(), intended))?;
    }
    Ok(())
}

fn write_back_frame(
    client: &mut Client<AnyTransport>,
    frame: &Frame,
) -> Result<(), WriteBackError> {
    let WriteTarget {
        table,
        record,
        word,
        words,
    } = frame.target;
    let nwords = u8::try_from(words).map_err(|_| WriteLogError::TooLong(frame.bytes.len()))?;
    let before = client.read(table, record, word, nwords)?;
    match client.write(table, record, word, &frame.bytes) {
        Ok(()) => {}
        Err(kxtd1232::Error::Unacked(_)) => {
            return match client.verify_block(table, record, word, &frame.bytes, &before)? {
                VerifyOutcome::Applied => Ok(()),
                VerifyOutcome::NotApplied | VerifyOutcome::Neither => {
                    Err(WriteBackError::NotWrittenBack(table, record, word))
                }
            };
        }
        Err(e) => return Err(e.into()),
    }
    let got = client.read(table, record, word, nwords)?;
    if got != frame.bytes {
        return Err(WriteBackError::ReadBackMismatch(table, record, word));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{WriteBackError, WriteBackFailed};
    use crate::write_log::WriteLogError;
    use std::error::Error;

    fn chain_walk(err: &dyn Error) -> String {
        let mut walked = err.to_string();
        let mut cur = err.source();
        while let Some(e) = cur {
            walked.push_str(": ");
            walked.push_str(&e.to_string());
            cur = e.source();
        }
        walked
    }

    #[test]
    fn a_protocol_error_is_in_the_chain_once() {
        let cause = kxtd1232::Error::Timeout;
        let text = cause.to_string();
        let error = WriteBackError::Protocol(cause);
        let failed = WriteBackFailed { error, intended: 1 };

        assert_eq!(chain_walk(&failed).matches(&text).count(), 1);
        assert!(failed.source().is_none(), "{:?}", failed.source());
        assert_eq!(failed.to_string(), format!("protocol: {text}"));
    }

    #[test]
    fn a_write_log_error_is_in_the_chain_once() {
        let cause = WriteLogError::Empty;
        let text = cause.to_string();
        let error = WriteBackError::WriteLog(cause);
        let failed = WriteBackFailed { error, intended: 0 };

        assert_eq!(chain_walk(&failed).matches(&text).count(), 1);
        assert!(failed.source().is_none(), "{:?}", failed.source());
        assert_eq!(failed.to_string(), format!("write log: {text}"));
    }
}
