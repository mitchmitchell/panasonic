//! A restore from a verified backup (#157): the frames a test touched are written back
//! from backup B0, through the one write-back path of [`crate::write_back`].
//!
//! Everything that can refuse does so here, from what the daemon holds, before any line
//! is opened: the frames must be of an editable table, in range, and the backup must
//! count (its image is there, hashes to its id and holds the tables its metadata lists),
//! be one taken under the profile and on the line the daemon is on, and, when the scope
//! is the writes of named applies, be the B0 each of them recorded, compared by the full
//! sha256.

use crate::backup::{BackupStore, VerifiedBackup};
use crate::write_back::Frame;
use crate::write_log::{
    compare_with_b0, Comparison, JobWriteLog, NotComparable, RestorePoint, WriteEvent, WriteLog,
    WriteLogError, WriteTarget, MAX_WRITE_WORDS,
};
use kxprov_api::{BackupLine, Profile};
use kxtd1232::tables;
use thiserror::Error;

/// A restore, as it was accepted.
#[derive(Debug)]
pub struct RestoreRequest {
    /// The id of the backup the frames are restored from: B0.
    pub backup_id: String,
    pub scope: RestoreScope,
}

/// Which frames a restore puts back.
#[derive(Debug)]
pub enum RestoreScope {
    /// Every frame the write log holds a write intent for, for each of these applies,
    /// named by apply id. Each must have recorded the backup named in the request as B0.
    Applies(Vec<String>),
    /// These frames.
    Frames(Vec<WriteTarget>),
}

/// What a restore did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreDone {
    pub backup_id: String,
    /// The id the restore's own entries in the write log carry.
    pub apply_id: String,
    pub frames: usize,
}

/// Why a restore was refused. None of them is raised after a line was opened.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RestoreRefused {
    #[error("nothing to restore: no frame is named")]
    NoFrames,
    #[error("no apply in the write log has the id {0}")]
    UnknownApply(String),
    #[error(
        "apply {0} recorded no B0, or one whose sha256 is not a full hash, so no backup is \
         known to stand behind it"
    )]
    NoB0(String),
    #[error("apply {apply_id} recorded another backup as B0, not {named}")]
    OtherB0 { apply_id: String, named: String },
    #[error(transparent)]
    NotAllowed(#[from] kxtd1232::error::NotAllowed),
    #[error("the backup is refused: {0}")]
    Backup(String),
    #[error("a frame of table {table:#x} is refused: the table is not in the table spec")]
    UnknownTable { table: u8 },
    #[error("the backup's image holds no table {table:#x}")]
    ImageLacksTable { table: u8 },
    #[error(
        "the frame at table {table:#x}, record {record}, word {word} lies past the end of the \
         backup's table"
    )]
    FramePastTable { table: u8, record: u16, word: u16 },
    #[error("the frame at table {table:#x}, record {record}, word {word} cannot be framed: {why}")]
    Unframeable {
        table: u8,
        record: u16,
        word: u16,
        why: String,
    },
    #[error("the named backup's sha256 is not a full hash")]
    BackupHashNotFull,
    #[error("the backup was taken under another profile or on another line than this one")]
    BackupOfAnotherWrite,
    #[error("write log: {0}")]
    WriteLog(String),
}

/// A restore that passed every check, ready to be sent.
#[derive(Debug, PartialEq, Eq)]
pub struct Planned {
    /// The backup the frames come from, as the write log records it.
    pub b0: RestorePoint,
    pub frames: Vec<Frame>,
}

/// Plans a restore on `profile` and `line` from what the daemon holds.
///
/// # Errors
///
/// [`RestoreRefused`], for the first thing that does not hold. Nothing is sent.
pub fn plan_restore(
    request: &RestoreRequest,
    log: &WriteLog,
    backups: &BackupStore,
    profile: Profile,
    line: BackupLine,
) -> Result<Planned, RestoreRefused> {
    let verified = backups
        .verified(&request.backup_id)
        .map_err(|e| RestoreRefused::Backup(e.to_string()))?;
    let targets = match &request.scope {
        RestoreScope::Frames(targets) => targets.clone(),
        RestoreScope::Applies(ids) => frames_of_applies(request, log, ids, &verified)?,
    };
    let mut distinct: Vec<WriteTarget> = Vec::new();
    for target in targets {
        if !distinct.contains(&target) {
            distinct.push(target);
        }
    }
    if distinct.is_empty() {
        return Err(RestoreRefused::NoFrames);
    }
    for target in &distinct {
        if target.words == 0 {
            return Err(RestoreRefused::Unframeable {
                table: target.table,
                record: target.record,
                word: target.word,
                why: WriteLogError::Empty.to_string(),
            });
        }
        if target.words > MAX_WRITE_WORDS {
            return Err(RestoreRefused::Unframeable {
                table: target.table,
                record: target.record,
                word: target.word,
                why: WriteLogError::TooLong(usize::from(target.words) * 2).to_string(),
            });
        }
        tables::check_writable_frame(target.table, target.record, target.word, target.words)?;
    }
    if verified.meta.taken_on() != line || backups.taken_under(&verified.meta) != profile {
        return Err(RestoreRefused::BackupOfAnotherWrite);
    }
    let frames = distinct
        .iter()
        .map(|target| {
            let (table_no, record, word) = (target.table, target.record, target.word);
            let spec =
                tables::spec(table_no).ok_or(RestoreRefused::UnknownTable { table: table_no })?;
            let table = verified
                .tables
                .get(&table_no)
                .ok_or(RestoreRefused::ImageLacksTable { table: table_no })?;
            let start = usize::from(target.record) * usize::from(spec.record_bytes)
                + 2 * usize::from(target.word);
            let bytes = table
                .get(start..start + usize::from(target.words) * 2)
                .ok_or(RestoreRefused::FramePastTable {
                    table: table_no,
                    record,
                    word,
                })?;
            Frame::new(table_no, record, word, bytes.to_vec()).map_err(|e| {
                RestoreRefused::Unframeable {
                    table: table_no,
                    record,
                    word,
                    why: e.to_string(),
                }
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Planned {
        b0: RestorePoint::of(&verified.meta, backups.taken_under(&verified.meta)),
        frames,
    })
}

/// The frames of the named applies, each of which must have recorded the named backup as
/// B0.
fn frames_of_applies(
    request: &RestoreRequest,
    log: &WriteLog,
    ids: &[String],
    named: &VerifiedBackup,
) -> Result<Vec<WriteTarget>, RestoreRefused> {
    let logged = log
        .logged_applies()
        .map_err(|e| RestoreRefused::WriteLog(e.to_string()))?;
    let mut targets = Vec::new();
    for id in ids {
        let apply = logged
            .iter()
            .find(|apply| &apply.owner.apply_id == id)
            .ok_or_else(|| RestoreRefused::UnknownApply(id.clone()))?;
        let recorded = apply
            .b0
            .as_ref()
            .ok_or_else(|| RestoreRefused::NoB0(id.clone()))?;
        match compare_with_b0(&recorded.sha256, &named.meta.sha256) {
            Ok(Comparison::Equal) => {}
            Ok(Comparison::Different) => {
                return Err(RestoreRefused::OtherB0 {
                    apply_id: id.clone(),
                    named: request.backup_id.clone(),
                })
            }
            Err(NotComparable::NoB0) => return Err(RestoreRefused::NoB0(id.clone())),
            Err(NotComparable::NoB1) => return Err(RestoreRefused::BackupHashNotFull),
        }
        targets.extend(apply.frames.iter().copied());
    }
    Ok(targets)
}

/// Why B1 could not be reported against B0.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum B1Refused {
    #[error("{0}")]
    NotComparable(NotComparable),
    #[error("B1 is refused: {0}")]
    Backup(String),
    #[error("write log: {0}")]
    WriteLog(String),
}

/// Compares B1, a backup taken after a restore, with B0 by their full sha256, records
/// the comparison in the write log, and says whether they are equal, which is the proof
/// that the unit is back to B0. B0's hash is the one the write log recorded for it, and
/// is compared whole.
///
/// # Errors
///
/// [`B1Refused::NotComparable`] when B0's hash is empty or not 64 lowercase hex digits,
/// which is no B0 at all; nothing is recorded then. [`B1Refused::Backup`] when B1 does
/// not count. [`B1Refused::WriteLog`] when the comparison cannot be recorded.
pub fn report_b1(
    backups: &BackupStore,
    log: &JobWriteLog<'_>,
    b0: &RestorePoint,
    b1_id: &str,
) -> Result<Comparison, B1Refused> {
    let b1 = backups
        .verified(b1_id)
        .map_err(|e| B1Refused::Backup(e.to_string()))?
        .meta;
    let comparison = compare_with_b0(&b0.sha256, &b1.sha256).map_err(B1Refused::NotComparable)?;
    log.record(WriteEvent::B1Digest {
        b0_id: b0.backup_id.clone(),
        b1_id: b1.id,
        b0_sha256: b0.sha256.clone(),
        b1_sha256: b1.sha256,
        equal: comparison == Comparison::Equal,
    })
    .map_err(|e| B1Refused::WriteLog(e.to_string()))?;
    Ok(comparison)
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn a_not_allowed_restore_shows_its_cause_once_in_a_chain_walk() {
        let cases = [
            tables::check_writable_frame(0x25, 0, 6, 4).expect_err("not a frame"),
            tables::check_writable_frame(0x01, 0, 0, 70).expect_err("not editable"),
        ];
        for cause in cases {
            let text = cause.to_string();
            let refused = RestoreRefused::from(cause);
            assert_eq!(refused.to_string(), text, "{refused}");
            assert_eq!(
                chain_walk(&refused).matches(&text).count(),
                1,
                "{}",
                chain_walk(&refused)
            );
        }
    }
}
