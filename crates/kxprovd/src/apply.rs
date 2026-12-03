//! Simulator apply with per-block read-back (Tester: replies have no sequence number).

use crate::backup::BackupForWrite;
use crate::config::Config;
use crate::locked::LockedStore;
use crate::plan_live::verify_live_diff_hash;
use crate::plan_store::PlanStore;
use crate::time::now_ms;
use crate::transport::{open, AnyTransport};
use crate::write_log::{JobWriteLog, WriteEvent, WriteLogError, WriteTarget};
use kxprov_api::Profile;
use kxtd1232::frame::Access;
use kxtd1232::plan::ChunkWrite;
use kxtd1232::Client;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApplyError {
    #[error("protocol: {0}")]
    Protocol(#[from] kxtd1232::Error),
    #[error("plan: {0}")]
    Plan(#[from] crate::plan_store::PlanError),
    #[error("backup: {0}")]
    Backup(#[from] crate::backup::BackupError),
    #[error("no verified backup; header tail unavailable")]
    NoBackup,
    #[error("read-back mismatch at table {0:#x} record {1} word {2}")]
    ReadBackMismatch(u8, u16, u16),
    #[error("simulator-only")]
    NotSim,
    #[error("the backup gate was passed for another profile or line than this write's")]
    GateForAnotherWrite,
    #[error("transport: {0}")]
    Transport(String),
    #[error("write log: {0}")]
    WriteLog(#[from] WriteLogError),
}

/// How an apply failed, by whether anything that could change the unit was sent. LOCKED
/// means the unit's state is not known, so only [`ApplyFailure::MayHaveSent`] locks.
#[derive(Debug, Error)]
pub enum ApplyFailure {
    /// The apply stopped before its first write frame. The unit is as it was.
    #[error(transparent)]
    NothingSent(ApplyError),
    /// The apply stopped at its first write frame or after it. What the unit holds is
    /// not known.
    #[error(transparent)]
    MayHaveSent(ApplyError),
}

/// A failure of one of the steps before the first write frame. It turns into
/// [`ApplyFailure::NothingSent`] and into nothing else, and [`ready_to_write`] can fail
/// with nothing else, so a step put there cannot be taken for one that sent a write.
struct BeforeAnyWrite(ApplyError);

impl<E: Into<ApplyError>> From<E> for BeforeAnyWrite {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}

impl From<BeforeAnyWrite> for ApplyFailure {
    fn from(refused: BeforeAnyWrite) -> Self {
        Self::NothingSent(refused.0)
    }
}

/// A session signed on for writing, and the writes it is about to send, each with the
/// target that will be logged before the frame.
struct ReadyToWrite {
    client: Client<AnyTransport>,
    writes: Vec<(ChunkWrite, WriteTarget)>,
}

pub struct ApplyJob<'a> {
    pub job_id: &'a str,
    pub plan_id: &'a kxprov_api::PlanId,
    pub diff_hash: &'a kxprov_api::DiffHash,
    pub token: &'a kxprov_api::TokenId,
    /// The backup gate's answer for this write. The gate is asked once, before the apply
    /// is journaled, so that the journal names the backup the gate accepted.
    pub backup: &'a BackupForWrite,
    /// Where each write is recorded before it is sent and again once it is read back.
    pub log: &'a JobWriteLog<'a>,
}

/// Refuses an apply on any transport but the simulator.
///
/// # Errors
///
/// [`ApplyError::NotSim`] on the serial transport.
pub fn refuse_off_the_simulator(config: &Config) -> Result<(), ApplyError> {
    if config.transport == crate::config::TransportKind::Sim {
        Ok(())
    } else {
        Err(ApplyError::NotSim)
    }
}

/// Applies a plan: every write is sent and read back.
///
/// # Errors
///
/// [`ApplyFailure::NothingSent`] when a step before the first write frame failed: the
/// transport, a backup gate passed for another write, the plan, the check of the unit
/// against the plan, opening the line or signing on. [`ApplyFailure::MayHaveSent`] for
/// any failure from the first write frame on, whether or not that frame reached the unit.
///
/// Each write is recorded in the job's write log before its frame is sent, and again
/// once it is read back. No frame is sent whose intent could not be recorded: when that
/// is the first write it is [`ApplyFailure::NothingSent`], and when a write was already
/// sent it is [`ApplyFailure::MayHaveSent`]. A write that was read back and could not be
/// recorded so is [`ApplyFailure::MayHaveSent`]. A write with no true target (an odd
/// number of bytes, no words, or more than [`crate::write_log::MAX_WRITE_WORDS`]) refuses
/// the apply before any session is opened and before any intent is logged.
pub fn run_apply(
    config: &Config,
    port: &crate::port::DeviceArbiter,
    profile: Profile,
    plans: &PlanStore,
    job: ApplyJob<'_>,
) -> Result<usize, ApplyFailure> {
    let log = job.log;
    let ReadyToWrite { mut client, writes } = ready_to_write(config, port, profile, plans, job)?;
    for (sent_before, (w, target)) in writes.iter().enumerate() {
        let intent = log.record(WriteEvent::WriteIntent { target: *target });
        match intent.map_err(ApplyError::WriteLog) {
            Ok(()) => {}
            Err(e) if sent_before == 0 => return Err(ApplyFailure::NothingSent(e)),
            Err(e) => return Err(ApplyFailure::MayHaveSent(e)),
        }
        apply_one_write(&mut client, w).map_err(ApplyFailure::MayHaveSent)?;
        log.record(WriteEvent::WriteVerified { target: *target })
            .map_err(|e| ApplyFailure::MayHaveSent(e.into()))?;
    }
    crate::discard::end_kxtd_session_binary(&mut client);
    Ok(writes.len())
}

/// Everything an apply does before its first write frame. The writes are checked for a
/// true target first, so a write that cannot be framed refuses before any session is
/// opened. Nothing here then sends a frame that can change the unit: the two sessions
/// it opens read and sign on, and no more.
fn ready_to_write(
    config: &Config,
    port: &crate::port::DeviceArbiter,
    profile: Profile,
    plans: &PlanStore,
    job: ApplyJob<'_>,
) -> Result<ReadyToWrite, BeforeAnyWrite> {
    let ApplyJob {
        job_id,
        plan_id,
        diff_hash,
        token,
        backup,
        log: _,
    } = job;
    refuse_off_the_simulator(config)?;
    if !backup.is_for(profile, config.transport) {
        return Err(ApplyError::GateForAnotherWrite.into());
    }
    let now = now_ms();
    let rec = plans.verify_for_apply(plan_id, diff_hash, profile, token, now)?;
    let writes = rec
        .writes
        .iter()
        .map(|w| {
            let write = ChunkWrite {
                table: w.table,
                record: w.record,
                word: w.word,
                base: w.base.clone(),
                new: w.new.clone(),
            };
            let target = WriteTarget::try_from(&write)?;
            Ok::<_, ApplyError>((write, target))
        })
        .collect::<Result<Vec<_>, ApplyError>>()?;
    verify_live_diff_hash(config, port, job_id, profile, plans, plan_id, diff_hash)?;
    let pwd = config.password.clone();
    let transport = open(config, port, job_id).map_err(ApplyError::Transport)?;
    let mut client = crate::transport::client(config, transport, Access::ReadWrite);
    crate::transport::login(&mut client, &pwd)?;
    Ok(ReadyToWrite { client, writes })
}

fn apply_one_write(client: &mut Client<AnyTransport>, w: &ChunkWrite) -> Result<(), ApplyError> {
    let nwords = (w.new.len() / 2) as u8;
    client.write(w.table, w.record, w.word, &w.new)?;
    let got = client.read(w.table, w.record, w.word, nwords)?;
    if got != w.new {
        return Err(ApplyError::ReadBackMismatch(w.table, w.record, w.word));
    }
    Ok(())
}

pub fn lock_on_apply_failure(
    locked: &LockedStore,
    reason: &str,
    job_id: &str,
) -> Result<(), crate::locked::LockedError> {
    locked.set_locked(reason, Some(job_id), now_ms())
}

#[cfg(test)]
mod tests {
    use super::{ApplyError, ApplyFailure};
    use crate::backup::BackupError;
    use std::error::Error;

    #[test]
    fn a_failure_reads_as_its_cause_on_either_side_of_the_first_write_frame() {
        let on_both_sides = [ApplyFailure::NothingSent, ApplyFailure::MayHaveSent];
        for failed in on_both_sides {
            let plain = failed(ApplyError::NotSim);
            assert_eq!(plain.to_string(), ApplyError::NotSim.to_string());
            assert!(plain.source().is_none(), "{plain:?}");

            let with_a_cause = failed(ApplyError::Backup(BackupError::NoBackupForWrite));
            assert_eq!(
                with_a_cause.to_string(),
                ApplyError::Backup(BackupError::NoBackupForWrite).to_string()
            );
            let cause = with_a_cause.source().map(ToString::to_string);
            assert_eq!(cause, Some(BackupError::NoBackupForWrite.to_string()));
        }
    }
}
