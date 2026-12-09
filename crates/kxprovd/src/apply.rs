//! Simulator apply with per-block read-back (Tester: replies have no sequence number).

use crate::backup::BackupForWrite;
use crate::config::Config;
use crate::locked::LockedStore;
use crate::plan_live::verify_live_diff_hash;
use crate::plan_store::PlanStore;
use crate::time::now_ms;
use crate::transport::{open, AnyTransport};
use crate::write_back::{write_back, Frame, WriteBackError, WriteBackKind};
use crate::write_log::{JobWriteLog, WriteEvent, WriteLogError, WriteTarget};
use kxprov_api::Profile;
use kxtd1232::frame::Access;
use kxtd1232::plan::ChunkWrite;
use kxtd1232::tables;
use kxtd1232::Client;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApplyError {
    #[error("protocol")]
    Protocol(#[from] kxtd1232::Error),
    #[error("plan")]
    Plan(#[from] crate::plan_store::PlanError),
    #[error("backup")]
    Backup(#[from] crate::backup::BackupError),
    #[error("no verified backup")]
    NoBackup,
    #[error("read-back mismatch at table {0:#x} record {1} word {2}")]
    ReadBackMismatch(u8, u16, u16),
    #[error("simulator-only")]
    NotSim,
    #[error("the backup gate was passed for another profile or line than this write's")]
    GateForAnotherWrite,
    #[error("transport: {0}")]
    Transport(String),
    #[error("write log")]
    WriteLog(#[from] WriteLogError),
    #[error("not allowed")]
    NotAllowed(#[from] kxtd1232::error::NotAllowed),
    /// The phone system gave a table shorter than the records the plan writes. Nothing
    /// was sent.
    #[error("the table read is {got} bytes, and the plan writes up to byte {needed}")]
    ShortTable { needed: usize, got: usize },
    /// The phone system's records changed since the plan was made. Nothing was sent.
    #[error("the phone system's records changed since the plan was made")]
    LiveBaseChanged,
    #[error("{}; the frames it wrote were not all put back", failure.report())]
    NotRolledBack {
        failure: Box<ApplyError>,
        #[source]
        rollback: RollbackError,
    },
}

/// Why an apply's frames were not all put back.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RollbackError {
    /// A frame to put back could not be built from the plan's base bytes.
    #[error("a frame to put back could not be built")]
    Frame(#[source] WriteLogError),
    /// The line for the rollback's own session did not open.
    #[error("transport: {0}")]
    Transport(String),
    /// The rollback's own session did not sign on.
    #[error("sign-on failed")]
    SignOn(#[source] kxtd1232::Error),
    /// A frame was not put back and read back, or its intent was not logged.
    #[error(transparent)]
    WriteBack(WriteBackError),
}

impl ApplyError {
    /// What an operator is shown: this failure, and, when the frames were not put back,
    /// the rollback cause after it, once.
    pub fn report(&self) -> String {
        match self {
            Self::NotRolledBack { failure, rollback } => {
                format!(
                    "{}; the frames it wrote were not all put back: {}",
                    failure.report(),
                    rollback.report()
                )
            }
            Self::Protocol(e) => format!("{self}: {e}"),
            Self::Plan(e) => format!("{self}: {e}"),
            Self::Backup(e) => format!("{self}: {e}"),
            Self::WriteLog(e) => format!("{self}: {e}"),
            Self::NotAllowed(e) => format!("{self}: {e}"),
            Self::NoBackup
            | Self::ReadBackMismatch(..)
            | Self::NotSim
            | Self::GateForAnotherWrite
            | Self::Transport(_)
            | Self::LiveBaseChanged
            | Self::ShortTable { .. } => self.to_string(),
        }
    }
}

impl RollbackError {
    fn report(&self) -> String {
        match self {
            Self::Frame(e) => format!("a frame to put back could not be built: {e}"),
            Self::Transport(e) => format!("transport: {e}"),
            Self::SignOn(e) => format!("sign-on failed: {e}"),
            Self::WriteBack(e) => e.report(),
        }
    }
}

/// How an apply failed, by whether anything that could change the unit was sent. LOCKED
/// means the unit's state is not known, so only [`ApplyFailure::MayHaveSent`] locks.
#[derive(Debug, Error)]
pub enum ApplyFailure {
    /// The apply stopped before its first write frame. The unit is as it was.
    #[error(transparent)]
    NothingSent(ApplyError),
    /// The apply stopped at its first write frame or after it, and every frame it had
    /// logged an intent for was written back from the plan's base bytes and read back.
    /// The unit is as it was before the apply.
    #[error(transparent)]
    RolledBack(ApplyError),
    /// The apply stopped at its first write frame or after it, and its frames were not
    /// all put back. What the unit holds is not known.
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

impl From<crate::plan_live::LiveBaseError> for ApplyError {
    fn from(refused: crate::plan_live::LiveBaseError) -> Self {
        use crate::plan_live::LiveBaseError;
        match refused {
            LiveBaseError::Plan(plan) => Self::Plan(plan),
            LiveBaseError::Transport(line) => Self::Transport(line),
            LiveBaseError::Protocol(fault) => Self::Protocol(fault),
            LiveBaseError::ShortTable { needed, got } => Self::ShortTable { needed, got },
            LiveBaseError::Changed => Self::LiveBaseChanged,
        }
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
/// against the plan, opening the line or signing on. Any failure from the first write
/// frame on, whether or not that frame reached the unit, is followed by a rollback: every
/// frame the apply logged an intent for is written back, last first, from the plan's base
/// bytes, on a session of its own, through the one write-back path of
/// [`crate::write_back`], and each is read back. [`ApplyFailure::RolledBack`] when that
/// worked, so that the unit is as it was; [`ApplyFailure::MayHaveSent`] when any frame
/// could not be put back or the rollback could not be logged.
///
/// Each write is recorded in the job's write log before its frame is sent, and again
/// once it is read back. No frame is sent whose intent could not be recorded: when that
/// is the first write it is [`ApplyFailure::NothingSent`], and when a write was already
/// sent it ends in a rollback. A write that was read back and could not be recorded so
/// ends in a rollback too. A write with no true target (an odd number of bytes, no
/// words, or more than [`crate::write_log::MAX_WRITE_WORDS`]) refuses the apply before
/// any session is opened and before any intent is logged.
pub fn run_apply(
    config: &Config,
    port: &crate::port::DeviceArbiter,
    profile: Profile,
    plans: &PlanStore,
    job: ApplyJob<'_>,
) -> Result<usize, ApplyFailure> {
    let log = job.log;
    let job_id = job.job_id;
    let b0_id = job.backup.backup().map(|b0| b0.id.clone());
    let ReadyToWrite { mut client, writes } = ready_to_write(config, port, profile, plans, job)?;
    let mut intended = 0;
    match send_writes(&mut client, &writes, log, &mut intended) {
        Ok(()) => {
            crate::discard::end_kxtd_session_binary(&mut client);
            Ok(writes.len())
        }
        Err(Stopped::BeforeAnyFrame(e)) => Err(ApplyFailure::NothingSent(e)),
        Err(Stopped::AfterAFrame(failure)) => {
            drop(client);
            let touched = &writes[..intended];
            match roll_back(config, port, job_id, log, b0_id, touched) {
                Ok(()) => Err(ApplyFailure::RolledBack(failure)),
                Err(rollback) => Err(ApplyFailure::MayHaveSent(ApplyError::NotRolledBack {
                    failure: Box::new(failure),
                    rollback,
                })),
            }
        }
    }
}

/// Where an apply stopped while sending its writes.
enum Stopped {
    /// At the first write's intent: no frame was sent.
    BeforeAnyFrame(ApplyError),
    /// At a frame that was sent or may have been, or after one.
    AfterAFrame(ApplyError),
}

/// Sends every write in turn. `intended` counts the writes whose intent was logged, the
/// one that failed included.
fn send_writes(
    client: &mut Client<AnyTransport>,
    writes: &[(ChunkWrite, WriteTarget)],
    log: &JobWriteLog<'_>,
    intended: &mut usize,
) -> Result<(), Stopped> {
    for (w, target) in writes {
        let logged = log.record(WriteEvent::WriteIntent { target: *target });
        match logged.map_err(ApplyError::WriteLog) {
            Ok(()) => *intended += 1,
            Err(e) if *intended == 0 => return Err(Stopped::BeforeAnyFrame(e)),
            Err(e) => return Err(Stopped::AfterAFrame(e)),
        }
        apply_one_write(client, w).map_err(Stopped::AfterAFrame)?;
        log.record(WriteEvent::WriteVerified { target: *target })
            .map_err(|e| Stopped::AfterAFrame(e.into()))?;
    }
    Ok(())
}

/// Puts back, last first, every write of `touched` from the plan's base bytes, on a
/// session of its own. The reason it could not, as text.
fn roll_back(
    config: &Config,
    port: &crate::port::DeviceArbiter,
    job_id: &str,
    log: &JobWriteLog<'_>,
    b0_id: Option<String>,
    touched: &[(ChunkWrite, WriteTarget)],
) -> Result<(), RollbackError> {
    let frames = touched
        .iter()
        .rev()
        .map(|(w, _)| Frame::new(w.table, w.record, w.word, w.base.clone()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(RollbackError::Frame)?;
    let pwd = config.password.clone();
    let transport = open(config, port, job_id).map_err(RollbackError::Transport)?;
    let mut client = crate::transport::client(config, transport, Access::ReadWrite);
    crate::transport::login(&mut client, &pwd).map_err(RollbackError::SignOn)?;
    write_back(
        &mut client,
        log,
        &WriteBackKind::Rollback { b0_id },
        &frames,
    )
    .map_err(|failed| RollbackError::WriteBack(failed.error))?;
    crate::discard::end_kxtd_session_binary(&mut client);
    Ok(())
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
            tables::check_writable_frame(target.table, target.record, target.word, target.words)?;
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
    #[test]
    fn the_job_s_live_base_check_tells_a_changed_base_apart_from_a_fault_on_the_way() {
        use crate::plan_live::LiveBaseError;
        assert!(matches!(
            ApplyError::from(LiveBaseError::Changed),
            ApplyError::LiveBaseChanged
        ));
        assert!(matches!(
            ApplyError::from(LiveBaseError::Transport("busy".into())),
            ApplyError::Transport(line) if line == "busy"
        ));
        assert!(matches!(
            ApplyError::from(LiveBaseError::Protocol(kxtd1232::Error::Timeout)),
            ApplyError::Protocol(kxtd1232::Error::Timeout)
        ));
        assert!(matches!(
            ApplyError::from(LiveBaseError::Plan(PlanError::NotFound)),
            ApplyError::Plan(PlanError::NotFound)
        ));
        assert!(matches!(
            ApplyError::from(LiveBaseError::ShortTable {
                needed: 70,
                got: 64
            }),
            ApplyError::ShortTable {
                needed: 70,
                got: 64
            }
        ));
    }

    use super::{ApplyError, ApplyFailure, RollbackError};
    use crate::backup::BackupError;
    use crate::plan_store::PlanError;
    use crate::test_chain::chain_walk;
    use crate::write_log::WriteLogError;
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

    #[test]
    fn an_apply_that_was_not_rolled_back_keeps_both_causes_typed() {
        let failed = ApplyError::NotRolledBack {
            failure: Box::new(ApplyError::ReadBackMismatch(0x25, 3, 0)),
            rollback: RollbackError::Transport("no line".into()),
        };

        assert_eq!(
            failed.to_string(),
            "read-back mismatch at table 0x25 record 3 word 0; the frames it wrote were not all \
             put back"
        );
        let cause = failed
            .source()
            .and_then(|e| e.downcast_ref::<RollbackError>());
        assert!(
            matches!(cause, Some(RollbackError::Transport(e)) if e == "no line"),
            "{cause:?}"
        );
        let walked = chain_walk(&failed);
        assert_eq!(walked.matches("transport: no line").count(), 1, "{walked}");
        assert!(
            !failed.to_string().contains("transport: no line"),
            "{}",
            failed.to_string()
        );
        let reported = failed.report();
        assert_eq!(
            reported.matches("transport: no line").count(),
            1,
            "{reported}"
        );
        assert!(reported.contains("read-back mismatch"), "{reported}");
    }

    #[test]
    fn a_write_back_failure_in_a_rollback_is_reported_once_by_a_chain_walker() {
        let inner = crate::write_back::WriteBackError::NotWrittenBack(0x25, 3, 0);
        let text = inner.to_string();
        let failed = RollbackError::WriteBack(inner);

        assert_eq!(failed.to_string(), text);
        assert!(failed.source().is_none(), "{:?}", failed.source());
    }

    fn not_rolled_back(rollback: RollbackError) -> ApplyError {
        ApplyError::NotRolledBack {
            failure: Box::new(ApplyError::ReadBackMismatch(0x25, 3, 0)),
            rollback,
        }
    }

    #[test]
    fn a_protocol_error_in_a_rollback_is_in_the_chain_once() {
        let cause = kxtd1232::Error::Timeout;
        let text = cause.to_string();
        let failed = not_rolled_back(RollbackError::WriteBack(
            crate::write_back::WriteBackError::Protocol(cause),
        ));

        assert_eq!(
            chain_walk(&failed).matches(&text).count(),
            1,
            "{}",
            chain_walk(&failed)
        );
        assert!(
            !failed.to_string().contains(&text),
            "{}",
            failed.to_string()
        );
        assert_eq!(
            failed.report().matches(&text).count(),
            1,
            "{}",
            failed.report()
        );
        assert!(
            failed.report().starts_with("read-back mismatch"),
            "{}",
            failed.report()
        );
        assert!(
            failed.report().contains("protocol: "),
            "{}",
            failed.report()
        );
    }

    #[test]
    fn a_write_log_error_in_a_rollback_is_in_the_chain_once() {
        let cause = crate::write_log::WriteLogError::Empty;
        let text = cause.to_string();
        let as_write_back = not_rolled_back(RollbackError::WriteBack(
            crate::write_back::WriteBackError::WriteLog(cause),
        ));
        assert_eq!(
            chain_walk(&as_write_back).matches(&text).count(),
            1,
            "{}",
            chain_walk(&as_write_back)
        );
        assert_eq!(as_write_back.report().matches(&text).count(), 1);

        let as_frame =
            not_rolled_back(RollbackError::Frame(crate::write_log::WriteLogError::Empty));
        assert_eq!(
            chain_walk(&as_frame).matches(&text).count(),
            1,
            "{}",
            chain_walk(&as_frame)
        );
        assert!(
            !as_frame.to_string().contains(&text),
            "{}",
            as_frame.to_string()
        );
        assert_eq!(
            as_frame.report().matches(&text).count(),
            1,
            "{}",
            as_frame.report()
        );
        assert!(
            as_frame
                .report()
                .contains("a frame to put back could not be built: "),
            "{}",
            as_frame.report()
        );
    }

    #[test]
    fn report_puts_a_source_only_cause_in_the_operator_text() {
        let sign_on = not_rolled_back(RollbackError::SignOn(kxtd1232::Error::Timeout));
        let text = kxtd1232::Error::Timeout.to_string();
        assert!(
            !sign_on.to_string().contains(&text),
            "{}",
            sign_on.to_string()
        );
        assert_eq!(
            sign_on.report().matches(&text).count(),
            1,
            "{}",
            sign_on.report()
        );
        assert!(
            sign_on.report().contains("sign-on failed: "),
            "{}",
            sign_on.report()
        );

        let transport = not_rolled_back(RollbackError::Transport("no line".into()));
        assert_eq!(
            transport.report().matches("transport: no line").count(),
            1,
            "{}",
            transport.report()
        );
    }

    #[test]
    fn report_keeps_the_cause_of_a_protocol_plan_backup_or_write_log_error() {
        let cases: [ApplyError; 4] = [
            ApplyError::Protocol(kxtd1232::Error::Timeout),
            ApplyError::Plan(PlanError::NotFound),
            ApplyError::Backup(BackupError::NoBackupForWrite),
            ApplyError::WriteLog(WriteLogError::Empty),
        ];
        for failed in cases {
            let cause = failed.source().expect("source").to_string();
            assert!(
                !failed.to_string().contains(&cause),
                "Display {failed} still interpolates {cause}"
            );
            assert_eq!(failed.report(), format!("{failed}: {cause}"), "{failed:?}");
            assert_eq!(
                chain_walk(&failed).matches(&cause).count(),
                1,
                "{}",
                chain_walk(&failed)
            );
            assert_eq!(
                failed.report().matches(&cause).count(),
                1,
                "{}",
                failed.report()
            );
        }
    }

    #[test]
    fn a_protocol_failure_of_an_apply_that_was_not_rolled_back_is_in_the_chain_once() {
        let cause = kxtd1232::Error::Timeout;
        let text = cause.to_string();
        let failed = ApplyError::NotRolledBack {
            failure: Box::new(ApplyError::Protocol(cause)),
            rollback: RollbackError::Transport("no line".into()),
        };

        assert!(failed.to_string().contains(&text), "{}", failed.to_string());
        assert_eq!(
            chain_walk(&failed).matches(&text).count(),
            1,
            "{}",
            chain_walk(&failed)
        );
        assert_eq!(
            failed.report().matches(&text).count(),
            1,
            "{}",
            failed.report()
        );
        assert!(
            failed.report().starts_with("protocol: "),
            "{}",
            failed.report()
        );
    }

    #[test]
    fn a_not_allowed_apply_shows_its_cause_once() {
        let cause = kxtd1232::tables::check_writable_frame(0x25, 0, 6, 4).expect_err("not a frame");
        let text = cause.to_string();
        let failed = ApplyError::from(cause);
        let walked = chain_walk(&failed);
        assert_eq!(walked.matches(&text).count(), 1, "{walked}");
        assert_eq!(
            failed.report().matches(&text).count(),
            1,
            "{}",
            failed.report()
        );
    }
}
