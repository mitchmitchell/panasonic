#[cfg(target_os = "linux")]
pub mod device;
pub mod journal;

use crate::smdr_reader::SmdrSource;
use journal::{LeaseEvent, LeaseLog};
use kxtd1232::{Transport, TransportError};
use kxtd1232_sim::SimTransport;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const POISON_RECOVERY_REASON: &str = "each port critical section only swaps the transport Option, the holder and the waiter count, so a panic cannot leave a half-applied update; refusing every later lease and read would take the port down for nothing";

fn recover_from_poison<G>(poisoned: std::sync::PoisonError<G>) -> G {
    tracing::warn!(
        reason = POISON_RECOVERY_REASON,
        "port lock was poisoned; continuing"
    );
    poisoned.into_inner()
}

pub const DEFAULT_MAX_LEASE_WAITERS: usize = 4;
pub const DEFAULT_LEASE_TIMEOUT: Duration = Duration::from_secs(30);
pub const SMDR_RECV_SLICE: Duration = Duration::from_millis(50);
pub const DEFAULT_RELEASE_STEP_TIMEOUT: Duration = Duration::from_secs(3);

pub const END_BINARY: [u8; 3] = [0x02, 0x0B, 0x0D];
pub const END_BINARY_ACK: [u8; 4] = [0x03, 0x0B, 0x00, 0x0E];
pub const BYE: &[u8] = b"BYE\r\n";
pub const PRG: &[u8] = b"PRG\r\n";
pub const ECS_OF: &[u8] = b"ECS OF\r\n";

pub const DTR_LOW_PERIOD: Duration = Duration::from_millis(1_500);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DtrError {
    #[error("DTR drop (B0): {0}")]
    Hangup(String),
    #[error("flushing input after the DTR drop: {0}")]
    Flush(String),
    #[error("restoring line speed after the DTR drop: {0}")]
    Restore(String),
    #[error("line speed after the DTR drop reads back as {got}, expected {expected}")]
    SpeedMismatch { expected: String, got: String },
}

pub trait PortRelease: Transport {
    fn drop_dtr(&mut self) -> Result<(), DtrError>;
}

pub trait LeaseLine {
    fn end_lease(
        &mut self,
        mode: SessionMode,
        step_timeout: Duration,
    ) -> Result<(), PortReleaseError>;
}

impl<T: PortRelease> LeaseLine for T {
    fn end_lease(
        &mut self,
        mode: SessionMode,
        step_timeout: Duration,
    ) -> Result<(), PortReleaseError> {
        end_session(self, mode, step_timeout)
    }
}

impl LeaseLine for () {
    fn end_lease(
        &mut self,
        _mode: SessionMode,
        _step_timeout: Duration,
    ) -> Result<(), PortReleaseError> {
        Ok(())
    }
}

pub type DeviceArbiter = PortManager<()>;

impl PortRelease for SimTransport {
    fn drop_dtr(&mut self) -> Result<(), DtrError> {
        self.reconnect();
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMode {
    SignedOut,
    Text,
    Binary,
}

impl SessionMode {
    pub(crate) fn after_send(self, data: &[u8]) -> Self {
        if data == ECS_OF {
            Self::Text
        } else if data == PRG {
            Self::Binary
        } else if data == END_BINARY {
            Self::Text
        } else if data == BYE {
            Self::SignedOut
        } else {
            self
        }
    }
}

const RECV_OTHER_ERROR_AS_NO_ACK_REASON: &str = "TransportError is non_exhaustive and NothingWritten is send-side only; any such recv error means no acknowledging reply arrived, so the step counts as unacknowledged and release still ends with the DTR drop, which is the spec's recovery for an unresponsive unit";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitFailure {
    NoAck,
    LinkDropped,
}

fn wait_for(
    t: &mut impl Transport,
    timeout: Duration,
    done: impl Fn(&[u8]) -> bool,
) -> Result<(), (WaitFailure, Vec<u8>)> {
    wait_for_from(t, Instant::now(), timeout, done)
}

fn wait_for_from(
    t: &mut impl Transport,
    start: Instant,
    timeout: Duration,
    done: impl Fn(&[u8]) -> bool,
) -> Result<(), (WaitFailure, Vec<u8>)> {
    let deadline = crate::deadline::deadline_after(start, timeout);
    let mut got = Vec::new();
    loop {
        if done(&got) {
            return Ok(());
        }
        let remaining = crate::deadline::remaining(deadline, Instant::now());
        if remaining.is_zero() {
            return Err((WaitFailure::NoAck, got));
        }
        let ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
        match t.recv(ms) {
            Ok(bytes) => got.extend(bytes),
            Err(TransportError::Timeout) => return Err((WaitFailure::NoAck, got)),
            Err(TransportError::LinkDown(_)) => return Err((WaitFailure::LinkDropped, got)),
            Err(_) => {
                tracing::warn!(
                    reason = RECV_OTHER_ERROR_AS_NO_ACK_REASON,
                    "recv returned a non-timeout, non-link-down error during a release ack wait"
                );
                return Err((WaitFailure::NoAck, got));
            }
        }
    }
}

fn has_ok_line(text: &[u8]) -> bool {
    String::from_utf8_lossy(text)
        .split('\n')
        .any(|l| l.trim() == "OK")
}

pub(crate) fn end_session(
    t: &mut impl PortRelease,
    mode: SessionMode,
    step_timeout: Duration,
) -> Result<(), PortReleaseError> {
    let logged_out = match mode {
        SessionMode::SignedOut => Ok(()),
        SessionMode::Binary => end_binary(t, step_timeout).and_then(|()| bye(t, step_timeout)),
        SessionMode::Text => bye(t, step_timeout),
    };
    let dtr = t.drop_dtr().map_err(PortReleaseError::DropDtr);
    logged_out.and(dtr)
}

fn end_binary(t: &mut impl Transport, step_timeout: Duration) -> Result<(), PortReleaseError> {
    t.send(&END_BINARY)
        .map_err(PortReleaseError::EndBinarySend)?;
    wait_for(t, step_timeout, |got| {
        got.windows(END_BINARY_ACK.len())
            .any(|w| w == END_BINARY_ACK)
    })
    .map_err(|(why, got)| match why {
        WaitFailure::NoAck => PortReleaseError::EndBinaryNotAcked {
            got: ReplyBytes(got),
        },
        WaitFailure::LinkDropped => PortReleaseError::EndBinaryLinkDropped {
            got: ReplyBytes(got),
        },
    })
}

fn bye(t: &mut impl Transport, step_timeout: Duration) -> Result<(), PortReleaseError> {
    t.send(BYE).map_err(PortReleaseError::ByeSend)?;
    wait_for(t, step_timeout, has_ok_line).map_err(|(why, got)| match why {
        WaitFailure::NoAck => PortReleaseError::ByeNotAcked {
            got: ReplyBytes(got),
        },
        WaitFailure::LinkDropped => PortReleaseError::ByeLinkDropped {
            got: ReplyBytes(got),
        },
    })
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LeaseError {
    #[error("programming lease queue full ({max} waiters)")]
    QueueFull { max: usize },
    #[error("programming lease not granted within {waited_ms} ms")]
    Timeout { waited_ms: u64 },
    #[error("lease journal: {0}")]
    Journal(#[from] std::io::Error),
}

#[cfg(target_os = "linux")]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LeasedOpenError {
    #[error("{0}")]
    Lease(LeaseError),
    #[error("programming open: {0}")]
    Device(device::DeviceError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortMode {
    Smdr,
    Programming,
}

struct State<T> {
    transport: Option<T>,
    waiters: usize,
    holder: Option<String>,
}

struct Shared<T> {
    state: Mutex<State<T>>,
    returned: Condvar,
    journal: Mutex<Box<dyn LeaseLog>>,
    max_waiters: usize,
    release_step_timeout: Duration,
    leased: Arc<AtomicBool>,
    lease_epoch: Arc<AtomicU64>,
    resume_guard: Arc<Mutex<()>>,
    #[cfg(target_os = "linux")]
    device: Mutex<Option<Arc<Mutex<device::SmdrDevice>>>>,
}

impl<T> Shared<T> {
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(recover_from_poison)
    }

    fn record(&self, event: LeaseEvent, job_id: &str) -> std::io::Result<()> {
        self.journal
            .lock()
            .unwrap_or_else(recover_from_poison)
            .append(event, job_id)
    }

    fn record_refusal(&self, event: LeaseEvent, job_id: &str) {
        if let Err(e) = self.record(event, job_id) {
            tracing::error!(job_id, ?event, error = %e, "lease journal write failed; returning the typed refusal");
        }
    }

    fn restore(&self, transport: T) {
        {
            let mut state = self.lock();
            state.transport = Some(transport);
            state.holder = None;
        }
        self.leased.store(false, Ordering::SeqCst);
        self.returned.notify_all();
    }
}

pub struct PortManager<T: LeaseLine> {
    shared: Arc<Shared<T>>,
}

impl<T: LeaseLine> PortManager<T> {
    pub fn new(transport: T, journal: impl LeaseLog + 'static, max_waiters: usize) -> Self {
        Self::with_release_step_timeout(
            transport,
            journal,
            max_waiters,
            DEFAULT_RELEASE_STEP_TIMEOUT,
        )
    }

    pub fn with_release_step_timeout(
        transport: T,
        journal: impl LeaseLog + 'static,
        max_waiters: usize,
        release_step_timeout: Duration,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    transport: Some(transport),
                    waiters: 0,
                    holder: None,
                }),
                returned: Condvar::new(),
                journal: Mutex::new(Box::new(journal)),
                max_waiters,
                release_step_timeout,
                leased: Arc::new(AtomicBool::new(false)),
                lease_epoch: Arc::new(AtomicU64::new(0)),
                resume_guard: Arc::new(Mutex::new(())),
                #[cfg(target_os = "linux")]
                device: Mutex::new(None),
            }),
        }
    }

    pub fn mode(&self) -> PortMode {
        if self.shared.lock().transport.is_some() {
            PortMode::Smdr
        } else {
            PortMode::Programming
        }
    }

    pub fn smdr_handle(&self) -> SmdrHandle<T> {
        SmdrHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    pub fn request_lease(
        &self,
        job_id: &str,
        timeout: Duration,
    ) -> Result<ProgrammingLease<T>, LeaseError> {
        self.shared.record(LeaseEvent::Requested, job_id)?;
        let mut state = self.shared.lock();
        if state.transport.is_none() && state.waiters >= self.shared.max_waiters {
            drop(state);
            self.shared.record_refusal(LeaseEvent::Refused, job_id);
            return Err(LeaseError::QueueFull {
                max: self.shared.max_waiters,
            });
        }
        state.waiters += 1;
        let start = Instant::now();
        let (mut state, _) = self
            .shared
            .returned
            .wait_timeout_while(state, timeout, |s| s.transport.is_none())
            .unwrap_or_else(recover_from_poison);
        state.waiters -= 1;
        let resume = self
            .shared
            .resume_guard
            .lock()
            .unwrap_or_else(recover_from_poison);
        let taken = state.transport.take();
        self.shared.returned.notify_all();
        let Some(transport) = taken else {
            drop(state);
            self.shared.record_refusal(LeaseEvent::TimedOut, job_id);
            return Err(LeaseError::Timeout {
                waited_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            });
        };
        state.holder = Some(job_id.to_string());
        {
            #[cfg(target_os = "linux")]
            let slot = self
                .shared
                .device
                .lock()
                .unwrap_or_else(recover_from_poison);
            #[cfg(target_os = "linux")]
            let _reads_stopped = slot
                .as_ref()
                .map(|d| d.lock().unwrap_or_else(recover_from_poison));
            self.shared.lease_epoch.fetch_add(1, Ordering::SeqCst);
            self.shared.leased.store(true, Ordering::SeqCst);
        }
        drop(resume);
        drop(state);
        if let Err(e) = self
            .shared
            .record(LeaseEvent::Granted, job_id)
            .and_then(|()| self.shared.record(LeaseEvent::ReaderPaused, job_id))
        {
            self.shared.restore(transport);
            return Err(LeaseError::Journal(e));
        }
        Ok(ProgrammingLease {
            shared: Arc::clone(&self.shared),
            transport: Some(transport),
            job_id: job_id.to_string(),
            session: SessionMode::SignedOut,
        })
    }

    pub fn inspect_transport<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R> {
        self.shared.lock().transport.as_ref().map(f)
    }

    pub fn holder(&self) -> Option<String> {
        self.shared.lock().holder.clone()
    }

    #[cfg(target_os = "linux")]
    pub fn read_smdr_modem_cts(&self) -> Option<Result<bool, std::io::Error>> {
        if self.shared.leased.load(Ordering::SeqCst) {
            return None;
        }
        let slot = self
            .shared
            .device
            .lock()
            .unwrap_or_else(recover_from_poison);
        let smdr = slot.as_ref()?;
        let device = smdr.lock().unwrap_or_else(recover_from_poison);
        Some(device.read_modem_cts())
    }

    #[cfg(all(target_os = "linux", feature = "test-util"))]
    pub fn test_clear_smdr_device(&self) {
        self.clear_smdr_device();
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn clear_smdr_device(&self) {
        *self
            .shared
            .device
            .lock()
            .unwrap_or_else(recover_from_poison) = None;
        #[cfg(feature = "test-util")]
        crate::test_util::record_smdr_device_clear();
    }

    #[cfg(target_os = "linux")]
    pub fn open_smdr_device(
        &self,
        path: &std::path::Path,
        options: device::SmdrLineOptions,
    ) -> Result<device::SmdrDeviceHandle, device::DeviceError> {
        let mut slot = self
            .shared
            .device
            .lock()
            .unwrap_or_else(recover_from_poison);
        if slot.is_some() {
            return Err(device::DeviceError::AlreadyOpen);
        }
        let opened = Arc::new(Mutex::new(device::SmdrDevice::open(path, options)?));
        *slot = Some(Arc::clone(&opened));
        Ok(device::SmdrDeviceHandle::new(
            opened,
            Arc::clone(&self.shared.leased),
            Arc::clone(&self.shared.lease_epoch),
            Arc::clone(&self.shared.resume_guard),
        ))
    }

    #[cfg(target_os = "linux")]
    pub fn open_programming_device<'lease>(
        &self,
        lease: &'lease ProgrammingLease<T>,
        path: &std::path::Path,
        options: device::SmdrLineOptions,
    ) -> Result<device::ProgrammingDevice<'lease>, device::DeviceError> {
        if !Arc::ptr_eq(&self.shared, &lease.shared) || lease.transport.is_none() {
            return Err(device::DeviceError::NoLease);
        }
        let slot = self
            .shared
            .device
            .lock()
            .unwrap_or_else(recover_from_poison);
        let lock = match slot.as_ref() {
            Some(smdr) => device::FlockCover::HeldBySmdr(Arc::clone(smdr)),
            None => device::FlockCover::Own,
        };
        device::ProgrammingLine::open(path, options, lock, device::PROGRAMMING_SEND_BOUND_MS)
            .map(device::ProgrammingDevice::new)
    }
}

#[cfg(target_os = "linux")]
impl DeviceArbiter {
    pub fn open_leased_device(
        &self,
        job_id: &str,
        timeout: Duration,
        path: &std::path::Path,
        options: device::SmdrLineOptions,
        send_bound_ms: u64,
    ) -> Result<device::LeasedDevice, LeasedOpenError> {
        let lease = self
            .request_lease(job_id, timeout)
            .map_err(LeasedOpenError::Lease)?;
        let cover = {
            let slot = self
                .shared
                .device
                .lock()
                .unwrap_or_else(recover_from_poison);
            match slot.as_ref() {
                Some(smdr) => device::FlockCover::HeldBySmdr(Arc::clone(smdr)),
                None => device::FlockCover::Own,
            }
        };
        let line = device::ProgrammingLine::open(path, options, cover, send_bound_ms)
            .map_err(LeasedOpenError::Device)?;
        Ok(device::LeasedDevice::new(line, lease))
    }
}

pub struct ProgrammingLease<T: LeaseLine> {
    shared: Arc<Shared<T>>,
    transport: Option<T>,
    job_id: String,
    session: SessionMode,
}

impl<T: LeaseLine> ProgrammingLease<T> {
    pub fn session_mode(&self) -> SessionMode {
        self.session
    }

    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    pub fn release(mut self) -> Result<(), PortReleaseError> {
        self.release_inner()
    }

    fn release_inner(&mut self) -> Result<(), PortReleaseError> {
        let Some(mut transport) = self.transport.take() else {
            return Ok(());
        };
        let cycled = transport.end_lease(self.session, self.shared.release_step_timeout);
        self.session = SessionMode::SignedOut;
        self.shared.restore(transport);
        let journaled = self
            .shared
            .record(LeaseEvent::Released, &self.job_id)
            .and_then(|()| self.shared.record(LeaseEvent::ReaderResumed, &self.job_id));
        match (cycled, journaled) {
            (Err(e), _) => Err(e),
            (Ok(()), Err(e)) => Err(PortReleaseError::Journal(e)),
            (Ok(()), Ok(())) => Ok(()),
        }
    }
}

impl<T: PortRelease> Transport for ProgrammingLease<T> {
    fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        match self.transport.as_mut() {
            Some(t) => {
                let sent = t.send(data);
                if sent.is_ok() {
                    self.session = self.session.after_send(data);
                }
                sent
            }
            None => Err(TransportError::NothingWritten("lease released".into())),
        }
    }

    fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TransportError> {
        match self.transport.as_mut() {
            Some(t) => t.recv(timeout_ms),
            None => Err(TransportError::Timeout),
        }
    }

    fn now_ms(&mut self) -> u64 {
        self.transport.as_mut().map_or(0, Transport::now_ms)
    }
}

impl<T: LeaseLine> Drop for ProgrammingLease<T> {
    fn drop(&mut self) {
        if let Err(e) = self.release_inner() {
            tracing::error!(job_id = %self.job_id, error = %e, "programming lease release failed");
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ReplyBytes(Vec<u8>);

impl ReplyBytes {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for ReplyBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReplyBytes({} bytes withheld)", self.0.len())
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PortReleaseError {
    #[error("end-binary 02 0B 0D not sent: {0:?}")]
    EndBinarySend(TransportError),
    #[error("end-binary not acknowledged with 03 0B 00 0E ({} reply bytes withheld)", got.len())]
    EndBinaryNotAcked { got: ReplyBytes },
    #[error("link dropped while waiting for the end-binary ack ({} reply bytes withheld)", got.len())]
    EndBinaryLinkDropped { got: ReplyBytes },
    #[error("BYE not sent: {0:?}")]
    ByeSend(TransportError),
    #[error("BYE not acknowledged with OK ({} reply bytes withheld)", got.len())]
    ByeNotAcked { got: ReplyBytes },
    #[error("link dropped while waiting for the BYE OK ({} reply bytes withheld)", got.len())]
    ByeLinkDropped { got: ReplyBytes },
    #[error("DTR drop failed: {0}")]
    DropDtr(DtrError),
    #[error("lease journal: {0}")]
    Journal(std::io::Error),
}

pub struct SmdrHandle<T: LeaseLine> {
    shared: Arc<Shared<T>>,
}

impl<T: PortRelease> SmdrSource for SmdrHandle<T> {
    fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TransportError> {
        self.recv_from(Instant::now(), timeout_ms)
    }
}

impl<T: PortRelease> SmdrHandle<T> {
    #[cfg(feature = "test-util")]
    pub fn recv_starting_at(
        &mut self,
        now: Instant,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, TransportError> {
        self.recv_from(now, timeout_ms)
    }

    fn recv_from(&mut self, now: Instant, timeout_ms: u64) -> Result<Vec<u8>, TransportError> {
        let deadline = crate::deadline::recv_deadline(now, timeout_ms);
        loop {
            let remaining = crate::deadline::remaining(deadline, Instant::now());
            let state = self.shared.lock();
            let (mut state, _) = self
                .shared
                .returned
                .wait_timeout_while(state, remaining, |s| s.transport.is_none() || s.waiters > 0)
                .unwrap_or_else(recover_from_poison);
            if state.waiters > 0 {
                return Err(TransportError::Timeout);
            }
            let Some(t) = state.transport.as_mut() else {
                return Err(TransportError::Timeout);
            };
            let slice = remaining.min(SMDR_RECV_SLICE);
            let slice_ms = u64::try_from(slice.as_millis()).unwrap_or(u64::MAX);
            match t.recv(slice_ms) {
                Err(TransportError::Timeout) if deadline.is_none_or(|d| Instant::now() < d) => {}
                other => return other,
            }
            drop(state);
            self.shared.returned.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::journal::LeaseJournal;
    use super::{has_ok_line, wait_for_from, DtrError, PortManager, PortRelease};
    use crate::deadline::latest_instant;
    use kxtd1232::{Transport, TransportError};
    use std::time::Duration;

    struct Replies(Vec<Vec<u8>>);

    impl Transport for Replies {
        fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
            Ok(())
        }

        fn recv(&mut self, _timeout_ms: u64) -> Result<Vec<u8>, TransportError> {
            if self.0.is_empty() {
                return Err(TransportError::Timeout);
            }
            Ok(self.0.remove(0))
        }

        fn now_ms(&mut self) -> u64 {
            0
        }
    }

    impl PortRelease for Replies {
        fn drop_dtr(&mut self) -> Result<(), DtrError> {
            Ok(())
        }
    }

    #[test]
    fn an_smdr_read_starting_near_the_clock_maximum_returns_the_bytes() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pm = PortManager::new(
            Replies(vec![b"10/30/26".to_vec()]),
            LeaseJournal::new(dir.path().join("lease.jsonl")),
            1,
        );
        let got = pm.smdr_handle().recv_from(latest_instant(), 1_000);
        assert_eq!(got.ok().as_deref(), Some(&b"10/30/26"[..]));
    }

    #[test]
    fn a_release_wait_starting_near_the_clock_maximum_reads_the_ack() {
        let mut t = Replies(vec![b"O".to_vec(), b"K\r\n".to_vec()]);
        let got = wait_for_from(
            &mut t,
            latest_instant(),
            Duration::from_secs(1),
            has_ok_line,
        );
        assert!(got.is_ok());
    }
}

#[cfg(test)]
mod signon_release_tests {
    use super::{
        end_session, recover_from_poison, DtrError, PortRelease, SessionMode, BYE, ECS_OF,
        END_BINARY, END_BINARY_ACK, PRG,
    };
    use kxtd1232::error::LoginFailure;
    use kxtd1232::frame::Access;
    use kxtd1232::{Client, Error, SignOn, Timing, Transport, TransportError};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::Duration;

    const PASSWORD: &str = "<FIXTURE_PW>";
    const LINE_START: &[u8] = b"\r\n";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Stops {
        BeforeXon,
        AfterXon,
        AfterPassword,
        AtNg,
        AtInUse,
        AtRePrompt,
        AfterEcsOf,
        AfterPrg,
    }

    struct Wire {
        stops: Stops,
        mode: SessionMode,
        sent: Vec<Vec<u8>>,
        queued: VecDeque<Vec<u8>>,
        dtr_drops: usize,
        now: u64,
    }

    #[derive(Clone)]
    struct Line(Arc<Mutex<Wire>>);

    fn text_line(text: &str) -> Vec<u8> {
        format!("{text}\r\n").into_bytes()
    }

    impl Line {
        fn new(stops: Stops) -> Self {
            Self(Arc::new(Mutex::new(Wire {
                stops,
                mode: SessionMode::SignedOut,
                sent: Vec::new(),
                queued: VecDeque::new(),
                dtr_drops: 0,
                now: 0,
            })))
        }

        fn wire(&self) -> MutexGuard<'_, Wire> {
            self.0.lock().unwrap_or_else(recover_from_poison)
        }
    }

    impl Wire {
        fn answer(&self, data: &[u8]) -> Option<Vec<u8>> {
            let signon = SignOn::default();
            let greeting = || {
                let mut greeting = text_line(&signon.banner);
                greeting.extend(text_line(&signon.password_prompt));
                greeting
            };
            if data == LINE_START {
                return (!matches!(self.stops, Stops::BeforeXon | Stops::AfterXon)).then(greeting);
            }
            if data == ECS_OF {
                return (self.stops != Stops::AfterEcsOf).then(|| b"ECS OF\r\nOK\r\n".to_vec());
            }
            if data == PRG {
                return (self.stops != Stops::AfterPrg).then(|| b"OK\r\n".to_vec());
            }
            if data == END_BINARY {
                return Some(END_BINARY_ACK.to_vec());
            }
            if data == BYE {
                return Some(b"OK\r\n".to_vec());
            }
            match self.stops {
                Stops::AfterPassword => None,
                Stops::AtNg => Some(text_line("NG")),
                Stops::AtInUse => Some(text_line(&signon.in_use)),
                Stops::AtRePrompt => Some(text_line(&signon.password_prompt)),
                _ => Some(text_line(&signon.mode_start)),
            }
        }
    }

    impl Transport for Line {
        fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
            let mut wire = self.wire();
            wire.sent.push(data.to_vec());
            wire.mode = wire.mode.after_send(data);
            if let Some(reply) = wire.answer(data) {
                wire.queued.push_back(reply);
            }
            Ok(())
        }

        fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TransportError> {
            let mut wire = self.wire();
            match wire.queued.pop_front() {
                Some(bytes) => Ok(bytes),
                None => {
                    wire.now += timeout_ms;
                    Err(TransportError::Timeout)
                }
            }
        }

        fn now_ms(&mut self) -> u64 {
            self.wire().now
        }

        fn cycle_dtr(&mut self) -> Result<bool, TransportError> {
            let mut wire = self.wire();
            if wire.stops != Stops::BeforeXon {
                wire.queued.push_back(vec![kxtd1232::session::XON]);
            }
            Ok(true)
        }
    }

    impl PortRelease for Line {
        fn drop_dtr(&mut self) -> Result<(), DtrError> {
            self.wire().dtr_drops += 1;
            Ok(())
        }
    }

    struct Released {
        failure: Option<LoginFailure>,
        mode: SessionMode,
        sent_at_release: Vec<Vec<u8>>,
        dtr_drops: usize,
        release_ok: bool,
    }

    fn fail_then_release(stops: Stops) -> Released {
        let mut line = Line::new(stops);
        let mut client = Client::with(line.clone(), Access::ReadOnly, Timing::default());
        let failure = match client.login(PASSWORD) {
            Err(Error::Login(failure)) => Some(failure),
            Ok(()) | Err(_) => None,
        };
        drop(client);
        let (mode, sent_before) = {
            let wire = line.wire();
            (wire.mode, wire.sent.len())
        };
        let release_ok = end_session(&mut line, mode, Duration::from_millis(200)).is_ok();
        let wire = line.wire();
        Released {
            failure,
            mode,
            sent_at_release: wire.sent[sent_before..].to_vec(),
            dtr_drops: wire.dtr_drops,
            release_ok,
        }
    }

    #[test]
    fn a_failure_before_mode_start_is_released_by_the_dtr_drop_alone() {
        for (stops, failure) in [
            (Stops::BeforeXon, LoginFailure::NoXon),
            (Stops::AfterXon, LoginFailure::NoPrompt),
            (Stops::AfterPassword, LoginFailure::NoResponseAfterPassword),
            (Stops::AtNg, LoginFailure::Ng),
            (Stops::AtInUse, LoginFailure::AnotherTerminal),
            (Stops::AtRePrompt, LoginFailure::PasswordRejected),
        ] {
            let released = fail_then_release(stops);
            assert_eq!(released.failure, Some(failure), "{stops:?}");
            assert_eq!(released.mode, SessionMode::SignedOut, "{stops:?}");
            assert!(released.sent_at_release.is_empty(), "{stops:?}");
            assert_eq!(released.dtr_drops, 1, "{stops:?}");
            assert!(released.release_ok, "{stops:?}");
        }
    }

    #[test]
    fn a_failure_after_ecs_of_is_released_by_bye_then_the_dtr_drop() {
        let released = fail_then_release(Stops::AfterEcsOf);
        assert_eq!(released.failure, Some(LoginFailure::NoEchoOffReply));
        assert_eq!(released.mode, SessionMode::Text);
        assert_eq!(released.sent_at_release, [BYE.to_vec()]);
        assert_eq!(released.dtr_drops, 1);
        assert!(released.release_ok);
    }

    #[test]
    fn a_failure_after_prg_is_released_by_end_binary_bye_then_the_dtr_drop() {
        let released = fail_then_release(Stops::AfterPrg);
        assert_eq!(released.failure, Some(LoginFailure::NoProgramReply));
        assert_eq!(released.mode, SessionMode::Binary);
        assert_eq!(
            released.sent_at_release,
            [END_BINARY.to_vec(), BYE.to_vec()]
        );
        assert_eq!(released.dtr_drops, 1);
        assert!(released.release_ok);
    }
}
