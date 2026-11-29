#[cfg(target_os = "linux")]
mod serial;
#[cfg(not(target_os = "linux"))]
mod serial_stub;
#[cfg(feature = "inprocess-sim")]
mod sim;

#[cfg(feature = "inprocess-sim")]
pub use sim::SimTransportBridge;

#[cfg(target_os = "linux")]
pub use serial::{open_leased, SerialTransport, SHARED_PORT_BAUD};
#[cfg(target_os = "linux")]
pub(crate) use serial::{recv_with_poll, send_all_port};

#[cfg(not(target_os = "linux"))]
pub use serial_stub::SerialTransport;

use crate::config::{Config, TransportKind};
use crate::port::journal::LeaseJournal;
use crate::port::{DeviceArbiter, PortManager, DEFAULT_MAX_LEASE_WAITERS};
use kxtd1232::frame::Access;
use kxtd1232::{Client, Transport};
use std::sync::Arc;

pub enum AnyTransport {
    #[cfg(feature = "inprocess-sim")]
    Sim(Box<SimTransportBridge>),
    Serial(Box<SerialTransport>),
}

impl Transport for AnyTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), kxtd1232::TransportError> {
        match self {
            #[cfg(feature = "inprocess-sim")]
            Self::Sim(t) => t.as_mut().send(data),
            Self::Serial(t) => t.send(data),
        }
    }

    fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, kxtd1232::TransportError> {
        match self {
            #[cfg(feature = "inprocess-sim")]
            Self::Sim(t) => t.as_mut().recv(timeout_ms),
            Self::Serial(t) => t.recv(timeout_ms),
        }
    }

    fn now_ms(&mut self) -> u64 {
        match self {
            #[cfg(feature = "inprocess-sim")]
            Self::Sim(t) => t.as_mut().now_ms(),
            Self::Serial(t) => t.now_ms(),
        }
    }

    fn cycle_dtr(&mut self) -> Result<bool, kxtd1232::TransportError> {
        match self {
            #[cfg(feature = "inprocess-sim")]
            Self::Sim(t) => t.as_mut().cycle_dtr(),
            Self::Serial(t) => t.cycle_dtr(),
        }
    }

    fn modem_lines(&mut self) -> kxtd1232::ModemLines {
        match self {
            #[cfg(feature = "inprocess-sim")]
            Self::Sim(t) => t.as_mut().modem_lines(),
            Self::Serial(t) => t.modem_lines(),
        }
    }

    fn signon_note(&mut self, note: kxtd1232::SignOnNote) {
        match self {
            #[cfg(feature = "inprocess-sim")]
            Self::Sim(t) => t.as_mut().signon_note(note),
            Self::Serial(t) => t.signon_note(note),
        }
    }

    fn signon_echo_filter(&mut self, filter: kxtd1232::EchoFilter) {
        match self {
            #[cfg(feature = "inprocess-sim")]
            Self::Sim(t) => t.as_mut().signon_echo_filter(filter),
            Self::Serial(t) => t.signon_echo_filter(filter),
        }
    }
}

impl AnyTransport {
    pub fn signon_recorded(&self) -> bool {
        match self {
            #[cfg(feature = "inprocess-sim")]
            Self::Sim(_) => false,
            Self::Serial(t) => serial_signon_recorded(t),
        }
    }
}

#[cfg(target_os = "linux")]
fn serial_signon_recorded(transport: &SerialTransport) -> bool {
    transport.signon_recorded()
}

#[cfg(not(target_os = "linux"))]
fn serial_signon_recorded(_transport: &SerialTransport) -> bool {
    false
}

pub fn device_arbiter(config: &Config) -> Arc<DeviceArbiter> {
    Arc::new(PortManager::new(
        (),
        LeaseJournal::new(
            config
                .data_dir
                .join(crate::port::journal::LEASE_JOURNAL_NAME),
        ),
        DEFAULT_MAX_LEASE_WAITERS,
    ))
}

pub fn open(config: &Config, port: &DeviceArbiter, job_id: &str) -> Result<AnyTransport, String> {
    match config.transport {
        TransportKind::Sim => {
            #[cfg(feature = "inprocess-sim")]
            {
                let pbx = config
                    .sim_pbx
                    .clone()
                    .ok_or_else(|| "sim transport requires sim_pbx".to_string())?;
                #[cfg(feature = "test-util")]
                crate::test_util::record_sim_open_holder(job_id);
                Ok(AnyTransport::Sim(Box::new(SimTransportBridge::new(pbx))))
            }
            #[cfg(not(feature = "inprocess-sim"))]
            {
                Err("in-process sim transport not enabled in this build".into())
            }
        }
        TransportKind::Serial => open_serial(config, port, job_id),
    }
}

#[cfg(target_os = "linux")]
fn open_serial(
    config: &Config,
    port: &DeviceArbiter,
    job_id: &str,
) -> Result<AnyTransport, String> {
    let mut line = open_leased(
        port,
        &config.serial_device,
        job_id,
        config.timing.link_baud,
        config.timing.send_bound_ms,
    )?;
    if config.signon_transcript.take() {
        match crate::signon_transcript::SignOnTranscript::create(
            &config.data_dir,
            &config.signon.mode_start,
        ) {
            Ok(transcript) => {
                tracing::warn!(
                    file = transcript.file_name(),
                    "recording this session's sign-on; the transcript is now off until the daemon restarts"
                );
                line.record_signon(transcript);
            }
            Err(e) => tracing::warn!(
                error_kind = ?e.kind(),
                "sign-on transcript could not be created; this session is not recorded"
            ),
        }
    }
    Ok(AnyTransport::Serial(Box::new(line)))
}

#[cfg(not(target_os = "linux"))]
fn open_serial(
    _config: &Config,
    _port: &DeviceArbiter,
    _job_id: &str,
) -> Result<AnyTransport, String> {
    Err("serial transport requires Linux".into())
}

pub fn login(client: &mut Client<AnyTransport>, password: &str) -> Result<(), kxtd1232::Error> {
    let result = client.login(password);
    if let Err(e) = &result {
        log_login_failure(client, e);
    }
    result
}

/// Logs the trace of the client's last sign-on, which failed with `e`.
pub fn log_login_failure(client: &Client<AnyTransport>, e: &kxtd1232::Error) {
    if let Some(t) = client.login_trace() {
        let login_failure = match e {
            kxtd1232::Error::Login(failure) => failure.kind(),
            _ => "none",
        };
        tracing::warn!(
            error_kind = e.kind(),
            login_failure,
            login_state = t.reached.name(),
            signon_transcript = client.transport().signon_recorded(),
            bytes_received = t.bytes_received,
            xon_seen = t.xon_seen,
            dtr_cycled = t.dtr_cycled,
            wake_sent = t.wake_sent,
            dsr = ?t.lines.dsr,
            cts = ?t.lines.cts,
            dcd = ?t.lines.dcd,
            "login failed"
        );
    }
}

pub fn client(config: &Config, transport: AnyTransport, access: Access) -> Client<AnyTransport> {
    Client::with(transport, access, config.timing).with_signon(config.signon.clone())
}
