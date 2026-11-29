use kxtd1232::session::{LoginState, SendKind};
use kxtd1232::{ModemLines, SignOnNote};
use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const FILE_PREFIX: &str = "signon-transcript-";
pub const FILE_SUFFIX: &str = ".log";
pub const FILE_MODE: u32 = 0o600;
pub const FORMAT_VERSION: u32 = 1;
pub const ECHO_QUIET: Duration = Duration::from_secs(1);
pub const MODEM_POLL: Duration = Duration::from_millis(250);
pub const CAPTURE_AFTER_DTR_DROP: Duration = Duration::from_secs(2);

const UNANNOUNCED_SEND: &str = "unannounced";

/// Arms one sign-on transcript per daemon run. The first serial session takes it; later
/// sessions record nothing until the daemon is restarted with the flag set.
#[derive(Debug, Clone, Default)]
pub struct TranscriptSwitch(Arc<AtomicBool>);

impl TranscriptSwitch {
    pub fn new(armed: bool) -> Self {
        Self(Arc::new(AtomicBool::new(armed)))
    }

    pub fn is_armed(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    pub fn take(&self) -> bool {
        self.0.swap(false, Ordering::SeqCst)
    }
}

fn terminator(data: &[u8]) -> &'static str {
    if data.ends_with(b"\r\n") {
        "crlf"
    } else if data.ends_with(b"\r") {
        "cr"
    } else if data.ends_with(b"\n") {
        "lf"
    } else {
        "none"
    }
}

fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A private record of one serial sign-on and the release that follows it.
///
/// It holds received bytes in hex until the sign-on reaches binary mode, and lengths only
/// after that. It never holds a sent byte: a send is recorded as its kind, its length and
/// its line ending. Received bytes are recorded as a length only from the moment the
/// password line is announced until the first line end after it, or until the line has
/// been quiet for [`ECHO_QUIET`], so an echoed password is never written.
pub struct SignOnTranscript {
    out: Option<File>,
    name: String,
    started: Instant,
    announced: Option<SendKind>,
    echo_window: Option<Instant>,
    binary: bool,
    last_modem_poll: Option<Instant>,
}

impl SignOnTranscript {
    /// Creates the file in `dir` with mode 0600 from the moment it exists.
    pub fn create(dir: &Path) -> std::io::Result<Self> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("{FILE_PREFIX}{stamp}{FILE_SUFFIX}");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(dir.join(&name))?;
        File::open(dir)?.sync_all()?;
        let mut transcript = Self {
            out: Some(file),
            name,
            started: Instant::now(),
            announced: None,
            echo_window: None,
            binary: false,
            last_modem_poll: None,
        };
        transcript.line(&format!("open version={FORMAT_VERSION}"));
        transcript.sync();
        Ok(transcript)
    }

    pub fn file_name(&self) -> &str {
        &self.name
    }

    pub fn event(&mut self, what: &str) {
        self.line(what);
    }

    pub fn note(&mut self, note: &SignOnNote) {
        match note {
            SignOnNote::DtrCycled { cycled } => self.line(&format!("dtr_cycle cycled={cycled}")),
            SignOnNote::Sending { kind, len } => {
                self.announced = Some(*kind);
                if *kind == SendKind::Password {
                    self.echo_window = Some(Instant::now());
                }
                self.line(&format!("sending kind={} len={len}", kind.name()));
            }
            SignOnNote::Step { from, to, by } => {
                let failure = match to {
                    LoginState::Failed(failure) => format!(" failure={}", failure.kind()),
                    _ => String::new(),
                };
                self.line(&format!(
                    "step from={} to={} by={}{failure}",
                    from.name(),
                    to.name(),
                    by.name()
                ));
                if *to == LoginState::Binary {
                    self.binary = true;
                }
                if to.is_terminal() {
                    self.sync();
                }
            }
            _ => self.line("note kind=unknown"),
        }
    }

    pub fn tx(&mut self, data: &[u8]) {
        let kind = self
            .announced
            .take()
            .map_or(UNANNOUNCED_SEND, SendKind::name);
        if self.echo_window.is_some() {
            self.echo_window = Some(Instant::now());
        }
        self.line(&format!(
            "tx kind={kind} len={} term={}",
            data.len(),
            terminator(data)
        ));
    }

    pub fn rx(&mut self, data: &[u8]) {
        let now = Instant::now();
        if self
            .echo_window
            .is_some_and(|last| now.duration_since(last) >= ECHO_QUIET)
        {
            self.echo_window = None;
            self.line("echo_window closed=quiet");
        }
        if self.echo_window.is_some() {
            self.line(&format!(
                "rx len={} redacted=password_echo_window",
                data.len()
            ));
            if data.contains(&b'\n') {
                self.echo_window = None;
                self.line("echo_window closed=line_end");
            } else {
                self.echo_window = Some(now);
            }
        } else if self.binary {
            self.line(&format!("rx len={} redacted=binary_session", data.len()));
        } else {
            self.line(&format!("rx len={} hex={}", data.len(), hex(data)));
        }
    }

    pub fn modem_poll_due(&self) -> bool {
        self.last_modem_poll
            .is_none_or(|last| last.elapsed() >= MODEM_POLL)
    }

    pub fn modem(&mut self, lines: ModemLines) {
        self.last_modem_poll = Some(Instant::now());
        self.line(&format!(
            "lines dsr={:?} cts={:?} dcd={:?}",
            lines.dsr, lines.cts, lines.dcd
        ));
    }

    pub fn sync(&mut self) {
        let synced = match self.out.as_ref() {
            Some(file) => file.sync_all(),
            None => return,
        };
        if let Err(e) = synced {
            self.stop(&e);
        }
    }

    fn line(&mut self, text: &str) {
        let t_us = self.started.elapsed().as_micros();
        let written = match self.out.as_mut() {
            Some(file) => file.write_all(format!("t_us={t_us} {text}\n").as_bytes()),
            None => return,
        };
        if let Err(e) = written {
            self.stop(&e);
        }
    }

    fn stop(&mut self, error: &std::io::Error) {
        self.out = None;
        tracing::warn!(
            error_kind = ?error.kind(),
            "sign-on transcript write failed; recording stopped"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{terminator, SignOnTranscript, TranscriptSwitch, ECHO_QUIET, FILE_MODE};
    use kxtd1232::error::LoginFailure;
    use kxtd1232::session::{LineClass, LoginState, Seen, SendKind};
    use kxtd1232::{SignOnNote, Trigger};
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const SENTINEL: &[u8] = b"s3ntinel-PW-7781";

    fn text(dir: &tempfile::TempDir, transcript: &SignOnTranscript) -> std::io::Result<String> {
        std::fs::read_to_string(dir.path().join(transcript.file_name()))
    }

    fn password_announced(transcript: &mut SignOnTranscript) {
        transcript.note(&SignOnNote::Sending {
            kind: SendKind::Password,
            len: SENTINEL.len() + 2,
        });
    }

    #[test]
    fn the_switch_arms_exactly_one_transcript() {
        let switch = TranscriptSwitch::new(true);
        let other_handle = switch.clone();
        assert!(switch.is_armed());
        assert!(switch.take());
        assert!(!other_handle.take());
        assert!(!TranscriptSwitch::new(false).take());
        assert!(!TranscriptSwitch::default().is_armed());
    }

    #[test]
    fn the_file_is_0600_from_creation_under_a_permissive_umask() -> TestResult {
        let dir = tempfile::tempdir()?;
        let permissive = nix::sys::stat::Mode::from_bits_truncate(0o022);
        let before = nix::sys::stat::umask(permissive);
        let created = SignOnTranscript::create(dir.path());
        nix::sys::stat::umask(before);
        let transcript = created?;
        let mode = std::fs::metadata(dir.path().join(transcript.file_name()))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, FILE_MODE);
        assert!(text(&dir, &transcript)?.contains("open version=1"));
        Ok(())
    }

    #[test]
    fn a_send_is_recorded_as_kind_length_and_line_ending_only() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        password_announced(&mut transcript);
        let mut line = SENTINEL.to_vec();
        line.extend_from_slice(b"\r\n");
        transcript.tx(&line);
        transcript.tx(b"BYE\r\n");
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!("tx kind=password len={} term=crlf", line.len())));
        assert!(out.contains("tx kind=unannounced len=5 term=crlf"));
        assert!(!out.contains(&String::from_utf8_lossy(SENTINEL).into_owned()));
        assert!(!out.contains(&super::hex(SENTINEL)));
        assert!(!out.contains(&super::hex(b"BYE")));
        Ok(())
    }

    #[test]
    fn line_endings_are_named() {
        assert_eq!(terminator(b"x\r\n"), "crlf");
        assert_eq!(terminator(b"x\r"), "cr");
        assert_eq!(terminator(b"x\n"), "lf");
        assert_eq!(terminator(b"x"), "none");
        assert_eq!(terminator(b""), "none");
    }

    #[test]
    fn an_echoed_password_is_recorded_as_a_length_until_the_line_ends() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        transcript.rx(b"<BANNER>\r\n");
        password_announced(&mut transcript);
        transcript.tx(b"ignored\r\n");
        transcript.rx(&SENTINEL[..5]);
        let mut rest = SENTINEL[5..].to_vec();
        rest.extend_from_slice(b"\r\n");
        transcript.rx(&rest);
        transcript.rx(b"<MODE>\r\n");
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!("rx len=10 hex={}", super::hex(b"<BANNER>\r\n"))));
        assert!(out.contains("rx len=5 redacted=password_echo_window"));
        assert!(out.contains(&format!(
            "rx len={} redacted=password_echo_window",
            rest.len()
        )));
        assert!(out.contains("echo_window closed=line_end"));
        assert!(out.contains(&format!("hex={}", super::hex(b"<MODE>\r\n"))));
        for part in [&SENTINEL[..5], &SENTINEL[5..], SENTINEL] {
            assert!(!out.contains(&super::hex(part)));
        }
        Ok(())
    }

    #[test]
    fn the_echo_window_closes_once_the_line_has_been_quiet() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        password_announced(&mut transcript);
        transcript.rx(b"early");
        transcript.echo_window = Instant::now().checked_sub(ECHO_QUIET);
        transcript.rx(b"late");
        let out = text(&dir, &transcript)?;
        assert!(out.contains("rx len=5 redacted=password_echo_window"));
        assert!(out.contains("echo_window closed=quiet"));
        assert!(out.contains(&format!("rx len=4 hex={}", super::hex(b"late"))));
        assert!(!out.contains(&super::hex(b"early")));
        Ok(())
    }

    #[test]
    fn steps_name_states_triggers_and_failures_and_binary_mode_ends_hex() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        transcript.note(&SignOnNote::DtrCycled { cycled: true });
        transcript.note(&SignOnNote::Step {
            from: LoginState::WaitEia,
            to: LoginState::Failed(LoginFailure::NoResponseAfterPassword),
            by: Trigger::Silence,
        });
        transcript.note(&SignOnNote::Step {
            from: LoginState::WaitPrgOk,
            to: LoginState::Binary,
            by: Trigger::Seen(Seen::Line(LineClass::Ok)),
        });
        transcript.rx(b"table bytes");
        let out = text(&dir, &transcript)?;
        assert!(out.contains("dtr_cycle cycled=true"));
        assert!(
            out.contains("step from=WaitEia to=Failed by=silence failure=NoResponseAfterPassword")
        );
        assert!(out.contains("step from=WaitPrgOk to=Binary by=ok_line"));
        assert!(out.contains("rx len=11 redacted=binary_session"));
        assert!(!out.contains(&super::hex(b"table bytes")));
        Ok(())
    }
}
