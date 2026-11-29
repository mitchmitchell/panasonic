use kxtd1232::session::{LoginState, SendKind};
use kxtd1232::{EchoFilter, ModemLines, Scanned, SignOnNote};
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
pub const MODEM_POLL: Duration = Duration::from_millis(250);
pub const CAPTURE_AFTER_DTR_DROP: Duration = Duration::from_secs(2);
pub const CAPTURE_AFTER_PASSWORD: Duration = Duration::from_secs(15);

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
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn segments(scanned: &[Scanned]) -> String {
    let parts: Vec<String> = scanned
        .iter()
        .map(|segment| match segment {
            Scanned::Clear(bytes) => format!("hex:{}", hex(bytes)),
            Scanned::Withheld(count) => format!("withheld:{count}"),
        })
        .collect();
    parts.join(",")
}

enum Guard {
    BeforePassword,
    NoFilter,
    Filter(EchoFilter),
}

/// A private record of one serial sign-on and the release that follows it.
///
/// It never holds a sent byte: a send is recorded as its kind, its length and its line
/// ending.
///
/// It holds received bytes in hex, with one guard. From the moment the password line is
/// announced, every received byte goes through the [`EchoFilter`] the client supplies,
/// for the rest of the record, and only what the filter passes on is written. Runs it
/// withholds are written as a count, in place. If no filter was supplied, reads are
/// written as lengths only.
///
/// Between the sign-on reaching binary mode and the release starting, nothing is
/// recorded: that traffic is the session, not the sign-on. During the release of such a
/// session, reads are lengths only until `BYE` has been sent.
pub struct SignOnTranscript {
    out: Option<File>,
    name: String,
    started: Instant,
    announced: Option<SendKind>,
    guard: Guard,
    binary: bool,
    releasing: bool,
    password_sent: Option<Instant>,
    last_modem_poll: Option<Instant>,
}

impl SignOnTranscript {
    /// Creates the file in `dir` with mode 0600 from the moment it exists.
    pub fn create(dir: &Path) -> std::io::Result<Self> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("{FILE_PREFIX}{stamp}{FILE_SUFFIX}");
        let path = dir.join(&name);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .open(&path)?;
        if let Err(e) = File::open(dir).and_then(|dir| dir.sync_all()) {
            if let Err(left_behind) = std::fs::remove_file(&path) {
                tracing::warn!(
                    error_kind = ?left_behind.kind(),
                    "an empty sign-on transcript could not be removed after its directory failed to sync"
                );
            }
            return Err(e);
        }
        let mut transcript = Self {
            out: Some(file),
            name,
            started: Instant::now(),
            announced: None,
            guard: Guard::BeforePassword,
            binary: false,
            releasing: false,
            password_sent: None,
            last_modem_poll: None,
        };
        transcript.line(&format!("open version={FORMAT_VERSION}"));
        transcript.sync();
        Ok(transcript)
    }

    /// False between the sign-on reaching binary mode and the release starting.
    pub fn recording(&self) -> bool {
        !self.binary || self.releasing
    }

    /// How much longer to listen before the release so that the record covers
    /// [`CAPTURE_AFTER_PASSWORD`] after the password line of a sign-on that failed.
    pub fn capture_left(&self) -> Option<Duration> {
        if self.binary {
            return None;
        }
        let left = CAPTURE_AFTER_PASSWORD.saturating_sub(self.password_sent?.elapsed());
        (!left.is_zero()).then_some(left)
    }

    pub fn release_started(&mut self, session: &str) {
        self.releasing = true;
        self.line(&format!("release start session={session}"));
    }

    /// `BYE` has been sent, so what the PBX sends from here on is text again.
    pub fn bye_sent(&mut self) {
        self.binary = false;
    }

    /// Every later read goes through `filter` before anything of it is written.
    pub fn echo_filter(&mut self, filter: EchoFilter) {
        self.guard = Guard::Filter(filter);
    }

    /// Writes any received byte the filter was still holding back. Call it once no
    /// further read will be recorded.
    pub fn finish(&mut self) {
        let left = match &mut self.guard {
            Guard::Filter(filter) => filter.finish(),
            Guard::BeforePassword | Guard::NoFilter => Vec::new(),
        };
        if !left.is_empty() {
            self.line(&format!("rx_undecided data={}", segments(&left)));
        }
        self.sync();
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
                if *kind == SendKind::Password && matches!(self.guard, Guard::BeforePassword) {
                    self.guard = Guard::NoFilter;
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
        let announced = self.announced.take();
        if announced == Some(SendKind::Password) {
            self.password_sent = Some(Instant::now());
        }
        if !self.recording() {
            return;
        }
        self.line(&format!(
            "tx kind={} len={} term={}",
            announced.map_or(UNANNOUNCED_SEND, SendKind::name),
            data.len(),
            terminator(data)
        ));
    }

    pub fn tx_failed(&mut self) {
        let announced = self.announced.take();
        self.line(&format!(
            "tx failed kind={}",
            announced.map_or(UNANNOUNCED_SEND, SendKind::name)
        ));
    }

    pub fn rx(&mut self, data: &[u8]) {
        if !self.recording() {
            return;
        }
        if self.binary {
            self.line(&format!("rx len={} redacted=binary_session", data.len()));
            return;
        }
        let text = match &mut self.guard {
            Guard::BeforePassword => format!("rx len={} hex={}", data.len(), hex(data)),
            Guard::NoFilter => format!("rx len={} held=no_echo_filter", data.len()),
            Guard::Filter(filter) => {
                let scanned = filter.scan(data);
                format!(
                    "rx len={} undecided={} data={}",
                    data.len(),
                    filter.undecided(),
                    segments(&scanned)
                )
            }
        };
        self.line(&text);
    }

    pub fn modem_poll_due(&self) -> bool {
        self.recording()
            && self
                .last_modem_poll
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
    use super::{
        terminator, SignOnTranscript, TranscriptSwitch, CAPTURE_AFTER_PASSWORD, FILE_MODE,
    };
    use kxtd1232::error::LoginFailure;
    use kxtd1232::session::{LineClass, LoginState, Seen, SendKind};
    use kxtd1232::{EchoFilter, SignOnNote, Trigger};
    use std::os::unix::fs::PermissionsExt;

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

    fn password_line() -> Vec<u8> {
        let mut line = SENTINEL.to_vec();
        line.extend_from_slice(b"\r\n");
        line
    }

    fn password_sent(transcript: &mut SignOnTranscript) {
        password_announced(transcript);
        transcript.echo_filter(EchoFilter::new(&password_line()));
        transcript.tx(&password_line());
    }

    #[test]
    fn after_the_password_line_every_read_goes_through_the_filter() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        transcript.rx(b"<BANNER>\r\n");
        password_sent(&mut transcript);
        transcript.rx(&[b"\r\n".as_slice(), &password_line()].concat());
        transcript.rx(b"<MODE>\r\n");
        transcript.release_started("signed_out");
        transcript.rx(&SENTINEL[2..9]);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!("rx len=10 hex={}", super::hex(b"<BANNER>\r\n"))));
        assert!(out.contains(&format!(
            "rx len={} undecided=0 data=hex:0d0a,withheld:{},hex:0d0a",
            password_line().len() + 2,
            SENTINEL.len()
        )));
        assert!(out.contains(&format!(
            "rx len=8 undecided=0 data=hex:{}",
            super::hex(b"<MODE>\r\n")
        )));
        assert!(out.contains("rx len=7 undecided=0 data=withheld:7"));
        assert!(!out.contains(&super::hex(SENTINEL)));
        assert!(!out.contains(&super::hex(&SENTINEL[2..9])));
        Ok(())
    }

    #[test]
    fn a_byte_the_filter_holds_back_is_written_with_the_next_read_or_at_the_end() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        password_sent(&mut transcript);
        transcript.rx(&[b'x', SENTINEL[0]]);
        transcript.rx(b"y");
        transcript.rx(&SENTINEL[..1]);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let first = super::hex(&SENTINEL[..1]);
        assert!(out.contains("rx len=2 undecided=1 data=hex:78\n"));
        assert!(out.contains(&format!("rx len=1 undecided=0 data=hex:{first}79\n")));
        assert!(out.contains("rx len=1 undecided=1 data=\n"));
        assert!(out.contains(&format!("rx_undecided data=hex:{first}\n")));
        Ok(())
    }

    #[test]
    fn a_line_end_read_before_the_password_leaves_does_not_expose_a_later_echo() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        password_announced(&mut transcript);
        transcript.rx(b"\r\n");
        transcript.echo_filter(EchoFilter::new(&password_line()));
        transcript.tx(&password_line());
        transcript.rx(&password_line());
        let out = text(&dir, &transcript)?;
        assert!(out.contains("rx len=2 held=no_echo_filter"));
        assert!(out.contains(&format!(
            "rx len={} undecided=0 data=withheld:{},hex:0d0a",
            password_line().len(),
            SENTINEL.len()
        )));
        assert!(!out.contains(&super::hex(SENTINEL)));
        Ok(())
    }

    #[test]
    fn without_a_filter_no_read_after_the_password_is_written_in_full() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        password_announced(&mut transcript);
        transcript.tx(&password_line());
        transcript.rx(SENTINEL);
        transcript.rx(b"later");
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!("rx len={} held=no_echo_filter", SENTINEL.len())));
        assert!(out.contains("rx len=5 held=no_echo_filter"));
        assert!(!out.contains("hex"));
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
        assert!(!out.contains("rx len=11"));
        assert!(!out.contains(&super::hex(b"table bytes")));
        Ok(())
    }

    fn reach_binary(transcript: &mut SignOnTranscript) {
        transcript.note(&SignOnNote::Step {
            from: LoginState::WaitPrgOk,
            to: LoginState::Binary,
            by: Trigger::Seen(Seen::Line(LineClass::Ok)),
        });
    }

    #[test]
    fn nothing_is_recorded_between_binary_mode_and_the_release() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        assert!(transcript.recording() && transcript.modem_poll_due());
        reach_binary(&mut transcript);
        assert!(!transcript.recording() && !transcript.modem_poll_due());
        transcript.tx(b"\x05\x01frame");
        transcript.rx(b"session bytes");
        transcript.release_started("binary");
        assert!(transcript.recording() && transcript.modem_poll_due());
        transcript.rx(b"\x03\x0b\x00\x0e");
        transcript.tx(b"BYE\r\n");
        transcript.bye_sent();
        transcript.rx(b"OK\r\n");
        let out = text(&dir, &transcript)?;
        assert!(!out.contains("len=7") && !out.contains("len=13"));
        assert!(out.contains("release start session=binary"));
        assert!(out.contains("rx len=4 redacted=binary_session"));
        assert!(out.contains("tx kind=unannounced len=5 term=crlf"));
        assert!(out.contains(&format!("rx len=4 hex={}", super::hex(b"OK\r\n"))));
        assert!(!out.contains(&super::hex(b"\x03\x0b\x00\x0e")));
        Ok(())
    }

    #[test]
    fn a_failed_send_takes_its_announcement_with_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        password_announced(&mut transcript);
        transcript.tx_failed();
        transcript.tx(b"BYE\r\n");
        let out = text(&dir, &transcript)?;
        assert!(out.contains("tx failed kind=password"));
        assert!(out.contains("tx kind=unannounced len=5 term=crlf"));
        assert!(!out.contains("tx kind=password"));
        assert_eq!(transcript.capture_left(), None);
        Ok(())
    }

    #[test]
    fn the_capture_after_the_password_is_owed_only_to_a_sign_on_that_failed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path())?;
        assert_eq!(transcript.capture_left(), None);
        password_announced(&mut transcript);
        assert_eq!(transcript.capture_left(), None);
        transcript.tx(b"ignored\r\n");
        let left = transcript.capture_left().ok_or("no capture owed")?;
        assert!(left <= CAPTURE_AFTER_PASSWORD);
        assert!(left > CAPTURE_AFTER_PASSWORD / 2);
        transcript.password_sent = std::time::Instant::now().checked_sub(CAPTURE_AFTER_PASSWORD);
        assert_eq!(transcript.capture_left(), None);
        transcript.tx(b"ignored\r\n");
        password_announced(&mut transcript);
        transcript.tx(b"ignored\r\n");
        reach_binary(&mut transcript);
        assert_eq!(transcript.capture_left(), None);
        Ok(())
    }
}
