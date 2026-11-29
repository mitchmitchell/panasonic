use kxtd1232::session::{LoginState, SendKind, StateKind, XOFF, XON};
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
const GREETING_LINES_KEPT: usize = 32;
const LONGEST_HELD_LINE: usize = 512;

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

fn joined(mut first: Vec<Scanned>, rest: Vec<Scanned>) -> Vec<Scanned> {
    for segment in rest {
        match (first.last_mut(), segment) {
            (Some(Scanned::Clear(bytes)), Scanned::Clear(more)) => bytes.extend(more),
            (Some(Scanned::Withheld(count)), Scanned::Withheld(more)) => *count += more,
            (_, segment) => first.push(segment),
        }
    }
    first
}

fn without_line_end(mut line: &[u8]) -> &[u8] {
    while let Some((b'\r' | b'\n', rest)) = line.split_last() {
        line = rest;
    }
    line
}

fn is_flow_control(byte: u8) -> bool {
    matches!(byte, XON | XOFF | 0x00)
}

/// A line's text for telling whether two lines are the same line: no line end, and no
/// XON, XOFF or NUL. Two lines are the same line when these are equal.
///
/// This is a stricter form of how the sign-on reads a line, never a looser one. The
/// sign-on also drops a CR or LF inside the line and trims spaces, so a line it takes
/// for the mode-start line can be an unknown line here, and is then filtered. Do not
/// add those steps here: a wider match would write more lines unfiltered.
fn line_text(line: &[u8]) -> Vec<u8> {
    without_line_end(line)
        .iter()
        .copied()
        .filter(|&byte| !is_flow_control(byte))
        .collect()
}

fn flow_control_in(line: &[u8]) -> Vec<u8> {
    line.iter()
        .copied()
        .filter(|&byte| is_flow_control(byte))
        .collect()
}

fn is_all_withheld(scanned: &[Scanned]) -> bool {
    let mut any = false;
    for segment in scanned {
        match segment {
            Scanned::Withheld(_) => any = true,
            Scanned::Clear(bytes) => {
                if bytes.iter().any(|byte| !matches!(byte, b'\r' | b'\n')) {
                    return false;
                }
            }
        }
    }
    any
}

/// The lines the PBX sent before the password line, which are already in the record in
/// full. The same line arriving again later is recorded by its number here.
#[derive(Default)]
struct Greeting {
    lines: Vec<Vec<u8>>,
    open: Vec<u8>,
}

impl Greeting {
    fn heard(&mut self, data: &[u8]) {
        for &byte in data {
            self.open.push(byte);
            if byte == b'\n' {
                self.close();
            }
        }
    }

    fn close(&mut self) {
        let line = std::mem::take(&mut self.open);
        let text = line_text(&line);
        if !text.is_empty() && self.lines.len() < GREETING_LINES_KEPT {
            self.lines.push(text);
        }
    }

    fn number_of(&self, text: &[u8]) -> Option<usize> {
        let at = self.lines.iter().position(|line| line == text)?;
        Some(at + 1)
    }
}

/// Reads after the password line, held until a line is whole and then written once.
struct Held {
    filter: EchoFilter,
    line: Vec<u8>,
    /// The piece before this one was cut at the longest length, so the filter may be
    /// holding back its last byte.
    after_a_cut: bool,
}

enum Guard {
    BeforePassword,
    NoFilter,
    Filter(Held),
    Accepted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece {
    Line,
    CutAtTheLongest,
    NeverEnded,
}

/// A private record of one serial sign-on and the release that follows it.
///
/// It never holds a sent byte: a send is recorded as its kind, its length and its line
/// ending.
///
/// It holds received bytes in hex, with one guard that covers the time an echo of the
/// password could arrive: from the password line being announced until the PBX accepts
/// it, or to the end of the record if it never does. In that time:
///
/// - each read is written as its length only, when it arrives;
/// - the bytes are written a line at a time, once the line is whole (or at the end of
///   the listening, for a line that never ended). A byte the filter was still deciding
///   when a piece was cut, with nothing after it, is written as `rx_held_back`: it was
///   counted in that piece's length;
/// - a line the PBX sent before the password is written as that line's number, since it
///   is already in the record. Two lines are the same line when they are equal without
///   their line ends and without XON, XOFF and NUL: a stricter form of how the sign-on
///   reads a line, never a looser one;
/// - the line that answers the password is written in hex, while the sign-on is still
///   waiting for it;
/// - any other line goes through the [`EchoFilter`] the client supplies, and a run it
///   withholds is written as a count, in place.
///
/// The guard ends only when the client reports that the password was accepted. From
/// then on reads are written in hex again with no filter: filtering text a reader can
/// predict would show which bytes the filter knows. No line the PBX sends ends the guard
/// by itself, so nothing that arrives after a failed sign-on can end it. If no filter was
/// supplied, reads after the announcement are lengths only.
///
/// Two known gaps are tracked in issue #138 until they are ruled on. An echo of the
/// password that arrived after it was accepted would be written in clear: in the
/// captures the PBX does not send one then, which is an observation and not a
/// guarantee. And the filter passes a single byte of the password that has no
/// neighbour from the password beside it.
///
/// Between the sign-on reaching binary mode and the release starting, nothing is
/// recorded: that traffic is the session, not the sign-on. During the release of such a
/// session, reads are lengths only until `BYE` has been sent.
pub struct SignOnTranscript {
    out: Option<File>,
    name: String,
    started: Instant,
    announced: Option<SendKind>,
    mode_start: Vec<u8>,
    greeting: Greeting,
    state: StateKind,
    guard: Guard,
    binary: bool,
    releasing: bool,
    password_sent: Option<Instant>,
    last_modem_poll: Option<Instant>,
}

impl SignOnTranscript {
    /// Creates the file in `dir` with mode 0600 from the moment it exists. `mode_start`
    /// is the line the PBX answers an accepted password with.
    pub fn create(dir: &Path, mode_start: &str) -> std::io::Result<Self> {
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
            mode_start: mode_start.as_bytes().to_vec(),
            greeting: Greeting::default(),
            state: StateKind::default(),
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
        self.write_held_part();
        self.releasing = true;
        self.line(&format!("release start session={session}"));
    }

    /// `BYE` has been sent, so what the PBX sends from here on is text again.
    pub fn bye_sent(&mut self) {
        self.binary = false;
    }

    /// Until the password is accepted, every later line goes through `filter` before
    /// anything of it is written.
    pub fn echo_filter(&mut self, filter: EchoFilter) {
        self.write_held_part();
        self.guard = Guard::Filter(Held {
            filter,
            line: Vec::new(),
            after_a_cut: false,
        });
    }

    /// Writes any line still held because it never ended. Call it once no further read
    /// will be recorded.
    pub fn finish(&mut self) {
        self.write_held_part();
        self.sync();
    }

    fn line_record(&self, held: &mut Held, line: &[u8], piece: Piece) -> String {
        let scanned = held.filter.scan(line);
        let scanned = match piece {
            Piece::NeverEnded => joined(scanned, held.filter.finish()),
            Piece::Line | Piece::CutAtTheLongest => scanned,
        };
        let kind = match piece {
            Piece::Line => "rx_line",
            Piece::CutAtTheLongest | Piece::NeverEnded => "rx_part",
        };
        let len = line.len();
        let text = line_text(line);
        let may_be_known = piece != Piece::CutAtTheLongest
            && !held.after_a_cut
            && !text.is_empty()
            && !is_all_withheld(&scanned);
        held.after_a_cut = piece == Piece::CutAtTheLongest;
        let answers_the_password =
            piece == Piece::Line && self.state == StateKind::WaitEia && text == self.mode_start;
        if may_be_known && answers_the_password {
            return format!("{kind} len={len} hex={}", hex(line));
        }
        if let Some(number) = self.greeting.number_of(&text).filter(|_| may_be_known) {
            let flow = flow_control_in(line);
            let flow = if flow.is_empty() {
                String::new()
            } else {
                format!(" flow=hex:{}", hex(&flow))
            };
            return format!("{kind} len={len} same_as=greeting:{number}{flow}");
        }
        format!("{kind} len={len} data={}", segments(&scanned))
    }

    fn rx_held(&mut self, mut held: Held, data: &[u8]) -> Guard {
        self.line(&format!("rx len={}", data.len()));
        let mut rest = data;
        while !rest.is_empty() {
            let through_line_end = rest
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(rest.len(), |at| at + 1);
            let room = LONGEST_HELD_LINE.saturating_sub(held.line.len()).max(1);
            let (now, later) = rest.split_at(through_line_end.min(room));
            rest = later;
            held.line.extend_from_slice(now);
            let piece = if held.line.ends_with(b"\n") {
                Piece::Line
            } else if held.line.len() >= LONGEST_HELD_LINE {
                Piece::CutAtTheLongest
            } else {
                continue;
            };
            let line = std::mem::take(&mut held.line);
            let record = self.line_record(&mut held, &line, piece);
            self.line(&record);
        }
        Guard::Filter(held)
    }

    fn write_held_part(&mut self) {
        match std::mem::replace(&mut self.guard, Guard::NoFilter) {
            Guard::Filter(mut held) => {
                if held.line.is_empty() {
                    let left = held.filter.finish();
                    held.after_a_cut = false;
                    if !left.is_empty() {
                        self.line(&format!("rx_held_back data={}", segments(&left)));
                    }
                } else {
                    let line = std::mem::take(&mut held.line);
                    let record = self.line_record(&mut held, &line, Piece::NeverEnded);
                    self.line(&record);
                }
                self.guard = Guard::Filter(held);
            }
            other => self.guard = other,
        }
    }

    fn accepted(&mut self) {
        if matches!(self.guard, Guard::Filter(_)) {
            self.write_held_part();
            self.guard = Guard::Accepted;
        }
    }

    pub fn file_name(&self) -> &str {
        &self.name
    }

    pub fn event(&mut self, what: &str) {
        self.line(what);
    }

    pub fn note(&mut self, note: &SignOnNote) {
        match note {
            SignOnNote::DtrCycled { cycled } => {
                self.state = StateKind::default();
                self.line(&format!("dtr_cycle cycled={cycled}"));
            }
            SignOnNote::Sending { kind, len } => {
                self.announced = Some(*kind);
                if *kind == SendKind::Password {
                    self.write_held_part();
                    self.greeting.close();
                    self.guard = Guard::NoFilter;
                }
                self.line(&format!("sending kind={} len={len}", kind.name()));
            }
            SignOnNote::Step { from, to, by } => {
                let past_the_password = !matches!(
                    to.kind(),
                    StateKind::WaitXon
                        | StateKind::WaitPrompt
                        | StateKind::WaitEia
                        | StateKind::Failed
                );
                if from.kind() == StateKind::WaitEia && past_the_password {
                    self.accepted();
                }
                self.state = to.kind();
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
        match std::mem::replace(&mut self.guard, Guard::NoFilter) {
            Guard::BeforePassword => {
                self.guard = Guard::BeforePassword;
                self.greeting.heard(data);
                self.line(&format!("rx len={} hex={}", data.len(), hex(data)));
            }
            Guard::NoFilter => {
                self.line(&format!("rx len={} held=no_echo_filter", data.len()));
            }
            Guard::Filter(held) => self.guard = self.rx_held(held, data),
            Guard::Accepted => {
                self.guard = Guard::Accepted;
                self.line(&format!("rx len={} hex={}", data.len(), hex(data)));
            }
        }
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
    const MODE_START: &str = "<MODE>";
    const MODE_START_LINE: &[u8] = b"<MODE>\r\n";
    const BANNER_SHARING_RUNS_WITH_THE_PASSWORD: &[u8] = b"<UNIT 7781 line>\r\n";
    const PROMPT_WITH_NO_LINE_END: &[u8] = b"Enter:";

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
        let created = SignOnTranscript::create(dir.path(), MODE_START);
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
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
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

    fn prompt_seen(transcript: &mut SignOnTranscript) {
        transcript.note(&SignOnNote::Step {
            from: LoginState::WaitPrompt,
            to: LoginState::WaitEia,
            by: Trigger::Seen(Seen::Line(LineClass::Prompt)),
        });
    }

    fn password_sent(transcript: &mut SignOnTranscript) {
        prompt_seen(transcript);
        password_announced(transcript);
        transcript.echo_filter(EchoFilter::new(&password_line()));
        transcript.tx(&password_line());
    }

    fn failed(transcript: &mut SignOnTranscript) {
        transcript.note(&SignOnNote::Step {
            from: LoginState::WaitEia,
            to: LoginState::Failed(LoginFailure::Ng),
            by: Trigger::Seen(Seen::Line(LineClass::Ng)),
        });
    }

    fn accepted(transcript: &mut SignOnTranscript) {
        transcript.note(&SignOnNote::Step {
            from: LoginState::WaitEia,
            to: LoginState::WaitEcsOk,
            by: Trigger::Seen(Seen::Line(LineClass::ModeStart)),
        });
    }

    fn records(out: &str) -> Vec<&str> {
        out.lines()
            .filter_map(|line| line.split_once(' ').map(|(_stamp, record)| record))
            .collect()
    }

    fn echo_withheld() -> String {
        format!(
            "rx_line len={} data=withheld:{},hex:0d0a",
            password_line().len(),
            SENTINEL.len()
        )
    }

    #[test]
    fn until_the_password_is_accepted_a_read_is_a_length_and_each_whole_line_is_filtered(
    ) -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        transcript.rx(b"<BANNER>\r\n");
        password_sent(&mut transcript);
        transcript.rx(&[b"\r\n".as_slice(), &password_line()].concat());
        transcript.rx(b"NG 01\r\n");
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let records = records(&out);
        let after_the_send: Vec<&str> = records
            .iter()
            .copied()
            .skip_while(|record| !record.starts_with("tx kind=password"))
            .skip(1)
            .collect();
        assert_eq!(
            after_the_send,
            [
                format!("rx len={}", password_line().len() + 2),
                "rx_line len=2 data=hex:0d0a".to_string(),
                echo_withheld(),
                "rx len=7".to_string(),
                format!("rx_line len=7 data=hex:{}", super::hex(b"NG 01\r\n")),
            ]
        );
        assert!(out.contains(&format!("rx len=10 hex={}", super::hex(b"<BANNER>\r\n"))));
        assert!(!out.contains(&super::hex(SENTINEL)));
        Ok(())
    }

    #[test]
    fn no_read_record_shows_which_bytes_the_filter_knows() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        let in_the_password = [b"NG ".as_slice(), &SENTINEL[..1], b"\r\n"].concat();
        for byte in in_the_password.iter().chain(b"NG 0\r\n") {
            transcript.rx(&[*byte]);
        }
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let reads: Vec<&str> = records(&out)
            .into_iter()
            .filter(|record| record.starts_with("rx len="))
            .collect();
        assert_eq!(reads, ["rx len=1"; 12]);
        assert!(!out.contains("undecided"));
        assert!(out.contains(&format!(
            "rx_line len=6 data=hex:{}",
            super::hex(&in_the_password)
        )));
        assert!(out.contains(&format!(
            "rx_line len=6 data=hex:{}",
            super::hex(b"NG 0\r\n")
        )));
        Ok(())
    }

    #[test]
    fn a_line_the_pbx_sent_before_the_password_is_recorded_by_its_number() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        transcript.rx(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        transcript.rx(PROMPT_WITH_NO_LINE_END);
        password_sent(&mut transcript);
        transcript.rx(b"\r\n");
        transcript.rx(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        transcript.rx(PROMPT_WITH_NO_LINE_END);
        transcript.release_started("text");
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!(
            "rx_line len={} same_as=greeting:1",
            BANNER_SHARING_RUNS_WITH_THE_PASSWORD.len()
        )));
        assert!(out.contains(&format!(
            "rx_part len={} same_as=greeting:2",
            PROMPT_WITH_NO_LINE_END.len()
        )));
        assert!(!out.contains("withheld"));
        let banner = super::hex(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        assert_eq!(out.matches(&banner).count(), 1);
        let part_at = out.find("rx_part").ok_or("no part record")?;
        let release_at = out.find("release start").ok_or("no release record")?;
        assert!(part_at < release_at);
        Ok(())
    }

    #[test]
    fn once_the_password_is_accepted_nothing_is_filtered() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        transcript.rx(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        password_sent(&mut transcript);
        transcript.rx(MODE_START_LINE);
        accepted(&mut transcript);
        transcript.rx(b"7781");
        transcript.rx(&SENTINEL[9..]);
        reach_binary(&mut transcript);
        transcript.release_started("binary");
        transcript.tx(b"BYE\r\n");
        transcript.bye_sent();
        transcript.rx(b"OK\r\n");
        transcript.rx(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!(
            "rx_line len={} hex={}",
            MODE_START_LINE.len(),
            super::hex(MODE_START_LINE)
        )));
        assert!(out.contains(&format!("rx len=4 hex={}", super::hex(b"7781"))));
        assert!(out.contains(&format!(
            "rx len={} hex={}",
            SENTINEL.len() - 9,
            super::hex(&SENTINEL[9..])
        )));
        assert!(!out.contains("withheld"));
        assert!(!out.contains("same_as"));
        let banner = super::hex(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        assert_eq!(out.matches(&banner).count(), 2);
        Ok(())
    }

    #[test]
    fn a_second_sign_on_in_the_same_record_is_filtered_again() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        transcript.rx(MODE_START_LINE);
        accepted(&mut transcript);
        reach_binary(&mut transcript);
        transcript.tx(b"BYE\r\n");
        transcript.bye_sent();
        transcript.rx(b"OK\r\n");
        transcript.note(&SignOnNote::DtrCycled { cycled: true });
        prompt_seen(&mut transcript);
        password_announced(&mut transcript);
        transcript.rx(&SENTINEL[..4]);
        transcript.echo_filter(EchoFilter::new(&password_line()));
        transcript.tx(&password_line());
        transcript.rx(&password_line());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!("rx len=4 hex={}", super::hex(b"OK\r\n"))));
        assert!(out.contains("rx len=4 held=no_echo_filter"));
        assert!(out.contains(&echo_withheld()));
        assert!(!out.contains(&super::hex(&SENTINEL[..4])));
        Ok(())
    }

    #[test]
    fn the_mode_start_text_with_no_line_end_is_not_an_acceptance() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        transcript.rx(MODE_START.as_bytes());
        transcript.release_started("text");
        transcript.rx(&password_line());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!(
            "rx_part len={} data=hex:{}",
            MODE_START.len(),
            super::hex(MODE_START.as_bytes())
        )));
        assert!(out.contains(&echo_withheld()));
        assert!(!out.contains(&super::hex(SENTINEL)));
        Ok(())
    }

    #[test]
    fn the_filter_switches_off_exactly_when_the_client_accepts() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        let one_read = [
            &SENTINEL[..4],
            b"\r\n".as_slice(),
            MODE_START_LINE,
            &password_line(),
            &SENTINEL[..4],
        ]
        .concat();
        transcript.rx(&one_read);
        accepted(&mut transcript);
        transcript.rx(&SENTINEL[4..8]);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let from_the_read: Vec<&str> = records(&out)
            .into_iter()
            .skip_while(|record| !record.starts_with("rx len="))
            .collect();
        assert_eq!(
            from_the_read,
            [
                format!("rx len={}", one_read.len()),
                "rx_line len=6 data=withheld:4,hex:0d0a".to_string(),
                format!("rx_line len=8 hex={}", super::hex(MODE_START_LINE)),
                echo_withheld(),
                "rx_part len=4 data=withheld:4".to_string(),
                "step from=WaitEia to=WaitEcsOk by=mode_start_line".to_string(),
                format!("rx len=4 hex={}", super::hex(&SENTINEL[4..8])),
            ]
        );
        assert!(!out.contains(&super::hex(SENTINEL)));
        Ok(())
    }

    #[test]
    fn nothing_the_pbx_sends_after_a_failed_sign_on_ends_the_filter() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        transcript.rx(b"NG\r\n");
        failed(&mut transcript);
        transcript.release_started("text");
        transcript.rx(&[MODE_START_LINE, &password_line()].concat());
        transcript.rx(&password_line());
        transcript.rx(&SENTINEL[..5]);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let after_the_failure: Vec<&str> = records(&out)
            .into_iter()
            .skip_while(|record| !record.starts_with("release start"))
            .skip(1)
            .collect();
        assert_eq!(
            after_the_failure,
            [
                format!("rx len={}", MODE_START_LINE.len() + password_line().len()),
                format!("rx_line len=8 data=hex:{}", super::hex(MODE_START_LINE)),
                echo_withheld(),
                format!("rx len={}", password_line().len()),
                echo_withheld(),
                "rx len=5".to_string(),
                "rx_part len=5 data=withheld:5".to_string(),
            ]
        );
        assert!(!out.contains(" hex="));
        assert!(!out.contains(&super::hex(SENTINEL)));
        Ok(())
    }

    #[test]
    fn a_line_that_only_looks_like_the_mode_start_line_is_filtered_like_any_other() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        let near_misses: [&[u8]; 4] =
            [b"<MODE> x\r\n", b"x<MODE>\r\n", b"<MODE\r\n", b"<mode>\r\n"];
        for line in near_misses {
            transcript.rx(line);
        }
        transcript.rx(&password_line());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        for line in near_misses {
            assert!(out.contains(&format!(
                "rx_line len={} data=hex:{}",
                line.len(),
                super::hex(line)
            )));
        }
        assert!(!out.contains(" hex="));
        assert!(out.contains(&echo_withheld()));
        Ok(())
    }

    #[test]
    fn a_greeting_line_is_known_again_whatever_flow_control_comes_with_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        transcript.rx(&[0x13]);
        transcript.rx(&[0x11]);
        transcript.rx(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        transcript.rx(b"Enter:\r\n");
        password_sent(&mut transcript);
        transcript.rx(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        transcript.rx(&[&[0x13][..], BANNER_SHARING_RUNS_WITH_THE_PASSWORD].concat());
        transcript.rx(&[&[0x11, 0x00][..], b"Enter:\r\n"].concat());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let banner = BANNER_SHARING_RUNS_WITH_THE_PASSWORD.len();
        let after_the_send: Vec<&str> = records(&out)
            .into_iter()
            .skip_while(|record| !record.starts_with("tx kind=password"))
            .skip(1)
            .collect();
        assert_eq!(
            after_the_send,
            [
                format!("rx len={banner}"),
                format!("rx_line len={banner} same_as=greeting:1"),
                format!("rx len={}", banner + 1),
                format!("rx_line len={} same_as=greeting:1 flow=hex:13", banner + 1),
                "rx len=10".to_string(),
                "rx_line len=10 same_as=greeting:2 flow=hex:1100".to_string(),
            ]
        );
        assert!(!out.contains("withheld"));
        Ok(())
    }

    #[test]
    fn the_greeting_of_a_second_attempt_after_a_failed_one_is_known_again() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        let greeting = [&[0x13, 0x11][..], BANNER_SHARING_RUNS_WITH_THE_PASSWORD].concat();
        transcript.rx(&greeting);
        transcript.rx(PROMPT_WITH_NO_LINE_END);
        password_sent(&mut transcript);
        failed(&mut transcript);
        transcript.note(&SignOnNote::DtrCycled { cycled: true });
        transcript.rx(&greeting);
        transcript.rx(PROMPT_WITH_NO_LINE_END);
        password_sent(&mut transcript);
        transcript.rx(&password_line());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!(
            "rx_line len={} same_as=greeting:1 flow=hex:1311",
            greeting.len()
        )));
        assert!(out.contains(&format!(
            "rx_part len={} same_as=greeting:2",
            PROMPT_WITH_NO_LINE_END.len()
        )));
        assert_eq!(out.matches("withheld").count(), 1);
        assert!(out.contains(&echo_withheld()));
        let banner = super::hex(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        assert_eq!(out.matches(&banner).count(), 1);
        Ok(())
    }

    #[test]
    fn an_echo_ahead_of_the_mode_start_line_is_still_withheld() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        transcript.rx(&[password_line().as_slice(), MODE_START_LINE].concat());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let echo_at = out
            .find(&echo_withheld())
            .ok_or("the echo was not withheld")?;
        let mode_start_at = out
            .find(&format!(
                "rx_line len=8 hex={}",
                super::hex(MODE_START_LINE)
            ))
            .ok_or("the mode-start line is not in hex")?;
        assert!(echo_at < mode_start_at);
        assert!(!out.contains(&super::hex(SENTINEL)));
        Ok(())
    }

    #[test]
    fn the_mode_start_line_is_in_hex_only_while_the_sign_on_waits_for_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        let with_flow_control = [b"\x11".as_slice(), MODE_START_LINE].concat();
        let trimmed_by_the_client: &[u8] = b"<MODE>  \r\n";
        transcript.rx(&with_flow_control);
        transcript.rx(trimmed_by_the_client);
        transcript.rx(b"par");
        accepted(&mut transcript);
        transcript.rx(b"7781\r\n");
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let records = records(&out);
        let from_the_reply: Vec<&str> = records
            .iter()
            .copied()
            .skip_while(|record| !record.starts_with("rx len=9"))
            .collect();
        assert_eq!(
            from_the_reply,
            [
                "rx len=9".to_string(),
                format!("rx_line len=9 hex={}", super::hex(&with_flow_control)),
                "rx len=10".to_string(),
                format!(
                    "rx_line len=10 data=hex:{}",
                    super::hex(trimmed_by_the_client)
                ),
                "rx len=3".to_string(),
                format!("rx_part len=3 data=hex:{}", super::hex(b"par")),
                "step from=WaitEia to=WaitEcsOk by=mode_start_line".to_string(),
                format!("rx len=6 hex={}", super::hex(b"7781\r\n")),
            ]
        );
        Ok(())
    }

    #[test]
    fn a_sign_on_that_failed_keeps_the_filter_through_the_release() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        transcript.note(&SignOnNote::Step {
            from: LoginState::WaitEia,
            to: LoginState::Failed(LoginFailure::NoResponseAfterPassword),
            by: Trigger::Silence,
        });
        transcript.release_started("text");
        transcript.tx(b"BYE\r\n");
        transcript.bye_sent();
        transcript.rx(&password_line());
        transcript.rx(&SENTINEL[2..9]);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&echo_withheld()));
        assert!(out.contains("rx_part len=7 data=withheld:7"));
        assert!(!out.contains(&super::hex(SENTINEL)));
        assert!(!out.contains(&super::hex(&SENTINEL[2..9])));
        Ok(())
    }

    #[test]
    fn a_line_that_is_all_password_is_never_taken_for_a_known_line() -> TestResult {
        let dir = tempfile::tempdir()?;
        let password = std::str::from_utf8(SENTINEL)?;
        let mut transcript = SignOnTranscript::create(dir.path(), password)?;
        password_sent(&mut transcript);
        transcript.rx(&password_line());
        transcript.rx(b"7781\r\n");
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&echo_withheld()));
        assert!(out.contains("rx_line len=6 data=withheld:4,hex:0d0a"));
        assert!(!out.contains(&super::hex(SENTINEL)));

        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        transcript.rx(&password_line());
        password_sent(&mut transcript);
        transcript.rx(&password_line());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&echo_withheld()));
        assert!(!out.contains("same_as"));
        Ok(())
    }

    #[test]
    fn a_line_that_never_ends_is_written_in_pieces_and_stays_filtered() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        let filler = vec![b'x'; super::LONGEST_HELD_LINE - 1];
        transcript.rx(&[filler.as_slice(), SENTINEL].concat());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!(
            "rx_part len={} data=hex:{}\n",
            super::LONGEST_HELD_LINE,
            super::hex(&filler)
        )));
        assert!(out.contains(&format!(
            "rx_part len={} data=withheld:{}\n",
            SENTINEL.len() - 1,
            SENTINEL.len()
        )));
        assert!(!out.contains(&super::hex(&SENTINEL[..2])));
        Ok(())
    }

    #[test]
    fn what_follows_a_cut_piece_is_never_taken_for_a_known_line() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        transcript.rx(PROMPT_WITH_NO_LINE_END);
        password_sent(&mut transcript);
        let filler = vec![b'x'; super::LONGEST_HELD_LINE - 1];
        transcript.rx(&[filler.as_slice(), &SENTINEL[..1]].concat());
        transcript.rx(PROMPT_WITH_NO_LINE_END);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let held_back_then_the_prompt = format!(
            "rx_part len={} data=hex:{},withheld:2,hex:{}",
            PROMPT_WITH_NO_LINE_END.len(),
            super::hex(&[&SENTINEL[..1], b"E".as_slice()].concat()),
            super::hex(b"er:")
        );
        assert!(out.contains(&held_back_then_the_prompt), "{out}");
        assert!(!out.contains("same_as"));
        Ok(())
    }

    #[test]
    fn a_piece_cut_at_the_longest_length_is_never_taken_for_a_known_line() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        let as_long_as_a_held_line_gets = vec![b'x'; 512];
        let greeting_line = [as_long_as_a_held_line_gets.as_slice(), b"\r\n"].concat();
        transcript.rx(&greeting_line);
        password_sent(&mut transcript);
        transcript.rx(&greeting_line);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!(
            "rx_part len=512 data=hex:{}\n",
            super::hex(&as_long_as_a_held_line_gets)
        )));
        assert!(out.contains("rx_line len=2 data=hex:0d0a\n"));
        assert!(!out.contains("same_as"));
        Ok(())
    }

    #[test]
    fn a_blank_line_in_the_greeting_takes_no_number() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        transcript.rx(b"\r\nfirst\r\n\r\n\r\nsecond\r\n");
        password_sent(&mut transcript);
        transcript.rx(b"second\r\n\r\nfirst\r\n");
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let lines: Vec<&str> = records(&out)
            .into_iter()
            .filter(|record| record.starts_with("rx_"))
            .collect();
        assert_eq!(
            lines,
            [
                "rx_line len=8 same_as=greeting:2",
                "rx_line len=2 data=hex:0d0a",
                "rx_line len=7 same_as=greeting:1",
            ]
        );
        Ok(())
    }

    #[test]
    fn a_byte_the_filter_was_still_holding_is_written_when_the_listening_ends() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        transcript.rx(&[b"NG ".as_slice(), &SENTINEL[..1]].concat());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let whole = super::hex(&[b"NG ".as_slice(), &SENTINEL[..1]].concat());
        assert!(
            out.contains(&format!("rx_part len=4 data=hex:{whole}\n")),
            "{out}"
        );

        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        let filler = vec![b'x'; 511];
        transcript.rx(&[filler.as_slice(), &SENTINEL[..1]].concat());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        assert!(out.contains(&format!(
            "rx_part len=512 data=hex:{}\n",
            super::hex(&filler)
        )));
        assert!(
            out.contains(&format!(
                "rx_held_back data=hex:{}\n",
                super::hex(&SENTINEL[..1])
            )),
            "{out}"
        );
        Ok(())
    }

    #[test]
    fn a_line_after_the_held_back_byte_is_written_can_be_a_known_line_again() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        transcript.rx(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        password_sent(&mut transcript);
        let filler = vec![b'x'; 511];
        transcript.rx(&[filler.as_slice(), &SENTINEL[..1]].concat());
        transcript.release_started("text");
        transcript.rx(BANNER_SHARING_RUNS_WITH_THE_PASSWORD);
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let after_the_password: Vec<&str> = records(&out)
            .into_iter()
            .filter(|record| record.starts_with("rx_") || record.starts_with("release"))
            .map(|record| record.split(" data=hex:78").next().unwrap_or(record))
            .collect();
        assert_eq!(
            after_the_password,
            [
                "rx_part len=512",
                format!("rx_held_back data=hex:{}", super::hex(&SENTINEL[..1])).as_str(),
                "release start session=text",
                format!(
                    "rx_line len={} same_as=greeting:1",
                    BANNER_SHARING_RUNS_WITH_THE_PASSWORD.len()
                )
                .as_str(),
            ],
            "{out}"
        );
        Ok(())
    }

    #[test]
    fn a_part_still_held_is_written_before_the_password_is_sent_again() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_sent(&mut transcript);
        transcript.rx(b"NG");
        failed(&mut transcript);
        transcript.note(&SignOnNote::DtrCycled { cycled: true });
        password_sent(&mut transcript);
        transcript.rx(&password_line());
        transcript.finish();
        let out = text(&dir, &transcript)?;
        let records = records(&out);
        let part = records
            .iter()
            .position(|record| *record == "rx_part len=2 data=hex:4e47")
            .ok_or("the held part is not in the record")?;
        let announcements: Vec<usize> = records
            .iter()
            .enumerate()
            .filter(|(_at, record)| record.starts_with("sending kind="))
            .map(|(at, _record)| at)
            .collect();
        let &[first, second] = announcements.as_slice() else {
            return Err("expected two password announcements".into());
        };
        assert!(first < part && part < second, "{out}");
        assert!(out.contains(&echo_withheld()));
        Ok(())
    }

    #[test]
    fn a_line_end_read_before_the_password_leaves_does_not_expose_a_later_echo() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        password_announced(&mut transcript);
        transcript.rx(b"\r\n");
        transcript.echo_filter(EchoFilter::new(&password_line()));
        transcript.tx(&password_line());
        transcript.rx(&password_line());
        let out = text(&dir, &transcript)?;
        assert!(out.contains("rx len=2 held=no_echo_filter"));
        assert!(out.contains(&echo_withheld()));
        assert!(!out.contains(&super::hex(SENTINEL)));
        Ok(())
    }

    #[test]
    fn without_a_filter_no_read_after_the_password_is_written_in_full() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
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
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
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
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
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
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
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

    const LISTENS_FOR: std::time::Duration = std::time::Duration::from_secs(15);
    const CLOCK_MARGIN: std::time::Duration = std::time::Duration::from_secs(1);
    const LISTENS_FOR_AS_A_NUMBER_REASON: &str = "15 s is the contract, so it is written \
        here as a number and not as CAPTURE_AFTER_PASSWORD: changing the constant has to \
        fail this test";

    #[test]
    fn the_capture_after_the_password_is_owed_only_to_a_sign_on_that_failed() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut transcript = SignOnTranscript::create(dir.path(), MODE_START)?;
        assert_eq!(transcript.capture_left(), None);
        password_announced(&mut transcript);
        assert_eq!(transcript.capture_left(), None);
        transcript.tx(b"ignored\r\n");
        let left = transcript.capture_left().ok_or("no capture owed")?;
        assert!(
            left <= LISTENS_FOR && left > LISTENS_FOR - CLOCK_MARGIN,
            "{left:?} is left to listen straight after the password line, not {LISTENS_FOR:?}. \
             {LISTENS_FOR_AS_A_NUMBER_REASON}"
        );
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
