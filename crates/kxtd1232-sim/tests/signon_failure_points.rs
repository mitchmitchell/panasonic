use kxtd1232::client::{SignOnNote, Transport, TransportError, Trigger};
use kxtd1232::error::LoginFailure;
use kxtd1232::frame::Access;
use kxtd1232::session::{LineClass, LoginState, Seen, SendKind, StateKind, XOFF, XON};
use kxtd1232::{Client, EchoFilter, Error, Scanned, SignOn, Timing};
use kxtd1232_sim::{banner, synthetic_db, Fault, SimPbx, SimTransport, PLACEHOLDER_PASSWORD};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SENTINEL_PASSWORD: &str = "S3cr3t-Pw-0915";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mute {
    Never,
    FromStart,
    After(SendKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Echo {
    None,
    Whole,
    UpperCase,
    First(usize),
    AfterLineEnd,
    AfterSpace,
    FirstByteDropped,
    OneByteChanged,
    Twice,
}

struct Sent {
    at_ms: u64,
    kind: SendKind,
    bytes: Vec<u8>,
}

struct Unit {
    sim: SimTransport,
    mute: Mute,
    muted: bool,
    echo: Echo,
    echo_pending: Option<Vec<u8>>,
    after_prompt: Vec<(u64, Vec<u8>)>,
    filter: Option<EchoFilter>,
    scanned: Vec<Scanned>,
    silent_ms: u64,
    announced: Option<SendKind>,
    sent: Vec<Sent>,
    arrivals: Vec<(u64, Vec<u8>)>,
    notes: Vec<SignOnNote>,
    dtr_cycles: usize,
}

impl Unit {
    fn new(pbx: SimPbx, mute: Mute) -> Self {
        Self {
            sim: SimTransport::new(pbx),
            mute,
            muted: mute == Mute::FromStart,
            echo: Echo::None,
            echo_pending: None,
            after_prompt: Vec::new(),
            filter: None,
            scanned: Vec::new(),
            silent_ms: 0,
            announced: None,
            sent: Vec::new(),
            arrivals: Vec::new(),
            notes: Vec::new(),
            dtr_cycles: 0,
        }
    }

    fn kinds(&self) -> Vec<SendKind> {
        self.sent.iter().map(|s| s.kind).collect()
    }

    fn sent_at(&self, kind: SendKind) -> Option<u64> {
        self.sent.iter().find(|s| s.kind == kind).map(|s| s.at_ms)
    }

    fn scan(&mut self, data: &[u8]) {
        if let Some(filter) = self.filter.as_mut() {
            self.scanned.extend(filter.scan(data));
        }
    }

    fn withheld(&self) -> usize {
        self.scanned
            .iter()
            .map(|s| match s {
                Scanned::Withheld(count) => *count,
                Scanned::Clear(_) => 0,
            })
            .sum()
    }

    fn passed_on(&self) -> Vec<u8> {
        let mut passed = Vec::new();
        for segment in &self.scanned {
            if let Scanned::Clear(bytes) = segment {
                passed.extend_from_slice(bytes);
            }
        }
        passed
    }

    fn last_arrival_before(&self, at_ms: u64) -> Option<u64> {
        self.arrivals
            .iter()
            .map(|(t, _)| *t)
            .filter(|t| *t <= at_ms)
            .max()
    }
}

impl Transport for Unit {
    fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        let Some(kind) = self.announced.take() else {
            return Err(TransportError::NothingWritten(
                "a sign-on send was not announced first".into(),
            ));
        };
        let at_ms = self.now_ms();
        self.sent.push(Sent {
            at_ms,
            kind,
            bytes: data.to_vec(),
        });
        if kind == SendKind::Password {
            self.echo_pending = match self.echo {
                Echo::None => None,
                Echo::Whole => Some(data.to_vec()),
                Echo::UpperCase => Some(data.to_ascii_uppercase()),
                Echo::First(n) => Some(data[..n.min(data.len())].to_vec()),
                Echo::AfterLineEnd => Some([b"\r\n".as_slice(), data].concat()),
                Echo::AfterSpace => Some([b" ".as_slice(), &data[..data.len() - 2]].concat()),
                Echo::FirstByteDropped => Some(data[1..].to_vec()),
                Echo::OneByteChanged => Some([&data[..2], b"X".as_slice(), &data[3..]].concat()),
                Echo::Twice => Some([data, data].concat()),
            };
        }
        let sent = self.sim.send(data);
        if self.mute == Mute::After(kind) {
            self.muted = true;
        }
        sent
    }

    fn recv(&mut self, timeout_ms: u64) -> Result<Vec<u8>, TransportError> {
        if let Some(echo) = self.echo_pending.take() {
            let at_ms = self.now_ms();
            self.arrivals.push((at_ms, echo.clone()));
            self.scan(&echo);
            return Ok(echo);
        }
        if self.muted {
            self.silent_ms += timeout_ms;
            return Err(TransportError::Timeout);
        }
        let got = self.sim.recv(timeout_ms)?;
        let at_ms = self.now_ms();
        self.arrivals.push((at_ms, got.clone()));
        self.scan(&got);
        if got.ends_with(&prompt_line()) {
            for (delay_ms, bytes) in std::mem::take(&mut self.after_prompt) {
                self.sim.inject_inbound_after(delay_ms, bytes);
            }
        }
        Ok(got)
    }

    fn now_ms(&mut self) -> u64 {
        self.sim.now_ms() + self.silent_ms
    }

    fn cycle_dtr(&mut self) -> Result<bool, TransportError> {
        self.dtr_cycles += 1;
        self.sim.reconnect();
        Ok(true)
    }

    fn signon_note(&mut self, note: SignOnNote) {
        if let SignOnNote::Sending { kind, .. } = note {
            self.announced = Some(kind);
        }
        self.notes.push(note);
    }

    fn signon_echo_filter(&mut self, filter: EchoFilter) {
        self.filter = Some(filter);
    }
}

fn prompt_line() -> Vec<u8> {
    format!("{}\r\n", SignOn::default().password_prompt).into_bytes()
}

fn client(pbx: SimPbx, mute: Mute) -> Client<Unit> {
    Client::with(Unit::new(pbx, mute), Access::ReadOnly, Timing::default())
}

fn failure(c: &mut Client<Unit>, password: &str) -> Option<LoginFailure> {
    match c.login(password) {
        Err(Error::Login(f)) => Some(f),
        Ok(()) | Err(_) => None,
    }
}

fn silence_after(kind: SendKind) -> Client<Unit> {
    client(SimPbx::default(), Mute::After(kind))
}

fn waited_after(c: &mut Client<Unit>, kind: SendKind) -> Option<u64> {
    let sent = c.transport().sent_at(kind)?;
    Some(c.transport().sim.now() + c.transport().silent_ms - sent)
}

#[test]
fn no_xon_is_its_own_failure_and_sends_exactly_one_wake() {
    let mut c = client(SimPbx::default(), Mute::FromStart);
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::NoXon)
    );
    assert_eq!(c.transport().kinds(), [SendKind::Wake]);
    assert_eq!(c.transport().dtr_cycles, 1);
    assert!(c.transport().notes.contains(&SignOnNote::Step {
        from: LoginState::WaitXon,
        to: LoginState::WaitPrompt,
        by: Trigger::WakeDue,
    }));
}

#[test]
fn silence_after_xon_is_no_prompt_after_the_prompt_wait() {
    let mut c = silence_after(SendKind::LineStart);
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::NoPrompt)
    );
    assert_eq!(c.transport().kinds(), [SendKind::LineStart]);
    assert_eq!(
        waited_after(&mut c, SendKind::LineStart),
        Some(Timing::default().prompt_timeout_ms)
    );
}

#[test]
fn silence_after_the_password_is_its_own_failure_after_the_mode_start_wait() {
    let mut c = silence_after(SendKind::Password);
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::NoResponseAfterPassword)
    );
    assert_eq!(
        c.transport().kinds(),
        [SendKind::LineStart, SendKind::Password]
    );
    assert_eq!(
        waited_after(&mut c, SendKind::Password),
        Some(Timing::default().mode_start_timeout_ms)
    );
    assert_eq!(c.login_trace().map(|t| t.reached), Some(StateKind::WaitEia));
    assert!(c.transport().notes.contains(&SignOnNote::Step {
        from: LoginState::WaitEia,
        to: LoginState::Failed(LoginFailure::NoResponseAfterPassword),
        by: Trigger::Silence,
    }));
}

#[test]
fn silence_after_ecs_of_and_after_prg_are_two_failures() {
    let mut c = silence_after(SendKind::EchoOff);
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::NoEchoOffReply)
    );
    assert_eq!(
        waited_after(&mut c, SendKind::EchoOff),
        Some(Timing::default().command_ok_timeout_ms)
    );
    let mut c = silence_after(SendKind::Program);
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::NoProgramReply)
    );
    assert_eq!(
        c.transport().kinds(),
        [
            SendKind::LineStart,
            SendKind::Password,
            SendKind::EchoOff,
            SendKind::Program
        ]
    );
}

#[test]
fn an_ng_line_is_ng() {
    let mut pbx = SimPbx::default();
    pbx.inject(Fault::LoginReply("NG".into()));
    let mut c = client(pbx, Mute::Never);
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::Ng)
    );
}

#[test]
fn the_in_use_line_is_another_terminal() {
    let mut pbx = SimPbx::default();
    pbx.inject(Fault::AnotherTerminal(SignOn::default().in_use));
    let mut c = client(pbx, Mute::Never);
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::AnotherTerminal)
    );
}

#[test]
fn a_re_prompt_is_password_rejected_and_no_second_password_is_sent() {
    let mut c = client(SimPbx::default(), Mute::Never);
    assert_eq!(
        failure(&mut c, "9999"),
        Some(LoginFailure::PasswordRejected)
    );
    assert_eq!(
        c.transport().kinds(),
        [SendKind::LineStart, SendKind::Password]
    );
}

#[test]
fn happy_path_sends_each_line_once_after_its_settle_wait() -> TestResult {
    let timing = Timing::default();
    let mut c = client(SimPbx::default(), Mute::Never);
    c.login(PLACEHOLDER_PASSWORD)?;
    let unit = c.transport();
    let lines: Vec<(SendKind, &[u8])> = unit
        .sent
        .iter()
        .map(|s| (s.kind, s.bytes.as_slice()))
        .collect();
    assert_eq!(
        lines,
        [
            (SendKind::LineStart, b"\r\n".as_slice()),
            (SendKind::Password, b"0000\r\n".as_slice()),
            (SendKind::EchoOff, b"ECS OF\r\n".as_slice()),
            (SendKind::Program, b"PRG\r\n".as_slice()),
        ]
    );
    assert_eq!(c.login_trace().map(|t| t.reached), Some(StateKind::Binary));
    let line_start = unit.sent_at(SendKind::LineStart).ok_or("no line start")?;
    let xon = unit.last_arrival_before(line_start).ok_or("no XON")?;
    assert_eq!(line_start - xon, timing.xon_settle_ms);
    let password = unit.sent_at(SendKind::Password).ok_or("no password")?;
    let prompt = unit.last_arrival_before(password).ok_or("no prompt")?;
    assert_eq!(password - prompt, timing.prompt_settle_ms);
    Ok(())
}

#[test]
fn the_simulator_waits_for_the_line_feed_of_the_password_line() {
    let mut pbx = SimPbx::default();
    pbx.dtr_up();
    assert_eq!(pbx.feed(b"\r\n", 0), [(pbx.latency_ms, banner())]);
    assert!(pbx.feed(b"0000\r", 0).is_empty());
    let mode_start = format!("{}\r\n", SignOn::default().mode_start).into_bytes();
    assert_eq!(pbx.feed(b"\n", 0), [(pbx.latency_ms, mode_start)]);
}

#[test]
fn an_empty_line_at_the_prompt_makes_the_simulator_resend_banner_and_prompt() {
    let mut pbx = SimPbx::default();
    pbx.dtr_up();
    assert_eq!(pbx.feed(b"\r\n", 0), [(pbx.latency_ms, banner())]);
    assert_eq!(pbx.feed(b"\r\n", 0), [(pbx.latency_ms, banner())]);
}

#[test]
fn the_password_send_follows_its_note_and_no_note_or_trace_carries_the_password() -> TestResult {
    let pbx = SimPbx::new(synthetic_db(), SENTINEL_PASSWORD);
    let mut c = client(pbx, Mute::Never);
    c.login(SENTINEL_PASSWORD)?;
    let notes = &c.transport().notes;
    assert_eq!(notes.first(), Some(&SignOnNote::DtrCycled { cycled: true }));
    let prompt_step = SignOnNote::Step {
        from: LoginState::WaitPrompt,
        to: LoginState::WaitEia,
        by: Trigger::Seen(Seen::Line(LineClass::Prompt)),
    };
    let at = notes
        .iter()
        .position(|n| *n == prompt_step)
        .ok_or("no prompt step")?;
    assert_eq!(
        notes.get(at + 1),
        Some(&SignOnNote::Sending {
            kind: SendKind::Password,
            len: SENTINEL_PASSWORD.len() + 2,
        })
    );
    let hex: String = SENTINEL_PASSWORD
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    let shown = format!("{notes:?} {:?}", c.login_trace()).to_lowercase();
    assert!(!shown.contains(&SENTINEL_PASSWORD.to_lowercase()));
    assert!(!shown.contains(&hex));
    Ok(())
}

#[test]
fn a_failure_after_the_password_never_shows_it_in_the_error() {
    let pbx = SimPbx::new(synthetic_db(), SENTINEL_PASSWORD);
    let mut c = client(pbx, Mute::After(SendKind::Password));
    let shown = match c.login(SENTINEL_PASSWORD) {
        Err(e) => format!("{e} {e:?}"),
        Ok(()) => String::new(),
    };
    assert!(shown.contains("no reply after the password line"));
    assert!(!shown.contains(SENTINEL_PASSWORD));
}

fn echoing(echo: Echo, mute: Mute) -> Client<Unit> {
    let mut unit = Unit::new(SimPbx::new(synthetic_db(), SENTINEL_PASSWORD), mute);
    unit.echo = echo;
    Client::with(unit, Access::ReadOnly, Timing::default())
}

fn mode_start_line() -> Vec<u8> {
    format!("{}\r\n", SignOn::default().mode_start).into_bytes()
}

fn assert_no_part_of_the_password_was_passed_on(c: &Client<Unit>) {
    let passed = c.transport().passed_on().to_ascii_lowercase();
    let password = SENTINEL_PASSWORD.to_ascii_lowercase();
    for part in password.as_bytes().windows(2) {
        assert!(
            !passed.windows(2).any(|w| w == part),
            "two neighbouring bytes of the password were passed on"
        );
    }
}

#[test]
fn with_no_echo_the_reply_to_the_password_line_is_passed_on_in_full() -> TestResult {
    let mut c = echoing(Echo::None, Mute::Never);
    c.login(SENTINEL_PASSWORD)?;
    let unit = c.transport();
    assert_eq!(unit.withheld(), 0);
    let replies = [mode_start_line().as_slice(), b"ECS OF\r\nOK\r\nOK\r\n"].concat();
    assert_eq!(unit.passed_on(), replies);
    Ok(())
}

#[test]
fn an_echo_is_withheld_however_it_comes_back() {
    let whole = SENTINEL_PASSWORD.len();
    for (echo, withheld) in [
        (Echo::Whole, whole),
        (Echo::UpperCase, whole),
        (Echo::AfterLineEnd, whole),
        (Echo::AfterSpace, whole),
        (Echo::FirstByteDropped, whole - 1),
        (Echo::OneByteChanged, whole - 1),
        (Echo::Twice, 2 * whole),
        (Echo::First(5), 5),
    ] {
        let mut c = echoing(echo, Mute::Never);
        failure(&mut c, SENTINEL_PASSWORD);
        assert_eq!(c.transport().withheld(), withheld, "{echo:?}");
        assert_no_part_of_the_password_was_passed_on(&c);
    }
}

#[test]
fn an_echo_then_silence_is_withheld_and_nothing_else_is() {
    let mut c = echoing(Echo::AfterLineEnd, Mute::After(SendKind::Password));
    assert_eq!(
        failure(&mut c, SENTINEL_PASSWORD),
        Some(LoginFailure::NoResponseAfterPassword)
    );
    assert_eq!(
        c.transport().scanned,
        [
            Scanned::Clear(b"\r\n".to_vec()),
            Scanned::Withheld(SENTINEL_PASSWORD.len()),
            Scanned::Clear(b"\r\n".to_vec()),
        ]
    );
}

#[test]
fn the_reply_to_a_wrong_password_is_passed_on_in_full() {
    for wrong in ["9999", SENTINEL_PASSWORD] {
        let mut c = client(SimPbx::default(), Mute::Never);
        assert_eq!(failure(&mut c, wrong), Some(LoginFailure::PasswordRejected));
        assert_eq!(c.transport().scanned, [Scanned::Clear(prompt_line())]);
    }
}

#[test]
fn two_neighbouring_password_bytes_in_a_reply_are_withheld_in_place() {
    let mut pbx = SimPbx::new(synthetic_db(), SENTINEL_PASSWORD);
    pbx.inject(Fault::LoginReply("secret Pw".into()));
    let mut c = client(pbx, Mute::Never);
    assert_eq!(
        failure(&mut c, SENTINEL_PASSWORD),
        Some(LoginFailure::NoResponseAfterPassword)
    );
    assert_eq!(
        c.transport().scanned,
        [
            Scanned::Clear(b"se".to_vec()),
            Scanned::Withheld(2),
            Scanned::Clear(b"et ".to_vec()),
            Scanned::Withheld(2),
            Scanned::Clear(b"\r\n".to_vec()),
        ]
    );
}

fn settling(after_prompt: Vec<(u64, Vec<u8>)>) -> Client<Unit> {
    let mut unit = Unit::new(SimPbx::default(), Mute::Never);
    unit.after_prompt = after_prompt;
    Client::with(unit, Access::ReadOnly, Timing::default())
}

fn in_settle(bytes: Vec<u8>) -> Vec<(u64, Vec<u8>)> {
    vec![(Timing::default().prompt_settle_ms / 2, bytes)]
}

#[test]
fn an_ng_line_inside_the_prompt_settle_stops_the_password_from_being_sent() {
    let mut c = settling(in_settle(b"NG\r\n".to_vec()));
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::Ng)
    );
    assert_eq!(c.transport().kinds(), [SendKind::LineStart]);
}

#[test]
fn the_in_use_line_inside_the_prompt_settle_stops_the_password_from_being_sent() {
    let in_use = format!("{}\r\n", SignOn::default().in_use).into_bytes();
    let mut c = settling(in_settle(in_use));
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::AnotherTerminal)
    );
    assert_eq!(c.transport().kinds(), [SendKind::LineStart]);
}

#[test]
fn a_prompt_resent_inside_the_settle_is_not_a_rejection_and_gets_one_password() -> TestResult {
    let timing = Timing::default();
    let mut c = settling(in_settle(banner()));
    c.login(PLACEHOLDER_PASSWORD)?;
    let unit = c.transport();
    assert_eq!(
        unit.kinds(),
        [
            SendKind::LineStart,
            SendKind::Password,
            SendKind::EchoOff,
            SendKind::Program
        ]
    );
    let password = unit.sent_at(SendKind::Password).ok_or("no password")?;
    let second_prompt = unit.last_arrival_before(password).ok_or("no prompt")?;
    assert!(password - second_prompt >= timing.prompt_settle_ms);
    Ok(())
}

#[test]
fn an_xoff_inside_the_settle_holds_the_password_until_xon() -> TestResult {
    let settle = Timing::default().prompt_settle_ms;
    let xon_after_ms = settle * 8;
    let mut c = settling(vec![(settle / 2, vec![XOFF]), (xon_after_ms, vec![XON])]);
    c.login(PLACEHOLDER_PASSWORD)?;
    let unit = c.transport();
    let password = unit.sent_at(SendKind::Password).ok_or("no password")?;
    let xon = unit
        .arrivals
        .iter()
        .filter(|(_, bytes)| bytes == &[XON])
        .map(|(at, _)| *at)
        .max()
        .ok_or("no XON after the XOFF")?;
    assert_eq!(password, xon);
    assert_eq!(unit.kinds().len(), 4);
    Ok(())
}

#[test]
fn an_xoff_inside_the_settle_with_no_xon_is_no_xon_and_the_password_is_never_sent() {
    let mut c = settling(in_settle(vec![XOFF]));
    assert_eq!(
        failure(&mut c, PLACEHOLDER_PASSWORD),
        Some(LoginFailure::NoXon)
    );
    assert_eq!(c.transport().kinds(), [SendKind::LineStart]);
    assert_eq!(c.login_trace().map(|t| t.reached), Some(StateKind::WaitEia));
}
