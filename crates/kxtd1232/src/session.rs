//! Sans-I/O login state machine (RE handoff §1.2-1.3).
//!
//! A caller that paces its sends gives received bytes to [`Login::push`] and takes one
//! [`Step`] at a time from [`Login::step`], so it can wait before each send. [`Login::feed`]
//! does both without pacing. The waits themselves belong to the caller, and so does the
//! rule that nothing is sent inside an XOFF window: a send is due until the caller
//! confirms it with [`Login::sent`].

use crate::error::LoginFailure;
use crate::signon::SignOn;
use std::fmt;

pub const XOFF: u8 = 0x13;
pub const XON: u8 = 0x11;
/// Longest text line accepted during login before failing closed.
pub const MAX_LINE: usize = 256;
/// Most text lines accepted during login (the real flow has under ten).
pub const MAX_LINES: usize = 32;

/// Login states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginState {
    WaitXon,
    WaitPrompt,
    WaitEia,
    WaitEcsOk,
    WaitPrgOk,
    Binary,
    Failed(LoginFailure),
}

impl LoginState {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Binary | Self::Failed(_))
    }

    /// The state without any failure detail.
    pub fn kind(&self) -> StateKind {
        match self {
            Self::WaitXon => StateKind::WaitXon,
            Self::WaitPrompt => StateKind::WaitPrompt,
            Self::WaitEia => StateKind::WaitEia,
            Self::WaitEcsOk => StateKind::WaitEcsOk,
            Self::WaitPrgOk => StateKind::WaitPrgOk,
            Self::Binary => StateKind::Binary,
            Self::Failed(_) => StateKind::Failed,
        }
    }

    /// The state name without any failure detail, for logs and records.
    pub fn name(&self) -> &'static str {
        self.kind().name()
    }
}

/// A [`LoginState`] without its failure detail, so it can be copied into a trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StateKind {
    #[default]
    WaitXon,
    WaitPrompt,
    WaitEia,
    WaitEcsOk,
    WaitPrgOk,
    Binary,
    Failed,
}

impl StateKind {
    /// The state name, for logs and records.
    pub fn name(self) -> &'static str {
        match self {
            Self::WaitXon => "WaitXon",
            Self::WaitPrompt => "WaitPrompt",
            Self::WaitEia => "WaitEia",
            Self::WaitEcsOk => "WaitEcsOk",
            Self::WaitPrgOk => "WaitPrgOk",
            Self::Binary => "Binary",
            Self::Failed => "Failed",
        }
    }
}

/// What a sign-on send is. A record of the sign-on names the kind and never the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendKind {
    /// The CR LF that answers XON.
    LineStart,
    /// The single unsolicited CR LF for a line that stayed silent.
    Wake,
    /// The password line.
    Password,
    /// `ECS OF`.
    EchoOff,
    /// `PRG`.
    Program,
}

impl SendKind {
    /// A short name for records and logs.
    pub fn name(self) -> &'static str {
        match self {
            Self::LineStart => "line_start",
            Self::Wake => "wake",
            Self::Password => "password",
            Self::EchoOff => "ecs_of",
            Self::Program => "prg",
        }
    }
}

/// Bytes the caller must send next. Its `Debug` never shows them.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginSend {
    kind: SendKind,
    bytes: Vec<u8>,
}

impl LoginSend {
    fn new(kind: SendKind, bytes: Vec<u8>) -> Self {
        Self { kind, bytes }
    }

    pub fn kind(&self) -> SendKind {
        self.kind
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for LoginSend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LoginSend({:?}, {} bytes)", self.kind, self.bytes.len())
    }
}

/// How the state machine read one received line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LineClass {
    Blank,
    Prompt,
    ModeStart,
    Ok,
    Ng,
    InUse,
    Other,
}

impl LineClass {
    /// A short name for records and logs.
    pub fn name(self) -> &'static str {
        match self {
            Self::Blank => "blank_line",
            Self::Prompt => "prompt_line",
            Self::ModeStart => "mode_start_line",
            Self::Ok => "ok_line",
            Self::Ng => "ng_line",
            Self::InUse => "in_use_line",
            Self::Other => "other_line",
        }
    }
}

/// What one [`Step`] consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Seen {
    Xon,
    Line(LineClass),
    /// A line or line-count cap was exceeded; the state is now `Failed`.
    Cap,
}

impl Seen {
    /// A short name for records and logs.
    pub fn name(self) -> &'static str {
        match self {
            Self::Xon => "xon",
            Self::Line(class) => class.name(),
            Self::Cap => "cap",
        }
    }
}

/// One event from the received bytes, and the send it calls for, if any.
///
/// A send is due, not sent: the caller confirms it with [`Login::sent`] once the bytes
/// have left. Until then a later step may ask for a different send in its place, or
/// end the login, and the caller must then not send the earlier one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub seen: Seen,
    pub send: Option<LoginSend>,
}

const LINE_END: &[u8] = b"\r\n";

/// The login state machine. Its `Debug` never shows the password.
pub struct Login {
    password: Vec<u8>,
    state: LoginState,
    buf: Vec<u8>,
    lines: usize,
    signon: SignOn,
    due: Option<SendKind>,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Login(state={:?})", self.state)
    }
}

/// A password is printable ASCII and nothing else.
///
/// A control byte is refused for two reasons. CR or LF would end the password line
/// early. And XON, XOFF and NUL are the bytes that the line's flow control, and any
/// record of a sign-on, treat as not part of the text: a record that never writes the
/// password still writes those, so a password must not be able to hold one. Refusing
/// every control byte, and DEL, makes that true whatever the password is.
fn may_be_in_a_password(byte: u8) -> bool {
    byte.is_ascii() && !byte.is_ascii_control()
}

/// Checks that `password` is one a sign-on can send: not empty, and printable ASCII
/// (0x20–0x7E) only. Nothing is taken off it first: a space at either edge is part of
/// the password.
///
/// This is the one rule. [`Login::with_signon`] applies it to every sign-on, and
/// whatever loads a password can apply it sooner.
///
/// # Errors
///
/// [`LoginFailure::InvalidPassword`], which holds nothing of the password.
pub fn check_password(password: &str) -> Result<(), LoginFailure> {
    if password.is_empty() || !password.bytes().all(may_be_in_a_password) {
        return Err(LoginFailure::InvalidPassword);
    }
    Ok(())
}

impl Login {
    /// Login with the placeholder [`SignOn`] text.
    pub fn new(password: &str) -> Result<Self, LoginFailure> {
        Self::with_signon(password, SignOn::default())
    }

    /// Login keyed on the given sign-on text (private deployment configuration).
    pub fn with_signon(password: &str, signon: SignOn) -> Result<Self, LoginFailure> {
        check_password(password)?;
        // An empty pattern matches every line (every line would look like "in use").
        for (field, v) in [
            ("password_prompt", &signon.password_prompt),
            ("mode_start", &signon.mode_start),
            ("in_use", &signon.in_use),
        ] {
            if v.trim().is_empty() || v.trim() != v.as_str() {
                return Err(LoginFailure::InvalidSignOn { field });
            }
        }
        Ok(Self {
            password: password.as_bytes().to_vec(),
            state: LoginState::WaitXon,
            buf: Vec::new(),
            lines: 0,
            signon,
            due: None,
        })
    }

    pub fn state(&self) -> &LoginState {
        &self.state
    }

    /// The kind of the send the last step asked for, until [`Self::sent`] confirms it.
    pub fn due(&self) -> Option<SendKind> {
        self.due
    }

    /// Confirms that the due send has left.
    pub fn sent(&mut self) {
        self.due = None;
    }

    pub fn wake_pending(&self) -> bool {
        self.state == LoginState::WaitXon
    }

    pub fn wake(&mut self) -> Vec<u8> {
        if !self.wake_pending() {
            return Vec::new();
        }
        self.state = LoginState::WaitPrompt;
        b"\r\n".to_vec()
    }

    /// Feed received bytes and run every step; returns all the bytes to send, unpaced.
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        self.push(data);
        let mut out = Vec::new();
        while let Some(step) = self.step() {
            if let Some(send) = step.send {
                out.extend_from_slice(send.bytes());
                self.sent();
            }
        }
        out
    }

    /// Buffer received bytes for [`Self::step`].
    pub fn push(&mut self, data: &[u8]) {
        if !self.state.is_terminal() {
            self.buf.extend_from_slice(data);
        }
    }

    /// Consume one event from the buffered bytes: XON, one complete line, or a cap.
    /// `None` means more bytes are needed, or the login is over.
    pub fn step(&mut self) -> Option<Step> {
        if self.state.is_terminal() {
            return None;
        }
        if self.state == LoginState::WaitXon {
            return self.step_before_xon();
        }
        let Some(nl) = self.buf.iter().position(|&b| b == b'\n') else {
            if self.buf.len() > MAX_LINE {
                return Some(self.cap(LoginFailure::LineTooLong { max: MAX_LINE }));
            }
            return None;
        };
        let line: Vec<u8> = self.buf.drain(..=nl).collect();
        self.lines += 1;
        if self.lines > MAX_LINES {
            return Some(self.cap(LoginFailure::TooManyLines { max: MAX_LINES }));
        }
        if line.len() > MAX_LINE + 1 {
            return Some(self.cap(LoginFailure::LineTooLong { max: MAX_LINE }));
        }
        let text: String = line
            .iter()
            .filter(|&&b| !matches!(b, b'\r' | b'\n' | 0x00 | XON | XOFF))
            .map(|&b| b as char)
            .collect();
        let class = self.classify(text.trim());
        let send = self.line(class);
        Some(Step {
            seen: Seen::Line(class),
            send,
        })
    }

    fn step_before_xon(&mut self) -> Option<Step> {
        match self.buf.iter().position(|&b| b == XON) {
            None => {
                // Text before XON still counts against the line cap.
                self.lines += self.buf.iter().filter(|&&b| b == b'\n').count();
                self.buf.clear();
                if self.lines > MAX_LINES {
                    return Some(self.cap(LoginFailure::TooManyLines { max: MAX_LINES }));
                }
                None
            }
            Some(i) => {
                self.buf.drain(..=i);
                self.state = LoginState::WaitPrompt;
                self.due = Some(SendKind::LineStart);
                Some(Step {
                    seen: Seen::Xon,
                    send: Some(LoginSend::new(SendKind::LineStart, LINE_END.to_vec())),
                })
            }
        }
    }

    fn fail(&mut self, failure: LoginFailure) {
        self.state = LoginState::Failed(failure);
        self.due = None;
    }

    fn cap(&mut self, failure: LoginFailure) -> Step {
        self.fail(failure);
        self.buf.clear();
        Step {
            seen: Seen::Cap,
            send: None,
        }
    }

    fn classify(&self, line: &str) -> LineClass {
        if line.is_empty() {
            LineClass::Blank
        } else if line.starts_with("NG") {
            LineClass::Ng
        } else if line.contains(self.signon.in_use.as_str()) {
            LineClass::InUse
        } else if line == self.signon.password_prompt {
            LineClass::Prompt
        } else if line == self.signon.mode_start {
            LineClass::ModeStart
        } else if line == "OK" {
            LineClass::Ok
        } else {
            LineClass::Other
        }
    }

    fn command(&mut self, next: LoginState, kind: SendKind, text: &[u8]) -> Option<LoginSend> {
        self.state = next;
        self.due = Some(kind);
        let mut bytes = text.to_vec();
        bytes.extend_from_slice(LINE_END);
        Some(LoginSend::new(kind, bytes))
    }

    fn line(&mut self, class: LineClass) -> Option<LoginSend> {
        let password_due = self.due == Some(SendKind::Password);
        match (&self.state, class) {
            (_, LineClass::Ng) => {
                self.fail(LoginFailure::Ng);
                None
            }
            (_, LineClass::InUse) => {
                self.fail(LoginFailure::AnotherTerminal);
                None
            }
            (LoginState::WaitPrompt, LineClass::Prompt) => self.password_line(),
            (LoginState::WaitEia, LineClass::Prompt) if password_due => self.password_line(),
            // Re-prompt: the real wrong-password reply is UNKNOWN (gate G5).
            (LoginState::WaitEia, LineClass::Prompt) => {
                self.fail(LoginFailure::PasswordRejected);
                None
            }
            (LoginState::WaitEia, LineClass::ModeStart) => {
                self.command(LoginState::WaitEcsOk, SendKind::EchoOff, b"ECS OF")
            }
            (LoginState::WaitEcsOk, LineClass::Ok) => {
                self.command(LoginState::WaitPrgOk, SendKind::Program, b"PRG")
            }
            (LoginState::WaitPrgOk, LineClass::Ok) => {
                self.state = LoginState::Binary;
                self.due = None;
                None
            }
            _ => None,
        }
    }

    fn password_line(&mut self) -> Option<LoginSend> {
        let password = self.password.clone();
        self.command(LoginState::WaitEia, SendKind::Password, &password)
    }
}
