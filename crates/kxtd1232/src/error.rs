//! Typed errors. Every failure the core can report is a variant here; nothing is a
//! string-only error, and callers (the CLI, later the daemon) match on kinds.

use std::fmt;

/// A frame that cannot be built or parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameError {
    /// No bytes at all.
    Empty,
    /// LEN byte below 2.
    InvalidLen(u8),
    /// LEN + 1 does not equal the buffer length.
    LengthMismatch { expected: usize, got: usize },
    /// Checksum byte does not match the 8-bit sum.
    BadChecksum,
    /// Encoded frame would not fit in one LEN byte.
    TooLong(usize),
    /// Read word count outside 1..=126.
    BadWordCount(u8),
    /// Write payload outside 1..=200 bytes or of odd length.
    BadPayloadLen(usize),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty frame"),
            Self::InvalidLen(b) => write!(f, "invalid LEN byte {b:#04x}"),
            Self::LengthMismatch { expected, got } => {
                write!(f, "length mismatch: LEN says {expected}, got {got}")
            }
            Self::BadChecksum => write!(f, "bad checksum"),
            Self::TooLong(n) => write!(f, "frame too long: {n}"),
            Self::BadWordCount(n) => write!(f, "word count {n} outside 1..=126"),
            Self::BadPayloadLen(n) => write!(f, "write payload length {n} not an even 1..=200"),
        }
    }
}

impl std::error::Error for FrameError {}

/// A request the core refuses to encode.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotAllowed {
    /// The encoder is read-only and a write was requested.
    ReadOnlyEncoder,
    /// Table id is not one of the 75 tables in the spec.
    UnknownTable(u8),
    /// Table is never written by DSHSOMT.
    NeverWritten(u8),
    /// Table >= 0x40 (half-table rule): not writable before G6.
    HalfTable(u8),
    /// Table not on the write allow-list (0x24/0x25 until G6/H8).
    NotEditable(u8),
    /// A field that no plan may write, whatever its table: the system password, which
    /// signs the daemon on, until changing it swaps the sign-on password too.
    FieldNotWritable(crate::FieldKind),
    /// Record index outside the table (for 0x40 and up: >= first-cabinet Recs).
    RecordOutOfRange {
        table: u8,
        record: u16,
        records: u16,
    },
    /// Byte span runs past the end of the table image.
    SpanOutOfRange { table: u8, end: usize, size: usize },
    /// The start and length are not one of the table's own write frames.
    NotATableFrame {
        table: u8,
        record: u16,
        word: u16,
        words: u16,
    },
}

impl fmt::Display for NotAllowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadOnlyEncoder => write!(f, "write command not in the read-only allow-list"),
            Self::UnknownTable(t) => write!(f, "table {t:#04x} is not in the table spec"),
            Self::NeverWritten(t) => write!(f, "table {t:#04x} is never written"),
            Self::HalfTable(t) => {
                write!(
                    f,
                    "table {t:#04x} >= 0x40 is not writable (half-table rule)"
                )
            }
            Self::NotEditable(t) => write!(f, "table {t:#04x} is not on the editable list"),
            Self::FieldNotWritable(kind) => write!(f, "{kind} is not writable"),
            Self::RecordOutOfRange {
                table,
                record,
                records,
            } => write!(
                f,
                "record {record} out of range for table {table:#04x} (0..{records})"
            ),
            Self::SpanOutOfRange { table, end, size } => write!(
                f,
                "span ends at byte {end}, past table {table:#04x} size {size}"
            ),
            Self::NotATableFrame {
                table,
                record,
                word,
                words,
            } => write!(
                f,
                "the write at table {table:#04x}, record {record}, word {word}, {words} words is not a frame of that table"
            ),
        }
    }
}

impl std::error::Error for NotAllowed {}

/// A field value that cannot be encoded or a record that cannot be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldError {
    NotDigits,
    TooManyDigits {
        max: usize,
    },
    NotPrintableAscii,
    TooLong {
        max: usize,
    },
    BadRecordSize {
        expected: usize,
        got: usize,
    },
    BadDigitCount(u8),
    BadDigitNibble(u8),
    MissingFfTerminator,
    /// A secret value that breaks its rule. Says only the rule, never the value.
    SecretRule {
        min: usize,
        max: usize,
    },
    /// A stored secret that does not decode. Says nothing of the stored bytes.
    SecretUnreadable,
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotDigits => write!(f, "caller-ID number must be ASCII digits only"),
            Self::TooManyDigits { max } => write!(f, "at most {max} digits"),
            Self::NotPrintableAscii => write!(f, "name must be printable ASCII"),
            Self::TooLong { max } => write!(f, "at most {max} characters"),
            Self::BadRecordSize { expected, got } => {
                write!(f, "bad record size: expected {expected}, got {got}")
            }
            Self::BadDigitCount(n) => write!(f, "bad digit count {n}"),
            Self::BadDigitNibble(n) => write!(f, "bad digit nibble {n:#x}"),
            Self::MissingFfTerminator => {
                write!(f, "caller-ID name record must be 16 bytes ending in 0xFF")
            }
            Self::SecretRule { min, max } if min == max => write!(f, "must be {max} digits"),
            Self::SecretRule { min: 0, max } => write!(f, "must be at most {max} digits"),
            Self::SecretRule { min, max } => write!(f, "must be {min} to {max} digits"),
            Self::SecretUnreadable => write!(f, "a stored secret value could not be read"),
        }
    }
}

impl std::error::Error for FieldError {}

/// Why the login state machine failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoginFailure {
    /// PBX answered `NG...`.
    Ng,
    /// PBX reports another terminal connected.
    AnotherTerminal,
    /// Password re-prompt (exact wrong-password reply is UNKNOWN, gate G5).
    PasswordRejected,
    /// A text line exceeded the cap without a newline.
    LineTooLong { max: usize },
    /// Password empty, or holding a byte that is not printable ASCII: a control byte
    /// (CR, LF, XON, XOFF, NUL and the rest of 0x00–0x1F), DEL, or a non-ASCII byte.
    InvalidPassword,
    /// A sign-on pattern from configuration is empty or has surrounding whitespace.
    InvalidSignOn { field: &'static str },
    /// More text lines than the cap before reaching binary mode.
    TooManyLines { max: usize },
    /// Login did not reach binary mode within the overall time limit.
    TimedOut { ms: u64 },
    /// No XON after the DTR edge, and the single wake got no answer.
    NoXon,
    /// XON arrived but the password prompt did not.
    NoPrompt,
    /// The password line was sent and nothing came back.
    NoResponseAfterPassword,
    /// `ECS OF` was sent and its `OK` did not arrive.
    NoEchoOffReply,
    /// `PRG` was sent and its `OK` did not arrive.
    NoProgramReply,
}

impl LoginFailure {
    /// The variant name, for logs that must not carry reply text.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Ng => "Ng",
            Self::AnotherTerminal => "AnotherTerminal",
            Self::PasswordRejected => "PasswordRejected",
            Self::LineTooLong { .. } => "LineTooLong",
            Self::InvalidPassword => "InvalidPassword",
            Self::InvalidSignOn { .. } => "InvalidSignOn",
            Self::TooManyLines { .. } => "TooManyLines",
            Self::TimedOut { .. } => "TimedOut",
            Self::NoXon => "NoXon",
            Self::NoPrompt => "NoPrompt",
            Self::NoResponseAfterPassword => "NoResponseAfterPassword",
            Self::NoEchoOffReply => "NoEchoOffReply",
            Self::NoProgramReply => "NoProgramReply",
        }
    }
}

impl fmt::Display for LoginFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ng => write!(f, "PBX answered NG"),
            Self::AnotherTerminal => write!(f, "another terminal connected"),
            Self::PasswordRejected => write!(f, "password rejected"),
            Self::LineTooLong { max } => write!(f, "login line longer than {max} bytes"),
            Self::InvalidPassword => write!(
                f,
                "invalid password: it must be non-empty printable ASCII (0x20-0x7E)"
            ),
            Self::InvalidSignOn { field } => write!(
                f,
                "sign-on field {field} is empty or has surrounding whitespace"
            ),
            Self::TooManyLines { max } => write!(f, "more than {max} login lines"),
            Self::TimedOut { ms } => write!(f, "login not finished within {ms} ms"),
            Self::NoXon => write!(f, "no XON after the DTR edge"),
            Self::NoPrompt => write!(f, "no password prompt after XON"),
            Self::NoResponseAfterPassword => write!(f, "no reply after the password line"),
            Self::NoEchoOffReply => write!(f, "no OK after ECS OF"),
            Self::NoProgramReply => write!(f, "no OK after PRG"),
        }
    }
}

/// Details of a write that was not positively acked. Never resent.
///
/// Its `Debug` prints the payload's length, never its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct UnackedWrite {
    pub table: u8,
    pub record: u16,
    pub word: u16,
    pub payload: Vec<u8>,
    pub reason: UnackedReason,
}

impl fmt::Debug for UnackedWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnackedWrite")
            .field("table", &self.table)
            .field("record", &self.record)
            .field("word", &self.word)
            .field("len", &self.payload.len())
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// Why a write counts as unacked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnackedReason {
    Timeout,
    BusyTimeout,
    /// The reply did not decode (bad checksum / length): may or may not have applied.
    Garbled(FrameError),
    /// A reply for another command arrived (stale or misaligned stream).
    MismatchedReply {
        got: u8,
    },
    /// A NAK; the data is believed unchanged, but it is verified like any unacked write.
    Nak(u8),
    /// A well-formed reply that is not an ack.
    NotAnAck,
    /// Another frame followed the ack within the quiet window: the ack may be stale.
    ExtraFrame,
    /// The link dropped while waiting for the ack.
    LinkDown(String),
}

impl fmt::Display for UnackedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => write!(f, "timeout"),
            Self::BusyTimeout => write!(f, "busy run past the bound"),
            Self::Garbled(e) => write!(f, "garbled ack ({e})"),
            Self::MismatchedReply { got } => write!(f, "reply for command {got:#04x}"),
            Self::Nak(c) => write!(f, "NAK code {c:#04x}"),
            Self::NotAnAck => write!(f, "reply is not an ack"),
            Self::ExtraFrame => write!(f, "extra frame after the ack (possibly stale)"),
            Self::LinkDown(s) => write!(f, "link down ({s})"),
        }
    }
}

/// Top-level error of the protocol core.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Frame(FrameError),
    NotAllowed(NotAllowed),
    Field(FieldError),
    Login(LoginFailure),
    /// The transport reported the link is down.
    LinkDown(String),
    /// The serial session was lost (link drop); log in again before reads, writes, or verify.
    SessionLost,
    /// No reply within the timeout.
    Timeout,
    /// A busy run outlasted the bound: a link failure.
    BusyTimeout,
    /// A reply that does not decode.
    Garbled(FrameError),
    /// A reply whose command byte does not match the request.
    MismatchedReply {
        expected: u8,
        got: u8,
    },
    /// A NAK reply.
    Nak {
        cmd: u8,
        code: u8,
    },
    /// A read past the end of a table, refused by the PBX.
    Refused {
        cmd: u8,
    },
    /// A well-formed reply of the wrong kind or size.
    UnexpectedReply(String),
    /// The pre-send drain failed (line never quiet, or link down); nothing was sent.
    PreSend(Box<Error>),
    /// Another frame arrived within the quiet window after a reply, so the reply may be
    /// stale. The stream was resynced; the data is discarded.
    ExtraFrame,
    /// A write was not positively acked; verify by re-reading, never resend.
    Unacked(UnackedWrite),
    /// A write was attempted while an earlier one still awaits verify or rollback.
    VerifyPending,
    /// `end_binary` refused until verify/rollback reaches a terminal state.
    EndBinaryHeld,
    /// The line never went quiet within the busy bound before a verify re-read.
    LineNotQuiet,
    /// Verify did not match plan or backup, or rollback failed: session is LOCKED.
    Locked,
    /// The plan could not be built.
    Plan(PlanError),
    /// The operation is not valid in the current session state.
    BadState {
        op: Op,
        state: crate::client::SessionState,
    },
    /// `verify_block` or `rollback_block` named a block other than the pending write, or
    /// a different payload or length for it.
    NotPendingBlock,
    /// The PBX did not confirm BYE after end-binary.
    ByeNotConfirmed(String),
}

/// Client operations, for [`Error::BadState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Op {
    Request,
    Write,
    Rollback,
}

/// Why a write plan could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanError {
    BaseSize {
        table: u8,
        expected: usize,
        got: usize,
    },
    WrongTable {
        plan: u8,
        patch: u8,
    },
    PatchOutsideImage,
    BadChunk(usize),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BaseSize {
                table,
                expected,
                got,
            } => {
                write!(
                    f,
                    "base image is {got} bytes, table {table:#04x} is {expected}"
                )
            }
            Self::WrongTable { plan, patch } => {
                write!(f, "patch for table {patch:#04x} in a plan for {plan:#04x}")
            }
            Self::PatchOutsideImage => write!(f, "patch outside table image"),
            Self::BadChunk(n) => write!(f, "chunk of {n} bytes"),
        }
    }
}

impl Error {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Frame(_) => "Frame",
            Self::NotAllowed(_) => "NotAllowed",
            Self::Field(_) => "Field",
            Self::Login(_) => "Login",
            Self::LinkDown(_) => "LinkDown",
            Self::SessionLost => "SessionLost",
            Self::Timeout => "Timeout",
            Self::BusyTimeout => "BusyTimeout",
            Self::Garbled(_) => "Garbled",
            Self::MismatchedReply { .. } => "MismatchedReply",
            Self::Nak { .. } => "Nak",
            Self::Refused { .. } => "Refused",
            Self::UnexpectedReply(_) => "UnexpectedReply",
            Self::PreSend(_) => "PreSend",
            Self::ExtraFrame => "ExtraFrame",
            Self::Unacked(_) => "Unacked",
            Self::VerifyPending => "VerifyPending",
            Self::EndBinaryHeld => "EndBinaryHeld",
            Self::LineNotQuiet => "LineNotQuiet",
            Self::Locked => "Locked",
            Self::Plan(_) => "Plan",
            Self::BadState { .. } => "BadState",
            Self::NotPendingBlock => "NotPendingBlock",
            Self::ByeNotConfirmed(_) => "ByeNotConfirmed",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(e) => write!(f, "frame: {e}"),
            Self::NotAllowed(e) => write!(f, "not allowed: {e}"),
            Self::Field(e) => write!(f, "invalid value: {e}"),
            Self::Login(e) => write!(f, "login failed: {e}"),
            Self::LinkDown(s) => write!(f, "link down: {s}"),
            Self::SessionLost => write!(f, "session lost: login required"),
            Self::Timeout => write!(f, "timeout waiting for reply"),
            Self::BusyTimeout => write!(f, "busy run longer than the bound"),
            Self::Garbled(e) => write!(f, "bad reply: {e}"),
            Self::MismatchedReply { expected, got } => {
                write!(f, "reply for command {got:#04x}, expected {expected:#04x}")
            }
            Self::Nak { cmd, code } => write!(f, "NAK {code:#04x} for command {cmd:#04x}"),
            Self::Refused { cmd } => write!(f, "refused by PBX (command {cmd:#04x})"),
            Self::UnexpectedReply(s) => write!(f, "unexpected reply: {s}"),
            Self::PreSend(e) => write!(f, "not sent: line not ready ({e})"),
            Self::ExtraFrame => write!(f, "extra frame after reply (possibly stale); discarded"),
            Self::Unacked(u) => write!(
                f,
                "write to table {:#04x} record {} not acked: {}",
                u.table, u.record, u.reason
            ),
            Self::VerifyPending => write!(f, "an earlier write still awaits verify"),
            Self::EndBinaryHeld => write!(f, "end_binary held until verify/rollback finishes"),
            Self::LineNotQuiet => write!(f, "line did not go quiet before verify re-read"),
            Self::Locked => write!(f, "session LOCKED: verify or rollback failed"),
            Self::Plan(e) => write!(f, "plan: {e}"),
            Self::BadState { op, state } => write!(f, "{op:?} not allowed in state {state:?}"),
            Self::NotPendingBlock => write!(f, "not the block pending verify or rollback"),
            Self::ByeNotConfirmed(s) => write!(f, "BYE not confirmed: {s}"),
        }
    }
}

impl std::error::Error for PlanError {}

/// A change list that cannot be used. Carries positions only, never table contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeError {
    /// The list holds no change.
    Empty,
    /// Change `at` names a table that is not in the table spec.
    UnknownTable { at: usize, table: u8 },
    /// Change `at`: `before` and `after` differ in length.
    LengthMismatch {
        at: usize,
        before: usize,
        after: usize,
    },
    /// Change `at` covers no bytes.
    EmptySpan { at: usize },
    /// Change `at` runs past the end of the table's wire image.
    SpanOutsideTable { at: usize, table: u8, size: usize },
    /// Change `at`: `before` equals `after`.
    NoChange { at: usize },
    /// Changes `first` and `second` (positions in the list as given, `first < second`)
    /// cover the same byte of `table`.
    Overlap {
        table: u8,
        first: usize,
        second: usize,
    },
    /// The image passed to `patches` is not the table's wire size.
    BaseSize {
        table: u8,
        expected: usize,
        got: usize,
    },
    /// The table no longer holds the `before` bytes of the change at `offset`.
    Stale { table: u8, offset: usize },
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "change list is empty"),
            Self::UnknownTable { at, table } => {
                write!(
                    f,
                    "change {at}: table {table:#04x} is not in the table spec"
                )
            }
            Self::LengthMismatch { at, before, after } => write!(
                f,
                "change {at}: before is {before} bytes but after is {after}"
            ),
            Self::EmptySpan { at } => write!(f, "change {at}: covers no bytes"),
            Self::SpanOutsideTable { at, table, size } => write!(
                f,
                "change {at}: runs past the end of table {table:#04x} ({size} bytes)"
            ),
            Self::NoChange { at } => write!(f, "change {at}: before equals after"),
            Self::Overlap {
                table,
                first,
                second,
            } => write!(
                f,
                "changes {first} and {second} overlap in table {table:#04x}"
            ),
            Self::BaseSize {
                table,
                expected,
                got,
            } => write!(
                f,
                "table {table:#04x} image is {got} bytes, expected {expected}"
            ),
            Self::Stale { table, offset } => write!(
                f,
                "table {table:#04x} changed since the edit was made (offset {offset:#06x})"
            ),
        }
    }
}

impl std::error::Error for ChangeError {}

impl std::error::Error for LoginFailure {}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(e) | Self::Garbled(e) => Some(e),
            Self::NotAllowed(e) => Some(e),
            Self::Field(e) => Some(e),
            Self::Login(e) => Some(e),
            Self::Plan(e) => Some(e),
            Self::PreSend(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

impl From<FrameError> for Error {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}
impl From<NotAllowed> for Error {
    fn from(e: NotAllowed) -> Self {
        Self::NotAllowed(e)
    }
}
impl From<FieldError> for Error {
    fn from(e: FieldError) -> Self {
        Self::Field(e)
    }
}

#[cfg(test)]
mod login_failure_tests {
    use super::LoginFailure;

    /// One of every login failure. Nothing makes the compiler ask for a new variant
    /// here, so a new variant has to be added by hand for the test below to see it.
    fn every() -> [LoginFailure; 13] {
        [
            LoginFailure::Ng,
            LoginFailure::AnotherTerminal,
            LoginFailure::PasswordRejected,
            LoginFailure::LineTooLong { max: 1 },
            LoginFailure::InvalidPassword,
            LoginFailure::InvalidSignOn { field: "prompt" },
            LoginFailure::TooManyLines { max: 1 },
            LoginFailure::TimedOut { ms: 1 },
            LoginFailure::NoXon,
            LoginFailure::NoPrompt,
            LoginFailure::NoResponseAfterPassword,
            LoginFailure::NoEchoOffReply,
            LoginFailure::NoProgramReply,
        ]
    }

    /// The variant's own name, taken from its `Debug` form: the text before any fields.
    fn variant_name(failure: &LoginFailure) -> String {
        let debug = format!("{failure:?}");
        debug
            .split([' ', '{', '('])
            .next()
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn each_login_failure_is_logged_under_its_own_name() {
        let mut names = Vec::new();
        for failure in every() {
            assert_eq!(
                failure.kind(),
                variant_name(&failure),
                "{failure:?} is logged under another variant's name"
            );
            names.push(failure.kind());
        }
        let listed = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), listed, "two failures share a name: {names:?}");
    }
}
