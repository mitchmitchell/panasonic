#![cfg(target_os = "linux")]

use kxprovd::config::Config;
use kxprovd::signon_transcript::{CAPTURE_AFTER_PASSWORD, FILE_MODE, FILE_PREFIX};
use kxtd1232::error::LoginFailure;
use kxtd1232::frame::Access;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const SENTINEL_PASSWORD: &str = "~X^7|u%E@4&f";
const BANNER: &str = "<FIXTURE_BANNER 7|u>";
const SENTINEL_REASON: &str = "no two neighbouring bytes of the sentinel occur in ordinary \
    log or error text, so any pair found there came from the line; the banner holds one \
    such pair, so filtering the banner would show as a withheld run";
const PROMPT: &str = "<FIXTURE_PROMPT>";
const MODE_START: &str = "<FIXTURE_MODE_START>";
const IN_USE: &str = "<FIXTURE_IN_USE>";
const LATE_LINE: &str = "<FIXTURE_LATE>";
const LATE_AFTER: Duration = Duration::from_millis(600);
const BLANK_LINE_AFTER_PROMPT: Duration = Duration::from_millis(8);
const END_BINARY: [u8; 3] = [0x02, 0x0B, 0x0D];
const END_BINARY_ACK: [u8; 4] = [0x03, 0x0B, 0x00, 0x0E];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterPassword {
    ModeStart,
    EchoThenSilence,
    RePromptThenLateLine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Greeting,
    Password,
    Text,
    Binary,
    Silent,
}

struct Unit {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<std::io::Result<Vec<u8>>>,
}

impl Unit {
    fn heard(self) -> Result<Vec<u8>, TestError> {
        self.stop.store(true, Ordering::SeqCst);
        match self.thread.join() {
            Ok(heard) => Ok(heard?),
            Err(_) => Err("the unit thread panicked".into()),
        }
    }
}

fn answer(
    master: &mut std::fs::File,
    stage: Stage,
    line: &[u8],
    after_password: AfterPassword,
) -> std::io::Result<Stage> {
    let text = line.strip_suffix(b"\r\n").unwrap_or(line);
    match (stage, text) {
        (Stage::Greeting, _) => {
            master.write_all(format!("{BANNER}\r\n{PROMPT}\r\n").as_bytes())?;
            if after_password == AfterPassword::EchoThenSilence {
                std::thread::sleep(BLANK_LINE_AFTER_PROMPT);
                master.write_all(b"\r\n")?;
            }
            Ok(Stage::Password)
        }
        (Stage::Password, _) => match after_password {
            AfterPassword::ModeStart => {
                master.write_all(format!("{MODE_START}\r\n").as_bytes())?;
                Ok(Stage::Text)
            }
            AfterPassword::EchoThenSilence => {
                master.write_all(&[b"\r\n".as_slice(), line].concat())?;
                Ok(Stage::Silent)
            }
            AfterPassword::RePromptThenLateLine => {
                master.write_all(format!("\x11{PROMPT}\r\n").as_bytes())?;
                Ok(Stage::Silent)
            }
        },
        (Stage::Text, b"ECS OF") => {
            master.write_all(b"ECS OF\r\nOK\r\n")?;
            Ok(Stage::Text)
        }
        (Stage::Text, b"PRG") => {
            master.write_all(b"OK\r\n")?;
            Ok(Stage::Binary)
        }
        (Stage::Text, b"BYE") => {
            master.write_all(format!("OK\r\n{BANNER}\r\n{PROMPT}\r\n").as_bytes())?;
            Ok(Stage::Text)
        }
        (stage, _) => Ok(stage),
    }
}

fn play_unit(master: std::fs::File, after_password: AfterPassword) -> Unit {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        let mut master = master;
        nix::fcntl::fcntl(
            master.as_raw_fd(),
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )?;
        let mut heard = Vec::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut stage = Stage::Greeting;
        let mut late_line_at: Option<Instant> = None;
        let mut chunk = [0u8; 256];
        while !stopped.load(Ordering::SeqCst) {
            if late_line_at.is_some_and(|at| Instant::now() >= at) {
                late_line_at = None;
                master.write_all(format!("{LATE_LINE}\r\n").as_bytes())?;
            }
            match master.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    heard.extend_from_slice(&chunk[..n]);
                    pending.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(e) => return Err(e),
            }
            loop {
                if stage == Stage::Binary {
                    if !pending.starts_with(&END_BINARY) {
                        break;
                    }
                    pending.drain(..END_BINARY.len());
                    master.write_all(&END_BINARY_ACK)?;
                    stage = Stage::Text;
                    continue;
                }
                let Some(lf) = pending.iter().position(|&b| b == b'\n') else {
                    break;
                };
                let line: Vec<u8> = pending.drain(..=lf).collect();
                let was = stage;
                stage = answer(&mut master, stage, &line, after_password)?;
                if after_password == AfterPassword::RePromptThenLateLine
                    && was == Stage::Password
                    && stage == Stage::Silent
                {
                    late_line_at = Instant::now().checked_add(LATE_AFTER);
                }
            }
        }
        Ok(heard)
    });
    Unit { stop, thread }
}

fn write_private(path: &Path, body: &str) -> std::io::Result<()> {
    std::fs::write(path, body)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

struct Bench {
    _dir: tempfile::TempDir,
    _slave: std::os::fd::OwnedFd,
    cfg: Config,
    master: Option<std::fs::File>,
}

fn bench(transcript: bool) -> Result<Bench, TestError> {
    let dir = tempfile::tempdir()?;
    let password = dir.path().join("password");
    write_private(&password, SENTINEL_PASSWORD)?;
    let signon = dir.path().join("signon.json");
    write_private(
        &signon,
        &format!(
            r#"{{"banner":"{BANNER}","password_prompt":"{PROMPT}","mode_start":"{MODE_START}","in_use":"{IN_USE}"}}"#
        ),
    )?;
    let uid = nix::unistd::getuid().as_raw();
    let etc = dir.path().join("kxprovd.json");
    std::fs::write(
        &etc,
        format!(
            r#"{{"password_path":"{}","provision_root":"{}","gateway_uid":{},"admin_uid":{uid},"transport":"serial","serial_device":"/nonexistent/test-only","signon_path":"{}","signon_transcript":{transcript}}}"#,
            password.display(),
            dir.path().join("root").display(),
            uid.wrapping_add(1),
            signon.display(),
        ),
    )?;
    let mut cfg = Config::load_from_etc(etc)?;
    let pty = nix::pty::openpty(None, None)?;
    cfg.serial_device = nix::unistd::ttyname(&pty.slave)?;
    cfg.timing.wake_interval_ms = 100;
    cfg.timing.mode_start_timeout_ms = 400;
    std::fs::create_dir_all(&cfg.data_dir)?;
    Ok(Bench {
        _dir: dir,
        _slave: pty.slave,
        cfg,
        master: Some(std::fs::File::from(pty.master)),
    })
}

fn transcripts(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let named = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(FILE_PREFIX));
        if named {
            found.push(path);
        }
    }
    Ok(found)
}

fn only_transcript(dir: &Path) -> Result<String, TestError> {
    match transcripts(dir)?.as_slice() {
        [one] => Ok(std::fs::read_to_string(one)?),
        other => Err(format!("expected one transcript, found {}", other.len()).into()),
    }
}

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.lock() {
            Ok(mut held) => held.extend_from_slice(buf),
            Err(poisoned) => poisoned.into_inner().extend_from_slice(buf),
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn text(&self) -> String {
        let held = match self.0.lock() {
            Ok(held) => held.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        String::from_utf8_lossy(&held).into_owned()
    }

    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn assert_no_password(what: &str, text: &str) {
    let lowered = text.to_lowercase();
    assert!(
        !lowered.contains(&SENTINEL_PASSWORD.to_lowercase()),
        "{what} holds the password"
    );
    assert!(
        !lowered.contains(&hex(SENTINEL_PASSWORD.as_bytes())),
        "{what} holds the password in hex"
    );
}

fn assert_no_piece_of_the_password(what: &str, text: &str) {
    let lowered = text.to_lowercase().into_bytes();
    let password = SENTINEL_PASSWORD.to_lowercase().into_bytes();
    for piece in password.windows(2) {
        assert!(
            !lowered.windows(2).any(|w| w == piece),
            "{what} holds two neighbouring bytes of the password: {SENTINEL_REASON}"
        );
    }
}

static ONE_SIGN_ON_AT_A_TIME: Mutex<()> = Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    ONE_SIGN_ON_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn t_us(transcript: &str, needle: &str) -> Result<u128, TestError> {
    let line = transcript
        .lines()
        .find(|l| l.contains(needle))
        .ok_or_else(|| format!("transcript lacks {needle:?}"))?;
    let stamp = line
        .strip_prefix("t_us=")
        .and_then(|rest| rest.split(' ').next())
        .ok_or("line has no timestamp")?;
    Ok(stamp.parse()?)
}

fn unhex(digits: &str) -> Result<Vec<u8>, TestError> {
    let mut bytes = Vec::new();
    for pair in digits.as_bytes().chunks(2) {
        bytes.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    Ok(bytes)
}

#[derive(Default)]
struct Received {
    before_password: Vec<u8>,
    in_hex_after_password: Vec<u8>,
    through_the_filter: Vec<u8>,
    greeting_lines_again: Vec<usize>,
    withheld: usize,
}

fn received(transcript: &str) -> Result<Received, TestError> {
    let mut got = Received::default();
    let mut password_sent = false;
    for line in transcript.lines() {
        let field = |name: &str| line.split(' ').find_map(|part| part.strip_prefix(name));
        if line.contains("tx kind=password") {
            password_sent = true;
        }
        if let Some(digits) = field("hex=") {
            if password_sent {
                got.in_hex_after_password.extend(unhex(digits)?);
            } else {
                got.before_password.extend(unhex(digits)?);
            }
        }
        if let Some(number) = field("same_as=greeting:") {
            got.greeting_lines_again.push(number.parse()?);
        }
        for segment in field("data=").into_iter().flat_map(|d| d.split(',')) {
            if let Some(digits) = segment.strip_prefix("hex:") {
                got.through_the_filter.extend(unhex(digits)?);
            } else if let Some(count) = segment.strip_prefix("withheld:") {
                got.withheld += count.parse::<usize>()?;
            }
        }
    }
    Ok(got)
}

fn assert_the_filter_passed_no_part_of_the_password(got: &Received) {
    let password = SENTINEL_PASSWORD.to_ascii_lowercase();
    let lowered = got.through_the_filter.to_ascii_lowercase();
    for part in password.as_bytes().windows(2) {
        assert!(
            !lowered.windows(2).any(|w| w == part),
            "the filter passed two neighbouring bytes of the password"
        );
    }
}

fn assert_reads_after_the_password_are_lengths_until_accepted(transcript: &str) {
    let mut guarded = false;
    for line in transcript.lines() {
        let record = line.split_once(' ').map_or(line, |(_stamp, record)| record);
        if record.starts_with("tx kind=password") {
            guarded = true;
        } else if record.starts_with("step from=WaitEia to=WaitEcsOk") {
            guarded = false;
        } else if let Some(length) = record.strip_prefix("rx len=").filter(|_| guarded) {
            assert!(
                length.bytes().all(|b| b.is_ascii_digit()),
                "a read after the password says more than its length: {record}"
            );
        }
    }
    assert!(!transcript.contains("undecided"));
}

fn in_order(transcript: &str, expected: &[&str]) -> TestResult {
    let mut from = 0;
    for needle in expected {
        let at = transcript[from..]
            .find(needle)
            .ok_or_else(|| format!("transcript lacks {needle:?} in order"))?;
        from += at;
    }
    Ok(())
}

fn password_line() -> Vec<u8> {
    format!("{SENTINEL_PASSWORD}\r\n").into_bytes()
}

#[test]
fn a_failed_recorded_sign_on_never_writes_an_echoed_password_anywhere() -> TestResult {
    let _alone = alone();
    let mut bench = bench(true)?;
    let unit = play_unit(
        bench.master.take().ok_or("no master")?,
        AfterPassword::EchoThenSilence,
    );
    let logs = Logs::default();
    let guard = logs.capture();
    let port = kxprovd::transport::device_arbiter(&bench.cfg);
    let transport = kxprovd::transport::open(&bench.cfg, &port, "job-signon")?;
    let mut client = kxprovd::transport::client(&bench.cfg, transport, Access::ReadOnly);
    let outcome = kxprovd::transport::login(&mut client, &bench.cfg.password);
    drop(client);
    drop(guard);
    let heard = unit.heard()?;

    let error = match outcome {
        Err(e) => e,
        Ok(()) => return Err("the sign-on should have failed".into()),
    };
    assert!(matches!(
        error,
        kxtd1232::Error::Login(LoginFailure::NoResponseAfterPassword)
    ));
    let mut expected = b"\r\n".to_vec();
    expected.extend(password_line());
    assert_eq!(heard, expected, "nothing but a DTR drop after the failure");

    let transcript = only_transcript(&bench.cfg.data_dir)?;
    let log_text = logs.text();
    assert_no_password("the transcript", &transcript);
    assert_no_password("the log", &log_text);
    assert_no_password("the error", &format!("{error} {error:?}"));
    assert_no_piece_of_the_password("the log", &log_text);
    assert_no_piece_of_the_password("the error", &format!("{error} {error:?}"));

    for expected in [
        "dtr_cycle cycled=true",
        "tx kind=wake len=2 term=crlf",
        &format!("tx kind=password len={} term=crlf", password_line().len()),
        " data=",
        "lines dsr=",
    ] {
        assert!(
            transcript.contains(expected),
            "transcript lacks {expected:?}"
        );
    }
    in_order(
        &transcript,
        &[
            "step from=WaitEia to=Failed by=silence failure=NoResponseAfterPassword",
            "capture after_password=true",
            "release start session=signed_out",
            "dtr low speed=b0",
            "release end ok=true",
        ],
    )?;
    let listened = t_us(&transcript, "release start")? - t_us(&transcript, "tx kind=password")?;
    assert!(listened >= CAPTURE_AFTER_PASSWORD.as_micros(), "{listened}");
    let got = received(&transcript)?;
    assert_eq!(got.withheld, SENTINEL_PASSWORD.len());
    assert_eq!(got.through_the_filter, b"\r\n\r\n");
    assert!(got.in_hex_after_password.is_empty());
    assert!(got.greeting_lines_again.is_empty());
    assert_eq!(
        got.before_password,
        format!("{BANNER}\r\n{PROMPT}\r\n\r\n").as_bytes()
    );
    assert_the_filter_passed_no_part_of_the_password(&got);
    assert_reads_after_the_password_are_lengths_until_accepted(&transcript);
    assert!(!transcript.contains("tx kind=unannounced"));

    assert!(log_text.contains("login failed"), "{log_text}");
    assert!(log_text.contains("login_failure=\"NoResponseAfterPassword\""));
    assert!(log_text.contains("signon_transcript=true"));
    Ok(())
}

#[test]
fn a_recorded_sign_on_names_each_send_and_ends_hex_in_binary_mode() -> TestResult {
    let _alone = alone();
    let mut bench = bench(true)?;
    let unit = play_unit(
        bench.master.take().ok_or("no master")?,
        AfterPassword::ModeStart,
    );
    let port = kxprovd::transport::device_arbiter(&bench.cfg);
    let transport = kxprovd::transport::open(&bench.cfg, &port, "job-signon")?;
    let mut client = kxprovd::transport::client(&bench.cfg, transport, Access::ReadOnly);
    kxprovd::transport::login(&mut client, &bench.cfg.password)?;
    drop(client);
    let heard = unit.heard()?;

    let mut expected = b"\r\n".to_vec();
    expected.extend(password_line());
    expected.extend_from_slice(b"ECS OF\r\nPRG\r\n");
    expected.extend_from_slice(&END_BINARY);
    expected.extend_from_slice(b"BYE\r\n");
    assert_eq!(heard, expected);

    let transcript = only_transcript(&bench.cfg.data_dir)?;
    assert_no_password("the transcript", &transcript);
    let mode_start = format!("{MODE_START}\r\n");
    let mode_start_in_hex = format!(
        "rx_line len={} hex={}",
        mode_start.len(),
        hex(mode_start.as_bytes())
    );
    let order = [
        "tx kind=wake len=2 term=crlf",
        "tx kind=password len=",
        &mode_start_in_hex,
        "tx kind=ecs_of len=8 term=crlf",
        "tx kind=prg len=5 term=crlf",
        "step from=WaitPrgOk to=Binary by=ok_line",
        "release start session=binary",
        "tx kind=unannounced len=3 term=cr",
        "redacted=binary_session",
        "tx kind=unannounced len=5 term=crlf",
        &format!(" hex={}", hex(b"OK\r\n")),
        "dtr low speed=b0",
        "dtr high speed=9600",
        "release end ok=true",
    ];
    in_order(&transcript, &order)?;
    assert!(!transcript.contains("capture after_password"));
    assert!(!transcript.contains(&hex(&END_BINARY_ACK)));
    let got = received(&transcript)?;
    assert_eq!(got.withheld, 0, "{SENTINEL_REASON}");
    assert!(got.through_the_filter.is_empty());
    assert!(got.greeting_lines_again.is_empty());
    assert_eq!(
        got.in_hex_after_password,
        format!("{MODE_START}\r\nECS OF\r\nOK\r\nOK\r\nOK\r\n{BANNER}\r\n{PROMPT}\r\n").as_bytes()
    );
    assert_reads_after_the_password_are_lengths_until_accepted(&transcript);
    Ok(())
}

#[test]
fn a_reply_that_ends_the_sign_on_is_followed_by_listening_until_15_s_after_the_password(
) -> TestResult {
    let _alone = alone();
    let mut bench = bench(true)?;
    let unit = play_unit(
        bench.master.take().ok_or("no master")?,
        AfterPassword::RePromptThenLateLine,
    );
    let port = kxprovd::transport::device_arbiter(&bench.cfg);
    let transport = kxprovd::transport::open(&bench.cfg, &port, "job-signon")?;
    let mut client = kxprovd::transport::client(&bench.cfg, transport, Access::ReadOnly);
    let outcome = kxprovd::transport::login(&mut client, &bench.cfg.password);
    drop(client);
    let heard = unit.heard()?;

    assert!(matches!(
        outcome,
        Err(kxtd1232::Error::Login(LoginFailure::PasswordRejected))
    ));
    let mut expected = b"\r\n".to_vec();
    expected.extend(password_line());
    assert_eq!(heard, expected, "nothing is sent while listening");

    let transcript = only_transcript(&bench.cfg.data_dir)?;
    assert_no_password("the transcript", &transcript);
    let late_line = format!("hex:{}", hex(format!("{LATE_LINE}\r\n").as_bytes()));
    in_order(
        &transcript,
        &[
            "tx kind=password len=",
            "step from=WaitEia to=Failed by=prompt_line failure=PasswordRejected",
            "capture after_password=true",
            &late_line,
            "release start session=signed_out",
            "dtr low speed=b0",
        ],
    )?;
    let got = received(&transcript)?;
    assert_eq!(got.withheld, 0);
    assert_eq!(got.greeting_lines_again, [2], "the prompt, sent again");
    assert!(
        transcript.contains("same_as=greeting:2 flow=hex:11"),
        "the prompt came back behind an XON and is still known"
    );
    assert_eq!(
        got.through_the_filter,
        format!("{LATE_LINE}\r\n").as_bytes()
    );
    assert!(got.in_hex_after_password.is_empty());
    assert_reads_after_the_password_are_lengths_until_accepted(&transcript);
    let listened = t_us(&transcript, "release start")? - t_us(&transcript, "tx kind=password")?;
    assert!(listened >= CAPTURE_AFTER_PASSWORD.as_micros(), "{listened}");
    Ok(())
}

#[test]
fn the_first_serial_session_takes_the_only_transcript() -> TestResult {
    let _alone = alone();
    let bench = bench(true)?;
    let port = kxprovd::transport::device_arbiter(&bench.cfg);
    assert!(transcripts(&bench.cfg.data_dir)?.is_empty());
    drop(kxprovd::transport::open(&bench.cfg, &port, "job-1")?);
    drop(kxprovd::transport::open(&bench.cfg, &port, "job-2")?);
    let found = transcripts(&bench.cfg.data_dir)?;
    assert_eq!(found.len(), 1);
    let mode = std::fs::metadata(&found[0])?.permissions().mode();
    assert_eq!(mode & 0o777, FILE_MODE);
    assert_eq!(found[0].parent(), Some(bench.cfg.data_dir.as_path()));
    assert!(!bench.cfg.signon_transcript.is_armed());
    Ok(())
}

#[test]
fn no_transcript_is_written_when_the_flag_is_off() -> TestResult {
    let _alone = alone();
    let bench = bench(false)?;
    let port = kxprovd::transport::device_arbiter(&bench.cfg);
    drop(kxprovd::transport::open(&bench.cfg, &port, "job-1")?);
    assert!(transcripts(&bench.cfg.data_dir)?.is_empty());
    Ok(())
}
