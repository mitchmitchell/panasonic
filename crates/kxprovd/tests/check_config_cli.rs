//! `kxprovd --check-config`, and how the daemon's own arguments and exit statuses behave.
//! Every run here ends by itself: none of them may start a daemon.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const SENTINEL: &str = "s3ntinel-PW";
const RULE: &str = "invalid password: it must be non-empty printable ASCII (0x20-0x7E)";
const DIFFERS: &str = "password differs from what a version that trimmed it loaded";
const ENDS_BY_ITSELF_WITHIN: Duration = Duration::from_secs(30);

struct Etc {
    dir: tempfile::TempDir,
}

impl Etc {
    fn with_password_file(holds: &str) -> std::io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let etc = Self { dir };
        std::fs::write(etc.password(), holds)?;
        std::fs::set_permissions(etc.password(), std::fs::Permissions::from_mode(0o600))?;
        let admin_uid = nix::unistd::getuid().as_raw();
        let gateway_uid = admin_uid.wrapping_add(1);
        std::fs::write(
            etc.config(),
            format!(
                r#"{{"password_path":"{}","provision_root":"{}","gateway_uid":{gateway_uid},"admin_uid":{admin_uid},"transport":"sim"}}"#,
                etc.password().display(),
                etc.root().display()
            ),
        )?;
        Ok(etc)
    }

    fn password(&self) -> PathBuf {
        self.dir.path().join("password")
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("kxprovd.json")
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("root")
    }
}

fn kxprovd(args: &[&str], config: &Path) -> Result<Output, TestError> {
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    kxprovd_given(&args, config)
}

fn kxprovd_given(args: &[&OsStr], config: &Path) -> Result<Output, TestError> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kxprovd"))
        .args(args)
        .env("KXPROV_DAEMON_CONFIG", config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + ENDS_BY_ITSELF_WITHIN;
    while child.try_wait()?.is_none() {
        if Instant::now() > deadline {
            child.kill()?;
            child.wait()?;
            return Err(format!("kxprovd {args:?} did not end: it started a daemon").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(child.wait_with_output()?)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_config_that_loads_passes_the_check_and_nothing_is_started() -> TestResult {
    for (holds, differs) in [
        ("0000", "no"),
        ("0000\n", "no"),
        ("0000\r\n", "no"),
        (" 0000", "yes"),
        ("0000 \n", "yes"),
        (" 00 00 ", "yes"),
        ("00 00", "no"),
    ] {
        let etc = Etc::with_password_file(holds)?;
        let output = kxprovd(&["--check-config"], &etc.config())?;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{holds:?}: {}",
            stderr(&output)
        );
        assert_eq!(
            stdout(&output),
            format!(
                "config ok: {}\n{DIFFERS}: {differs}\n",
                etc.config().display()
            ),
            "{holds:?}"
        );
        assert_eq!(stderr(&output), "", "{holds:?}");
        assert!(
            !etc.root().exists(),
            "the check makes nothing: no data directory, no socket"
        );
    }
    Ok(())
}

#[test]
fn a_config_that_does_not_load_fails_the_check_with_the_error_and_nothing_else() -> TestResult {
    let etc = Etc::with_password_file(&format!("{SENTINEL}\t"))?;
    let output = kxprovd(&["--check-config"], &etc.config())?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "", "no ok line and no yes or no");
    assert_eq!(
        stderr(&output),
        format!(
            "kxprovd: config check failed: password file {}: {RULE}\n",
            etc.password().display()
        )
    );

    let no_config = etc.dir.path().join("absent.json");
    let output = kxprovd(&["--check-config"], &no_config)?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "");
    assert!(stderr(&output).starts_with("kxprovd: config check failed: "));
    Ok(())
}

#[test]
fn the_check_refuses_a_config_argument_that_names_another_file() -> TestResult {
    let etc = Etc::with_password_file("0000")?;
    let config = etc.config();
    let named = config.to_str().ok_or("the path is not text")?;
    let same = kxprovd(&["--config", named, "--check-config"], &config)?;
    assert_eq!(same.status.code(), Some(0), "{}", stderr(&same));
    assert!(stdout(&same).starts_with(&format!("config ok: {named}\n")));

    let other = kxprovd(
        &["--check-config", "--config", "/another/kxprovd.json"],
        &config,
    )?;
    assert_eq!(other.status.code(), Some(1));
    assert_eq!(stdout(&other), "", "nothing is called ok");
    assert_eq!(
        stderr(&other),
        format!(
            "kxprovd: config check failed: --config names /another/kxprovd.json, and the config \
             file read is {named} (from KXPROV_DAEMON_CONFIG); they have to be the same file\n"
        )
    );
    Ok(())
}

#[test]
fn an_argument_the_daemon_does_not_know_ends_it_and_starts_nothing() -> TestResult {
    let etc = Etc::with_password_file("0000")?;
    for (args, why) in [
        (vec!["--chek-config"], "unknown argument \"--chek-config\""),
        (vec!["--check-config", "now"], "unknown argument \"now\""),
        (vec!["--config"], "--config needs a path"),
        (vec!["--check-config", "--config"], "--config needs a path"),
        (vec!["--config", "--check-config"], "--config needs a path"),
    ] {
        let output = kxprovd(&args, &etc.config())?;
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stdout(&output), "", "{args:?}");
        assert_eq!(
            stderr(&output),
            format!("kxprovd: {why}\nusage: kxprovd [--config <path>] [--check-config]\n"),
            "{args:?}"
        );
        assert!(!etc.root().exists(), "{args:?}: nothing was started");
    }
    Ok(())
}

#[test]
fn an_argument_or_a_config_path_that_is_not_utf8_is_handled_like_any_other() -> TestResult {
    let etc = Etc::with_password_file("0000")?;
    let not_utf8 = OsStr::from_bytes(b"--check-\xFFconfig");
    let output = kxprovd_given(&[not_utf8], &etc.config())?;
    assert_eq!(
        output.status.code(),
        Some(2),
        "an unknown argument, not a panic: {}",
        stderr(&output)
    );
    assert!(stderr(&output).starts_with("kxprovd: unknown argument "));
    assert!(!etc.root().exists(), "nothing was started");

    let mut name = b"kxprovd-".to_vec();
    name.push(0xFF);
    name.extend_from_slice(b".json");
    let named_in_bytes = etc.dir.path().join(OsString::from_vec(name));
    std::fs::copy(etc.config(), &named_in_bytes)?;
    let output = kxprovd(&["--check-config"], &named_in_bytes)?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "the file the variable names is the one read, not the default: {}",
        stderr(&output)
    );
    assert_eq!(
        stdout(&output),
        format!("config ok: {}\n{DIFFERS}: no\n", named_in_bytes.display())
    );
    Ok(())
}

#[test]
fn a_start_with_a_refused_config_ends_with_the_status_the_unit_does_not_restart_on() -> TestResult {
    let etc = Etc::with_password_file(&format!("{SENTINEL}\n\n"))?;
    let output = kxprovd(&[], &etc.config())?;
    assert_eq!(output.status.code(), Some(78), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        format!(
            "kxprovd: password file {}: {RULE}\n",
            etc.password().display()
        )
    );
    assert!(!stderr(&output).contains(SENTINEL));
    assert!(!etc.root().exists(), "nothing was started");

    let unit = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/systemd/kxprovd.service"),
    )?;
    assert!(
        unit.lines()
            .any(|line| line == "RestartPreventExitStatus=78"),
        "the unit file does not restart on that status"
    );

    let named_another = kxprovd(&["--config", "/another/kxprovd.json"], &etc.config())?;
    assert_eq!(named_another.status.code(), Some(78));
    assert!(
        stderr(&named_another).starts_with(&format!(
            "kxprovd: warning: --config names /another/kxprovd.json, and the config file read is \
             {} (from KXPROV_DAEMON_CONFIG); --config is not read\n",
            etc.config().display()
        )),
        "{}",
        stderr(&named_another)
    );
    Ok(())
}
