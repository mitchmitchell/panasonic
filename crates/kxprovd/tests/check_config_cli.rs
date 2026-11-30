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
const VARIABLE: &str = "KXPROV_DAEMON_CONFIG";
const DEFAULT_CONFIG: &str = "/etc/kx-provision/kxprovd.json";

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
    kxprovd_given(&args, Some(config))
}

/// Runs the daemon's binary with the config variable set to `variable`, or not set.
fn kxprovd_given(args: &[&OsStr], variable: Option<&Path>) -> Result<Output, TestError> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kxprovd"));
    command.args(args).env_remove(VARIABLE);
    if let Some(config) = variable {
        command.env(VARIABLE, config);
    }
    let mut child = command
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
                "config ok: {} (from {VARIABLE})\n{DIFFERS}: {differs}\n",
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
    let a_directory = etc.dir.path().join("a-directory.json");
    std::fs::create_dir(&a_directory)?;
    let too_long = etc.dir.path().join("long.json");
    std::fs::write(&too_long, vec![b' '; 64 * 1024 + 1])?;
    let a_link_to_nothing = etc.dir.path().join("link.json");
    std::os::unix::fs::symlink(&no_config, &a_link_to_nothing)?;
    for (config, why) in [
        (&no_config, "it cannot be read: "),
        (&a_directory, "it is not a regular file\n"),
        (&too_long, "it is longer than 65536 bytes\n"),
        (
            &a_link_to_nothing,
            "it cannot be read: it is a link, and what it links to is not there\n",
        ),
    ] {
        let output = kxprovd(&["--check-config"], config)?;
        assert_eq!(output.status.code(), Some(1), "{why}");
        assert_eq!(stdout(&output), "", "{why}");
        assert!(
            stderr(&output).starts_with(&format!(
                "kxprovd: config check failed: config file {}: {why}",
                config.display()
            )),
            "the config file that could not be read is named: {}",
            stderr(&output)
        );
    }
    Ok(())
}

#[test]
fn the_config_file_is_the_one_the_argument_names_then_the_variable_then_the_default() -> TestResult
{
    let good = Etc::with_password_file("0000")?;
    let bad = Etc::with_password_file(&format!("{SENTINEL}\t"))?;
    let (good_config, bad_config) = (good.config(), bad.config());
    let argument = |config: &Path| -> Vec<OsString> {
        vec!["--check-config".into(), "--config".into(), config.into()]
    };
    let run = |args: &[OsString], variable: Option<&Path>| {
        let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        kxprovd_given(&args, variable)
    };
    let ok_from = |config: &Path, from: &str| {
        format!(
            "config ok: {} (from {from})\n{DIFFERS}: no\n",
            config.display()
        )
    };

    let by_the_argument = run(&argument(&good_config), None)?;
    assert_eq!(
        by_the_argument.status.code(),
        Some(0),
        "{}",
        stderr(&by_the_argument)
    );
    assert_eq!(stdout(&by_the_argument), ok_from(&good_config, "--config"));
    assert_eq!(stderr(&by_the_argument), "");

    let by_the_variable = run(&["--check-config".into()], Some(&good_config))?;
    assert_eq!(stdout(&by_the_variable), ok_from(&good_config, VARIABLE));
    assert_eq!(stderr(&by_the_variable), "");

    let both_the_same = run(&argument(&good_config), Some(&good_config))?;
    assert_eq!(stdout(&both_the_same), ok_from(&good_config, "--config"));
    assert_eq!(stderr(&both_the_same), "", "no warning when the two agree");

    let warning = |read: &Path, passed_over: &Path| {
        format!(
            "kxprovd: warning: --config names {} and {VARIABLE} names {}; reading {}\n",
            read.display(),
            passed_over.display(),
            read.display()
        )
    };
    let the_argument_wins = run(&argument(&good_config), Some(&bad_config))?;
    assert_eq!(the_argument_wins.status.code(), Some(0));
    assert_eq!(
        stdout(&the_argument_wins),
        ok_from(&good_config, "--config")
    );
    assert_eq!(
        stderr(&the_argument_wins),
        warning(&good_config, &bad_config),
        "one warning that names both and says which was read"
    );

    let and_wins_when_it_is_the_bad_one = run(&argument(&bad_config), Some(&good_config))?;
    assert_eq!(and_wins_when_it_is_the_bad_one.status.code(), Some(1));
    assert_eq!(stdout(&and_wins_when_it_is_the_bad_one), "");
    assert_eq!(
        stderr(&and_wins_when_it_is_the_bad_one),
        format!(
            "{}kxprovd: config check failed: password file {}: {RULE}\n",
            warning(&bad_config, &good_config),
            bad.password().display()
        )
    );

    let by_default = run(&["--check-config".into()], None)?;
    let failed = "kxprovd: config check failed: ";
    let the_default_was_read = match by_default.status.code() {
        Some(0) => stdout(&by_default)
            .starts_with(&format!("config ok: {DEFAULT_CONFIG} (from the default)\n")),
        _ => match stderr(&by_default)
            .strip_prefix(failed)
            .and_then(|why| why.strip_prefix("config file "))
        {
            Some(about_the_config_file) => about_the_config_file.starts_with(DEFAULT_CONFIG),
            None => stderr(&by_default).starts_with(failed),
        },
    };
    assert!(
        the_default_was_read,
        "with neither, the default path is the one read, whatever this host has there: {by_default:?}"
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
        (
            vec!["--config", "--", "--check-config"],
            "--config needs a path",
        ),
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
    let output = kxprovd_given(&[not_utf8], Some(&etc.config()))?;
    assert_eq!(
        output.status.code(),
        Some(2),
        "an unknown argument, not a panic: {}",
        stderr(&output)
    );
    assert!(stderr(&output).starts_with("kxprovd: unknown argument "));
    assert!(!etc.root().exists(), "nothing was started");

    let an_option_in_bytes = OsStr::from_bytes(b"--\xFF");
    let output = kxprovd_given(
        &[
            OsStr::new("--check-config"),
            OsStr::new("--config"),
            an_option_in_bytes,
        ],
        Some(&etc.config()),
    )?;
    assert_eq!(
        output.status.code(),
        Some(2),
        "an option is an option whatever its bytes: {}",
        stderr(&output)
    );
    assert!(stderr(&output).starts_with("kxprovd: --config needs a path\n"));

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
        format!(
            "config ok: {} (from {VARIABLE})\n{DIFFERS}: no\n",
            named_in_bytes.display()
        )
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
            .any(|line| line == "RestartPreventExitStatus=2 78"),
        "the unit file does not restart on that status, or on a usage error"
    );

    let config = etc.config();
    let named = config.to_str().ok_or("the path is not text")?;
    let other = Path::new("/another/kxprovd.json");
    let both_named = kxprovd(&["--config", named], other)?;
    assert_eq!(
        both_named.status.code(),
        Some(78),
        "a start reads the file --config names, as the check does"
    );
    assert_eq!(
        stderr(&both_named),
        format!(
            "kxprovd: warning: --config names {named} and {VARIABLE} names {}; reading {named}\n\
             kxprovd: password file {}: {RULE}\n",
            other.display(),
            etc.password().display()
        )
    );
    Ok(())
}
