use kxprovd::config::{Config, ConfigError, ETC_CONFIG};
use kxprovd::Daemon;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

/// The variable that names the config file. Without it the daemon reads [`ETC_CONFIG`].
const CONFIG_VARIABLE: &str = "KXPROV_DAEMON_CONFIG";

const USAGE: &str = "usage: kxprovd [--config <path>] [--check-config]";

/// An argument the daemon does not know, or `--config` without its path.
const EXIT_USAGE: u8 = 2;

/// A config the daemon will not start with (`EX_CONFIG`). The unit file does not restart
/// the daemon on this status: starting again cannot change what the files hold.
const EXIT_CONFIG: u8 = 78;

/// `--check-config` found a config the daemon would not start with, or a start failed
/// for a reason other than its config.
const EXIT_FAILED: u8 = 1;

struct Args {
    /// The path given with `--config`. The daemon does not read its config from it: see
    /// [`config_path`].
    named_config: Option<PathBuf>,
    check_only: bool,
}

/// Whether an argument is an option and not a path: `--config --check-config` is
/// `--config` without its path, not a config file called `--check-config`.
fn is_an_option(arg: &OsString) -> bool {
    arg.to_str().is_some_and(|text| text.starts_with("--"))
}

/// Reads the arguments. They are not required to be UTF-8: a path need not be, and an
/// argument that is not is an unknown argument like any other.
fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Args, String> {
    let mut parsed = Args {
        named_config: None,
        check_only: false,
    };
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--check-config") => parsed.check_only = true,
            Some("--config") => {
                let path = args
                    .next()
                    .filter(|path| !is_an_option(path))
                    .ok_or("--config needs a path")?;
                parsed.named_config = Some(PathBuf::from(path));
            }
            _ => return Err(format!("unknown argument {:?}", arg.to_string_lossy())),
        }
    }
    Ok(parsed)
}

/// The config file the daemon reads, and where that came from: the path in
/// [`CONFIG_VARIABLE`] if it is set, [`ETC_CONFIG`] if not. `--config` does not change
/// it. The variable is taken as it is, UTF-8 or not: a value that is set is never
/// passed over for the default.
fn config_path() -> (PathBuf, &'static str) {
    match std::env::var_os(CONFIG_VARIABLE) {
        Some(path) => (PathBuf::from(path), CONFIG_VARIABLE),
        None => (PathBuf::from(ETC_CONFIG), "the default"),
    }
}

/// What to say when `--config` names a file other than the one the daemon reads.
fn other_file_named(args: &Args) -> Option<String> {
    let (read, from) = config_path();
    let named = args.named_config.as_ref().filter(|named| **named != read)?;
    Some(format!(
        "--config names {}, and the config file read is {} (from {from})",
        named.display(),
        read.display()
    ))
}

/// `--check-config`: loads the config as a start would, says whether it loads, and
/// starts nothing.
fn check_config(args: &Args) -> ExitCode {
    if let Some(other) = other_file_named(args) {
        eprintln!("kxprovd: config check failed: {other}; they have to be the same file");
        return ExitCode::from(EXIT_FAILED);
    }
    let (path, _) = config_path();
    match Config::check_etc(&path) {
        Ok(check) => {
            println!("config ok: {}", path.display());
            println!(
                "password differs from what a version that trimmed it loaded: {}",
                if check.password_differs_from_trimmed {
                    "yes"
                } else {
                    "no"
                }
            );
            ExitCode::SUCCESS
        }
        Err(refused) => {
            eprintln!("kxprovd: config check failed: {refused}");
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn load() -> Result<Config, ConfigError> {
    Config::load_from_etc(config_path().0)
}

fn main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(why) => {
            eprintln!("kxprovd: {why}\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    if args.check_only {
        return check_config(&args);
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    if let Some(other) = other_file_named(&args) {
        eprintln!("kxprovd: warning: {other}; --config is not read");
    }
    let cfg = match load() {
        Ok(cfg) => cfg,
        Err(refused) => {
            eprintln!("kxprovd: {refused}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let _daemon = match Daemon::start(cfg) {
        Ok(daemon) => daemon,
        Err(failed) => {
            eprintln!("kxprovd: {failed}");
            return ExitCode::from(EXIT_FAILED);
        }
    };
    tracing::info!("kxprovd running; ctrl-c to exit");
    loop {
        std::thread::park();
    }
}
