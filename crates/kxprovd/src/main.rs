use kxprovd::config::{Config, ETC_CONFIG};
use kxprovd::Daemon;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

/// The variable that names the config file when `--config` does not.
const CONFIG_VARIABLE: &str = "KXPROV_DAEMON_CONFIG";

const USAGE: &str = "usage: kxprovd [--config <path>] [--check-config]";

/// An argument the daemon does not know, or `--config` without its path. The unit file
/// does not restart the daemon on this status either: the arguments will be the same.
const EXIT_USAGE: u8 = 2;

/// A config the daemon will not start with (`EX_CONFIG`). The unit file does not restart
/// the daemon on this status: starting again cannot change what the files hold.
const EXIT_CONFIG: u8 = 78;

/// `--check-config` found a config the daemon would not start with, or a start failed
/// for a reason other than its config.
const EXIT_FAILED: u8 = 1;

struct Args {
    /// The path given with `--config`.
    named_config: Option<PathBuf>,
    check_only: bool,
}

/// Whether an argument is an option and not a path: `--config --check-config` is
/// `--config` without its path, not a config file called `--check-config`.
fn is_an_option(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().starts_with(b"--")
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

/// Where the path of the config file came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Argument,
    Variable,
    Default,
}

impl Source {
    /// The words for this source in the check's output and in warnings. They are part
    /// of that output, so they do not change.
    fn name(self) -> &'static str {
        match self {
            Self::Argument => "--config",
            Self::Variable => CONFIG_VARIABLE,
            Self::Default => "the default",
        }
    }
}

/// The config file to read, where its path came from, and a path that was named and
/// is not the one read.
struct ConfigFile {
    path: PathBuf,
    from: Source,
    /// The path in [`CONFIG_VARIABLE`], when `--config` names another file.
    passed_over: Option<PathBuf>,
}

/// Which config file a start reads, and `--check-config` with it: the path given with
/// `--config`; without one, the path in [`CONFIG_VARIABLE`]; without that,
/// [`ETC_CONFIG`]. `variable` is that variable's value, taken as it is, UTF-8 or not.
fn resolve(args: &Args, variable: Option<OsString>) -> ConfigFile {
    let variable = variable.map(PathBuf::from);
    match (&args.named_config, variable) {
        (Some(named), variable) => ConfigFile {
            path: named.clone(),
            from: Source::Argument,
            passed_over: variable.filter(|other| other != named),
        },
        (None, Some(variable)) => ConfigFile {
            path: variable,
            from: Source::Variable,
            passed_over: None,
        },
        (None, None) => ConfigFile {
            path: PathBuf::from(ETC_CONFIG),
            from: Source::Default,
            passed_over: None,
        },
    }
}

/// Says so, once, when `--config` and the variable name different files.
fn warn_of_a_path_passed_over(config: &ConfigFile) {
    if let Some(passed_over) = &config.passed_over {
        eprintln!(
            "kxprovd: warning: --config names {} and {CONFIG_VARIABLE} names {}; reading {}",
            config.path.display(),
            passed_over.display(),
            config.path.display()
        );
    }
}

/// `--check-config`: loads the config as a start would, says whether it loads, and
/// starts nothing.
fn check_config(config: &ConfigFile) -> ExitCode {
    match Config::check_etc(&config.path) {
        Ok(check) => {
            println!(
                "config ok: {} (from {})",
                config.path.display(),
                config.from.name()
            );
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

fn main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(why) => {
            eprintln!("kxprovd: {why}\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let config = resolve(&args, std::env::var_os(CONFIG_VARIABLE));
    warn_of_a_path_passed_over(&config);
    if args.check_only {
        return check_config(&config);
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cfg = match Config::load_from_etc(&config.path) {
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

#[cfg(test)]
mod tests {
    use super::{resolve, Args, Source, CONFIG_VARIABLE, ETC_CONFIG};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    fn args(named_config: Option<&str>) -> Args {
        Args {
            named_config: named_config.map(PathBuf::from),
            check_only: false,
        }
    }

    fn variable(path: &str) -> Option<OsString> {
        Some(OsString::from(path))
    }

    #[test]
    fn the_argument_comes_first_then_the_variable_then_the_default() {
        let by_argument = resolve(&args(Some("/a.json")), None);
        assert_eq!(by_argument.path, Path::new("/a.json"));
        assert!(by_argument.from == Source::Argument && by_argument.passed_over.is_none());

        let by_variable = resolve(&args(None), variable("/v.json"));
        assert_eq!(by_variable.path, Path::new("/v.json"));
        assert!(by_variable.from == Source::Variable && by_variable.passed_over.is_none());

        let by_default = resolve(&args(None), None);
        assert_eq!(by_default.path, Path::new(ETC_CONFIG));
        assert!(by_default.from == Source::Default && by_default.passed_over.is_none());
    }

    #[test]
    fn the_argument_wins_over_a_variable_that_names_another_file() {
        let both = resolve(&args(Some("/a.json")), variable("/v.json"));
        assert_eq!(both.path, Path::new("/a.json"));
        assert!(both.from == Source::Argument);
        assert_eq!(both.passed_over.as_deref(), Some(Path::new("/v.json")));

        let agreeing = resolve(&args(Some("/a.json")), variable("/a.json"));
        assert_eq!(agreeing.path, Path::new("/a.json"));
        assert!(agreeing.from == Source::Argument);
        assert!(agreeing.passed_over.is_none(), "nothing to warn about");
    }

    #[test]
    fn each_source_has_its_own_words() {
        assert_eq!(Source::Argument.name(), "--config");
        assert_eq!(Source::Variable.name(), CONFIG_VARIABLE);
        assert_eq!(Source::Default.name(), "the default");
        assert_eq!(CONFIG_VARIABLE, "KXPROV_DAEMON_CONFIG");
    }
}
