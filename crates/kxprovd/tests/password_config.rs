//! The PBX password as the daemon loads it at startup.

use kxprovd::config::{Config, ConfigError};
use kxtd1232::error::LoginFailure;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SENTINEL: &str = "s3ntinel-PW";

fn password_path(dir: &Path) -> PathBuf {
    dir.join("password")
}

fn etc(dir: &Path, password_file: &[u8]) -> std::io::Result<PathBuf> {
    let pass = password_path(dir);
    std::fs::write(&pass, password_file)?;
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600))?;
    let admin_uid = nix::unistd::getuid().as_raw();
    let gateway_uid = admin_uid.wrapping_add(1);
    let cfg = dir.join("kxprovd.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"password_path":"{}","provision_root":"{}","gateway_uid":{gateway_uid},"admin_uid":{admin_uid},"transport":"sim"}}"#,
            pass.display(),
            dir.join("root").display()
        ),
    )?;
    Ok(cfg)
}

#[test]
fn the_password_is_loaded_as_the_file_holds_it_without_its_line_end() -> TestResult {
    for (file, password) in [
        ("0000", "0000"),
        ("0000\n", "0000"),
        ("0000\r\n", "0000"),
        ("0000\r", "0000"),
        (" pw ", " pw "),
        (" pw \n", " pw "),
        ("a b \r\n", "a b "),
        (" ", " "),
    ] {
        let dir = tempfile::tempdir()?;
        let loaded = Config::load_from_etc(etc(dir.path(), file.as_bytes())?)?;
        assert_eq!(loaded.password, password, "{file:?}");
    }
    Ok(())
}

#[test]
fn a_password_no_sign_on_would_send_stops_the_daemon_at_startup() -> TestResult {
    for unsendable in [
        String::new(),
        "\n".to_string(),
        "\r\n".to_string(),
        format!("{SENTINEL}\n\n"),
        format!("{SENTINEL}\r\r\n"),
        format!("{SENTINEL}\n\r"),
        format!("\n{SENTINEL}"),
        format!("{SENTINEL}\t"),
        format!("\t{SENTINEL}\n"),
        format!("{SENTINEL}\u{11}"),
        format!("\u{0}{SENTINEL}"),
        format!("{SENTINEL}\u{7f}\n"),
        format!("{SENTINEL}\u{e4}"),
    ] {
        let dir = tempfile::tempdir()?;
        let Err(refused) = Config::load_from_etc(etc(dir.path(), unsendable.as_bytes())?) else {
            return Err(
                format!("a daemon would start with the password file {unsendable:?}").into(),
            );
        };
        assert!(
            matches!(
                &refused,
                ConfigError::Password { path, rule: LoginFailure::InvalidPassword }
                    if *path == password_path(dir.path())
            ),
            "{unsendable:?}: {refused:?}"
        );
        let said = format!("{refused} {refused:?}");
        assert!(
            said.starts_with(&format!(
                "password file {}: invalid password: it must be non-empty printable ASCII",
                password_path(dir.path()).display()
            )),
            "the error names the file and the rule: {said}"
        );
        assert!(
            !said.contains(SENTINEL),
            "and nothing of what the file holds: {said}"
        );
    }
    Ok(())
}

#[test]
fn a_password_file_that_is_not_text_stops_the_daemon_without_showing_its_bytes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut not_text = SENTINEL.as_bytes().to_vec();
    not_text.push(0xFF);
    let Err(refused) = Config::load_from_etc(etc(dir.path(), &not_text)?) else {
        return Err("a daemon would start with a password file that is not text".into());
    };
    assert!(
        matches!(
            &refused,
            ConfigError::PasswordNotText { path } if *path == password_path(dir.path())
        ),
        "the refusal is for the password file, and for this reason: {refused:?}"
    );
    let said = format!("{refused} {refused:?}");
    assert!(
        said.starts_with(&format!(
            "password file {}: it is not text (UTF-8)",
            password_path(dir.path()).display()
        )),
        "{said}"
    );
    assert!(!said.contains(SENTINEL), "{said}");
    Ok(())
}

#[test]
fn a_password_file_that_is_not_there_is_refused_by_name() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg = etc(dir.path(), b"0000")?;
    std::fs::remove_file(password_path(dir.path()))?;
    let Err(refused) = Config::load_from_etc(cfg) else {
        return Err("a daemon would start with no password file".into());
    };
    assert!(
        matches!(
            &refused,
            ConfigError::PasswordUnreadable { path, source }
                if *path == password_path(dir.path())
                    && source.kind() == std::io::ErrorKind::NotFound
        ),
        "{refused:?}"
    );
    let beneath = std::error::Error::source(&refused)
        .and_then(|source| source.downcast_ref::<std::io::Error>())
        .ok_or("the io error beneath is lost")?;
    assert_eq!(beneath.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(
        refused.to_string(),
        format!(
            "password file {}: it cannot be read: {beneath}",
            password_path(dir.path()).display()
        ),
        "the message gives the system's own reason"
    );
    Ok(())
}

#[test]
fn a_password_path_that_is_not_a_regular_file_is_refused_before_it_is_opened() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg = etc(dir.path(), b"0000")?;
    let pass = password_path(dir.path());
    let not_a_file = |refused: Result<Config, ConfigError>| match refused {
        Err(ConfigError::PasswordNotAFile { path }) => path == password_path(dir.path()),
        Ok(_) | Err(_) => false,
    };

    std::fs::remove_file(&pass)?;
    std::fs::create_dir(&pass)?;
    assert!(not_a_file(Config::load_from_etc(&cfg)), "a directory");
    std::fs::remove_dir(&pass)?;

    nix::unistd::mkfifo(&pass, nix::sys::stat::Mode::S_IRWXU)?;
    assert!(
        not_a_file(Config::load_from_etc(&cfg)),
        "a FIFO, which a read would wait on for ever"
    );
    std::fs::remove_file(&pass)?;

    std::os::unix::fs::symlink(dir.path().join("gone"), &pass)?;
    let Err(refused) = Config::load_from_etc(&cfg) else {
        return Err("a daemon would start with a password file that links to nothing".into());
    };
    assert_eq!(
        refused.to_string(),
        format!(
            "password file {}: it cannot be read: it is a link, and what it links to is not \
             there",
            pass.display()
        )
    );
    Ok(())
}

#[test]
fn a_password_file_is_read_no_further_than_its_limit() -> TestResult {
    const LIMIT: usize = 1024;
    let dir = tempfile::tempdir()?;
    let at_the_limit = Config::load_from_etc(etc(dir.path(), &vec![b'a'; LIMIT])?)?;
    assert_eq!(at_the_limit.password.len(), LIMIT);

    let Err(refused) = Config::load_from_etc(etc(dir.path(), &vec![b'a'; LIMIT + 1])?) else {
        return Err("a password file longer than the limit was loaded".into());
    };
    assert!(
        matches!(
            &refused,
            ConfigError::PasswordTooLong { path, limit: LIMIT } if *path == password_path(dir.path())
        ),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "password file {}: it is longer than 1024 bytes",
            password_path(dir.path()).display()
        )
    );
    Ok(())
}
