//! The web login password has one hash file. The gateway checks a login against it and
//! the daemon checks a step-up against it. These tests put both real readers on one
//! file, and read the unit the gateway is shipped with.

use kxprov_gw::auth::AdminPassword;
use kxprovd::admin_hash::AdminHash;
use kxprovd::test_util::replace_file_by_rename;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The hash of `password`, made as cheaply as argon2id allows.
fn hash_of(password: &str) -> Result<String, Box<dyn std::error::Error>> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let cheap = argon2::Params::new(16, 1, 1, None).map_err(|e| e.to_string())?;
    let argon2id = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, cheap);
    let salt = SaltString::encode_b64(b"a salt for tests").map_err(|e| e.to_string())?;
    Ok(argon2id
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string())
}

#[test]
fn once_the_file_is_replaced_the_login_and_the_step_up_both_take_the_new_password_and_not_the_old(
) -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("admin-password.hash");
    replace_file_by_rename(&path, hash_of("the old one")?.as_bytes(), 0o600)?;
    let login = AdminPassword::from_file(&path)?;
    let step_up = |password: &str| AdminHash::read(&path).map(|hash| hash.accepts(password));
    assert!(login.verify("the old one"));
    assert!(step_up("the old one")?);
    assert!(!login.verify("the new one"));
    assert!(!step_up("the new one")?);

    replace_file_by_rename(&path, hash_of("the new one")?.as_bytes(), 0o600)?;

    assert!(
        login.verify("the new one"),
        "the gateway's reader, made before the change"
    );
    assert!(step_up("the new one")?, "the daemon's reader");
    assert!(!login.verify("the old one"));
    assert!(!step_up("the old one")?);
    Ok(())
}

#[test]
fn a_file_one_of_the_two_would_refuse_gives_neither_a_password() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("admin-password.hash");
    replace_file_by_rename(&path, hash_of("the password")?.as_bytes(), 0o600)?;
    let login = AdminPassword::from_file(&path)?;

    for mode in [0o644, 0o660, 0o666] {
        replace_file_by_rename(&path, hash_of("the password")?.as_bytes(), mode)?;
        assert!(!login.verify("the password"), "the login, mode {mode:o}");
        assert!(
            AdminHash::read(&path).is_err(),
            "the step-up, mode {mode:o}"
        );
    }
    Ok(())
}

#[test]
fn the_shipped_unit_hands_the_gateway_no_copy_of_the_login_hash_and_binds_no_file_of_it(
) -> TestResult {
    let unit = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/systemd/kxprov-gw.service"
    ))?;
    let directives: Vec<&str> = unit
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    for line in &directives {
        assert!(
            !line.contains("admin-password.hash"),
            "no directive names the file: a credential of it is a copy made at the start, \
             and a bind of it holds the file that was there at the start: {line}"
        );
    }
    let credentials: Vec<&str> = directives
        .iter()
        .copied()
        .filter(|line| line.starts_with("LoadCredential"))
        .collect();
    assert_eq!(
        credentials,
        [
            "LoadCredential=gateway-daemon.bearer:/etc/kx-provision/secrets/gateway-daemon.bearer",
            "LoadCredential=mcp-tokens.toml:/etc/kx-provision/secrets/mcp-tokens.toml",
            "LoadCredential=lan.key:/etc/kx-provision/tls/lan.key",
        ],
        "the other three credentials are as they were"
    );
    let binds: Vec<&str> = directives
        .iter()
        .copied()
        .filter(|line| line.starts_with("Bind") || line.starts_with("TemporaryFileSystem"))
        .collect();
    assert_eq!(binds, Vec::<&str>::new(), "nothing is bound into the unit");
    let read_only: Vec<&str> = directives
        .iter()
        .copied()
        .filter(|line| line.starts_with("ReadOnlyPaths="))
        .collect();
    assert_eq!(
        read_only,
        ["ReadOnlyPaths=/etc/kx-provision /var/lib/kx-provision /run/kx-provision"],
        "the directory the file is in is what the gateway sees, read-only, so a file \
         renamed into it is the file the gateway opens next"
    );
    assert!(
        directives.contains(&"User=kxprov-gw") && directives.contains(&"Group=kxprov-gw"),
        "the gateway reads the file as its group, which is the one a 0640 file may have"
    );
    Ok(())
}
