use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use std::path::PathBuf;

/// The web login password the seeded stacks start with.
const ADMIN_PASSWORD: &[u8] = b"test-admin-password";
/// The password a stack is changed to, to see that the change is taken without a
/// restart (`scripts/ci-systemd-stack.sh`).
const ADMIN_PASSWORD_CHANGED: &[u8] = b"test-admin-password-changed";

fn hash_of(password: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Ok(Argon2::default()
        .hash_password(password, &salt)
        .map_err(|e| e.to_string())?
        .to_string())
}

/// Used by `scripts/run-a4.sh` and `scripts/ci-systemd-stack.sh` for the admin hash:
/// `admin.hash` is the hash of the password a stack starts with, and
/// `admin-changed.hash` that of the password the CI stack is changed to.
#[test]
fn seed_run_dir_gateway_secrets() -> Result<(), Box<dyn std::error::Error>> {
    let Some(run) = std::env::var("KXPROV_RUN_DIR").ok() else {
        return Ok(());
    };
    let secrets = PathBuf::from(run).join("secrets");
    std::fs::create_dir_all(&secrets)?;
    std::fs::write(secrets.join("admin.hash"), hash_of(ADMIN_PASSWORD)?)?;
    std::fs::write(
        secrets.join("admin-changed.hash"),
        hash_of(ADMIN_PASSWORD_CHANGED)?,
    )?;
    Ok(())
}
