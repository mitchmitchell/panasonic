use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::secret_file::{open_validated_secret, read_secret_file_at};
use std::io::Read;
use std::sync::Mutex;
use std::time::SystemTime;

use argon2::password_hash::{PasswordHash, PasswordVerifier};
use argon2::Argon2;
use kxprov_api::Profile;
use kxprov_mock::{
    scopes_for_role, scopes_for_role_on, validate_scopes_for_profile, CallerIdentity,
    DaemonBackend, McpTokenIdentity, ScopeSet,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

#[derive(Debug, Clone)]
pub struct McpTokenRecord {
    pub token_id: String,
    pub agent_name: String,
    pub scopes: ScopeSet,
    /// Role from the token file; scopes may widen per profile (see [`effective_scopes`]).
    pub role: String,
    expires_at_ms: Option<u64>,
    pub bearer: String,
}

/// The web login password, as the file that holds its hash says it is now.
///
/// Nothing of the file is kept: every check opens it by its path and reads it. So a
/// password that was changed is the password from the next login on, with no restart,
/// and the daemon, which checks a step-up against the same file, never disagrees with
/// the login. The file is read where it is, not through a copy systemd made when the
/// unit started ([`read_secret_file_at`]).
pub struct AdminPassword {
    path: PathBuf,
}

impl AdminPassword {
    /// Names the file, and reads it once so that a gateway nobody could sign in to
    /// does not start.
    ///
    /// # Errors
    ///
    /// The file cannot be read as a secret now, or holds nothing.
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let admin = Self {
            path: path.to_path_buf(),
        };
        admin.hash_now()?;
        Ok(admin)
    }

    fn hash_now(&self) -> anyhow::Result<String> {
        let hash = read_secret_file_at(&self.path, "admin password")?
            .trim()
            .to_string();
        if hash.is_empty() {
            anyhow::bail!("empty password hash file");
        }
        Ok(hash)
    }

    /// Whether `password` is the web login password now. A file that cannot be read as
    /// a secret, or that holds no hash, refuses every password, and the log says why
    /// without anything the file held.
    pub fn verify(&self, password: &str) -> bool {
        let hash = match self.hash_now() {
            Ok(hash) => hash,
            Err(refused) => {
                tracing::error!(
                    error = %refused,
                    "the web login hash could not be read: the login is refused"
                );
                return false;
            }
        };
        let parsed = match PasswordHash::new(&hash) {
            Ok(p) => p,
            Err(_) => {
                tracing::error!("the web login hash file holds no hash: the login is refused");
                return false;
            }
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }
}

#[derive(Debug, Deserialize)]
struct TokenFileWrapper {
    tokens: Vec<TokenFileEntry>,
}

#[derive(Debug, Deserialize)]
struct TokenFileEntry {
    id: String,
    name: String,
    role: String,
    token_sha256_hex: String,
    #[serde(default)]
    expires_at_ms: Option<u64>,
}

struct TokenCache {
    mtime: SystemTime,
    len: u64,
    by_hash: HashMap<[u8; 32], McpTokenRecord>,
}

pub struct McpTokenStore {
    path: PathBuf,
    cache: Mutex<TokenCache>,
}

impl McpTokenStore {
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let path_buf = crate::secret_file::resolve_secret_path(path);
        let file = open_validated_secret(path, "MCP token")?;
        let by_hash = load_by_hash_from_file(&file)?;
        let meta = file.metadata()?;
        let mtime = meta.modified()?;
        let len = meta.len();
        Ok(Self {
            path: path_buf,
            cache: Mutex::new(TokenCache {
                mtime,
                len,
                by_hash,
            }),
        })
    }

    fn fail_closed_empty(&self) {
        let mut guard = self.cache.lock().expect("token cache");
        guard.mtime = SystemTime::UNIX_EPOCH;
        guard.len = 0;
        guard.by_hash.clear();
    }

    fn load_fresh_map(&self) -> HashMap<[u8; 32], McpTokenRecord> {
        let file = match open_validated_secret(&self.path, "MCP token") {
            Ok(f) => f,
            Err(_) => {
                self.fail_closed_empty();
                return HashMap::new();
            }
        };
        let meta = file.metadata().ok();
        let mtime = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let len = meta.map(|m| m.len()).unwrap_or(0);
        match load_by_hash_from_file(&file) {
            Ok(fresh) => {
                let mut guard = self.cache.lock().expect("token cache");
                guard.mtime = mtime;
                guard.len = len;
                guard.by_hash = fresh.clone();
                fresh
            }
            Err(_) => {
                self.fail_closed_empty();
                HashMap::new()
            }
        }
    }

    pub fn verify_bearer(&self, bearer: &str) -> Option<McpTokenRecord> {
        let by_hash = self.load_fresh_map();
        let digest = Sha256::digest(bearer.as_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        let now_ms = OffsetDateTime::now_utc().unix_timestamp() as u64 * 1000;
        for (stored_hash, record) in &by_hash {
            if bool::from(key.ct_eq(stored_hash)) {
                if let Some(exp) = record.expires_at_ms {
                    if now_ms >= exp {
                        return None;
                    }
                }
                let mut out = record.clone();
                out.bearer = bearer.to_string();
                return Some(out);
            }
        }
        None
    }
}

/// Scopes this token holds on the daemon's current profile. Roles whose scopes differ by
/// profile (the tester's call log is sim-only, S6 design §3) ask the daemon for its profile on
/// every request; when the daemon cannot say, the profile-dependent scopes are withheld.
pub async fn effective_scopes(record: &McpTokenRecord, backend: &dyn DaemonBackend) -> ScopeSet {
    let base = scopes_for_role(&record.role);
    if scopes_for_role_on(&record.role, Profile::Sim) == base {
        return base;
    }
    let probe = CallerIdentity::Mcp(McpTokenIdentity {
        token_id: kxprov_api::TokenId(record.token_id.clone()),
        agent_name: record.agent_name.clone(),
        scopes: base.clone(),
        bearer: record.bearer.clone(),
    });
    scopes_for_pulled_profile(record, backend.status(&probe).await.map(|s| s.profile))
}

/// Scopes for `record` given the result of pulling the daemon profile. A failed pull yields
/// the role's base scopes, so Sim-only scopes are withheld when the profile is unknown.
pub fn scopes_for_pulled_profile<E>(
    record: &McpTokenRecord,
    pulled: Result<Profile, E>,
) -> ScopeSet {
    let base = scopes_for_role(&record.role);
    let profile = match pulled {
        Ok(p) => p,
        Err(_profile_unknown_so_sim_only_scopes_are_withheld) => return base,
    };
    let widened = scopes_for_role_on(&record.role, profile);
    match validate_scopes_for_profile(&widened, profile) {
        Ok(()) => widened,
        Err(_refused_for_this_profile_so_base_scopes_apply) => base,
    }
}

fn load_by_hash_from_file(
    mut file: &fs::File,
) -> anyhow::Result<HashMap<[u8; 32], McpTokenRecord>> {
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    load_by_hash_from_raw(&raw)
}

fn load_by_hash_from_raw(raw: &str) -> anyhow::Result<HashMap<[u8; 32], McpTokenRecord>> {
    let entries = load_token_entries(raw)?;
    let now_ms = OffsetDateTime::now_utc().unix_timestamp() as u64 * 1000;
    let mut by_hash = HashMap::new();
    for entry in entries {
        if let Some(exp) = entry.expires_at_ms {
            if now_ms >= exp {
                continue;
            }
        }
        let hash = decode_sha256_hex(&entry.token_sha256_hex)?;
        let scopes = scopes_for_role(&entry.role);
        by_hash.insert(
            hash,
            McpTokenRecord {
                token_id: entry.id,
                agent_name: entry.name,
                scopes,
                role: entry.role,
                expires_at_ms: entry.expires_at_ms,
                bearer: String::new(),
            },
        );
    }
    Ok(by_hash)
}

#[cfg(test)]
mod verify_tests {
    use super::*;
    use std::collections::HashMap;

    fn record(role: &str) -> McpTokenRecord {
        McpTokenRecord {
            token_id: format!("{role}-1"),
            agent_name: role.into(),
            scopes: scopes_for_role(role),
            role: role.into(),
            expires_at_ms: None,
            bearer: "unused-in-mock".into(),
        }
    }

    #[tokio::test]
    async fn tester_gets_the_call_log_at_runtime_on_sim_only() {
        for (profile, want) in [
            (Profile::Sim, true),
            (Profile::Test, false),
            (Profile::Prod, false),
        ] {
            let daemon = kxprov_mock::MockDaemon::with_profile(profile);
            let scopes = effective_scopes(&record("tester"), &daemon).await;
            assert_eq!(scopes.allows_call_log(), want, "{profile:?}");
            assert!(!scopes.allows_write(), "{profile:?}");
        }
    }

    #[test]
    fn failed_profile_pull_gives_tester_base_scopes_without_call_log() {
        let tester = record("tester");
        let scopes = scopes_for_pulled_profile(&tester, Err::<Profile, _>("daemon unreachable"));
        assert_eq!(scopes, scopes_for_role("tester"));
        assert!(!scopes.allows_call_log());
        assert!(scopes_for_pulled_profile(&tester, Ok::<_, ()>(Profile::Sim)).allows_call_log());
    }

    #[tokio::test]
    async fn profile_independent_roles_keep_their_file_scopes() {
        for profile in [Profile::Sim, Profile::Test, Profile::Prod] {
            let daemon = kxprov_mock::MockDaemon::with_profile(profile);
            for role in ["bots", "communications", "approver"] {
                assert_eq!(
                    effective_scopes(&record(role), &daemon).await,
                    scopes_for_role(role),
                    "{role} {profile:?}"
                );
            }
        }
    }

    #[test]
    fn verify_bearer_rejects_expired_token_after_load() {
        let bearer = "test-bearer-secret";
        let digest = Sha256::digest(bearer.as_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        let mut by_hash = HashMap::new();
        by_hash.insert(
            key,
            McpTokenRecord {
                token_id: "t1".into(),
                agent_name: "T".into(),
                scopes: scopes_for_role("approver"),
                role: "approver".into(),
                expires_at_ms: Some(1),
                bearer: String::new(),
            },
        );
        let store = McpTokenStore {
            path: PathBuf::from("/nonexistent"),
            cache: Mutex::new(TokenCache {
                mtime: SystemTime::UNIX_EPOCH,
                len: 0,
                by_hash,
            }),
        };
        assert!(store.verify_bearer(bearer).is_none());
    }

    #[test]
    fn reload_fail_closed_on_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        std::fs::write(
            &path,
            r#"
[[tokens]]
id = "approver"
name = "Approver"
role = "approver"
token_sha256_hex = "0101010101010101010101010101010101010101010101010101010101010101"
[[tokens]]
id = "comms"
name = "Comms"
role = "communications"
token_sha256_hex = "0202020202020202020202020202020202020202020202020202020202020202"
"#,
        )
        .unwrap();
        crate::secret_file::set_skip_secret_file_checks(true);
        let store = McpTokenStore::from_file(&path).expect("load");
        let bearer = "live-token-value";
        let hash_hex = hash_token_for_file(bearer);
        let body = format!(
            r#"
[[tokens]]
id = "approver"
name = "Approver"
role = "approver"
token_sha256_hex = "{hash_hex}"
[[tokens]]
id = "comms"
name = "Comms"
role = "communications"
token_sha256_hex = "0202020202020202020202020202020202020202020202020202020202020202"
"#
        );
        std::fs::write(&path, body).unwrap();
        assert!(store.verify_bearer(bearer).is_some());
        std::fs::write(&path, "not valid toml [[[").unwrap();
        assert!(store.verify_bearer(bearer).is_none());
    }

    #[test]
    fn revoked_token_drops_after_file_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        let bearer = "live-token-value";
        let hash_hex = hash_token_for_file(bearer);
        let body = format!(
            r#"
[[tokens]]
id = "approver"
name = "Approver"
role = "approver"
token_sha256_hex = "{hash_hex}"
[[tokens]]
id = "comms"
name = "Comms"
role = "communications"
token_sha256_hex = "0202020202020202020202020202020202020202020202020202020202020202"
"#
        );
        std::fs::write(&path, body).unwrap();
        crate::secret_file::set_skip_secret_file_checks(true);
        let store = McpTokenStore::from_file(&path).expect("load");
        assert!(store.verify_bearer(bearer).is_some());

        let body2 = r#"
[[tokens]]
id = "approver"
name = "Approver"
role = "approver"
token_sha256_hex = "0101010101010101010101010101010101010101010101010101010101010101"
[[tokens]]
id = "comms"
name = "Comms"
role = "communications"
token_sha256_hex = "0202020202020202020202020202020202020202020202020202020202020202"
"#
        .to_string();
        std::fs::write(&path, body2).unwrap();
        assert!(store.verify_bearer(bearer).is_none());
    }
}

fn load_token_entries(raw: &str) -> anyhow::Result<Vec<TokenFileEntry>> {
    if let Ok(wrapper) = toml::from_str::<TokenFileWrapper>(raw) {
        return Ok(wrapper.tokens);
    }
    toml::from_str(raw).map_err(Into::into)
}

fn decode_sha256_hex(hex_str: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim())?;
    if bytes.len() != 32 {
        anyhow::bail!("sha256 hex must be 32 bytes");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn hash_token_for_file(bearer: &str) -> String {
    hex::encode(Sha256::digest(bearer.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_file::{set_skip_secret_file_checks, skip_secret_file_checks};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn skip_secret_file_checks_is_scoped_to_the_setting_thread() {
        set_skip_secret_file_checks(false);
        std::env::set_var("KXPROV_SKIP_SECRET_FILE_CHECKS", "1");
        let other = std::thread::spawn(|| {
            set_skip_secret_file_checks(true);
            skip_secret_file_checks()
        })
        .join()
        .expect("setter thread");
        assert!(other);
        assert!(!skip_secret_file_checks());
        std::env::remove_var("KXPROV_SKIP_SECRET_FILE_CHECKS");
    }

    fn write_tokens(path: &std::path::Path, body: &str) {
        std::fs::write(path, body).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    /// A token file from before #224 may give the role `approver` to any number of
    /// tokens, or to none: it loads, and each such token only reads.
    fn a_file_with_approvers_from_before_224_loads_and_they_only_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        write_tokens(
            &path,
            r#"
[[tokens]]
id = "a1"
name = "A1"
role = "approver"
token_sha256_hex = "0101010101010101010101010101010101010101010101010101010101010101"
[[tokens]]
id = "a2"
name = "A2"
role = "approver"
token_sha256_hex = "0202020202020202020202020202020202020202020202020202020202020202"
"#,
        );
        crate::secret_file::set_skip_secret_file_checks(true);
        let result = McpTokenStore::from_file(&path);
        assert!(
            result.is_ok(),
            "a file from before #224 loads: {:?}",
            result.err()
        );
        assert!(scopes_for_role("approver").allows_read());
        assert!(!scopes_for_role("approver").allows_write());
        assert!(!scopes_for_role("approver").allows_plan());
    }

    #[test]
    fn rejects_expired_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        write_tokens(
            &path,
            r#"
[[tokens]]
id = "approver"
name = "Approver"
role = "approver"
token_sha256_hex = "0101010101010101010101010101010101010101010101010101010101010101"
expires_at_ms = 1
[[tokens]]
id = "comms"
name = "Comms"
role = "communications"
token_sha256_hex = "0202020202020202020202020202020202020202020202020202020202020202"
"#,
        );
        crate::secret_file::set_skip_secret_file_checks(true);
        let store = McpTokenStore::from_file(&path).expect("load skips expired entries");
        let guard = store.cache.lock().expect("cache");
        assert_eq!(guard.by_hash.len(), 1);
        assert_eq!(guard.by_hash.values().next().unwrap().token_id, "comms");
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The hash of `password`, made as cheaply as argon2id allows.
    fn hash_of(password: &str) -> Result<String, Box<dyn std::error::Error>> {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let cheap = argon2::Params::new(16, 1, 1, None).map_err(|e| e.to_string())?;
        let argon2id = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, cheap);
        let salt = SaltString::encode_b64(b"a salt for tests").map_err(|e| e.to_string())?;
        Ok(argon2id
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| e.to_string())?
            .to_string())
    }

    #[test]
    fn the_login_password_is_what_the_file_holds_now_with_no_new_reader() -> TestResult {
        use std::os::unix::fs::MetadataExt;
        set_skip_secret_file_checks(false);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("admin-password.hash");
        kxprovd::test_util::replace_file_by_rename(
            &path,
            hash_of("the old one")?.as_bytes(),
            0o600,
        )?;
        let admin = AdminPassword::from_file(&path)?;
        assert!(admin.verify("the old one"));
        assert!(!admin.verify("the new one"));
        let the_old_file = std::fs::metadata(&path)?.ino();

        kxprovd::test_util::replace_file_by_rename(
            &path,
            hash_of("the new one")?.as_bytes(),
            0o600,
        )?;

        assert_ne!(
            std::fs::metadata(&path)?.ino(),
            the_old_file,
            "the file was replaced by a rename, and is another file now"
        );
        assert!(
            admin.verify("the new one"),
            "the reader holds neither the old bytes nor the old file"
        );
        assert!(!admin.verify("the old one"));
        Ok(())
    }

    #[test]
    fn a_hash_file_that_cannot_be_read_as_a_secret_refuses_every_password() -> TestResult {
        set_skip_secret_file_checks(false);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("admin-password.hash");
        let hash = hash_of("the password")?;
        kxprovd::test_util::replace_file_by_rename(&path, hash.as_bytes(), 0o600)?;
        let admin = AdminPassword::from_file(&path)?;
        assert!(admin.verify("the password"));

        for mode in [0o644, 0o660, 0o666] {
            kxprovd::test_util::replace_file_by_rename(&path, hash.as_bytes(), mode)?;
            assert!(!admin.verify("the password"), "mode {mode:o}");
        }
        kxprovd::test_util::replace_file_by_rename(&path, b"", 0o600)?;
        assert!(!admin.verify("the password"), "an empty file");
        assert!(!admin.verify(""), "an empty file and an empty password");
        let with_an_empty_file = AdminPassword::from_file(&path).map(|_| ());
        assert!(
            with_an_empty_file
                .as_ref()
                .is_err_and(|refused| refused.to_string().contains("empty")),
            "a gateway nobody could sign in to does not start: {with_an_empty_file:?}"
        );
        kxprovd::test_util::replace_file_by_rename(&path, b"not a hash", 0o600)?;
        assert!(!admin.verify("the password"), "a file with no hash in it");
        assert!(!admin.verify("not a hash"));
        std::fs::remove_file(&path)?;
        assert!(!admin.verify("the password"), "no file");
        let elsewhere = dir.path().join("elsewhere");
        kxprovd::test_util::replace_file_by_rename(&elsewhere, hash.as_bytes(), 0o600)?;
        std::os::unix::fs::symlink(&elsewhere, &path)?;
        assert!(!admin.verify("the password"), "a link in its place");

        std::fs::remove_file(&path)?;
        kxprovd::test_util::replace_file_by_rename(&path, hash.as_bytes(), 0o600)?;
        assert!(
            admin.verify("the password"),
            "and once the file is a secret again, the same reader takes the password"
        );
        assert!(AdminPassword::from_file(&dir.path().join("none")).is_err());
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn the_hash_is_read_where_it_is_and_not_from_a_copy_in_the_credentials_directory() -> TestResult
    {
        set_skip_secret_file_checks(false);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("admin-password.hash");
        kxprovd::test_util::replace_file_by_rename(
            &path,
            hash_of("as it is now")?.as_bytes(),
            0o600,
        )?;
        let credentials = dir.path().join("credentials");
        std::fs::create_dir(&credentials)?;
        kxprovd::test_util::replace_file_by_rename(
            &credentials.join("admin-password.hash"),
            hash_of("as it was at the start")?.as_bytes(),
            0o600,
        )?;

        std::env::set_var("CREDENTIALS_DIRECTORY", &credentials);
        let admin = AdminPassword::from_file(&path);
        let taken = admin.as_ref().map(|admin| {
            (
                admin.verify("as it is now"),
                admin.verify("as it was at the start"),
            )
        });
        std::env::remove_var("CREDENTIALS_DIRECTORY");

        assert_eq!(
            taken.map_err(|e| e.to_string())?,
            (true, false),
            "a copy systemd made when the unit started is not what a login is checked against"
        );
        Ok(())
    }
}
