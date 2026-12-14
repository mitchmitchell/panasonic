use crate::peer::PeerPolicy;
use kxprov_api::bounded_read::{read_regular_file, ReadRefused};
use kxprov_api::Profile;
use kxprov_api::{
    goliath_dir, profile_dir_name, resolve_profile_data_dir, sim_passed_path, DAEMON_ETC_CONFIG,
    DAEMON_SOCKET, DATA_DIR, TOKENS_JSON,
};
use kxtd1232::error::LoginFailure;
use kxtd1232::{SignOn, Timing, TimingConfigError};
use kxtd1232_sim::SimPbx;
#[cfg(feature = "test-util")]
use kxtd1232_sim::SimTransport;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub const ETC_CONFIG: &str = DAEMON_ETC_CONFIG;

pub use kxprov_api::{profile_epoch_counter_path, EPOCH_DIR_NAME};

/// Profile-scoped tree under the provision root (`{root}/sim`, etc.).
pub fn profile_data_dir(provision_root: impl AsRef<Path>, profile: Profile) -> PathBuf {
    resolve_profile_data_dir(provision_root.as_ref(), profile)
}

/// Monotonic highest epoch ever written under this provision root (cross-profile rollback guard).
pub fn highest_epoch_counter_path(provision_root: impl AsRef<Path>) -> PathBuf {
    provision_root
        .as_ref()
        .join(EPOCH_DIR_NAME)
        .join("highest.counter")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Sim,
    Serial,
}

#[derive(Clone)]
pub struct Config {
    pub profile: Profile,
    pub transport: TransportKind,
    pub provision_root: PathBuf,
    pub data_dir: PathBuf,
    pub socket_path: PathBuf,
    pub password: String,
    pub peer_policy: PeerPolicy,
    pub goliath_target: PathBuf,
    pub serial_device: PathBuf,
    pub gateway_uid: u32,
    pub admin_uid: u32,
    /// Group on the daemon Unix socket (`0660`), e.g. `kxprovision`.
    pub daemon_socket_group: String,
    pub totp_enabled: bool,
    pub totp_secret_path: Option<PathBuf>,
    pub timing: Timing,
    pub signon: SignOn,
    /// Armed by `"signon_transcript": true`; the first serial session takes it.
    pub signon_transcript: crate::signon_transcript::TranscriptSwitch,
    pub sim_pbx: Option<Arc<Mutex<SimPbx>>>,
    /// How often plans of secret tables that expired are looked for and scrubbed.
    /// [`crate::plan_store::PLAN_SWEEP_EVERY`]; a test may shorten it.
    pub plan_sweep_every: std::time::Duration,
    /// When set, the SMDR reader uses this transport instead of opening a new one (tests only).
    #[cfg(feature = "test-util")]
    pub sim_smdr_transport: Option<Arc<Mutex<SimTransport>>>,
    pub tokens_path: PathBuf,
    /// The hash of the web login password, which the password of a `step_up` is checked
    /// against. The daemon only reads it ([`crate::admin_hash`]).
    pub admin_password_hash_file: PathBuf,
    pub smdr: SmdrConfig,
    /// S7 thresholds, parsed once from `smdr` at load so the daemon never holds an unusable value.
    pub smdr_health: crate::smdr_health::HealthConfig,
}

/// Call-log settings, `"smdr": { "enabled": false }` in the daemon config. Absent means on.
///
/// Thresholds are whole seconds and must be positive. [`Config::load_from_etc`] parses them
/// into [`Config::smdr_health`] and rejects anything else, naming the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmdrConfig {
    pub enabled: bool,
    /// Seconds without any received byte, in Smdr mode, before a line-silence alert. Default 86400.
    pub silence_alert_after: i64,
    /// Seconds CTS must stay low to raise, and high to clear, a CTS-low alert. Default 30.
    pub cts_low_alert_after: i64,
    /// Alert on CTS low. Default false (opt-in); off still reports CTS in `smdr_status`, never alerting.
    pub cts_monitor: bool,
}

pub const DEFAULT_SILENCE_ALERT_AFTER_SECS: i64 = 86_400;
pub const DEFAULT_CTS_LOW_ALERT_AFTER_SECS: i64 = 30;

impl Default for SmdrConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            silence_alert_after: DEFAULT_SILENCE_ALERT_AFTER_SECS,
            cts_low_alert_after: DEFAULT_CTS_LOW_ALERT_AFTER_SECS,
            cts_monitor: false,
        }
    }
}

impl SmdrConfig {
    /// Parses the S7 thresholds; the only place they are checked.
    pub fn health(&self) -> Result<crate::smdr_health::HealthConfig, ConfigError> {
        Ok(crate::smdr_health::HealthConfig {
            silence_after: positive("smdr.silence_alert_after", self.silence_alert_after)?,
            cts_low_after: positive("smdr.cts_low_alert_after", self.cts_low_alert_after)?,
            cts_monitor: self.cts_monitor,
        })
    }
}

fn positive(key: &'static str, secs: i64) -> Result<std::time::Duration, ConfigError> {
    match u64::try_from(secs) {
        Ok(s) if s > 0 => Ok(std::time::Duration::from_secs(s)),
        _non_positive => Err(ConfigError::NotPositive { key, value: secs }),
    }
}

#[derive(Debug, Deserialize)]
struct EtcConfigFile {
    #[serde(default)]
    data_dir: Option<PathBuf>,
    #[serde(default = "default_provision_root")]
    provision_root: PathBuf,
    #[serde(default = "default_socket")]
    socket_path: PathBuf,
    #[serde(default = "default_tokens_path")]
    tokens_path: PathBuf,
    /// For tests and CI. A daemon that is deployed has no such key and reads the file
    /// the gateway reads.
    #[serde(default = "default_admin_password_hash_file")]
    admin_password_hash_file: PathBuf,
    password_path: PathBuf,
    goliath_target: Option<PathBuf>,
    #[serde(default = "default_serial")]
    serial_device: PathBuf,
    #[serde(default)]
    gateway_uid: Option<u32>,
    #[serde(default = "default_gateway_user")]
    gateway_user: String,
    #[serde(default = "default_admin_uid")]
    admin_uid: u32,
    #[serde(default = "default_daemon_socket_group")]
    daemon_socket_group: String,
    #[serde(default)]
    profile: Profile,
    #[serde(default)]
    transport: TransportKindWire,
    /// `gates` held only `live_writes_approved`, which gates nothing since #197. It is
    /// read and ignored, so that a host's file that still carries it keeps loading.
    #[serde(default, rename = "gates")]
    _gates: serde::de::IgnoredAny,
    #[serde(default)]
    totp_enabled: bool,
    totp_secret_path: Option<PathBuf>,
    #[serde(default)]
    link_baud: Option<u32>,
    #[serde(default)]
    reply_guard_ms: Option<u64>,
    #[serde(default)]
    signon_path: Option<PathBuf>,
    #[serde(default)]
    signon_transcript: bool,
    #[serde(default)]
    smdr: SmdrConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignOnFile {
    banner: String,
    password_prompt: String,
    mode_start: String,
    in_use: String,
}

fn load_signon(path: &Path) -> Result<SignOn, ConfigError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    if meta.mode() & 0o077 != 0 {
        return Err(ConfigError::SignOnPermissions(format!(
            "{} must not be readable by group or others (mode {:o})",
            path.display(),
            meta.mode() & 0o777
        )));
    }
    if meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(ConfigError::SignOnPermissions(format!(
            "{} must be owned by the daemon user",
            path.display()
        )));
    }
    let file: SignOnFile = serde_json::from_slice(&std::fs::read(path)?)?;
    let signon = SignOn {
        banner: file.banner,
        password_prompt: file.password_prompt,
        mode_start: file.mode_start,
        in_use: file.in_use,
    };
    for (field, v) in [
        ("password_prompt", &signon.password_prompt),
        ("mode_start", &signon.mode_start),
        ("in_use", &signon.in_use),
    ] {
        if v.trim().is_empty() {
            return Err(ConfigError::SignOnEmpty(field));
        }
        if v.trim() != v.as_str() {
            return Err(ConfigError::SignOnWhitespace(field));
        }
    }
    Ok(signon)
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TransportKindWire {
    #[default]
    Sim,
    Serial,
}

fn default_provision_root() -> PathBuf {
    PathBuf::from(DATA_DIR)
}

fn default_socket() -> PathBuf {
    PathBuf::from(DAEMON_SOCKET)
}

fn default_tokens_path() -> PathBuf {
    PathBuf::from(TOKENS_JSON)
}

/// Where the hash of the web login password is unless the config names another file:
/// the one place that is also the gateway's default.
pub fn default_admin_password_hash_file() -> PathBuf {
    PathBuf::from(kxprov_api::ADMIN_PASSWORD_HASH)
}

/// Production path defaults (serde defaults and package layout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionPathDefaults {
    pub provision_root: PathBuf,
    pub data_dir: PathBuf,
    pub socket_path: PathBuf,
    pub tokens_path: PathBuf,
    pub goliath_target: PathBuf,
}

pub fn production_path_defaults() -> ProductionPathDefaults {
    let profile = Profile::Sim;
    let provision_root = default_provision_root();
    ProductionPathDefaults {
        socket_path: default_socket(),
        data_dir: profile_data_dir(&provision_root, profile),
        provision_root,
        tokens_path: default_tokens_path(),
        goliath_target: PathBuf::from(goliath_dir(profile)),
    }
}

impl Config {
    /// Active profile state directory (plans, backups, mode.json, …).
    pub fn profile_data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }

    /// Simulator pass marker path (same resolution as `kxprov sim-mark`).
    pub fn sim_passed_path(&self) -> PathBuf {
        sim_passed_path(&self.provision_root)
    }
}

fn default_serial() -> PathBuf {
    PathBuf::from("/dev/kxpbx")
}

fn default_gateway_user() -> String {
    "kxprov-gw".into()
}

fn default_daemon_socket_group() -> String {
    "kxprovision".into()
}

/// Gateway peer UID lookup is Unix-only; non-Unix builds ignore the configured name.
#[cfg(not(unix))]
fn gateway_uid_non_unix(_user_name: &str) -> Result<u32, ConfigError> {
    Err(ConfigError::Missing)
}

fn resolve_gateway_uid(explicit: Option<u32>, user_name: &str) -> Result<u32, ConfigError> {
    if let Some(uid) = explicit {
        return Ok(uid);
    }
    #[cfg(unix)]
    {
        use nix::unistd::User;
        let user = User::from_name(user_name).map_err(|e| ConfigError::Io(e.into()))?;
        user.ok_or_else(|| ConfigError::UnknownGatewayUser(user_name.to_string()))
            .map(|u| u.uid.as_raw())
    }
    #[cfg(not(unix))]
    {
        gateway_uid_non_unix(user_name)
    }
}

fn default_admin_uid() -> u32 {
    0
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("timing: {0}")]
    Timing(#[from] TimingConfigError),
    #[error("gateway_uid must differ from admin_uid")]
    UidsMustDiffer,
    #[error("gateway user {0} not found (set gateway_uid explicitly)")]
    UnknownGatewayUser(String),
    #[error("missing config")]
    Missing,
    #[error("transport \"serial\" requires signon_path (private sign-on file)")]
    SignOnRequired,
    #[error("signon file: {0}")]
    SignOnPermissions(String),
    #[error("signon file: {0} must not be empty")]
    SignOnEmpty(&'static str),
    #[error("signon file: {0} must not start or end with whitespace")]
    SignOnWhitespace(&'static str),
    #[error("{key} must be a positive number of seconds, got {value}")]
    NotPositive { key: &'static str, value: i64 },
    /// The password file does not hold a password a sign-on can send. Nothing of what
    /// it holds is in the error.
    #[error("password file {}: {rule}", .path.display())]
    Password { path: PathBuf, rule: LoginFailure },
    /// The password file is not text. Nothing of what it holds is in the error.
    #[error("password file {}: it is not text (UTF-8)", .path.display())]
    PasswordNotText { path: PathBuf },
    /// The password file is not there or cannot be read. The error beneath says why,
    /// and holds nothing of the file.
    #[error("password file {}: it cannot be read: {source}", .path.display())]
    PasswordUnreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The password path is a directory, a FIFO, a device or anything else that is not
    /// a regular file. It is refused before it is opened: reading one may never end.
    #[error("password file {}: it is not a regular file", .path.display())]
    PasswordNotAFile { path: PathBuf },
    /// The password file is longer than `limit` bytes, which is the most that is read.
    #[error("password file {}: it is longer than {limit} bytes", .path.display())]
    PasswordTooLong { path: PathBuf, limit: usize },
    /// The config file is not there or cannot be read.
    #[error("config file {}: it cannot be read: {source}", .path.display())]
    ConfigUnreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The config path is not a regular file. It is refused before it is opened.
    #[error("config file {}: it is not a regular file", .path.display())]
    ConfigNotAFile { path: PathBuf },
    /// The config file is longer than `limit` bytes, which is the most that is read.
    #[error("config file {}: it is longer than {limit} bytes", .path.display())]
    ConfigTooLong { path: PathBuf, limit: usize },
    /// Two profiles' data directories are one directory once every link is followed. A
    /// backup that records no profile is taken to be of the profile whose data directory
    /// it is in, so each profile has to have its own.
    #[error(
        "profiles {} and {} have the same data directory, {}; each profile needs its own",
        profile_dir_name(*.first),
        profile_dir_name(*.second),
        .dir.display()
    )]
    SharedDataDir {
        first: Profile,
        second: Profile,
        dir: PathBuf,
    },
    /// Where a profile's data directory leads cannot be found out: it is a link to
    /// nothing, a link that leads back to itself, or it cannot be looked at.
    #[error(
        "data directory {} of profile {}: where it leads cannot be found out: {source}",
        .dir.display(),
        profile_dir_name(*.profile)
    )]
    DataDirUnresolved {
        profile: Profile,
        dir: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// Two profiles' backups directories are one directory once every link is followed,
    /// though their data directories are not. A backup of an unchanged unit has the same
    /// file names whichever profile takes it, so two daemons that save into one
    /// directory write over each other's metadata. Each profile has to have its own.
    #[error(
        "profiles {} and {} have the same backups directory, {}; each profile needs its own",
        profile_dir_name(*.first),
        profile_dir_name(*.second),
        .dir.display()
    )]
    SharedBackupsDir {
        first: Profile,
        second: Profile,
        dir: PathBuf,
    },
    /// Where a profile's backups directory leads cannot be found out: it is a link to
    /// nothing, a link that leads back to itself, or it cannot be looked at.
    #[error(
        "backups directory {} of profile {}: where it leads cannot be found out: {source}",
        .dir.display(),
        profile_dir_name(*.profile)
    )]
    BackupsDirUnresolved {
        profile: Profile,
        dir: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// The name of the directory, in a profile's data directory, that holds its backups.
pub const BACKUPS_DIR_NAME: &str = "backups";

/// Refuses a provision root under which two profiles' data directories are one directory
/// once every link is followed, or under which two profiles' backups directories are. It
/// looks at all three profiles, whichever one the daemon starts on, because the profile
/// can be switched while the daemon runs and because the other profiles' daemons save
/// their backups under the same root.
///
/// A backups directory may be a link, to a larger disk for one. What is refused is a
/// link that leads where another profile's backups are.
///
/// It reads names and links and nothing else: no directory is made.
fn each_profile_has_its_own_data_dir(provision_root: &Path) -> Result<(), ConfigError> {
    let mut data_dirs: Vec<(Profile, PathBuf)> = Vec::new();
    let mut backups_dirs: Vec<(Profile, PathBuf)> = Vec::new();
    for profile in [Profile::Sim, Profile::Test, Profile::Prod] {
        let dir = profile_data_dir(provision_root, profile);
        let leads_to = match where_it_leads(&dir) {
            Ok(Some(leads_to)) => leads_to,
            Ok(None) => continue,
            Err(source) => {
                return Err(ConfigError::DataDirUnresolved {
                    profile,
                    dir,
                    source,
                })
            }
        };
        if let Some(first) = the_profile_already_at(&data_dirs, &leads_to) {
            return Err(ConfigError::SharedDataDir {
                first,
                second: profile,
                dir: leads_to,
            });
        }
        data_dirs.push((profile, leads_to));

        let backups = dir.join(BACKUPS_DIR_NAME);
        let leads_to = match where_it_leads(&backups) {
            Ok(Some(leads_to)) => leads_to,
            Ok(None) => continue,
            Err(source) => {
                return Err(ConfigError::BackupsDirUnresolved {
                    profile,
                    dir: backups,
                    source,
                })
            }
        };
        if let Some(first) = the_profile_already_at(&backups_dirs, &leads_to) {
            return Err(ConfigError::SharedBackupsDir {
                first,
                second: profile,
                dir: leads_to,
            });
        }
        backups_dirs.push((profile, leads_to));
    }
    Ok(())
}

/// The profile, among those looked at so far, whose directory is `dir`.
fn the_profile_already_at(so_far: &[(Profile, PathBuf)], dir: &Path) -> Option<Profile> {
    so_far
        .iter()
        .find(|(_, its_dir)| its_dir == dir)
        .map(|(profile, _)| *profile)
}

/// The directory at `path` once every link in it is followed, or `None` when nothing is
/// at `path`, not even a link. A directory that is yet to be made is shared with no
/// other profile, because each profile's has its own name under the one root.
fn where_it_leads(path: &Path) -> std::io::Result<Option<PathBuf>> {
    let not_there = match std::fs::canonicalize(path) {
        Ok(real) => return Ok(Some(real)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => e,
        Err(e) => return Err(e),
    };
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(not_there),
    }
}

/// The most of a config file that is read. A config is a few hundred bytes of JSON.
const CONFIG_FILE_LIMIT: usize = 64 * 1024;

/// The most of a password file that is read. A password is one short line; this is far
/// more than one holds.
const PASSWORD_FILE_LIMIT: usize = 1024;

/// What `kxprovd --check-config` reports about a config the daemon would start with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigCheck {
    /// Whether the password differs from what a version that trimmed the password file
    /// loaded. It differs when the file has a space at either edge of the password,
    /// which that version took off and this one sends.
    pub password_differs_from_trimmed: bool,
}

/// The password a password file holds, and whether trimming the file would have given
/// another.
struct LoadedPassword {
    password: String,
    differs_from_trimmed: bool,
}

/// A reason a file cannot be read that has no io error of its own, as one: a link to
/// nothing today, and whatever [`ReadRefused`] gains later.
fn as_io_error(refused: &ReadRefused) -> std::io::Error {
    std::io::Error::other(refused.to_string())
}

/// A link to nothing is reported as a file that cannot be read, with that as the
/// reason.
fn password_refused(path: &Path, refused: ReadRefused) -> ConfigError {
    let path = path.to_path_buf();
    match refused {
        ReadRefused::NotAFile => ConfigError::PasswordNotAFile { path },
        ReadRefused::TooLong { limit } => ConfigError::PasswordTooLong { path, limit },
        ReadRefused::Unreadable(source) => ConfigError::PasswordUnreadable { path, source },
        ReadRefused::TargetGone => ConfigError::PasswordUnreadable {
            path,
            source: as_io_error(&ReadRefused::TargetGone),
        },
        not_yet_known => ConfigError::PasswordUnreadable {
            path,
            source: as_io_error(&not_yet_known),
        },
    }
}

fn config_refused(path: &Path, refused: ReadRefused) -> ConfigError {
    let path = path.to_path_buf();
    match refused {
        ReadRefused::NotAFile => ConfigError::ConfigNotAFile { path },
        ReadRefused::TooLong { limit } => ConfigError::ConfigTooLong { path, limit },
        ReadRefused::Unreadable(source) => ConfigError::ConfigUnreadable { path, source },
        ReadRefused::TargetGone => ConfigError::ConfigUnreadable {
            path,
            source: as_io_error(&ReadRefused::TargetGone),
        },
        not_yet_known => ConfigError::ConfigUnreadable {
            path,
            source: as_io_error(&not_yet_known),
        },
    }
}

/// Reads and checks a password file: a regular file of at most [`PASSWORD_FILE_LIMIT`]
/// bytes of text, holding a password a sign-on can send and at most one line end.
fn load_password(path: &Path) -> Result<LoadedPassword, ConfigError> {
    let bytes = read_regular_file(path, PASSWORD_FILE_LIMIT)
        .map_err(|refused| password_refused(path, refused))?;
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::PasswordNotText {
        path: path.to_path_buf(),
    })?;
    let password = password_in(&text);
    kxtd1232::session::check_password(password).map_err(|rule| ConfigError::Password {
        path: path.to_path_buf(),
        rule,
    })?;
    Ok(LoadedPassword {
        password: password.to_string(),
        differs_from_trimmed: password != text.trim(),
    })
}

/// The password as its file holds it, without the line end that closes the file: one
/// LF, one CR LF, or one CR. Nothing else is taken off, because a space at either edge
/// is part of a password.
fn password_in(file: &str) -> &str {
    let without_lf = file.strip_suffix('\n').unwrap_or(file);
    without_lf.strip_suffix('\r').unwrap_or(without_lf)
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("profile", &self.profile)
            .field("transport", &self.transport)
            .field("provision_root", &self.provision_root)
            .field("data_dir", &self.data_dir)
            .field("timing", &self.timing)
            .field("tokens_path", &self.tokens_path)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Checks what a config has to hold before a daemon may start on it. Loading a
    /// config file runs it, and so does every start.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Timing`] and [`ConfigError::UidsMustDiffer`] as before.
    /// [`ConfigError::SharedDataDir`] when two profiles' data directories under the
    /// provision root are one directory once links are followed, and
    /// [`ConfigError::DataDirUnresolved`] when it cannot be found out where one leads.
    /// [`ConfigError::SharedBackupsDir`] and [`ConfigError::BackupsDirUnresolved`] say the
    /// same of the backups directories inside them.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.timing.validate()?;
        if self.gateway_uid == self.admin_uid {
            return Err(ConfigError::UidsMustDiffer);
        }
        each_profile_has_its_own_data_dir(&self.provision_root)
    }

    pub fn load_from_etc(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::load_and_check(path.as_ref()).map(|(config, _)| config)
    }

    /// Loads the config exactly as [`Self::load_from_etc`] does and reports on it. It
    /// reads files and does nothing else: no directory is made, no socket is bound and
    /// no device is opened.
    pub fn check_etc(path: impl AsRef<Path>) -> Result<ConfigCheck, ConfigError> {
        Self::load_and_check(path.as_ref()).map(|(_, check)| check)
    }

    fn load_and_check(path: &Path) -> Result<(Self, ConfigCheck), ConfigError> {
        let raw = read_regular_file(path, CONFIG_FILE_LIMIT)
            .map_err(|refused| config_refused(path, refused))?;
        let file: EtcConfigFile = serde_json::from_slice(&raw)?;
        let loaded = load_password(&file.password_path)?;
        let check = ConfigCheck {
            password_differs_from_trimmed: loaded.differs_from_trimmed,
        };
        let password = loaded.password;
        let transport = match file.transport {
            TransportKindWire::Sim => TransportKind::Sim,
            TransportKindWire::Serial => TransportKind::Serial,
        };
        let mut timing = Timing::default();
        if let Some(baud) = file.link_baud {
            timing.link_baud = baud;
        }
        if let Some(guard) = file.reply_guard_ms {
            timing.reply_guard_ms = guard;
        }
        let provision_root = file
            .data_dir
            .clone()
            .unwrap_or_else(|| file.provision_root.clone());
        let data_dir = profile_data_dir(&provision_root, file.profile);
        let goliath_target = file
            .goliath_target
            .unwrap_or_else(|| data_dir.join("goliath"));
        let sim_pbx = if transport == TransportKind::Sim {
            Some(Arc::new(Mutex::new(SimPbx::default())))
        } else {
            None
        };
        let signon = match (transport, &file.signon_path) {
            (_, Some(p)) => load_signon(p)?,
            (TransportKind::Serial, None) => return Err(ConfigError::SignOnRequired),
            (TransportKind::Sim, None) => SignOn::default(),
        };
        let gateway_uid = resolve_gateway_uid(file.gateway_uid, &file.gateway_user)?;
        let cfg = Self {
            profile: file.profile,
            transport,
            provision_root,
            data_dir,
            socket_path: file.socket_path,
            password,
            peer_policy: PeerPolicy::new(gateway_uid, file.admin_uid),
            goliath_target,
            serial_device: file.serial_device,
            gateway_uid,
            admin_uid: file.admin_uid,
            daemon_socket_group: file.daemon_socket_group,
            totp_enabled: file.totp_enabled,
            totp_secret_path: file.totp_secret_path,
            timing,
            signon,
            signon_transcript: crate::signon_transcript::TranscriptSwitch::new(
                file.signon_transcript,
            ),
            sim_pbx,
            plan_sweep_every: crate::plan_store::PLAN_SWEEP_EVERY,
            #[cfg(feature = "test-util")]
            sim_smdr_transport: None,
            tokens_path: file.tokens_path,
            admin_password_hash_file: file.admin_password_hash_file,
            smdr_health: file.smdr.health()?,
            smdr: file.smdr,
        };
        cfg.validate()?;
        Ok((cfg, check))
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn sim_test(data_dir: PathBuf, socket_path: PathBuf, peer_uid: u32) -> Self {
        let provision_root = data_dir.clone();
        let profile_dir = profile_data_dir(&provision_root, Profile::Sim);
        Self {
            profile: Profile::Sim,
            transport: TransportKind::Sim,
            provision_root,
            data_dir: profile_dir.clone(),
            socket_path,
            password: kxtd1232_sim::PLACEHOLDER_PASSWORD.to_string(),
            peer_policy: PeerPolicy::new(peer_uid.wrapping_add(1), peer_uid),
            goliath_target: profile_dir.join("goliath"),
            serial_device: PathBuf::from("/dev/kxpbx"),
            gateway_uid: peer_uid.wrapping_add(1),
            admin_uid: peer_uid,
            daemon_socket_group: String::new(),
            totp_enabled: false,
            totp_secret_path: None,
            timing: Timing::default(),
            signon: SignOn::default(),
            signon_transcript: crate::signon_transcript::TranscriptSwitch::default(),
            sim_pbx: Some(Arc::new(Mutex::new(SimPbx::default()))),
            plan_sweep_every: crate::plan_store::PLAN_SWEEP_EVERY,
            #[cfg(feature = "test-util")]
            sim_smdr_transport: None,
            tokens_path: data_dir.join("tokens.json"),
            admin_password_hash_file: data_dir.join("admin-password.hash"),
            smdr: SmdrConfig::default(),
            smdr_health: crate::smdr_health::HealthConfig::default(),
        }
    }

    #[cfg(feature = "test-util")]
    pub fn sim_test_gateway_caller(
        data_dir: PathBuf,
        socket_path: PathBuf,
        gateway_uid: u32,
    ) -> Self {
        let admin_uid = gateway_uid.wrapping_add(1);
        let provision_root = data_dir.clone();
        let profile_dir = profile_data_dir(&provision_root, Profile::Sim);
        Self {
            profile: Profile::Sim,
            transport: TransportKind::Sim,
            provision_root,
            data_dir: profile_dir.clone(),
            socket_path,
            password: kxtd1232_sim::PLACEHOLDER_PASSWORD.to_string(),
            peer_policy: PeerPolicy::new(gateway_uid, admin_uid),
            goliath_target: profile_dir.join("goliath"),
            serial_device: PathBuf::from("/dev/kxpbx"),
            gateway_uid,
            admin_uid,
            daemon_socket_group: String::new(),
            totp_enabled: false,
            totp_secret_path: None,
            timing: Timing::default(),
            signon: SignOn::default(),
            signon_transcript: crate::signon_transcript::TranscriptSwitch::default(),
            sim_pbx: Some(Arc::new(Mutex::new(SimPbx::default()))),
            plan_sweep_every: crate::plan_store::PLAN_SWEEP_EVERY,
            #[cfg(feature = "test-util")]
            sim_smdr_transport: None,
            tokens_path: data_dir.join("tokens.json"),
            admin_password_hash_file: data_dir.join("admin-password.hash"),
            smdr: SmdrConfig::default(),
            smdr_health: crate::smdr_health::HealthConfig::default(),
        }
    }
}
