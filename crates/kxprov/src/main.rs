//! `kxprov`: kx-provision CLI. A1 scope: simulator only, read-only and dry-run.
//!
//! Exit codes: 0 success; 1 runtime error, including a refused plan (for example a table
//! outside the write allow-list) and protocol, frame or login failures; 2 usage error
//! (bad arguments, out-of-range records, invalid field values). Errors print one line,
//! `kxprov: error: ...`, with no backtrace.

use clap::Parser;
use kxprov::backup_verify::{
    check_meta_beside, differing_tables, manifest_lines, meta_lines, refuse_all_zero,
    require_every_table_confirmed, table_ids, verify_file, Verified, VerifyError,
};
use kxprov::cli::{
    BackupCommand, Cli, Command, ModeCommand, SimMarkCommand, StepUpCommand, TokenCommand,
    TransportKind,
};
use kxprov_api::sim_passed_path;
use kxprov_api::SetModeParams;
use kxtd1232::error::NotAllowed;
use kxtd1232::{build_plan, field_patch, Client, Error, Granularity};
use kxtd1232_sim::{SimPbx, SimTransport, PLACEHOLDER_PASSWORD};
mod token_atomic;

use std::path::PathBuf;
use std::process::ExitCode;
use token_atomic::atomic_write_tokens;

/// CLI failure, split by exit code.
#[derive(Debug)]
enum CliError {
    Usage(String),
    Runtime(Error),
    /// A backup that did not pass `backup verify`.
    Backup(String),
}

impl CliError {
    fn code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Runtime(_) | Self::Backup(_) => 1,
        }
    }
}

impl From<VerifyError> for CliError {
    fn from(e: VerifyError) -> Self {
        Self::Backup(e.to_string())
    }
}

impl From<Error> for CliError {
    fn from(e: Error) -> Self {
        match e {
            Error::Field(_) | Error::NotAllowed(NotAllowed::RecordOutOfRange { .. }) => {
                Self::Usage(e.to_string())
            }
            e => Self::Runtime(e),
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(s) | Self::Backup(s) => f.write_str(s),
            Self::Runtime(e) => write!(f, "{e}"),
        }
    }
}

fn check_ranges(cmd: &Command) -> Result<(), CliError> {
    match *cmd {
        Command::Read { kind, first, count } => {
            let limit = kind.records();
            if u32::from(first) + u32::from(count) > u32::from(limit) {
                return Err(CliError::Usage(format!(
                    "records {first}..{} out of range 0..{}",
                    u32::from(first) + u32::from(count) - 1,
                    limit - 1
                )));
            }
        }
        Command::Plan { kind, index, .. } if index >= kind.records() => {
            return Err(CliError::Usage(format!(
                "record {index} out of range 0..{}",
                kind.records() - 1
            )));
        }
        _ => {}
    }
    Ok(())
}

/// Command result plus any close (end-binary) failure, which is always reported.
fn run(cli: &Cli) -> (Result<(), CliError>, Option<Error>) {
    if matches!(cli.cmd, Command::Unlock { .. }) {
        return (unlock_daemon(cli), None);
    }
    if matches!(cli.cmd, Command::Mode { .. }) {
        return (mode_daemon(cli), None);
    }
    if matches!(cli.cmd, Command::StepUp { .. }) {
        return (step_up_daemon(cli), None);
    }
    if matches!(cli.cmd, Command::SimMark { .. }) {
        return (sim_mark(cli), None);
    }
    if matches!(cli.cmd, Command::Token { .. }) {
        return (token_admin(cli), None);
    }
    if let Command::Backup { cmd } = &cli.cmd {
        return (backup(cmd), None);
    }
    if let Err(e) = check_ranges(&cli.cmd) {
        return (Err(e), None);
    }
    let TransportKind::Sim = cli.transport;
    let mut db = kxtd1232_sim::synthetic_db();
    kxtd1232_sim::seed_synthetic_secrets(&mut db);
    let mut c = Client::new(SimTransport::new(SimPbx::new(db, PLACEHOLDER_PASSWORD)));
    if let Err(e) = c.login(PLACEHOLDER_PASSWORD) {
        return (Err(e.into()), None);
    }
    let result = command(&mut c, &cli.cmd);
    // Always try to leave binary mode, and never hide a failure to do so.
    (result, c.end_binary().err())
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The lines `read` prints: `index<TAB>value`, or for a password or code
/// `index<TAB>set`/`not set`, never its digits.
fn read_lines(
    c: &mut Client<SimTransport>,
    kind: kxtd1232::FieldKind,
    first: u16,
    count: u16,
) -> Result<Vec<String>, CliError> {
    let Some((rec_first, rec_count)) = kind.record_span(first, count) else {
        return Err(CliError::Usage("no records to read".into()));
    };
    let raw = c.read_records(kind.table(), rec_first, rec_count)?;
    let Some(slots) = kind.slots_of(&raw, first, count) else {
        return Err(CliError::Runtime(Error::UnexpectedReply(
            "the read came back shorter than asked".into(),
        )));
    };
    slots
        .into_iter()
        .enumerate()
        .map(|(i, slot)| {
            let index = u32::from(first) + i as u32;
            let shown = match kind.is_set(slot) {
                Some(true) => "set".to_owned(),
                Some(false) => "not set".to_owned(),
                None => kind
                    .decode(slot)
                    .map_err(Error::Field)
                    .map_err(CliError::Runtime)?,
            };
            Ok(format!("{index}\t{shown}"))
        })
        .collect()
}

fn command(c: &mut Client<SimTransport>, cmd: &Command) -> Result<(), CliError> {
    match cmd {
        Command::Version => {
            println!("kxprov {}", env!("CARGO_PKG_VERSION"));
            println!("pbx {}", c.version()?);
            println!("build {}", env!("KXPROV_BUILD_HASH"));
        }
        Command::Read { kind, first, count } => {
            for line in read_lines(c, *kind, *first, *count)? {
                println!("{line}");
            }
        }
        Command::Plan { kind, index, value } => {
            let patch = field_patch(*kind, *index, value)?;
            kxtd1232::tables::check_writable_table(kind.table()).map_err(Error::from)?;
            let base = c.read_table(kind.table())?;
            let plan = build_plan(kind.table(), &base, &[patch], Granularity::Chunk)?;
            let diff: Vec<String> = plan.diff().iter().map(|d| json_str(d)).collect();
            println!(
                "{{\"table\": {}, \"writes\": {}, \"diff\": [{}]}}",
                plan.table,
                plan.writes.len(),
                diff.join(", ")
            );
        }
        Command::Unlock { .. }
        | Command::StepUp { .. }
        | Command::Mode { .. }
        | Command::SimMark { .. }
        | Command::Token { .. }
        | Command::Backup { .. } => unreachable!("handled in run()"),
    }
    Ok(())
}

/// The two rules `backup verify` applies only when asked.
#[derive(Clone, Copy)]
struct VerifyRules {
    strict: bool,
    require_meta: bool,
}

/// Runs every check `backup verify` makes on one file. A table that is all zeros is a
/// warning on stderr unless `strict`.
fn verified_backup(
    path: &std::path::Path,
    rules: VerifyRules,
    said: impl Fn(&Verified, &[String]),
) -> Result<Verified, CliError> {
    let verified = verify_file(path)?;
    let meta = check_meta_beside(path, &verified)?;
    said(&verified, &meta_lines(meta));
    if rules.require_meta {
        require_every_table_confirmed(meta)?;
    }
    if rules.strict {
        refuse_all_zero(&verified)?;
    } else if !verified.all_zero.is_empty() {
        eprintln!(
            "kxprov: warning: {}: tables that are all zeros: {}",
            path.display(),
            table_ids(&verified.all_zero)
        );
    }
    Ok(verified)
}

fn backup(cmd: &BackupCommand) -> Result<(), CliError> {
    let BackupCommand::Verify {
        file,
        against,
        strict,
        require_meta,
    } = cmd;
    let rules = VerifyRules {
        strict: *strict,
        require_meta: *require_meta,
    };
    let first = verified_backup(file, rules, |verified, meta| {
        for line in manifest_lines(verified).iter().chain(meta) {
            println!("{line}");
        }
    })?;
    let Some(against) = against else {
        return Ok(());
    };
    let second = verified_backup(against, rules, |verified, meta| {
        println!(
            "against file {} {} {}",
            verified.kind.name(),
            verified.file_bytes,
            verified.file_sha256
        );
        for line in meta {
            println!("against {line}");
        }
    })?;
    let differing = differing_tables(&first, &second);
    if differing.is_empty() {
        println!("against identical");
        Ok(())
    } else {
        println!("against differs {}", table_ids(&differing));
        Err(CliError::Backup(format!(
            "the two backups differ in tables {}",
            table_ids(&differing)
        )))
    }
}

/// `kxprov step-up reset`: asks the daemon, as root, to lift the step-up latch, and
/// says whether it was set.
fn step_up_daemon(cli: &Cli) -> Result<(), CliError> {
    let Command::StepUp {
        cmd: StepUpCommand::Reset,
    } = &cli.cmd
    else {
        return Err(CliError::Usage("step-up".into()));
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Usage(e.to_string()))?;
    rt.block_on(async {
        let mut c = kxprov_api::ApiClient::connect(&cli.socket)
            .await
            .map_err(|e| CliError::Usage(e.to_string()))?;
        let kxprov_api::ResponseResult::StepUpReset(r) = c
            .call(kxprov_api::RequestBody::StepUpReset)
            .await
            .map_err(|e| CliError::Usage(e.to_string()))?
        else {
            return Err(CliError::Usage("unexpected response".into()));
        };
        println!("{{\"was_latched\": {}}}", r.was_latched);
        Ok(())
    })
}

fn mode_daemon(cli: &Cli) -> Result<(), CliError> {
    let Command::Mode { cmd } = &cli.cmd else {
        return Err(CliError::Usage("mode".into()));
    };
    let ModeCommand::Set { mode, profile } = cmd;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Usage(e.to_string()))?;
    rt.block_on(async {
        let mut c = kxprov_api::ApiClient::connect(&cli.socket)
            .await
            .map_err(|e| CliError::Usage(e.to_string()))?;
        let kxprov_api::ResponseResult::SetMode(r) = c
            .call(kxprov_api::RequestBody::SetMode {
                params: SetModeParams {
                    mode: (*mode).into(),
                    profile: (*profile).into(),
                },
            })
            .await
            .map_err(|e| CliError::Usage(e.to_string()))?
        else {
            return Err(CliError::Usage("unexpected response".into()));
        };
        println!(
            "mode={:?} profile={:?} counter={}",
            r.mode, r.profile, r.counter
        );
        Ok(())
    })
}

fn cargo_workspace_root() -> Result<PathBuf, CliError> {
    if let Ok(root) = std::env::var("KXPROV_WORKSPACE") {
        let root = PathBuf::from(root);
        if is_cargo_workspace(&root) {
            return Ok(root);
        }
        return Err(CliError::Usage(format!(
            "KXPROV_WORKSPACE is not a Cargo workspace: {}",
            root.display()
        )));
    }
    let mut dir = std::env::current_dir().map_err(|e| CliError::Usage(e.to_string()))?;
    loop {
        if is_cargo_workspace(&dir) {
            return Ok(dir);
        }
        if !dir.pop() {
            break;
        }
    }
    let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    if is_cargo_workspace(&fallback) {
        return Ok(fallback);
    }
    Err(CliError::Usage(
        "could not find Cargo workspace (set KXPROV_WORKSPACE or run from the repo)".into(),
    ))
}

fn is_cargo_workspace(dir: &std::path::Path) -> bool {
    let manifest = dir.join("Cargo.toml");
    std::fs::read_to_string(manifest)
        .ok()
        .is_some_and(|s| s.contains("[workspace]"))
}

fn sim_mark(cli: &Cli) -> Result<(), CliError> {
    let Command::SimMark { cmd } = &cli.cmd else {
        return Err(CliError::Usage("sim-mark".into()));
    };
    match cmd {
        SimMarkCommand::Status { data_dir } => {
            let path = sim_passed_path(data_dir);
            if !path.exists() {
                println!("marked=false build={}", env!("KXPROV_BUILD_HASH"));
                return Ok(());
            }
            let raw = std::fs::read_to_string(&path).map_err(|e| CliError::Usage(e.to_string()))?;
            let v: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| CliError::Usage(e.to_string()))?;
            let hash = v["build_hash"].as_str().unwrap_or("");
            let marked = hash == env!("KXPROV_BUILD_HASH");
            println!(
                "marked={marked} build={} stored={hash}",
                env!("KXPROV_BUILD_HASH")
            );
            Ok(())
        }
        SimMarkCommand::Write { data_dir } => {
            #[cfg(unix)]
            {
                use nix::unistd::geteuid;
                if !geteuid().is_root() {
                    return Err(CliError::Usage(
                        "sim-mark write requires root (root-owned sim-passed.json)".into(),
                    ));
                }
            }
            let workspace = cargo_workspace_root()?;
            let status = std::process::Command::new("cargo")
                .current_dir(&workspace)
                .args([
                    "test",
                    "-p",
                    "kxtd1232-sim",
                    "-p",
                    "kxprovd",
                    "--lib",
                    "--tests",
                ])
                .status()
                .map_err(|e| CliError::Usage(e.to_string()))?;
            if !status.success() {
                return Err(CliError::Usage("simulator tests failed".into()));
            }
            std::fs::create_dir_all(data_dir).map_err(|e| CliError::Usage(e.to_string()))?;
            let mark = serde_json::json!({
                "build_hash": env!("KXPROV_BUILD_HASH"),
                "marked_at_ms": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
            });
            let bytes =
                serde_json::to_vec_pretty(&mark).map_err(|e| CliError::Usage(e.to_string()))?;
            let path = sim_passed_path(data_dir);
            std::fs::write(&path, bytes).map_err(|e| CliError::Usage(e.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| CliError::Usage(e.to_string()))?;
            }
            println!("sim-mark written for build {}", env!("KXPROV_BUILD_HASH"));
            Ok(())
        }
    }
}

fn token_admin(cli: &Cli) -> Result<(), CliError> {
    let Command::Token { cmd } = &cli.cmd else {
        return Err(CliError::Usage("token".into()));
    };
    match cmd {
        TokenCommand::Rotate { id, tokens_path } => {
            let mut file = read_tokens_file(tokens_path)?;
            let entry = file
                .tokens
                .iter_mut()
                .find(|t| t.id.as_str() == id)
                .ok_or_else(|| CliError::Usage(format!("token id {id} not found")))?;
            let mut secret_bytes = [0u8; 32];
            getrandom::fill(&mut secret_bytes).map_err(|e| CliError::Usage(e.to_string()))?;
            let bearer = hex::encode(secret_bytes);
            entry.secret_hash = kxprov_api::hash_bearer_secret(&bearer);
            entry.revoked = false;
            kxprov_api::validate_tokens_file(&file)
                .map_err(|refused| CliError::Usage(why_the_tokens_file_is_refused(&refused)))?;
            write_tokens_file(tokens_path, &file)?;
            println!("rotated token {id}; new bearer (store securely):\n{bearer}");
            Ok(())
        }
        TokenCommand::SetGateway { id, tokens_path } => {
            let mut file = read_tokens_file(tokens_path)?;
            match file.tokens.iter().find(|token| token.id.as_str() == id) {
                None => return Err(CliError::Usage(format!("token id {id} not found"))),
                Some(token) if token.revoked => {
                    return Err(CliError::Usage(format!("token id {id} is revoked")));
                }
                Some(_) => {}
            }
            file.gateway_token_id = Some(kxprov_api::TokenId(id.clone()));
            kxprov_api::validate_tokens_file(&file)
                .map_err(|refused| CliError::Usage(why_the_tokens_file_is_refused(&refused)))?;
            write_tokens_file(tokens_path, &file)?;
            println!("the gateway token is {id}");
            Ok(())
        }
    }
}

fn read_tokens_file(tokens_path: &std::path::Path) -> Result<kxprov_api::TokensFile, CliError> {
    if !tokens_path.exists() {
        return Err(CliError::Usage("tokens file missing".into()));
    }
    let raw = std::fs::read(tokens_path).map_err(|e| CliError::Usage(e.to_string()))?;
    serde_json::from_slice(&raw).map_err(|e| CliError::Usage(e.to_string()))
}

fn write_tokens_file(
    tokens_path: &std::path::Path,
    file: &kxprov_api::TokensFile,
) -> Result<(), CliError> {
    let data = serde_json::to_vec_pretty(file).map_err(|e| CliError::Usage(e.to_string()))?;
    atomic_write_tokens(tokens_path, &data).map_err(|e| CliError::Usage(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tokens_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| CliError::Usage(e.to_string()))?;
    }
    Ok(())
}

fn why_the_tokens_file_is_refused(refused: &kxprov_api::TokenValidationError) -> String {
    match refused {
        kxprov_api::TokenValidationError::ReservedTokenId => "that token id is reserved".into(),
        kxprov_api::TokenValidationError::GatewayMustNotHoldWrite => {
            "the gateway token must not hold write".into()
        }
    }
}

fn unlock_daemon(cli: &Cli) -> Result<(), CliError> {
    let Command::Unlock { job, reason } = &cli.cmd else {
        return Err(CliError::Usage("unlock".into()));
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Usage(e.to_string()))?;
    rt.block_on(async {
        let mut c = kxprov_api::ApiClient::connect(&cli.socket)
            .await
            .map_err(|e| CliError::Usage(e.to_string()))?;
        c.call(kxprov_api::RequestBody::Unlock {
            params: kxprov_api::UnlockParams {
                job_id: job.clone(),
                reason: reason.clone(),
            },
        })
        .await
        .map_err(|e| CliError::Usage(e.to_string()))?;
        Ok(())
    })
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) if !e.use_stderr() => {
            // --help / --version
            print!("{e}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            let msg = e.to_string();
            let mut lines = msg.lines().map(str::trim).filter(|l| !l.is_empty());
            let first = lines.next().unwrap_or("usage error");
            let mut text = first.strip_prefix("error: ").unwrap_or(first).to_string();
            if text.ends_with(':') {
                if let Some(next) = lines.next() {
                    text = format!("{text} {next}");
                }
            }
            eprintln!("kxprov: error: {text} (see kxprov --help)");
            return ExitCode::from(2);
        }
    };
    let (result, close) = run(&cli);
    let (code, lines) = report(&result, close.as_ref());
    for l in lines {
        eprintln!("{l}");
    }
    ExitCode::from(code)
}

/// Exit code and stderr lines. A close failure is always printed, after the command's own
/// error if there is one, and turns success into exit 1.
fn report(result: &Result<(), CliError>, close: Option<&Error>) -> (u8, Vec<String>) {
    let mut code = 0;
    let mut lines = Vec::new();
    if let Err(e) = result {
        lines.push(format!("kxprov: error: {e}"));
        code = e.code();
    }
    if let Some(e) = close {
        lines.push(format!("kxprov: error: closing session: {e}"));
        if code == 0 {
            code = 1;
        }
    }
    (code, lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_error_is_reported_after_success() {
        let (code, lines) = report(&Ok(()), Some(&Error::EndBinaryHeld));
        assert_eq!(code, 1);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("kxprov: error: closing session: "));
    }

    #[test]
    fn close_error_is_not_hidden_by_command_error() {
        let (code, lines) = report(
            &Err(CliError::Runtime(Error::Timeout)),
            Some(&Error::EndBinaryHeld),
        );
        assert_eq!(code, 1);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("closing session"));
    }

    #[test]
    fn close_is_attempted_and_fails_on_a_dead_link() {
        // A real client whose end-binary cannot be sent: the close error surfaces.
        let mut t = SimTransport::new(SimPbx::default());
        t.drop_link_after_write = true;
        let mut c = Client::with(t, kxtd1232::frame::Access::ReadWrite, Default::default());
        c.login(PLACEHOLDER_PASSWORD).expect("login");
        let _ = c.write(0x25, 0, 0, &[0x41; 16]);
        let close = c.end_binary().err();
        let (code, lines) = report(&Ok(()), close.as_ref());
        assert_eq!(code, 1, "{lines:?}");
    }
}
