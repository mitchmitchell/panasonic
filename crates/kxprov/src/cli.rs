//! Clap schema shared by the binary and [`crate::cli_defaults`].

use clap::{Parser, Subcommand, ValueEnum};
use kxprov_api::{OperationalMode, Profile, DAEMON_SOCKET, DATA_DIR, TOKENS_JSON};
use kxtd1232::FieldKind;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "kxprov",
    version,
    about = "kx-provision CLI (A1: simulator only)"
)]
pub struct Cli {
    /// Transport. Only the in-process simulator exists in Phase A.
    #[arg(long, value_enum, default_value_t = TransportKind::Sim)]
    pub transport: TransportKind,
    /// Daemon Unix socket (admin commands only).
    #[arg(long, default_value = DAEMON_SOCKET)]
    pub socket: PathBuf,
    #[command(subcommand)]
    pub cmd: Command,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum TransportKind {
    Sim,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Print the CLI version and the PBX version probe.
    Version,
    /// Read typed fields.
    Read {
        /// cid_name, cid_number or ext_name
        kind: FieldKind,
        #[arg(long, default_value_t = 0)]
        first: u16,
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u16).range(1..))]
        count: u16,
    },
    /// Dry-run a typed field edit (no write is ever sent).
    Plan {
        kind: FieldKind,
        index: u16,
        value: String,
    },
    /// Clear the persisted LOCKED state (root admin). Nothing is checked first: find
    /// out what the unit holds, and take a backup, before you unlock.
    Unlock {
        #[arg(long)]
        job: String,
        #[arg(long)]
        reason: String,
    },
    /// The step-up of a web apply (root socket only).
    StepUp {
        #[command(subcommand)]
        cmd: StepUpCommand,
    },
    /// Operational mode and profile (v2.7 F1, root socket only).
    Mode {
        #[command(subcommand)]
        cmd: ModeCommand,
    },
    /// Record simulator test pass for this build hash (v2.7 F1).
    SimMark {
        #[command(subcommand)]
        cmd: SimMarkCommand,
    },
    /// Daemon bearer token admin (root; tokens file 0600).
    Token {
        #[command(subcommand)]
        cmd: TokenCommand,
    },
    /// Backup files, checked offline: no transport and no socket is opened.
    Backup {
        #[command(subcommand)]
        cmd: BackupCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum BackupCommand {
    /// Check a `.wire` or `.dbh` backup and print each table's id, length and SHA-256.
    /// No byte of a table's content is printed.
    Verify {
        /// The backup file. Metadata beside it is checked against it: the same name
        /// ending `.meta`, and `.meta.json` beside an off-site copy.
        file: PathBuf,
        /// A second backup, given the same checks and then compared table by table.
        /// Exit 1 if any table differs.
        #[arg(long)]
        against: Option<PathBuf>,
        /// Make a table that is all zeros an error instead of a warning.
        #[arg(long)]
        strict: bool,
        /// Fail unless the metadata beside each file confirms every table (`meta
        /// matches`). Use it on a backup the daemon made.
        #[arg(long)]
        require_meta: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum TokenCommand {
    /// Replace a token secret (prints new bearer once).
    Rotate {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = TOKENS_JSON)]
        tokens_path: PathBuf,
    },
    /// Name the token the web gateway presents (gateway_token_id). The token must be in
    /// the file, not revoked, not the approver, and hold neither write nor approve.
    SetGateway {
        id: String,
        #[arg(long, default_value = TOKENS_JSON)]
        tokens_path: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum StepUpCommand {
    /// Lift the latch that too many wrong web passwords set, and forget every count of
    /// wrong passwords. Find out who was guessing before you do: the daemon's audit
    /// names every session that tried.
    Reset,
}

#[derive(Subcommand, Debug)]
pub enum ModeCommand {
    Set {
        #[arg(long, value_enum)]
        mode: OperationalModeCli,
        #[arg(long, value_enum)]
        profile: ProfileCli,
    },
}

#[derive(Subcommand, Debug)]
pub enum SimMarkCommand {
    /// Run simulator crate tests and write sim-mark.json on success.
    Write {
        #[arg(long, default_value = DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Show whether the current build hash is marked.
    Status {
        #[arg(long, default_value = DATA_DIR)]
        data_dir: PathBuf,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum OperationalModeCli {
    Testing,
    Production,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ProfileCli {
    Sim,
    Test,
    Prod,
}

impl From<OperationalModeCli> for OperationalMode {
    fn from(v: OperationalModeCli) -> Self {
        match v {
            OperationalModeCli::Testing => OperationalMode::Testing,
            OperationalModeCli::Production => OperationalMode::Production,
        }
    }
}

impl From<ProfileCli> for Profile {
    fn from(v: ProfileCli) -> Self {
        match v {
            ProfileCli::Sim => Profile::Sim,
            ProfileCli::Test => Profile::Test,
            ProfileCli::Prod => Profile::Prod,
        }
    }
}
