use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

mod commands;
mod errors;

use errors::{command_name_from_args, json_requested, reported_exit};
pub use errors::{emit_error, exit_code};

#[derive(Parser)]
#[command(
    name = "qvault-cli",
    version,
    about = "Experimental Quantum Vault V3 reader"
)]
struct Cli {
    #[arg(long, global = true, help = "Emit cliSchemaVersion:1 JSON")]
    json: bool,
    #[arg(long, global = true, help = "Suppress non-error text output")]
    quiet: bool,
    #[arg(long = "no-color", global = true)]
    no_color: bool,
    #[arg(long, global = true)]
    color: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    V3(V3Args),
}

#[derive(Parser)]
struct V3Args {
    #[command(subcommand)]
    command: V3Command,
}

/// Disabled V3 lane. Nothing here enables conforming bytes or production.
#[derive(Subcommand)]
enum V3Command {
    Inspect(V3InspectArgs),
    /// Authenticate transparent capsules without a key and account for their cohorts.
    Audit(V3AuditArgs),
    /// Audit detached signatures on a separately pinned governed state.
    AuditApproval(V3ApprovalArgs),
    /// Create a kit from an absolute canonical JSON configuration, in the JavaScript creator's
    /// grammar; the owner-key secret is read from fd 3.
    Create(V3CreateArgs),
    /// Provision a protected ML-KEM-1024 key: {"keyBackupOutput": "/abs/key.p8"} writes the
    /// backup sealed under the fd-3 secret, its public-key reference and its public key.
    ProvisionKey {
        /// Absolute canonical JSON configuration.
        #[arg(long)]
        config: PathBuf,
    },
    /// Reseal one owner-key capsule to another key: {"capsule", "intent", "keyBackup", "keyRef",
    /// "newPublicKey", "output"}. The capsule key's secret is read from fd 3.
    Rotate {
        /// Absolute canonical JSON configuration.
        #[arg(long)]
        config: PathBuf,
    },
    /// Reshare a personal transparent threshold archive into another geometry. The owner's
    /// ML-DSA-87 PKCS#8 DER key, read from fd 3, signs the continuity receipt.
    Reshare {
        /// Absolute canonical JSON configuration.
        #[arg(long)]
        config: PathBuf,
    },
    /// Verify a reshare continuity receipt against both pins and the owner's public key.
    CheckReshare {
        /// Absolute canonical JSON configuration.
        #[arg(long)]
        config: PathBuf,
    },
    /// Remove one abandoned Rust restore or creation stage after its writer exits.
    CleanOrphan {
        /// Exact versioned stage path inside its private output directory.
        #[arg(long)]
        stage: PathBuf,
    },
    Restore(V3RestoreArgs),
    Verify(V3VerifyArgs),
}

#[derive(Parser)]
struct V3CreateArgs {
    #[arg(long, value_parser = ["large"], help = "Stream one transparent 2-of-3 kit through private disk scratch")]
    resource_profile: Option<String>,
    #[arg(
        long,
        value_enum,
        help = "Custody of the capsules; owner-key by default"
    )]
    custody: Option<Custody>,
    #[arg(
        long,
        help = "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1 or QV-PERSONAL-TRANSPARENT-INVENTORY-v1 \
                (transparent, one directory per capsule), or QV-PERSONAL-MULTI-ENTRY-v1"
    )]
    profile: Option<String>,
    #[arg(long, help = "Absolute canonical JSON configuration")]
    config: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum Custody {
    OwnerKey,
    DistinctCustodian,
    Transparent,
}

#[derive(Parser)]
struct V3ApprovalArgs {
    #[arg(long)]
    profile: String,
    #[arg(long)]
    state: PathBuf,
    #[arg(long)]
    expected_state_digest: String,
    #[arg(long)]
    checkpoint: PathBuf,
    #[arg(long)]
    current_checkpoint_digest: String,
    #[arg(long)]
    current_epoch: u64,
    /// One detached QSIG per submitted family (at most two).
    #[arg(long)]
    response: Vec<PathBuf>,
}

#[derive(Parser)]
struct V3InspectArgs {
    #[arg(
        long = "artifact",
        num_args = 1..,
        required = true,
        help = "Explicit files to classify from their clear outer framing, one to sixteen; no \
                directory discovery or symbolic-link component (on macOS use /private/tmp, not \
                /tmp)"
    )]
    artifacts: Vec<PathBuf>,
}

#[derive(Parser)]
struct V3AuditArgs {
    #[arg(long, value_parser = ["large"], help = "Authenticate larger transparent capsules using bounded reads")]
    resource_profile: Option<String>,
    #[arg(
        long = "capsule",
        num_args = 1..,
        required = true,
        help = "Explicit files to audit, one to sixteen; transparent capsules are authenticated, \
                never opened; no directory discovery or symbolic-link component (on macOS use \
                /private/tmp, not /tmp)"
    )]
    capsules: Vec<PathBuf>,
    #[arg(
        long,
        help = "Optional independently retained canonical RecoveryIntent to compare cohorts with"
    )]
    intent: Option<PathBuf>,
}

#[derive(Parser)]
struct V3RestoreArgs {
    #[arg(long, value_parser = ["large"], help = "Opt into larger single-entry recovery with encrypted disk scratch")]
    resource_profile: Option<String>,
    #[arg(
        long = "capsule",
        num_args = 1..,
        required = true,
        help = "Explicit capsule files, two to sixteen of one kind; no directory discovery or \
                symbolic-link component (on macOS use /private/tmp, not /tmp)"
    )]
    capsules: Vec<PathBuf>,
    #[arg(
        long,
        help = "Independently retained canonical RecoveryIntent (the cohort pin)"
    )]
    intent: PathBuf,
    #[arg(
        long,
        help = "New output file in a directory private to its owner; never replaced"
    )]
    output: PathBuf,
    #[arg(
        long,
        help = "Publish all authenticated entry names in a new private directory at --output"
    )]
    output_directory: bool,
    #[arg(
        long = "key-backup",
        help = "Sealed capsules: a protected key backup (198-byte RFC 5958 container), one to \
                three times, paired by order with --key-ref; fd 3 carries one secret line per \
                key, 64 lowercase hexadecimal characters and a newline"
    )]
    key_backup: Vec<PathBuf>,
    #[arg(
        long = "key-ref",
        help = "Sealed capsules: canonical public-key reference of an opening key, as many \
                times as --key-backup"
    )]
    key_ref: Vec<PathBuf>,
    #[cfg(feature = "deterministic-test-vectors")]
    #[arg(
        long = "unprotected-test-seed-stdin",
        help = "TEST ONLY: read an unprotected 86-byte seed-only key from stdin"
    )]
    unprotected_test_seed_stdin: bool,
}

/// The recovery drill: the restore inputs without an output.
#[derive(Parser)]
struct V3VerifyArgs {
    #[arg(long, value_parser = ["large"], help = "Opt into larger single-entry recovery with encrypted disk scratch")]
    resource_profile: Option<String>,
    #[arg(
        long = "capsule",
        num_args = 1..,
        required = true,
        help = "Explicit capsule files, one to sixteen of one kind (one lets a custodian confirm \
                their own); no directory discovery or symbolic-link component (on macOS use \
                /private/tmp, not /tmp)"
    )]
    capsules: Vec<PathBuf>,
    #[arg(
        long,
        help = "Independently retained canonical RecoveryIntent (the cohort pin)"
    )]
    intent: PathBuf,
    #[arg(
        long = "key-backup",
        help = "Sealed capsules: a protected key backup (198-byte RFC 5958 container), one to \
                three times, paired by order with --key-ref; fd 3 carries one secret line per \
                key, 64 lowercase hexadecimal characters and a newline"
    )]
    key_backup: Vec<PathBuf>,
    #[arg(
        long = "key-ref",
        help = "Sealed capsules: canonical public-key reference of an opening key, as many \
                times as --key-backup"
    )]
    key_ref: Vec<PathBuf>,
    #[cfg(feature = "deterministic-test-vectors")]
    #[arg(
        long = "unprotected-test-seed-stdin",
        help = "TEST ONLY: read an unprotected 86-byte seed-only key from stdin"
    )]
    unprotected_test_seed_stdin: bool,
}

#[derive(Clone, Copy)]
struct CliContext {
    json: bool,
    quiet: bool,
}

pub fn main() -> Result<()> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if json_requested() {
                let report = serde_json::json!({
                    "command": command_name_from_args(),
                    "ok": false,
                    "cliSchemaVersion": 1,
                    "qvCode": "USAGE",
                    "error": error.to_string()
                });
                println!("{}", serde_json::to_string_pretty(&report)?);
                std::process::exit(error.exit_code());
            }
            error.exit();
        }
    };
    let ctx = CliContext {
        json: cli.json,
        quiet: cli.quiet,
    };
    let _color_flags_accepted = (cli.color, cli.no_color);
    commands::run(cli.command, ctx)
}
