use anyhow::Result;

use super::{CliContext, Command};

mod approval;
mod audit;
#[cfg(unix)]
mod create;
#[cfg(unix)]
mod files;
mod inspect;
mod restore;

pub(super) fn run(command: Command, ctx: CliContext) -> Result<()> {
    // Even keyless audit/inspection can hold a complete transparent share.
    // Harden before opening any input, including ordinary recovery and fd 3.
    #[cfg(unix)]
    if matches!(
        command,
        Command::Inspect(_)
            | Command::Audit(_)
            | Command::Restore(_)
            | Command::Verify(_)
            | Command::Create(_)
            | Command::ProvisionKey { .. }
            | Command::Rotate { .. }
            | Command::Reshare { .. }
    ) {
        use anyhow::Context;
        use qvault_directory::process;

        process::disable_core_dumps().context("process: core files cannot be disabled")?;
        process::record_termination_signals()
            .context("process: termination signals cannot be recorded")?;
    }

    match command {
        Command::AuditApproval(args) => approval::run(args, ctx),
        Command::Inspect(args) => inspect::run_inspect(args, ctx),
        Command::Audit(args) => audit::run_audit(args, ctx),
        #[cfg(unix)]
        Command::Create(args) => create::run_create(args, ctx),
        #[cfg(unix)]
        Command::ProvisionKey { config } => create::run_provision_key(&config, ctx),
        #[cfg(unix)]
        Command::Rotate { config } => create::run_rotate(&config, ctx),
        #[cfg(unix)]
        Command::Reshare { config } => create::run_reshare(&config, ctx),
        #[cfg(unix)]
        Command::CheckReshare { config } => create::run_check_reshare(&config, ctx),
        #[cfg(not(unix))]
        Command::Create(_)
        | Command::ProvisionKey { .. }
        | Command::Rotate { .. }
        | Command::Reshare { .. }
        | Command::CheckReshare { .. } => Err(anyhow::anyhow!(
            "creation is not supported on this platform"
        )),
        Command::CleanOrphan { stage } => restore::run_clean_orphan(&stage, ctx),
        Command::Restore(args) => restore::run_restore(args, ctx),
        Command::Verify(args) => restore::run_verify(args, ctx),
    }
}
