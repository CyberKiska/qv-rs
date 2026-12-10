use anyhow::Result;

use super::{CliContext, Command, V3Command};

mod v3_approval;
mod v3_audit;
#[cfg(unix)]
mod v3_create;
#[cfg(unix)]
mod v3_fs;
mod v3_inspect;
mod v3_restore;

pub(super) fn run(command: Command, ctx: CliContext) -> Result<()> {
    match command {
        Command::V3(args) => match args.command {
            V3Command::AuditApproval(args) => v3_approval::run(args, ctx),
            V3Command::Inspect(args) => v3_inspect::run_v3_inspect(args, ctx),
            V3Command::Audit(args) => v3_audit::run_v3_audit(args, ctx),
            #[cfg(unix)]
            V3Command::Create(args) => v3_create::run_create(args, ctx),
            #[cfg(unix)]
            V3Command::ProvisionKey { config } => v3_create::run_provision_key(&config, ctx),
            #[cfg(unix)]
            V3Command::Rotate { config } => v3_create::run_rotate(&config, ctx),
            #[cfg(unix)]
            V3Command::Reshare { config } => v3_create::run_reshare(&config, ctx),
            #[cfg(unix)]
            V3Command::CheckReshare { config } => v3_create::run_check_reshare(&config, ctx),
            #[cfg(not(unix))]
            V3Command::Create(_)
            | V3Command::ProvisionKey { .. }
            | V3Command::Rotate { .. }
            | V3Command::Reshare { .. }
            | V3Command::CheckReshare { .. } => Err(anyhow::anyhow!(
                "creation is not supported on this platform"
            )),
            V3Command::CleanOrphan { stage } => v3_restore::run_clean_orphan(&stage, ctx),
            V3Command::Restore(args) => v3_restore::run_v3_restore(args, ctx),
            V3Command::Verify(args) => v3_restore::run_v3_verify(args, ctx),
        },
    }
}
