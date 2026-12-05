use super::super::{CliContext, V3ApprovalArgs};
use anyhow::Result;

#[cfg(unix)]
pub(super) fn run(args: V3ApprovalArgs, ctx: CliContext) -> Result<()> {
    use super::v3_restore::read_bounded_control;
    use anyhow::{anyhow, ensure};
    use qvault_core::v3::auth::{
        governed_approval::{audit_governed_approval, PROFILE},
        qsig,
    };
    fn digest(pin: &str) -> Result<[u8; 64]> {
        ensure!(
            pin.len() == 128
                && pin
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "digest must be 128 lowercase hex digits"
        );
        qvault_core::bytes::from_hex(pin)?
            .try_into()
            .map_err(|_| anyhow!("invalid pin"))
    }
    ensure!(
        args.profile == PROFILE,
        "audit requires the named local approval profile"
    );
    ensure!(
        args.response.len() <= 2,
        "audit supports at most two responses"
    );
    let state = read_bounded_control(&args.state, "state", 16_384)?;
    let cp = read_bounded_control(&args.checkpoint, "checkpoint", 8_192)?;
    let responses = args
        .response
        .iter()
        .map(|p| read_bounded_control(p, "response", qsig::MAXIMUM_BYTES as u64))
        .collect::<Result<Vec<_>>>()?;
    let responses: Vec<_> = responses.iter().map(|b| b.as_slice()).collect();
    let report = audit_governed_approval(
        &args.profile,
        &state,
        &digest(&args.expected_state_digest)?,
        &cp,
        &digest(&args.current_checkpoint_digest)?,
        args.current_epoch,
        &responses,
    )?;
    let ok = report.signature_rule_satisfied != Some(false);
    if ctx.json {
        let mut value = serde_json::to_value(report)?;
        value["command"] = "v3 audit-approval".into();
        value["cliSchemaVersion"] = 1.into();
        value["ok"] = ok.into();
        if !ok {
            value["qvCode"] = "POLICY_NOT_SATISFIED".into();
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else if !ctx.quiet {
        println!(
            "{}",
            match report.signature_rule_satisfied {
                None => "Governed state identity matches; integrity-only checkpoint.",
                Some(true) => "Detached governed-state signature rule satisfied.",
                Some(false) => "Detached governed-state signature rule unsatisfied.",
            }
        );
    }
    if ok {
        Ok(())
    } else {
        Err(super::super::reported_exit(1))
    }
}

#[cfg(not(unix))]
pub(super) fn run(_args: V3ApprovalArgs, _ctx: CliContext) -> Result<()> {
    anyhow::bail!("approval audit requires Unix file inputs")
}
