//! Disabled V3 keyless audit of explicit local files. Each transparent capsule
//! is authenticated against its own closure and cohort root, never opened or
//! combined. Inputs are reported by position and cohorts by ordinal of first
//! appearance, so the report names no archive, cohort or path.
use anyhow::Result;

use super::super::{CliContext, V3AuditArgs};

pub(super) fn run_v3_audit(args: V3AuditArgs, ctx: CliContext) -> Result<()> {
    #[cfg(unix)]
    {
        unix::audit(args, ctx)
    }
    #[cfg(not(unix))]
    {
        let _ = (args, ctx);
        anyhow::bail!("v3 audit requires a Unix platform")
    }
}

#[cfg(unix)]
mod unix {
    use std::collections::{BTreeMap, HashMap};

    use anyhow::Result;
    use qvault_core::error::{coded, QvCode};
    use qvault_core::v3::m2::{audit_transparent_capsule, M2ErrorCode, RecoveryIntent};
    use serde_json::{json, Value};

    use super::super::super::{CliContext, V3AuditArgs};
    use super::super::v3_inspect::unix::read_artifact;

    const MAXIMUM_CAPSULES: usize = 16;

    struct Cohort {
        pinned: Option<bool>,
        capsules: u64,
        threshold: u64,
        listed: bool,
        seen: BTreeMap<u64, usize>,
    }

    impl Cohort {
        fn report(&self, ordinal: usize) -> Value {
            let present: Vec<u64> = self.seen.keys().copied().collect();
            let missing: Vec<u64> = (0..self.capsules)
                .filter(|index| !self.seen.contains_key(index))
                .collect();
            let repeated: Vec<u64> = self
                .seen
                .iter()
                .filter(|(_, count)| **count > 1)
                .map(|(index, _)| *index)
                .collect();
            json!({
                "cohort": ordinal,
                "pinned": self.pinned,
                "capsules": self.capsules,
                "threshold": self.threshold,
                "inventory": if self.listed { "listed" } else { "absent" },
                "thresholdMet": present.len() as u64 >= self.threshold,
                "present": present,
                "missing": missing,
                "repeated": repeated,
            })
        }
    }

    pub(super) fn audit(args: V3AuditArgs, ctx: CliContext) -> Result<()> {
        if args.capsules.is_empty() || args.capsules.len() > MAXIMUM_CAPSULES {
            return Err(coded(
                QvCode::InvalidSelection,
                format!("supply between 1 and {MAXIMUM_CAPSULES} explicit files"),
            )
            .into());
        }
        let intent = match &args.intent {
            None => None,
            Some(path) => Some(
                read_artifact(path)
                    .and_then(|bytes| RecoveryIntent::from_canonical_json(&bytes, || false).ok())
                    .ok_or_else(|| {
                        coded(
                            QvCode::InvalidSelection,
                            "intent: not a canonical RecoveryIntent",
                        )
                    })?,
            ),
        };
        let mut inputs = Vec::with_capacity(args.capsules.len());
        let mut cohorts: Vec<Cohort> = Vec::new();
        let mut ordinals = HashMap::new();
        for path in &args.capsules {
            let Some(bytes) = read_artifact(path) else {
                inputs.push(json!({ "status": "unreadable" }));
                continue;
            };
            match bytes.get(..4) {
                Some(b"QVCS") => {
                    inputs.push(json!({ "status": "sealed" }));
                    continue;
                }
                Some(b"QVCT") => {}
                _ => {
                    inputs.push(json!({ "status": "invalid" }));
                    continue;
                }
            }
            let audited = match audit_transparent_capsule(&bytes, intent.as_ref(), || false) {
                Ok(audited) => audited,
                Err(error) if error.code() == M2ErrorCode::Cancelled => return Err(error.into()),
                Err(_) => {
                    inputs.push(json!({ "status": "invalid" }));
                    continue;
                }
            };
            let ordinal = *ordinals.entry(audited.cohort_digest).or_insert_with(|| {
                cohorts.push(Cohort {
                    pinned: audited.pinned,
                    capsules: audited.share_count,
                    threshold: audited.share_threshold,
                    listed: audited.listed,
                    seen: BTreeMap::new(),
                });
                cohorts.len() - 1
            });
            *cohorts[ordinal]
                .seen
                .entry(audited.capsule_index)
                .or_default() += 1;
            inputs.push(json!({
                "status": "authentic",
                "cohort": ordinal,
                "capsuleIndex": audited.capsule_index,
            }));
        }
        let pin_matched = intent
            .as_ref()
            .map(|_| cohorts.iter().any(|cohort| cohort.pinned == Some(true)));
        let cohorts: Vec<Value> = cohorts
            .iter()
            .enumerate()
            .map(|(ordinal, cohort)| cohort.report(ordinal))
            .collect();
        if ctx.json {
            let report = json!({
                "command": "v3 audit",
                "ok": true,
                "cliSchemaVersion": 1,
                "status": "exploratory-disabled",
                "conformingBytesEnabled": false,
                "productionEligible": false,
                "inputs": inputs,
                "cohorts": cohorts,
                "pinMatched": pin_matched,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if !ctx.quiet {
            for (position, input) in inputs.iter().enumerate() {
                match input["status"].as_str() {
                    Some("authentic") => println!(
                        "{}: authentic capsule {} of cohort {}",
                        position + 1,
                        input["capsuleIndex"],
                        input["cohort"]
                    ),
                    status => println!("{}: {}", position + 1, status.unwrap_or("unknown")),
                }
            }
            for cohort in &cohorts {
                println!(
                    "cohort {}: {} of {} present, threshold {} {}, missing {}, repeated {}, inventory {}, pinned {}",
                    cohort["cohort"],
                    cohort["present"].as_array().map_or(0, Vec::len),
                    cohort["capsules"],
                    cohort["threshold"],
                    if cohort["thresholdMet"] == true { "met" } else { "not met" },
                    cohort["missing"],
                    cohort["repeated"],
                    cohort["inventory"].as_str().unwrap_or("-"),
                    cohort["pinned"]
                );
            }
        }
        Ok(())
    }
}
