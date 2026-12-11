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
    use std::path::{Path, PathBuf};

    use anyhow::Result;
    use qvault_core::error::{coded, QvCode};
    use qvault_core::v3::m2::{
        audit_transparent_capsule, verify_qvct_source, AuditedCapsule,
        ExploratoryImmutableByteSource, LargeRecoveryAdmission, M2Error, M2ErrorCode, M2Result,
        RecoveryIntent, LARGE_CARRIER_BYTES,
    };
    use qvault_directory::process;
    use serde_json::{json, Value};

    use super::super::super::{CliContext, V3AuditArgs};
    use super::super::v3_fs::{
        open_regular, read_bounded_control, refuse, FileIdentity, FileSource,
    };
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

    enum Observation {
        Authentic(AuditedCapsule),
        Other(&'static str),
    }

    fn membership(result: M2Result<AuditedCapsule>) -> Result<Observation> {
        match result {
            Ok(audited) => Ok(Observation::Authentic(audited)),
            Err(error) if error.code() == M2ErrorCode::Cancelled => Err(error.into()),
            Err(_) => Ok(Observation::Other("invalid")),
        }
    }

    fn ordinary(path: &Path, intent: Option<&RecoveryIntent>) -> Result<Observation> {
        let Some(bytes) = read_artifact(path) else {
            return Ok(Observation::Other("unreadable"));
        };
        match bytes.get(..4) {
            Some(b"QVCS") => Ok(Observation::Other("sealed")),
            Some(b"QVCT") => membership(audit_transparent_capsule(&bytes, intent, || false)),
            _ => Ok(Observation::Other("invalid")),
        }
    }

    struct LargeInputs {
        sources: Vec<Option<(FileSource, FileIdentity)>>,
        admission: Option<LargeRecoveryAdmission>,
    }

    impl LargeInputs {
        fn open(paths: &[PathBuf]) -> Result<Self> {
            let mut lengths = Vec::new();
            let mut sources = Vec::with_capacity(paths.len());
            for path in paths {
                let held = match open_regular(path, "capsule", u64::MAX) {
                    Ok((file, identity)) => {
                        if identity.length > LARGE_CARRIER_BYTES {
                            return Err(refuse("resource-limit: large audit carrier length"));
                        }
                        if identity.length > 0 {
                            lengths.push(identity.length);
                        }
                        Some((FileSource::new(file, identity.length), identity))
                    }
                    Err(_) => None,
                };
                sources.push(held);
            }
            // Admission bounds the sum of all nonempty, held positions before reading their bytes.
            let admission = if lengths.is_empty() {
                None
            } else {
                Some(LargeRecoveryAdmission::from_lengths(&lengths)?)
            };
            Ok(Self { sources, admission })
        }

        fn observe(
            &mut self,
            index: usize,
            intent: Option<&RecoveryIntent>,
        ) -> Result<Observation> {
            let Some((source, identity)) = self.sources[index].as_mut() else {
                return Ok(Observation::Other("unreadable"));
            };
            let mut magic = [0; 4];
            let observation = match source.read_at(0, &mut magic) {
                Err(_) => return Ok(Observation::Other("unreadable")),
                Ok(4) if &magic == b"QVCS" => Observation::Other("sealed"),
                Ok(4) if &magic == b"QVCT" => {
                    let admission = self
                        .admission
                        .ok_or_else(|| refuse("large audit admission missing"))?;
                    let result =
                        verify_qvct_source(source, admission, process::termination_requested)
                            .and_then(|verified| {
                                verified.audited_membership(intent, process::termination_requested)
                            });
                    if source.read_failed() {
                        return Ok(Observation::Other("unreadable"));
                    }
                    membership(result)?
                }
                _ => Observation::Other("invalid"),
            };
            Ok(match source.identity() {
                Ok(after) if after == *identity => observation,
                Ok(_) => Observation::Other("invalid"),
                Err(_) => Observation::Other("unreadable"),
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
        let mut held = if args.resource_profile.is_some() {
            process::record_termination_signals()?;
            Some(LargeInputs::open(&args.capsules)?)
        } else {
            None
        };
        let intent = match &args.intent {
            None => None,
            Some(path) => Some(
                if held.is_some() {
                    read_bounded_control(
                        path,
                        "intent",
                        RecoveryIntent::MAXIMUM_ENCODED_BYTES as u64,
                    )
                    .ok()
                } else {
                    read_artifact(path).map(zeroize::Zeroizing::new)
                }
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
        for (index, path) in args.capsules.iter().enumerate() {
            if held.is_some() && process::termination_requested() {
                return Err(M2Error::new(M2ErrorCode::Cancelled).into());
            }
            let observed = match &mut held {
                Some(inputs) => inputs.observe(index, intent.as_ref())?,
                None => ordinary(path, intent.as_ref())?,
            };
            let audited = match observed {
                Observation::Authentic(audited) => audited,
                Observation::Other(status) => {
                    inputs.push(json!({ "status": status }));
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
        if held.is_some() && process::termination_requested() {
            return Err(M2Error::new(M2ErrorCode::Cancelled).into());
        }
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
