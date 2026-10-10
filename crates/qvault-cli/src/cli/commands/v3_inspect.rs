//! Disabled V3 pre-open classification of explicit local files. It reads the
//! clear outer framing only: no key, provider, digest or inner parsing, so a
//! sealed capsule shows nothing but an allowlist of outer facts.
use anyhow::Result;

use super::super::{CliContext, V3InspectArgs};

pub(super) fn run_v3_inspect(args: V3InspectArgs, ctx: CliContext) -> Result<()> {
    #[cfg(unix)]
    {
        unix::inspect(args, ctx)
    }
    #[cfg(not(unix))]
    {
        let _ = (args, ctx);
        anyhow::bail!("v3 inspect requires a Unix platform")
    }
}

#[cfg(unix)]
mod unix {
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf};

    use anyhow::Result;
    use qvault_core::error::{coded, QvCode};
    use qvault_core::v3::m2::{
        read_qvcs_structure, read_qvct_structure, M2Error, M2ErrorCode, M2Result,
    };
    use serde_json::{json, Value};

    use super::super::super::{CliContext, V3InspectArgs};

    const MAXIMUM_ARTIFACTS: usize = 16;
    const MAXIMUM_ARTIFACT_BYTES: u64 = 17 * 1024 * 1024;
    const SEALED_SUITE_ID: &str = "QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1";

    /// Whole bytes of a regular file: no symbolic-link component and no more
    /// than the local carrier bound. `None` is reported as `unreadable`.
    fn read_artifact(path: &Path) -> Option<Vec<u8>> {
        let absolute = std::path::absolute(path).ok()?;
        let mut cursor = PathBuf::new();
        for component in absolute.components() {
            match component {
                Component::RootDir => cursor.push(Component::RootDir),
                Component::Normal(part) => {
                    cursor.push(part);
                    if fs::symlink_metadata(&cursor).ok()?.file_type().is_symlink() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        let before = fs::symlink_metadata(&absolute).ok()?;
        if !before.file_type().is_file() || before.len() > MAXIMUM_ARTIFACT_BYTES {
            return None;
        }
        let file = File::open(&absolute).ok()?;
        let opened = file.metadata().ok()?;
        if !opened.is_file()
            || opened.dev() != before.dev()
            || opened.ino() != before.ino()
            || opened.len() > MAXIMUM_ARTIFACT_BYTES
        {
            return None;
        }
        let mut bytes = Vec::with_capacity(usize::try_from(opened.len()).ok()?);
        file.take(MAXIMUM_ARTIFACT_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        (bytes.len() as u64 == opened.len()).then_some(bytes)
    }

    /// A framing failure with a public class is a result; any other error is not.
    fn framing_failure(carrier: &str, error: M2Error) -> Result<Value> {
        match error.code() {
            code @ (M2ErrorCode::FormatInvalid
            | M2ErrorCode::ResourceLimit
            | M2ErrorCode::UnsupportedGeneration
            | M2ErrorCode::UnsupportedSuite) => {
                Ok(json!({ "kind": "invalid", "carrier": carrier, "reason": code.as_str() }))
            }
            _ => Err(error.into()),
        }
    }

    fn classify(bytes: &[u8]) -> Result<Value> {
        let length = bytes.len();
        match bytes.get(..4) {
            Some(b"QVCS") => match read_qvcs_structure(bytes) {
                Ok(structure) => Ok(json!({
                    "kind": "sealed-capsule",
                    "carrier": "qvcs",
                    "formatGeneration": 3,
                    "suiteId": SEALED_SUITE_ID,
                    "paddedSizeClassId": structure.padded_size_class_id,
                    "recordCount": structure.records.len(),
                    "byteLength": length,
                    "innerMetadata": "hidden-until-opened",
                    "recipientKeyPrivacy": "not-established",
                })),
                Err(error) => framing_failure("qvcs", error),
            },
            Some(b"QVCT") => {
                let structure: M2Result<u64> = read_qvct_structure(bytes);
                match structure {
                    Ok(inner_capsule_length) => Ok(json!({
                        "kind": "transparent-capsule",
                        "carrier": "qvct",
                        "formatGeneration": 3,
                        "innerCapsuleLength": inner_capsule_length,
                        "byteLength": length,
                        "innerMetadata": "public",
                    })),
                    Err(error) => framing_failure("qvct", error),
                }
            }
            _ => Ok(json!({ "kind": "unsupported" })),
        }
    }

    fn describe(artifact: &Value) -> String {
        let text = |name: &str| artifact[name].as_str().unwrap_or("-").to_owned();
        match artifact["kind"].as_str() {
            Some("sealed-capsule") => format!(
                "sealed capsule, {} bytes, padded size class {}, {} record(s)",
                artifact["byteLength"], artifact["paddedSizeClassId"], artifact["recordCount"]
            ),
            Some("transparent-capsule") => format!(
                "transparent capsule, {} bytes, public inner capsule of {} bytes",
                artifact["byteLength"], artifact["innerCapsuleLength"]
            ),
            Some("invalid") => format!("invalid {} framing: {}", text("carrier"), text("reason")),
            Some(other) => other.to_owned(),
            None => "unknown".to_owned(),
        }
    }

    pub(super) fn inspect(args: V3InspectArgs, ctx: CliContext) -> Result<()> {
        if args.artifacts.is_empty() || args.artifacts.len() > MAXIMUM_ARTIFACTS {
            return Err(coded(
                QvCode::InvalidSelection,
                format!("supply between 1 and {MAXIMUM_ARTIFACTS} explicit artifacts"),
            )
            .into());
        }
        let mut artifacts = Vec::with_capacity(args.artifacts.len());
        for path in &args.artifacts {
            artifacts.push(match read_artifact(path) {
                Some(bytes) => classify(&bytes)?,
                None => json!({ "kind": "unreadable" }),
            });
        }
        if ctx.json {
            let report = json!({
                "command": "v3 inspect",
                "ok": true,
                "cliSchemaVersion": 1,
                "status": "exploratory-disabled",
                "conformingBytesEnabled": false,
                "productionEligible": false,
                "artifacts": artifacts,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if !ctx.quiet {
            for (index, artifact) in artifacts.iter().enumerate() {
                println!("{}: {}", index + 1, describe(artifact));
            }
        }
        Ok(())
    }
}
