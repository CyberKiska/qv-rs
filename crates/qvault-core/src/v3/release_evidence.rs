use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Formatter};

use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

use super::digest::{
    digest_hash_frame, HashField, HashFieldValue, BUILD_ARTIFACT_ID, DIGEST_ALGORITHM_ID,
    PACKAGE_OBJECT_ID,
};
use super::format::{decode_canonical_json, JsonDecoderLimits};

pub const STATUS: &str = "exploratory-disabled";
pub const CARRIER_PROFILE: &str = "QV-RELEASE-EVIDENCE-CARRIER-v1";
pub const BUILD_ARTIFACT_PROFILE: &str = "QV-BUILD-ARTIFACT-BYTES-v1";
pub const PREFIX_BYTES: usize = 24;
pub const MAXIMUM_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAXIMUM_ENTRY_COUNT: usize = 69_631;
pub const MAXIMUM_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;
pub const MAXIMUM_OBJECT_BYTES: usize = 1024 * 1024;
pub const MAXIMUM_RESOURCE_BYTES: usize = 16 * 1024 * 1024;
pub const MAXIMUM_CARRIER_BYTES: usize =
    PREFIX_BYTES + MAXIMUM_MANIFEST_BYTES + MAXIMUM_PAYLOAD_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseEvidenceErrorCode {
    InvalidMagic,
    UnsupportedVersion,
    ResourceLimit,
    Truncated,
    ManifestInvalid,
    EntryCountMismatch,
    PayloadLengthMismatch,
    BuildArtifactIdentityMismatch,
    PackageObjectIdentityMismatch,
    MissingGraphReference,
    MissingGraphRoot,
    GraphCycle,
    GraphNotClosed,
}

impl ReleaseEvidenceErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidMagic => "INVALID_RELEASE_CARRIER_MAGIC",
            Self::UnsupportedVersion => "INVALID_RELEASE_CARRIER_VERSION",
            Self::ResourceLimit => "RELEASE_GRAPH_RESOURCE_LIMIT",
            Self::Truncated => "TRUNCATED_RELEASE_CARRIER",
            Self::ManifestInvalid => "INVALID_RELEASE_CARRIER_MANIFEST",
            Self::EntryCountMismatch => "RELEASE_CARRIER_ENTRY_COUNT_MISMATCH",
            Self::PayloadLengthMismatch => "RELEASE_CARRIER_PAYLOAD_LENGTH_MISMATCH",
            Self::BuildArtifactIdentityMismatch => "BUILD_ARTIFACT_IDENTITY_MISMATCH",
            Self::PackageObjectIdentityMismatch => "PACKAGE_OBJECT_IDENTITY_MISMATCH",
            Self::MissingGraphReference => "MISSING_RELEASE_GRAPH_REFERENCE",
            Self::MissingGraphRoot => "MISSING_RELEASE_GRAPH_ROOT",
            Self::GraphCycle => "RELEASE_GRAPH_CYCLE",
            Self::GraphNotClosed => "RELEASE_GRAPH_NOT_CLOSED",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::InvalidMagic => "V3 release-evidence carrier magic is invalid",
            Self::UnsupportedVersion => "V3 release-evidence carrier version is unsupported",
            Self::ResourceLimit => "V3 release-evidence resource limit exceeded",
            Self::Truncated => "V3 release-evidence carrier is truncated or has trailing bytes",
            Self::ManifestInvalid => "V3 release-evidence manifest is invalid",
            Self::EntryCountMismatch => "V3 release-evidence entry count mismatch",
            Self::PayloadLengthMismatch => "V3 release-evidence payload length mismatch",
            Self::BuildArtifactIdentityMismatch => "V3 build-artifact identity mismatch",
            Self::PackageObjectIdentityMismatch => "V3 package-object identity mismatch",
            Self::MissingGraphReference => "V3 release-evidence graph reference is missing",
            Self::MissingGraphRoot => "V3 release-evidence graph root is missing",
            Self::GraphCycle => "V3 release-evidence graph contains a cycle",
            Self::GraphNotClosed => "V3 release-evidence graph is not transitively closed",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseEvidenceError {
    code: ReleaseEvidenceErrorCode,
}

impl ReleaseEvidenceError {
    pub const fn new(code: ReleaseEvidenceErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> ReleaseEvidenceErrorCode {
        self.code
    }
}

impl Display for ReleaseEvidenceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for ReleaseEvidenceError {}

pub type ReleaseEvidenceResult<T> = Result<T, ReleaseEvidenceError>;

fn fail<T>(code: ReleaseEvidenceErrorCode) -> ReleaseEvidenceResult<T> {
    Err(ReleaseEvidenceError::new(code))
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TypedReference {
    digest: [u8; 64],
    digest_hex: String,
    object_type: String,
}

impl TypedReference {
    fn key(&self) -> String {
        format!("{}:{}", self.object_type, self.digest_hex)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryKind {
    Object,
    Resource,
}

#[derive(Clone, Debug)]
struct ManifestEntry {
    byte_length: usize,
    kind: EntryKind,
    reference: TypedReference,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseEvidenceReport {
    pub entries: usize,
    pub object_records: usize,
    pub resource_records: usize,
    pub relationships_valid: bool,
    pub release_evidence_established: bool,
    pub conforming_v3_bytes_enabled: bool,
    pub production_eligible: bool,
    pub status: &'static str,
}

fn exact_keys(map: &Map<String, Value>, expected: &[&str]) -> bool {
    let actual = map.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = expected.iter().copied().collect::<BTreeSet<_>>();
    actual == expected
}

fn u16_at(bytes: &[u8], offset: usize) -> ReleaseEvidenceResult<u16> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::Truncated))?;
    Ok(u16::from_be_bytes(value.try_into().map_err(|_| {
        ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::Truncated)
    })?))
}

fn u32_at(bytes: &[u8], offset: usize) -> ReleaseEvidenceResult<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::Truncated))?;
    Ok(u32::from_be_bytes(value.try_into().map_err(|_| {
        ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::Truncated)
    })?))
}

fn u64_at(bytes: &[u8], offset: usize) -> ReleaseEvidenceResult<u64> {
    let value = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::Truncated))?;
    Ok(u64::from_be_bytes(value.try_into().map_err(|_| {
        ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::Truncated)
    })?))
}

fn parse_reference(value: &Value) -> ReleaseEvidenceResult<TypedReference> {
    let map = value
        .as_object()
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
    if !exact_keys(map, &["digestAlgorithm", "digestValue", "objectType"])
        || map.get("digestAlgorithm").and_then(Value::as_str) != Some(DIGEST_ALGORITHM_ID)
    {
        return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
    }
    let digest_hex = map
        .get("digestValue")
        .and_then(Value::as_str)
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
    let digest = hex::decode(digest_hex)
        .ok()
        .and_then(|value| <[u8; 64]>::try_from(value).ok())
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
    if hex::encode(digest) != digest_hex {
        return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
    }
    let object_type = map
        .get("objectType")
        .and_then(Value::as_str)
        .filter(|value| valid_ascii_id(value))
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
    Ok(TypedReference {
        digest,
        digest_hex: digest_hex.to_owned(),
        object_type: object_type.to_owned(),
    })
}

fn valid_ascii_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
}

fn valid_portable_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value.is_ascii()
        && !value.contains('\\')
        && value.split('/').all(|segment| {
            let stem = segment
                .split('.')
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase();
            let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || (stem.len() == 4
                    && (stem.starts_with("COM") || stem.starts_with("LPT"))
                    && matches!(stem.as_bytes()[3], b'1'..=b'9'));
            !segment.is_empty()
                && !matches!(segment, "." | "..")
                && !segment.ends_with('.')
                && !reserved
                && segment.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'@' | b'+' | b'.' | b'-')
                })
        })
}

fn parse_manifest(value: &Value) -> ReleaseEvidenceResult<(TypedReference, Vec<ManifestEntry>)> {
    let map = value
        .as_object()
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
    if !exact_keys(
        map,
        &[
            "carrierProfile",
            "entries",
            "format",
            "generation",
            "rootReference",
        ],
    ) || map.get("carrierProfile").and_then(Value::as_str) != Some(CARRIER_PROFILE)
        || map.get("format").and_then(Value::as_str)
            != Some("quantum-vault-v3-release-evidence-carrier-manifest/v1")
        || map.get("generation").and_then(Value::as_u64) != Some(3)
    {
        return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
    }
    let root =
        parse_reference(map.get("rootReference").ok_or_else(|| {
            ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid)
        })?)?;
    if root.object_type != "release-evidence-snapshot" {
        return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
    }
    let values = map
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
    if values.is_empty() || values.len() > MAXIMUM_ENTRY_COUNT {
        return fail(ReleaseEvidenceErrorCode::ResourceLimit);
    }
    let mut entries = Vec::with_capacity(values.len());
    let mut previous_path: Option<&str> = None;
    let mut folded_paths = BTreeSet::new();
    let mut references = BTreeSet::new();
    for value in values {
        let entry = value
            .as_object()
            .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
        if !exact_keys(
            entry,
            &["byteLength", "kind", "mediaType", "path", "reference"],
        ) {
            return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
        }
        let byte_length = entry
            .get("byteLength")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
        let kind = match entry.get("kind").and_then(Value::as_str) {
            Some("object") => EntryKind::Object,
            Some("resource") => EntryKind::Resource,
            _ => return fail(ReleaseEvidenceErrorCode::ManifestInvalid),
        };
        let maximum_bytes = match kind {
            EntryKind::Object => MAXIMUM_OBJECT_BYTES,
            EntryKind::Resource => MAXIMUM_RESOURCE_BYTES,
        };
        if byte_length > maximum_bytes {
            return fail(ReleaseEvidenceErrorCode::ResourceLimit);
        }
        let media_type = entry.get("mediaType").and_then(Value::as_str);
        if media_type
            != Some(match kind {
                EntryKind::Object => "application/json",
                EntryKind::Resource => "application/octet-stream",
            })
        {
            return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
        }
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .filter(|value| valid_portable_path(value))
            .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
        if previous_path.is_some_and(|previous| previous >= path)
            || !folded_paths.insert(path.to_ascii_lowercase())
        {
            return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
        }
        previous_path = Some(path);
        let reference = parse_reference(entry.get("reference").ok_or_else(|| {
            ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid)
        })?)?;
        if (kind == EntryKind::Resource) != (reference.object_type == "build-artifact")
            || !references.insert(reference.key())
        {
            return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
        }
        entries.push(ManifestEntry {
            byte_length,
            kind,
            reference,
        });
    }
    if !references.contains(&root.key()) {
        return fail(ReleaseEvidenceErrorCode::MissingGraphRoot);
    }
    Ok((root, entries))
}

fn collect_references(value: &Value, output: &mut BTreeSet<String>) -> ReleaseEvidenceResult<()> {
    match value {
        Value::Array(values) => {
            for value in values {
                collect_references(value, output)?;
            }
        }
        Value::Object(map) => {
            if exact_keys(map, &["digestAlgorithm", "digestValue", "objectType"])
                && map.get("digestAlgorithm").and_then(Value::as_str) == Some(DIGEST_ALGORITHM_ID)
            {
                output.insert(parse_reference(value)?.key());
            } else {
                for value in map.values() {
                    collect_references(value, output)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn visit_graph(
    key: &str,
    dependencies: &BTreeMap<String, BTreeSet<String>>,
    active: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
) -> ReleaseEvidenceResult<()> {
    if visited.contains(key) {
        return Ok(());
    }
    if !active.insert(key.to_owned()) {
        return fail(ReleaseEvidenceErrorCode::GraphCycle);
    }
    let next = dependencies.get(key).ok_or_else(|| {
        ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::MissingGraphReference)
    })?;
    for dependency in next {
        visit_graph(dependency, dependencies, active, visited)?;
    }
    active.remove(key);
    visited.insert(key.to_owned());
    Ok(())
}

pub fn verify_release_evidence_carrier(
    bytes: &[u8],
) -> ReleaseEvidenceResult<ReleaseEvidenceReport> {
    if bytes.len() > MAXIMUM_CARRIER_BYTES {
        return fail(ReleaseEvidenceErrorCode::ResourceLimit);
    }
    if bytes.len() < PREFIX_BYTES {
        return fail(ReleaseEvidenceErrorCode::Truncated);
    }
    if bytes.get(..4) != Some(b"QVRE") {
        return fail(ReleaseEvidenceErrorCode::InvalidMagic);
    }
    if u16_at(bytes, 4)? != 1 || u16_at(bytes, 6)? != 0 {
        return fail(ReleaseEvidenceErrorCode::UnsupportedVersion);
    }
    let manifest_length = usize::try_from(u32_at(bytes, 8)?)
        .map_err(|_| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ResourceLimit))?;
    let declared_entries = usize::try_from(u32_at(bytes, 12)?)
        .map_err(|_| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ResourceLimit))?;
    let payload_length = usize::try_from(u64_at(bytes, 16)?)
        .map_err(|_| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ResourceLimit))?;
    if manifest_length == 0
        || manifest_length > MAXIMUM_MANIFEST_BYTES
        || declared_entries == 0
        || declared_entries > MAXIMUM_ENTRY_COUNT
        || payload_length > MAXIMUM_PAYLOAD_BYTES
    {
        return fail(ReleaseEvidenceErrorCode::ResourceLimit);
    }
    let payload_offset = PREFIX_BYTES
        .checked_add(manifest_length)
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ResourceLimit))?;
    let expected_length = payload_offset
        .checked_add(payload_length)
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ResourceLimit))?;
    if expected_length != bytes.len() {
        return fail(ReleaseEvidenceErrorCode::Truncated);
    }
    let manifest_bytes = bytes
        .get(PREFIX_BYTES..payload_offset)
        .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::Truncated))?;
    let decoded = decode_canonical_json(
        manifest_bytes,
        JsonDecoderLimits {
            maximum_bytes: MAXIMUM_MANIFEST_BYTES,
            maximum_depth: 24,
            ..JsonDecoderLimits::default()
        },
    )
    .map_err(|_| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid))?;
    let (root, entries) = parse_manifest(&decoded.value)?;
    if entries.len() != declared_entries {
        return fail(ReleaseEvidenceErrorCode::EntryCountMismatch);
    }
    let declared_payload = entries.iter().try_fold(0_usize, |total, entry| {
        total
            .checked_add(entry.byte_length)
            .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ResourceLimit))
    })?;
    if declared_payload != payload_length {
        return fail(ReleaseEvidenceErrorCode::PayloadLengthMismatch);
    }

    let mut offset = payload_offset;
    let mut dependencies = BTreeMap::new();
    let available = entries
        .iter()
        .map(|entry| entry.reference.key())
        .collect::<BTreeSet<_>>();
    let mut object_records = 0;
    let mut resource_records = 0;
    for entry in &entries {
        let end = offset
            .checked_add(entry.byte_length)
            .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ResourceLimit))?;
        let payload = bytes
            .get(offset..end)
            .ok_or_else(|| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::Truncated))?;
        let (actual_digest, references) = match entry.kind {
            EntryKind::Resource => {
                resource_records += 1;
                let digest = digest_hash_frame(
                    BUILD_ARTIFACT_ID,
                    &[
                        HashField {
                            id: 1,
                            value: HashFieldValue::AsciiId(BUILD_ARTIFACT_PROFILE),
                        },
                        HashField {
                            id: 2,
                            value: HashFieldValue::Octets(payload),
                        },
                    ],
                )
                .map_err(|_| ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ResourceLimit))?;
                (digest, BTreeSet::new())
            }
            EntryKind::Object => {
                object_records += 1;
                let object = decode_canonical_json(
                    payload,
                    JsonDecoderLimits {
                        maximum_bytes: 1024 * 1024,
                        maximum_depth: 24,
                        ..JsonDecoderLimits::default()
                    },
                )
                .map_err(|_| {
                    ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid)
                })?;
                if object.value.get("objectType").and_then(Value::as_str)
                    != Some(entry.reference.object_type.as_str())
                {
                    return fail(ReleaseEvidenceErrorCode::ManifestInvalid);
                }
                let digest = digest_hash_frame(
                    PACKAGE_OBJECT_ID,
                    &[
                        HashField {
                            id: 1,
                            value: HashFieldValue::AsciiId(&entry.reference.object_type),
                        },
                        HashField {
                            id: 2,
                            value: HashFieldValue::CanonicalJcs(&object.canonical_bytes),
                        },
                    ],
                )
                .map_err(|_| {
                    ReleaseEvidenceError::new(ReleaseEvidenceErrorCode::ManifestInvalid)
                })?;
                let mut references = BTreeSet::new();
                collect_references(&object.value, &mut references)?;
                (digest, references)
            }
        };
        if actual_digest.ct_eq(&entry.reference.digest).unwrap_u8() != 1 {
            return fail(match entry.kind {
                EntryKind::Resource => ReleaseEvidenceErrorCode::BuildArtifactIdentityMismatch,
                EntryKind::Object => ReleaseEvidenceErrorCode::PackageObjectIdentityMismatch,
            });
        }
        if references
            .iter()
            .any(|reference| !available.contains(reference))
        {
            return fail(ReleaseEvidenceErrorCode::MissingGraphReference);
        }
        dependencies.insert(entry.reference.key(), references);
        offset = end;
    }
    if offset != bytes.len() {
        return fail(ReleaseEvidenceErrorCode::Truncated);
    }
    let mut visited = BTreeSet::new();
    visit_graph(
        &root.key(),
        &dependencies,
        &mut BTreeSet::new(),
        &mut visited,
    )?;
    if visited != available {
        return fail(ReleaseEvidenceErrorCode::GraphNotClosed);
    }
    Ok(ReleaseEvidenceReport {
        entries: entries.len(),
        object_records,
        resource_records,
        relationships_valid: true,
        release_evidence_established: false,
        conforming_v3_bytes_enabled: false,
        production_eligible: false,
        status: STATUS,
    })
}
