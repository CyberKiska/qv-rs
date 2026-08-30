use std::collections::BTreeMap;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::bytes::timing_safe_equal;
use crate::v3::digest::{
    begin_representation_entry_digest, digest_hash_frame, HashField, HashFieldValue,
    REPRESENTATION_ENTRY_ID, REPRESENTATION_MANIFEST_ID,
};
use crate::v3::format::{decode_canonical_json, JsonDecoderLimits};

use super::{
    exact_fields, exact_string, fail, map_decoder, member, typed_reference, Cursor, M2Error,
    M2ErrorCode, M2Result, STATUS,
};

pub const HEADER_BYTES: usize = 24;
pub const LOCAL_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
pub const READ_MAXIMUM_BYTES: usize = 1_048_576;
pub const WIRE_MAXIMUM_BYTES: u64 = 17_179_869_184;
const MANIFEST_FIELDS: &[&str] = &["entries", "profile", "salt", "schema", "version"];
const ENTRY_FIELDS: &[&str] = &["digest", "length", "logicalName", "mediaType"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvrpResult<'a> {
    pub conforming_bytes_enabled: bool,
    pub entries: Vec<&'a [u8]>,
    pub manifest: Value,
    pub manifest_bytes: &'a [u8],
    pub manifest_digest: [u8; 64],
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub status: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepresentationManifestResult {
    pub canonical_bytes: Vec<u8>,
    pub digest: [u8; 64],
    pub manifest: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvrpReadAtError;

impl std::fmt::Display for QvrpReadAtError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("exploratory QVRP source read failed")
    }
}

impl std::error::Error for QvrpReadAtError {}

pub trait ExploratoryQvrpReadAt {
    /// Immutable logical length used for allocation-free preflight. The length
    /// and byte content must not change for the lifetime of one validation call.
    fn total_byte_length(&self) -> u64;
    /// Reads exactly `output.len()` bytes at an absolute offset. Implementations
    /// must return zero only for a probe at the declared EOF and must not panic.
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, QvrpReadAtError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvrpValidationResult {
    pub conforming_bytes_enabled: bool,
    pub entry_count: u32,
    pub manifest: Value,
    pub manifest_bytes: Vec<u8>,
    pub manifest_digest: [u8; 64],
    pub operationally_enabled: bool,
    pub aggregate_entry_bytes: u64,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub status: &'static str,
    pub total_byte_length: u64,
}

#[derive(Default)]
struct PathTrie {
    children: BTreeMap<String, PathTrie>,
    terminal: bool,
}

impl PathTrie {
    fn insert(&mut self, value: &str) -> M2Result<()> {
        let mut node = self;
        for segment in value.split('/') {
            if node.terminal {
                return fail(M2ErrorCode::FormatInvalid);
            }
            node = node.children.entry(segment.to_owned()).or_default();
        }
        if node.terminal || !node.children.is_empty() {
            return fail(M2ErrorCode::FormatInvalid);
        }
        node.terminal = true;
        Ok(())
    }
}

fn portable_path(value: &str, exact: &mut PathTrie, folded: &mut PathTrie) -> M2Result<()> {
    if value.is_empty() || value.len() > 1_024 || !value.is_ascii() {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let segments: Vec<_> = value.split('/').collect();
    if segments.len() > 32 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    for segment in &segments {
        let bytes = segment.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 128
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || bytes
                .iter()
                .any(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'.' | b'_' | b'-'))
        {
            return fail(M2ErrorCode::FormatInvalid);
        }
        let stem = segment
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        if matches!(stem.as_str(), "AUX" | "CON" | "NUL" | "PRN")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && matches!(stem.as_bytes()[3], b'1'..=b'9'))
        {
            return fail(M2ErrorCode::FormatInvalid);
        }
    }
    exact.insert(value)?;
    folded.insert(&value.to_ascii_lowercase())
}

fn media_type(value: &Value) -> M2Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let value = value
        .as_str()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    let permitted = |byte: u8| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    };
    let Some((kind, subtype)) = value.split_once('/') else {
        return fail(M2ErrorCode::FormatInvalid);
    };
    if value.len() > 127
        || kind.is_empty()
        || subtype.is_empty()
        || kind.bytes().any(|byte| !permitted(byte))
        || subtype.bytes().any(|byte| !permitted(byte))
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    Ok(())
}

pub fn read_representation_manifest(bytes: &[u8]) -> M2Result<RepresentationManifestResult> {
    let decoded = decode_canonical_json(
        bytes,
        JsonDecoderLimits {
            maximum_array_items: 4_096,
            maximum_bytes: 1_048_552,
            maximum_depth: 4,
            maximum_object_members: 5,
            maximum_string_utf8_bytes: 1_024,
        },
    )
    .map_err(map_decoder)?;
    exact_fields(&decoded.value, MANIFEST_FIELDS)?;
    exact_string(
        &decoded.value,
        "schema",
        "quantum-vault-private-representation-manifest/v3",
    )?;
    exact_string(&decoded.value, "profile", "QV-PRIVATE-REPRESENTATION-v1")?;
    if member(&decoded.value, "version")?.as_u64() != Some(3) {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let salt = member(&decoded.value, "salt")?
        .as_str()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if salt.len() != 64
        || !salt
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let entries = member(&decoded.value, "entries")?
        .as_array()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if entries.is_empty() || entries.len() > 4_096 {
        return fail(if entries.len() > 4_096 {
            M2ErrorCode::ResourceLimit
        } else {
            M2ErrorCode::FormatInvalid
        });
    }
    let mut exact_paths = PathTrie::default();
    let mut folded_paths = PathTrie::default();
    let mut previous_name: Option<&str> = None;
    for entry in entries {
        exact_fields(entry, ENTRY_FIELDS)?;
        let length = member(entry, "length")?
            .as_u64()
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        if length > WIRE_MAXIMUM_BYTES {
            return fail(M2ErrorCode::FormatInvalid);
        }
        let name = member(entry, "logicalName")?
            .as_str()
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        if previous_name.is_some_and(|previous| name <= previous) {
            return fail(M2ErrorCode::FormatInvalid);
        }
        portable_path(name, &mut exact_paths, &mut folded_paths)?;
        previous_name = Some(name);
        media_type(member(entry, "mediaType")?)?;
        typed_reference(member(entry, "digest")?, "representation-entry")?;
    }
    let salt_bytes = hex::decode(salt).map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
    let digest = digest_hash_frame(
        REPRESENTATION_MANIFEST_ID,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId("QV-PRIVATE-REPRESENTATION-v1"),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Octets(&salt_bytes),
            },
            HashField {
                id: 3,
                value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
            },
        ],
    )
    .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
    Ok(RepresentationManifestResult {
        canonical_bytes: decoded.canonical_bytes,
        digest,
        manifest: decoded.value,
    })
}

fn check_cancelled<C: FnMut() -> bool>(cancelled: &mut C) -> M2Result<()> {
    if cancelled() {
        return fail(M2ErrorCode::Cancelled);
    }
    Ok(())
}

fn read_source_once<S, C>(
    source: &mut S,
    offset: u64,
    output: &mut [u8],
    cancelled: &mut C,
) -> M2Result<usize>
where
    S: ExploratoryQvrpReadAt + ?Sized,
    C: FnMut() -> bool,
{
    check_cancelled(cancelled)?;
    if output.len() > READ_MAXIMUM_BYTES {
        return fail(M2ErrorCode::ResourceLimit);
    }
    let read_result = source.read_at(offset, output);
    check_cancelled(cancelled)?;
    let read = read_result.map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
    if read > output.len() {
        return fail(M2ErrorCode::StagingFailed);
    }
    Ok(read)
}

fn read_source_exact<S, C>(
    source: &mut S,
    offset: u64,
    output: &mut [u8],
    cancelled: &mut C,
) -> M2Result<()>
where
    S: ExploratoryQvrpReadAt + ?Sized,
    C: FnMut() -> bool,
{
    if read_source_once(source, offset, output, cancelled)? != output.len() {
        return fail(M2ErrorCode::StagingFailed);
    }
    Ok(())
}

pub fn validate_qvrp_read_at<S, C>(
    source: &mut S,
    mut cancelled: C,
) -> M2Result<QvrpValidationResult>
where
    S: ExploratoryQvrpReadAt + ?Sized,
    C: FnMut() -> bool,
{
    check_cancelled(&mut cancelled)?;
    let total_byte_length = source.total_byte_length();
    if total_byte_length > WIRE_MAXIMUM_BYTES {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if total_byte_length < HEADER_BYTES as u64 {
        return fail(M2ErrorCode::FormatInvalid);
    }

    let mut header = [0_u8; HEADER_BYTES];
    read_source_exact(source, 0, &mut header, &mut cancelled)?;
    let magic = &header[..4];
    let version = u16::from_be_bytes(header[4..6].try_into().expect("exact header"));
    let flags = u16::from_be_bytes(header[6..8].try_into().expect("exact header"));
    let manifest_length = u32::from_be_bytes(header[8..12].try_into().expect("exact header"));
    let entry_count = u32::from_be_bytes(header[12..16].try_into().expect("exact header"));
    let payload_length = u64::from_be_bytes(header[16..24].try_into().expect("exact header"));
    if manifest_length > 1_048_552 || entry_count > 4_096 || payload_length > WIRE_MAXIMUM_BYTES {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if manifest_length == 0 || entry_count == 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let declared_total = (HEADER_BYTES as u64)
        .checked_add(manifest_length as u64)
        .and_then(|value| value.checked_add((entry_count as u64).checked_mul(8)?))
        .and_then(|value| value.checked_add(payload_length))
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if declared_total > WIRE_MAXIMUM_BYTES {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if declared_total != total_byte_length {
        return fail(M2ErrorCode::FormatInvalid);
    }
    if magic != b"QVRP" || version != 1 || flags != 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }

    let mut offset = HEADER_BYTES as u64;
    let manifest_size =
        usize::try_from(manifest_length).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
    let mut manifest_bytes = Zeroizing::new(vec![0_u8; manifest_size]);
    read_source_exact(
        source,
        offset,
        manifest_bytes.as_mut_slice(),
        &mut cancelled,
    )?;
    offset = offset
        .checked_add(manifest_length as u64)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    let representation = read_representation_manifest(manifest_bytes.as_slice())?;
    let entries = member(&representation.manifest, "entries")?
        .as_array()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if entries.len() != entry_count as usize {
        return fail(M2ErrorCode::FormatInvalid);
    }

    check_cancelled(&mut cancelled)?;
    let mut aggregate = 0_u64;
    let mut chunk = Zeroizing::new(vec![0_u8; READ_MAXIMUM_BYTES]);
    for entry in entries {
        check_cancelled(&mut cancelled)?;
        let length = member(entry, "length")?
            .as_u64()
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        aggregate = aggregate
            .checked_add(length)
            .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
        let mut length_prefix = [0_u8; 8];
        read_source_exact(source, offset, &mut length_prefix, &mut cancelled)?;
        offset = offset
            .checked_add(8)
            .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
        if u64::from_be_bytes(length_prefix) != length {
            return fail(M2ErrorCode::FormatInvalid);
        }
        if length
            > declared_total
                .checked_sub(offset)
                .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?
        {
            return fail(M2ErrorCode::FormatInvalid);
        }
        let mut digest = begin_representation_entry_digest(length)
            .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
        let mut remaining = length;
        while remaining != 0 {
            let requested = usize::try_from(remaining.min(READ_MAXIMUM_BYTES as u64))
                .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
            let read = read_source_once(source, offset, &mut chunk[..requested], &mut cancelled)?;
            if read != requested {
                return fail(M2ErrorCode::StagingFailed);
            }
            digest
                .update(&chunk[..read])
                .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
            chunk[..read].fill(0);
            remaining -= read as u64;
            offset = offset
                .checked_add(read as u64)
                .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
        }
        let actual = digest
            .finalize()
            .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
        let expected_hex = member(entry, "digest")?["digestValue"]
            .as_str()
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        let mut expected = [0_u8; 64];
        hex::decode_to_slice(expected_hex, &mut expected)
            .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
        if !timing_safe_equal(&actual, &expected) {
            return fail(M2ErrorCode::FixityFailed);
        }
    }
    if aggregate != payload_length || offset != declared_total {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let mut trailing = [0_u8; 1];
    if read_source_once(source, declared_total, &mut trailing, &mut cancelled)? != 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    Ok(QvrpValidationResult {
        conforming_bytes_enabled: false,
        entry_count,
        manifest: representation.manifest,
        manifest_bytes: representation.canonical_bytes,
        manifest_digest: representation.digest,
        operationally_enabled: false,
        aggregate_entry_bytes: payload_length,
        production_eligible: false,
        release_eligible: false,
        status: STATUS,
        total_byte_length,
    })
}

pub fn read_qvrp(bytes: &[u8]) -> M2Result<QvrpResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let version = reader.u16()?;
    let flags = reader.u16()?;
    let manifest_length = reader.u32()? as usize;
    let entry_count = reader.u32()? as usize;
    let payload_length = reader.u64()?;
    if manifest_length > 1_048_552 || entry_count > 4_096 || payload_length > WIRE_MAXIMUM_BYTES {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if entry_count == 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let declared_total = (HEADER_BYTES as u64)
        .checked_add(manifest_length as u64)
        .and_then(|value| value.checked_add((entry_count as u64).checked_mul(8)?))
        .and_then(|value| value.checked_add(payload_length))
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if declared_total > WIRE_MAXIMUM_BYTES || declared_total > LOCAL_MAXIMUM_BYTES as u64 {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if declared_total != bytes.len() as u64 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    if magic != b"QVRP" || version != 1 || flags != 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let manifest_bytes = reader.bytes(manifest_length)?;
    let decoded = decode_canonical_json(
        manifest_bytes,
        JsonDecoderLimits {
            maximum_array_items: 4_096,
            maximum_bytes: 1_048_552,
            maximum_depth: 4,
            maximum_object_members: 5,
            maximum_string_utf8_bytes: 1_024,
        },
    )
    .map_err(map_decoder)?;
    exact_fields(&decoded.value, MANIFEST_FIELDS)?;
    exact_string(
        &decoded.value,
        "schema",
        "quantum-vault-private-representation-manifest/v3",
    )?;
    exact_string(&decoded.value, "profile", "QV-PRIVATE-REPRESENTATION-v1")?;
    if member(&decoded.value, "version")?.as_u64() != Some(3) {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let salt = member(&decoded.value, "salt")?
        .as_str()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if salt.len() != 64
        || !salt
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let manifest_entries = member(&decoded.value, "entries")?
        .as_array()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if manifest_entries.len() != entry_count {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let mut entries = Vec::with_capacity(entry_count);
    let mut exact_paths = PathTrie::default();
    let mut folded_paths = PathTrie::default();
    let mut previous_name: Option<&str> = None;
    let mut total = 0_u64;
    for entry in manifest_entries {
        exact_fields(entry, ENTRY_FIELDS)?;
        let length = member(entry, "length")?
            .as_u64()
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        total = total
            .checked_add(length)
            .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
        let name = member(entry, "logicalName")?
            .as_str()
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        if previous_name.is_some_and(|previous| name <= previous) {
            return fail(M2ErrorCode::FormatInvalid);
        }
        portable_path(name, &mut exact_paths, &mut folded_paths)?;
        previous_name = Some(name);
        media_type(member(entry, "mediaType")?)?;
        typed_reference(member(entry, "digest")?, "representation-entry")?;
        if reader.u64()? != length {
            return fail(M2ErrorCode::FormatInvalid);
        }
        let entry_bytes = reader.bytes(
            usize::try_from(length).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?,
        )?;
        let digest = digest_hash_frame(
            REPRESENTATION_ENTRY_ID,
            &[
                HashField {
                    id: 1,
                    value: HashFieldValue::AsciiId("QV-REPRESENTATION-ENTRY-BYTES-v1"),
                },
                HashField {
                    id: 2,
                    value: HashFieldValue::Uint64(length),
                },
                HashField {
                    id: 3,
                    value: HashFieldValue::Octets(entry_bytes),
                },
            ],
        )
        .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
        if member(entry, "digest")?["digestValue"].as_str() != Some(hex::encode(digest).as_str()) {
            return fail(M2ErrorCode::FixityFailed);
        }
        entries.push(entry_bytes);
    }
    if total != payload_length {
        return fail(M2ErrorCode::FormatInvalid);
    }
    reader.exhausted()?;
    let salt_bytes = hex::decode(salt).map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
    let manifest_digest = digest_hash_frame(
        REPRESENTATION_MANIFEST_ID,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId("QV-PRIVATE-REPRESENTATION-v1"),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Octets(&salt_bytes),
            },
            HashField {
                id: 3,
                value: HashFieldValue::CanonicalJcs(manifest_bytes),
            },
        ],
    )
    .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
    Ok(QvrpResult {
        conforming_bytes_enabled: false,
        entries,
        manifest: decoded.value,
        manifest_bytes,
        manifest_digest,
        operationally_enabled: false,
        production_eligible: false,
        release_eligible: false,
        status: STATUS,
    })
}
