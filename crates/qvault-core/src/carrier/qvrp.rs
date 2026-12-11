use std::collections::BTreeMap;

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::timing_safe_equal;
use crate::digest::{
    begin_representation_entry_digest, digest_hash_frame, HashField, HashFieldValue,
    RepresentationEntryDigest, REPRESENTATION_ENTRY_ID, REPRESENTATION_MANIFEST_ID,
};
use crate::format::{decode_canonical_json, JsonDecoderLimits};
use crate::manifest::jcs::canonicalize_json_to_bytes;

use super::{
    exact_fields, exact_string, fail, map_decoder, member, typed_reference, CarrierError,
    CarrierErrorCode, CarrierResult, Cursor, STATUS,
};

pub const HEADER_BYTES: usize = 24;
pub const LOCAL_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
pub const READ_MAXIMUM_BYTES: usize = 1_048_576;
pub const WIRE_MAXIMUM_BYTES: u64 = 17_179_869_184;
/// Advertised recovery cap for the complete encoded QVRP: header,
/// canonical manifest, entry-length prefixes, and entry bytes together.
/// The larger wire ceiling remains available only to nonqualifying experiments.
pub const ADVERTISED_TOTAL_MAXIMUM_BYTES: u64 = 8_388_608;
/// Coarse entry-byte bound; the complete encoded-stream cap is also mandatory.
pub const ADVERTISED_AGGREGATE_ENTRY_MAXIMUM_BYTES: u64 = ADVERTISED_TOTAL_MAXIMUM_BYTES;
const _: () = assert!(ADVERTISED_TOTAL_MAXIMUM_BYTES == LOCAL_MAXIMUM_BYTES as u64);
const _: () = assert!(ADVERTISED_TOTAL_MAXIMUM_BYTES < WIRE_MAXIMUM_BYTES);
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
        formatter.write_str("QVRP source read failed")
    }
}

impl std::error::Error for QvrpReadAtError {}

pub trait QvrpReadAt {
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

fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::Null => {}
        Value::Bool(inner) => inner.zeroize(),
        Value::Number(_) => *value = Value::Null,
        Value::String(inner) => inner.zeroize(),
        Value::Array(inner) => {
            for nested in inner.iter_mut() {
                zeroize_json_value(nested);
            }
            inner.clear();
        }
        Value::Object(inner) => {
            for (mut key, mut nested) in std::mem::take(inner) {
                key.zeroize();
                zeroize_json_value(&mut nested);
            }
        }
    }
}

impl Zeroize for QvrpValidationResult {
    fn zeroize(&mut self) {
        self.conforming_bytes_enabled.zeroize();
        self.entry_count.zeroize();
        zeroize_json_value(&mut self.manifest);
        self.manifest_bytes.zeroize();
        self.manifest_digest.zeroize();
        self.operationally_enabled.zeroize();
        self.aggregate_entry_bytes.zeroize();
        self.production_eligible.zeroize();
        self.release_eligible.zeroize();
        self.total_byte_length.zeroize();
    }
}

pub(crate) fn enforce_advertised_recovery_total(total: u64) -> CarrierResult<()> {
    if total == 0 || total > ADVERTISED_TOTAL_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    Ok(())
}

pub(crate) fn enforce_advertised_recovery_aggregate(aggregate: u64) -> CarrierResult<()> {
    if aggregate > ADVERTISED_AGGREGATE_ENTRY_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    Ok(())
}

pub(crate) struct QvrpStreamValidator {
    aggregate_entry_bytes: u64,
    current_entry_digest: Option<RepresentationEntryDigest>,
    current_entry_remaining: u64,
    entry_index: usize,
    expected_total_bytes: u64,
    header: [u8; HEADER_BYTES],
    header_offset: usize,
    manifest_bytes: Zeroizing<Vec<u8>>,
    manifest_offset: usize,
    offset: u64,
    prefix: [u8; 8],
    prefix_offset: usize,
    representation: Option<RepresentationManifestResult>,
    declared_entry_count: u32,
    declared_payload_length: u64,
}

impl QvrpStreamValidator {
    pub(crate) fn new(expected_total_bytes: u64) -> CarrierResult<Self> {
        if expected_total_bytes < HEADER_BYTES as u64 {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        if expected_total_bytes > WIRE_MAXIMUM_BYTES {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        Ok(Self {
            aggregate_entry_bytes: 0,
            current_entry_digest: None,
            current_entry_remaining: 0,
            entry_index: 0,
            expected_total_bytes,
            header: [0_u8; HEADER_BYTES],
            header_offset: 0,
            manifest_bytes: Zeroizing::new(Vec::new()),
            manifest_offset: 0,
            offset: 0,
            prefix: [0_u8; 8],
            prefix_offset: 0,
            representation: None,
            declared_entry_count: 0,
            declared_payload_length: 0,
        })
    }

    fn parse_header(&mut self) -> CarrierResult<()> {
        let manifest_length =
            u32::from_be_bytes(self.header[8..12].try_into().expect("exact header"));
        self.declared_entry_count =
            u32::from_be_bytes(self.header[12..16].try_into().expect("exact header"));
        self.declared_payload_length =
            u64::from_be_bytes(self.header[16..24].try_into().expect("exact header"));
        if manifest_length > 1_048_552
            || self.declared_entry_count > 4_096
            || self.declared_payload_length > WIRE_MAXIMUM_BYTES
        {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        if &self.header[..4] != b"QVRP"
            || u16::from_be_bytes(self.header[4..6].try_into().expect("exact header")) != 1
            || u16::from_be_bytes(self.header[6..8].try_into().expect("exact header")) != 0
            || manifest_length == 0
            || self.declared_entry_count == 0
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let declared_total = (HEADER_BYTES as u64)
            .checked_add(u64::from(manifest_length))
            .and_then(|value| {
                value.checked_add(u64::from(self.declared_entry_count).checked_mul(8)?)
            })
            .and_then(|value| value.checked_add(self.declared_payload_length))
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if declared_total > WIRE_MAXIMUM_BYTES {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        if declared_total != self.expected_total_bytes {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        self.manifest_bytes = Zeroizing::new(vec![0_u8; manifest_length as usize]);
        Ok(())
    }

    fn parse_manifest(&mut self) -> CarrierResult<()> {
        let representation = read_representation_manifest(self.manifest_bytes.as_slice())?;
        let entries = member(&representation.manifest, "entries")?
            .as_array()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if entries.len() != self.declared_entry_count as usize {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        self.representation = Some(representation);
        Ok(())
    }

    fn begin_entry(&mut self) -> CarrierResult<()> {
        let representation = self
            .representation
            .as_ref()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let entry = member(&representation.manifest, "entries")?
            .as_array()
            .and_then(|entries| entries.get(self.entry_index))
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let length = member(entry, "length")?
            .as_u64()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if u64::from_be_bytes(self.prefix) != length {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        self.aggregate_entry_bytes = self
            .aggregate_entry_bytes
            .checked_add(length)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        self.current_entry_digest = Some(
            begin_representation_entry_digest(length)
                .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
        );
        self.current_entry_remaining = length;
        self.prefix.fill(0);
        self.prefix_offset = 0;
        if length == 0 {
            self.finish_entry()?;
        }
        Ok(())
    }

    fn finish_entry(&mut self) -> CarrierResult<()> {
        let representation = self
            .representation
            .as_ref()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let entry = member(&representation.manifest, "entries")?
            .as_array()
            .and_then(|entries| entries.get(self.entry_index))
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let actual = self
            .current_entry_digest
            .take()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
            .finalize()
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let expected_hex = member(entry, "digest")?["digestValue"]
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let mut expected = [0_u8; 64];
        hex::decode_to_slice(expected_hex, &mut expected)
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if !timing_safe_equal(&actual, &expected) {
            return fail(CarrierErrorCode::FixityFailed);
        }
        self.entry_index = self
            .entry_index
            .checked_add(1)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        Ok(())
    }

    pub(crate) fn push(
        &mut self,
        bytes: &[u8],
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        if bytes.is_empty() || bytes.len() > READ_MAXIMUM_BYTES {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        let end = self
            .offset
            .checked_add(
                u64::try_from(bytes.len())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            )
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if end > self.expected_total_bytes {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let mut cursor = 0_usize;
        while cursor < bytes.len() {
            check_cancelled(cancel)?;
            if self.header_offset < self.header.len() {
                let count = (bytes.len() - cursor).min(self.header.len() - self.header_offset);
                self.header[self.header_offset..self.header_offset + count]
                    .copy_from_slice(&bytes[cursor..cursor + count]);
                self.header_offset += count;
                cursor += count;
                if self.header_offset == self.header.len() {
                    self.parse_header()?;
                }
                continue;
            }
            if self.manifest_offset < self.manifest_bytes.len() {
                let count =
                    (bytes.len() - cursor).min(self.manifest_bytes.len() - self.manifest_offset);
                self.manifest_bytes[self.manifest_offset..self.manifest_offset + count]
                    .copy_from_slice(&bytes[cursor..cursor + count]);
                self.manifest_offset += count;
                cursor += count;
                if self.manifest_offset == self.manifest_bytes.len() {
                    self.parse_manifest()?;
                }
                continue;
            }
            if self.entry_index >= self.declared_entry_count as usize {
                return fail(CarrierErrorCode::FormatInvalid);
            }
            if self.current_entry_digest.is_none() {
                let count = (bytes.len() - cursor).min(self.prefix.len() - self.prefix_offset);
                self.prefix[self.prefix_offset..self.prefix_offset + count]
                    .copy_from_slice(&bytes[cursor..cursor + count]);
                self.prefix_offset += count;
                cursor += count;
                if self.prefix_offset == self.prefix.len() {
                    self.begin_entry()?;
                }
                continue;
            }
            let count = usize::try_from(
                self.current_entry_remaining
                    .min((bytes.len() - cursor) as u64),
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            if count == 0 {
                return fail(CarrierErrorCode::FormatInvalid);
            }
            self.current_entry_digest
                .as_mut()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
                .update(&bytes[cursor..cursor + count])
                .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            self.current_entry_remaining -= count as u64;
            cursor += count;
            if self.current_entry_remaining == 0 {
                self.finish_entry()?;
            }
        }
        self.offset = end;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> CarrierResult<QvrpValidationResult> {
        if self.offset != self.expected_total_bytes
            || self.header_offset != self.header.len()
            || self.manifest_offset != self.manifest_bytes.len()
            || self.entry_index != self.declared_entry_count as usize
            || self.current_entry_digest.is_some()
            || self.current_entry_remaining != 0
            || self.prefix_offset != 0
            || self.aggregate_entry_bytes != self.declared_payload_length
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let representation = self
            .representation
            .take()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        Ok(QvrpValidationResult {
            conforming_bytes_enabled: false,
            entry_count: self.declared_entry_count,
            manifest: representation.manifest,
            manifest_bytes: representation.canonical_bytes,
            manifest_digest: representation.digest,
            operationally_enabled: false,
            aggregate_entry_bytes: self.aggregate_entry_bytes,
            production_eligible: false,
            release_eligible: false,
            status: STATUS,
            total_byte_length: self.expected_total_bytes,
        })
    }
}

#[derive(Default)]
struct PathTrie {
    children: BTreeMap<String, PathTrie>,
    terminal: bool,
}

impl PathTrie {
    fn insert(&mut self, value: &str) -> CarrierResult<()> {
        let mut node = self;
        for segment in value.split('/') {
            if node.terminal {
                return fail(CarrierErrorCode::FormatInvalid);
            }
            node = node.children.entry(segment.to_owned()).or_default();
        }
        if node.terminal || !node.children.is_empty() {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        node.terminal = true;
        Ok(())
    }
}

fn portable_path(value: &str, exact: &mut PathTrie, folded: &mut PathTrie) -> CarrierResult<()> {
    validate_portable_entry_name(value)?;
    exact.insert(value)?;
    folded.insert(&value.to_ascii_lowercase())
}

/// Validate one decoded logical name with the wire profile before any filesystem use.
pub fn validate_portable_entry_name(value: &str) -> CarrierResult<()> {
    if value.is_empty() || value.len() > 1_024 || !value.is_ascii() {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let segments: Vec<_> = value.split('/').collect();
    if segments.len() > 32 {
        return fail(CarrierErrorCode::FormatInvalid);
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
            return fail(CarrierErrorCode::FormatInvalid);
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
            return fail(CarrierErrorCode::FormatInvalid);
        }
    }
    Ok(())
}

/// Validate the nullable JSON media type of a private entry.
pub fn validate_entry_media_type(value: &Value) -> CarrierResult<()> {
    if value.is_null() {
        return Ok(());
    }
    let value = value
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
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
        return fail(CarrierErrorCode::FormatInvalid);
    };
    if value.len() > 127
        || kind.is_empty()
        || subtype.is_empty()
        || kind.bytes().any(|byte| !permitted(byte))
        || subtype.bytes().any(|byte| !permitted(byte))
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    Ok(())
}

pub fn read_representation_manifest(bytes: &[u8]) -> CarrierResult<RepresentationManifestResult> {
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
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let salt = member(&decoded.value, "salt")?
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if salt.len() != 64
        || !salt
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let entries = member(&decoded.value, "entries")?
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if entries.is_empty() || entries.len() > 4_096 {
        return fail(if entries.len() > 4_096 {
            CarrierErrorCode::ResourceLimit
        } else {
            CarrierErrorCode::FormatInvalid
        });
    }
    let mut exact_paths = PathTrie::default();
    let mut folded_paths = PathTrie::default();
    let mut previous_name: Option<&str> = None;
    for entry in entries {
        exact_fields(entry, ENTRY_FIELDS)?;
        let length = member(entry, "length")?
            .as_u64()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if length > WIRE_MAXIMUM_BYTES {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let name = member(entry, "logicalName")?
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if previous_name.is_some_and(|previous| name <= previous) {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        portable_path(name, &mut exact_paths, &mut folded_paths)?;
        previous_name = Some(name);
        validate_entry_media_type(member(entry, "mediaType")?)?;
        typed_reference(member(entry, "digest")?, "representation-entry")?;
    }
    let salt_bytes =
        hex::decode(salt).map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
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
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    Ok(RepresentationManifestResult {
        canonical_bytes: decoded.canonical_bytes,
        digest,
        manifest: decoded.value,
    })
}

fn check_cancelled<C: FnMut() -> bool>(cancelled: &mut C) -> CarrierResult<()> {
    if cancelled() {
        return fail(CarrierErrorCode::Cancelled);
    }
    Ok(())
}

fn read_source_once<S, C>(
    source: &mut S,
    offset: u64,
    output: &mut [u8],
    cancelled: &mut C,
) -> CarrierResult<usize>
where
    S: QvrpReadAt + ?Sized,
    C: FnMut() -> bool,
{
    check_cancelled(cancelled)?;
    if output.len() > READ_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let read_result = source.read_at(offset, output);
    check_cancelled(cancelled)?;
    let read = read_result.map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
    if read > output.len() {
        return fail(CarrierErrorCode::StagingFailed);
    }
    Ok(read)
}

fn read_source_exact<S, C>(
    source: &mut S,
    offset: u64,
    output: &mut [u8],
    cancelled: &mut C,
) -> CarrierResult<()>
where
    S: QvrpReadAt + ?Sized,
    C: FnMut() -> bool,
{
    if read_source_once(source, offset, output, cancelled)? != output.len() {
        return fail(CarrierErrorCode::StagingFailed);
    }
    Ok(())
}

pub fn validate_qvrp_read_at<S, C>(
    source: &mut S,
    mut cancelled: C,
) -> CarrierResult<QvrpValidationResult>
where
    S: QvrpReadAt + ?Sized,
    C: FnMut() -> bool,
{
    check_cancelled(&mut cancelled)?;
    let total_byte_length = source.total_byte_length();
    if total_byte_length > WIRE_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if total_byte_length < HEADER_BYTES as u64 {
        return fail(CarrierErrorCode::FormatInvalid);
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
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if manifest_length == 0 || entry_count == 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let declared_total = (HEADER_BYTES as u64)
        .checked_add(manifest_length as u64)
        .and_then(|value| value.checked_add((entry_count as u64).checked_mul(8)?))
        .and_then(|value| value.checked_add(payload_length))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if declared_total > WIRE_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if declared_total != total_byte_length {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if magic != b"QVRP" || version != 1 || flags != 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }

    let mut offset = HEADER_BYTES as u64;
    let manifest_size = usize::try_from(manifest_length)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let mut manifest_bytes = Zeroizing::new(vec![0_u8; manifest_size]);
    read_source_exact(
        source,
        offset,
        manifest_bytes.as_mut_slice(),
        &mut cancelled,
    )?;
    offset = offset
        .checked_add(manifest_length as u64)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let representation = read_representation_manifest(manifest_bytes.as_slice())?;
    let entries = member(&representation.manifest, "entries")?
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if entries.len() != entry_count as usize {
        return fail(CarrierErrorCode::FormatInvalid);
    }

    check_cancelled(&mut cancelled)?;
    let mut aggregate = 0_u64;
    let mut chunk = Zeroizing::new(vec![0_u8; READ_MAXIMUM_BYTES]);
    for entry in entries {
        check_cancelled(&mut cancelled)?;
        let length = member(entry, "length")?
            .as_u64()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        aggregate = aggregate
            .checked_add(length)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let mut length_prefix = [0_u8; 8];
        read_source_exact(source, offset, &mut length_prefix, &mut cancelled)?;
        offset = offset
            .checked_add(8)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if u64::from_be_bytes(length_prefix) != length {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        if length
            > declared_total
                .checked_sub(offset)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let mut digest = begin_representation_entry_digest(length)
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let mut remaining = length;
        while remaining != 0 {
            let requested = usize::try_from(remaining.min(READ_MAXIMUM_BYTES as u64))
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            let read = read_source_once(source, offset, &mut chunk[..requested], &mut cancelled)?;
            if read != requested {
                return fail(CarrierErrorCode::StagingFailed);
            }
            digest
                .update(&chunk[..read])
                .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            chunk[..read].fill(0);
            remaining -= read as u64;
            offset = offset
                .checked_add(read as u64)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        }
        let actual = digest
            .finalize()
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let expected_hex = member(entry, "digest")?["digestValue"]
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let mut expected = [0_u8; 64];
        hex::decode_to_slice(expected_hex, &mut expected)
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if !timing_safe_equal(&actual, &expected) {
            return fail(CarrierErrorCode::FixityFailed);
        }
    }
    if aggregate != payload_length || offset != declared_total {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let mut trailing = [0_u8; 1];
    if read_source_once(source, declared_total, &mut trailing, &mut cancelled)? != 0 {
        return fail(CarrierErrorCode::FormatInvalid);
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

/// The digest a representation manifest commits for one entry's exact bytes.
pub fn representation_entry_digest(bytes: &[u8]) -> CarrierResult<[u8; 64]> {
    digest_hash_frame(
        REPRESENTATION_ENTRY_ID,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId("QV-REPRESENTATION-ENTRY-BYTES-v1"),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Uint64(bytes.len() as u64),
            },
            HashField {
                id: 3,
                value: HashFieldValue::Octets(bytes),
            },
        ],
    )
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))
}

/// Write one in-memory QVRP: the canonical manifest, then each entry after its length. The
/// frame is read back, so every manifest rule, length and entry digest is checked before it is
/// returned. It holds plaintext and is zeroized on drop.
pub fn write_qvrp(manifest: &Value, entries: &[&[u8]]) -> CarrierResult<Zeroizing<Vec<u8>>> {
    let manifest_bytes = Zeroizing::new(
        canonicalize_json_to_bytes(manifest)
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
    );
    let aggregate = entries
        .iter()
        .try_fold(0_usize, |sum, entry| sum.checked_add(entry.len()))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let total = entries
        .len()
        .checked_mul(8)
        .and_then(|lengths| lengths.checked_add(HEADER_BYTES + manifest_bytes.len()))
        .and_then(|prefix| prefix.checked_add(aggregate))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if total > LOCAL_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let narrow = |value: usize| {
        u32::try_from(value).map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))
    };
    let mut output = Zeroizing::new(Vec::with_capacity(total));
    output.extend_from_slice(b"QVRP");
    output.extend_from_slice(&1_u16.to_be_bytes());
    output.extend_from_slice(&0_u16.to_be_bytes());
    output.extend_from_slice(&narrow(manifest_bytes.len())?.to_be_bytes());
    output.extend_from_slice(&narrow(entries.len())?.to_be_bytes());
    output.extend_from_slice(&(aggregate as u64).to_be_bytes());
    output.extend_from_slice(&manifest_bytes);
    for entry in entries {
        output.extend_from_slice(&(entry.len() as u64).to_be_bytes());
        output.extend_from_slice(entry);
    }
    read_qvrp(&output)?;
    Ok(output)
}

pub fn read_qvrp(bytes: &[u8]) -> CarrierResult<QvrpResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let version = reader.u16()?;
    let flags = reader.u16()?;
    let manifest_length = reader.u32()? as usize;
    let entry_count = reader.u32()? as usize;
    let payload_length = reader.u64()?;
    if manifest_length > 1_048_552 || entry_count > 4_096 || payload_length > WIRE_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if entry_count == 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let declared_total = (HEADER_BYTES as u64)
        .checked_add(manifest_length as u64)
        .and_then(|value| value.checked_add((entry_count as u64).checked_mul(8)?))
        .and_then(|value| value.checked_add(payload_length))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if declared_total > WIRE_MAXIMUM_BYTES || declared_total > LOCAL_MAXIMUM_BYTES as u64 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if declared_total != bytes.len() as u64 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if magic != b"QVRP" || version != 1 || flags != 0 {
        return fail(CarrierErrorCode::FormatInvalid);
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
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let salt = member(&decoded.value, "salt")?
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if salt.len() != 64
        || !salt
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let manifest_entries = member(&decoded.value, "entries")?
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if manifest_entries.len() != entry_count {
        return fail(CarrierErrorCode::FormatInvalid);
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
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        total = total
            .checked_add(length)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let name = member(entry, "logicalName")?
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if previous_name.is_some_and(|previous| name <= previous) {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        portable_path(name, &mut exact_paths, &mut folded_paths)?;
        previous_name = Some(name);
        validate_entry_media_type(member(entry, "mediaType")?)?;
        typed_reference(member(entry, "digest")?, "representation-entry")?;
        if reader.u64()? != length {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let entry_bytes = reader.bytes(
            usize::try_from(length)
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        )?;
        let digest = representation_entry_digest(entry_bytes)?;
        if member(entry, "digest")?["digestValue"].as_str() != Some(hex::encode(digest).as_str()) {
            return fail(CarrierErrorCode::FixityFailed);
        }
        entries.push(entry_bytes);
    }
    if total != payload_length {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    reader.exhausted()?;
    let salt_bytes =
        hex::decode(salt).map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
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
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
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

#[cfg(test)]
mod advertised_recovery_tests {
    use super::*;

    #[test]
    fn advertised_recovery_limits_are_distinct_and_exact() {
        assert_eq!(ADVERTISED_TOTAL_MAXIMUM_BYTES, 8_388_608);
        assert_eq!(enforce_advertised_recovery_total(1), Ok(()));
        assert_eq!(
            enforce_advertised_recovery_total(ADVERTISED_TOTAL_MAXIMUM_BYTES),
            Ok(())
        );
        assert_eq!(
            enforce_advertised_recovery_total(0).unwrap_err().code(),
            CarrierErrorCode::ResourceLimit
        );
        assert_eq!(
            enforce_advertised_recovery_total(ADVERTISED_TOTAL_MAXIMUM_BYTES + 1)
                .unwrap_err()
                .code(),
            CarrierErrorCode::ResourceLimit
        );
        assert_eq!(
            enforce_advertised_recovery_aggregate(ADVERTISED_AGGREGATE_ENTRY_MAXIMUM_BYTES),
            Ok(())
        );
        assert_eq!(
            enforce_advertised_recovery_aggregate(ADVERTISED_AGGREGATE_ENTRY_MAXIMUM_BYTES + 1)
                .unwrap_err()
                .code(),
            CarrierErrorCode::ResourceLimit
        );
    }
}
