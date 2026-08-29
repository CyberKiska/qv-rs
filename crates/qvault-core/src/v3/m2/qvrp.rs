use serde_json::Value;

use crate::v3::digest::{
    digest_hash_frame, HashField, HashFieldValue, REPRESENTATION_ENTRY_ID,
    REPRESENTATION_MANIFEST_ID,
};
use crate::v3::format::{decode_canonical_json, JsonDecoderLimits};

use super::{
    exact_fields, exact_string, fail, map_decoder, member, typed_reference, Cursor, M2Error,
    M2ErrorCode, M2Result, STATUS,
};

pub const HEADER_BYTES: usize = 24;
pub const LOCAL_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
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

fn portable_path(value: &str, exact: &mut Vec<String>, folded: &mut Vec<String>) -> M2Result<()> {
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
    let lower = value.to_ascii_lowercase();
    let collides = |candidate: &str, previous: &str| {
        candidate == previous
            || candidate.starts_with(&format!("{previous}/"))
            || previous.starts_with(&format!("{candidate}/"))
    };
    if exact.iter().any(|previous| collides(value, previous))
        || folded.iter().any(|previous| collides(&lower, previous))
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    exact.push(value.to_owned());
    folded.push(lower);
    Ok(())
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
            maximum_depth: 5,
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
    let mut exact_paths = Vec::with_capacity(entries.len());
    let mut folded_paths = Vec::with_capacity(entries.len());
    let mut previous_name: Option<&str> = None;
    for entry in entries {
        exact_fields(entry, ENTRY_FIELDS)?;
        let length = member(entry, "length")?
            .as_u64()
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        if length > 17_179_869_184 {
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

pub fn read_qvrp(bytes: &[u8]) -> M2Result<QvrpResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let version = reader.u16()?;
    let flags = reader.u16()?;
    let manifest_length = reader.u32()? as usize;
    let entry_count = reader.u32()? as usize;
    let payload_length = reader.u64()?;
    if manifest_length > 1_048_552 || entry_count > 4_096 || payload_length > 17_179_869_184 {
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
    if declared_total > 17_179_869_184 || declared_total > LOCAL_MAXIMUM_BYTES as u64 {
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
            maximum_depth: 5,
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
    let mut exact_paths = Vec::with_capacity(entry_count);
    let mut folded_paths = Vec::with_capacity(entry_count);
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
