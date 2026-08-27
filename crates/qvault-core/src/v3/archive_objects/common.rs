use std::fmt::{Display, Formatter};

use serde_json::Value;

use crate::v3::digest::{DIGEST_ALGORITHM_ID, HASH_BYTES};
use crate::v3::format::{
    assert_closed_object, decode_canonical_json, CanonicalJsonMetrics, DecoderErrorCode,
    JsonDecoderLimits,
};

pub const STATUS: &str = "exploratory-disabled";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveObjectErrorCode {
    FormatInvalid,
    RelationshipInvalid,
    ResourceLimit,
    UnsupportedProfile,
    UnsupportedSuite,
}

impl ArchiveObjectErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FormatInvalid => "archive-object-format-invalid",
            Self::RelationshipInvalid => "archive-object-relationship-invalid",
            Self::ResourceLimit => "archive-object-resource-limit",
            Self::UnsupportedProfile => "archive-object-profile-unsupported",
            Self::UnsupportedSuite => "archive-object-suite-unsupported",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::FormatInvalid => "V3 archive object format is invalid",
            Self::RelationshipInvalid => "V3 archive object relationship is invalid",
            Self::ResourceLimit => "V3 archive object resource limit exceeded",
            Self::UnsupportedProfile => "V3 archive object profile is unsupported",
            Self::UnsupportedSuite => "V3 archive object suite is unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveObjectError {
    code: ArchiveObjectErrorCode,
}

impl ArchiveObjectError {
    pub const fn new(code: ArchiveObjectErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> ArchiveObjectErrorCode {
        self.code
    }
}

impl Display for ArchiveObjectError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for ArchiveObjectError {}

pub type ArchiveObjectResult<T> = Result<T, ArchiveObjectError>;

pub(crate) fn fail<T>(code: ArchiveObjectErrorCode) -> ArchiveObjectResult<T> {
    Err(ArchiveObjectError::new(code))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypedReference {
    pub digest_algorithm: String,
    pub digest_value: String,
    pub object_type: String,
}

impl TypedReference {
    pub fn from_digest(object_type: &str, digest: &[u8; HASH_BYTES]) -> Self {
        Self {
            digest_algorithm: DIGEST_ALGORITHM_ID.to_owned(),
            digest_value: hex::encode(digest),
            object_type: object_type.to_owned(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedArchiveObject {
    pub canonical_bytes: Vec<u8>,
    pub conforming_bytes_enabled: bool,
    pub identity_digest: [u8; HASH_BYTES],
    pub identity_frame: Vec<u8>,
    pub metrics: CanonicalJsonMetrics,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub reference: TypedReference,
    pub release_eligible: bool,
    pub status: &'static str,
    pub value: Value,
}

pub(crate) struct ArchiveObjectLimits {
    pub maximum_array_items: usize,
    pub maximum_bytes: usize,
    pub maximum_depth: usize,
    pub maximum_object_members: usize,
    pub maximum_string_utf8_bytes: usize,
}

pub(crate) fn decode_archive_object(
    bytes: &[u8],
    limits: ArchiveObjectLimits,
    required_fields: &[&str],
) -> ArchiveObjectResult<crate::v3::format::DecodedCanonicalJson> {
    let decoded = decode_canonical_json(
        bytes,
        JsonDecoderLimits {
            maximum_array_items: limits.maximum_array_items,
            maximum_bytes: limits.maximum_bytes,
            maximum_depth: limits.maximum_depth,
            maximum_object_members: limits.maximum_object_members,
            maximum_string_utf8_bytes: limits.maximum_string_utf8_bytes,
        },
    )
    .map_err(|error| {
        ArchiveObjectError::new(if error.code() == DecoderErrorCode::ResourceLimit {
            ArchiveObjectErrorCode::ResourceLimit
        } else {
            ArchiveObjectErrorCode::FormatInvalid
        })
    })?;
    assert_closed_object(&decoded.value, required_fields, &[])
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(decoded)
}

pub(crate) fn member<'a>(value: &'a Value, name: &str) -> ArchiveObjectResult<&'a Value> {
    value
        .get(name)
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))
}

pub(crate) fn require_exact_object_fields(
    value: &Value,
    required_fields: &[&str],
) -> ArchiveObjectResult<()> {
    assert_closed_object(value, required_fields, &[])
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))
}

pub(crate) fn string_member<'a>(value: &'a Value, name: &str) -> ArchiveObjectResult<&'a str> {
    member(value, name)?
        .as_str()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))
}

pub(crate) fn require_exact_string(
    value: &Value,
    name: &str,
    expected: &str,
    code: ArchiveObjectErrorCode,
) -> ArchiveObjectResult<()> {
    if string_member(value, name)? != expected {
        return fail(code);
    }
    Ok(())
}

pub(crate) fn require_exact_u64(
    value: &Value,
    name: &str,
    expected: u64,
) -> ArchiveObjectResult<()> {
    if member(value, name)?.as_u64() != Some(expected) {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    Ok(())
}

pub(crate) fn require_u64_range(
    value: &Value,
    name: &str,
    minimum: u64,
    maximum: u64,
) -> ArchiveObjectResult<u64> {
    let integer = member(value, name)?
        .as_u64()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    if integer < minimum || integer > maximum {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    Ok(integer)
}

pub(crate) fn is_lower_hex(value: &str, byte_length: usize) -> bool {
    value.len() == byte_length * 2
        && value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub(crate) fn require_hex_member(
    value: &Value,
    name: &str,
    byte_length: usize,
) -> ArchiveObjectResult<()> {
    if !is_lower_hex(string_member(value, name)?, byte_length) {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    Ok(())
}

pub(crate) fn typed_reference(
    value: &Value,
    expected_object_type: &str,
    nullable: bool,
) -> ArchiveObjectResult<Option<TypedReference>> {
    let reference = any_typed_reference(value, nullable)?;
    if reference
        .as_ref()
        .is_some_and(|reference| reference.object_type != expected_object_type)
    {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    Ok(reference)
}

pub(crate) fn any_typed_reference(
    value: &Value,
    nullable: bool,
) -> ArchiveObjectResult<Option<TypedReference>> {
    if value.is_null() {
        if nullable {
            return Ok(None);
        }
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    assert_closed_object(
        value,
        &["digestAlgorithm", "digestValue", "objectType"],
        &[],
    )
    .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let digest_algorithm = string_member(value, "digestAlgorithm")?;
    let digest_value = string_member(value, "digestValue")?;
    let object_type = string_member(value, "objectType")?;
    if digest_algorithm != DIGEST_ALGORITHM_ID
        || !is_lower_hex(digest_value, HASH_BYTES)
        || object_type.is_empty()
        || object_type.len() > 128
        || !object_type.as_bytes()[0].is_ascii_alphanumeric()
        || object_type.as_bytes()[1..]
            .iter()
            .any(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'.' | b'_' | b'/' | b'-'))
    {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    Ok(Some(TypedReference {
        digest_algorithm: digest_algorithm.to_owned(),
        digest_value: digest_value.to_owned(),
        object_type: object_type.to_owned(),
    }))
}

pub(crate) fn disabled_result(
    decoded: crate::v3::format::DecodedCanonicalJson,
    identity_frame: Vec<u8>,
    identity_digest: [u8; HASH_BYTES],
    object_type: &str,
) -> ParsedArchiveObject {
    ParsedArchiveObject {
        canonical_bytes: decoded.canonical_bytes,
        conforming_bytes_enabled: false,
        identity_digest,
        identity_frame,
        metrics: decoded.metrics,
        operationally_enabled: false,
        production_eligible: false,
        reference: TypedReference::from_digest(object_type, &identity_digest),
        release_eligible: false,
        status: STATUS,
        value: decoded.value,
    }
}
