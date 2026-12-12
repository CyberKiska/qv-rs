use std::fmt::{Display, Formatter};

use sha3::{Digest, Sha3_512};
use zeroize::Zeroizing;

use crate::hash::sha3_512;

use super::format::{decode_canonical_json, JsonDecoderLimits};

pub const STATUS: &str = "exploratory-disabled";
pub const DIGEST_ALGORITHM_ID: &str = "QV-DIGEST-SHA3-512-v1";
pub const HASH_FRAME_PROFILE_ID: &str = "qv-hash-frame-v1";
pub const FORMAT_GENERATION_ID: &str = "qv-v3";
pub const HASH_BYTES: usize = 64;
pub const MAXIMUM_FIELDS: usize = 64;
pub const MAXIMUM_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestErrorCode {
    InvalidFrame,
    ResourceLimit,
}

impl DigestErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidFrame => "digest-frame-invalid",
            Self::ResourceLimit => "digest-resource-limit",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::InvalidFrame => "digest frame is invalid",
            Self::ResourceLimit => "digest resource limit exceeded",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DigestError {
    code: DigestErrorCode,
}

impl DigestError {
    pub const fn new(code: DigestErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> DigestErrorCode {
        self.code
    }
}

impl Display for DigestError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for DigestError {}

pub type DigestResult<T> = Result<T, DigestError>;

fn fail<T>(code: DigestErrorCode) -> DigestResult<T> {
    Err(DigestError::new(code))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FieldType {
    Octets,
    AsciiId,
    Uint64,
    Boolean,
    Null,
    CanonicalJcs,
}

impl FieldType {
    const fn code(self) -> u8 {
        match self {
            Self::Octets => 0x01,
            Self::AsciiId => 0x02,
            Self::Uint64 => 0x03,
            Self::Boolean => 0x04,
            Self::Null => 0x05,
            Self::CanonicalJcs => 0x06,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FieldDefinition {
    id: u16,
    field_type: FieldType,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Purpose {
    purpose_id: &'static str,
    object_type: &'static str,
    fields: &'static [FieldDefinition],
}

impl Purpose {
    pub const fn purpose_id(self) -> &'static str {
        self.purpose_id
    }

    pub const fn object_type(self) -> &'static str {
        self.object_type
    }
}

const fn definition(id: u16, field_type: FieldType) -> FieldDefinition {
    FieldDefinition { id, field_type }
}

const CANONICAL_OBJECT_FIELD: &[FieldDefinition] = &[definition(1, FieldType::CanonicalJcs)];
const MERKLE_NODE_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::Octets),
    definition(2, FieldType::Octets),
    definition(3, FieldType::Octets),
];
const PUBLIC_KEY_REFERENCE_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::AsciiId),
    definition(2, FieldType::AsciiId),
    definition(3, FieldType::AsciiId),
    definition(4, FieldType::Octets),
];
const SIGNATURE_REQUEST_MATCH_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::AsciiId),
    definition(2, FieldType::CanonicalJcs),
];
const BUILD_ARTIFACT_ID_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::AsciiId),
    definition(2, FieldType::Octets),
];
const PACKAGE_OBJECT_ID_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::AsciiId),
    definition(2, FieldType::CanonicalJcs),
];
const FRAMED_ID_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::AsciiId),
    definition(2, FieldType::Octets),
];
const REPRESENTATION_ENTRY_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::AsciiId),
    definition(2, FieldType::Uint64),
    definition(3, FieldType::Octets),
];
const REPRESENTATION_MANIFEST_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::AsciiId),
    definition(2, FieldType::Octets),
    definition(3, FieldType::CanonicalJcs),
];
const RECOVERY_COMPONENT_FIELDS: &[FieldDefinition] = &[
    definition(1, FieldType::AsciiId),
    definition(2, FieldType::Uint64),
    definition(3, FieldType::Uint64),
    definition(4, FieldType::Octets),
];

// KDF-only framing. Neither descriptor is exported as an object identity.
#[cfg(any(test, feature = "candidate-composite-kem"))]
pub(super) const COMPOSITE_FIXED_INFO: Purpose = Purpose {
    purpose_id: "composite-kem-combiner/v1",
    object_type: "",
    fields: &[
        definition(1, FieldType::AsciiId),
        definition(2, FieldType::Octets),
        definition(3, FieldType::Octets),
        definition(4, FieldType::CanonicalJcs),
        definition(5, FieldType::CanonicalJcs),
        definition(6, FieldType::Octets),
    ],
};
#[cfg(any(test, feature = "candidate-composite-kem"))]
pub(super) const COMPOSITE_CARRIER_CONTEXT: Purpose = Purpose {
    purpose_id: "composite-kem-carrier-context/v1",
    object_type: "",
    fields: &[
        definition(1, FieldType::Uint64),
        definition(2, FieldType::Uint64),
        definition(3, FieldType::Octets),
        definition(4, FieldType::CanonicalJcs),
    ],
};

pub const ARCHIVE_STATE_ID: Purpose = Purpose {
    purpose_id: "archive-state-id/v1",
    object_type: "archive-state",
    fields: CANONICAL_OBJECT_FIELD,
};
pub const CEREMONY_RESULT_ID: Purpose = Purpose {
    purpose_id: "custody-ceremony-result-id/v1",
    object_type: "custody-ceremony-result",
    fields: CANONICAL_OBJECT_FIELD,
};
pub const CUSTODY_COHORT_ID: Purpose = Purpose {
    purpose_id: "custody-cohort-id/v1",
    object_type: "custody-cohort",
    fields: CANONICAL_OBJECT_FIELD,
};
pub const PACKAGE_SNAPSHOT_ID: Purpose = Purpose {
    purpose_id: "package-snapshot-id/v1",
    object_type: "archive-package-snapshot",
    fields: CANONICAL_OBJECT_FIELD,
};
pub const PARTICIPANT_SET_ID: Purpose = Purpose {
    purpose_id: "participant-set-id/v1",
    object_type: "participant-set",
    fields: CANONICAL_OBJECT_FIELD,
};
pub const PUBLIC_DESCRIPTION_ID: Purpose = Purpose {
    purpose_id: "public-description-id/v1",
    object_type: "public-description",
    fields: CANONICAL_OBJECT_FIELD,
};
pub const PUBLIC_KEY_REFERENCE: Purpose = Purpose {
    purpose_id: "public-key-reference/v1",
    object_type: "public-key",
    fields: PUBLIC_KEY_REFERENCE_FIELDS,
};
pub const RECOVERY_CLOSURE_ID: Purpose = Purpose {
    purpose_id: "recovery-closure-id/v1",
    object_type: "recovery-closure",
    fields: CANONICAL_OBJECT_FIELD,
};
pub const RECOVERY_ROUTE_ID: Purpose = Purpose {
    purpose_id: "recovery-route-id/v1",
    object_type: "recovery-route",
    fields: CANONICAL_OBJECT_FIELD,
};
pub const SIGNATURE_REQUEST_MATCH: Purpose = Purpose {
    purpose_id: "signature-request-match/v1",
    object_type: "signature-request-match",
    fields: SIGNATURE_REQUEST_MATCH_FIELDS,
};
pub const MERKLE_NODE_HASH: Purpose = Purpose {
    purpose_id: "cohort-merkle-node/v1",
    object_type: "cohort-merkle-node",
    fields: MERKLE_NODE_FIELDS,
};
pub const BUILD_ARTIFACT_ID: Purpose = Purpose {
    purpose_id: "build-artifact-id/v1",
    object_type: "build-artifact",
    fields: BUILD_ARTIFACT_ID_FIELDS,
};
pub const PACKAGE_OBJECT_ID: Purpose = Purpose {
    purpose_id: "package-object-id/v1",
    object_type: "package-object",
    fields: PACKAGE_OBJECT_ID_FIELDS,
};
pub const PAYLOAD_ID: Purpose = Purpose {
    purpose_id: "payload-id/v1",
    object_type: "immutable-payload",
    fields: FRAMED_ID_FIELDS,
};
pub const ENVELOPE_ID: Purpose = Purpose {
    purpose_id: "envelope-id/v1",
    object_type: "envelope",
    fields: FRAMED_ID_FIELDS,
};
pub const REPRESENTATION_ENTRY_ID: Purpose = Purpose {
    purpose_id: "representation-entry-id/v1",
    object_type: "representation-entry",
    fields: REPRESENTATION_ENTRY_FIELDS,
};
pub const REPRESENTATION_MANIFEST_ID: Purpose = Purpose {
    purpose_id: "representation-manifest-commitment/v1",
    object_type: "representation-manifest",
    fields: REPRESENTATION_MANIFEST_FIELDS,
};
pub const RECOVERY_SHARE_ID: Purpose = Purpose {
    purpose_id: "recovery-share-commitment/v1",
    object_type: "recovery-share",
    fields: RECOVERY_COMPONENT_FIELDS,
};
pub const PAYLOAD_FRAGMENT_ID: Purpose = Purpose {
    purpose_id: "payload-fragment-commitment/v1",
    object_type: "payload-fragment",
    fields: RECOVERY_COMPONENT_FIELDS,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum HashFieldValue<'a> {
    Octets(&'a [u8]),
    AsciiId(&'a str),
    Uint64(u64),
    Boolean(bool),
    Null,
    CanonicalJcs(&'a [u8]),
}

impl std::fmt::Debug for HashFieldValue<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("HashFieldValue([REDACTED])")
    }
}

impl HashFieldValue<'_> {
    const fn field_type(self) -> FieldType {
        match self {
            Self::Octets(_) => FieldType::Octets,
            Self::AsciiId(_) => FieldType::AsciiId,
            Self::Uint64(_) => FieldType::Uint64,
            Self::Boolean(_) => FieldType::Boolean,
            Self::Null => FieldType::Null,
            Self::CanonicalJcs(_) => FieldType::CanonicalJcs,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HashField<'a> {
    pub id: u16,
    pub value: HashFieldValue<'a>,
}

fn validate_ascii_id(value: &str) -> DigestResult<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 128
        || !bytes[0].is_ascii_alphanumeric()
        || bytes[1..]
            .iter()
            .any(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'.' | b'_' | b'/' | b'-'))
    {
        return fail(DigestErrorCode::InvalidFrame);
    }
    Ok(())
}

fn field_bytes(value: HashFieldValue<'_>) -> DigestResult<Vec<u8>> {
    match value {
        HashFieldValue::Octets(bytes) => Ok(bytes.to_vec()),
        HashFieldValue::AsciiId(value) => {
            validate_ascii_id(value)?;
            Ok(value.as_bytes().to_vec())
        }
        HashFieldValue::Uint64(value) => Ok(value.to_be_bytes().to_vec()),
        HashFieldValue::Boolean(value) => Ok(vec![u8::from(value)]),
        HashFieldValue::Null => Ok(Vec::new()),
        HashFieldValue::CanonicalJcs(bytes) => {
            let decoded = decode_canonical_json(
                bytes,
                JsonDecoderLimits {
                    maximum_bytes: 1_048_576,
                    ..JsonDecoderLimits::default()
                },
            )
            .map_err(|error| {
                DigestError::new(
                    if error.code() == super::format::DecoderErrorCode::ResourceLimit {
                        DigestErrorCode::ResourceLimit
                    } else {
                        DigestErrorCode::InvalidFrame
                    },
                )
            })?;
            Ok(decoded.canonical_bytes)
        }
    }
}

fn extend_checked(output: &mut Vec<u8>, bytes: &[u8]) -> DigestResult<()> {
    let next_length = output
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| DigestError::new(DigestErrorCode::ResourceLimit))?;
    if next_length > MAXIMUM_FRAME_BYTES {
        return fail(DigestErrorCode::ResourceLimit);
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn append_lp16_ascii(output: &mut Vec<u8>, value: &str) -> DigestResult<()> {
    validate_ascii_id(value)?;
    let length =
        u16::try_from(value.len()).map_err(|_| DigestError::new(DigestErrorCode::InvalidFrame))?;
    extend_checked(output, &length.to_be_bytes())?;
    extend_checked(output, value.as_bytes())
}

pub fn encode_hash_frame(purpose: Purpose, fields: &[HashField<'_>]) -> DigestResult<Vec<u8>> {
    if fields.len() > MAXIMUM_FIELDS || fields.len() != purpose.fields.len() {
        return fail(DigestErrorCode::InvalidFrame);
    }
    let mut output = Zeroizing::new(Vec::new());
    extend_checked(&mut output, b"QVHF")?;
    extend_checked(&mut output, &1_u16.to_be_bytes())?;
    append_lp16_ascii(&mut output, FORMAT_GENERATION_ID)?;
    append_lp16_ascii(&mut output, HASH_FRAME_PROFILE_ID)?;
    append_lp16_ascii(&mut output, purpose.purpose_id)?;
    let field_count =
        u16::try_from(fields.len()).map_err(|_| DigestError::new(DigestErrorCode::InvalidFrame))?;
    extend_checked(&mut output, &field_count.to_be_bytes())?;

    let mut previous_id = 0_u16;
    for (field, expected) in fields.iter().zip(purpose.fields) {
        if field.id == 0
            || field.id <= previous_id
            || field.id != expected.id
            || field.value.field_type() != expected.field_type
        {
            return fail(DigestErrorCode::InvalidFrame);
        }
        previous_id = field.id;
        let value = Zeroizing::new(field_bytes(field.value)?);
        extend_checked(&mut output, &field.id.to_be_bytes())?;
        extend_checked(&mut output, &[field.value.field_type().code(), 0])?;
        let value_length = u64::try_from(value.len())
            .map_err(|_| DigestError::new(DigestErrorCode::ResourceLimit))?;
        extend_checked(&mut output, &value_length.to_be_bytes())?;
        extend_checked(&mut output, &value)?;
    }
    Ok(std::mem::take(&mut *output))
}

pub fn digest_hash_frame(
    purpose: Purpose,
    fields: &[HashField<'_>],
) -> DigestResult<[u8; HASH_BYTES]> {
    let frame = Zeroizing::new(encode_hash_frame(purpose, fields)?);
    Ok(sha3_512(&frame))
}

pub struct RepresentationEntryDigest {
    hasher: Sha3_512,
    remaining: u64,
}

impl RepresentationEntryDigest {
    pub fn update(&mut self, bytes: &[u8]) -> DigestResult<()> {
        let length = u64::try_from(bytes.len())
            .map_err(|_| DigestError::new(DigestErrorCode::ResourceLimit))?;
        if length > self.remaining {
            return fail(DigestErrorCode::InvalidFrame);
        }
        self.hasher.update(bytes);
        self.remaining -= length;
        Ok(())
    }

    pub fn finalize(self) -> DigestResult<[u8; HASH_BYTES]> {
        if self.remaining != 0 {
            return fail(DigestErrorCode::InvalidFrame);
        }
        Ok(self.hasher.finalize().into())
    }
}

pub fn begin_representation_entry_digest(
    byte_length: u64,
) -> DigestResult<RepresentationEntryDigest> {
    // Reuse the closed encoder for every control byte, then replace only the
    // final OCTETS field's encoded value length. Entry bytes follow by stream.
    let mut prefix = encode_hash_frame(
        REPRESENTATION_ENTRY_ID,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId("QV-REPRESENTATION-ENTRY-BYTES-v1"),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Uint64(byte_length),
            },
            HashField {
                id: 3,
                value: HashFieldValue::Octets(&[]),
            },
        ],
    )?;
    let length_offset = prefix
        .len()
        .checked_sub(8)
        .ok_or_else(|| DigestError::new(DigestErrorCode::InvalidFrame))?;
    prefix[length_offset..].copy_from_slice(&byte_length.to_be_bytes());
    let mut hasher = Sha3_512::new();
    hasher.update(&prefix);
    Ok(RepresentationEntryDigest {
        hasher,
        remaining: byte_length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_node_frame_matches_the_source_derived_kat() {
        let left = [0x10_u8; 64];
        let right = [0x20_u8; 64];
        let fields = [
            HashField {
                id: 1,
                value: HashFieldValue::Octets(&[1]),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Octets(&left),
            },
            HashField {
                id: 3,
                value: HashFieldValue::Octets(&right),
            },
        ];
        let frame = encode_hash_frame(MERKLE_NODE_HASH, &fields).expect("closed frame");
        let expected_frame = format!(
            "{}{}{}{}",
            "515648460001000571762d7633001071762d686173682d6672616d652d76310015636f686f72742d6d65726b6c652d6e6f64652f7631000300010100000000000000000101000201000000000000000040",
            "10".repeat(64),
            "000301000000000000000040",
            "20".repeat(64),
        );
        assert_eq!(hex::encode(&frame), expected_frame,);
        assert_eq!(
            hex::encode(digest_hash_frame(MERKLE_NODE_HASH, &fields).expect("closed digest")),
            "ebec608c0bba7e76e4a2ae116cbc2d44326a4396d236d9108949d9a25c3988a2cc69ce267dfb46f5fe1702030cb0011ca88d4eed9336f9168edf8c12ca272915"
        );
    }

    #[test]
    fn frame_rejects_type_order_ascii_and_canonical_aliases() {
        let left = [0x10_u8; 64];
        let wrong_type = [
            HashField {
                id: 1,
                value: HashFieldValue::Boolean(true),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Octets(&left),
            },
            HashField {
                id: 3,
                value: HashFieldValue::Octets(&left),
            },
        ];
        assert_eq!(
            encode_hash_frame(MERKLE_NODE_HASH, &wrong_type)
                .expect_err("type substitution")
                .code(),
            DigestErrorCode::InvalidFrame
        );

        let noncanonical = br#"{ "schema":"example/v3"}"#;
        assert_eq!(
            encode_hash_frame(
                ARCHIVE_STATE_ID,
                &[HashField {
                    id: 1,
                    value: HashFieldValue::CanonicalJcs(noncanonical),
                }]
            )
            .expect_err("noncanonical JCS")
            .code(),
            DigestErrorCode::InvalidFrame
        );
        assert_eq!(
            validate_ascii_id("bad label").expect_err("space").code(),
            DigestErrorCode::InvalidFrame
        );
    }

    #[test]
    fn errors_are_normalized_and_status_remains_disabled() {
        let error = encode_hash_frame(ARCHIVE_STATE_ID, &[]).expect_err("missing field");
        assert_eq!(error.to_string(), "digest frame is invalid");
        assert!(!error.to_string().contains("secret"));
        assert_eq!(STATUS, "exploratory-disabled");
    }

    #[test]
    fn streamed_representation_entry_matches_the_closed_frame() {
        let bytes = [0x00, 0x80, 0xff];
        let expected = digest_hash_frame(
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
                    value: HashFieldValue::Octets(&bytes),
                },
            ],
        )
        .expect("closed digest");
        let mut streamed =
            begin_representation_entry_digest(bytes.len() as u64).expect("streamed digest prefix");
        streamed.update(&bytes[..1]).expect("first chunk");
        streamed.update(&bytes[1..]).expect("second chunk");
        assert_eq!(streamed.finalize().expect("streamed digest"), expected);
    }

    #[test]
    fn multi_chunk_representation_entry_matches_the_closed_frame() {
        const CHUNK_BYTES: usize = 1_048_576;
        let bytes: Vec<u8> = (0..CHUNK_BYTES + 17)
            .map(|index| (index % 251) as u8)
            .collect();
        let expected = digest_hash_frame(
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
                    value: HashFieldValue::Octets(&bytes),
                },
            ],
        )
        .expect("closed digest");
        let mut streamed =
            begin_representation_entry_digest(bytes.len() as u64).expect("streamed digest prefix");
        for chunk in bytes.chunks(CHUNK_BYTES) {
            streamed.update(chunk).expect("bounded digest chunk");
        }
        assert_eq!(streamed.finalize().expect("streamed digest"), expected);
    }
}
