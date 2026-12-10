use std::collections::HashSet;
use std::fmt::{Display, Formatter};

use serde_json::{Map, Value};

use crate::v3::digest::{digest_hash_frame, HashField, HashFieldValue, ENVELOPE_ID, PAYLOAD_ID};
use crate::v3::format::{
    assert_closed_object, decode_canonical_json, DecoderError, DecoderErrorCode, JsonDecoderLimits,
};

pub const STATUS: &str = "exploratory-disabled";
pub const PAYLOAD_FRAME_PROFILE_ID: &str = "QV-PAYLOAD-FRAME-v1";
pub const ENVELOPE_FRAME_PROFILE_ID: &str = "QV-ENVELOPE-FRAME-v1";
pub const PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;

const CONTROL_MAXIMUM_BYTES: usize = 1024 * 1024;
const RECORD_MAXIMUM_BYTES: usize = 1024 * 1024;
const RECORD_MAXIMUM_COUNT: u32 = 16_384;
const PROFILE_PLAINTEXT_MAXIMUM_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const ENVELOPE_PREFIX_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

const PAYLOAD_HEADER_FIELDS: &[&str] = &[
    "archiveId",
    "chunkCount",
    "chunkPlaintextMaximumBytes",
    "cryptoSuiteId",
    "payloadDomain",
    "payloadHeaderProfileId",
    "payloadSuiteId",
    "plaintextLength",
    "representationRootRef",
    "schema",
    "version",
];
const ENVELOPE_FIELDS: &[&str] = &["envelopeProfileId", "manifest", "slotSetTag"];
const MANIFEST_FIELDS: &[&str] = &[
    "archiveId",
    "cryptoSuiteId",
    "payloadRef",
    "schema",
    "slotSetProfileId",
    "slots",
    "version",
];
const THRESHOLD_SLOT_FIELDS: &[&str] = &[
    "recoveryRouteRef",
    "schema",
    "slotId",
    "slotKind",
    "slotSuiteId",
    "version",
    "wrappedDEK",
];
const ML_KEM_SLOT_FIELDS: &[&str] = &[
    "kemCiphertext",
    "recipientAcceptanceKeyRef",
    "recipientKeyRef",
    "schema",
    "slotId",
    "slotKind",
    "slotSuiteId",
    "version",
    "wrappedDEK",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QencErrorCode {
    Cancelled,
    FormatInvalid,
    ResourceLimit,
    UnsupportedSuite,
}

impl QencErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::FormatInvalid => "format-invalid",
            Self::ResourceLimit => "resource-limit",
            Self::UnsupportedSuite => "unsupported-suite",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "V3 QENC work was cancelled",
            Self::FormatInvalid => "V3 QENC format is invalid",
            Self::ResourceLimit => "V3 QENC resource limit exceeded",
            Self::UnsupportedSuite => "V3 QENC suite is unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QencError {
    code: QencErrorCode,
}

impl QencError {
    pub const fn new(code: QencErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> QencErrorCode {
        self.code
    }
}

impl Display for QencError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for QencError {}

type QencResult<T> = Result<T, QencError>;

fn fail<T>(code: QencErrorCode) -> QencResult<T> {
    Err(QencError::new(code))
}

fn map_decoder(error: DecoderError) -> QencError {
    QencError::new(match error.code() {
        DecoderErrorCode::ResourceLimit => QencErrorCode::ResourceLimit,
        DecoderErrorCode::UnsupportedSuite => QencErrorCode::UnsupportedSuite,
        DecoderErrorCode::FormatInvalid | DecoderErrorCode::UnsupportedGeneration => {
            QencErrorCode::FormatInvalid
        }
    })
}

fn check_cancelled(cancelled: &mut impl FnMut() -> bool) -> QencResult<()> {
    if cancelled() {
        return fail(QencErrorCode::Cancelled);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypedIdentity {
    pub digest_algorithm: &'static str,
    pub object_type: &'static str,
    pub digest: [u8; 64],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayloadHeader {
    pub canonical_bytes: Vec<u8>,
    pub value: Value,
    pub archive_id: [u8; 32],
    pub payload_domain: [u8; 32],
    pub plaintext_length: u64,
    pub chunk_count: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayloadRecord {
    pub index: u32,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG_BYTES],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayloadFrame {
    pub bytes: Vec<u8>,
    pub header: PayloadHeader,
    pub records: Vec<PayloadRecord>,
    pub identity: TypedIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvelopeFrame {
    pub bytes: Vec<u8>,
    pub canonical_document_bytes: Vec<u8>,
    pub document: Value,
    pub identity: TypedIdentity,
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn read(&mut self, length: usize) -> QencResult<&'a [u8]> {
        if length > self.remaining() {
            return fail(QencErrorCode::FormatInvalid);
        }
        let start = self.offset;
        self.offset += length;
        Ok(&self.bytes[start..self.offset])
    }

    fn expected(&mut self, value: &[u8]) -> QencResult<()> {
        if self.read(value.len())? != value {
            return fail(QencErrorCode::FormatInvalid);
        }
        Ok(())
    }

    fn u16(&mut self) -> QencResult<u16> {
        Ok(u16::from_be_bytes(self.read(2)?.try_into().map_err(
            |_| QencError::new(QencErrorCode::FormatInvalid),
        )?))
    }

    fn u32(&mut self) -> QencResult<u32> {
        Ok(u32::from_be_bytes(self.read(4)?.try_into().map_err(
            |_| QencError::new(QencErrorCode::FormatInvalid),
        )?))
    }

    fn u64(&mut self) -> QencResult<u64> {
        Ok(u64::from_be_bytes(self.read(8)?.try_into().map_err(
            |_| QencError::new(QencErrorCode::FormatInvalid),
        )?))
    }
}

fn object(value: &Value) -> QencResult<&Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))
}

fn exact_object(value: &Value, fields: &[&str]) -> QencResult<()> {
    assert_closed_object(value, fields, &[]).map_err(map_decoder)
}

fn string<'a>(value: &'a Value, field: &str) -> QencResult<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))
}

fn unsigned(value: &Value, field: &str) -> QencResult<u64> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))
}

fn lower_hex<const N: usize>(value: &str) -> QencResult<[u8; N]> {
    if value.len() != N * 2
        || !value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return fail(QencErrorCode::FormatInvalid);
    }
    let decoded = hex::decode(value).map_err(|_| QencError::new(QencErrorCode::FormatInvalid))?;
    decoded
        .try_into()
        .map_err(|_| QencError::new(QencErrorCode::FormatInvalid))
}

fn exact_string(value: &Value, field: &str, expected: &str) -> QencResult<()> {
    if string(value, field)? != expected {
        return fail(QencErrorCode::FormatInvalid);
    }
    Ok(())
}

fn exact_suite(value: &Value, field: &str, expected: &str) -> QencResult<()> {
    let actual = string(value, field)?;
    let family = match field {
        "cryptoSuiteId" => "archive",
        "payloadSuiteId" => "payload",
        "slotSuiteId" => "slot",
        "slotSetProfileId" => "slot-set",
        _ => return fail(QencErrorCode::UnsupportedSuite),
    };
    if actual != expected
        || crate::v3::suite_registry::admit(
            family,
            crate::v3::suite_registry::Selector::Id(actual),
            "open",
            None,
        )
        .is_err()
    {
        return fail(QencErrorCode::UnsupportedSuite);
    }
    Ok(())
}

fn typed_reference(value: &Value, expected_type: &str) -> QencResult<[u8; 64]> {
    exact_object(value, &["digestAlgorithm", "digestValue", "objectType"])?;
    exact_string(value, "digestAlgorithm", "QV-DIGEST-SHA3-512-v1")?;
    exact_string(value, "objectType", expected_type)?;
    lower_hex::<64>(string(value, "digestValue")?)
}

fn framed_identity(
    profile: &'static str,
    bytes: &[u8],
    payload: bool,
) -> QencResult<TypedIdentity> {
    let purpose = if payload { PAYLOAD_ID } else { ENVELOPE_ID };
    let digest = digest_hash_frame(
        purpose,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId(profile),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Octets(bytes),
            },
        ],
    )
    .map_err(|error| {
        QencError::new(if error.code().as_str() == "digest-resource-limit" {
            QencErrorCode::ResourceLimit
        } else {
            QencErrorCode::FormatInvalid
        })
    })?;
    Ok(TypedIdentity {
        digest_algorithm: "QV-DIGEST-SHA3-512-v1",
        object_type: purpose.object_type(),
        digest,
    })
}

pub(crate) fn validate_payload_header(bytes: &[u8]) -> QencResult<PayloadHeader> {
    let decoded = decode_canonical_json(
        bytes,
        JsonDecoderLimits {
            maximum_bytes: CONTROL_MAXIMUM_BYTES,
            maximum_depth: 3,
            maximum_object_members: PAYLOAD_HEADER_FIELDS.len(),
            maximum_array_items: 1,
            maximum_string_utf8_bytes: 128,
        },
    )
    .map_err(map_decoder)?;
    let value = &decoded.value;
    exact_object(value, PAYLOAD_HEADER_FIELDS)?;
    exact_string(value, "schema", "quantum-vault-immutable-payload-header/v3")?;
    if unsigned(value, "version")? != 3 {
        return fail(QencErrorCode::FormatInvalid);
    }
    exact_string(value, "payloadHeaderProfileId", "QV-PAYLOAD-HEADER-v1")?;
    exact_suite(
        value,
        "cryptoSuiteId",
        "QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1",
    )?;
    exact_suite(value, "payloadSuiteId", "QV-PAYLOAD-AES-256-GCM-CHUNKED-v1")?;
    let archive_id = lower_hex::<32>(string(value, "archiveId")?)?;
    let payload_domain = lower_hex::<32>(string(value, "payloadDomain")?)?;
    let plaintext_length = unsigned(value, "plaintextLength")?;
    if plaintext_length > PROFILE_PLAINTEXT_MAXIMUM_BYTES {
        return fail(QencErrorCode::FormatInvalid);
    }
    let chunk_count = u32::try_from(unsigned(value, "chunkCount")?)
        .map_err(|_| QencError::new(QencErrorCode::FormatInvalid))?;
    let expected_count = if plaintext_length == 0 {
        1
    } else {
        plaintext_length.div_ceil(RECORD_MAXIMUM_BYTES as u64)
    };
    if chunk_count == 0
        || chunk_count > RECORD_MAXIMUM_COUNT
        || u64::from(chunk_count) != expected_count
        || unsigned(value, "chunkPlaintextMaximumBytes")? != RECORD_MAXIMUM_BYTES as u64
    {
        return fail(QencErrorCode::FormatInvalid);
    }
    typed_reference(
        value
            .get("representationRootRef")
            .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))?,
        "representation-manifest",
    )?;
    Ok(PayloadHeader {
        canonical_bytes: decoded.canonical_bytes,
        value: decoded.value,
        archive_id,
        payload_domain,
        plaintext_length,
        chunk_count,
    })
}

pub fn read_payload_frame(
    bytes: &[u8],
    mut cancelled: impl FnMut() -> bool,
) -> QencResult<PayloadFrame> {
    check_cancelled(&mut cancelled)?;
    if bytes.len() > PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES {
        return fail(QencErrorCode::ResourceLimit);
    }
    let mut reader = Reader::new(bytes);
    reader.expected(b"QVPL")?;
    if reader.u16()? != 1 || reader.u16()? != 0 {
        return fail(QencErrorCode::FormatInvalid);
    }
    let header_length =
        usize::try_from(reader.u32()?).map_err(|_| QencError::new(QencErrorCode::ResourceLimit))?;
    let record_count = reader.u32()?;
    let plaintext_length = reader.u64()?;
    if header_length > CONTROL_MAXIMUM_BYTES
        || record_count > RECORD_MAXIMUM_COUNT
        || plaintext_length > PROFILE_PLAINTEXT_MAXIMUM_BYTES
    {
        return fail(QencErrorCode::ResourceLimit);
    }
    if record_count == 0 {
        return fail(QencErrorCode::FormatInvalid);
    }
    let header = validate_payload_header(reader.read(header_length)?)?;
    if header.chunk_count != record_count || header.plaintext_length != plaintext_length {
        return fail(QencErrorCode::FormatInvalid);
    }
    let mut records = Vec::with_capacity(record_count as usize);
    let mut aggregate = 0_u64;
    for index in 0..record_count {
        check_cancelled(&mut cancelled)?;
        let encoded_index = reader.u32()?;
        let ciphertext_length = usize::try_from(reader.u32()?)
            .map_err(|_| QencError::new(QencErrorCode::ResourceLimit))?;
        let expected_length = if index + 1 < record_count {
            RECORD_MAXIMUM_BYTES as u64
        } else {
            plaintext_length - (u64::from(record_count - 1) * RECORD_MAXIMUM_BYTES as u64)
        };
        if encoded_index != index
            || ciphertext_length > RECORD_MAXIMUM_BYTES
            || ciphertext_length as u64 != expected_length
        {
            return fail(QencErrorCode::FormatInvalid);
        }
        let ciphertext = reader.read(ciphertext_length)?.to_vec();
        let tag = reader
            .read(TAG_BYTES)?
            .try_into()
            .map_err(|_| QencError::new(QencErrorCode::FormatInvalid))?;
        aggregate = aggregate
            .checked_add(ciphertext_length as u64)
            .ok_or_else(|| QencError::new(QencErrorCode::ResourceLimit))?;
        records.push(PayloadRecord {
            index,
            ciphertext,
            tag,
        });
    }
    if reader.remaining() != 0 || aggregate != plaintext_length {
        return fail(QencErrorCode::FormatInvalid);
    }
    check_cancelled(&mut cancelled)?;
    let identity = framed_identity(PAYLOAD_FRAME_PROFILE_ID, bytes, true)?;
    Ok(PayloadFrame {
        bytes: bytes.to_vec(),
        header,
        records,
        identity,
    })
}

fn validate_slots(slots: &Value) -> QencResult<()> {
    let slots = slots
        .as_array()
        .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))?;
    if slots.is_empty() {
        return fail(QencErrorCode::FormatInvalid);
    }
    if slots.len() > 255 {
        return fail(QencErrorCode::ResourceLimit);
    }
    let mut previous_slot_id: Option<&str> = None;
    let mut routes = HashSet::new();
    let mut recipients = HashSet::new();
    for slot in slots {
        let kind = string(slot, "slotKind")?;
        let slot_id = string(slot, "slotId")?;
        lower_hex::<32>(slot_id)?;
        if previous_slot_id.is_some_and(|previous| slot_id <= previous) {
            return fail(QencErrorCode::FormatInvalid);
        }
        previous_slot_id = Some(slot_id);
        exact_string(slot, "schema", "quantum-vault-envelope-slot/v3")?;
        if unsigned(slot, "version")? != 3 {
            return fail(QencErrorCode::FormatInvalid);
        }
        lower_hex::<40>(string(slot, "wrappedDEK")?)?;
        match kind {
            "threshold-recovery" => {
                exact_object(slot, THRESHOLD_SLOT_FIELDS)?;
                exact_suite(
                    slot,
                    "slotSuiteId",
                    "QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1",
                )?;
                let route = typed_reference(
                    slot.get("recoveryRouteRef")
                        .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))?,
                    "recovery-route",
                )?;
                if !routes.insert(route) {
                    return fail(QencErrorCode::FormatInvalid);
                }
            }
            "ml-kem-recipient" => {
                exact_object(slot, ML_KEM_SLOT_FIELDS)?;
                exact_suite(
                    slot,
                    "slotSuiteId",
                    "QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1",
                )?;
                lower_hex::<1568>(string(slot, "kemCiphertext")?)?;
                let recipient = typed_reference(
                    slot.get("recipientKeyRef")
                        .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))?,
                    "public-key",
                )?;
                let acceptance = typed_reference(
                    slot.get("recipientAcceptanceKeyRef")
                        .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))?,
                    "public-key",
                )?;
                if recipient == acceptance || !recipients.insert(recipient) {
                    return fail(QencErrorCode::FormatInvalid);
                }
            }
            _ => return fail(QencErrorCode::UnsupportedSuite),
        }
    }
    Ok(())
}

fn validate_envelope_document(bytes: &[u8]) -> QencResult<(Value, Vec<u8>)> {
    let decoded = decode_canonical_json(
        bytes,
        JsonDecoderLimits {
            maximum_bytes: CONTROL_MAXIMUM_BYTES,
            maximum_depth: 5,
            maximum_object_members: ML_KEM_SLOT_FIELDS.len(),
            maximum_array_items: 255,
            maximum_string_utf8_bytes: 3136,
        },
    )
    .map_err(map_decoder)?;
    let envelope = &decoded.value;
    exact_object(envelope, ENVELOPE_FIELDS)?;
    exact_string(envelope, "envelopeProfileId", "QV-CRYPTO-AGILE-ENVELOPE-v1")?;
    lower_hex::<32>(string(envelope, "slotSetTag")?)?;
    let manifest = envelope
        .get("manifest")
        .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))?;
    object(manifest)?;
    exact_object(manifest, MANIFEST_FIELDS)?;
    exact_string(manifest, "schema", "quantum-vault-envelope-manifest/v3")?;
    if unsigned(manifest, "version")? != 3 {
        return fail(QencErrorCode::FormatInvalid);
    }
    exact_suite(
        manifest,
        "cryptoSuiteId",
        "QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1",
    )?;
    exact_suite(manifest, "slotSetProfileId", "QV-SLOT-SET-KMAC256-v1")?;
    lower_hex::<32>(string(manifest, "archiveId")?)?;
    typed_reference(
        manifest
            .get("payloadRef")
            .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))?,
        "immutable-payload",
    )?;
    validate_slots(
        manifest
            .get("slots")
            .ok_or_else(|| QencError::new(QencErrorCode::FormatInvalid))?,
    )?;
    Ok((decoded.value, decoded.canonical_bytes))
}

pub fn read_envelope_frame(
    bytes: &[u8],
    mut cancelled: impl FnMut() -> bool,
) -> QencResult<EnvelopeFrame> {
    check_cancelled(&mut cancelled)?;
    if bytes.len() > CONTROL_MAXIMUM_BYTES + ENVELOPE_PREFIX_BYTES {
        return fail(QencErrorCode::ResourceLimit);
    }
    let mut reader = Reader::new(bytes);
    reader.expected(b"QVEN")?;
    if reader.u16()? != 1 || reader.u16()? != 0 {
        return fail(QencErrorCode::FormatInvalid);
    }
    let declared =
        usize::try_from(reader.u32()?).map_err(|_| QencError::new(QencErrorCode::ResourceLimit))?;
    if declared > CONTROL_MAXIMUM_BYTES {
        return fail(QencErrorCode::ResourceLimit);
    }
    if declared != reader.remaining() {
        return fail(QencErrorCode::FormatInvalid);
    }
    let (document, canonical_document_bytes) = validate_envelope_document(reader.read(declared)?)?;
    check_cancelled(&mut cancelled)?;
    let identity = framed_identity(ENVELOPE_FRAME_PROFILE_ID, bytes, false)?;
    Ok(EnvelopeFrame {
        bytes: bytes.to_vec(),
        canonical_document_bytes,
        document,
        identity,
    })
}
