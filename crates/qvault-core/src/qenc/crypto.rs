use std::fmt::{Debug, Display, Formatter};

use aes_gcm::aead::{Aead, AeadCore, AeadInOut, Payload};
use aes_gcm::KeyInit;
use aes_gcm::{Aes256Gcm, Nonce};
use qvault_openssl_provider::{aes256_kw_unwrap_32, aes256_kw_wrap_32, AesKwError};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::timing_safe_equal;
use crate::kdf::kmac256;
use crate::manifest::jcs::canonicalize_json_to_bytes;

use super::framing::{
    read_envelope_frame, read_payload_frame, validate_payload_header, EnvelopeFrame, PayloadFrame,
    PayloadHeader, QencError, QencErrorCode, PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES,
};

const CRYPTO_SUITE_ID: &str = crate::suite_registry::ARCHIVE.id;
const PAYLOAD_SUITE_ID: &str = crate::suite_registry::PAYLOAD.id;
const SLOT_SET_PROFILE_ID: &str = "QV-SLOT-SET-KMAC256-v1";
const MAXIMUM_CANDIDATES: usize = 64;
type Aes256GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryErrorCode {
    Cancelled,
    ConflictingDek,
    FixityFailed,
    FormatInvalid,
    OperationFailed,
    PayloadAuthenticationFailed,
    PolicyIneligible,
    RepresentationInvalid,
    ResourceLimit,
    SlotAuthenticationFailed,
    SlotNotOpened,
    UnsupportedSuite,
}

impl RecoveryErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::ConflictingDek => "conflicting-dek",
            Self::FixityFailed => "fixity-failed",
            Self::FormatInvalid => "format-invalid",
            Self::OperationFailed => "operation-failed",
            Self::PayloadAuthenticationFailed => "payload-authentication-failed",
            Self::PolicyIneligible => "policy-ineligible",
            Self::RepresentationInvalid => "representation-invalid",
            Self::ResourceLimit => "resource-limit",
            Self::SlotAuthenticationFailed => "slot-authentication-failed",
            Self::SlotNotOpened => "slot-not-opened",
            Self::UnsupportedSuite => "unsupported-suite",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "recovery work was cancelled",
            Self::ConflictingDek => "recovered keys conflict",
            Self::FixityFailed => "QENC identity did not match",
            Self::FormatInvalid => "recovery input is invalid",
            Self::OperationFailed => "recovery operation failed",
            Self::PayloadAuthenticationFailed => "payload did not authenticate",
            Self::PolicyIneligible => "secret or plaintext work is not authorized",
            Self::RepresentationInvalid => "representation validation failed",
            Self::ResourceLimit => "recovery resource limit exceeded",
            Self::SlotAuthenticationFailed => "slot set did not authenticate",
            Self::SlotNotOpened => "slot did not open",
            Self::UnsupportedSuite => "recovery suite is unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryError {
    code: RecoveryErrorCode,
}

impl RecoveryError {
    pub const fn new(code: RecoveryErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> RecoveryErrorCode {
        self.code
    }
}

impl Display for RecoveryError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for RecoveryError {}

type RecoveryResult<T> = Result<T, RecoveryError>;

fn fail<T>(code: RecoveryErrorCode) -> RecoveryResult<T> {
    Err(RecoveryError::new(code))
}

fn map_qenc(error: QencError) -> RecoveryError {
    RecoveryError::new(match error.code() {
        QencErrorCode::Cancelled => RecoveryErrorCode::Cancelled,
        QencErrorCode::FormatInvalid => RecoveryErrorCode::FormatInvalid,
        QencErrorCode::ResourceLimit => RecoveryErrorCode::ResourceLimit,
        QencErrorCode::UnsupportedSuite => RecoveryErrorCode::UnsupportedSuite,
    })
}

fn check_cancelled(cancelled: &mut impl FnMut() -> bool) -> RecoveryResult<()> {
    if cancelled() {
        return fail(RecoveryErrorCode::Cancelled);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedQencIdentities {
    pub envelope: [u8; 64],
    pub payload: [u8; 64],
}

#[derive(Clone, Copy)]
pub struct SlotCandidate<'a> {
    pub slot_id: &'a str,
    pub slot_secret: &'a [u8; 32],
}

pub struct AuthenticatedDek {
    dek: Zeroizing<[u8; 32]>,
    archive_id: [u8; 32],
    envelope_identity: [u8; 64],
    payload_identity: [u8; 64],
}

pub(crate) struct PayloadRecordAuthenticator<'a> {
    authenticated_dek: &'a AuthenticatedDek,
    header: &'a PayloadHeader,
    keys: PayloadKeys,
}

impl Debug for AuthenticatedDek {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticatedDek")
            .field("material", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthenticatedPayloadInfo {
    pub envelope_identity: [u8; 64],
    pub payload_identity: [u8; 64],
}

enum ContextField<'a> {
    Octets(&'a [u8]),
    Ascii(&'a str),
    Uint64(u64),
    Canonical(&'a [u8]),
}

impl ContextField<'_> {
    fn type_code(&self) -> u8 {
        match self {
            Self::Octets(_) => 0x01,
            Self::Ascii(_) => 0x02,
            Self::Uint64(_) => 0x03,
            Self::Canonical(_) => 0x06,
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Octets(bytes) | Self::Canonical(bytes) => bytes,
            Self::Ascii(value) => value.as_bytes(),
            Self::Uint64(_) => &[],
        }
    }
}

fn ascii_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
}

fn append_lp16(output: &mut Vec<u8>, value: &str) -> RecoveryResult<()> {
    if !ascii_id(value) {
        return fail(RecoveryErrorCode::FormatInvalid);
    }
    let length = u16::try_from(value.len())
        .map_err(|_| RecoveryError::new(RecoveryErrorCode::ResourceLimit))?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn context_frame(
    purpose: &str,
    fields: &[ContextField<'_>],
    maximum_bytes: usize,
) -> RecoveryResult<Vec<u8>> {
    let mut output = Vec::new();
    output.extend_from_slice(b"QVHF");
    output.extend_from_slice(&1_u16.to_be_bytes());
    append_lp16(&mut output, "qv-v3")?;
    append_lp16(&mut output, "qv-hash-frame-v1")?;
    append_lp16(&mut output, purpose)?;
    output.extend_from_slice(
        &u16::try_from(fields.len())
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::ResourceLimit))?
            .to_be_bytes(),
    );
    for (offset, field) in fields.iter().enumerate() {
        let value = match field {
            ContextField::Uint64(value) => value.to_be_bytes().to_vec(),
            _ => field.bytes().to_vec(),
        };
        if matches!(field, ContextField::Ascii(value) if !ascii_id(value)) {
            return fail(RecoveryErrorCode::FormatInvalid);
        }
        output.extend_from_slice(
            &u16::try_from(offset + 1)
                .map_err(|_| RecoveryError::new(RecoveryErrorCode::ResourceLimit))?
                .to_be_bytes(),
        );
        output.push(field.type_code());
        output.push(0);
        output.extend_from_slice(
            &u64::try_from(value.len())
                .map_err(|_| RecoveryError::new(RecoveryErrorCode::ResourceLimit))?
                .to_be_bytes(),
        );
        output.extend_from_slice(&value);
        if output.len() > maximum_bytes {
            return fail(RecoveryErrorCode::ResourceLimit);
        }
    }
    Ok(output)
}

fn string<'a>(value: &'a Value, name: &str) -> RecoveryResult<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| RecoveryError::new(RecoveryErrorCode::FormatInvalid))
}

fn hex_bytes<const N: usize>(value: &str) -> RecoveryResult<[u8; N]> {
    let decoded =
        hex::decode(value).map_err(|_| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?;
    decoded
        .try_into()
        .map_err(|_| RecoveryError::new(RecoveryErrorCode::FormatInvalid))
}

fn kmac32(key: &[u8], input: &[u8], customization: &str) -> RecoveryResult<Zeroizing<[u8; 32]>> {
    let output = kmac256(key, input, 32, customization)
        .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
    let fixed = output
        .as_slice()
        .try_into()
        .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
    Ok(Zeroizing::new(fixed))
}

fn slot_context(
    archive_id: &[u8; 32],
    payload_id: &[u8; 64],
    slot: &Value,
) -> RecoveryResult<Vec<u8>> {
    let suite = string(slot, "slotSuiteId")?;
    let kind = string(slot, "slotKind")?;
    let slot_id = hex_bytes::<32>(string(slot, "slotId")?)?;
    match kind {
        "threshold-recovery" => {
            let route = hex_bytes::<64>(string(
                slot.get("recoveryRouteRef")
                    .ok_or_else(|| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?,
                "digestValue",
            )?)?;
            context_frame(
                "slot-kek-context/v1",
                &[
                    ContextField::Uint64(3),
                    ContextField::Ascii(CRYPTO_SUITE_ID),
                    ContextField::Ascii(suite),
                    ContextField::Ascii(kind),
                    ContextField::Octets(archive_id),
                    ContextField::Octets(payload_id),
                    ContextField::Octets(&slot_id),
                    ContextField::Octets(&route),
                    ContextField::Ascii("wrap-dek"),
                ],
                4096,
            )
        }
        "ml-kem-recipient" => {
            let recipient = hex_bytes::<64>(string(
                slot.get("recipientKeyRef")
                    .ok_or_else(|| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?,
                "digestValue",
            )?)?;
            let acceptance = hex_bytes::<64>(string(
                slot.get("recipientAcceptanceKeyRef")
                    .ok_or_else(|| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?,
                "digestValue",
            )?)?;
            let kem = hex_bytes::<1568>(string(slot, "kemCiphertext")?)?;
            context_frame(
                "slot-kek-context/v1",
                &[
                    ContextField::Uint64(3),
                    ContextField::Ascii(CRYPTO_SUITE_ID),
                    ContextField::Ascii(suite),
                    ContextField::Ascii(kind),
                    ContextField::Octets(archive_id),
                    ContextField::Octets(payload_id),
                    ContextField::Octets(&slot_id),
                    ContextField::Octets(&recipient),
                    ContextField::Octets(&acceptance),
                    ContextField::Octets(&kem),
                    ContextField::Ascii("wrap-dek"),
                ],
                4096,
            )
        }
        _ => fail(RecoveryErrorCode::UnsupportedSuite),
    }
}

fn slot_set_tag(
    dek: &[u8; 32],
    archive_id: &[u8; 32],
    payload_id: &[u8; 64],
    manifest: &Value,
) -> RecoveryResult<Zeroizing<[u8; 32]>> {
    let key_context = context_frame(
        "slot-set-tag-key-context/v1",
        &[
            ContextField::Uint64(3),
            ContextField::Ascii(CRYPTO_SUITE_ID),
            ContextField::Ascii(SLOT_SET_PROFILE_ID),
            ContextField::Octets(archive_id),
            ContextField::Octets(payload_id),
        ],
        4096,
    )?;
    let tag_key = kmac32(dek, &key_context, "QV-v3 slot-set tag key")?;
    let manifest_bytes = canonicalize_json_to_bytes(manifest)
        .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
    let tag_input = context_frame(
        "slot-set-tag/v1",
        &[
            ContextField::Uint64(3),
            ContextField::Ascii(CRYPTO_SUITE_ID),
            ContextField::Ascii(SLOT_SET_PROFILE_ID),
            ContextField::Octets(archive_id),
            ContextField::Octets(payload_id),
            ContextField::Canonical(&manifest_bytes),
        ],
        1024 * 1024,
    )?;
    kmac32(tag_key.as_slice(), &tag_input, "QV-v3 slot-set tag")
}

#[cfg(test)]
thread_local! {
    static UNWRAP_FAULT: std::cell::Cell<Option<(usize, AesKwError)>> = const { std::cell::Cell::new(None) };
}

fn unwrap_slot(kek: &[u8; 32], wrapped: &[u8; 40]) -> Result<Zeroizing<[u8; 32]>, AesKwError> {
    #[cfg(test)]
    if let Some((remaining, error)) = UNWRAP_FAULT.get() {
        if remaining == 1 {
            UNWRAP_FAULT.set(None);
            return Err(error);
        }
        UNWRAP_FAULT.set(Some((remaining - 1, error)));
    }
    aes256_kw_unwrap_32(kek, wrapped)
}

pub fn recover_authenticated_dek(
    envelope_bytes: &[u8],
    expected: ExpectedQencIdentities,
    candidates: &[SlotCandidate<'_>],
    authorize_secret_work: impl FnOnce() -> bool,
    cancelled: impl FnMut() -> bool,
) -> RecoveryResult<AuthenticatedDek> {
    recover_authenticated_dek_observed(
        envelope_bytes,
        expected,
        candidates,
        authorize_secret_work,
        || {},
        cancelled,
    )
}

pub(crate) fn recover_authenticated_dek_observed(
    envelope_bytes: &[u8],
    expected: ExpectedQencIdentities,
    candidates: &[SlotCandidate<'_>],
    authorize_secret_work: impl FnOnce() -> bool,
    mut provider_work: impl FnMut(),
    mut cancelled: impl FnMut() -> bool,
) -> RecoveryResult<AuthenticatedDek> {
    let envelope = read_envelope_frame(envelope_bytes, &mut cancelled).map_err(map_qenc)?;
    if !timing_safe_equal(&envelope.identity.digest, &expected.envelope) {
        return fail(RecoveryErrorCode::FixityFailed);
    }
    if !authorize_secret_work() {
        return fail(RecoveryErrorCode::PolicyIneligible);
    }
    if candidates.len() > MAXIMUM_CANDIDATES {
        return fail(RecoveryErrorCode::ResourceLimit);
    }
    if candidates.is_empty() {
        return fail(RecoveryErrorCode::FormatInvalid);
    }
    let document = &envelope.document;
    let manifest = document
        .get("manifest")
        .ok_or_else(|| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?;
    let archive_id = hex_bytes::<32>(string(manifest, "archiveId")?)?;
    let payload_ref = manifest
        .get("payloadRef")
        .ok_or_else(|| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?;
    let payload_identity = hex_bytes::<64>(string(payload_ref, "digestValue")?)?;
    if !timing_safe_equal(&payload_identity, &expected.payload) {
        return fail(RecoveryErrorCode::FixityFailed);
    }
    let expected_tag = hex_bytes::<32>(string(document, "slotSetTag")?)?;
    let slots = manifest
        .get("slots")
        .and_then(Value::as_array)
        .ok_or_else(|| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?;
    let snapshots = candidates
        .iter()
        .map(|candidate| {
            hex_bytes::<32>(candidate.slot_id)
                .map(|slot_id| (slot_id, Zeroizing::new(*candidate.slot_secret)))
        })
        .collect::<RecoveryResult<Vec<_>>>()?;
    let mut authenticated = Vec::<Zeroizing<[u8; 32]>>::new();
    let mut authentication_failed = false;
    for (candidate_id, secret) in &snapshots {
        check_cancelled(&mut cancelled)?;
        let Some(slot) = slots.iter().find(|slot| {
            string(slot, "slotId")
                .ok()
                .and_then(|value| hex_bytes::<32>(value).ok())
                .is_some_and(|slot_id| timing_safe_equal(&slot_id, candidate_id))
        }) else {
            continue;
        };
        let context = slot_context(&archive_id, &payload_identity, slot)?;
        provider_work();
        let kek = kmac32(secret.as_slice(), &context, "QV-v3 slot KEK")?;
        let wrapped = hex_bytes::<40>(string(slot, "wrappedDEK")?)?;
        provider_work();
        let dek = match unwrap_slot(&kek, &wrapped) {
            Ok(dek) => dek,
            Err(AesKwError::IntegrityCheckFailed) => continue,
            Err(_) => return fail(RecoveryErrorCode::OperationFailed),
        };
        provider_work();
        provider_work();
        let tag = slot_set_tag(&dek, &archive_id, &payload_identity, manifest)?;
        if timing_safe_equal(tag.as_slice(), &expected_tag) {
            authenticated.push(dek);
        } else {
            authentication_failed = true;
        }
    }
    if authenticated.is_empty() {
        return fail(if authentication_failed {
            RecoveryErrorCode::SlotAuthenticationFailed
        } else {
            RecoveryErrorCode::SlotNotOpened
        });
    }
    if authenticated[1..]
        .iter()
        .any(|candidate| !timing_safe_equal(authenticated[0].as_slice(), candidate.as_slice()))
    {
        return fail(RecoveryErrorCode::ConflictingDek);
    }
    check_cancelled(&mut cancelled)?;
    let dek = authenticated
        .pop()
        .ok_or_else(|| RecoveryError::new(RecoveryErrorCode::SlotNotOpened))?;
    Ok(AuthenticatedDek {
        dek,
        archive_id,
        envelope_identity: envelope.identity.digest,
        payload_identity,
    })
}

const RECORD_PLAINTEXT_BYTES: usize = 1_048_576;
const DIGEST_ALGORITHM_ID: &str = "QV-DIGEST-SHA3-512-v1";

fn typed_reference(digest: &[u8; 64], object_type: &str) -> Value {
    json!({
        "digestAlgorithm": DIGEST_ALGORITHM_ID,
        "digestValue": hex::encode(digest),
        "objectType": object_type,
    })
}

/// Encrypt one in-memory plaintext into a QVPL frame under `dek`, as the JavaScript writer
/// does: the header built here, keys and nonce prefix from the shared key schedule, then one
/// AES-256-GCM record per started MiB with nonce prefix || index. The frame is read back.
pub fn encrypt_payload(
    dek: &[u8; 32],
    archive_id: &[u8; 32],
    payload_domain: &[u8; 32],
    representation_root: &[u8; 64],
    plaintext: &[u8],
    mut cancelled: impl FnMut() -> bool,
) -> RecoveryResult<PayloadFrame> {
    let mut frame = Zeroizing::new(Vec::new());
    write_payload_records(
        dek,
        archive_id,
        payload_domain,
        representation_root,
        plaintext.len() as u64,
        &mut &plaintext[..],
        &mut *frame,
        PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES as u64,
        &mut cancelled,
    )?;
    read_payload_frame(&frame, cancelled).map_err(map_qenc)
}

/// Encrypt a length-bound stream. The sink sees only public framing and authenticated ciphertext.
/// Callers retain this provisional output until readback and source revalidation succeed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_payload_records(
    dek: &[u8; 32],
    archive_id: &[u8; 32],
    payload_domain: &[u8; 32],
    representation_root: &[u8; 64],
    length: u64,
    source: &mut impl std::io::Read,
    output: &mut impl std::io::Write,
    maximum_frame_bytes: u64,
    mut cancelled: impl FnMut() -> bool,
) -> RecoveryResult<u64> {
    check_cancelled(&mut cancelled)?;
    let chunk_count = length.div_ceil(RECORD_PLAINTEXT_BYTES as u64).max(1);
    if chunk_count > 16_384 {
        return fail(RecoveryErrorCode::ResourceLimit);
    }
    let header_bytes = canonicalize_json_to_bytes(&json!({
        "archiveId": hex::encode(archive_id),
        "chunkCount": chunk_count,
        "chunkPlaintextMaximumBytes": RECORD_PLAINTEXT_BYTES,
        "cryptoSuiteId": CRYPTO_SUITE_ID,
        "payloadDomain": hex::encode(payload_domain),
        "payloadHeaderProfileId": "QV-PAYLOAD-HEADER-v1",
        "payloadSuiteId": PAYLOAD_SUITE_ID,
        "plaintextLength": length,
        "representationRootRef": typed_reference(representation_root, "representation-manifest"),
        "schema": "quantum-vault-immutable-payload-header/v3",
        "version": 3,
    }))
    .map_err(|_| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?;
    let header = validate_payload_header(&header_bytes).map_err(map_qenc)?;
    let total = 24 + header_bytes.len() as u64 + length + 24 * chunk_count;
    if total > maximum_frame_bytes {
        return fail(RecoveryErrorCode::ResourceLimit);
    }
    let keys = payload_keys(dek, &header)?;
    let cipher = Aes256Gcm::new_from_slice(keys.encryption.as_slice())
        .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
    let io_error = |_| RecoveryError::new(RecoveryErrorCode::OperationFailed);
    let mut prefix = Vec::with_capacity(24 + header_bytes.len());
    prefix.extend_from_slice(b"QVPL");
    prefix.extend_from_slice(&1_u16.to_be_bytes());
    prefix.extend_from_slice(&0_u16.to_be_bytes());
    prefix.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    prefix.extend_from_slice(&(chunk_count as u32).to_be_bytes());
    prefix.extend_from_slice(&length.to_be_bytes());
    prefix.extend_from_slice(&header_bytes);
    output.write_all(&prefix).map_err(io_error)?;
    let mut record = Zeroizing::new(vec![
        0_u8;
        length.min(RECORD_PLAINTEXT_BYTES as u64) as usize
    ]);
    let mut left = length;
    for index in 0..chunk_count as u32 {
        check_cancelled(&mut cancelled)?;
        let size = left.min(RECORD_PLAINTEXT_BYTES as u64) as usize;
        let part = &mut record[..size];
        source.read_exact(part).map_err(io_error)?;
        let mut nonce = [0_u8; 12];
        nonce[..8].copy_from_slice(keys.nonce_prefix.as_slice());
        nonce[8..].copy_from_slice(&index.to_be_bytes());
        let aad = record_aad(&header, index, part.len())?;
        let tag = cipher
            .encrypt_inout_detached(
                &Nonce::try_from(nonce.as_slice())
                    .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?,
                &aad,
                (&mut *part).into(),
            )
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
        output.write_all(&index.to_be_bytes()).map_err(io_error)?;
        output
            .write_all(&(size as u32).to_be_bytes())
            .map_err(io_error)?;
        output.write_all(part).map_err(io_error)?;
        output.write_all(&tag).map_err(io_error)?;
        left -= size as u64;
    }
    if source.read(&mut [0; 1]).map_err(io_error)? != 0 {
        return fail(RecoveryErrorCode::FixityFailed);
    }
    Ok(total)
}

/// Build the one-slot envelope a personal kit carries: a threshold-recovery slot whose KEK is
/// KMAC256 of the recovery secret over the slot context and which wraps `dek` with RFC 3394,
/// then the slot-set tag under `dek`. The frame is read back.
pub fn build_threshold_envelope(
    dek: &[u8; 32],
    archive_id: &[u8; 32],
    payload_id: &[u8; 64],
    slot_id: &[u8; 32],
    recovery_route: &[u8; 64],
    recovery_secret: &[u8; 32],
) -> RecoveryResult<EnvelopeFrame> {
    let mut slot = json!({
        "recoveryRouteRef": typed_reference(recovery_route, "recovery-route"),
        "schema": "quantum-vault-envelope-slot/v3",
        "slotId": hex::encode(slot_id),
        "slotKind": "threshold-recovery",
        "slotSuiteId": "QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1",
        "version": 3,
    });
    let kek = kmac32(
        recovery_secret,
        &slot_context(archive_id, payload_id, &slot)?,
        "QV-v3 slot KEK",
    )?;
    let wrapped = aes256_kw_wrap_32(&kek, dek)
        .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
    slot["wrappedDEK"] = Value::String(hex::encode(wrapped));
    let manifest = json!({
        "archiveId": hex::encode(archive_id),
        "cryptoSuiteId": CRYPTO_SUITE_ID,
        "payloadRef": typed_reference(payload_id, "immutable-payload"),
        "schema": "quantum-vault-envelope-manifest/v3",
        "slotSetProfileId": SLOT_SET_PROFILE_ID,
        "slots": [slot],
        "version": 3,
    });
    let tag = slot_set_tag(dek, archive_id, payload_id, &manifest)?;
    let document = canonicalize_json_to_bytes(&json!({
        "envelopeProfileId": "QV-CRYPTO-AGILE-ENVELOPE-v1",
        "manifest": manifest,
        "slotSetTag": hex::encode(tag.as_slice()),
    }))
    .map_err(|_| RecoveryError::new(RecoveryErrorCode::FormatInvalid))?;
    let mut frame = Vec::with_capacity(12 + document.len());
    frame.extend_from_slice(b"QVEN");
    frame.extend_from_slice(&1_u16.to_be_bytes());
    frame.extend_from_slice(&0_u16.to_be_bytes());
    frame.extend_from_slice(
        &u32::try_from(document.len())
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::ResourceLimit))?
            .to_be_bytes(),
    );
    frame.extend_from_slice(&document);
    read_envelope_frame(&frame, || false).map_err(map_qenc)
}

struct PayloadKeys {
    encryption: Zeroizing<[u8; 32]>,
    _iv: Zeroizing<[u8; 32]>,
    nonce_prefix: Zeroizing<[u8; 8]>,
}

fn payload_keys(dek: &[u8; 32], header: &PayloadHeader) -> RecoveryResult<PayloadKeys> {
    let context = context_frame(
        "payload-key-context/v1",
        &[
            ContextField::Ascii(CRYPTO_SUITE_ID),
            ContextField::Ascii(PAYLOAD_SUITE_ID),
            ContextField::Octets(&header.archive_id),
            ContextField::Octets(&header.payload_domain),
            ContextField::Canonical(&header.canonical_bytes),
        ],
        1024 * 1024,
    )?;
    let encryption_key = kmac32(dek, &context, "QV-v3 payload encryption key")?;
    let iv_key = kmac32(dek, &context, "QV-v3 payload IV key")?;
    let prefix = kmac256(
        iv_key.as_slice(),
        &header.payload_domain,
        8,
        "QV-v3 payload nonce prefix",
    )
    .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
    let prefix = Zeroizing::new(
        prefix
            .as_slice()
            .try_into()
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?,
    );
    Ok(PayloadKeys {
        encryption: encryption_key,
        _iv: iv_key,
        nonce_prefix: prefix,
    })
}

fn record_aad(
    header: &PayloadHeader,
    index: u32,
    ciphertext_length: usize,
) -> RecoveryResult<Vec<u8>> {
    context_frame(
        "payload-chunk-aad/v1",
        &[
            ContextField::Canonical(&header.canonical_bytes),
            ContextField::Uint64(u64::from(index)),
            ContextField::Uint64(ciphertext_length as u64),
            ContextField::Uint64(ciphertext_length as u64),
            ContextField::Uint64(u64::from(header.chunk_count)),
        ],
        4096,
    )
}

pub(crate) fn begin_payload_record_authentication<'a>(
    authenticated_dek: &'a AuthenticatedDek,
    header: &'a PayloadHeader,
    payload_identity: &[u8; 64],
    mut provider_work: impl FnMut(),
) -> RecoveryResult<PayloadRecordAuthenticator<'a>> {
    if !timing_safe_equal(payload_identity, &authenticated_dek.payload_identity)
        || !timing_safe_equal(&header.archive_id, &authenticated_dek.archive_id)
    {
        return fail(RecoveryErrorCode::FixityFailed);
    }
    provider_work();
    provider_work();
    provider_work();
    Ok(PayloadRecordAuthenticator {
        authenticated_dek,
        header,
        keys: payload_keys(&authenticated_dek.dek, header)?,
    })
}

impl PayloadRecordAuthenticator<'_> {
    pub(crate) fn authenticate_record(
        &self,
        index: u32,
        ciphertext: &mut Zeroizing<Vec<u8>>,
        tag: &[u8; 16],
        mut provider_work: impl FnMut(),
        mut cancelled: impl FnMut() -> bool,
    ) -> RecoveryResult<()> {
        check_cancelled(&mut cancelled)?;
        if index >= self.header.chunk_count {
            return fail(RecoveryErrorCode::FormatInvalid);
        }
        let expected_length = if index + 1 < self.header.chunk_count {
            1_048_576_u64
        } else {
            self.header.plaintext_length - (u64::from(self.header.chunk_count - 1) * 1_048_576_u64)
        };
        if u64::try_from(ciphertext.len()).ok() != Some(expected_length) {
            return fail(RecoveryErrorCode::FormatInvalid);
        }
        let mut nonce_bytes = [0_u8; 12];
        nonce_bytes[..8].copy_from_slice(self.keys.nonce_prefix.as_slice());
        nonce_bytes[8..].copy_from_slice(&index.to_be_bytes());
        let nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
        let aad = record_aad(self.header, index, ciphertext.len())?;
        let gcm_tag = aes_gcm::aead::Tag::<Aes256Gcm>::try_from(tag.as_slice())
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
        let cipher = Aes256Gcm::new_from_slice(self.keys.encryption.as_slice())
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
        provider_work();
        cipher
            .decrypt_inout_detached(&nonce, &aad, ciphertext.as_mut_slice().into(), &gcm_tag)
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::PayloadAuthenticationFailed))?;
        nonce_bytes.zeroize();
        check_cancelled(&mut cancelled)
    }

    pub(crate) fn info(&self) -> AuthenticatedPayloadInfo {
        AuthenticatedPayloadInfo {
            envelope_identity: self.authenticated_dek.envelope_identity,
            payload_identity: self.authenticated_dek.payload_identity,
        }
    }
}

pub fn with_authenticated_payload<T>(
    authenticated_dek: &AuthenticatedDek,
    payload_bytes: &[u8],
    validate_representation: impl FnMut(&[u8], &PayloadHeader) -> bool,
    authorize_plaintext_release: impl FnOnce(&PayloadHeader) -> bool,
    consume: impl FnOnce(&[u8], AuthenticatedPayloadInfo) -> T,
    cancelled: impl FnMut() -> bool,
) -> RecoveryResult<T> {
    with_authenticated_payload_observed(
        authenticated_dek,
        payload_bytes,
        validate_representation,
        authorize_plaintext_release,
        consume,
        || {},
        cancelled,
    )
}

pub(crate) fn with_authenticated_payload_observed<T>(
    authenticated_dek: &AuthenticatedDek,
    payload_bytes: &[u8],
    mut validate_representation: impl FnMut(&[u8], &PayloadHeader) -> bool,
    authorize_plaintext_release: impl FnOnce(&PayloadHeader) -> bool,
    consume: impl FnOnce(&[u8], AuthenticatedPayloadInfo) -> T,
    mut provider_work: impl FnMut(),
    mut cancelled: impl FnMut() -> bool,
) -> RecoveryResult<T> {
    let payload = read_payload_frame(payload_bytes, &mut cancelled).map_err(map_qenc)?;
    if !timing_safe_equal(
        &payload.identity.digest,
        &authenticated_dek.payload_identity,
    ) || !timing_safe_equal(&payload.header.archive_id, &authenticated_dek.archive_id)
    {
        return fail(RecoveryErrorCode::FixityFailed);
    }
    provider_work();
    provider_work();
    provider_work();
    let keys = payload_keys(&authenticated_dek.dek, &payload.header)?;
    let mut staged = Zeroizing::new(Vec::with_capacity(payload.header.plaintext_length as usize));
    let cipher = Aes256Gcm::new_from_slice(keys.encryption.as_slice())
        .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
    for record in &payload.records {
        check_cancelled(&mut cancelled)?;
        let mut nonce_bytes = [0_u8; 12];
        nonce_bytes[..8].copy_from_slice(keys.nonce_prefix.as_slice());
        nonce_bytes[8..].copy_from_slice(&record.index.to_be_bytes());
        let nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| RecoveryError::new(RecoveryErrorCode::OperationFailed))?;
        let aad = record_aad(&payload.header, record.index, record.ciphertext.len())?;
        let mut sealed = Zeroizing::new(Vec::with_capacity(record.ciphertext.len() + 16));
        sealed.extend_from_slice(&record.ciphertext);
        sealed.extend_from_slice(&record.tag);
        provider_work();
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: sealed.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| RecoveryError::new(RecoveryErrorCode::PayloadAuthenticationFailed))?,
        );
        if plaintext.len() != record.ciphertext.len() {
            return fail(RecoveryErrorCode::PayloadAuthenticationFailed);
        }
        staged.extend_from_slice(&plaintext);
        nonce_bytes.zeroize();
    }
    if staged.len() != payload.header.plaintext_length as usize {
        return fail(RecoveryErrorCode::PayloadAuthenticationFailed);
    }
    check_cancelled(&mut cancelled)?;
    if !validate_representation(staged.as_slice(), &payload.header) {
        return fail(RecoveryErrorCode::RepresentationInvalid);
    }
    check_cancelled(&mut cancelled)?;
    if !authorize_plaintext_release(&payload.header) {
        return fail(RecoveryErrorCode::PolicyIneligible);
    }
    check_cancelled(&mut cancelled)?;
    Ok(consume(
        staged.as_slice(),
        AuthenticatedPayloadInfo {
            envelope_identity: authenticated_dek.envelope_identity,
            payload_identity: authenticated_dek.payload_identity,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use crate::hash::sha3_512;
    use crate::manifest::strict_json::parse_json_bytes_strict;

    use super::*;

    const COMPOSITION_BYTES: &[u8] =
        include_bytes!("../../tests/data/corpus/v3/crypto-suite/composition.kat.json");
    const QENC_RECORD_CORPUS_BYTES: &[u8] =
        include_bytes!("../../tests/data/corpus/v3/m2/qenc-records/index.json");
    const ZERO_PAYLOAD_BYTES: &[u8] =
        include_bytes!("../../tests/data/corpus/v3/m2/qenc-records/zero-plaintext.qvpl");
    const ZERO_TAMPER_BYTES: &[u8] = include_bytes!(
        "../../tests/data/corpus/v3/m2/qenc-records/zero-plaintext.tampered-final-tag.qvpl"
    );
    const TWO_RECORD_PAYLOAD_BYTES: &[u8] =
        include_bytes!("../../tests/data/corpus/v3/m2/qenc-records/two-record-short-final.qvpl");
    const TWO_RECORD_TAMPER_BYTES: &[u8] = include_bytes!(
        "../../tests/data/corpus/v3/m2/qenc-records/two-record-short-final.tampered-final-tag.qvpl"
    );

    fn corpus() -> Value {
        parse_json_bytes_strict(COMPOSITION_BYTES).expect("strict composition corpus")
    }

    fn fixed<const N: usize>(section: &str, name: &str) -> [u8; N] {
        hex::decode(corpus()[section][name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn qenc_record_corpus() -> Value {
        parse_json_bytes_strict(QENC_RECORD_CORPUS_BYTES).expect("strict QENC record corpus")
    }

    fn qenc_record_frame(name: &str) -> &'static [u8] {
        match name {
            "zero-plaintext.qvpl" => ZERO_PAYLOAD_BYTES,
            "zero-plaintext.tampered-final-tag.qvpl" => ZERO_TAMPER_BYTES,
            "two-record-short-final.qvpl" => TWO_RECORD_PAYLOAD_BYTES,
            "two-record-short-final.tampered-final-tag.qvpl" => TWO_RECORD_TAMPER_BYTES,
            _ => panic!("unknown QENC record corpus file"),
        }
    }

    fn qenc_record_secret<const N: usize>(name: &str) -> [u8; N] {
        hex::decode(qenc_record_corpus()["inputs"][name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn expected_qenc_record_plaintext(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| {
                ((197 * index + 29 * (index / 256) + 0x53) & 0xff)
                    .try_into()
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn operational_unwrap_errors_are_terminal_even_after_an_authenticated_candidate() {
        let kat = corpus();
        let envelope = hex::decode(kat["expected"]["envelopeFrameHex"].as_str().unwrap()).unwrap();
        let expected = ExpectedQencIdentities {
            envelope: fixed("expected", "envelopeId"),
            payload: fixed("expected", "payloadId"),
        };
        let secret = fixed::<32>("inputs", "recoverySecret");
        let candidate = SlotCandidate {
            slot_id: kat["inputs"]["slotId"].as_str().unwrap(),
            slot_secret: &secret,
        };
        for (fault, success, calls) in [
            (Some((1, AesKwError::ProviderOperationFailed)), false, 2),
            (Some((2, AesKwError::ProviderOperationFailed)), false, 6),
            (Some((1, AesKwError::ProviderUnavailable)), false, 2),
            (Some((2, AesKwError::ProviderUnavailable)), false, 6),
            (Some((1, AesKwError::ProviderIdentityMismatch)), false, 2),
            (Some((2, AesKwError::ProviderIdentityMismatch)), false, 6),
            (Some((1, AesKwError::UnsupportedRuntime)), false, 2),
            (Some((2, AesKwError::UnsupportedRuntime)), false, 6),
            (Some((1, AesKwError::IntegrityCheckFailed)), true, 10),
            (Some((2, AesKwError::IntegrityCheckFailed)), true, 10),
            (None, true, 12),
        ] {
            UNWRAP_FAULT.set(fault);
            let mut observed = 0;
            let result = recover_authenticated_dek_observed(
                &envelope,
                expected,
                &[candidate, candidate, candidate],
                || true,
                || observed += 1,
                || false,
            );
            assert_eq!(observed, calls);
            assert_eq!(UNWRAP_FAULT.get(), None);
            if success {
                assert!(result.is_ok());
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    RecoveryErrorCode::OperationFailed
                );
            }
        }
    }

    #[test]
    fn shared_zero_and_two_record_corpus_pins_current_record_aad_and_decrypts() {
        let corpus = qenc_record_corpus();
        for vector in corpus["cases"].as_array().unwrap() {
            let frame = qenc_record_frame(vector["file"].as_str().unwrap());
            let parsed = read_payload_frame(frame, || false).expect("shared QVPL frame");
            let expected_aad = vector["aadHex"].as_array().unwrap();
            assert_eq!(parsed.records.len(), expected_aad.len());
            for (record, expected) in parsed.records.iter().zip(expected_aad) {
                assert_eq!(
                    hex::encode(
                        record_aad(&parsed.header, record.index, record.ciphertext.len()).unwrap()
                    ),
                    expected.as_str().unwrap()
                );
            }
            assert_eq!(
                hex::encode(sha3_512(frame)),
                vector["frameSha3_512"].as_str().unwrap()
            );
            let authenticated = AuthenticatedDek {
                dek: Zeroizing::new(qenc_record_secret("dekHex")),
                archive_id: qenc_record_secret("archiveId"),
                envelope_identity: [0_u8; 64],
                payload_identity: parsed.identity.digest,
            };
            let length = vector["plaintextLength"].as_u64().unwrap() as usize;
            let expected_plaintext = expected_qenc_record_plaintext(length);
            let consumed = Cell::new(false);
            let result = with_authenticated_payload(
                &authenticated,
                frame,
                |plaintext, header| {
                    assert_eq!(header.plaintext_length, length as u64);
                    plaintext == expected_plaintext
                },
                |_| true,
                |plaintext, _| {
                    consumed.set(true);
                    plaintext.len()
                },
                || false,
            )
            .expect("shared QENC record corpus authentication");
            assert_eq!(result, length);
            assert!(consumed.get());
        }
    }

    #[test]
    fn shared_qenc_tag_negatives_pin_metadata_and_release_nothing() {
        let corpus = qenc_record_corpus();
        for vector in corpus["negatives"].as_array().unwrap() {
            for field in [
                "allocationCeilingBytes",
                "expectedGcmDecryptCalls",
                "expectedPlaintextCallbackCount",
                "expectedProviderCallCount",
                "family",
                "firstFailingStage",
                "firstFailingSuborder",
                "internalErrorClass",
                "publicErrorClass",
                "treatment",
            ] {
                assert!(vector.get(field).is_some(), "negative missing {field}");
            }
            assert_eq!(vector["plaintextCallbackForbidden"], true);
            assert_eq!(vector["expectedPlaintextCallbackCount"], 0);
            let frame = qenc_record_frame(vector["file"].as_str().unwrap());
            assert_eq!(
                hex::encode(sha3_512(frame)),
                vector["frameSha3_512"].as_str().unwrap()
            );
            let parsed = read_payload_frame(frame, || false).expect("structural tag tamper");
            assert_eq!(
                parsed.records.len() as u64,
                vector["expectedGcmDecryptCalls"].as_u64().unwrap()
            );
            let authenticated = AuthenticatedDek {
                dek: Zeroizing::new(qenc_record_secret("dekHex")),
                archive_id: qenc_record_secret("archiveId"),
                envelope_identity: [0_u8; 64],
                payload_identity: parsed.identity.digest,
            };
            let validated = Cell::new(false);
            let authorized = Cell::new(false);
            let consumed = Cell::new(false);
            let error = with_authenticated_payload(
                &authenticated,
                frame,
                |_, _| {
                    validated.set(true);
                    true
                },
                |_| {
                    authorized.set(true);
                    true
                },
                |_, _| consumed.set(true),
                || false,
            )
            .expect_err("shared final-tag tamper");
            assert_eq!(error.code(), RecoveryErrorCode::PayloadAuthenticationFailed);
            assert!(!validated.get());
            assert!(!authorized.get());
            assert!(!consumed.get());
        }
    }

    #[test]
    fn authenticated_decrypt_stages_nothing_on_gcm_tag_tamper() {
        let mut frame =
            hex::decode(corpus()["expected"]["payloadFrameHex"].as_str().unwrap()).unwrap();
        *frame.last_mut().unwrap() ^= 1;
        let parsed = read_payload_frame(&frame, || false).expect("structurally valid tamper");
        let authenticated = AuthenticatedDek {
            dek: Zeroizing::new(fixed("inputs", "dek")),
            archive_id: fixed("inputs", "archiveId"),
            envelope_identity: [0_u8; 64],
            payload_identity: parsed.identity.digest,
        };
        let validated = Cell::new(false);
        let authorized = Cell::new(false);
        let consumed = Cell::new(false);
        let error = with_authenticated_payload(
            &authenticated,
            &frame,
            |_, _| {
                validated.set(true);
                true
            },
            |_| {
                authorized.set(true);
                true
            },
            |_, _| consumed.set(true),
            || false,
        )
        .expect_err("GCM tag tamper");
        assert_eq!(error.code(), RecoveryErrorCode::PayloadAuthenticationFailed);
        assert!(!validated.get());
        assert!(!authorized.get());
        assert!(!consumed.get());
    }

    #[test]
    fn ml_kem_slot_context_matches_the_independent_js_encoder() {
        let slot = serde_json::json!({
            "kemCiphertext": "aa".repeat(1568),
            "recipientAcceptanceKeyRef": { "digestValue": "55".repeat(64) },
            "recipientKeyRef": { "digestValue": "44".repeat(64) },
            "slotId": "33".repeat(32),
            "slotKind": "ml-kem-recipient",
            "slotSuiteId": "QV-SLOT-ML-KEM-1024-KMAC256-AES-256-KW-v1"
        });
        let context = slot_context(&[0x11; 32], &[0x22; 64], &slot).expect("ML-KEM context");
        assert_eq!(context.len(), 2121);
        assert_eq!(
            hex::encode(sha3_512(&context)),
            "3eca2046166a54774d32ca32f0ff4004f3fe6cadd6efc5f70af9ad589f65b20c97c3d9f2c9e62fe54c441a4b53dd64a4bb1571a296be2d4927ca10567fb79bcf"
        );
    }
}
