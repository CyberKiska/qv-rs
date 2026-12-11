use std::fmt::{Display, Formatter};

use fips204::traits::{SerDes, Verifier};
use subtle::ConstantTimeEq;

use crate::v3::archive_objects::signature_input::{
    read_selected_signature_input, SignatureInput, COMPOSITE_SIGNATURE_SUITE_ID,
    SIGNATURE_SUITE_ID, SLH_DSA_SIGNATURE_SUITE_ID,
};
use crate::v3::archive_objects::TypedReference;

use super::ml_dsa_87_key::{
    derive_public_key_reference as derive_ml_dsa_reference,
    validate_raw_public_key as validate_ml_dsa_public_key,
    PUBLIC_KEY_BYTES as ML_DSA_PUBLIC_KEY_BYTES,
};
use super::slh_dsa_sha2_256s_key::{
    derive_public_key_reference as derive_slh_dsa_reference,
    validate_raw_public_key as validate_slh_dsa_public_key,
    PUBLIC_KEY_BYTES as SLH_DSA_PUBLIC_KEY_BYTES,
};

pub const MAGIC: [u8; 4] = *b"QVSG";
pub const WRAPPER_VERSION: u16 = 1;
pub const FORMAT_GENERATION: u16 = 3;
pub const SUITE_CODE_ML_DSA_87_PURE: u16 = 1;
pub const SUITE_CODE_SLH_DSA_SHA2_256S_PURE: u16 = 2;
pub const HEADER_BYTES: usize = 24;
pub const SIGNATURE_INPUT_MAXIMUM_BYTES: usize = 16_384;
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4_627;
pub const SLH_DSA_SHA2_256S_SIGNATURE_BYTES: usize = 29_792;
pub const MAXIMUM_BYTES: usize = HEADER_BYTES
    + SIGNATURE_INPUT_MAXIMUM_BYTES
    + SLH_DSA_SHA2_256S_SIGNATURE_BYTES
    + SLH_DSA_PUBLIC_KEY_BYTES;
pub const SUITE_CODE_COMPOSITE: u16 = 3;
const COMPOSITE_SIGNATURE_BYTES: usize =
    ML_DSA_87_SIGNATURE_BYTES + SLH_DSA_SHA2_256S_SIGNATURE_BYTES;
const COMPOSITE_PUBLIC_KEY_BYTES: usize = ML_DSA_PUBLIC_KEY_BYTES + SLH_DSA_PUBLIC_KEY_BYTES;
const COMPOSITE_MAXIMUM: usize = HEADER_BYTES
    + SIGNATURE_INPUT_MAXIMUM_BYTES
    + COMPOSITE_SIGNATURE_BYTES
    + COMPOSITE_PUBLIC_KEY_BYTES;
pub const NATIVE_CONTEXT: &[u8] = &[];

#[derive(Clone, Copy)]
struct Suite {
    id: &'static str,
    public_key_bytes: usize,
    signature_bytes: usize,
}

fn suite_for_code(code: u16) -> Option<Suite> {
    match code {
        SUITE_CODE_ML_DSA_87_PURE => Some(Suite {
            id: SIGNATURE_SUITE_ID,
            public_key_bytes: ML_DSA_PUBLIC_KEY_BYTES,
            signature_bytes: ML_DSA_87_SIGNATURE_BYTES,
        }),
        SUITE_CODE_SLH_DSA_SHA2_256S_PURE => Some(Suite {
            id: SLH_DSA_SIGNATURE_SUITE_ID,
            public_key_bytes: SLH_DSA_PUBLIC_KEY_BYTES,
            signature_bytes: SLH_DSA_SHA2_256S_SIGNATURE_BYTES,
        }),
        SUITE_CODE_COMPOSITE => Some(Suite {
            id: COMPOSITE_SIGNATURE_SUITE_ID,
            public_key_bytes: COMPOSITE_PUBLIC_KEY_BYTES,
            signature_bytes: COMPOSITE_SIGNATURE_BYTES,
        }),
        _ => None,
    }
}

fn key_reference(suite_code: u16, key: &[u8]) -> QsigResult<TypedReference> {
    let reference = match suite_code {
        SUITE_CODE_ML_DSA_87_PURE => derive_ml_dsa_reference(key).map(|value| value.reference),
        SUITE_CODE_SLH_DSA_SHA2_256S_PURE => {
            derive_slh_dsa_reference(key).map(|value| value.reference)
        }
        _ => return fail(QsigErrorCode::UnsupportedSuite),
    };
    reference.map_err(|_| QsigError::new(QsigErrorCode::KeyReferenceMismatch))
}

fn composite_ref(raw: &[u8]) -> QsigResult<TypedReference> {
    use crate::v3::digest::{
        digest_hash_frame, HashField,
        HashFieldValue::{AsciiId, Octets},
        PUBLIC_KEY_REFERENCE,
    };
    if raw.len() != COMPOSITE_PUBLIC_KEY_BYTES {
        return fail(QsigErrorCode::KeyReferenceMismatch);
    }
    let digest = digest_hash_frame(
        PUBLIC_KEY_REFERENCE,
        &[
            HashField {
                id: 1,
                value: AsciiId("QV-KEY-OBJECT-GENERATION-1"),
            },
            HashField {
                id: 2,
                value: AsciiId(COMPOSITE_SIGNATURE_SUITE_ID),
            },
            HashField {
                id: 3,
                value: AsciiId("ML-DSA-87-SLH-DSA-SHA2-256s-RAW-PK-v1"),
            },
            HashField {
                id: 4,
                value: Octets(raw),
            },
        ],
    )
    .map_err(|_| QsigError::new(QsigErrorCode::KeyReferenceMismatch))?;
    Ok(TypedReference::from_digest("public-key", &digest))
}

fn checked_key(code: u16, raw: &[u8], input: &SignatureInput) -> QsigResult<()> {
    if code == SUITE_CODE_COMPOSITE {
        if composite_ref(raw)? != input.signer_key_ref {
            return fail(QsigErrorCode::KeyReferenceMismatch);
        }
        let (ml, slh) = raw.split_at(ML_DSA_PUBLIC_KEY_BYTES);
        for (i, reference) in [key_reference(1, ml)?, key_reference(2, slh)?]
            .iter()
            .enumerate()
        {
            if input.value["componentSignerKeyRefs"][i]["digestValue"] != reference.digest_value {
                return fail(QsigErrorCode::KeyReferenceMismatch);
            }
        }
    } else if key_reference(code, raw)? != input.signer_key_ref {
        return fail(QsigErrorCode::KeyReferenceMismatch);
    }
    Ok(())
}

const FLAG_EMBEDDED_RAW_PUBLIC_KEY: u16 = 1;
const KNOWN_FLAGS: u16 = FLAG_EMBEDDED_RAW_PUBLIC_KEY;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QsigErrorCode {
    FormatInvalid,
    KeyReferenceMismatch,
    PurposeContextInvalid,
    RequestResponseMismatch,
    ResourceLimit,
    UnsupportedGeneration,
    UnsupportedSuite,
}

impl QsigErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FormatInvalid => "format-invalid",
            Self::KeyReferenceMismatch => "key-reference-mismatch",
            Self::PurposeContextInvalid => "purpose-context-invalid",
            Self::RequestResponseMismatch => "request-response-mismatch",
            Self::ResourceLimit => "resource-limit",
            Self::UnsupportedGeneration => "unsupported-generation",
            Self::UnsupportedSuite => "unsupported-suite",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::FormatInvalid => "V3 QSIG format is invalid",
            Self::KeyReferenceMismatch => "V3 QSIG public-key reference does not match",
            Self::PurposeContextInvalid => "V3 QSIG purpose or authorization context is invalid",
            Self::RequestResponseMismatch => {
                "V3 QSIG response does not match the outstanding request"
            }
            Self::ResourceLimit => "V3 QSIG resource limit exceeded",
            Self::UnsupportedGeneration => "V3 QSIG generation is unsupported",
            Self::UnsupportedSuite => "V3 QSIG suite is unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QsigError {
    code: QsigErrorCode,
}

impl QsigError {
    pub const fn new(code: QsigErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> QsigErrorCode {
        self.code
    }
}

impl Display for QsigError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for QsigError {}

pub type QsigResult<T> = Result<T, QsigError>;

fn fail<T>(code: QsigErrorCode) -> QsigResult<T> {
    Err(QsigError::new(code))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectedQsig {
    pub authorization: &'static str,
    pub carrier_bytes: Vec<u8>,
    pub conforming_bytes_enabled: bool,
    pub context_mode: &'static str,
    pub embedded_public_key: Option<Vec<u8>>,
    pub flags: u16,
    pub format_generation: u16,
    pub production_eligible: bool,
    pub purpose_eligibility: &'static str,
    pub release_eligible: bool,
    pub signature: Vec<u8>,
    pub signature_input: SignatureInput,
    pub signature_math: &'static str,
    pub signature_suite: &'static str,
    pub status: &'static str,
    pub suite_accepted: bool,
    pub suite_code: u16,
    pub wrapper_version: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationReport {
    pub authorization: &'static str,
    pub conforming_bytes_enabled: bool,
    pub evidence_time: &'static str,
    pub mathematical_inspection_performed: bool,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub purpose_eligibility: &'static str,
    pub release_eligible: bool,
    pub signature_math: &'static str,
    pub algorithm_eligibility: &'static str,
    pub signer_trust: &'static str,
    pub authorization_decision: &'static str,
    pub signer_identity: &'static str,
    pub status: &'static str,
    pub valid: bool,
    pub valid_signature_can_authorize: bool,
    pub verifier_id: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchedVerificationReport {
    pub import_operationally_enabled: bool,
    pub request_matched: bool,
    pub request_matching_reference: TypedReference,
    pub signature_input_bytes_signed_exactly: bool,
    pub transport_matching_digest_signed_instead: bool,
    pub verification: VerificationReport,
}

fn u16be(bytes: &[u8], offset: usize) -> QsigResult<u16> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| QsigError::new(QsigErrorCode::FormatInvalid))?;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}

fn u32be(bytes: &[u8], offset: usize) -> QsigResult<usize> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| QsigError::new(QsigErrorCode::FormatInvalid))?;
    usize::try_from(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
        .map_err(|_| QsigError::new(QsigErrorCode::ResourceLimit))
}

pub fn inspect_qsig(bytes: &[u8]) -> QsigResult<InspectedQsig> {
    inspect_selected(bytes, None)
}

fn inspect_selected(bytes: &[u8], selector: Option<&str>) -> QsigResult<InspectedQsig> {
    let composite = selector == Some(COMPOSITE_SIGNATURE_SUITE_ID);
    let maximum = if composite {
        COMPOSITE_MAXIMUM
    } else {
        MAXIMUM_BYTES
    };
    if bytes.len() > maximum {
        return fail(QsigErrorCode::ResourceLimit);
    }
    if bytes.len() < HEADER_BYTES {
        return fail(QsigErrorCode::FormatInvalid);
    }
    if bytes.get(..MAGIC.len()) != Some(MAGIC.as_slice()) {
        return fail(QsigErrorCode::UnsupportedGeneration);
    }
    let wrapper_version = u16be(bytes, 4)?;
    let format_generation = u16be(bytes, 6)?;
    if wrapper_version != WRAPPER_VERSION || format_generation != FORMAT_GENERATION {
        return fail(QsigErrorCode::UnsupportedGeneration);
    }
    let flags = u16be(bytes, 8)?;
    if flags & !KNOWN_FLAGS != 0 {
        return fail(QsigErrorCode::FormatInvalid);
    }
    let suite_code = u16be(bytes, 10)?;
    crate::v3::suite_registry::admit(
        "signature",
        crate::v3::suite_registry::Selector::Code(suite_code),
        "verify",
        selector,
    )
    .map_err(|_| QsigError::new(QsigErrorCode::UnsupportedSuite))?;
    if (suite_code == SUITE_CODE_COMPOSITE) != composite {
        return fail(QsigErrorCode::UnsupportedSuite);
    }
    let suite = suite_for_code(suite_code)
        .ok_or_else(|| QsigError::new(QsigErrorCode::UnsupportedSuite))?;
    let signature_input_length = u32be(bytes, 12)?;
    let signature_length = u32be(bytes, 16)?;
    let public_key_length = u32be(bytes, 20)?;
    let has_embedded_key = flags & FLAG_EMBEDDED_RAW_PUBLIC_KEY != 0;
    if signature_input_length == 0 || signature_input_length > SIGNATURE_INPUT_MAXIMUM_BYTES {
        return fail(QsigErrorCode::ResourceLimit);
    }
    if signature_length != suite.signature_bytes
        || (has_embedded_key && public_key_length != suite.public_key_bytes)
        || (!has_embedded_key && public_key_length != 0)
    {
        return fail(QsigErrorCode::FormatInvalid);
    }
    let expected_length = HEADER_BYTES
        .checked_add(signature_input_length)
        .and_then(|length| length.checked_add(signature_length))
        .and_then(|length| length.checked_add(public_key_length))
        .ok_or_else(|| QsigError::new(QsigErrorCode::ResourceLimit))?;
    if expected_length > maximum {
        return fail(QsigErrorCode::ResourceLimit);
    }
    if bytes.len() != expected_length {
        return fail(QsigErrorCode::FormatInvalid);
    }
    let input_end = HEADER_BYTES + signature_input_length;
    let signature_end = input_end + signature_length;
    let signature_input = read_selected_signature_input(&bytes[HEADER_BYTES..input_end], selector)
        .map_err(|error| {
            QsigError::new(match error.code() {
                crate::v3::archive_objects::ArchiveObjectErrorCode::ResourceLimit => {
                    QsigErrorCode::ResourceLimit
                }
                crate::v3::archive_objects::ArchiveObjectErrorCode::UnsupportedSuite => {
                    QsigErrorCode::UnsupportedSuite
                }
                _ => QsigErrorCode::PurposeContextInvalid,
            })
        })?;
    if signature_input
        .value
        .get("signatureSuite")
        .and_then(serde_json::Value::as_str)
        != Some(suite.id)
    {
        return fail(QsigErrorCode::UnsupportedSuite);
    }
    let signature = bytes[input_end..signature_end].to_vec();
    let embedded_public_key = if has_embedded_key {
        let key = bytes[signature_end..].to_vec();
        checked_key(suite_code, &key, &signature_input)?;
        Some(key)
    } else {
        None
    };
    Ok(InspectedQsig {
        authorization: signature_input.authorization,
        carrier_bytes: bytes.to_vec(),
        conforming_bytes_enabled: false,
        context_mode: signature_input.context_mode,
        embedded_public_key,
        flags,
        format_generation,
        production_eligible: false,
        purpose_eligibility: signature_input.purpose_eligibility,
        release_eligible: false,
        signature,
        signature_input,
        signature_math: "not-evaluated",
        signature_suite: suite.id,
        status: "exploratory-disabled",
        suite_accepted: false,
        suite_code,
        wrapper_version,
    })
}

pub fn verify_qsig(
    bytes: &[u8],
    local_public_key: Option<&[u8]>,
) -> QsigResult<VerificationReport> {
    verify_selected(inspect_qsig(bytes)?, local_public_key)
}

pub fn verify_candidate_composite_qsig(
    suite_id: &str,
    bytes: &[u8],
    local_public_key: Option<&[u8]>,
) -> QsigResult<VerificationReport> {
    if suite_id != COMPOSITE_SIGNATURE_SUITE_ID {
        return fail(QsigErrorCode::UnsupportedSuite);
    }
    verify_selected(
        inspect_selected(bytes, Some(COMPOSITE_SIGNATURE_SUITE_ID))?,
        local_public_key,
    )
}

pub fn inspect_reshare_qsig(suite_id: &str, bytes: &[u8]) -> QsigResult<InspectedQsig> {
    if !matches!(suite_id, SIGNATURE_SUITE_ID | COMPOSITE_SIGNATURE_SUITE_ID) {
        return fail(QsigErrorCode::UnsupportedSuite);
    }
    inspect_selected(bytes, Some(suite_id))
}

pub fn verify_reshare_qsig(
    suite_id: &str,
    bytes: &[u8],
    keys: &[u8],
) -> QsigResult<VerificationReport> {
    verify_selected(inspect_reshare_qsig(suite_id, bytes)?, Some(keys))
}

/// Experimental signing requires the exact selector, independently pinned keys, and the canonical request.
pub fn sign_candidate_composite_qsig(
    suite_id: &str,
    message: &[u8],
    expected_keys: &[u8],
    ml_key: &qvault_openssl_provider::MlDsa87SigningKey,
    slh_pkcs8: &[u8],
) -> QsigResult<Vec<u8>> {
    if suite_id != COMPOSITE_SIGNATURE_SUITE_ID {
        return fail(QsigErrorCode::UnsupportedSuite);
    }
    let input = read_selected_signature_input(message, Some(COMPOSITE_SIGNATURE_SUITE_ID))
        .map_err(|_| QsigError::new(QsigErrorCode::PurposeContextInvalid))?;
    checked_key(SUITE_CODE_COMPOSITE, expected_keys, &input)?;
    let (ml, slh) = expected_keys.split_at(ML_DSA_PUBLIC_KEY_BYTES);
    if ml_key.raw_public_key().as_slice() != ml {
        return fail(QsigErrorCode::KeyReferenceMismatch);
    }
    // Verify the exact SLH key against the independently expected key before signing with ML-DSA.
    let slh_sig = qvault_openssl_provider::sign_slh_dsa_sha2_256s(
        slh_pkcs8,
        slh.try_into()
            .map_err(|_| QsigError::new(QsigErrorCode::KeyReferenceMismatch))?,
        message,
    )
    .map_err(|_| QsigError::new(QsigErrorCode::UnsupportedSuite))?;
    let ml_sig = ml_key
        .sign(NATIVE_CONTEXT, message)
        .map_err(|_| QsigError::new(QsigErrorCode::UnsupportedSuite))?;
    let signature = [ml_sig, slh_sig].concat();
    let carrier = encode_signed(SUITE_CODE_COMPOSITE, message, &signature, expected_keys);
    if !verify_candidate_composite_qsig(suite_id, &carrier, Some(expected_keys))?.valid {
        return fail(QsigErrorCode::KeyReferenceMismatch);
    }
    Ok(carrier)
}

fn encode_signed(code: u16, message: &[u8], signature: &[u8], raw: &[u8]) -> Vec<u8> {
    let mut carrier =
        Vec::with_capacity(HEADER_BYTES + message.len() + signature.len() + raw.len());
    carrier.extend_from_slice(&MAGIC);
    for value in [
        WRAPPER_VERSION,
        FORMAT_GENERATION,
        FLAG_EMBEDDED_RAW_PUBLIC_KEY,
        code,
    ] {
        carrier.extend_from_slice(&value.to_be_bytes());
    }
    for value in [message.len(), signature.len(), raw.len()] {
        carrier.extend_from_slice(&(value as u32).to_be_bytes());
    }
    for part in [message, signature, raw] {
        carrier.extend_from_slice(part);
    }
    carrier
}

pub fn sign_reshare_qsig(
    suite_id: &str,
    record: &[u8],
    expected_keys: &[u8],
    ml: &qvault_openssl_provider::MlDsa87SigningKey,
    slh_pkcs8: Option<&[u8]>,
) -> QsigResult<Vec<u8>> {
    use crate::v3::reshare::{
        reference_value, validate_record, RESHARE_CONTINUITY_PROFILE_ID,
        RESHARE_QSIG_RECORD_PROFILE,
    };
    use serde_json::{json, Value};
    if record.len() > SIGNATURE_INPUT_MAXIMUM_BYTES {
        return fail(QsigErrorCode::ResourceLimit);
    }
    let mut record: Value = crate::v3::format::decode_canonical_json(
        record,
        crate::v3::format::JsonDecoderLimits {
            maximum_bytes: SIGNATURE_INPUT_MAXIMUM_BYTES,
            maximum_depth: 4,
            maximum_object_members: 8,
            maximum_array_items: 0,
            maximum_string_utf8_bytes: 128,
        },
    )
    .map_err(|_| QsigError::new(QsigErrorCode::FormatInvalid))?
    .value;
    validate_record(&record, RESHARE_CONTINUITY_PROFILE_ID)
        .map_err(|_| QsigError::new(QsigErrorCode::FormatInvalid))?;
    record["profile"] = RESHARE_QSIG_RECORD_PROFILE.into();
    let reference = match suite_id {
        SIGNATURE_SUITE_ID if slh_pkcs8.is_none() && expected_keys == ml.raw_public_key() => {
            key_reference(1, expected_keys)?
        }
        COMPOSITE_SIGNATURE_SUITE_ID if slh_pkcs8.is_some() => composite_ref(expected_keys)?,
        _ => return fail(QsigErrorCode::UnsupportedSuite),
    };
    let mut input = json!({"authorizationContext":{"actionContextRef":null,"policyRef":null,"governanceRootRef":null},
        "continuityRecord":record, "formatGeneration":3, "purpose":"personal-reshare-continuity","schema":"quantum-vault-signature-input/v3",
        "signatureSuite":suite_id,"signerKeyRef":reference_value(&reference), "target":record["successor"]["cohortRef"],"version":3});
    if slh_pkcs8.is_some() {
        let (m, s) = expected_keys.split_at(ML_DSA_PUBLIC_KEY_BYTES);
        input["componentSignerKeyRefs"] = json!([
            reference_value(&key_reference(1, m)?),
            reference_value(&key_reference(2, s)?)
        ]);
    }
    let message = crate::manifest::jcs::canonicalize_json_to_bytes(&input)
        .map_err(|_| QsigError::new(QsigErrorCode::FormatInvalid))?;
    if let Some(slh) = slh_pkcs8 {
        return sign_candidate_composite_qsig(suite_id, &message, expected_keys, ml, slh);
    }
    read_selected_signature_input(&message, Some(suite_id))
        .map_err(|_| QsigError::new(QsigErrorCode::PurposeContextInvalid))?;
    let sig = ml
        .sign(NATIVE_CONTEXT, &message)
        .map_err(|_| QsigError::new(QsigErrorCode::UnsupportedSuite))?;
    Ok(encode_signed(1, &message, &sig, expected_keys))
}

fn verify_selected(
    inspected: InspectedQsig,
    local_public_key: Option<&[u8]>,
) -> QsigResult<VerificationReport> {
    let public_key = match (local_public_key, inspected.embedded_public_key.as_deref()) {
        (None, Some(embedded)) => embedded.to_vec(),
        (None, None) => return fail(QsigErrorCode::KeyReferenceMismatch),
        (Some(local), embedded) => {
            if local.len()
                != suite_for_code(inspected.suite_code)
                    .expect("inspected suite")
                    .public_key_bytes
            {
                return fail(QsigErrorCode::KeyReferenceMismatch);
            }
            if embedded.is_some_and(|value| value != local) {
                return fail(QsigErrorCode::KeyReferenceMismatch);
            }
            local.to_vec()
        }
    };
    checked_key(
        inspected.suite_code,
        &public_key,
        &inspected.signature_input,
    )?;
    let message = &inspected.signature_input.canonical_bytes;
    let (valid, verifier_id) = match inspected.suite_code {
        SUITE_CODE_ML_DSA_87_PURE => (
            verify_ml(&public_key, message, &inspected.signature)?,
            "rust-fips204-0.5.0-ml-dsa-87-pure-empty-context",
        ),
        SUITE_CODE_SLH_DSA_SHA2_256S_PURE => (
            verify_slh(&public_key, message, &inspected.signature)?,
            "rust-openssl-3.5.10-slh-dsa-sha2-256s-pure-empty-context",
        ),
        SUITE_CODE_COMPOSITE => {
            let (ml, slh) = public_key.split_at(ML_DSA_PUBLIC_KEY_BYTES);
            let (ml_sig, slh_sig) = inspected.signature.split_at(ML_DSA_87_SIGNATURE_BYTES);
            let first = verify_ml(ml, message, ml_sig);
            let second = verify_slh(slh, message, slh_sig);
            (first? & second?, "rust-fips204-openssl-slh-dsa-composite")
        }
        _ => return fail(QsigErrorCode::UnsupportedSuite),
    };
    Ok(VerificationReport {
        authorization: inspected.authorization,
        conforming_bytes_enabled: false,
        evidence_time: "not-evaluated",
        mathematical_inspection_performed: true,
        operationally_enabled: false,
        production_eligible: false,
        purpose_eligibility: inspected.purpose_eligibility,
        release_eligible: false,
        signature_math: if valid { "valid" } else { "invalid" },
        algorithm_eligibility: "not-evaluated",
        signer_trust: "not-evaluated",
        authorization_decision: "not-evaluated",
        signer_identity: "unanchored",
        status: "exploratory-disabled",
        valid,
        valid_signature_can_authorize: false,
        verifier_id,
    })
}

fn verify_ml(raw: &[u8], message: &[u8], signature: &[u8]) -> QsigResult<bool> {
    let key = validate_ml_dsa_public_key(raw)
        .map_err(|_| QsigError::new(QsigErrorCode::FormatInvalid))?;
    let key = fips204::ml_dsa_87::PublicKey::try_from_bytes(key)
        .map_err(|_| QsigError::new(QsigErrorCode::FormatInvalid))?;
    let signature = signature
        .try_into()
        .map_err(|_| QsigError::new(QsigErrorCode::FormatInvalid))?;
    Ok(key.verify(message, signature, NATIVE_CONTEXT))
}

fn verify_slh(raw: &[u8], message: &[u8], signature: &[u8]) -> QsigResult<bool> {
    let key = validate_slh_dsa_public_key(raw)
        .map_err(|_| QsigError::new(QsigErrorCode::FormatInvalid))?;
    qvault_openssl_provider::verify_slh_dsa_sha2_256s(&key, message, signature)
        .map_err(|_| QsigError::new(QsigErrorCode::UnsupportedSuite))
}

pub fn verify_matched_qsig_response(
    bytes: &[u8],
    outstanding_signature_input: &[u8],
    local_public_key: Option<&[u8]>,
) -> QsigResult<MatchedVerificationReport> {
    if outstanding_signature_input.len() > SIGNATURE_INPUT_MAXIMUM_BYTES {
        return fail(QsigErrorCode::ResourceLimit);
    }
    if outstanding_signature_input.is_empty() {
        return fail(QsigErrorCode::PurposeContextInvalid);
    }
    let inspected = inspect_qsig(bytes)?;
    if outstanding_signature_input.len() != inspected.signature_input.canonical_bytes.len()
        || !bool::from(
            outstanding_signature_input.ct_eq(inspected.signature_input.canonical_bytes.as_slice()),
        )
    {
        return fail(QsigErrorCode::RequestResponseMismatch);
    }
    let request_matching_reference = inspected.signature_input.request_matching_reference.clone();
    let verification = verify_qsig(&inspected.carrier_bytes, local_public_key)?;
    Ok(MatchedVerificationReport {
        import_operationally_enabled: false,
        request_matched: true,
        request_matching_reference,
        signature_input_bytes_signed_exactly: true,
        transport_matching_digest_signed_instead: false,
        verification,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_constants_are_exact_and_nonprototype() {
        assert_eq!(MAGIC, *b"QVSG");
        assert_ne!(MAGIC, *b"PQSG");
        assert_eq!(WRAPPER_VERSION, 1);
        assert_eq!(FORMAT_GENERATION, 3);
        assert_eq!(SUITE_CODE_ML_DSA_87_PURE, 1);
        assert_eq!(SUITE_CODE_SLH_DSA_SHA2_256S_PURE, 2);
        assert!(NATIVE_CONTEXT.is_empty());
        assert_eq!(MAXIMUM_BYTES, 46_264);
    }

    #[test]
    fn short_oversize_and_wrong_generation_fail_before_body_use() {
        assert_eq!(
            inspect_qsig(&[0_u8; HEADER_BYTES - 1])
                .expect_err("short")
                .code(),
            QsigErrorCode::FormatInvalid
        );
        assert_eq!(
            inspect_qsig(&vec![0_u8; MAXIMUM_BYTES + 1])
                .expect_err("oversize")
                .code(),
            QsigErrorCode::ResourceLimit
        );
        let mut header = [0_u8; HEADER_BYTES];
        header[..4].copy_from_slice(b"PQSG");
        assert_eq!(
            inspect_qsig(&header).expect_err("prototype").code(),
            QsigErrorCode::UnsupportedGeneration
        );
    }
}
