use serde_json::Value;

use crate::v3::format::{decode_canonical_json, JsonDecoderLimits};

use super::{
    exact_fields, exact_string, fail, map_decoder, member, read_qvcl, read_qvfr, read_qvsh,
    typed_reference, usize_length, Cursor, M2Error, M2ErrorCode, M2Result, QvclResult, QvfrResult,
    QvshResult, STATUS,
};

pub const HEADER_BYTES: usize = 32;
pub const WIRE_MAXIMUM_BYTES: u64 = 8_659_898_429;
pub const LOCAL_MAXIMUM_BYTES: usize = 17 * 1024 * 1024;
const DESCRIPTOR_FIELDS: &[&str] = &[
    "capsuleIndex",
    "closureRef",
    "cohortRef",
    "fragmentProfileId",
    "merkleLeaf",
    "merkleProofHex",
    "packageSnapshotRef",
    "profileId",
    "recoveryRouteRef",
    "schema",
    "shareProfileId",
    "version",
];
const LEAF_FIELDS: &[&str] = &[
    "capsuleIndex",
    "distributionNonce",
    "fragmentDigest",
    "fragmentIndex",
    "fragmentLength",
    "holderKind",
    "leafProfileId",
    "participantAuthenticationKeyRef",
    "participantId",
    "participantSetRef",
    "shareCoordinate",
    "shareDigest",
    "shareLength",
    "stateRef",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvicResult<'a> {
    pub closure: QvclResult<'a>,
    pub conforming_bytes_enabled: bool,
    pub descriptor: Value,
    pub fragment: QvfrResult<'a>,
    pub merkle_proof: Vec<u8>,
    pub operationally_enabled: bool,
    pub ordered_joins_evaluated: bool,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub share: QvshResult<'a>,
    pub standalone_framing_validated: bool,
    pub status: &'static str,
}

fn lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_leaf(value: &Value, capsule_index: u64) -> M2Result<()> {
    exact_fields(value, LEAF_FIELDS)?;
    if member(value, "capsuleIndex")?.as_u64() != Some(capsule_index)
        || member(value, "fragmentIndex")?.as_u64() != Some(capsule_index)
        || member(value, "shareCoordinate")?.as_u64() != Some(capsule_index + 1)
        || member(value, "shareLength")?.as_u64() != Some(41)
        || member(value, "leafProfileId")?.as_str() != Some("QV-STATIC-BINARY-MERKLE-SHA3-512-v1")
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let fragment_length = member(value, "fragmentLength")?
        .as_u64()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    let nonce = member(value, "distributionNonce")?
        .as_str()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if !(4_132..=8_590_659_620).contains(&fragment_length) || !lower_hex(nonce, 32) {
        return fail(M2ErrorCode::FormatInvalid);
    }
    typed_reference(member(value, "stateRef")?, "archive-state")?;
    typed_reference(member(value, "shareDigest")?, "recovery-share")?;
    typed_reference(member(value, "fragmentDigest")?, "payload-fragment")?;
    match member(value, "holderKind")?.as_str() {
        Some("personal") => {
            if !member(value, "participantSetRef")?.is_null()
                || !member(value, "participantId")?.is_null()
                || !member(value, "participantAuthenticationKeyRef")?.is_null()
            {
                return fail(M2ErrorCode::FormatInvalid);
            }
        }
        Some("participant") => {
            typed_reference(member(value, "participantSetRef")?, "participant-set")?;
            typed_reference(
                member(value, "participantAuthenticationKeyRef")?,
                "public-key",
            )?;
            let id = member(value, "participantId")?
                .as_str()
                .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
            if !lower_hex(id, 32) {
                return fail(M2ErrorCode::FormatInvalid);
            }
        }
        _ => return fail(M2ErrorCode::FormatInvalid),
    }
    Ok(())
}

pub fn read_qvic(bytes: &[u8]) -> M2Result<QvicResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let generation = reader.u16()?;
    let flags = reader.u16()?;
    let descriptor_length = reader.u32()? as usize;
    let share_length = reader.u16()?;
    let reserved = reader.u16()?;
    let closure_length = reader.u64()?;
    let fragment_length = reader.u64()?;
    let total = (HEADER_BYTES as u64)
        .checked_add(descriptor_length as u64)
        .and_then(|value| value.checked_add(u64::from(share_length)))
        .and_then(|value| value.checked_add(closure_length))
        .and_then(|value| value.checked_add(fragment_length))
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if descriptor_length > 1_048_544
        || HEADER_BYTES + descriptor_length > 1_048_576
        || closure_length > 68_190_192
        || fragment_length > 8_590_659_620
        || total > WIRE_MAXIMUM_BYTES
    {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if magic != b"QVIC"
        || generation != 3
        || flags != 0
        || descriptor_length == 0
        || share_length != 41
        || reserved != 0
        || total != bytes.len() as u64
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let descriptor_bytes = reader.bytes(descriptor_length)?;
    let decoded = decode_canonical_json(
        descriptor_bytes,
        JsonDecoderLimits {
            maximum_array_items: 0,
            maximum_bytes: 1_048_544,
            maximum_depth: 4,
            maximum_object_members: LEAF_FIELDS.len(),
            maximum_string_utf8_bytes: 1_026,
        },
    )
    .map_err(map_decoder)?;
    exact_fields(&decoded.value, DESCRIPTOR_FIELDS)?;
    exact_string(
        &decoded.value,
        "schema",
        "quantum-vault-inner-capsule-descriptor/v3",
    )?;
    exact_string(&decoded.value, "profileId", "QV-INNER-CAPSULE-v1")?;
    exact_string(
        &decoded.value,
        "shareProfileId",
        "QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1",
    )?;
    exact_string(
        &decoded.value,
        "fragmentProfileId",
        "QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1",
    )?;
    if member(&decoded.value, "version")?.as_u64() != Some(3) {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let capsule_index = member(&decoded.value, "capsuleIndex")?
        .as_u64()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if capsule_index > 254 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    typed_reference(member(&decoded.value, "closureRef")?, "recovery-closure")?;
    typed_reference(
        member(&decoded.value, "packageSnapshotRef")?,
        "archive-package-snapshot",
    )?;
    typed_reference(member(&decoded.value, "cohortRef")?, "custody-cohort")?;
    typed_reference(
        member(&decoded.value, "recoveryRouteRef")?,
        "recovery-route",
    )?;
    validate_leaf(member(&decoded.value, "merkleLeaf")?, capsule_index)?;
    let proof_hex = member(&decoded.value, "merkleProofHex")?
        .as_str()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if proof_hex.is_empty() || proof_hex.len() > 1_026 || !lower_hex(proof_hex, proof_hex.len() / 2)
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let proof = hex::decode(proof_hex).map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
    let sibling_count = proof[0] as usize;
    if sibling_count > 8 || proof.len() != 1 + (64 * sibling_count) {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let share_bytes = reader.bytes(41)?;
    let closure_bytes = reader.bytes(usize_length(closure_length, 68_190_192)?)?;
    let fragment_bytes = reader.bytes(usize_length(fragment_length, 8_590_659_620)?)?;
    reader.exhausted()?;
    let closure = read_qvcl(closure_bytes)?;
    let fragment = read_qvfr(fragment_bytes)?;
    let share = read_qvsh(share_bytes)?;
    Ok(QvicResult {
        closure,
        conforming_bytes_enabled: false,
        descriptor: decoded.value,
        fragment,
        merkle_proof: proof,
        operationally_enabled: false,
        ordered_joins_evaluated: false,
        production_eligible: false,
        release_eligible: false,
        share,
        standalone_framing_validated: true,
        status: STATUS,
    })
}
