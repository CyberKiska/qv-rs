use serde_json::Value;
use zeroize::Zeroizing;

use crate::archive_objects::archive_state::{
    pinned_profile, INVENTORY_DESCRIPTOR_PROFILE_ID, INVENTORY_PROFILE_ID, MULTI_ENTRY_PROFILE_ID,
    PERSONAL_MAXIMUM_CAPSULES, PERSONAL_THRESHOLD_PROFILE_ID, TRANSPARENT_DISCLOSURE_PROFILE_ID,
};
use crate::bytes::timing_safe_equal;
use crate::format::{decode_canonical_json, JsonDecoderLimits};
use crate::merkle::{
    hash_leaf, root_from_leaf_hashes, verify_proof, MerkleError, MerkleErrorCode,
    MerkleRootDescriptor,
};

use super::{
    exact_fields, exact_string, fail, map_decoder, member, read_qvcl, read_qvfr, read_qvsh,
    typed_reference, usize_length, verify_qvcl, CarrierError, CarrierErrorCode, CarrierResult,
    Cursor, QvclResult, QvfrResult, QvshResult, VerifiedQvclResult, STATUS,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedQvicResult<'a> {
    pub capsule: QvicResult<'a>,
    pub closure: VerifiedQvclResult<'a>,
    pub conforming_bytes_enabled: bool,
    pub operationally_enabled: bool,
    pub ordered_join_trace: Vec<String>,
    pub ordered_joins_evaluated: bool,
    pub plaintext_release_enabled: bool,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub stage9_eligible: bool,
    pub status: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvspParticipantBinding {
    pub participant_binding_kind: u8,
    pub participant_set_reference_digest: [u8; 64],
    pub participant_id: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QvicCarrier {
    Transparent,
    Sealed(QvspParticipantBinding),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StreamedQvfrMetadata {
    pub(crate) block_count: u64,
    pub(crate) fragment_count: u8,
    pub(crate) fragment_digest: [u8; 64],
    pub(crate) fragment_index: u8,
    pub(crate) original_length: u64,
    pub(crate) recovery_count: u8,
    pub(crate) total_length: u64,
}

/// An admitted source-native capsule control. The type is deliberately
/// non-`Clone`; decrypted descriptor, closure, and share framing remain in
/// zeroizing owned storage and are never exposed by the public carrier facade.
pub(crate) struct AdmittedQvicControl {
    pub(crate) closure_bytes: Zeroizing<Vec<u8>>,
    pub(crate) descriptor_bytes: Zeroizing<Vec<u8>>,
    pub(crate) fragment: StreamedQvfrMetadata,
    pub(crate) ordered_join_count: usize,
    pub(crate) share_bytes: Zeroizing<[u8; 41]>,
}

impl zeroize::Zeroize for AdmittedQvicControl {
    fn zeroize(&mut self) {
        self.closure_bytes.zeroize();
        self.descriptor_bytes.zeroize();
        self.fragment = StreamedQvfrMetadata {
            block_count: 0,
            fragment_count: 0,
            fragment_digest: [0_u8; 64],
            fragment_index: 0,
            original_length: 0,
            recovery_count: 0,
            total_length: 0,
        };
        self.ordered_join_count = 0;
        self.share_bytes.zeroize();
    }
}

fn lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_leaf(value: &Value, capsule_index: u64) -> CarrierResult<()> {
    exact_fields(value, LEAF_FIELDS)?;
    if member(value, "capsuleIndex")?.as_u64() != Some(capsule_index)
        || member(value, "fragmentIndex")?.as_u64() != Some(capsule_index)
        || member(value, "shareCoordinate")?.as_u64() != Some(capsule_index + 1)
        || member(value, "shareLength")?.as_u64() != Some(41)
        || member(value, "leafProfileId")?.as_str() != Some("QV-STATIC-BINARY-MERKLE-SHA3-512-v1")
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let fragment_length = member(value, "fragmentLength")?
        .as_u64()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let nonce = member(value, "distributionNonce")?
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if !(4_132..=8_590_659_620).contains(&fragment_length) || !lower_hex(nonce, 32) {
        return fail(CarrierErrorCode::FormatInvalid);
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
                return fail(CarrierErrorCode::FormatInvalid);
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
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            if !lower_hex(id, 32) {
                return fail(CarrierErrorCode::FormatInvalid);
            }
        }
        _ => return fail(CarrierErrorCode::FormatInvalid),
    }
    Ok(())
}

struct ParsedQvicDescriptor {
    merkle_proof: Vec<u8>,
    value: Value,
}

fn parse_qvic_descriptor(descriptor_bytes: &[u8]) -> CarrierResult<ParsedQvicDescriptor> {
    let decoded = decode_canonical_json(
        descriptor_bytes,
        JsonDecoderLimits {
            // Only the inventory list is an array; the personal maximum bounds it.
            maximum_array_items: PERSONAL_MAXIMUM_CAPSULES as usize,
            maximum_bytes: 1_048_544,
            maximum_depth: 4,
            maximum_object_members: LEAF_FIELDS.len(),
            maximum_string_utf8_bytes: 1_026,
        },
    )
    .map_err(map_decoder)?;
    let inventory = decoded.value["profileId"] == INVENTORY_DESCRIPTOR_PROFILE_ID;
    if inventory {
        let mut fields = DESCRIPTOR_FIELDS.to_vec();
        fields.push("cohortLeafHashesHex");
        exact_fields(&decoded.value, &fields)?;
        let listed = member(&decoded.value, "cohortLeafHashesHex")?
            .as_array()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if listed.len() < 3
            || !listed
                .iter()
                .all(|hash| hash.as_str().is_some_and(|hash| lower_hex(hash, 64)))
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
    } else {
        exact_fields(&decoded.value, DESCRIPTOR_FIELDS)?;
    }
    exact_string(
        &decoded.value,
        "schema",
        "quantum-vault-inner-capsule-descriptor/v3",
    )?;
    if !inventory && decoded.value["profileId"] != "QV-PERSONAL-RESHARED-CAPSULE-v1" {
        exact_string(&decoded.value, "profileId", "QV-INNER-CAPSULE-v1")?;
    }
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
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let capsule_index = member(&decoded.value, "capsuleIndex")?
        .as_u64()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if capsule_index > 254 {
        return fail(CarrierErrorCode::FormatInvalid);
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
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if proof_hex.is_empty() || proof_hex.len() > 1_026 || !lower_hex(proof_hex, proof_hex.len() / 2)
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let merkle_proof =
        hex::decode(proof_hex).map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let sibling_count = merkle_proof[0] as usize;
    if sibling_count > 8 || merkle_proof.len() != 1 + (64 * sibling_count) {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    Ok(ParsedQvicDescriptor {
        merkle_proof,
        value: decoded.value,
    })
}

pub fn read_qvic(bytes: &[u8]) -> CarrierResult<QvicResult<'_>> {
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
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if descriptor_length > 1_048_544
        || HEADER_BYTES + descriptor_length > 1_048_576
        || closure_length > 68_190_192
        || fragment_length > 8_590_659_620
        || total > WIRE_MAXIMUM_BYTES
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if magic != b"QVIC"
        || generation != 3
        || flags != 0
        || descriptor_length == 0
        || share_length != 41
        || reserved != 0
        || total != bytes.len() as u64
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let descriptor_bytes = reader.bytes(descriptor_length)?;
    let descriptor = parse_qvic_descriptor(descriptor_bytes)?;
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
        descriptor: descriptor.value,
        fragment,
        merkle_proof: descriptor.merkle_proof,
        operationally_enabled: false,
        ordered_joins_evaluated: false,
        production_eligible: false,
        release_eligible: false,
        share,
        standalone_framing_validated: true,
        status: STATUS,
    })
}

fn identity_matches(reference: &Value, object_type: &str, digest: &[u8; 64]) -> bool {
    reference["digestAlgorithm"] == "QV-DIGEST-SHA3-512-v1"
        && reference["objectType"] == object_type
        && reference["digestValue"].as_str() == Some(hex::encode(digest).as_str())
}

pub(crate) fn verify_streamed_qvic_control(
    descriptor_bytes: Zeroizing<Vec<u8>>,
    closure_bytes: Zeroizing<Vec<u8>>,
    share_bytes: Zeroizing<[u8; 41]>,
    fragment: StreamedQvfrMetadata,
    carrier: QvicCarrier,
    mut cancelled: impl FnMut() -> bool,
) -> CarrierResult<AdmittedQvicControl> {
    if cancelled() {
        return fail(CarrierErrorCode::Cancelled);
    }
    let body_length = fragment
        .block_count
        .checked_mul(u64::from(super::qvfr::SYMBOL_BYTES))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let expected_total = (super::qvfr::HEADER_BYTES as u64)
        .checked_add(body_length)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if expected_total != fragment.total_length {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let descriptor = parse_qvic_descriptor(descriptor_bytes.as_slice())?;
    let capsule = QvicResult {
        closure: read_qvcl(closure_bytes.as_slice())?,
        conforming_bytes_enabled: false,
        descriptor: descriptor.value,
        fragment: QvfrResult {
            block_count: fragment.block_count,
            body: &[],
            conforming_bytes_enabled: false,
            fragment_count: fragment.fragment_count,
            fragment_digest: fragment.fragment_digest,
            fragment_index: fragment.fragment_index,
            operationally_enabled: false,
            original_length: fragment.original_length,
            production_eligible: false,
            recovery_count: fragment.recovery_count,
            release_eligible: false,
            status: STATUS,
        },
        merkle_proof: descriptor.merkle_proof,
        operationally_enabled: false,
        ordered_joins_evaluated: false,
        production_eligible: false,
        release_eligible: false,
        share: read_qvsh(share_bytes.as_slice())?,
        standalone_framing_validated: true,
        status: STATUS,
    };
    let ordered_join_count = {
        let verified = verify_parsed_qvic(
            capsule,
            closure_bytes.as_slice(),
            fragment.total_length,
            carrier,
            &mut cancelled,
        )?;
        if !verified.stage9_eligible || !verified.ordered_joins_evaluated {
            return fail(CarrierErrorCode::ContextMismatch);
        }
        verified.ordered_join_trace.len()
    };
    Ok(AdmittedQvicControl {
        closure_bytes,
        descriptor_bytes,
        fragment,
        ordered_join_count,
        share_bytes,
    })
}

impl AdmittedQvicControl {
    pub(crate) fn byte_equivalent(&self, other: &Self) -> bool {
        self.fragment == other.fragment
            && timing_safe_equal(
                self.closure_bytes.as_slice(),
                other.closure_bytes.as_slice(),
            )
            && timing_safe_equal(
                self.descriptor_bytes.as_slice(),
                other.descriptor_bytes.as_slice(),
            )
            && timing_safe_equal(self.share_bytes.as_slice(), other.share_bytes.as_slice())
    }

    pub(crate) fn with_reverified<T>(
        &self,
        carrier: QvicCarrier,
        consume: impl FnOnce(&VerifiedQvicResult<'_>) -> CarrierResult<T>,
        mut cancelled: impl FnMut() -> bool,
    ) -> CarrierResult<T> {
        let descriptor = parse_qvic_descriptor(self.descriptor_bytes.as_slice())?;
        let capsule = QvicResult {
            closure: read_qvcl(self.closure_bytes.as_slice())?,
            conforming_bytes_enabled: false,
            descriptor: descriptor.value,
            fragment: QvfrResult {
                block_count: self.fragment.block_count,
                body: &[],
                conforming_bytes_enabled: false,
                fragment_count: self.fragment.fragment_count,
                fragment_digest: self.fragment.fragment_digest,
                fragment_index: self.fragment.fragment_index,
                operationally_enabled: false,
                original_length: self.fragment.original_length,
                production_eligible: false,
                recovery_count: self.fragment.recovery_count,
                release_eligible: false,
                status: STATUS,
            },
            merkle_proof: descriptor.merkle_proof,
            operationally_enabled: false,
            ordered_joins_evaluated: false,
            production_eligible: false,
            release_eligible: false,
            share: read_qvsh(self.share_bytes.as_slice())?,
            standalone_framing_validated: true,
            status: STATUS,
        };
        let verified = verify_parsed_qvic(
            capsule,
            self.closure_bytes.as_slice(),
            self.fragment.total_length,
            carrier,
            &mut cancelled,
        )?;
        consume(&verified)
    }
}

fn record<'a>(closure: &'a VerifiedQvclResult<'_>, reference: &Value) -> Option<&'a Value> {
    closure
        .records
        .iter()
        .find(|record| record.reference == *reference)
        .map(|record| &record.value)
}

/// Write one in-memory QVIC from its descriptor, share, closure carrier and fragment, verified
/// for `carrier` through every stage-9 join before it is returned. It holds a share and is
/// zeroized on drop.
pub fn write_qvic(
    descriptor: &[u8],
    share: &[u8; super::qvsh::BYTES],
    closure: &[u8],
    fragment: &[u8],
    carrier: QvicCarrier,
) -> CarrierResult<Zeroizing<Vec<u8>>> {
    let total = HEADER_BYTES + descriptor.len() + share.len() + closure.len() + fragment.len();
    if descriptor.is_empty() || total > LOCAL_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let mut output = Zeroizing::new(Vec::with_capacity(total));
    output.extend_from_slice(b"QVIC");
    output.extend_from_slice(&3_u16.to_be_bytes());
    output.extend_from_slice(&0_u16.to_be_bytes());
    output.extend_from_slice(
        &u32::try_from(descriptor.len())
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
            .to_be_bytes(),
    );
    output.extend_from_slice(&(share.len() as u16).to_be_bytes());
    output.extend_from_slice(&0_u16.to_be_bytes());
    output.extend_from_slice(&(closure.len() as u64).to_be_bytes());
    output.extend_from_slice(&(fragment.len() as u64).to_be_bytes());
    for part in [descriptor, share.as_slice(), closure, fragment] {
        output.extend_from_slice(part);
    }
    verify_qvic_for_carrier(&output, carrier, || false)?;
    Ok(output)
}

pub fn verify_qvic(
    bytes: &[u8],
    cancelled: impl FnMut() -> bool,
) -> CarrierResult<VerifiedQvicResult<'_>> {
    verify_qvic_for_carrier(bytes, QvicCarrier::Transparent, cancelled)
}

pub fn verify_qvic_for_carrier(
    bytes: &[u8],
    carrier: QvicCarrier,
    mut cancelled: impl FnMut() -> bool,
) -> CarrierResult<VerifiedQvicResult<'_>> {
    if cancelled() {
        return fail(CarrierErrorCode::Cancelled);
    }
    let capsule = read_qvic(bytes)?;
    let descriptor_length = u32::from_be_bytes(bytes[8..12].try_into().expect("validated header"));
    let closure_length = u64::from_be_bytes(bytes[16..24].try_into().expect("validated header"));
    let closure_start = HEADER_BYTES + descriptor_length as usize + 41;
    let closure_end = closure_start
        + usize::try_from(closure_length)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let fragment_total_length = (super::qvfr::HEADER_BYTES as u64)
        .checked_add(
            u64::try_from(capsule.fragment.body.len())
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    verify_parsed_qvic(
        capsule,
        &bytes[closure_start..closure_end],
        fragment_total_length,
        carrier,
        cancelled,
    )
}

fn verify_parsed_qvic<'a>(
    capsule: QvicResult<'a>,
    closure_bytes: &'a [u8],
    fragment_total_length: u64,
    carrier: QvicCarrier,
    mut cancelled: impl FnMut() -> bool,
) -> CarrierResult<VerifiedQvicResult<'a>> {
    let closure = verify_qvcl(closure_bytes, &mut cancelled)?;
    let mut trace = Vec::new();
    macro_rules! checked {
        ($label:literal, $condition:expr, $code:expr) => {{
            if cancelled() {
                return fail(CarrierErrorCode::Cancelled);
            }
            if !$condition {
                return fail($code);
            }
            trace.push($label.to_owned());
        }};
        ($label:literal, $condition:expr) => {
            checked!($label, $condition, CarrierErrorCode::ContextMismatch)
        };
    }

    let descriptor = &capsule.descriptor;
    checked!(
        "1.1",
        identity_matches(
            &descriptor["closureRef"],
            "recovery-closure",
            &closure.qvcl.closure.object.identity_digest,
        ),
        CarrierErrorCode::FixityFailed
    );
    checked!(
        "2.1",
        identity_matches(
            &descriptor["packageSnapshotRef"],
            "archive-package-snapshot",
            &closure.qvcl.snapshot.object.identity_digest,
        ),
        CarrierErrorCode::FixityFailed
    );
    let roots = closure.qvcl.closure.object.value["requiredRoots"]
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let expected_roles = ["cohort", "envelope", "recovery-route", "state"];
    checked!(
        "3.1",
        roots.len() == expected_roles.len()
            && roots
                .iter()
                .zip(expected_roles)
                .all(|(root, expected)| root["role"] == expected)
    );
    checked!(
        "3.2",
        closure.qvcl.closure.object.value["requiredRoots"]
            == closure.qvcl.snapshot.object.value["criticalRoots"]
    );
    let root = |role: &str| {
        roots
            .iter()
            .find(|root| root["role"] == role)
            .map(|root| &root["reference"])
    };
    let cohort_ref =
        root("cohort").ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    checked!("4.1", *cohort_ref == descriptor["cohortRef"]);
    let cohort = record(&closure, cohort_ref)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    let state_ref =
        root("state").ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    checked!(
        "5.1",
        *state_ref == cohort["stateRef"] && *state_ref == descriptor["merkleLeaf"]["stateRef"]
    );
    let state = record(&closure, state_ref)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    let route_ref = root("recovery-route")
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    checked!(
        "6.1",
        *route_ref == descriptor["recoveryRouteRef"] && *route_ref == cohort["recoveryRouteRef"]
    );
    let route = record(&closure, route_ref)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    checked!(
        "6.2",
        route["recoverySecretProfileId"] == cohort["recoverySecretProfileId"]
    );
    let envelope_ref =
        root("envelope").ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    checked!("7.1", *envelope_ref == state["envelopeRef"]);
    let envelope = record(&closure, envelope_ref)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    checked!(
        "7.2",
        state["cryptoSuiteId"] == envelope["manifest"]["cryptoSuiteId"]
    );
    checked!(
        "8.1",
        // QVCL has authenticated the state and validated this exact typed path.
        state["representationManifestRef"]["objectType"] == "representation-manifest"
            && record(&closure, &state["representationManifestRef"]).is_none()
    );
    let archive_id = &state["archiveId"];
    checked!(
        "9.1",
        closure.qvcl.closure.object.value["archiveId"] == *archive_id
            && cohort["archiveId"] == *archive_id
            && route["archiveId"] == *archive_id
            && envelope["manifest"]["archiveId"] == *archive_id
    );
    checked!(
        "10.1",
        state["payloadRef"] == envelope["manifest"]["payloadRef"]
    );
    checked!(
        "11.1",
        state["representationProfileId"] == "QV-PRIVATE-REPRESENTATION-v1"
    );
    let slots = envelope["manifest"]["slots"]
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
    let matches: Vec<_> = slots
        .iter()
        .filter(|slot| {
            slot["slotKind"] == "threshold-recovery"
                && slot["recoveryRouteRef"] == descriptor["recoveryRouteRef"]
        })
        .collect();
    checked!("12.1", matches.len() == 1);
    checked!(
        "12.2",
        route["thresholdSlotSuiteId"] == matches[0]["slotSuiteId"]
    );
    let profile = pinned_profile(&state["archiveStateProfileId"]);
    let reshared = descriptor["profileId"] == "QV-PERSONAL-RESHARED-CAPSULE-v1";
    let inventory = descriptor["profileId"] == INVENTORY_DESCRIPTOR_PROFILE_ID;
    let inventory_state = profile == Some(INVENTORY_PROFILE_ID);
    if profile.is_some() || reshared || inventory {
        let n = cohort["shareCount"].as_u64().unwrap_or(0);
        let t = cohort["shareThreshold"].as_u64().unwrap_or(0);
        let multi_entry = profile == Some(MULTI_ENTRY_PROFILE_ID);
        let transparent_required = !multi_entry || reshared || inventory;
        checked!(
            "12.3",
            slots.len() == 1
                && (!multi_entry
                    || (carrier == QvicCarrier::Transparent)
                        == (state["minimumDisclosureProfileId"]
                            == TRANSPARENT_DISCLOSURE_PROFILE_ID))
                && (!transparent_required || carrier == QvicCarrier::Transparent)
                && (!matches!(
                    profile,
                    Some(
                        PERSONAL_THRESHOLD_PROFILE_ID
                            | MULTI_ENTRY_PROFILE_ID
                            | INVENTORY_PROFILE_ID
                    )
                ) || cohort["shareThreshold"] == cohort["fragmentRecoveryCount"])
                // Either side of the inventory pairing admits only personal holders and at most 16 capsules.
                && (!(inventory || inventory_state)
                    || (cohort["participantSetRef"].is_null()
                        && cohort["ceremonyResultRef"].is_null()
                        && n <= PERSONAL_MAXIMUM_CAPSULES))
                && (!reshared
                    || (profile == Some(PERSONAL_THRESHOLD_PROFILE_ID)
                        && cohort["participantSetRef"].is_null()
                        && cohort["ceremonyResultRef"].is_null()
                        && n <= PERSONAL_MAXIMUM_CAPSULES
                        && (2..n).contains(&t))),
            CarrierErrorCode::PolicyIneligible
        );
    }
    let leaf = &descriptor["merkleLeaf"];
    checked!(
        "13.1",
        cohort["distributionNonce"] == leaf["distributionNonce"]
    );
    checked!(
        "13.2",
        cohort["rootDescriptor"]["leafCount"] == cohort["shareCount"]
            && cohort["shareCount"] == cohort["fragmentCount"]
            && cohort["fragmentCount"] == cohort["outputCardinality"]
    );
    checked!(
        "13.3",
        descriptor["shareProfileId"] == cohort["shareProfileId"]
            && leaf["shareCoordinate"].as_u64() == Some(u64::from(capsule.share.coordinate))
    );
    checked!(
        "13.4",
        descriptor["fragmentProfileId"] == cohort["fragmentProfileId"]
            && cohort["fragmentRecoveryCount"].as_u64()
                == Some(u64::from(capsule.fragment.recovery_count))
            && cohort["fragmentCount"].as_u64() == Some(u64::from(capsule.fragment.fragment_count))
    );
    checked!(
        "13.5",
        descriptor["capsuleIndex"] == leaf["capsuleIndex"]
            && descriptor["capsuleIndex"].as_u64()
                == Some(u64::from(capsule.fragment.fragment_index))
            && u64::from(capsule.share.coordinate)
                == descriptor["capsuleIndex"].as_u64().unwrap_or(u64::MAX) + 1
    );
    checked!(
        "13.6",
        cohort["indexProfileId"] == "QV-CONTIGUOUS-CAPSULE-INDEX-v1"
            && leaf["shareLength"].as_u64() == Some(41)
            && leaf["fragmentLength"].as_u64() == Some(fragment_total_length)
    );
    let personal = cohort["participantSetRef"].is_null() && cohort["ceremonyResultRef"].is_null();
    if personal {
        checked!(
            "14.1",
            cohort["participantSetRef"].is_null() && cohort["ceremonyResultRef"].is_null()
        );
        checked!(
            "14.2",
            leaf["holderKind"] == "personal"
                && leaf["participantSetRef"].is_null()
                && leaf["participantId"].is_null()
                && leaf["participantAuthenticationKeyRef"].is_null()
        );
        // The inventory descriptor and state require each other.
        checked!(
            "14.3",
            cohort["shareEpoch"].as_u64() == Some(u64::from(reshared))
                && inventory == inventory_state
        );
        if let QvicCarrier::Sealed(binding) = carrier {
            checked!(
                "14.4",
                binding.participant_binding_kind == 0
                    && binding.participant_set_reference_digest == [0_u8; 64]
                    && binding.participant_id == [0_u8; 32]
            );
        }
    } else {
        checked!(
            "15.1",
            !cohort["participantSetRef"].is_null() && !cohort["ceremonyResultRef"].is_null()
        );
        checked!(
            "15.2",
            leaf["holderKind"] == "participant"
                && leaf["participantSetRef"] == cohort["participantSetRef"]
                && !leaf["participantId"].is_null()
                && !leaf["participantAuthenticationKeyRef"].is_null()
        );
        if let QvicCarrier::Sealed(binding) = carrier {
            let participant_set_digest: [u8; 64] = hex::decode(
                cohort["participantSetRef"]["digestValue"]
                    .as_str()
                    .unwrap_or_default(),
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?
            .try_into()
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            let participant_id: [u8; 32] =
                hex::decode(leaf["participantId"].as_str().unwrap_or_default())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?
                    .try_into()
                    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            checked!(
                "15.3",
                binding.participant_binding_kind == 1
                    && binding.participant_set_reference_digest == participant_set_digest
                    && binding.participant_id == participant_id
            );
        }
        let participant_set = record(&closure, &cohort["participantSetRef"])
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
        let ceremony = record(&closure, &cohort["ceremonyResultRef"])
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
        checked!(
            "16.1",
            participant_set["archiveId"] == state["archiveId"]
                && participant_set["archiveId"] == cohort["archiveId"]
        );
        let participants = participant_set["participants"]
            .as_array()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
        checked!(
            "16.2",
            participants.len() as u64 <= cohort["outputCardinality"].as_u64().unwrap_or(0)
        );
        checked!(
            "16.3",
            participants
                .iter()
                .filter(|participant| {
                    participant["participantId"] == leaf["participantId"]
                        && participant["authenticationKeyRef"]
                            == leaf["participantAuthenticationKeyRef"]
                })
                .count()
                == 1
        );
        checked!(
            "17.1",
            record(&closure, &cohort["ceremonyResultRef"]).is_some()
        );
        let ceremony_fields = [
            "archiveId",
            "stateRef",
            "participantSetRef",
            "recoveryRouteRef",
            "distributionNonce",
            "rootDescriptor",
            "custodySchemeId",
            "indexProfileId",
            "shareEpoch",
            "shareProfileId",
            "shareThreshold",
            "shareCount",
            "fragmentProfileId",
            "fragmentRecoveryCount",
            "fragmentCount",
            "outputCardinality",
        ];
        checked!(
            "17.2",
            ceremony_fields
                .iter()
                .all(|field| ceremony[*field] == cohort[*field])
        );
        checked!("18.1", ceremony["ceremonyKind"] == "dealer-genesis");
        checked!(
            "18.2",
            ceremony["predecessorCohortRef"].is_null()
                && ceremony["predecessorShareEpoch"].is_null()
                && ceremony["shareEpoch"].as_u64() == Some(0)
                && cohort["shareEpoch"].as_u64() == Some(0)
        );
    }
    checked!(
        "19.1",
        state["publicDescriptionRef"].is_null()
            || record(&closure, &state["publicDescriptionRef"]).is_some()
    );
    checked!(
        "19.2",
        state["archiveApprovalPolicyRef"].is_null() && state["governanceRootRef"].is_null()
    );
    checked!(
        "20.1",
        identity_matches(
            &leaf["shareDigest"],
            "recovery-share",
            &capsule.share.share_digest
        ),
        CarrierErrorCode::FixityFailed
    );
    checked!(
        "20.2",
        identity_matches(
            &leaf["fragmentDigest"],
            "payload-fragment",
            &capsule.fragment.fragment_digest,
        ),
        CarrierErrorCode::FixityFailed
    );
    let root_value = &cohort["rootDescriptor"];
    let root_bytes: [u8; 64] = hex::decode(root_value["root"].as_str().unwrap_or_default())
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let merkle_descriptor = MerkleRootDescriptor {
        tree_profile_id: root_value["treeProfileId"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        hash_algorithm_id: root_value["hashAlgorithmId"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        leaf_count: usize::try_from(root_value["leafCount"].as_u64().unwrap_or_default())
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        root: root_bytes,
    };
    let leaf_bytes =
        serde_json::to_vec(leaf).map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    verify_proof(&leaf_bytes, &merkle_descriptor, &capsule.merkle_proof).map_err(|error| {
        CarrierError::new(if error.code() == MerkleErrorCode::ResourceLimit {
            CarrierErrorCode::ResourceLimit
        } else {
            CarrierErrorCode::FixityFailed
        })
    })?;
    trace.push("20.3".to_owned());
    if inventory {
        // The list is outside the leaf's own proof: only rebuilding the pinned root authenticates it.
        let merkle_failure = |error: MerkleError| {
            CarrierError::new(if error.code() == MerkleErrorCode::ResourceLimit {
                CarrierErrorCode::ResourceLimit
            } else {
                CarrierErrorCode::FixityFailed
            })
        };
        let listed = descriptor["cohortLeafHashesHex"]
            .as_array()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
            .iter()
            .map(|hash| {
                hex::decode(hash.as_str().unwrap_or_default())
                    .ok()
                    .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))
            })
            .collect::<CarrierResult<Vec<_>>>()?;
        let capsule_index = usize::from(capsule.fragment.fragment_index);
        let rebuilt = root_from_leaf_hashes(&listed).map_err(merkle_failure)?;
        let own = hash_leaf(&leaf_bytes, merkle_descriptor.leaf_count, capsule_index)
            .map_err(merkle_failure)?;
        checked!(
            "20.4",
            listed.len() == merkle_descriptor.leaf_count
                && rebuilt == merkle_descriptor
                && listed
                    .get(capsule_index)
                    .is_some_and(|hash| timing_safe_equal(hash, &own)),
            CarrierErrorCode::FixityFailed
        );
    }
    Ok(VerifiedQvicResult {
        capsule,
        closure,
        conforming_bytes_enabled: false,
        operationally_enabled: false,
        ordered_join_trace: trace,
        ordered_joins_evaluated: true,
        plaintext_release_enabled: false,
        production_eligible: false,
        release_eligible: false,
        stage9_eligible: true,
        status: STATUS,
    })
}
