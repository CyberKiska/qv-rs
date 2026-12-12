//! Resharing a personal transparent threshold archive, as the JavaScript
//! `preparePersonalReshare` does. The steps:
//! 1. Recover the selected predecessor capsules completely under their pin.
//! 2. Authenticate each inner capsule and reconstruct the recovery secret and the encrypted
//!    payload frame.
//! 3. Split both again into a cohort of another geometry at share epoch 1. The archive state,
//!    recovery route and envelope are copied unchanged, so the archive, its key and its
//!    payload stay the same.
//! 4. Bind the two cohorts in the continuity record.
//!
//! The owner signs that record with ML-DSA-87 outside this crate. `read_reshare_receipt`
//! checks everything about a receipt except that signature.

use serde_json::{json, Value};

use crate::archive_objects::archive_state::{
    permits_archive_transition, PERSONAL_MAXIMUM_CAPSULES, PERSONAL_THRESHOLD_PROFILE_ID,
};
use crate::archive_objects::TypedReference;
use crate::carrier::{
    exact_fields, read_qvct_structure, reconstruct_qvpl, reconstruct_secret, typed_reference,
    verify_qvic_for_carrier, CarrierError, CarrierErrorCode, CarrierResult, QvicCarrier,
    RecoveryIntent,
};
use crate::create::{emit_cohort, ArchiveObjects, Disclosure, PersonalKit};
use crate::format::{decode_canonical_json, JsonDecoderLimits};
use crate::kit_check::recovers_any;
use crate::manifest::jcs::canonicalize_json_to_bytes;

pub const RESHARE_CONTINUITY_PROFILE_ID: &str = "QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1";
/// The receipt's signature: one ML-DSA-87 signature, 4,627 bytes, in lowercase hexadecimal.
pub const RESHARE_QSIG_RECORD_PROFILE: &str = "QV-PERSONAL-RESHARE-CONTINUITY-QSIG-v1";
const SIGNATURE_HEX_LENGTH: usize = 9_254;
const RECEIPT_MAXIMUM_BYTES: usize = 16_384;
const MAXIMUM_CAPSULE_BYTES: usize = 1_048_576;
const MAXIMUM_QVPL_BYTES: u64 = 1_048_576;
const RS_WORK_UNITS: u64 = 64 * 1024 * 1024;
const QVCT_HEADER_BYTES: usize = 16;
const REFERENCES: [(&str, &str); 4] = [
    ("envelopeRef", "envelope"),
    ("payloadRef", "immutable-payload"),
    ("recoveryRouteRef", "recovery-route"),
    ("stateRef", "archive-state"),
];

pub struct Reshared {
    pub kit: PersonalKit,
    /// The canonical continuity record that the owner signs.
    pub record: Vec<u8>,
}

fn fail<T>(code: CarrierErrorCode) -> CarrierResult<T> {
    Err(CarrierError::new(code))
}

fn typed(value: &Value, object_type: &str) -> CarrierResult<TypedReference> {
    typed_reference(value, object_type)?;
    let field = |name: &str| value[name].as_str().unwrap_or_default().to_owned();
    Ok(TypedReference {
        digest_algorithm: field("digestAlgorithm"),
        digest_value: field("digestValue"),
        object_type: field("objectType"),
    })
}

pub(crate) fn reference_value(reference: &TypedReference) -> Value {
    json!({
        "digestAlgorithm": reference.digest_algorithm,
        "digestValue": reference.digest_value,
        "objectType": reference.object_type,
    })
}

fn geometry(threshold: u64, capsules: u64) -> bool {
    2 <= threshold && threshold < capsules && capsules <= PERSONAL_MAXIMUM_CAPSULES
}

/// Reshare the selected capsules of a personal transparent threshold archive into `count`
/// capsules with threshold `threshold`. The geometry must change; the predecessor must be at
/// share epoch 0. The new capsules are transparent and recover under the returned kit's pin.
pub fn reshare_personal_cohort(
    capsules: &[&[u8]],
    predecessor: &RecoveryIntent,
    threshold: u8,
    count: u8,
    mut random_bytes: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<Reshared> {
    if !permits_archive_transition(
        "reshare",
        predecessor.archive_state_profile_id(),
        PERSONAL_THRESHOLD_PROFILE_ID,
    ) {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    if !geometry(threshold.into(), count.into()) {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if capsules.len() < 2
        || capsules.len() as u64 > PERSONAL_MAXIMUM_CAPSULES
        || capsules
            .iter()
            .any(|bytes| bytes.len() > MAXIMUM_CAPSULE_BYTES)
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    // The selected bytes recover completely under the pin before anything of them is reused.
    if !recovers_any(capsules, predecessor, &mut cancel)? {
        return fail(CarrierErrorCode::LockedOrCorrupt);
    }
    let mut verified = Vec::with_capacity(capsules.len());
    for bytes in capsules {
        read_qvct_structure(bytes)?;
        verified.push(verify_qvic_for_carrier(
            &bytes[QVCT_HEADER_BYTES..],
            QvicCarrier::Transparent,
            &mut cancel,
        )?);
    }
    let pinned = predecessor.expected_cohort_ref().digest_value;
    let mut indices = Vec::with_capacity(verified.len());
    for capsule in &verified {
        let descriptor = &capsule.capsule.descriptor;
        if descriptor["cohortRef"]["digestValue"].as_str() != Some(pinned.as_str()) {
            return fail(CarrierErrorCode::Unanchored);
        }
        let index = descriptor["capsuleIndex"].as_u64();
        if index.is_none() || indices.contains(&index) {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        indices.push(index);
        if capsule.capsule.fragment.original_length > MAXIMUM_QVPL_BYTES {
            return fail(CarrierErrorCode::ResourceLimit);
        }
    }
    let first = &verified[0];
    let record = |object_type: &str| {
        first
            .closure
            .qvcl
            .records
            .iter()
            .find(|record| record.reference["objectType"] == object_type)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))
    };
    let value = |object_type: &str| {
        first
            .closure
            .records
            .iter()
            .find(|record| record.reference["objectType"] == object_type)
            .map(|record| &record.value)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))
    };
    let (state, route, envelope, cohort) = (
        record("archive-state")?,
        record("recovery-route")?,
        record("envelope")?,
        record("custody-cohort")?,
    );
    let original = value("custody-cohort")?;
    let (Some(original_threshold), Some(original_count)) = (
        original["shareThreshold"].as_u64(),
        original["shareCount"].as_u64(),
    ) else {
        return fail(CarrierErrorCode::FormatInvalid);
    };
    if original["shareEpoch"] != 0
        || !geometry(original_threshold, original_count)
        || (original_threshold, original_count) == (threshold.into(), count.into())
    {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    let shares: Vec<_> = verified
        .iter()
        .map(|capsule| capsule.capsule.share)
        .collect();
    let (secret, _) = reconstruct_secret(&shares, original_threshold as u8, &mut cancel)?;
    let fragments: Vec<_> = verified
        .iter()
        .map(|capsule| capsule.capsule.fragment)
        .collect();
    let (frame, _, _) = reconstruct_qvpl(&fragments, RS_WORK_UNITS, &mut cancel)?;
    let state_value = value("archive-state")?;
    let archive_hex = state_value["archiveId"]
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let mut nonce = [0_u8; 32];
    random_bytes(&mut nonce)?;
    let kit = emit_cohort(
        &ArchiveObjects {
            archive_hex,
            profile: PERSONAL_THRESHOLD_PROFILE_ID,
            state: &typed(&state.reference, "archive-state")?,
            state_bytes: state.bytes,
            route: &typed(&route.reference, "recovery-route")?,
            route_bytes: route.bytes,
            envelope: &typed(&envelope.reference, "envelope")?,
            envelope_bytes: envelope.bytes,
        },
        &frame,
        &secret,
        threshold,
        count,
        1,
        &hex::encode(nonce),
        &Disclosure::Transparent,
        &mut random_bytes,
        &mut cancel,
    )?;
    drop(secret);
    let successor = RecoveryIntent::from_canonical_json(&kit.recovery_intent, &mut cancel)?;
    let statement = json!({
        "envelopeRef": envelope.reference,
        "payloadRef": state_value["payloadRef"],
        "predecessor": {
            "capsules": original_count,
            "cohortRef": cohort.reference,
            "shareEpoch": 0,
            "threshold": original_threshold,
        },
        "profile": RESHARE_CONTINUITY_PROFILE_ID,
        "recoveryRouteRef": route.reference,
        "stateRef": state.reference,
        "successor": {
            "capsules": count,
            "cohortRef": reference_value(&successor.expected_cohort_ref()),
            "shareEpoch": 1,
            "threshold": threshold,
        },
    });
    let record = canonicalize_json_to_bytes(&statement)
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    // The record must be one this crate's own receipt reader accepts.
    validate_record(&statement, RESHARE_CONTINUITY_PROFILE_ID)?;
    check_reshare_pins(&statement, predecessor, &successor)?;
    Ok(Reshared { kit, record })
}

pub(crate) fn validate_record(record: &Value, profile: &str) -> CarrierResult<()> {
    let mut fields = vec!["predecessor", "profile", "successor"];
    fields.extend(REFERENCES.iter().map(|(name, _)| *name));
    exact_fields(record, &fields)?;
    if record["profile"] != profile {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    for (name, object_type) in REFERENCES {
        typed_reference(&record[name], object_type)?;
    }
    let mut geometries = Vec::with_capacity(2);
    for (name, epoch) in [("predecessor", 0), ("successor", 1)] {
        let branch = &record[name];
        exact_fields(
            branch,
            &["capsules", "cohortRef", "shareEpoch", "threshold"],
        )?;
        let (Some(threshold), Some(capsules)) =
            (branch["threshold"].as_u64(), branch["capsules"].as_u64())
        else {
            return fail(CarrierErrorCode::FormatInvalid);
        };
        typed(&branch["cohortRef"], "custody-cohort")?;
        if branch["shareEpoch"] != epoch {
            return fail(CarrierErrorCode::Unanchored);
        }
        if !geometry(threshold, capsules) {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        geometries.push((threshold, capsules));
    }
    if geometries[0] == geometries[1]
        || record["predecessor"]["cohortRef"] == record["successor"]["cohortRef"]
    {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    Ok(())
}

pub fn check_reshare_pins(
    record: &Value,
    predecessor: &RecoveryIntent,
    successor: &RecoveryIntent,
) -> CarrierResult<()> {
    for (name, intent) in [("predecessor", predecessor), ("successor", successor)] {
        if intent.archive_state_profile_id() != Some(PERSONAL_THRESHOLD_PROFILE_ID)
            || typed(&record[name]["cohortRef"], "custody-cohort")? != intent.expected_cohort_ref()
        {
            return fail(CarrierErrorCode::Unanchored);
        }
    }
    Ok(())
}

/// Check a continuity receipt against both pins without a key and return what the owner's
/// ML-DSA-87 signature must cover: the canonical record, and the signature itself. The caller
/// verifies the signature under the independently retained owner public key and the context
/// string `RESHARE_CONTINUITY_PROFILE_ID`.
pub fn read_reshare_receipt(
    receipt: &[u8],
    predecessor: &RecoveryIntent,
    successor: &RecoveryIntent,
) -> CarrierResult<(Vec<u8>, Vec<u8>)> {
    let decoded = decode_canonical_json(
        receipt,
        JsonDecoderLimits {
            maximum_bytes: RECEIPT_MAXIMUM_BYTES,
            maximum_depth: 4,
            maximum_object_members: 8,
            maximum_array_items: 0,
            maximum_string_utf8_bytes: SIGNATURE_HEX_LENGTH,
        },
    )
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let value = &decoded.value;
    exact_fields(value, &["record", "signatureHex"])?;
    let signature = value["signatureHex"]
        .as_str()
        .filter(|text| {
            text.len() == SIGNATURE_HEX_LENGTH
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .and_then(|text| hex::decode(text).ok())
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    validate_record(&value["record"], RESHARE_CONTINUITY_PROFILE_ID)?;
    check_reshare_pins(&value["record"], predecessor, successor)?;
    let record = canonicalize_json_to_bytes(&value["record"])
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    Ok((record, signature))
}

/// The receipt the owner's signature completes: canonical `{record, signatureHex}`.
pub fn reshare_receipt(record: &[u8], signature: &[u8]) -> CarrierResult<Vec<u8>> {
    let record: Value = serde_json::from_slice(record)
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    canonicalize_json_to_bytes(&json!({
        "record": record,
        "signatureHex": hex::encode(signature),
    }))
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))
}
