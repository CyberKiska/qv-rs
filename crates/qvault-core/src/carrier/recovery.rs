use std::cell::{Cell, RefCell};

use serde_json::Value;
use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

use crate::archive_objects::archive_state::{
    pinned_profile, DEEP_ARCHIVE_PROFILE_ID, INVENTORY_PROFILE_ID, MULTI_ENTRY_PROFILE_ID,
    PERSONAL_THRESHOLD_PROFILE_ID, TRANSPARENT_DISCLOSURE_PROFILE_ID,
};
use crate::archive_objects::TypedReference;
use crate::bytes::timing_safe_equal;
use crate::digest::{encode_hash_frame, HashField, HashFieldValue, PAYLOAD_ID};
use crate::format::{decode_canonical_json, JsonDecoderLimits};
use crate::manifest::jcs::canonicalize_json_to_bytes;
use crate::qenc::{
    begin_payload_record_authentication, recover_authenticated_dek_observed,
    validate_payload_header, AuthenticatedDek, AuthenticatedPayloadInfo, ExpectedQencIdentities,
    PayloadHeader, QencErrorCode, RecoveryErrorCode, SlotCandidate, PAYLOAD_FRAME_PROFILE_ID,
};

use super::gf256::{generator_matrix, gf_mul, gf_pow, invert_matrix};
use super::qvcs::{
    complete_authorized_qvcs_source_open, normalize_qvcs_candidates_after_preflight,
    prepare_authorized_qvcs_source_open, read_qvcs_source_structure_internal,
};
use super::qvct::{open_qvct_source_to_authenticated_qvfr_spool, SourceBackedQvctCapsule};
use super::qvrp::QvrpStreamValidator;
use super::recovery_preflight::{run_recovery_preflight, RecoveryPreflightProfile};
use super::spool::{
    begin_encrypted_transactional_spool, AuthenticatedSpoolReader, BoundedQvrpMemory,
    EncryptedTransactionalSpool, RECORD_MAXIMUM_BYTES,
};
use super::{
    fail, CarrierError, CarrierErrorCode, CarrierResult, ImmutableByteSource, PublicationInfo,
    QvcsCandidate, QvcsOpenCounters, QvrpPublicationAuthorization, QvrpStagedPublication,
    QvshResult, SourceBackedQvcsCapsule, SpoolCounters, SpoolCreateRequest, SpoolOperationResult,
    SpoolPurpose, TransactionalStore, VerifiedQvicResult,
};

/// The in-memory reconstruction bound: one mebibyte of QVPL frame.
const QVPL_LOCAL_MAXIMUM_BYTES: usize = 1024 * 1024;
const TRACKED_LIVE_SECRET_MAXIMUM_BYTES: u64 = 9 * 1024 * 1024;
const SEALED_DISCLOSURE_PROFILE_ID: &str = "QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1";

#[cfg(test)]
#[path = "fix01_tests.rs"]
mod fix01_tests;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stage11Counters {
    pub plaintext_callback_count: u64,
    pub provider_work_count: u64,
    pub rs_charged_work_units: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stage11Limits {
    pub maximum_rs_work_units: u64,
}

/// Deployment-local pin snapshot. Callers must obtain the reference through an
/// independent creation, export and retention path; parsing validates its format,
/// not its provenance.
pub struct RecoveryIntent {
    expected_cohort_digest: Zeroizing<[u8; 64]>,
    profile: Option<&'static str>,
}

impl RecoveryIntent {
    pub const MAXIMUM_ENCODED_BYTES: usize = 4_096;

    /// Snapshot the creator's independently retained cohort reference.
    pub fn from_deployment_local_cohort_reference(
        reference: &TypedReference,
    ) -> CarrierResult<Self> {
        if reference.digest_algorithm != crate::digest::DIGEST_ALGORITHM_ID
            || reference.object_type != "custody-cohort"
            || reference.digest_value.len() != 128
        {
            return fail(CarrierErrorCode::Unanchored);
        }
        let mut value = serde_json::json!({
            "digestAlgorithm": reference.digest_algorithm,
            "digestValue": reference.digest_value,
            "objectType": reference.object_type,
        });
        let result = Self::from_reference_value(&value, None);
        zeroize_json_value(&mut value);
        result
    }

    fn from_reference_value(
        reference: &Value,
        profile: Option<&'static str>,
    ) -> CarrierResult<Self> {
        super::typed_reference(reference, "custody-cohort")
            .map_err(|_| CarrierError::new(CarrierErrorCode::Unanchored))?;
        let digest = fixed_hex::<64>(&reference["digestValue"])
            .map_err(|_| CarrierError::new(CarrierErrorCode::Unanchored))?;
        Ok(Self {
            expected_cohort_digest: Zeroizing::new(digest),
            profile,
        })
    }

    /// Import only the closed canonical local input, never an artifact locator.
    pub fn from_canonical_json(
        bytes: &[u8],
        mut cancel: impl FnMut() -> bool,
    ) -> CarrierResult<Self> {
        cancelled(&mut cancel)?;
        if bytes.len() > Self::MAXIMUM_ENCODED_BYTES {
            return fail(CarrierErrorCode::Unanchored);
        }
        let mut decoded = decode_canonical_json(
            bytes,
            JsonDecoderLimits {
                maximum_bytes: Self::MAXIMUM_ENCODED_BYTES,
                maximum_depth: 2,
                maximum_object_members: 4,
                maximum_array_items: 0,
                maximum_string_utf8_bytes: 128,
            },
        )
        .map_err(|_| CarrierError::new(CarrierErrorCode::Unanchored))?;
        let result = (|| {
            cancelled(&mut cancel)?;
            let (fields, profile): (&[&str], _) =
                match decoded.value.get("expectedArchiveStateProfileId") {
                    None => (&["expectedCohortRef"], None),
                    Some(value) => {
                        let profile = pinned_profile(value)
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::Unanchored))?;
                        (
                            &["expectedCohortRef", "expectedArchiveStateProfileId"],
                            Some(profile),
                        )
                    }
                };
            super::exact_fields(&decoded.value, fields)
                .map_err(|_| CarrierError::new(CarrierErrorCode::Unanchored))?;
            Self::from_reference_value(&decoded.value["expectedCohortRef"], profile)
        })();
        decoded.canonical_bytes.zeroize();
        zeroize_json_value(&mut decoded.value);
        result
    }

    pub fn expected_cohort_ref(&self) -> TypedReference {
        TypedReference::from_digest("custody-cohort", &self.expected_cohort_digest)
    }

    /// The archive-state profile the pin names, if any.
    pub fn archive_state_profile_id(&self) -> Option<&'static str> {
        self.profile
    }

    pub fn requires_deep_archive(&self) -> bool {
        self.profile == Some(DEEP_ARCHIVE_PROFILE_ID)
    }

    pub fn requires_transparent_carriers(&self) -> bool {
        matches!(
            self.profile,
            Some(DEEP_ARCHIVE_PROFILE_ID | PERSONAL_THRESHOLD_PROFILE_ID | INVENTORY_PROFILE_ID)
        )
    }

    pub fn requires_multi_entry(&self) -> bool {
        self.profile == Some(MULTI_ENTRY_PROFILE_ID)
    }

    pub fn requires_distinct_inputs(&self) -> bool {
        matches!(
            self.profile,
            Some(PERSONAL_THRESHOLD_PROFILE_ID | MULTI_ENTRY_PROFILE_ID | INVENTORY_PROFILE_ID)
        )
    }

    /// Explicit local export with canonical readback against the frozen pin.
    pub fn to_canonical_json(&self, mut cancel: impl FnMut() -> bool) -> CarrierResult<Vec<u8>> {
        cancelled(&mut cancel)?;
        let mut value = serde_json::json!({
            "expectedCohortRef": {
                "digestAlgorithm": crate::digest::DIGEST_ALGORITHM_ID,
                "digestValue": hex::encode(self.expected_cohort_digest.as_slice()),
                "objectType": "custody-cohort",
            },
        });
        if let Some(profile) = self.profile {
            value["expectedArchiveStateProfileId"] = profile.into();
        }
        let encoded = canonicalize_json_to_bytes(&value);
        zeroize_json_value(&mut value);
        let mut bytes =
            Zeroizing::new(encoded.map_err(|_| CarrierError::new(CarrierErrorCode::Unanchored))?);
        let reimported = Self::from_canonical_json(bytes.as_slice(), &mut cancel)?;
        if self.profile != reimported.profile
            || !timing_safe_equal(
                self.expected_cohort_digest.as_ref(),
                reimported.expected_cohort_digest.as_ref(),
            )
        {
            return fail(CarrierErrorCode::Unanchored);
        }
        Ok(std::mem::take(&mut *bytes))
    }

    fn matches(&self, cohort_reference: &Value) -> CarrierResult<bool> {
        super::typed_reference(cohort_reference, "custody-cohort")
            .map_err(|_| CarrierError::new(CarrierErrorCode::Unanchored))?;
        let actual = fixed_hex::<64>(&cohort_reference["digestValue"])
            .map_err(|_| CarrierError::new(CarrierErrorCode::Unanchored))?;
        Ok(timing_safe_equal(
            self.expected_cohort_digest.as_ref(),
            &actual,
        ))
    }
}

impl std::fmt::Debug for RecoveryIntent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RecoveryIntent { expected_cohort: [REDACTED] }")
    }
}

/// Authorized local recovery result. Reference access is explicit; diagnostic
/// formatting exposes only scalar publication and origin lanes.
pub struct RecoveryPublicationResult {
    pub publication: PublicationInfo,
    anchored_cohort_digest: Zeroizing<[u8; 64]>,
    anchored_state_digest: Zeroizing<[u8; 64]>,
}

impl RecoveryPublicationResult {
    pub fn anchored_cohort_ref(&self) -> TypedReference {
        TypedReference::from_digest("custody-cohort", &self.anchored_cohort_digest)
    }

    pub fn anchored_state_ref(&self) -> TypedReference {
        TypedReference::from_digest("archive-state", &self.anchored_state_digest)
    }

    pub fn state_origin(&self) -> &'static str {
        "bound-transitively-through-pinned-cohort"
    }

    pub fn distribution_origin(&self) -> &'static str {
        "bound-to-independent-creation-record"
    }
}

impl std::fmt::Debug for RecoveryPublicationResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryPublicationResult")
            .field("publication", &self.publication)
            .field("state_origin", &self.state_origin())
            .field("distribution_origin", &self.distribution_origin())
            .field("anchored_references", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stage10Counters {
    pub anchor_evaluation_count: u64,
    pub anchored_capsule_count: u64,
    pub disclosure_evaluation_count: u64,
    pub disclosure_rejected_count: u64,
    pub eligible_capsule_count: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RecoveryPublicationCounters {
    pub provider_preflight: super::recovery_preflight::RecoveryPreflightCounters,
    pub qvcs_open: QvcsOpenCounters,
    pub reconstructed_qvpl_spool: SpoolCounters,
    pub source_qvfr_spool: SpoolCounters,
    pub stage10: Stage10Counters,
    pub stage11: Stage11Counters,
    pub stage12_spool: SpoolCounters,
}

#[derive(Debug, Eq, PartialEq)]
struct RecoveryContext {
    archive_id: [u8; 32],
    profile: Option<&'static str>,
    closure_ref: Value,
    cohort_ref: Value,
    envelope_ref: Value,
    fragment_count: u8,
    fragment_profile_id: String,
    fragment_recovery_count: u8,
    minimum_disclosure_profile_id: String,
    package_snapshot_ref: Value,
    payload_ref: Value,
    qvfr_block_count: u64,
    qvfr_original_length: u64,
    qvfr_total_length: u64,
    recovery_route_ref: Value,
    representation_manifest_ref: Value,
    share_count: u8,
    share_epoch: u64,
    share_profile_id: String,
    share_threshold: u8,
    state_ref: Value,
}

fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(zeroize_json_value),
        Value::Object(values) => values.values_mut().for_each(zeroize_json_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    *value = Value::Null;
}

impl Drop for RecoveryContext {
    fn drop(&mut self) {
        self.archive_id.zeroize();
        zeroize_json_value(&mut self.closure_ref);
        zeroize_json_value(&mut self.cohort_ref);
        zeroize_json_value(&mut self.envelope_ref);
        self.fragment_profile_id.zeroize();
        self.minimum_disclosure_profile_id.zeroize();
        zeroize_json_value(&mut self.package_snapshot_ref);
        zeroize_json_value(&mut self.payload_ref);
        zeroize_json_value(&mut self.recovery_route_ref);
        zeroize_json_value(&mut self.representation_manifest_ref);
        self.share_profile_id.zeroize();
        zeroize_json_value(&mut self.state_ref);
    }
}

#[derive(Default)]
struct CheckedProviderCounter {
    overflowed: Cell<bool>,
    value: Cell<u64>,
}

impl CheckedProviderCounter {
    fn observe(&self) {
        if let Some(value) = self.value.get().checked_add(1) {
            self.value.set(value);
        } else {
            self.overflowed.set(true);
        }
    }

    fn value(&self) -> CarrierResult<u64> {
        if self.overflowed.get() {
            fail(CarrierErrorCode::ResourceLimit)
        } else {
            Ok(self.value.get())
        }
    }

    fn reported_value(&self) -> u64 {
        if self.overflowed.get() {
            u64::MAX
        } else {
            self.value.get()
        }
    }
}

fn increment(value: &mut u64) -> CarrierResult<()> {
    *value = value
        .checked_add(1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    Ok(())
}

fn disclosure_strength(profile_id: &str) -> CarrierResult<u8> {
    match profile_id {
        TRANSPARENT_DISCLOSURE_PROFILE_ID => Ok(0),
        SEALED_DISCLOSURE_PROFILE_ID => Ok(1),
        _ => fail(CarrierErrorCode::ContextMismatch),
    }
}

fn admit_stage10(
    contexts: &[RecoveryContext],
    observed_disclosure_profile_id: &str,
    recovery_intent: &RecoveryIntent,
    counters: &mut Stage10Counters,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<()> {
    if contexts.is_empty() {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    for context in contexts {
        cancelled(cancel)?;
        increment(&mut counters.anchor_evaluation_count)?;
        if !recovery_intent.matches(&context.cohort_ref)?
            || recovery_intent.profile != context.profile
        {
            return fail(CarrierErrorCode::Unanchored);
        }
    }
    for _ in contexts {
        increment(&mut counters.anchored_capsule_count)?;
    }
    let observed_strength = disclosure_strength(observed_disclosure_profile_id)?;
    for context in contexts {
        cancelled(cancel)?;
        increment(&mut counters.disclosure_evaluation_count)?;
        if observed_strength < disclosure_strength(&context.minimum_disclosure_profile_id)? {
            increment(&mut counters.disclosure_rejected_count)?;
            return fail(CarrierErrorCode::PolicyIneligible);
        }
        increment(&mut counters.eligible_capsule_count)?;
    }
    Ok(())
}

fn cancelled(cancel: &mut impl FnMut() -> bool) -> CarrierResult<()> {
    if cancel() {
        return fail(CarrierErrorCode::Cancelled);
    }
    Ok(())
}

fn fixed_hex<const N: usize>(value: &Value) -> CarrierResult<[u8; N]> {
    let text = value
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    hex::decode(text)
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))
}

fn root<'a>(verified: &'a VerifiedQvicResult<'_>, role: &str) -> CarrierResult<&'a Value> {
    verified.capsule.closure.closure.object.value["requiredRoots"]
        .as_array()
        .and_then(|roots| roots.iter().find(|candidate| candidate["role"] == role))
        .map(|candidate| &candidate["reference"])
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))
}

fn verified_record<'a>(
    verified: &'a VerifiedQvicResult<'_>,
    reference: &Value,
) -> CarrierResult<&'a Value> {
    verified
        .closure
        .records
        .iter()
        .find(|record| record.reference == *reference)
        .map(|record| &record.value)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))
}

fn raw_record<'a>(
    verified: &'a VerifiedQvicResult<'a>,
    reference: &Value,
) -> CarrierResult<&'a [u8]> {
    verified
        .capsule
        .closure
        .records
        .iter()
        .find(|record| record.reference == *reference)
        .map(|record| record.bytes)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))
}

/// What one transparent capsule shows without a key: its framing, closure, cohort root and,
/// for an inventory, its listed leaf hashes are authenticated. Nothing is opened, combined or
/// recovered.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditedCapsule {
    /// A grouping key only: an audit report names cohorts by ordinal.
    pub cohort_digest: [u8; 64],
    pub capsule_index: u64,
    pub share_count: u64,
    pub share_threshold: u64,
    pub listed: bool,
    /// Whether the supplied pin names this cohort and its state profile.
    pub pinned: Option<bool>,
}

pub fn audit_transparent_capsule(
    bytes: &[u8],
    intent: Option<&RecoveryIntent>,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<AuditedCapsule> {
    let inner = usize::try_from(super::read_qvct_structure(bytes)?)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let verified = super::verify_qvic(&bytes[bytes.len() - inner..], cancel)?;
    audited_membership(&verified, intent)
}

pub(super) fn audited_membership(
    verified: &VerifiedQvicResult<'_>,
    intent: Option<&RecoveryIntent>,
) -> CarrierResult<AuditedCapsule> {
    let cohort_ref = root(verified, "cohort")?;
    let cohort = verified_record(verified, cohort_ref)?;
    let state = verified_record(verified, &cohort["stateRef"])?;
    // An absent pinned profile names the ordinary state, as in recovery.
    let profile = pinned_profile(&state["archiveStateProfileId"]);
    let cohort_digest = fixed_hex::<64>(&cohort_ref["digestValue"])?;
    let number = |value: &Value| {
        value
            .as_u64()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))
    };
    Ok(AuditedCapsule {
        cohort_digest,
        capsule_index: number(&verified.capsule.descriptor["capsuleIndex"])?,
        share_count: number(&cohort["shareCount"])?,
        share_threshold: number(&cohort["shareThreshold"])?,
        listed: profile == Some(INVENTORY_PROFILE_ID),
        pinned: intent.map(|intent| {
            timing_safe_equal(intent.expected_cohort_digest.as_slice(), &cohort_digest)
                && intent.profile == profile
        }),
    })
}

fn context(verified: &VerifiedQvicResult<'_>) -> CarrierResult<RecoveryContext> {
    let cohort_ref = root(verified, "cohort")?.clone();
    let cohort = verified_record(verified, &cohort_ref)?;
    // Stage 9 has joined this cohort member to the identity-checked state root.
    let state_ref = cohort["stateRef"].clone();
    let state = verified_record(verified, &state_ref)?;
    let archive_id = fixed_hex::<32>(&state["archiveId"])?;
    let count = |name: &str| {
        cohort[name]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))
    };
    Ok(RecoveryContext {
        archive_id,
        profile: pinned_profile(&state["archiveStateProfileId"]),
        closure_ref: verified.capsule.descriptor["closureRef"].clone(),
        cohort_ref,
        envelope_ref: root(verified, "envelope")?.clone(),
        fragment_count: count("fragmentCount")?,
        fragment_profile_id: cohort["fragmentProfileId"]
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
            .to_owned(),
        fragment_recovery_count: count("fragmentRecoveryCount")?,
        minimum_disclosure_profile_id: state["minimumDisclosureProfileId"]
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
            .to_owned(),
        package_snapshot_ref: verified.capsule.descriptor["packageSnapshotRef"].clone(),
        payload_ref: state["payloadRef"].clone(),
        qvfr_block_count: verified.capsule.fragment.block_count,
        qvfr_original_length: verified.capsule.fragment.original_length,
        qvfr_total_length: (super::qvfr::HEADER_BYTES as u64)
            .checked_add(
                u64::try_from(verified.capsule.fragment.body.len())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            )
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        recovery_route_ref: root(verified, "recovery-route")?.clone(),
        representation_manifest_ref: state["representationManifestRef"].clone(),
        share_count: count("shareCount")?,
        share_epoch: cohort["shareEpoch"]
            .as_u64()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
        share_profile_id: cohort["shareProfileId"]
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
            .to_owned(),
        share_threshold: count("shareThreshold")?,
        state_ref,
    })
}

/// In-memory Reed-Solomon reconstruction of a QVPL frame from authenticated fragments, every
/// fragment beyond the basis checked against it.
pub(crate) fn reconstruct_qvpl(
    fragments: &[super::QvfrResult<'_>],
    maximum_work_units: u64,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<(Zeroizing<Vec<u8>>, u64, Vec<u8>)> {
    let first = fragments
        .first()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let recovery_count = usize::from(first.recovery_count);
    if recovery_count == 0 || fragments.len() < recovery_count {
        return fail(CarrierErrorCode::InsufficientFragmentCoverage);
    }
    let expected_body_length = usize::try_from(
        first
            .block_count
            .checked_mul(u64::from(super::qvfr::SYMBOL_BYTES))
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
    )
    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if first.body.len() != expected_body_length
        || fragments.iter().any(|fragment| {
            fragment.recovery_count != first.recovery_count
                || fragment.fragment_count != first.fragment_count
                || fragment.original_length != first.original_length
                || fragment.block_count != first.block_count
                || fragment.body.len() != expected_body_length
        })
    {
        return fail(CarrierErrorCode::ContextMismatch);
    }
    if first.original_length > QVPL_LOCAL_MAXIMUM_BYTES as u64 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let charged = first
        .block_count
        .checked_mul(4096)
        .and_then(|value| value.checked_mul(first.recovery_count.into()))
        .and_then(|value| value.checked_mul(fragments.len() as u64))
        .and_then(|value| value.checked_add(2 * u64::from(first.recovery_count).pow(3)))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if charged > maximum_work_units {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let generator = generator_matrix(recovery_count, usize::from(first.fragment_count))?;
    let basis = &fragments[..recovery_count];
    let selected: Vec<Vec<u8>> = (0..recovery_count)
        .map(|symbol| {
            basis
                .iter()
                .map(|fragment| generator[symbol][usize::from(fragment.fragment_index)])
                .collect()
        })
        .collect();
    let decoding = invert_matrix(&selected, 0x1d)?;
    let decoding_by_symbol: Vec<Vec<u8>> = (0..recovery_count)
        .map(|symbol| decoding.iter().map(|row| row[symbol]).collect())
        .collect();
    let original_length = usize::try_from(first.original_length)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let mut staged = Zeroizing::new(vec![0_u8; original_length]);
    let mut tail_mismatch = 0_u8;
    for block in 0..usize::try_from(first.block_count)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
    {
        for offset in 0..4096 {
            cancelled(cancel)?;
            for (symbol, coefficients) in decoding_by_symbol.iter().enumerate() {
                let mut value = 0_u8;
                for (fragment, coefficient) in basis.iter().zip(coefficients) {
                    value ^= gf_mul(fragment.body[block * 4096 + offset], *coefficient, 0x1d);
                }
                let source_offset = block * recovery_count * 4096 + symbol * 4096 + offset;
                if source_offset < original_length {
                    staged[source_offset] = value;
                } else {
                    tail_mismatch |= value;
                }
            }
        }
    }
    if tail_mismatch != 0 {
        return fail(CarrierErrorCode::FixityFailed);
    }
    let mut mismatch = 0_u8;
    for extra in &fragments[recovery_count..] {
        for block in 0..usize::try_from(first.block_count)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
        {
            for offset in 0..4096 {
                cancelled(cancel)?;
                let mut expected = 0_u8;
                for (symbol, generator_row) in generator.iter().enumerate().take(recovery_count) {
                    let source_offset = block * recovery_count * 4096 + symbol * 4096 + offset;
                    let source = staged.get(source_offset).copied().unwrap_or(0);
                    expected ^= gf_mul(
                        source,
                        generator_row[usize::from(extra.fragment_index)],
                        0x1d,
                    );
                }
                mismatch |= expected ^ extra.body[block * 4096 + offset];
            }
        }
    }
    if mismatch != 0 {
        return fail(CarrierErrorCode::FixityFailed);
    }
    Ok((
        staged,
        charged,
        basis
            .iter()
            .map(|fragment| fragment.fragment_index)
            .collect(),
    ))
}

fn shamir_evaluate(shares: &[QvshResult<'_>], target: u8, byte: usize) -> u8 {
    let mut result = 0_u8;
    for (index, share) in shares.iter().enumerate() {
        let mut coefficient = 1_u8;
        for (other_index, other) in shares.iter().enumerate() {
            if index == other_index {
                continue;
            }
            let inverse = gf_pow(share.coordinate ^ other.coordinate, 254, 0x1b);
            coefficient = gf_mul(
                coefficient,
                gf_mul(target ^ other.coordinate, inverse, 0x1b),
                0x1b,
            );
        }
        result ^= gf_mul(share.evaluations[byte], coefficient, 0x1b);
    }
    result
}

/// Shamir reconstruction from authenticated shares, every share beyond the threshold checked.
pub(crate) fn reconstruct_secret(
    shares: &[QvshResult<'_>],
    threshold: u8,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    let threshold = usize::from(threshold);
    if threshold == 0 || shares.len() < threshold {
        return fail(CarrierErrorCode::InsufficientShareCoverage);
    }
    let basis = &shares[..threshold];
    let mut secret = Zeroizing::new([0_u8; 32]);
    for byte in 0..32 {
        cancelled(cancel)?;
        secret[byte] = shamir_evaluate(basis, 0, byte);
    }
    let mut mismatch = 0_u8;
    for extra in &shares[threshold..] {
        for byte in 0..32 {
            cancelled(cancel)?;
            mismatch |= shamir_evaluate(basis, extra.coordinate, byte) ^ extra.evaluations[byte];
        }
    }
    if mismatch != 0 {
        return fail(CarrierErrorCode::FixityFailed);
    }
    Ok((secret, basis.iter().map(|share| share.coordinate).collect()))
}

fn map_qenc(error: crate::qenc::QencErrorCode) -> CarrierError {
    CarrierError::new(match error {
        QencErrorCode::Cancelled => CarrierErrorCode::Cancelled,
        QencErrorCode::ResourceLimit => CarrierErrorCode::ResourceLimit,
        QencErrorCode::UnsupportedSuite => CarrierErrorCode::UnsupportedSuite,
        QencErrorCode::FormatInvalid => CarrierErrorCode::FormatInvalid,
    })
}

fn map_slot(error: RecoveryErrorCode) -> CarrierError {
    CarrierError::new(match error {
        RecoveryErrorCode::Cancelled => CarrierErrorCode::Cancelled,
        RecoveryErrorCode::ResourceLimit => CarrierErrorCode::ResourceLimit,
        RecoveryErrorCode::PolicyIneligible => CarrierErrorCode::PolicyIneligible,
        RecoveryErrorCode::UnsupportedSuite => CarrierErrorCode::UnsupportedSuite,
        RecoveryErrorCode::FixityFailed => CarrierErrorCode::FixityFailed,
        _ => CarrierErrorCode::SlotAuthenticationFailed,
    })
}

fn map_payload(error: RecoveryErrorCode) -> CarrierError {
    CarrierError::new(match error {
        RecoveryErrorCode::Cancelled => CarrierErrorCode::Cancelled,
        RecoveryErrorCode::ResourceLimit => CarrierErrorCode::ResourceLimit,
        RecoveryErrorCode::PolicyIneligible => CarrierErrorCode::PolicyIneligible,
        RecoveryErrorCode::UnsupportedSuite => CarrierErrorCode::UnsupportedSuite,
        RecoveryErrorCode::FixityFailed | RecoveryErrorCode::RepresentationInvalid => {
            CarrierErrorCode::FixityFailed
        }
        _ => CarrierErrorCode::PayloadAuthenticationFailed,
    })
}

pub(crate) fn payload_identity_hasher(total_length: u64) -> CarrierResult<Sha3_512> {
    let mut prefix = encode_hash_frame(
        PAYLOAD_ID,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId(PAYLOAD_FRAME_PROFILE_ID),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Octets(&[]),
            },
        ],
    )
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let length_offset = prefix
        .len()
        .checked_sub(8)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    prefix[length_offset..].copy_from_slice(&total_length.to_be_bytes());
    let mut hasher = Sha3_512::new();
    hasher.update(&prefix);
    prefix.zeroize();
    Ok(hasher)
}

fn read_hashed<S: TransactionalStore>(
    reader: &mut AuthenticatedSpoolReader<'_, S>,
    output: &mut [u8],
    identity_hasher: &mut Sha3_512,
    raw_hasher: &mut Sha3_512,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<()> {
    reader.read_exact(output, cancel)?;
    identity_hasher.update(&*output);
    raw_hasher.update(&*output);
    Ok(())
}

struct VerifiedQvplControl {
    header: PayloadHeader,
    raw_sha3_512: Zeroizing<[u8; 64]>,
}

fn parse_qvpl_prefix(
    prefix: &[u8; 24],
    total_length: u64,
    maximum_representation: u64,
) -> CarrierResult<(usize, u32, u64)> {
    let header_length = usize::try_from(u32::from_be_bytes(
        prefix[8..12].try_into().expect("exact prefix"),
    ))
    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let record_count = u32::from_be_bytes(prefix[12..16].try_into().expect("exact prefix"));
    let plaintext_length = u64::from_be_bytes(prefix[16..24].try_into().expect("exact prefix"));
    if header_length > 1_048_576
        || record_count > 16_384
        || plaintext_length > 16 * 1024 * 1024 * 1024_u64
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if plaintext_length == 0 || plaintext_length > maximum_representation {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if &prefix[..4] != b"QVPL"
        || u16::from_be_bytes(prefix[4..6].try_into().expect("exact prefix")) != 1
        || u16::from_be_bytes(prefix[6..8].try_into().expect("exact prefix")) != 0
        || record_count == 0
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let expected_count = if plaintext_length == 0 {
        1
    } else {
        plaintext_length.div_ceil(RECORD_MAXIMUM_BYTES as u64)
    };
    let declared_total = 24_u64
        .checked_add(
            u64::try_from(header_length)
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        )
        .and_then(|value| value.checked_add(plaintext_length))
        .and_then(|value| value.checked_add(u64::from(record_count).checked_mul(24)?))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if u64::from(record_count) != expected_count || declared_total != total_length {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    Ok((header_length, record_count, plaintext_length))
}

fn expected_payload_record_length(
    plaintext_length: u64,
    record_count: u32,
    record_index: u32,
) -> CarrierResult<usize> {
    if record_index >= record_count {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let length = if record_index + 1 < record_count {
        RECORD_MAXIMUM_BYTES as u64
    } else {
        plaintext_length
            .checked_sub(u64::from(record_count - 1) * RECORD_MAXIMUM_BYTES as u64)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
    };
    usize::try_from(length).map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))
}

fn verify_qvpl_spool_control<S: TransactionalStore>(
    maximum_representation: u64,
    spool: &mut EncryptedTransactionalSpool<S>,
    expected_payload_identity: &[u8; 64],
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<VerifiedQvplControl> {
    let total_length = spool.info().total_plaintext_length;
    let mut reader = spool.authenticated_reader(
        expected_payload_identity,
        SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
        cancel,
    )?;
    let mut hasher = payload_identity_hasher(total_length)?;
    let mut raw_hasher = Sha3_512::new();
    let mut prefix = Zeroizing::new([0_u8; 24]);
    read_hashed(
        &mut reader,
        prefix.as_mut(),
        &mut hasher,
        &mut raw_hasher,
        cancel,
    )?;
    let (header_length, record_count, plaintext_length) =
        parse_qvpl_prefix(&prefix, total_length, maximum_representation)?;
    let mut header_bytes = Zeroizing::new(vec![0_u8; header_length]);
    read_hashed(
        &mut reader,
        header_bytes.as_mut_slice(),
        &mut hasher,
        &mut raw_hasher,
        cancel,
    )?;
    let header =
        validate_payload_header(header_bytes.as_slice()).map_err(|error| map_qenc(error.code()))?;
    if header.chunk_count != record_count || header.plaintext_length != plaintext_length {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let mut scratch = Zeroizing::new(vec![0_u8; 65_536]);
    for record_index in 0..record_count {
        cancelled(cancel)?;
        let mut record_prefix = Zeroizing::new([0_u8; 8]);
        read_hashed(
            &mut reader,
            record_prefix.as_mut(),
            &mut hasher,
            &mut raw_hasher,
            cancel,
        )?;
        let encoded_index =
            u32::from_be_bytes(record_prefix[..4].try_into().expect("exact record prefix"));
        let ciphertext_length = usize::try_from(u32::from_be_bytes(
            record_prefix[4..].try_into().expect("exact record prefix"),
        ))
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let expected_length =
            expected_payload_record_length(plaintext_length, record_count, record_index)?;
        if encoded_index != record_index || ciphertext_length != expected_length {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let mut remaining = ciphertext_length;
        while remaining != 0 {
            let count = remaining.min(scratch.len());
            read_hashed(
                &mut reader,
                &mut scratch[..count],
                &mut hasher,
                &mut raw_hasher,
                cancel,
            )?;
            scratch[..count].zeroize();
            remaining -= count;
        }
        let mut tag = Zeroizing::new([0_u8; 16]);
        read_hashed(
            &mut reader,
            tag.as_mut(),
            &mut hasher,
            &mut raw_hasher,
            cancel,
        )?;
    }
    reader.finish(cancel)?;
    let mut identity: [u8; 64] = hasher.finalize().into();
    let matches = timing_safe_equal(&identity, expected_payload_identity);
    identity.zeroize();
    if !matches {
        return fail(CarrierErrorCode::FixityFailed);
    }
    Ok(VerifiedQvplControl {
        header,
        raw_sha3_512: Zeroizing::new(raw_hasher.finalize().into()),
    })
}

#[allow(clippy::too_many_arguments)]
fn authenticate_qvpl_records<S: TransactionalStore, C: FnMut() -> bool>(
    resources: super::RecoveryResourceLimits,
    qvpl_spool: &mut EncryptedTransactionalSpool<S>,
    expected_payload_identity: &[u8; 64],
    expected_raw_qvpl_sha3_512: &[u8; 64],
    authenticated_dek: &AuthenticatedDek,
    provider_work_count: &CheckedProviderCounter,
    mut record: impl FnMut(Zeroizing<Vec<u8>>, &mut C) -> CarrierResult<()>,
    cancel: &mut C,
) -> CarrierResult<(AuthenticatedPayloadInfo, PayloadHeader)> {
    let total_length = qvpl_spool.info().total_plaintext_length;
    let mut reader = qvpl_spool.authenticated_reader(
        expected_payload_identity,
        SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
        cancel,
    )?;
    let mut identity_hasher = payload_identity_hasher(total_length)?;
    let mut raw_hasher = Sha3_512::new();
    let mut prefix = Zeroizing::new([0_u8; 24]);
    read_hashed(
        &mut reader,
        prefix.as_mut(),
        &mut identity_hasher,
        &mut raw_hasher,
        cancel,
    )?;
    let (header_length, record_count, plaintext_length) =
        parse_qvpl_prefix(&prefix, total_length, resources.representation())?;
    let mut header_bytes = Zeroizing::new(vec![0_u8; header_length]);
    read_hashed(
        &mut reader,
        header_bytes.as_mut_slice(),
        &mut identity_hasher,
        &mut raw_hasher,
        cancel,
    )?;
    let header =
        validate_payload_header(header_bytes.as_slice()).map_err(|error| map_qenc(error.code()))?;
    if header.chunk_count != record_count || header.plaintext_length != plaintext_length {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let header_for_authenticator = header.clone();
    let authenticator = begin_payload_record_authentication(
        authenticated_dek,
        &header_for_authenticator,
        expected_payload_identity,
        || provider_work_count.observe(),
    )
    .map_err(|error| map_payload(error.code()))?;
    provider_work_count.value()?;
    let mut aggregate_plaintext = 0_u64;
    for record_index in 0..record_count {
        cancelled(cancel)?;
        let mut record_prefix = Zeroizing::new([0_u8; 8]);
        read_hashed(
            &mut reader,
            record_prefix.as_mut(),
            &mut identity_hasher,
            &mut raw_hasher,
            cancel,
        )?;
        let encoded_index =
            u32::from_be_bytes(record_prefix[..4].try_into().expect("exact record prefix"));
        let ciphertext_length = usize::try_from(u32::from_be_bytes(
            record_prefix[4..].try_into().expect("exact record prefix"),
        ))
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let expected_length =
            expected_payload_record_length(plaintext_length, record_count, record_index)?;
        if encoded_index != record_index || ciphertext_length != expected_length {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let mut plaintext = Zeroizing::new(vec![0_u8; ciphertext_length]);
        read_hashed(
            &mut reader,
            plaintext.as_mut_slice(),
            &mut identity_hasher,
            &mut raw_hasher,
            cancel,
        )?;
        let mut tag = Zeroizing::new([0_u8; 16]);
        read_hashed(
            &mut reader,
            tag.as_mut(),
            &mut identity_hasher,
            &mut raw_hasher,
            cancel,
        )?;
        authenticator
            .authenticate_record(
                record_index,
                &mut plaintext,
                &tag,
                || provider_work_count.observe(),
                &mut *cancel,
            )
            .map_err(|error| map_payload(error.code()))?;
        provider_work_count.value()?;
        aggregate_plaintext = aggregate_plaintext
            .checked_add(
                u64::try_from(plaintext.len())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            )
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        record(plaintext, cancel)?;
    }
    if aggregate_plaintext != plaintext_length {
        return fail(CarrierErrorCode::PayloadAuthenticationFailed);
    }
    reader.finish(cancel)?;
    let mut payload_identity: [u8; 64] = identity_hasher.finalize().into();
    let payload_matches = timing_safe_equal(&payload_identity, expected_payload_identity);
    payload_identity.zeroize();
    let mut raw_identity: [u8; 64] = raw_hasher.finalize().into();
    let raw_matches = timing_safe_equal(&raw_identity, expected_raw_qvpl_sha3_512);
    raw_identity.zeroize();
    if !payload_matches || !raw_matches {
        return fail(CarrierErrorCode::FixityFailed);
    }
    Ok((authenticator.info(), header))
}

struct SourceReconstructionInfo {
    basis_fragment_indices: Vec<u8>,
    charged_work_units: u64,
}

fn expected_qvfr_header(control: &super::qvic::StreamedQvfrMetadata) -> [u8; 36] {
    let mut header = [0_u8; 36];
    header[..4].copy_from_slice(b"QVFR");
    header[4..6].copy_from_slice(&1_u16.to_be_bytes());
    header[8..10].copy_from_slice(&1_u16.to_be_bytes());
    header[10] = control.fragment_index;
    header[11] = control.recovery_count;
    header[12] = control.fragment_count;
    header[13] = 8;
    header[16..20].copy_from_slice(&super::qvfr::SYMBOL_BYTES.to_be_bytes());
    header[20..28].copy_from_slice(&control.original_length.to_be_bytes());
    header[28..36].copy_from_slice(&control.block_count.to_be_bytes());
    header
}

fn local_record_length(total_length: u64, record_index: u32) -> CarrierResult<usize> {
    let offset = u64::from(record_index)
        .checked_mul(RECORD_MAXIMUM_BYTES as u64)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let remaining = total_length
        .checked_sub(offset)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
    usize::try_from(remaining.min(RECORD_MAXIMUM_BYTES as u64))
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))
}

fn reconstruction_window(
    basis_count: usize,
    has_extras: bool,
    input: usize,
    output: usize,
    large: bool,
) -> CarrierResult<usize> {
    if !(1..=16).contains(&basis_count)
        || input == 0
        || input > RECORD_MAXIMUM_BYTES
        || output > RECORD_MAXIMUM_BYTES
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let fixed = output + RECORD_MAXIMUM_BYTES + basis_count * super::qvfr::SYMBOL_BYTES as usize;
    let records = basis_count + usize::from(has_extras);
    let ceiling = TRACKED_LIVE_SECRET_MAXIMUM_BYTES as usize;
    if fixed + records * input <= ceiling {
        return Ok(input);
    }
    // A partial read holds the complete authenticated record while copying one range.
    if large {
        let mut range = RECORD_MAXIMUM_BYTES / 2;
        while range >= super::qvfr::SYMBOL_BYTES as usize {
            if fixed + input + records * range <= ceiling {
                return Ok(range.min(input));
            }
            range /= 2;
        }
    }
    fail(CarrierErrorCode::ResourceLimit)
}

#[cfg(test)]
#[test]
fn large_basis_windows_charge_one_full_record_and_every_live_range() {
    let record = RECORD_MAXIMUM_BYTES;
    for k in 2..16 {
        for extras in [false, true] {
            let bytes = reconstruction_window(k, extras, record, record, true).unwrap();
            let n = k + usize::from(extras);
            let charged = 2 * record
                + k * super::qvfr::SYMBOL_BYTES as usize
                + n * bytes
                + if bytes < record { record } else { 0 };
            assert!(charged as u64 <= TRACKED_LIVE_SECRET_MAXIMUM_BYTES);
            assert!(bytes >= record / 4);
        }
    }
    assert!(reconstruction_window(8, true, record, record, false).is_err());
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_source_qvpl_spool<S: TransactionalStore, C: SourceRecoveryCapsule<S>>(
    capsules: &mut [C],
    expected_payload_identity: &[u8; 64],
    maximum_reconstructed_bytes: u64,
    maximum_work_units: u64,
    large: bool,
    create_store: impl FnOnce() -> SpoolOperationResult<S>,
    random_bytes: impl FnOnce(&mut [u8]) -> SpoolOperationResult<()>,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<(EncryptedTransactionalSpool<S>, SourceReconstructionInfo)> {
    let first = capsules
        .first()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let first_fragment = first.control().fragment;
    let recovery_count = usize::from(first_fragment.recovery_count);
    if recovery_count == 0 || capsules.len() < recovery_count {
        return fail(CarrierErrorCode::InsufficientFragmentCoverage);
    }
    if first_fragment.original_length == 0
        || first_fragment.original_length > maximum_reconstructed_bytes
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let source_record_count = first.spool().info().record_count;
    let maximum_input_record_bytes = local_record_length(first_fragment.total_length, 0)?;
    let maximum_output_record_bytes = local_record_length(first_fragment.original_length, 0)?;
    let window = reconstruction_window(
        recovery_count,
        capsules.len() > recovery_count,
        maximum_input_record_bytes,
        maximum_output_record_bytes,
        large,
    )?;
    for capsule in capsules.iter() {
        let info = capsule.spool().info();
        if capsule.control().fragment.recovery_count != first_fragment.recovery_count
            || capsule.control().fragment.fragment_count != first_fragment.fragment_count
            || capsule.control().fragment.original_length != first_fragment.original_length
            || capsule.control().fragment.block_count != first_fragment.block_count
            || capsule.control().fragment.total_length != first_fragment.total_length
            || info.total_plaintext_length != first_fragment.total_length
            || info.record_count != source_record_count
        {
            return fail(CarrierErrorCode::ContextMismatch);
        }
    }
    let charged_work_units = first_fragment
        .block_count
        .checked_mul(u64::from(super::qvfr::SYMBOL_BYTES))
        .and_then(|value| value.checked_mul(u64::from(first_fragment.recovery_count)))
        .and_then(|value| value.checked_mul(capsules.len() as u64))
        .and_then(|value| value.checked_add(2 * u64::from(first_fragment.recovery_count).pow(3)))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if charged_work_units > maximum_work_units {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let generator = generator_matrix(recovery_count, usize::from(first_fragment.fragment_count))?;
    let selected: Vec<Vec<u8>> = (0..recovery_count)
        .map(|symbol| {
            capsules[..recovery_count]
                .iter()
                .map(|capsule| {
                    generator[symbol][usize::from(capsule.control().fragment.fragment_index)]
                })
                .collect()
        })
        .collect();
    let decoding = invert_matrix(&selected, 0x1d)?;
    let extra_coefficients: Vec<Vec<u8>> = capsules[recovery_count..]
        .iter()
        .map(|extra| {
            (0..recovery_count)
                .map(|basis_index| {
                    let mut coefficient = 0_u8;
                    for symbol in 0..recovery_count {
                        coefficient ^= gf_mul(
                            decoding[basis_index][symbol],
                            generator[symbol][usize::from(extra.control().fragment.fragment_index)],
                            0x1d,
                        );
                    }
                    coefficient
                })
                .collect()
        })
        .collect();
    let source_bindings: Vec<[u8; 64]> = capsules
        .iter()
        .map(|capsule| *capsule.source_binding())
        .collect();
    let expected_headers: Vec<[u8; 36]> = capsules
        .iter()
        .map(|capsule| expected_qvfr_header(&capsule.control().fragment))
        .collect();
    let mut stager = Some(begin_encrypted_transactional_spool(
        SpoolCreateRequest {
            maximum_total_plaintext_bytes: maximum_reconstructed_bytes,
            source_binding_sha3_512: expected_payload_identity,
            spool_purpose: SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            total_plaintext_length: first_fragment.original_length,
        },
        create_store,
        random_bytes,
        cancel,
    )?);
    let result = (|| {
        let mut readers = Vec::with_capacity(capsules.len());
        for (capsule, source_binding) in capsules.iter_mut().zip(&source_bindings) {
            let spool_purpose = capsule.spool_purpose();
            readers.push(capsule.spool_mut().authenticated_reader(
                source_binding,
                spool_purpose,
                cancel,
            )?);
        }
        let mut output_offset = 0_u64;
        let mut output_record_index = 0_u32;
        let mut output_record = Some(Zeroizing::new(vec![
            0_u8;
            local_record_length(
                first_fragment.original_length,
                output_record_index,
            )?
        ]));
        let mut output_record_offset = 0_usize;
        let mut block_output = Zeroizing::new(vec![
            0_u8;
            recovery_count
                .checked_mul(super::qvfr::SYMBOL_BYTES as usize)
                .ok_or_else(|| CarrierError::new(
                    CarrierErrorCode::ResourceLimit
                ))?
        ]);
        let mut tail_mismatch = 0_u8;
        let mut extra_mismatch = 0_u8;
        // Windows step through each local record; a short final record ends in a shorter window.
        for input_offset in (0..first_fragment.total_length).step_by(window) {
            cancelled(cancel)?;
            let source_record_index = u32::try_from(input_offset / RECORD_MAXIMUM_BYTES as u64)
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            let start = (input_offset % RECORD_MAXIMUM_BYTES as u64) as usize;
            let record_bytes =
                local_record_length(first_fragment.total_length, source_record_index)?;
            let input_length = window.min(record_bytes - start);
            let mut basis_records = Vec::with_capacity(recovery_count);
            for (position, reader) in readers[..recovery_count].iter_mut().enumerate() {
                let bytes =
                    reader.read_record_window(source_record_index, start, input_length, cancel)?;
                if bytes.len() != input_length {
                    return fail(CarrierErrorCode::StagingFailed);
                }
                if input_offset == 0
                    && !timing_safe_equal(
                        bytes
                            .get(..super::qvfr::HEADER_BYTES)
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
                        &expected_headers[position],
                    )
                {
                    return fail(CarrierErrorCode::StagingFailed);
                }
                basis_records.push(bytes);
            }
            let body_start = input_offset.max(super::qvfr::HEADER_BYTES as u64);
            let body_end = input_offset
                .checked_add(input_length as u64)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            let local_body_start = usize::try_from(
                body_start
                    .checked_sub(input_offset)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            let body_length = usize::try_from(
                body_end
                    .checked_sub(body_start)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            let body_offset_start = body_start
                .checked_sub(super::qvfr::HEADER_BYTES as u64)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            for index in 0..body_length {
                cancelled(cancel)?;
                let body_offset = body_offset_start
                    .checked_add(index as u64)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                let within_block =
                    usize::try_from(body_offset % u64::from(super::qvfr::SYMBOL_BYTES))
                        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                for symbol in 0..recovery_count {
                    let mut value = 0_u8;
                    for (basis_index, basis) in basis_records.iter().enumerate() {
                        value ^= gf_mul(
                            basis[local_body_start + index],
                            decoding[basis_index][symbol],
                            0x1d,
                        );
                    }
                    block_output[symbol * super::qvfr::SYMBOL_BYTES as usize + within_block] =
                        value;
                }
                if within_block + 1 == super::qvfr::SYMBOL_BYTES as usize {
                    let block_index = body_offset / u64::from(super::qvfr::SYMBOL_BYTES);
                    let block_start = block_index
                        .checked_mul(block_output.len() as u64)
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                    let remaining = first_fragment
                        .original_length
                        .checked_sub(block_start)
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?;
                    let valid_length = usize::try_from(remaining.min(block_output.len() as u64))
                        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                    for byte in &block_output[valid_length..] {
                        tail_mismatch |= *byte;
                    }
                    let mut copied = 0_usize;
                    while copied < valid_length {
                        let record = output_record
                            .as_mut()
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                        let count =
                            (valid_length - copied).min(
                                record.len().checked_sub(output_record_offset).ok_or_else(
                                    || CarrierError::new(CarrierErrorCode::StagingFailed),
                                )?,
                            );
                        record[output_record_offset..output_record_offset + count]
                            .copy_from_slice(&block_output[copied..copied + count]);
                        copied += count;
                        output_record_offset += count;
                        output_offset = output_offset
                            .checked_add(count as u64)
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                        if output_record_offset == record.len() {
                            stager
                                .as_mut()
                                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
                                .push(record.as_slice(), cancel)?;
                            record.zeroize();
                            output_record = None;
                            output_record_offset = 0;
                            if output_offset < first_fragment.original_length {
                                output_record_index =
                                    output_record_index.checked_add(1).ok_or_else(|| {
                                        CarrierError::new(CarrierErrorCode::ResourceLimit)
                                    })?;
                                output_record = Some(Zeroizing::new(vec![
                                    0_u8;
                                    local_record_length(
                                        first_fragment.original_length,
                                        output_record_index,
                                    )?
                                ]));
                            }
                        }
                    }
                    block_output.as_mut_slice().zeroize();
                }
            }
            for (extra_offset, coefficients) in extra_coefficients.iter().enumerate() {
                let reader_index = recovery_count + extra_offset;
                let extra_record = readers[reader_index].read_record_window(
                    source_record_index,
                    start,
                    input_length,
                    cancel,
                )?;
                if extra_record.len() != input_length {
                    return fail(CarrierErrorCode::StagingFailed);
                }
                if input_offset == 0
                    && !timing_safe_equal(
                        extra_record
                            .get(..super::qvfr::HEADER_BYTES)
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
                        &expected_headers[reader_index],
                    )
                {
                    return fail(CarrierErrorCode::StagingFailed);
                }
                for index in 0..body_length {
                    cancelled(cancel)?;
                    let mut expected = 0_u8;
                    for (basis_index, basis) in basis_records.iter().enumerate() {
                        expected ^= gf_mul(
                            basis[local_body_start + index],
                            coefficients[basis_index],
                            0x1d,
                        );
                    }
                    extra_mismatch |= expected ^ extra_record[local_body_start + index];
                }
            }
        }
        if output_offset != first_fragment.original_length
            || output_record.is_some()
            || output_record_offset != 0
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        for reader in readers {
            reader.finish(cancel)?;
        }
        if tail_mismatch != 0 || extra_mismatch != 0 {
            return fail(CarrierErrorCode::FixityFailed);
        }
        let spool = stager
            .take()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
            .finish(cancel)?;
        Ok((
            spool,
            SourceReconstructionInfo {
                basis_fragment_indices: capsules[..recovery_count]
                    .iter()
                    .map(|capsule| capsule.control().fragment.fragment_index)
                    .collect(),
                charged_work_units,
            },
        ))
    })();
    if result.is_err()
        && stager
            .as_mut()
            .is_some_and(|stager| stager.rollback().is_err())
    {
        return fail(CarrierErrorCode::StagingFailed);
    }
    result
}

fn accumulate_qvcs_counters(
    total: &mut QvcsOpenCounters,
    current: QvcsOpenCounters,
) -> CarrierResult<()> {
    macro_rules! add {
        ($field:ident) => {
            total.$field = total
                .$field
                .checked_add(current.$field)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        };
    }
    add!(carrier_decapsulation_calls);
    add!(gcm_decrypt_calls);
    add!(kmac256_calls);
    add!(pairwise_decapsulation_calls);
    add!(pairwise_encapsulation_calls);
    add!(preflight_calls);
    add!(seed_expand_calls);
    Ok(())
}

fn coarsen_sealed_result<T>(result: CarrierResult<T>, sealed_origin: bool) -> CarrierResult<T> {
    result.map_err(|error| {
        if !sealed_origin
            || matches!(
                error.code(),
                CarrierErrorCode::Cancelled
                    | CarrierErrorCode::PolicyIneligible
                    | CarrierErrorCode::ResourceLimit
                    | CarrierErrorCode::Unanchored
            )
        {
            error
        } else {
            CarrierError::new(CarrierErrorCode::LockedOrCorrupt)
        }
    })
}

fn add_spool_counters(total: &mut SpoolCounters, current: SpoolCounters) -> CarrierResult<()> {
    total.decrypt_calls = total
        .decrypt_calls
        .checked_add(current.decrypt_calls)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    total.encrypt_calls = total
        .encrypt_calls
        .checked_add(current.encrypt_calls)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    total.maximum_plaintext_record_bytes = total
        .maximum_plaintext_record_bytes
        .max(current.maximum_plaintext_record_bytes);
    Ok(())
}

trait SourceRecoveryCapsule<S: TransactionalStore>: Sized {
    fn carrier(&self) -> super::QvicCarrier;
    fn control(&self) -> &super::qvic::AdmittedQvicControl;
    fn equivalent(&self, other: &Self) -> bool;
    fn rollback_spool(&mut self) -> CarrierResult<()>;
    fn source_binding(&self) -> &[u8; 64];
    fn spool(&self) -> &EncryptedTransactionalSpool<S>;
    fn spool_mut(&mut self) -> &mut EncryptedTransactionalSpool<S>;
    fn spool_purpose(&self) -> SpoolPurpose;
}

impl<S: TransactionalStore> SourceRecoveryCapsule<S> for SourceBackedQvcsCapsule<S> {
    fn carrier(&self) -> super::QvicCarrier {
        super::QvicCarrier::Sealed(self.binding)
    }

    fn control(&self) -> &super::qvic::AdmittedQvicControl {
        &self.control
    }

    fn equivalent(&self, other: &Self) -> bool {
        self.binding == other.binding && self.control.byte_equivalent(&other.control)
    }

    fn rollback_spool(&mut self) -> CarrierResult<()> {
        self.spool.rollback()
    }

    fn source_binding(&self) -> &[u8; 64] {
        &self.source_binding_sha3_512
    }

    fn spool(&self) -> &EncryptedTransactionalSpool<S> {
        &self.spool
    }

    fn spool_mut(&mut self) -> &mut EncryptedTransactionalSpool<S> {
        &mut self.spool
    }

    fn spool_purpose(&self) -> SpoolPurpose {
        SpoolPurpose::AuthenticatedQvfrFromQvcsPass2
    }
}

impl<S: TransactionalStore> SourceRecoveryCapsule<S> for SourceBackedQvctCapsule<S> {
    fn carrier(&self) -> super::QvicCarrier {
        super::QvicCarrier::Transparent
    }

    fn control(&self) -> &super::qvic::AdmittedQvicControl {
        &self.control
    }

    fn equivalent(&self, other: &Self) -> bool {
        timing_safe_equal(self.source_binding(), other.source_binding())
            && self.control.byte_equivalent(&other.control)
    }

    fn rollback_spool(&mut self) -> CarrierResult<()> {
        self.spool.rollback()
    }

    fn source_binding(&self) -> &[u8; 64] {
        &self.source_binding_sha3_512
    }

    fn spool(&self) -> &EncryptedTransactionalSpool<S> {
        &self.spool
    }

    fn spool_mut(&mut self) -> &mut EncryptedTransactionalSpool<S> {
        &mut self.spool
    }

    fn spool_purpose(&self) -> SpoolPurpose {
        SpoolPurpose::AuthenticatedQvfrFromQvctSource
    }
}

fn rollback_source_capsules<S: TransactionalStore, C: SourceRecoveryCapsule<S>>(
    capsules: &mut [C],
) -> CarrierResult<()> {
    let mut failed = false;
    for capsule in capsules {
        failed |= capsule.rollback_spool().is_err();
    }
    if failed {
        fail(CarrierErrorCode::StagingFailed)
    } else {
        Ok(())
    }
}

fn streamed_context<S: TransactionalStore, C: SourceRecoveryCapsule<S>>(
    capsule: &C,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<RecoveryContext> {
    let total_length = capsule.control().fragment.total_length;
    capsule.control().with_reverified(
        capsule.carrier(),
        |verified| {
            let mut value = context(verified)?;
            value.qvfr_total_length = total_length;
            Ok(value)
        },
        cancel,
    )
}

fn normalize_source_capsules<S: TransactionalStore, C: SourceRecoveryCapsule<S>>(
    capsules: &mut Vec<C>,
    require_distinct: bool,
) -> CarrierResult<()> {
    capsules.sort_by_key(|capsule| capsule.control().fragment.fragment_index);
    let mut index = 1_usize;
    while index < capsules.len() {
        if capsules[index - 1].control().fragment.fragment_index
            != capsules[index].control().fragment.fragment_index
        {
            index += 1;
            continue;
        }
        if require_distinct {
            return fail(CarrierErrorCode::PolicyIneligible);
        }
        if !capsules[index - 1].equivalent(&capsules[index]) {
            return fail(CarrierErrorCode::ContextMismatch);
        }
        let mut duplicate = capsules.remove(index);
        duplicate.rollback_spool()?;
    }
    Ok(())
}

fn threshold_slot_id<'a>(
    verified: &'a VerifiedQvicResult<'_>,
    recovery_route_ref: &Value,
) -> CarrierResult<&'a str> {
    let envelope_ref = root(verified, "envelope")?;
    let envelope = verified_record(verified, envelope_ref)?;
    let matching: Vec<_> = envelope["manifest"]["slots"]
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))?
        .iter()
        .filter(|slot| {
            slot["slotKind"] == "threshold-recovery"
                && slot["recoveryRouteRef"] == *recovery_route_ref
        })
        .collect();
    if matching.len() != 1 {
        return fail(CarrierErrorCode::ContextMismatch);
    }
    matching[0]["slotId"]
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ContextMismatch))
}

#[allow(clippy::too_many_arguments)]
fn recover_opened_source_capsules_to_transactional_publication<
    S: TransactionalStore,
    P: QvrpStagedPublication,
    C: SourceRecoveryCapsule<S>,
>(
    mut capsules: Vec<C>,
    observed_disclosure_profile_id: &str,
    recovery_intent: &RecoveryIntent,
    resources: super::RecoveryResourceLimits,
    limits: Stage11Limits,
    authorize_recovery_secret_work: impl FnOnce() -> bool,
    authorize_plaintext_release: impl FnOnce(&PayloadHeader) -> bool,
    create_store: &mut impl FnMut(SpoolPurpose, usize) -> SpoolOperationResult<S>,
    random_bytes: &mut impl FnMut(SpoolPurpose, usize, &mut [u8]) -> SpoolOperationResult<()>,
    publication: &mut P,
    authorize_publication: impl FnOnce(QvrpPublicationAuthorization) -> bool,
    counters: &mut RecoveryPublicationCounters,
    cancel: &RefCell<impl FnMut() -> bool>,
) -> CarrierResult<RecoveryPublicationResult> {
    let provider_work_count = CheckedProviderCounter::default();
    let mut qvpl_spool: Option<EncryptedTransactionalSpool<S>> = None;
    let mut publication_authorization = Some(authorize_publication);
    let mut representation_store = None;
    let result = (|| {
        let mut stage10_contexts = Vec::with_capacity(capsules.len());
        for capsule in &capsules {
            stage10_contexts.push(streamed_context(capsule, &mut || (cancel.borrow_mut())())?);
        }
        admit_stage10(
            &stage10_contexts,
            observed_disclosure_profile_id,
            recovery_intent,
            &mut counters.stage10,
            &mut || (cancel.borrow_mut())(),
        )?;
        drop(stage10_contexts);

        normalize_source_capsules(&mut capsules, recovery_intent.requires_distinct_inputs())?;
        let expected_context = streamed_context(
            capsules
                .first()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
            &mut || (cancel.borrow_mut())(),
        )?;
        for capsule in &capsules[1..] {
            cancelled(&mut || (cancel.borrow_mut())())?;
            if streamed_context(capsule, &mut || (cancel.borrow_mut())())? != expected_context {
                return fail(CarrierErrorCode::ContextMismatch);
            }
        }
        if expected_context.fragment_count != capsules[0].control().fragment.fragment_count
            || expected_context.share_count < expected_context.share_threshold
        {
            return fail(CarrierErrorCode::ContextMismatch);
        }
        if capsules.len() < usize::from(expected_context.fragment_recovery_count) {
            return fail(CarrierErrorCode::InsufficientFragmentCoverage);
        }
        if capsules.len() < usize::from(expected_context.share_threshold) {
            return fail(CarrierErrorCode::InsufficientShareCoverage);
        }
        if !authorize_recovery_secret_work() {
            return fail(CarrierErrorCode::PolicyIneligible);
        }
        let expected_payload_identity =
            fixed_hex::<64>(&expected_context.payload_ref["digestValue"])?;
        let (spool, reconstruction) = reconstruct_source_qvpl_spool(
            &mut capsules,
            &expected_payload_identity,
            resources.reconstructed(),
            limits
                .maximum_rs_work_units
                .min(resources.large.map_or(u64::MAX, |a| a.maximum_work_units())),
            resources.large.is_some(),
            || {
                create_store(
                    SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
                    0,
                )
            },
            |bytes| {
                random_bytes(
                    SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
                    0,
                    bytes,
                )
            },
            &mut || (cancel.borrow_mut())(),
        )?;
        qvpl_spool = Some(spool);
        counters.stage11.rs_charged_work_units = reconstruction.charged_work_units;
        for capsule in &capsules {
            add_spool_counters(&mut counters.source_qvfr_spool, capsule.spool().counters())?;
        }
        if let Err(error) = rollback_source_capsules(&mut capsules) {
            if qvpl_spool
                .as_mut()
                .is_some_and(|spool| spool.rollback().is_err())
            {
                qvpl_spool = None;
                return fail(CarrierErrorCode::StagingFailed);
            }
            qvpl_spool = None;
            return Err(error);
        }
        let mut qvpl_control = verify_qvpl_spool_control(
            resources.representation(),
            qvpl_spool
                .as_mut()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
            &expected_payload_identity,
            &mut || (cancel.borrow_mut())(),
        )?;
        if !timing_safe_equal(
            &qvpl_control.header.archive_id,
            &expected_context.archive_id,
        ) || qvpl_control.header.value["representationRootRef"]
            != expected_context.representation_manifest_ref
        {
            return fail(CarrierErrorCode::FixityFailed);
        }
        let raw_qvpl_sha3_512 = *qvpl_control.raw_sha3_512;
        qvpl_control.header.canonical_bytes.zeroize();
        drop(qvpl_control);

        let shares: Vec<_> = capsules
            .iter()
            .map(|capsule| super::read_qvsh(capsule.control().share_bytes.as_slice()))
            .collect::<CarrierResult<Vec<_>>>()?;
        let (secret, basis_share_coordinates) =
            reconstruct_secret(&shares, expected_context.share_threshold, &mut || {
                (cancel.borrow_mut())()
            })?;
        let first_carrier = capsules[0].carrier();
        let authenticated_dek = capsules[0].control().with_reverified(
            first_carrier,
            |verified| {
                let envelope_ref = root(verified, "envelope")?;
                let envelope_bytes = raw_record(verified, envelope_ref)?;
                let slot_id = threshold_slot_id(verified, &expected_context.recovery_route_ref)?;
                let envelope_digest = fixed_hex::<64>(&envelope_ref["digestValue"])?;
                recover_authenticated_dek_observed(
                    envelope_bytes,
                    ExpectedQencIdentities {
                        envelope: envelope_digest,
                        payload: expected_payload_identity,
                    },
                    &[SlotCandidate {
                        slot_id,
                        slot_secret: &secret,
                    }],
                    || true,
                    || provider_work_count.observe(),
                    || (cancel.borrow_mut())(),
                )
                .map_err(|error| map_slot(error.code()))
            },
            || (cancel.borrow_mut())(),
        )?;
        provider_work_count.value()?;
        let spool = qvpl_spool
            .as_mut()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        let mut records = Vec::new();
        let (authenticated, header) = authenticate_qvpl_records(
            resources,
            spool,
            &expected_payload_identity,
            &raw_qvpl_sha3_512,
            &authenticated_dek,
            &provider_work_count,
            |record, _| {
                if resources.large.is_none() {
                    records.push(record);
                }
                Ok(())
            },
            &mut || (cancel.borrow_mut())(),
        )?;
        // Every payload tag, EOF and identity has been authenticated. Large recovery
        // replays the encrypted QVPL, so no representation-sized plaintext buffer is needed.
        let mut validator = QvrpStreamValidator::new(header.plaintext_length)?;
        let memory = if resources.large.is_some() {
            let purpose = SpoolPurpose::ValidatedQvrpBeforeStage12Release;
            let mut stager = begin_encrypted_transactional_spool(
                SpoolCreateRequest {
                    maximum_total_plaintext_bytes: resources.representation(),
                    source_binding_sha3_512: &expected_payload_identity,
                    spool_purpose: purpose,
                    total_plaintext_length: header.plaintext_length,
                },
                || create_store(purpose, 0),
                |out| random_bytes(purpose, 0, out),
                &mut || (cancel.borrow_mut())(),
            )?;
            let replay = authenticate_qvpl_records(
                resources,
                spool,
                &expected_payload_identity,
                &raw_qvpl_sha3_512,
                &authenticated_dek,
                &provider_work_count,
                |record, cancelled| {
                    validator.push(&record, cancelled)?;
                    stager.push(&record, cancelled)
                },
                &mut || (cancel.borrow_mut())(),
            );
            if let Err(error) = replay {
                stager.rollback()?;
                return Err(error);
            }
            representation_store = Some(stager.finish(&mut || (cancel.borrow_mut())())?);
            None
        } else {
            for record in &records {
                validator.push(record, &mut || (cancel.borrow_mut())())?;
            }
            Some(BoundedQvrpMemory::new(records, header.plaintext_length)?)
        };
        // Publication needs no DEK or recovery secret from either pass.
        drop(authenticated_dek);
        drop(secret);
        let validation = Zeroizing::new(validator.finish()?);
        if resources.large.is_none() {
            super::qvrp::enforce_advertised_recovery_aggregate(validation.aggregate_entry_bytes)?;
        } else if validation.aggregate_entry_bytes > resources.entries()
            || validation.entry_count != 1
        {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        cancelled(&mut || (cancel.borrow_mut())())?;
        if !timing_safe_equal(&authenticated.payload_identity, &expected_payload_identity)
            || validation.manifest_digest
                != fixed_hex::<64>(&expected_context.representation_manifest_ref["digestValue"])?
        {
            return fail(CarrierErrorCode::FixityFailed);
        }
        counters.reconstructed_qvpl_spool = qvpl_spool
            .as_ref()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
            .counters();
        if qvpl_spool
            .as_mut()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
            .rollback()
            .is_err()
        {
            qvpl_spool = None;
            return fail(CarrierErrorCode::StagingFailed);
        }
        qvpl_spool = None;
        cancelled(&mut || (cancel.borrow_mut())())?;
        if !authorize_plaintext_release(&header) {
            return fail(CarrierErrorCode::PolicyIneligible);
        }
        cancelled(&mut || (cancel.borrow_mut())())?;
        // Prepare all origin metadata before publication, so no fallible
        // reference decoding can change a committed outcome into a failure.
        let anchored_cohort_digest = Zeroizing::new(fixed_hex::<64>(
            &expected_context.cohort_ref["digestValue"],
        )?);
        let anchored_state_digest =
            Zeroizing::new(fixed_hex::<64>(&expected_context.state_ref["digestValue"])?);
        let authorize = publication_authorization
            .take()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        let publication_info = match (memory, &mut representation_store) {
            (Some(memory), None) => memory.publish(
                &validation.manifest_bytes,
                &validation.manifest_digest,
                publication,
                authorize,
                &mut || (cancel.borrow_mut())(),
            )?,
            (None, Some(store)) => store.publish_validated_qvrp(
                &expected_payload_identity,
                &validation.manifest_bytes,
                &validation.manifest_digest,
                publication,
                authorize,
                &mut || (cancel.borrow_mut())(),
            )?,
            _ => return fail(CarrierErrorCode::StagingFailed),
        };
        counters.stage11.provider_work_count = provider_work_count.value()?;
        counters.stage11.plaintext_callback_count = 0;
        let _ = reconstruction.basis_fragment_indices;
        let _ = basis_share_coordinates;
        Ok(RecoveryPublicationResult {
            publication: publication_info,
            anchored_cohort_digest,
            anchored_state_digest,
        })
    })();
    counters.stage11.provider_work_count = provider_work_count.reported_value();
    if result.is_err() {
        let mut cleanup_failed = rollback_source_capsules(&mut capsules).is_err();
        if let Some(store) = representation_store.as_mut() {
            cleanup_failed |= store.rollback().is_err();
        }
        if let Some(spool) = qvpl_spool.as_mut() {
            cleanup_failed |= spool.rollback().is_err();
        }
        if cleanup_failed {
            return fail(CarrierErrorCode::StagingFailed);
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
pub fn recover_qvct_sources_to_transactional_publication<
    S: TransactionalStore,
    P: QvrpStagedPublication,
>(
    sources: &mut [&mut dyn ImmutableByteSource],
    resources: impl Into<super::RecoveryResourceLimits>,
    recovery_intent: &RecoveryIntent,
    limits: Stage11Limits,
    authorize_recovery_secret_work: impl FnOnce() -> bool,
    authorize_plaintext_release: impl FnOnce(&PayloadHeader) -> bool,
    mut create_store: impl FnMut(SpoolPurpose, usize) -> SpoolOperationResult<S>,
    mut random_bytes: impl FnMut(SpoolPurpose, usize, &mut [u8]) -> SpoolOperationResult<()>,
    publication: &mut P,
    authorize_publication: impl FnOnce(QvrpPublicationAuthorization) -> bool,
    counters: &mut RecoveryPublicationCounters,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<RecoveryPublicationResult> {
    *counters = RecoveryPublicationCounters::default();
    let resources = resources.into();
    resources.check_batch(sources)?;
    if resources.large.is_some() && recovery_intent.requires_multi_entry() {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    let maximum_authenticated_qvfr_bytes = resources.fragment;
    if sources.is_empty() {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if sources.len() > 255 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if maximum_authenticated_qvfr_bytes == 0
        || maximum_authenticated_qvfr_bytes > super::qvfr::WIRE_MAXIMUM_BYTES
        || maximum_authenticated_qvfr_bytes > usize::MAX as u64
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let cancel = RefCell::new(cancel);
    for source in sources.iter_mut() {
        cancelled(&mut || (cancel.borrow_mut())())?;
        if source.total_byte_length() > resources.carrier() {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        super::qvct::read_qvct_source(*source, &mut || (cancel.borrow_mut())())?;
    }
    let preflight = run_recovery_preflight(
        RecoveryPreflightProfile::Qvct,
        |length| -> SpoolOperationResult<Vec<u8>> {
            let mut bytes = vec![0_u8; length];
            random_bytes(
                SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
                usize::MAX,
                &mut bytes,
            )?;
            Ok(bytes)
        },
        || (cancel.borrow_mut())(),
    )?;
    counters.provider_preflight = preflight.counters;
    let _ = preflight.trace.len();
    drop(preflight);

    let mut capsules = Vec::with_capacity(sources.len());
    let open_result = (|| {
        for (index, source) in sources.iter_mut().enumerate() {
            capsules.push(open_qvct_source_to_authenticated_qvfr_spool(
                *source,
                resources,
                || create_store(SpoolPurpose::AuthenticatedQvfrFromQvctSource, index),
                |bytes| random_bytes(SpoolPurpose::AuthenticatedQvfrFromQvctSource, index, bytes),
                || (cancel.borrow_mut())(),
            )?);
        }
        Ok(())
    })();
    if open_result.is_err() && rollback_source_capsules(&mut capsules).is_err() {
        return fail(CarrierErrorCode::StagingFailed);
    }
    open_result?;
    recover_opened_source_capsules_to_transactional_publication(
        capsules,
        TRANSPARENT_DISCLOSURE_PROFILE_ID,
        recovery_intent,
        resources,
        limits,
        authorize_recovery_secret_work,
        authorize_plaintext_release,
        &mut create_store,
        &mut random_bytes,
        publication,
        authorize_publication,
        counters,
        &cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn recover_qvcs_sources_to_transactional_publication<
    S: TransactionalStore,
    P: QvrpStagedPublication,
>(
    sources: &mut [&mut dyn ImmutableByteSource],
    qvcs_candidates: &[QvcsCandidate<'_>],
    resources: impl Into<super::RecoveryResourceLimits>,
    recovery_intent: &RecoveryIntent,
    limits: Stage11Limits,
    mut authorize_carrier_secret_work: impl FnMut(usize) -> bool,
    authorize_recovery_secret_work: impl FnOnce() -> bool,
    authorize_plaintext_release: impl FnOnce(&PayloadHeader) -> bool,
    mut create_store: impl FnMut(SpoolPurpose, usize) -> SpoolOperationResult<S>,
    mut random_bytes: impl FnMut(SpoolPurpose, usize, &mut [u8]) -> SpoolOperationResult<()>,
    publication: &mut P,
    authorize_publication: impl FnOnce(QvrpPublicationAuthorization) -> bool,
    counters: &mut RecoveryPublicationCounters,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<RecoveryPublicationResult> {
    *counters = RecoveryPublicationCounters::default();
    let resources = resources.into();
    resources.check_batch(sources)?;
    if resources.large.is_some() && recovery_intent.requires_multi_entry() {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    if resources.large.is_some() && qvcs_candidates.len() > 16 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let maximum_authenticated_qvfr_bytes = resources.fragment;
    if recovery_intent.requires_transparent_carriers() {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    if sources.is_empty() {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if sources.len() > 255 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let cancel = RefCell::new(cancel);
    let mut capsules: Vec<SourceBackedQvcsCapsule<S>> = Vec::with_capacity(sources.len());
    let preparation_result = (|| -> CarrierResult<()> {
        let mut structures = Vec::with_capacity(sources.len());
        for source in sources.iter_mut() {
            cancelled(&mut || (cancel.borrow_mut())())?;
            if source.total_byte_length() > resources.carrier() {
                return fail(CarrierErrorCode::ResourceLimit);
            }
            structures.push(read_qvcs_source_structure_internal(*source, &mut || {
                (cancel.borrow_mut())()
            })?);
        }
        for (index, structure) in structures.iter().enumerate() {
            cancelled(&mut || (cancel.borrow_mut())())?;
            let _ = structure.result()?;
            if !authorize_carrier_secret_work(index) {
                return fail(CarrierErrorCode::PolicyIneligible);
            }
        }
        if maximum_authenticated_qvfr_bytes == 0
            || maximum_authenticated_qvfr_bytes > super::qvfr::WIRE_MAXIMUM_BYTES
            || maximum_authenticated_qvfr_bytes > usize::MAX as u64
        {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        let preflight = run_recovery_preflight(
            RecoveryPreflightProfile::Qvcs,
            |length| -> SpoolOperationResult<Vec<u8>> {
                let mut bytes = vec![0_u8; length];
                random_bytes(
                    SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
                    usize::MAX,
                    &mut bytes,
                )?;
                Ok(bytes)
            },
            || (cancel.borrow_mut())(),
        )?;
        let dummy = preflight
            .dummy_continuation
            .as_ref()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
        let mut normalization_counters = QvcsOpenCounters::default();
        let normalized = normalize_qvcs_candidates_after_preflight(
            qvcs_candidates,
            dummy.public_key(),
            dummy.private_key(),
            dummy.ciphertext(),
            dummy.shared_secret(),
            &mut normalization_counters,
        );
        counters.provider_preflight = preflight.counters;
        let _ = preflight.trace.len();
        accumulate_qvcs_counters(&mut counters.qvcs_open, normalization_counters)?;
        drop(preflight);
        let normalized = normalized?;

        let mut prepared = Vec::with_capacity(structures.len());
        for structure in &structures {
            let mut current = QvcsOpenCounters::default();
            let prepared_result = prepare_authorized_qvcs_source_open(
                structure,
                &normalized,
                &mut current,
                &mut || (cancel.borrow_mut())(),
            );
            accumulate_qvcs_counters(&mut counters.qvcs_open, current)?;
            prepared.push(prepared_result?);
        }
        for (index, ((source, structure), prepared)) in sources
            .iter_mut()
            .zip(&structures)
            .zip(prepared)
            .enumerate()
        {
            let mut current = QvcsOpenCounters::default();
            let capsule = complete_authorized_qvcs_source_open(
                *source,
                structure,
                prepared,
                maximum_authenticated_qvfr_bytes,
                || create_store(SpoolPurpose::AuthenticatedQvfrFromQvcsPass2, index),
                |bytes| random_bytes(SpoolPurpose::AuthenticatedQvfrFromQvcsPass2, index, bytes),
                &mut current,
                &mut || (cancel.borrow_mut())(),
            );
            accumulate_qvcs_counters(&mut counters.qvcs_open, current)?;
            capsules.push(capsule?);
        }
        Ok(())
    })();

    if let Err(error) = preparation_result {
        let result: CarrierResult<RecoveryPublicationResult> =
            if rollback_source_capsules(&mut capsules).is_err() {
                fail(CarrierErrorCode::StagingFailed)
            } else {
                Err(error)
            };
        return coarsen_sealed_result(result, true);
    }

    let result = recover_opened_source_capsules_to_transactional_publication(
        capsules,
        SEALED_DISCLOSURE_PROFILE_ID,
        recovery_intent,
        resources,
        limits,
        authorize_recovery_secret_work,
        authorize_plaintext_release,
        &mut create_store,
        &mut random_bytes,
        publication,
        authorize_publication,
        counters,
        &cancel,
    );
    coarsen_sealed_result(result, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_representation_cap_is_checked_in_pre_secret_qvpl_preflight() {
        for length in [8_388_608_u64, 8_388_609] {
            let mut prefix = [0_u8; 24];
            prefix[..4].copy_from_slice(b"QVPL");
            prefix[4..6].copy_from_slice(&1_u16.to_be_bytes());
            prefix[8..12].copy_from_slice(&1_u32.to_be_bytes());
            let count = length.div_ceil(RECORD_MAXIMUM_BYTES as u64) as u32;
            prefix[12..16].copy_from_slice(&count.to_be_bytes());
            prefix[16..24].copy_from_slice(&length.to_be_bytes());
            let total = 25 + length + u64::from(count) * 24;
            let result = parse_qvpl_prefix(
                &prefix,
                total,
                super::super::qvrp::ADVERTISED_TOTAL_MAXIMUM_BYTES,
            );
            if length == 8_388_608 {
                assert_eq!(result.unwrap(), (1, 8, length));
            } else {
                assert_eq!(result.unwrap_err().code(), CarrierErrorCode::ResourceLimit);
            }
        }
    }

    use crate::carrier::{QvfrResult, STATUS};

    #[test]
    fn reconstructs_three_of_five_rs_and_shamir_without_subset_search() {
        let original: Vec<u8> = (0..8_193).map(|index| index as u8).collect();
        let generator = generator_matrix(3, 5).unwrap();
        let mut bodies = vec![vec![0_u8; 4_096]; 5];
        for (fragment_index, body) in bodies.iter_mut().enumerate() {
            for (offset, encoded) in body.iter_mut().enumerate() {
                for (symbol, generator_row) in generator.iter().enumerate().take(3) {
                    let source = original.get(symbol * 4_096 + offset).copied().unwrap_or(0);
                    *encoded ^= gf_mul(source, generator_row[fragment_index], 0x1d);
                }
            }
        }
        let order = [0_usize, 2, 4, 1, 3];
        let fragments: Vec<_> = order
            .iter()
            .map(|index| QvfrResult {
                block_count: 1,
                body: bodies[*index].as_slice(),
                conforming_bytes_enabled: false,
                fragment_count: 5,
                fragment_digest: [0_u8; 64],
                fragment_index: *index as u8,
                operationally_enabled: false,
                original_length: original.len() as u64,
                production_eligible: false,
                recovery_count: 3,
                release_eligible: false,
                status: STATUS,
            })
            .collect();
        let (reconstructed, _, basis) =
            reconstruct_qvpl(&fragments, u64::MAX, &mut || false).unwrap();
        assert_eq!(reconstructed.as_slice(), original);
        assert_eq!(basis, [0, 2, 4]);

        let secret = [0x5a_u8; 32];
        let coefficients = [[0x31_u8; 32], [0xc7_u8; 32]];
        let mut evaluations = [[0_u8; 32]; 5];
        for (index, values) in evaluations.iter_mut().enumerate() {
            let x = (index + 1) as u8;
            let x_squared = gf_mul(x, x, 0x1b);
            for byte in 0..32 {
                values[byte] = secret[byte]
                    ^ gf_mul(coefficients[0][byte], x, 0x1b)
                    ^ gf_mul(coefficients[1][byte], x_squared, 0x1b);
            }
        }
        let shares: Vec<_> = order
            .iter()
            .map(|index| QvshResult {
                conforming_bytes_enabled: false,
                coordinate: (*index + 1) as u8,
                evaluations: evaluations[*index].as_slice(),
                operationally_enabled: false,
                production_eligible: false,
                release_eligible: false,
                share_digest: [0_u8; 64],
                status: STATUS,
            })
            .collect();
        let (reconstructed_secret, basis) = reconstruct_secret(&shares, 3, &mut || false).unwrap();
        assert_eq!(*reconstructed_secret, secret);
        assert_eq!(basis, [1, 3, 5]);
    }
}
