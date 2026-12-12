use crate::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, ARCHIVE_STATE_ID,
};

use super::common::{
    decode_archive_object, disabled_result, fail, member, require_exact_string, require_exact_u64,
    require_hex_member, string_member, typed_reference, ArchiveObjectError, ArchiveObjectErrorCode,
    ArchiveObjectLimits, ArchiveObjectResult, ParsedArchiveObject,
};

pub const SCHEMA: &str = "quantum-vault-archive-state/v3";
pub const VERSION: u64 = 3;
pub const PROFILE_ID: &str = "QV-ARCHIVE-STATE-v1";
pub const DEEP_ARCHIVE_PROFILE_ID: &str = "QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1";
pub const PERSONAL_THRESHOLD_PROFILE_ID: &str = "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1";
pub const MULTI_ENTRY_PROFILE_ID: &str = "QV-PERSONAL-MULTI-ENTRY-v1";
/// The auditable variant: every capsule lists the leaf hashes of the whole cohort.
pub const INVENTORY_PROFILE_ID: &str = "QV-PERSONAL-TRANSPARENT-INVENTORY-v1";
pub const INVENTORY_DESCRIPTOR_PROFILE_ID: &str = "QV-INNER-CAPSULE-INVENTORY-v1";
/// Personal creation and resharing admit t of n capsules with 2 <= t < n <= 16; the wire admits wider cohorts.
pub const PERSONAL_MAXIMUM_CAPSULES: u64 = 16;
pub const TRANSPARENT_DISCLOSURE_PROFILE_ID: &str = "QV-DISCLOSURE-TRANSPARENT-AUDIT-v1";
pub const SEALED_DISCLOSURE_PROFILE_ID: &str = "QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1";
pub const CANONICALIZATION_PROFILE_ID: &str = "QV-JSON-RFC8785-v1";
pub const CRYPTO_SUITE_ID: &str = crate::suite_registry::ARCHIVE.id;
pub const DISCLOSURE_POLICY_ID: &str = "QV-DISCLOSURE-FLOOR-SUCCESSOR-ONLY-EXPLICIT-EXPORT-v1";
pub const REPRESENTATION_PROFILE_ID: &str = "QV-PRIVATE-REPRESENTATION-v1";
pub const MAXIMUM_BYTES: usize = 16_384;

const PERSONAL_OPERATING_PROFILE: &str = "QV-OPERATING-PERSONAL-BACKUP-v1";
const DISCLOSURE_PROFILES: &[&str] = &[
    SEALED_DISCLOSURE_PROFILE_ID,
    TRANSPARENT_DISCLOSURE_PROFILE_ID,
];
const OPERATING_PROFILES: &[&str] = &[
    "QV-OPERATING-AUDITED-ARCHIVE-v1",
    "QV-OPERATING-LONG-TERM-ARCHIVE-v1",
    PERSONAL_OPERATING_PROFILE,
];
const REQUIRED_FIELDS: &[&str] = &[
    "archiveApprovalPolicyRef",
    "archiveId",
    "archiveStateProfileId",
    "canonicalizationProfileId",
    "cryptoSuiteId",
    "disclosurePolicyId",
    "envelopeRef",
    "formatGeneration",
    "governanceRootRef",
    "minimumDisclosureProfileId",
    "operatingProfileId",
    "payloadRef",
    "publicDescriptionRef",
    "representationManifestRef",
    "representationProfileId",
    "schema",
    "version",
];

/// Successor profile identities explicitly bound by a local intent.
pub(crate) fn pinned_profile(value: &serde_json::Value) -> Option<&'static str> {
    match value.as_str()? {
        DEEP_ARCHIVE_PROFILE_ID => Some(DEEP_ARCHIVE_PROFILE_ID),
        PERSONAL_THRESHOLD_PROFILE_ID => Some(PERSONAL_THRESHOLD_PROFILE_ID),
        MULTI_ENTRY_PROFILE_ID => Some(MULTI_ENTRY_PROFILE_ID),
        INVENTORY_PROFILE_ID => Some(INVENTORY_PROFILE_ID),
        _ => None,
    }
}

// Authorization, the trusted pin and preservation of immutable fields are
// checked independently by each operation.
pub(crate) fn permits_archive_transition(operation: &str, from: Option<&str>, to: &str) -> bool {
    matches!(
        (operation, from, to),
        ("rotate", Some(PROFILE_ID), PROFILE_ID)
            | (
                "reshare",
                Some(PERSONAL_THRESHOLD_PROFILE_ID),
                PERSONAL_THRESHOLD_PROFILE_ID
            )
    )
}

fn validate_profiles(state: &serde_json::Value) -> ArchiveObjectResult<()> {
    match string_member(state, "archiveStateProfileId")? {
        PROFILE_ID => {}
        MULTI_ENTRY_PROFILE_ID if state["operatingProfileId"] == PERSONAL_OPERATING_PROFILE => {}
        DEEP_ARCHIVE_PROFILE_ID | PERSONAL_THRESHOLD_PROFILE_ID | INVENTORY_PROFILE_ID
            if state["minimumDisclosureProfileId"] == TRANSPARENT_DISCLOSURE_PROFILE_ID
                && state["operatingProfileId"] == PERSONAL_OPERATING_PROFILE => {}
        _ => return fail(ArchiveObjectErrorCode::UnsupportedProfile),
    }
    require_exact_string(
        state,
        "canonicalizationProfileId",
        CANONICALIZATION_PROFILE_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    crate::suite_registry::admit(
        "archive",
        crate::suite_registry::Selector::Id(string_member(state, "cryptoSuiteId")?),
        "open",
        None,
    )
    .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::UnsupportedSuite))?;
    require_exact_string(
        state,
        "disclosurePolicyId",
        DISCLOSURE_POLICY_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    require_exact_string(
        state,
        "representationProfileId",
        REPRESENTATION_PROFILE_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    if !DISCLOSURE_PROFILES.contains(&string_member(state, "minimumDisclosureProfileId")?)
        || !OPERATING_PROFILES.contains(&string_member(state, "operatingProfileId")?)
    {
        return fail(ArchiveObjectErrorCode::UnsupportedProfile);
    }
    Ok(())
}

fn validate_governance_mode(state: &serde_json::Value) -> ArchiveObjectResult<()> {
    let approval = typed_reference(
        member(state, "archiveApprovalPolicyRef")?,
        "archive-approval-policy",
        true,
    )?;
    let root = typed_reference(member(state, "governanceRootRef")?, "governance-root", true)?;
    if string_member(state, "operatingProfileId")? == PERSONAL_OPERATING_PROFILE {
        if approval.is_some() || root.is_some() {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
    } else if approval.is_none() || root.is_none() {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    Ok(())
}

pub fn read_archive_state(bytes: &[u8]) -> ArchiveObjectResult<ParsedArchiveObject> {
    read_state_fields(bytes, REQUIRED_FIELDS, false)
}

pub fn read_candidate_floor_archive_state(
    bytes: &[u8],
) -> ArchiveObjectResult<ParsedArchiveObject> {
    let mut fields = REQUIRED_FIELDS.to_vec();
    fields.push("sealedCarrierSuiteFloorId");
    read_state_fields(bytes, &fields, true)
}

fn read_state_fields(
    bytes: &[u8],
    fields: &[&str],
    require_floor: bool,
) -> ArchiveObjectResult<ParsedArchiveObject> {
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: 0,
            maximum_bytes: MAXIMUM_BYTES,
            maximum_depth: 4,
            maximum_object_members: fields.len(),
            maximum_string_utf8_bytes: 128,
        },
        fields,
    )?;
    let state = &decoded.value;
    require_exact_string(
        state,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(state, "version", VERSION)?;
    require_exact_u64(state, "formatGeneration", VERSION)?;
    require_hex_member(state, "archiveId", 32)?;
    validate_profiles(state)?;
    if require_floor {
        require_exact_string(
            state,
            "sealedCarrierSuiteFloorId",
            crate::suite_registry::SEALED_1.id,
            ArchiveObjectErrorCode::UnsupportedSuite,
        )?;
    }
    typed_reference(member(state, "envelopeRef")?, "envelope", false)?;
    typed_reference(member(state, "payloadRef")?, "immutable-payload", false)?;
    typed_reference(
        member(state, "publicDescriptionRef")?,
        "public-description",
        true,
    )?;
    typed_reference(
        member(state, "representationManifestRef")?,
        "representation-manifest",
        false,
    )?;
    validate_governance_mode(state)?;

    let fields = [HashField {
        id: 1,
        value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
    }];
    let identity_frame = encode_hash_frame(ARCHIVE_STATE_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let identity_digest = digest_hash_frame(ARCHIVE_STATE_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(disabled_result(
        decoded,
        identity_frame,
        identity_digest,
        ARCHIVE_STATE_ID.object_type(),
    ))
}

fn check_sealed_cohort(suite_ids: &[&str], floor_id: &str) -> ArchiveObjectResult<()> {
    use crate::suite_registry::{admit, Selector};
    if suite_ids.is_empty() || suite_ids.len() > 255 {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    let floor = admit("sealed", Selector::Id(floor_id), "open", None)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::UnsupportedSuite))?;
    for id in suite_ids {
        let suite = admit("sealed", Selector::Id(id), "create", None)
            .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::UnsupportedSuite))?;
        if suite.id != floor.id || suite.rank < floor.rank {
            return fail(ArchiveObjectErrorCode::UnsupportedSuite);
        }
    }
    Ok(())
}

pub fn create_candidate_floor_archive_state(
    historical_bytes: &[u8],
    suite_ids: &[&str],
) -> ArchiveObjectResult<ParsedArchiveObject> {
    let mut state = read_archive_state(historical_bytes)?.value;
    let floor = crate::suite_registry::SEALED_1.id;
    check_sealed_cohort(suite_ids, floor)?;
    state["sealedCarrierSuiteFloorId"] = floor.into();
    let bytes = crate::manifest::jcs::canonicalize_json_to_bytes(&state)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    read_candidate_floor_archive_state(&bytes)
}

pub fn check_candidate_floor_reseal(
    bytes: &[u8],
    expected_state_ref: &super::TypedReference,
    suite_ids: &[&str],
) -> ArchiveObjectResult<ParsedArchiveObject> {
    let state = read_candidate_floor_archive_state(bytes)?;
    if &state.reference != expected_state_ref {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    check_sealed_cohort(
        suite_ids,
        string_member(&state.value, "sealedCarrierSuiteFloorId")?,
    )?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    #[test]
    fn maintenance_has_only_two_directed_edges() {
        use super::{
            permits_archive_transition, PERSONAL_THRESHOLD_PROFILE_ID as T, PROFILE_ID as P,
        };
        for op in ["rotate", "reshare", "migrate", "ROTATE"] {
            for from in [Some(P), Some(T), Some("unknown"), None] {
                for to in [P, T, "unknown"] {
                    let expected = (op == "rotate" && from == Some(P) && to == P)
                        || (op == "reshare" && from == Some(T) && to == T);
                    assert_eq!(permits_archive_transition(op, from, to), expected);
                }
            }
        }
    }

    use serde_json::{json, Value};

    use super::*;

    const SOURCE: &[u8] = br#"{"archiveApprovalPolicyRef":null,"archiveId":"1111111111111111111111111111111111111111111111111111111111111111","archiveStateProfileId":"QV-ARCHIVE-STATE-v1","canonicalizationProfileId":"QV-JSON-RFC8785-v1","cryptoSuiteId":"QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-1","disclosurePolicyId":"QV-DISCLOSURE-FLOOR-SUCCESSOR-ONLY-EXPLICIT-EXPORT-v1","envelopeRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"22222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222","objectType":"envelope"},"formatGeneration":3,"governanceRootRef":null,"minimumDisclosureProfileId":"QV-DISCLOSURE-SEALED-METADATA-MINIMIZED-v1","operatingProfileId":"QV-OPERATING-PERSONAL-BACKUP-v1","payloadRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333","objectType":"immutable-payload"},"publicDescriptionRef":null,"representationManifestRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"44444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444","objectType":"representation-manifest"},"representationProfileId":"QV-PRIVATE-REPRESENTATION-v1","schema":"quantum-vault-archive-state/v3","version":3}"#;

    fn source_value() -> Value {
        serde_json::from_slice(SOURCE).expect("source JSON")
    }

    fn canonical_bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("ASCII-keyed test object")
    }

    fn reference(object_type: &str, digit: char) -> Value {
        json!({
            "digestAlgorithm": "QV-DIGEST-SHA3-512-v1",
            "digestValue": digit.to_string().repeat(128),
            "objectType": object_type,
        })
    }

    #[test]
    fn source_identity_matches_the_javascript_kat_and_stays_disabled() {
        let result = read_archive_state(SOURCE).expect("valid ArchiveState");
        assert_eq!(
            hex::encode(result.identity_digest),
            "80bf66a6f961b53d97dfb93ec7804996aa03b565fb72c14f9666a70111ce77f9b89ab2eef4dfcd318bbae09679fcba8ff68de17da8d34561bbdc21e695221112"
        );
        assert_eq!(result.reference.object_type, "archive-state");
        assert_eq!(result.canonical_bytes, SOURCE);
        assert_eq!(result.status, "exploratory-disabled");
        assert!(!result.conforming_bytes_enabled);
        assert!(!result.operationally_enabled);
        assert!(!result.production_eligible);
        assert!(!result.release_eligible);
    }

    #[test]
    fn exact_profiles_references_and_personal_governance_union_are_enforced() {
        let mut state = source_value();
        state["cryptoSuiteId"] = json!("QV-ARCHIVE-CRYPTO-SUITE-v3-candidate-2");
        assert_eq!(
            read_archive_state(&canonical_bytes(&state))
                .expect_err("suite alias")
                .code(),
            ArchiveObjectErrorCode::UnsupportedSuite
        );

        let mut state = source_value();
        state["envelopeRef"]["objectType"] = json!("immutable-payload");
        assert_eq!(
            read_archive_state(&canonical_bytes(&state))
                .expect_err("cross-type reference")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut state = source_value();
        state["archiveApprovalPolicyRef"] = reference("archive-approval-policy", '5');
        assert_eq!(
            read_archive_state(&canonical_bytes(&state))
                .expect_err("personal policy")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut state = source_value();
        state["operatingProfileId"] = json!("QV-OPERATING-LONG-TERM-ARCHIVE-v1");
        state["archiveApprovalPolicyRef"] = reference("archive-approval-policy", '5');
        assert_eq!(
            read_archive_state(&canonical_bytes(&state))
                .expect_err("half-null governance")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
        state["governanceRootRef"] = reference("governance-root", '6');
        assert!(read_archive_state(&canonical_bytes(&state)).is_ok());
    }

    #[test]
    fn deep_archive_requires_the_personal_transparent_state() {
        let mut state = source_value();
        state["archiveStateProfileId"] = DEEP_ARCHIVE_PROFILE_ID.into();
        assert_eq!(
            read_archive_state(&canonical_bytes(&state))
                .unwrap_err()
                .code(),
            ArchiveObjectErrorCode::UnsupportedProfile
        );
        state["minimumDisclosureProfileId"] = TRANSPARENT_DISCLOSURE_PROFILE_ID.into();
        assert!(
            !read_archive_state(&canonical_bytes(&state))
                .unwrap()
                .production_eligible
        );
        state["operatingProfileId"] = "QV-OPERATING-LONG-TERM-ARCHIVE-v1".into();
        assert_eq!(
            read_archive_state(&canonical_bytes(&state))
                .unwrap_err()
                .code(),
            ArchiveObjectErrorCode::UnsupportedProfile
        );
    }

    #[test]
    fn malformed_canonical_and_over_limit_inputs_fail_with_normalized_errors() {
        let noncanonical = [b"{ ".as_slice(), &SOURCE[1..]].concat();
        let error = read_archive_state(&noncanonical).expect_err("noncanonical");
        assert_eq!(error.code(), ArchiveObjectErrorCode::FormatInvalid);
        assert_eq!(error.to_string(), "archive object format is invalid");
        assert!(!error.to_string().contains("111111"));

        let error = read_archive_state(&vec![0_u8; MAXIMUM_BYTES + 1]).expect_err("over limit");
        assert_eq!(error.code(), ArchiveObjectErrorCode::ResourceLimit);
    }
}
