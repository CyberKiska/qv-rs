use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, CUSTODY_COHORT_ID,
};

use super::ceremony_result::{
    CUSTODY_SCHEME_ID, FRAGMENT_PROFILE_ID, INDEX_PROFILE_ID, MAXIMUM_OUTPUTS,
    MERKLE_HASH_ALGORITHM_ID, MERKLE_TREE_PROFILE_ID, SHARE_PROFILE_ID,
};
use super::common::{
    decode_archive_object, disabled_result, fail, member, require_exact_object_fields,
    require_exact_string, require_exact_u64, require_hex_member, require_u64_range,
    typed_reference, ArchiveObjectError, ArchiveObjectErrorCode, ArchiveObjectLimits,
    ArchiveObjectResult, ParsedArchiveObject,
};
use super::recovery_route::RECOVERY_SECRET_PROFILE_ID;

pub const SCHEMA: &str = "quantum-vault-custody-cohort/v3";
pub const VERSION: u64 = 3;
pub const MAXIMUM_BYTES: usize = 16_384;

const REQUIRED_FIELDS: &[&str] = &[
    "archiveId",
    "ceremonyResultRef",
    "custodySchemeId",
    "distributionNonce",
    "fragmentCount",
    "fragmentProfileId",
    "fragmentRecoveryCount",
    "indexProfileId",
    "outputCardinality",
    "participantSetRef",
    "recoveryRouteRef",
    "recoverySecretProfileId",
    "rootDescriptor",
    "schema",
    "shareCount",
    "shareEpoch",
    "shareProfileId",
    "shareThreshold",
    "stateRef",
    "version",
];
const ROOT_DESCRIPTOR_FIELDS: &[&str] = &["hashAlgorithmId", "leafCount", "root", "treeProfileId"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HolderMode {
    Participant,
    Personal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustodyCohortResult {
    pub external_joins_established: bool,
    pub holder_mode: HolderMode,
    pub object: ParsedArchiveObject,
    pub recovery_profile_status: &'static str,
    pub recovery_profiles_accepted: bool,
}

fn validate_geometry(cohort: &serde_json::Value) -> ArchiveObjectResult<()> {
    let root = member(cohort, "rootDescriptor")?;
    require_exact_object_fields(root, ROOT_DESCRIPTOR_FIELDS)?;
    require_exact_string(
        root,
        "hashAlgorithmId",
        MERKLE_HASH_ALGORITHM_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    require_exact_string(
        root,
        "treeProfileId",
        MERKLE_TREE_PROFILE_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    require_hex_member(root, "root", 64)?;
    let leaf_count = require_u64_range(root, "leafCount", 1, MAXIMUM_OUTPUTS)?;
    let fragment_count = require_u64_range(cohort, "fragmentCount", 3, MAXIMUM_OUTPUTS)?;
    let fragment_recovery_count = require_u64_range(cohort, "fragmentRecoveryCount", 2, 254)?;
    let output_cardinality = require_u64_range(cohort, "outputCardinality", 3, MAXIMUM_OUTPUTS)?;
    let share_count = require_u64_range(cohort, "shareCount", 3, MAXIMUM_OUTPUTS)?;
    let share_threshold = require_u64_range(cohort, "shareThreshold", 2, 254)?;
    require_u64_range(cohort, "shareEpoch", 0, u64::from(u32::MAX))?;
    if share_count != fragment_count
        || share_count != output_cardinality
        || share_count != leaf_count
        || share_threshold >= share_count
        || fragment_recovery_count >= fragment_count
    {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    Ok(())
}

fn validate_holder_mode(cohort: &serde_json::Value) -> ArchiveObjectResult<HolderMode> {
    let participant_set = typed_reference(
        member(cohort, "participantSetRef")?,
        "participant-set",
        true,
    )?;
    let ceremony_result = typed_reference(
        member(cohort, "ceremonyResultRef")?,
        "custody-ceremony-result",
        true,
    )?;
    if participant_set.is_none() != ceremony_result.is_none() {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    Ok(if participant_set.is_none() {
        HolderMode::Personal
    } else {
        HolderMode::Participant
    })
}

pub fn read_custody_cohort(bytes: &[u8]) -> ArchiveObjectResult<CustodyCohortResult> {
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: 0,
            maximum_bytes: MAXIMUM_BYTES,
            maximum_depth: 4,
            maximum_object_members: REQUIRED_FIELDS.len(),
            maximum_string_utf8_bytes: 128,
        },
        REQUIRED_FIELDS,
    )?;
    let cohort = &decoded.value;
    require_exact_string(
        cohort,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(cohort, "version", VERSION)?;
    require_hex_member(cohort, "archiveId", 32)?;
    require_hex_member(cohort, "distributionNonce", 32)?;
    for (name, expected) in [
        ("custodySchemeId", CUSTODY_SCHEME_ID),
        ("indexProfileId", INDEX_PROFILE_ID),
        ("recoverySecretProfileId", RECOVERY_SECRET_PROFILE_ID),
        ("fragmentProfileId", FRAGMENT_PROFILE_ID),
        ("shareProfileId", SHARE_PROFILE_ID),
    ] {
        require_exact_string(
            cohort,
            name,
            expected,
            ArchiveObjectErrorCode::UnsupportedProfile,
        )?;
    }
    typed_reference(member(cohort, "stateRef")?, "archive-state", false)?;
    typed_reference(member(cohort, "recoveryRouteRef")?, "recovery-route", false)?;
    validate_geometry(cohort)?;
    let holder_mode = validate_holder_mode(cohort)?;

    let fields = [HashField {
        id: 1,
        value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
    }];
    let identity_frame = encode_hash_frame(CUSTODY_COHORT_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let identity_digest = digest_hash_frame(CUSTODY_COHORT_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(CustodyCohortResult {
        external_joins_established: false,
        holder_mode,
        object: disabled_result(
            decoded,
            identity_frame,
            identity_digest,
            CUSTODY_COHORT_ID.object_type(),
        ),
        recovery_profile_status: "adr-011-proposed-disabled-independent-evidence-required",
        recovery_profiles_accepted: false,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const SOURCE: &[u8] = br#"{"archiveId":"1111111111111111111111111111111111111111111111111111111111111111","ceremonyResultRef":null,"custodySchemeId":"dealer-shamir","distributionNonce":"5555555555555555555555555555555555555555555555555555555555555555","fragmentCount":1,"fragmentProfileId":"QV-FRAGMENT-CANDIDATE-v1","fragmentRecoveryCount":1,"indexProfileId":"QV-CONTIGUOUS-CAPSULE-INDEX-v1","outputCardinality":1,"participantSetRef":null,"recoveryRouteRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"66666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666","objectType":"recovery-route"},"recoverySecretProfileId":"QV-RECOVERY-SECRET-32-v1","rootDescriptor":{"hashAlgorithmId":"QV-DIGEST-SHA3-512-v1","leafCount":1,"root":"77777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777","treeProfileId":"QV-STATIC-BINARY-MERKLE-SHA3-512-v1"},"schema":"quantum-vault-custody-cohort/v3","shareCount":1,"shareEpoch":0,"shareProfileId":"QV-SHARE-CANDIDATE-v1","shareThreshold":1,"stateRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"88888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888","objectType":"archive-state"},"version":3}"#;

    fn source_value() -> Value {
        let mut value: Value = serde_json::from_slice(SOURCE).expect("source JSON");
        value["fragmentCount"] = json!(3);
        value["fragmentProfileId"] = json!(FRAGMENT_PROFILE_ID);
        value["fragmentRecoveryCount"] = json!(2);
        value["outputCardinality"] = json!(3);
        value["rootDescriptor"]["leafCount"] = json!(3);
        value["shareCount"] = json!(3);
        value["shareProfileId"] = json!(SHARE_PROFILE_ID);
        value["shareThreshold"] = json!(2);
        value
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
    fn source_identity_matches_javascript_and_preserves_disabled_recovery_profiles() {
        let result = read_custody_cohort(&canonical_bytes(&source_value())).expect("valid cohort");
        assert_eq!(
            hex::encode(result.object.identity_digest),
            "fb8ca74b1a3813f353409a10fb1f4b2490c1618b6df318c88cf35adbd78e55c77bf4f02a1d6561ac425b05c7a3cf7fa1cd00a41e1cc1c59c626eb5dfc03d378a"
        );
        assert_eq!(result.holder_mode, HolderMode::Personal);
        assert!(!result.external_joins_established);
        assert!(!result.recovery_profiles_accepted);
        assert_eq!(
            result.recovery_profile_status,
            "adr-011-proposed-disabled-independent-evidence-required"
        );
    }

    #[test]
    fn holder_mode_requires_both_roster_and_result_or_neither() {
        let mut value = source_value();
        value["participantSetRef"] = reference("participant-set", 'a');
        assert_eq!(
            read_custody_cohort(&canonical_bytes(&value))
                .expect_err("half-null holder")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
        value["ceremonyResultRef"] = reference("custody-ceremony-result", 'b');
        assert_eq!(
            read_custody_cohort(&canonical_bytes(&value))
                .expect("rostered cohort")
                .holder_mode,
            HolderMode::Participant
        );
    }

    #[test]
    fn geometry_profile_and_reference_substitutions_fail() {
        let mut value = source_value();
        value["shareThreshold"] = json!(3);
        assert_eq!(
            read_custody_cohort(&canonical_bytes(&value))
                .expect_err("threshold")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["fragmentProfileId"] = json!("QV-FRAGMENT-CANDIDATE-v2");
        assert_eq!(
            read_custody_cohort(&canonical_bytes(&value))
                .expect_err("profile alias")
                .code(),
            ArchiveObjectErrorCode::UnsupportedProfile
        );

        let mut value = source_value();
        value["stateRef"]["objectType"] = json!("recovery-route");
        assert_eq!(
            read_custody_cohort(&canonical_bytes(&value))
                .expect_err("cross-type reference")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
    }
}
