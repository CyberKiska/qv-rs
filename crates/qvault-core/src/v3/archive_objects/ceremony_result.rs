use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, CEREMONY_RESULT_ID,
};

use super::common::{
    decode_archive_object, disabled_result, fail, member, require_exact_object_fields,
    require_exact_string, require_exact_u64, require_hex_member, require_u64_range, string_member,
    typed_reference, ArchiveObjectError, ArchiveObjectErrorCode, ArchiveObjectLimits,
    ArchiveObjectResult, ParsedArchiveObject,
};

pub const SCHEMA: &str = "quantum-vault-custody-ceremony-result/v3";
pub const VERSION: u64 = 3;
pub const PROFILE_ID: &str = "QV-CUSTODY-CEREMONY-RESULT-v1";
pub const CUSTODY_SCHEME_ID: &str = "dealer-shamir";
pub const INDEX_PROFILE_ID: &str = "QV-CONTIGUOUS-CAPSULE-INDEX-v1";
pub const FRAGMENT_PROFILE_ID: &str = "QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1";
pub const SHARE_PROFILE_ID: &str = "QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1";
pub const MERKLE_HASH_ALGORITHM_ID: &str = "QV-DIGEST-SHA3-512-v1";
pub const MERKLE_TREE_PROFILE_ID: &str = "QV-STATIC-BINARY-MERKLE-SHA3-512-v1";
pub const MAXIMUM_OUTPUTS: u64 = 255;

const REQUIRED_FIELDS: &[&str] = &[
    "actorAuthenticationKeyRef",
    "archiveId",
    "ceremonyKind",
    "ceremonyResultProfileId",
    "custodySchemeId",
    "distributionNonce",
    "fragmentCount",
    "fragmentProfileId",
    "fragmentRecoveryCount",
    "indexProfileId",
    "outputCardinality",
    "participantSetRef",
    "predecessorCohortRef",
    "predecessorShareEpoch",
    "recoveryRouteRef",
    "rootDescriptor",
    "schema",
    "sessionNonce",
    "shareCount",
    "shareEpoch",
    "shareProfileId",
    "shareThreshold",
    "stateRef",
    "version",
];
const ROOT_DESCRIPTOR_FIELDS: &[&str] = &["hashAlgorithmId", "leafCount", "root", "treeProfileId"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CeremonyResult {
    pub actor_authorization_established: bool,
    pub cohort_equality_established: bool,
    pub external_joins_established: bool,
    pub object: ParsedArchiveObject,
    pub recovery_profile_status: &'static str,
    pub recovery_profiles_accepted: bool,
    pub share_preservation_established: bool,
    pub signature_verified: bool,
}

fn validate_geometry(result: &serde_json::Value) -> ArchiveObjectResult<()> {
    let root = member(result, "rootDescriptor")?;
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
    let fragment_count = require_u64_range(result, "fragmentCount", 3, MAXIMUM_OUTPUTS)?;
    let fragment_recovery_count = require_u64_range(result, "fragmentRecoveryCount", 2, 254)?;
    let output_cardinality = require_u64_range(result, "outputCardinality", 3, MAXIMUM_OUTPUTS)?;
    let share_count = require_u64_range(result, "shareCount", 3, MAXIMUM_OUTPUTS)?;
    let share_threshold = require_u64_range(result, "shareThreshold", 2, 254)?;
    require_u64_range(result, "shareEpoch", 0, u64::from(u32::MAX))?;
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

fn validate_ceremony_kind(result: &serde_json::Value) -> ArchiveObjectResult<()> {
    let kind = string_member(result, "ceremonyKind")?;
    if !matches!(kind, "dealer-genesis" | "state-rebind") {
        return fail(ArchiveObjectErrorCode::UnsupportedProfile);
    }
    let predecessor = typed_reference(
        member(result, "predecessorCohortRef")?,
        "custody-cohort",
        true,
    )?;
    let predecessor_epoch = member(result, "predecessorShareEpoch")?;
    let share_epoch = require_u64_range(result, "shareEpoch", 0, u64::from(u32::MAX))?;
    if kind == "dealer-genesis" {
        if predecessor.is_some() || !predecessor_epoch.is_null() || share_epoch != 0 {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        return Ok(());
    }
    if predecessor.is_none() || predecessor_epoch.is_null() {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    let predecessor_epoch = predecessor_epoch
        .as_u64()
        .filter(|value| *value <= u64::from(u32::MAX))
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    if share_epoch != predecessor_epoch {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    Ok(())
}

pub fn read_ceremony_result(bytes: &[u8]) -> ArchiveObjectResult<CeremonyResult> {
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: 0,
            maximum_bytes: 1_048_576,
            maximum_depth: 4,
            maximum_object_members: REQUIRED_FIELDS.len(),
            maximum_string_utf8_bytes: 128,
        },
        REQUIRED_FIELDS,
    )?;
    let result = &decoded.value;
    require_exact_string(
        result,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(result, "version", VERSION)?;
    require_exact_string(
        result,
        "ceremonyResultProfileId",
        PROFILE_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    require_hex_member(result, "archiveId", 32)?;
    require_hex_member(result, "distributionNonce", 32)?;
    require_hex_member(result, "sessionNonce", 32)?;
    if string_member(result, "distributionNonce")? == string_member(result, "sessionNonce")? {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    for (name, expected) in [
        ("custodySchemeId", CUSTODY_SCHEME_ID),
        ("indexProfileId", INDEX_PROFILE_ID),
        ("fragmentProfileId", FRAGMENT_PROFILE_ID),
        ("shareProfileId", SHARE_PROFILE_ID),
    ] {
        require_exact_string(
            result,
            name,
            expected,
            ArchiveObjectErrorCode::UnsupportedProfile,
        )?;
    }
    for (name, object_type) in [
        ("actorAuthenticationKeyRef", "public-key"),
        ("participantSetRef", "participant-set"),
        ("recoveryRouteRef", "recovery-route"),
        ("stateRef", "archive-state"),
    ] {
        typed_reference(member(result, name)?, object_type, false)?;
    }
    validate_geometry(result)?;
    validate_ceremony_kind(result)?;

    let fields = [HashField {
        id: 1,
        value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
    }];
    let identity_frame = encode_hash_frame(CEREMONY_RESULT_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let identity_digest = digest_hash_frame(CEREMONY_RESULT_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(CeremonyResult {
        actor_authorization_established: false,
        cohort_equality_established: false,
        external_joins_established: false,
        object: disabled_result(
            decoded,
            identity_frame,
            identity_digest,
            CEREMONY_RESULT_ID.object_type(),
        ),
        recovery_profile_status: "adr-011-proposed-disabled-independent-evidence-required",
        recovery_profiles_accepted: false,
        share_preservation_established: false,
        signature_verified: false,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const SOURCE: &[u8] = br#"{"actorAuthenticationKeyRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3","objectType":"public-key"},"archiveId":"1111111111111111111111111111111111111111111111111111111111111111","ceremonyKind":"dealer-genesis","ceremonyResultProfileId":"QV-CUSTODY-CEREMONY-RESULT-v1","custodySchemeId":"dealer-shamir","distributionNonce":"5555555555555555555555555555555555555555555555555555555555555555","fragmentCount":1,"fragmentProfileId":"QV-FRAGMENT-CANDIDATE-v1","fragmentRecoveryCount":1,"indexProfileId":"QV-CONTIGUOUS-CAPSULE-INDEX-v1","outputCardinality":1,"participantSetRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4","objectType":"participant-set"},"predecessorCohortRef":null,"predecessorShareEpoch":null,"recoveryRouteRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5","objectType":"recovery-route"},"rootDescriptor":{"hashAlgorithmId":"QV-DIGEST-SHA3-512-v1","leafCount":1,"root":"77777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777","treeProfileId":"QV-STATIC-BINARY-MERKLE-SHA3-512-v1"},"schema":"quantum-vault-custody-ceremony-result/v3","sessionNonce":"5656565656565656565656565656565656565656565656565656565656565656","shareCount":1,"shareEpoch":0,"shareProfileId":"QV-SHARE-CANDIDATE-v1","shareThreshold":1,"stateRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6","objectType":"archive-state"},"version":3}"#;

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

    fn reference(object_type: &str) -> Value {
        json!({
            "digestAlgorithm": "QV-DIGEST-SHA3-512-v1",
            "digestValue": "b1".repeat(64),
            "objectType": object_type,
        })
    }

    #[test]
    fn source_identity_matches_javascript_without_result_or_authority_claims() {
        let result = read_ceremony_result(&canonical_bytes(&source_value())).expect("valid result");
        assert_eq!(
            hex::encode(result.object.identity_digest),
            "e2d913aa9a02c460c0884b170dcfd54b0e454a8e2b44245e932989e173a79f3b9c2072abcad2503128c8a7ee22cef82b69b72cdd7fbf5df2a9b94a227a7dcc7b"
        );
        assert!(!result.actor_authorization_established);
        assert!(!result.cohort_equality_established);
        assert!(!result.external_joins_established);
        assert!(!result.recovery_profiles_accepted);
        assert!(!result.share_preservation_established);
        assert!(!result.signature_verified);
    }

    #[test]
    fn nonce_and_geometry_substitutions_fail() {
        let mut value = source_value();
        value["sessionNonce"] = value["distributionNonce"].clone();
        assert_eq!(
            read_ceremony_result(&canonical_bytes(&value))
                .expect_err("equal nonce")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        for name in ["fragmentCount", "outputCardinality", "rootDescriptor"] {
            let mut value = source_value();
            if name == "rootDescriptor" {
                value[name]["leafCount"] = json!(4);
            } else {
                value[name] = json!(4);
            }
            assert_eq!(
                read_ceremony_result(&canonical_bytes(&value))
                    .expect_err("geometry mismatch")
                    .code(),
                ArchiveObjectErrorCode::RelationshipInvalid,
                "{name}",
            );
        }
    }

    #[test]
    fn genesis_and_rebind_predecessor_unions_are_exact() {
        let mut value = source_value();
        value["predecessorCohortRef"] = reference("custody-cohort");
        assert_eq!(
            read_ceremony_result(&canonical_bytes(&value))
                .expect_err("genesis predecessor")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["ceremonyKind"] = json!("state-rebind");
        value["predecessorCohortRef"] = reference("custody-cohort");
        value["predecessorShareEpoch"] = json!(7);
        value["shareEpoch"] = json!(7);
        assert!(read_ceremony_result(&canonical_bytes(&value)).is_ok());
        value["shareEpoch"] = json!(8);
        assert_eq!(
            read_ceremony_result(&canonical_bytes(&value))
                .expect_err("changed share epoch")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
    }
}
