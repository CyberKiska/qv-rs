use std::collections::HashSet;

use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, RECOVERY_CLOSURE_ID,
};

use super::common::{
    any_typed_reference, decode_archive_object, disabled_result, fail, member,
    require_exact_object_fields, require_exact_string, require_exact_u64, require_hex_member,
    string_member, typed_reference, ArchiveObjectError, ArchiveObjectErrorCode,
    ArchiveObjectLimits, ArchiveObjectResult, ParsedArchiveObject, TypedReference,
};

pub const SCHEMA: &str = "quantum-vault-recovery-closure/v3";
pub const VERSION: u64 = 3;
pub const PROFILE_ID: &str = "QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v1";
pub const MAXIMUM_DEPENDENCIES: usize = 4_096;

const REQUIRED_FIELDS: &[&str] = &[
    "archiveId",
    "closureProfileId",
    "dependencies",
    "requiredRoots",
    "schema",
    "version",
];
const ROOT_FIELDS: &[&str] = &["reference", "role"];
const REQUIRED_ROOTS: &[(&str, &str)] = &[
    ("cohort", "custody-cohort"),
    ("envelope", "envelope"),
    ("recovery-route", "recovery-route"),
    ("representation-manifest", "representation-manifest"),
    ("state", "archive-state"),
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryClosureResult {
    pub carrier_encoding_accepted: bool,
    pub dependency_count: usize,
    pub durable_availability_established: bool,
    pub local_resolvability_evaluated: bool,
    pub object: ParsedArchiveObject,
    pub offline_closure_established: bool,
    pub plaintext_release_enabled: bool,
    pub required_root_count: usize,
    pub structural_closure_descriptor_validated: bool,
    pub trust_established: bool,
}

fn reference_key(reference: &TypedReference) -> String {
    format!(
        "{}\0{}\0{}",
        reference.object_type, reference.digest_algorithm, reference.digest_value
    )
}

fn validate_dependencies(closure: &serde_json::Value) -> ArchiveObjectResult<HashSet<String>> {
    let dependencies = member(closure, "dependencies")?
        .as_array()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    if dependencies.is_empty() {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    if dependencies.len() > MAXIMUM_DEPENDENCIES {
        return fail(ArchiveObjectErrorCode::ResourceLimit);
    }
    let mut keys = HashSet::new();
    let mut previous: Option<String> = None;
    for dependency in dependencies {
        let reference = any_typed_reference(dependency, false)?
            .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
        if reference.object_type == "recovery-closure" {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        let key = reference_key(&reference);
        if previous.as_ref().is_some_and(|previous| key <= *previous) || !keys.insert(key.clone()) {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        previous = Some(key);
    }
    Ok(keys)
}

fn validate_roots(
    closure: &serde_json::Value,
    dependency_keys: &HashSet<String>,
) -> ArchiveObjectResult<usize> {
    let roots = member(closure, "requiredRoots")?
        .as_array()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    if roots.len() != REQUIRED_ROOTS.len() {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    for (root, (expected_role, expected_type)) in roots.iter().zip(REQUIRED_ROOTS) {
        require_exact_object_fields(root, ROOT_FIELDS)?;
        if string_member(root, "role")? != *expected_role {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        let reference = typed_reference(member(root, "reference")?, expected_type, false)?
            .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
        if !dependency_keys.contains(&reference_key(&reference)) {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
    }
    Ok(roots.len())
}

pub fn read_recovery_closure(bytes: &[u8]) -> ArchiveObjectResult<RecoveryClosureResult> {
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: MAXIMUM_DEPENDENCIES,
            maximum_bytes: 1_048_576,
            maximum_depth: 4,
            maximum_object_members: REQUIRED_FIELDS.len(),
            maximum_string_utf8_bytes: 128,
        },
        REQUIRED_FIELDS,
    )?;
    let closure = &decoded.value;
    require_exact_string(
        closure,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(closure, "version", VERSION)?;
    require_hex_member(closure, "archiveId", 32)?;
    require_exact_string(
        closure,
        "closureProfileId",
        PROFILE_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    let dependency_keys = validate_dependencies(closure)?;
    let required_root_count = validate_roots(closure, &dependency_keys)?;
    let dependency_count = dependency_keys.len();

    let fields = [HashField {
        id: 1,
        value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
    }];
    let identity_frame = encode_hash_frame(RECOVERY_CLOSURE_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let identity_digest = digest_hash_frame(RECOVERY_CLOSURE_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(RecoveryClosureResult {
        carrier_encoding_accepted: false,
        dependency_count,
        durable_availability_established: false,
        local_resolvability_evaluated: false,
        object: disabled_result(
            decoded,
            identity_frame,
            identity_digest,
            RECOVERY_CLOSURE_ID.object_type(),
        ),
        offline_closure_established: false,
        plaintext_release_enabled: false,
        required_root_count,
        structural_closure_descriptor_validated: true,
        trust_established: false,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const SOURCE: &[u8] = br#"{"archiveId":"1111111111111111111111111111111111111111111111111111111111111111","closureProfileId":"QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v1","dependencies":[{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5","objectType":"archive-state"},{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1","objectType":"custody-cohort"},{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2","objectType":"envelope"},{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3","objectType":"recovery-route"},{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4","objectType":"representation-manifest"}],"requiredRoots":[{"reference":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1","objectType":"custody-cohort"},"role":"cohort"},{"reference":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2","objectType":"envelope"},"role":"envelope"},{"reference":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3","objectType":"recovery-route"},"role":"recovery-route"},{"reference":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4","objectType":"representation-manifest"},"role":"representation-manifest"},{"reference":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5","objectType":"archive-state"},"role":"state"}],"schema":"quantum-vault-recovery-closure/v3","version":3}"#;

    fn source_value() -> Value {
        serde_json::from_slice(SOURCE).expect("source JSON")
    }

    fn canonical_bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("ASCII-keyed test object")
    }

    #[test]
    fn source_identity_matches_javascript_without_offline_restore_claims() {
        let result = read_recovery_closure(SOURCE).expect("valid closure");
        assert_eq!(
            hex::encode(result.object.identity_digest),
            "d7a72f6875f003ebcabc5834ebd5f8bc8190f6c32bea95277eb8b8c8a4b11522555ea86f5c90e56f1d9d1c55e48ea7e6a46d99b974092acebc6b24fe0069b430"
        );
        assert_eq!(result.dependency_count, 5);
        assert_eq!(result.required_root_count, 5);
        assert!(result.structural_closure_descriptor_validated);
        assert!(!result.carrier_encoding_accepted);
        assert!(!result.local_resolvability_evaluated);
        assert!(!result.offline_closure_established);
        assert!(!result.plaintext_release_enabled);
        assert!(!result.trust_established);
    }

    #[test]
    fn dependency_order_duplicates_and_descendant_references_fail() {
        let mut value = source_value();
        value["dependencies"]
            .as_array_mut()
            .expect("dependencies")
            .reverse();
        assert_eq!(
            read_recovery_closure(&canonical_bytes(&value))
                .expect_err("reordered")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["dependencies"][1] = value["dependencies"][0].clone();
        assert_eq!(
            read_recovery_closure(&canonical_bytes(&value))
                .expect_err("duplicate")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["dependencies"][0]["objectType"] = json!("recovery-closure");
        assert_eq!(
            read_recovery_closure(&canonical_bytes(&value))
                .expect_err("descendant")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
    }

    #[test]
    fn exact_root_roles_types_and_dependency_membership_are_required() {
        let mut value = source_value();
        value["requiredRoots"]
            .as_array_mut()
            .expect("roots")
            .reverse();
        assert_eq!(
            read_recovery_closure(&canonical_bytes(&value))
                .expect_err("root order")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["requiredRoots"][0]["reference"]["objectType"] = json!("archive-state");
        assert_eq!(
            read_recovery_closure(&canonical_bytes(&value))
                .expect_err("root type")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["requiredRoots"].as_array_mut().expect("roots").pop();
        assert_eq!(
            read_recovery_closure(&canonical_bytes(&value))
                .expect_err("missing root")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
    }
}
