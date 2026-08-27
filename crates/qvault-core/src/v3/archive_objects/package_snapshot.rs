use std::collections::HashSet;

use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, PACKAGE_SNAPSHOT_ID,
};

use super::common::{
    any_typed_reference, decode_archive_object, disabled_result, fail, member,
    require_exact_object_fields, require_exact_string, require_exact_u64, string_member,
    typed_reference, ArchiveObjectError, ArchiveObjectErrorCode, ArchiveObjectLimits,
    ArchiveObjectResult, ParsedArchiveObject, TypedReference,
};

pub const SCHEMA: &str = "quantum-vault-archive-package-snapshot-manifest/v3";
pub const VERSION: u64 = 3;
pub const MAXIMUM_CRITICAL_ROOTS: usize = 64;
pub const MAXIMUM_INVENTORY: usize = 4_096;

const REQUIRED_FIELDS: &[&str] = &[
    "criticalRoots",
    "inventory",
    "predecessorSnapshotRef",
    "schema",
    "snapshotProfileId",
    "snapshotStage",
    "version",
];
const CRITICAL_ROOT_FIELDS: &[&str] = &["reference", "role"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageSnapshotResult {
    pub closure_established: bool,
    pub critical_root_count: usize,
    pub durable_availability_established: bool,
    pub head_selection_established: bool,
    pub inventory_count: usize,
    pub local_resolvability_evaluated: bool,
    pub object: ParsedArchiveObject,
    pub stage_semantics_accepted: bool,
    pub stage_status: &'static str,
    pub trust_established: bool,
}

fn reference_key(reference: &TypedReference) -> String {
    format!(
        "{}\0{}\0{}",
        reference.object_type, reference.digest_algorithm, reference.digest_value
    )
}

fn validate_inventory(
    snapshot: &serde_json::Value,
) -> ArchiveObjectResult<(HashSet<String>, Vec<TypedReference>)> {
    let inventory = member(snapshot, "inventory")?
        .as_array()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    if inventory.is_empty() {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    if inventory.len() > MAXIMUM_INVENTORY {
        return fail(ArchiveObjectErrorCode::ResourceLimit);
    }
    let mut keys = HashSet::new();
    let mut references = Vec::with_capacity(inventory.len());
    let mut previous: Option<String> = None;
    for value in inventory {
        let reference = any_typed_reference(value, false)?
            .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
        let key = reference_key(&reference);
        if previous.as_ref().is_some_and(|previous| key <= *previous) || !keys.insert(key.clone()) {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        previous = Some(key);
        references.push(reference);
    }
    Ok((keys, references))
}

fn validate_critical_roots(
    snapshot: &serde_json::Value,
    inventory_keys: &HashSet<String>,
) -> ArchiveObjectResult<usize> {
    let roots = member(snapshot, "criticalRoots")?
        .as_array()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    if roots.is_empty() {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    if roots.len() > MAXIMUM_CRITICAL_ROOTS {
        return fail(ArchiveObjectErrorCode::ResourceLimit);
    }
    let mut previous_role: Option<&str> = None;
    for root in roots {
        require_exact_object_fields(root, CRITICAL_ROOT_FIELDS)?;
        let role = string_member(root, "role")?;
        if role.is_empty()
            || role.len() > 128
            || !role.as_bytes()[0].is_ascii_alphanumeric()
            || role.as_bytes()[1..].iter().any(|byte| {
                !byte.is_ascii_alphanumeric() && !matches!(byte, b'.' | b'_' | b'/' | b'-')
            })
        {
            return fail(ArchiveObjectErrorCode::FormatInvalid);
        }
        if previous_role.is_some_and(|previous| role <= previous) {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        let reference = any_typed_reference(member(root, "reference")?, false)?
            .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
        if !inventory_keys.contains(&reference_key(&reference)) {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        previous_role = Some(role);
    }
    Ok(roots.len())
}

fn validate_stage(snapshot: &serde_json::Value) -> ArchiveObjectResult<()> {
    let stage = string_member(snapshot, "snapshotStage")?;
    let expected_profile = match stage {
        "evidence-renewal" => "QV-PACKAGE-SNAPSHOT-EVIDENCE-RENEWAL-v1",
        "post-acceptance" => "QV-PACKAGE-SNAPSHOT-POST-ACCEPTANCE-v1",
        "pre-acceptance" => "QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1",
        _ => return fail(ArchiveObjectErrorCode::UnsupportedProfile),
    };
    require_exact_string(
        snapshot,
        "snapshotProfileId",
        expected_profile,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    let predecessor = typed_reference(
        member(snapshot, "predecessorSnapshotRef")?,
        "archive-package-snapshot",
        true,
    )?;
    if (stage == "pre-acceptance") != predecessor.is_none() {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    Ok(())
}

pub fn read_package_snapshot(bytes: &[u8]) -> ArchiveObjectResult<PackageSnapshotResult> {
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: MAXIMUM_INVENTORY,
            maximum_bytes: 1_048_576,
            maximum_depth: 4,
            maximum_object_members: REQUIRED_FIELDS.len(),
            maximum_string_utf8_bytes: 128,
        },
        REQUIRED_FIELDS,
    )?;
    let snapshot = &decoded.value;
    require_exact_string(
        snapshot,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(snapshot, "version", VERSION)?;
    validate_stage(snapshot)?;
    let (inventory_keys, inventory) = validate_inventory(snapshot)?;
    let critical_root_count = validate_critical_roots(snapshot, &inventory_keys)?;
    let inventory_count = inventory.len();

    let fields = [HashField {
        id: 1,
        value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
    }];
    let identity_frame = encode_hash_frame(PACKAGE_SNAPSHOT_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let identity_digest = digest_hash_frame(PACKAGE_SNAPSHOT_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let own_reference =
        TypedReference::from_digest(PACKAGE_SNAPSHOT_ID.object_type(), &identity_digest);
    if inventory.contains(&own_reference) {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    Ok(PackageSnapshotResult {
        closure_established: false,
        critical_root_count,
        durable_availability_established: false,
        head_selection_established: false,
        inventory_count,
        local_resolvability_evaluated: false,
        object: disabled_result(
            decoded,
            identity_frame,
            identity_digest,
            PACKAGE_SNAPSHOT_ID.object_type(),
        ),
        stage_semantics_accepted: false,
        stage_status: "profile-spelling-pinned-m4-m5-policy-unaccepted",
        trust_established: false,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const SOURCE: &[u8] = br#"{"criticalRoots":[{"reference":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2","objectType":"custody-cohort"},"role":"custody-cohort"},{"reference":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1","objectType":"archive-state"},"role":"state"}],"inventory":[{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1","objectType":"archive-state"},{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2","objectType":"custody-cohort"}],"predecessorSnapshotRef":null,"schema":"quantum-vault-archive-package-snapshot-manifest/v3","snapshotProfileId":"QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1","snapshotStage":"pre-acceptance","version":3}"#;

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
    fn source_identity_matches_javascript_without_package_or_head_claims() {
        let result = read_package_snapshot(SOURCE).expect("valid snapshot");
        assert_eq!(
            hex::encode(result.object.identity_digest),
            "0618112979a50361f0dd216ab625202ca6af5ead4c9cc8389b19f6501764293e5c33102dc442c7744c8982b2db295fa764cd68d6cb6737ea7f992452b9042bd0"
        );
        assert_eq!(result.inventory_count, 2);
        assert_eq!(result.critical_root_count, 2);
        assert!(!result.closure_established);
        assert!(!result.head_selection_established);
        assert!(!result.local_resolvability_evaluated);
        assert!(!result.stage_semantics_accepted);
        assert!(!result.trust_established);
    }

    #[test]
    fn inventory_and_critical_roots_are_sorted_unique_and_closed() {
        let mut value = source_value();
        value["inventory"]
            .as_array_mut()
            .expect("inventory")
            .reverse();
        assert_eq!(
            read_package_snapshot(&canonical_bytes(&value))
                .expect_err("inventory order")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["criticalRoots"]
            .as_array_mut()
            .expect("roots")
            .reverse();
        assert_eq!(
            read_package_snapshot(&canonical_bytes(&value))
                .expect_err("root order")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["criticalRoots"][0]["reference"] = reference("custody-cohort", 'e');
        assert_eq!(
            read_package_snapshot(&canonical_bytes(&value))
                .expect_err("unresolved root")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
    }

    #[test]
    fn stage_profile_and_predecessor_direction_are_exact() {
        let mut value = source_value();
        value["snapshotStage"] = json!("post-acceptance");
        value["snapshotProfileId"] = json!("QV-PACKAGE-SNAPSHOT-POST-ACCEPTANCE-v1");
        assert_eq!(
            read_package_snapshot(&canonical_bytes(&value))
                .expect_err("missing predecessor")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
        value["predecessorSnapshotRef"] = reference("archive-package-snapshot", 'e');
        assert!(read_package_snapshot(&canonical_bytes(&value)).is_ok());

        value["snapshotProfileId"] = json!("QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1");
        assert_eq!(
            read_package_snapshot(&canonical_bytes(&value))
                .expect_err("profile alias")
                .code(),
            ArchiveObjectErrorCode::UnsupportedProfile
        );
    }
}
