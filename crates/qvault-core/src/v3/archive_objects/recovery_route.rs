use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, RECOVERY_ROUTE_ID,
};

use super::common::{
    decode_archive_object, disabled_result, require_exact_string, require_exact_u64,
    require_hex_member, ArchiveObjectError, ArchiveObjectErrorCode, ArchiveObjectLimits,
    ArchiveObjectResult, ParsedArchiveObject,
};

pub const SCHEMA: &str = "quantum-vault-recovery-route/v3";
pub const VERSION: u64 = 3;
pub const RECOVERY_SECRET_PROFILE_ID: &str = "QV-RECOVERY-SECRET-32-v1";
pub const THRESHOLD_SLOT_SUITE_ID: &str = "QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1";

const REQUIRED_FIELDS: &[&str] = &[
    "archiveId",
    "recoverySecretProfileId",
    "routeNonce",
    "schema",
    "thresholdSlotSuiteId",
    "version",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRouteResult {
    pub nonce_freshness_established: bool,
    pub object: ParsedArchiveObject,
    pub secret_present: bool,
    pub universal_envelope_join_established: bool,
}

pub fn read_recovery_route(bytes: &[u8]) -> ArchiveObjectResult<RecoveryRouteResult> {
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: 0,
            maximum_bytes: 1_048_576,
            maximum_depth: 1,
            maximum_object_members: REQUIRED_FIELDS.len(),
            maximum_string_utf8_bytes: 128,
        },
        REQUIRED_FIELDS,
    )?;
    let route = &decoded.value;
    require_exact_string(
        route,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(route, "version", VERSION)?;
    require_exact_string(
        route,
        "recoverySecretProfileId",
        RECOVERY_SECRET_PROFILE_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    require_exact_string(
        route,
        "thresholdSlotSuiteId",
        THRESHOLD_SLOT_SUITE_ID,
        ArchiveObjectErrorCode::UnsupportedSuite,
    )?;
    require_hex_member(route, "archiveId", 32)?;
    require_hex_member(route, "routeNonce", 32)?;

    let fields = [HashField {
        id: 1,
        value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
    }];
    let identity_frame = encode_hash_frame(RECOVERY_ROUTE_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let identity_digest = digest_hash_frame(RECOVERY_ROUTE_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(RecoveryRouteResult {
        nonce_freshness_established: false,
        object: disabled_result(
            decoded,
            identity_frame,
            identity_digest,
            RECOVERY_ROUTE_ID.object_type(),
        ),
        secret_present: false,
        universal_envelope_join_established: false,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const SOURCE: &[u8] = br#"{"archiveId":"1111111111111111111111111111111111111111111111111111111111111111","recoverySecretProfileId":"QV-RECOVERY-SECRET-32-v1","routeNonce":"1212121212121212121212121212121212121212121212121212121212121212","schema":"quantum-vault-recovery-route/v3","thresholdSlotSuiteId":"QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1","version":3}"#;

    fn mutate(name: &str, value: Value) -> Vec<u8> {
        let mut source: Value = serde_json::from_slice(SOURCE).expect("source JSON");
        source[name] = value;
        serde_json::to_vec(&source).expect("ASCII-keyed test object")
    }

    #[test]
    fn source_identity_matches_javascript_without_freshness_or_secret_claims() {
        let result = read_recovery_route(SOURCE).expect("valid route");
        assert_eq!(
            hex::encode(result.object.identity_digest),
            "bddb7edba626f8f54797122b8a4f55312e0f7585f89f75ea68f88e8e59d2519b060ec8450acaa7a4efe5182fde951b79a476624e593403185eddc0e421745f8e"
        );
        assert_eq!(result.object.reference.object_type, "recovery-route");
        assert!(!result.nonce_freshness_established);
        assert!(!result.secret_present);
        assert!(!result.universal_envelope_join_established);
        assert!(!result.object.operationally_enabled);
    }

    #[test]
    fn exact_profiles_suite_and_lowercase_fixed_width_identifiers_are_required() {
        let cases = [
            (
                "recoverySecretProfileId",
                json!("QV-RECOVERY-SECRET-64-v1"),
                ArchiveObjectErrorCode::UnsupportedProfile,
            ),
            (
                "thresholdSlotSuiteId",
                json!("QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v2"),
                ArchiveObjectErrorCode::UnsupportedSuite,
            ),
            (
                "routeNonce",
                json!("12".repeat(31)),
                ArchiveObjectErrorCode::FormatInvalid,
            ),
            (
                "archiveId",
                json!("AA".repeat(32)),
                ArchiveObjectErrorCode::FormatInvalid,
            ),
        ];
        for (name, value, expected) in cases {
            assert_eq!(
                read_recovery_route(&mutate(name, value))
                    .expect_err("substitution")
                    .code(),
                expected,
                "{name}",
            );
        }
    }
}
