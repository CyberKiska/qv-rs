use std::collections::HashSet;

use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, PARTICIPANT_SET_ID,
};

use super::common::{
    decode_archive_object, disabled_result, fail, member, require_exact_object_fields,
    require_exact_string, require_exact_u64, require_hex_member, string_member, typed_reference,
    ArchiveObjectError, ArchiveObjectErrorCode, ArchiveObjectLimits, ArchiveObjectResult,
    ParsedArchiveObject,
};

pub const SCHEMA: &str = "quantum-vault-participant-set/v3";
pub const VERSION: u64 = 3;
pub const PROFILE_ID: &str = "QV-PARTICIPANT-SET-v1";
pub const PARTICIPANT_ROLE: &str = "custodian";
pub const MAXIMUM_PARTICIPANTS: usize = 255;

const REQUIRED_FIELDS: &[&str] = &[
    "archiveId",
    "participantSetProfileId",
    "participants",
    "schema",
    "version",
];
const PARTICIPANT_FIELDS: &[&str] = &["authenticationKeyRef", "participantId", "role"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParticipantSetResult {
    pub authority_established: bool,
    pub delivery_established: bool,
    pub independence_established: bool,
    pub key_possession_established: bool,
    pub leaf_roster_completeness_evaluated: bool,
    pub object: ParsedArchiveObject,
    pub participant_count: usize,
}

fn validate_participants(value: &serde_json::Value) -> ArchiveObjectResult<usize> {
    let participants = member(value, "participants")?
        .as_array()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    if participants.is_empty() {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    if participants.len() > MAXIMUM_PARTICIPANTS {
        return fail(ArchiveObjectErrorCode::ResourceLimit);
    }
    let mut previous_participant_id: Option<&str> = None;
    let mut authentication_key_digests = HashSet::new();
    for participant in participants {
        require_exact_object_fields(participant, PARTICIPANT_FIELDS)?;
        require_hex_member(participant, "participantId", 32)?;
        require_exact_string(
            participant,
            "role",
            PARTICIPANT_ROLE,
            ArchiveObjectErrorCode::UnsupportedProfile,
        )?;
        let participant_id = string_member(participant, "participantId")?;
        let authentication_key = typed_reference(
            member(participant, "authenticationKeyRef")?,
            "public-key",
            false,
        )?
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
        if previous_participant_id.is_some_and(|previous| participant_id <= previous)
            || !authentication_key_digests.insert(authentication_key.digest_value)
        {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        previous_participant_id = Some(participant_id);
    }
    Ok(participants.len())
}

pub fn read_participant_set(bytes: &[u8]) -> ArchiveObjectResult<ParticipantSetResult> {
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: MAXIMUM_PARTICIPANTS,
            maximum_bytes: 1_048_576,
            maximum_depth: 4,
            maximum_object_members: REQUIRED_FIELDS.len(),
            maximum_string_utf8_bytes: 128,
        },
        REQUIRED_FIELDS,
    )?;
    let participant_set = &decoded.value;
    require_exact_string(
        participant_set,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(participant_set, "version", VERSION)?;
    require_exact_string(
        participant_set,
        "participantSetProfileId",
        PROFILE_ID,
        ArchiveObjectErrorCode::UnsupportedProfile,
    )?;
    require_hex_member(participant_set, "archiveId", 32)?;
    let participant_count = validate_participants(participant_set)?;

    let fields = [HashField {
        id: 1,
        value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
    }];
    let identity_frame = encode_hash_frame(PARTICIPANT_SET_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let identity_digest = digest_hash_frame(PARTICIPANT_SET_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(ParticipantSetResult {
        authority_established: false,
        delivery_established: false,
        independence_established: false,
        key_possession_established: false,
        leaf_roster_completeness_evaluated: false,
        object: disabled_result(
            decoded,
            identity_frame,
            identity_digest,
            PARTICIPANT_SET_ID.object_type(),
        ),
        participant_count,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const SOURCE: &[u8] = br#"{"archiveId":"1111111111111111111111111111111111111111111111111111111111111111","participantSetProfileId":"QV-PARTICIPANT-SET-v1","participants":[{"authenticationKeyRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","objectType":"public-key"},"participantId":"00000000000000000000000000000000000000000000000000000000000000ff","role":"custodian"},{"authenticationKeyRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2","objectType":"public-key"},"participantId":"0100000000000000000000000000000000000000000000000000000000000000","role":"custodian"}],"schema":"quantum-vault-participant-set/v3","version":3}"#;

    fn source_value() -> Value {
        serde_json::from_slice(SOURCE).expect("source JSON")
    }

    fn canonical_bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("ASCII-keyed test object")
    }

    #[test]
    fn source_identity_matches_javascript_without_authority_or_delivery_claims() {
        let result = read_participant_set(SOURCE).expect("valid ParticipantSet");
        assert_eq!(
            hex::encode(result.object.identity_digest),
            "990b263bea7890f43c2b893d05075eec9b3c95f132e71fc66994ca1ec9232c112331894ee3b30f2c749c7fba520b8fb2bbd456ba18e0033e60283d327f3c05aa"
        );
        assert_eq!(result.participant_count, 2);
        assert!(!result.authority_established);
        assert!(!result.delivery_established);
        assert!(!result.independence_established);
        assert!(!result.key_possession_established);
        assert!(!result.leaf_roster_completeness_evaluated);
    }

    #[test]
    fn participant_order_identity_and_authentication_keys_are_exact() {
        let mut value = source_value();
        value["participants"]
            .as_array_mut()
            .expect("participants")
            .reverse();
        assert_eq!(
            read_participant_set(&canonical_bytes(&value))
                .expect_err("reordered participants")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        let first_key = value["participants"][0]["authenticationKeyRef"].clone();
        value["participants"][1]["authenticationKeyRef"] = first_key;
        assert_eq!(
            read_participant_set(&canonical_bytes(&value))
                .expect_err("duplicate key")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["participants"][0]["role"] = json!("operator");
        assert_eq!(
            read_participant_set(&canonical_bytes(&value))
                .expect_err("role alias")
                .code(),
            ArchiveObjectErrorCode::UnsupportedProfile
        );
    }

    #[test]
    fn participant_cardinality_is_bounded_and_nonempty() {
        let mut value = source_value();
        value["participants"] = json!([]);
        assert_eq!(
            read_participant_set(&canonical_bytes(&value))
                .expect_err("empty roster")
                .code(),
            ArchiveObjectErrorCode::FormatInvalid
        );

        let participant = source_value()["participants"][0].clone();
        value["participants"] = Value::Array(vec![participant; MAXIMUM_PARTICIPANTS + 1]);
        assert_eq!(
            read_participant_set(&canonical_bytes(&value))
                .expect_err("over limit")
                .code(),
            ArchiveObjectErrorCode::ResourceLimit
        );
    }
}
