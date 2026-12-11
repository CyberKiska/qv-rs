use serde_json::Value;

use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, SIGNATURE_REQUEST_MATCH,
};

use super::common::{
    any_typed_reference, decode_archive_object, fail, member, require_exact_object_fields,
    require_exact_string, require_exact_u64, string_member, typed_reference, ArchiveObjectError,
    ArchiveObjectErrorCode, ArchiveObjectLimits, ArchiveObjectResult, TypedReference, STATUS,
};

pub const SCHEMA: &str = "quantum-vault-signature-input/v3";
pub const VERSION: u64 = 3;
pub const SIGNATURE_SUITE_ID: &str = "ML-DSA-87-FIPS204-PURE-v1";
pub const SLH_DSA_SIGNATURE_SUITE_ID: &str = "SLH-DSA-SHA2-256s-FIPS205-PURE-v1";
pub const COMPOSITE_SIGNATURE_SUITE_ID: &str = "QV-QSIG-ML-DSA-87-SLH-DSA-SHA2-256s-PURE-v1";
pub const REQUEST_PROFILE_ID: &str = "QV-SIGNATURE-REQUEST-v1";

const REQUIRED_FIELDS: &[&str] = &[
    "authorizationContext",
    "formatGeneration",
    "purpose",
    "schema",
    "signatureSuite",
    "signerKeyRef",
    "target",
    "version",
];
const CONTEXT_FIELDS: &[&str] = &["actionContextRef", "governanceRootRef", "policyRef"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ContextExpectation {
    Null,
    Reference(&'static str),
    SameTarget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PurposeRow {
    purpose: &'static str,
    context_mode: &'static str,
    target_object_type: &'static str,
    action: ContextExpectation,
    policy: ContextExpectation,
    governance: ContextExpectation,
    eligibility: &'static str,
}

const PURPOSE_ROWS: &[PurposeRow] = &[
    PurposeRow {
        purpose: "archive-state-approval",
        context_mode: "governed",
        target_object_type: "archive-state",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Reference("archive-approval-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "continuity-result-ratification",
        context_mode: "governed",
        target_object_type: "continuity-statement",
        action: ContextExpectation::Reference("transformation-plan"),
        policy: ContextExpectation::Reference("action-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "crypto-policy-issuance",
        context_mode: "governed",
        target_object_type: "crypto-policy-snapshot",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Reference("crypto-policy-issuance-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "custody-capsule-acceptance",
        context_mode: "governed",
        target_object_type: "custody-capsule-acceptance",
        action: ContextExpectation::Reference("custody-activation-plan"),
        policy: ContextExpectation::Reference("custody-action-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "custody-capsule-acceptance",
        context_mode: "local-attribution",
        target_object_type: "custody-capsule-acceptance",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Null,
        governance: ContextExpectation::Null,
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "custody-ceremony-result-attestation",
        context_mode: "governed dealer-genesis",
        target_object_type: "custody-ceremony-result",
        action: ContextExpectation::Reference("custody-ceremony-plan"),
        policy: ContextExpectation::Reference("custody-action-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "custody-ceremony-result-attestation",
        context_mode: "governed state-rebind",
        target_object_type: "custody-ceremony-result",
        action: ContextExpectation::Reference("transformation-plan"),
        policy: ContextExpectation::Reference("custody-action-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "custody-ceremony-result-attestation",
        context_mode: "local-rostered",
        target_object_type: "custody-ceremony-result",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Null,
        governance: ContextExpectation::Null,
        eligibility: "proposed-disabled",
    },
    PurposeRow {
        purpose: "evidence-renewal-plan-authorization",
        context_mode: "governed",
        target_object_type: "evidence-renewal-request",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Reference("evidence-renewal-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "evidence-renewal-result-ratification",
        context_mode: "governed",
        target_object_type: "evidence-record",
        action: ContextExpectation::Reference("evidence-renewal-request"),
        policy: ContextExpectation::Reference("evidence-renewal-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "governance-root-issuance",
        context_mode: "genesis consistency only",
        target_object_type: "governance-root",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Null,
        governance: ContextExpectation::SameTarget,
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "governance-root-rotation",
        context_mode: "governed",
        target_object_type: "governance-root",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Reference("governance-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "governance-statement-issuance",
        context_mode: "governed",
        target_object_type: "governance-statement",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Reference("governance-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "recipient-route-acceptance",
        context_mode: "governed",
        target_object_type: "recipient-route-acceptance",
        action: ContextExpectation::Reference("transformation-plan"),
        policy: ContextExpectation::Reference("action-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "recipient-route-acceptance",
        context_mode: "local-attribution",
        target_object_type: "recipient-route-acceptance",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Null,
        governance: ContextExpectation::Null,
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "stewardship-decision-authorization",
        context_mode: "governed",
        target_object_type: "stewardship-decision",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Reference("stewardship-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "transformation-claim-attestation",
        context_mode: "governed",
        target_object_type: "transformation-attestation",
        action: ContextExpectation::Reference("continuity-statement"),
        policy: ContextExpectation::Reference("action-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
    PurposeRow {
        purpose: "transformation-plan-authorization",
        context_mode: "governed",
        target_object_type: "transformation-plan",
        action: ContextExpectation::Null,
        policy: ContextExpectation::Reference("action-policy"),
        governance: ContextExpectation::Reference("governance-root"),
        eligibility: "reserved-disabled",
    },
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureInput {
    pub authorization: &'static str,
    pub canonical_bytes: Vec<u8>,
    pub conforming_bytes_enabled: bool,
    pub context_mode: &'static str,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub purpose_eligibility: &'static str,
    pub release_eligible: bool,
    pub request_matching_digest: [u8; 64],
    pub request_matching_frame: Vec<u8>,
    pub request_matching_reference: TypedReference,
    pub signature_math: &'static str,
    pub signer_key_ref: TypedReference,
    pub status: &'static str,
    pub target: TypedReference,
    pub value: Value,
}

fn valid_ascii_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
}

fn context_matches(
    actual: &Option<TypedReference>,
    expected: ContextExpectation,
    target: &TypedReference,
) -> bool {
    match expected {
        ContextExpectation::Null => actual.is_none(),
        ContextExpectation::Reference(object_type) => actual
            .as_ref()
            .is_some_and(|reference| reference.object_type == object_type),
        ContextExpectation::SameTarget => actual.as_ref() == Some(target),
    }
}

fn resolve_purpose_row(
    purpose: &str,
    target: &TypedReference,
    action: &Option<TypedReference>,
    policy: &Option<TypedReference>,
    governance: &Option<TypedReference>,
) -> ArchiveObjectResult<PurposeRow> {
    if !PURPOSE_ROWS.iter().any(|row| row.purpose == purpose) {
        return fail(ArchiveObjectErrorCode::UnsupportedProfile);
    }
    let mut matches = PURPOSE_ROWS.iter().copied().filter(|row| {
        row.purpose == purpose
            && row.target_object_type == target.object_type
            && context_matches(action, row.action, target)
            && context_matches(policy, row.policy, target)
            && context_matches(governance, row.governance, target)
    });
    let selected = matches
        .next()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::RelationshipInvalid))?;
    if matches.next().is_some() {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    Ok(selected)
}

pub fn read_signature_input(bytes: &[u8]) -> ArchiveObjectResult<SignatureInput> {
    read_selected_signature_input(bytes, None)
}

pub(crate) fn read_selected_signature_input(
    bytes: &[u8],
    selector: Option<&str>,
) -> ArchiveObjectResult<SignatureInput> {
    let composite = selector == Some(COMPOSITE_SIGNATURE_SUITE_ID);
    let mut required = REQUIRED_FIELDS.to_vec();
    if selector.is_some() {
        required.push("continuityRecord");
    }
    if composite {
        required.push("componentSignerKeyRefs");
    }
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: if composite { 2 } else { 0 },
            maximum_bytes: 16_384,
            maximum_depth: if selector.is_some() { 5 } else { 3 },
            maximum_object_members: required.len(),
            maximum_string_utf8_bytes: 128,
        },
        &required,
    )?;
    let input = &decoded.value;
    require_exact_string(
        input,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(input, "version", VERSION)?;
    require_exact_u64(input, "formatGeneration", VERSION)?;
    let suite_id = string_member(input, "signatureSuite")?;
    if selector.is_some_and(|expected| expected != suite_id) {
        return fail(ArchiveObjectErrorCode::UnsupportedSuite);
    }
    match suite_id {
        SIGNATURE_SUITE_ID | SLH_DSA_SIGNATURE_SUITE_ID if !composite => {}
        COMPOSITE_SIGNATURE_SUITE_ID if composite => {
            let refs = input["componentSignerKeyRefs"]
                .as_array()
                .filter(|r| r.len() == 2)
                .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
            for reference in refs {
                typed_reference(reference, "public-key", false)?;
            }
        }
        _ => return fail(ArchiveObjectErrorCode::UnsupportedSuite),
    }
    let purpose = string_member(input, "purpose")?;
    if !valid_ascii_id(purpose) {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    let signer_key_ref = typed_reference(member(input, "signerKeyRef")?, "public-key", false)?
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let target = any_typed_reference(member(input, "target")?, false)?
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let context = member(input, "authorizationContext")?;
    require_exact_object_fields(context, CONTEXT_FIELDS)?;
    let action = any_typed_reference(member(context, "actionContextRef")?, true)?;
    let governance = any_typed_reference(member(context, "governanceRootRef")?, true)?;
    let policy = any_typed_reference(member(context, "policyRef")?, true)?;
    let row = if selector.is_some() {
        let record = &input["continuityRecord"];
        crate::v3::reshare::validate_record(
            record,
            crate::v3::reshare::RESHARE_QSIG_RECORD_PROFILE,
        )
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
        if purpose != "personal-reshare-continuity"
            || target.object_type != "custody-cohort"
            || input["target"] != record["successor"]["cohortRef"]
            || action.is_some()
            || policy.is_some()
            || governance.is_some()
        {
            return fail(ArchiveObjectErrorCode::RelationshipInvalid);
        }
        PurposeRow {
            purpose: "personal-reshare-continuity",
            context_mode: "independently-retained-owner",
            target_object_type: "custody-cohort",
            action: ContextExpectation::Null,
            policy: ContextExpectation::Null,
            governance: ContextExpectation::Null,
            eligibility: "reserved-disabled",
        }
    } else {
        resolve_purpose_row(purpose, &target, &action, &policy, &governance)?
    };

    let fields = [
        HashField {
            id: 1,
            value: HashFieldValue::AsciiId(REQUEST_PROFILE_ID),
        },
        HashField {
            id: 2,
            value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
        },
    ];
    let request_matching_frame = encode_hash_frame(SIGNATURE_REQUEST_MATCH, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let request_matching_digest = digest_hash_frame(SIGNATURE_REQUEST_MATCH, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(SignatureInput {
        authorization: if row.context_mode == "local-rostered" {
            "not-applicable"
        } else {
            "not-evaluated"
        },
        canonical_bytes: decoded.canonical_bytes,
        conforming_bytes_enabled: false,
        context_mode: row.context_mode,
        operationally_enabled: false,
        production_eligible: false,
        purpose_eligibility: row.eligibility,
        release_eligible: false,
        request_matching_digest,
        request_matching_frame,
        request_matching_reference: TypedReference::from_digest(
            SIGNATURE_REQUEST_MATCH.object_type(),
            &request_matching_digest,
        ),
        signature_math: "not-evaluated",
        signer_key_ref,
        status: STATUS,
        target,
        value: decoded.value,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SOURCE: &[u8] = br#"{"authorizationContext":{"actionContextRef":null,"governanceRootRef":null,"policyRef":null},"formatGeneration":3,"purpose":"custody-ceremony-result-attestation","schema":"quantum-vault-signature-input/v3","signatureSuite":"ML-DSA-87-FIPS204-PURE-v1","signerKeyRef":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1","objectType":"public-key"},"target":{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2","objectType":"custody-ceremony-result"},"version":3}"#;

    fn source_value() -> Value {
        serde_json::from_slice(SOURCE).expect("source JSON")
    }

    fn canonical(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("canonical ASCII test object")
    }

    fn reference(object_type: &str, byte: &str) -> Value {
        json!({
            "digestAlgorithm": "QV-DIGEST-SHA3-512-v1",
            "digestValue": byte.repeat(64),
            "objectType": object_type,
        })
    }

    #[test]
    fn request_matching_kat_matches_javascript_without_signature_or_authority_claims() {
        let result = read_signature_input(SOURCE).expect("valid signature input");
        assert_eq!(
            hex::encode(result.request_matching_digest),
            "d587bf7e41190aa5f6de0785ace16e86da58a04e2776b4499e7bc05e0fccc9e9927146b8f42b8f2412c76696e371159c5a684a0d8a12e3d997714aada344c296"
        );
        assert_eq!(result.context_mode, "local-rostered");
        assert_eq!(result.purpose_eligibility, "proposed-disabled");
        assert_eq!(result.authorization, "not-applicable");
        assert_eq!(result.signature_math, "not-evaluated");
        assert!(!result.conforming_bytes_enabled);
        assert!(!result.operationally_enabled);
    }

    #[test]
    fn exact_context_pattern_selects_one_row_without_fallback() {
        let mut input = source_value();
        input["authorizationContext"]["actionContextRef"] =
            reference("custody-ceremony-plan", "a1");
        input["authorizationContext"]["policyRef"] = reference("custody-action-policy", "b1");
        input["authorizationContext"]["governanceRootRef"] = reference("governance-root", "c1");
        let governed = read_signature_input(&canonical(&input)).expect("governed genesis");
        assert_eq!(governed.context_mode, "governed dealer-genesis");
        assert_eq!(governed.purpose_eligibility, "reserved-disabled");

        input["authorizationContext"]["policyRef"] = Value::Null;
        assert_eq!(
            read_signature_input(&canonical(&input))
                .expect_err("partial context")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
    }

    #[test]
    fn unknown_purpose_suite_alias_and_noncanonical_bytes_fail_closed() {
        let mut input = source_value();
        input["purpose"] = json!("generic-signature");
        assert_eq!(
            read_signature_input(&canonical(&input))
                .expect_err("unknown purpose")
                .code(),
            ArchiveObjectErrorCode::UnsupportedProfile
        );
        let mut input = source_value();
        input["signatureSuite"] = json!("ML-DSA-87");
        assert_eq!(
            read_signature_input(&canonical(&input))
                .expect_err("suite alias")
                .code(),
            ArchiveObjectErrorCode::UnsupportedSuite
        );
        assert_eq!(
            read_signature_input(br#"{ "version":3}"#)
                .expect_err("noncanonical")
                .code(),
            ArchiveObjectErrorCode::FormatInvalid
        );
    }

    #[test]
    fn same_target_is_exclusive_to_governance_genesis_consistency() {
        let mut input = source_value();
        input["purpose"] = json!("governance-root-issuance");
        input["target"] = reference("governance-root", "d1");
        input["authorizationContext"]["governanceRootRef"] = input["target"].clone();
        assert_eq!(
            read_signature_input(&canonical(&input))
                .expect("same target")
                .context_mode,
            "genesis consistency only"
        );
        input["authorizationContext"]["governanceRootRef"] = reference("governance-root", "e1");
        assert_eq!(
            read_signature_input(&canonical(&input))
                .expect_err("different root")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );
    }
}
