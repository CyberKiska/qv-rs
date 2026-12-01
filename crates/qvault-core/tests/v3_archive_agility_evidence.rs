#![cfg(feature = "deterministic-test-vectors")]

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use qvault_core::hash::sha3_512_hex;
use qvault_core::v3::archive_objects::signature_input::{
    SCHEMA, SIGNATURE_SUITE_ID, SLH_DSA_SIGNATURE_SUITE_ID,
};
use qvault_core::v3::auth::qsig::{
    verify_matched_qsig_response, MatchedVerificationReport, QsigError, QsigErrorCode, QsigResult,
    HEADER_BYTES,
};
use qvault_core::v3::digest::DIGEST_ALGORITHM_ID;
use serde_json::{json, Value};

const FIXTURE: &[u8] = include_bytes!("data/archive-agility/and-policy-v1.json");
// Retained independently of the carrier and its embedded verification keys.
const POLICY_PIN: &str = "65e5090a733b194a6b624967b7c1b500c6dbbdd77aa8dc7d541d41d64cdc297f3f7a83403ef48d109adf8323edfa591f5a3be5e07b357915ceb2cf637ca1fbc7";
const SUITES: [&str; 2] = [SIGNATURE_SUITE_ID, SLH_DSA_SIGNATURE_SUITE_ID];

fn fixture() -> (Value, Vec<Vec<u8>>) {
    let fixture: Value = serde_json::from_slice(FIXTURE).expect("synthetic fixture");
    let carriers = fixture["carriersBase64"]
        .as_array()
        .expect("carrier list")
        .iter()
        .map(|s| STANDARD.decode(s.as_str().unwrap()).unwrap())
        .collect();
    (fixture["policy"].clone(), carriers)
}

fn reference(object_type: &str, digest: &str) -> Value {
    json!({"digestAlgorithm": DIGEST_ALGORITHM_ID, "digestValue": digest, "objectType": object_type})
}

fn policy_digest(policy: &Value) -> String {
    // All fields in this fixture are ASCII strings, arrays, objects or small integers.
    let mut bytes = b"QV-test-only-policy-ref/v1\0".to_vec();
    serde_json::to_writer(&mut bytes, policy).unwrap();
    sha3_512_hex(&bytes)
}

fn verify_component(carrier: &[u8], request: &[u8]) -> QsigResult<MatchedVerificationReport> {
    verify_matched_qsig_response(carrier, request, None)
}

// Test-only policy experiment. The caller supplies a retained policy pin and target.
fn verify_pair(
    policy: &Value,
    pin: &str,
    target: &Value,
    carriers: &[Vec<u8>],
    mut verify: impl FnMut(&[u8], &[u8]) -> QsigResult<MatchedVerificationReport>,
) -> Result<Vec<MatchedVerificationReport>> {
    ensure!(policy_digest(policy) == pin, "policy pin mismatch");
    ensure!(
        policy["rule"] == "ALL"
            && policy["domain"] == "QV-test-only-archive-coattestation"
            && policy["version"] == 1
            && policy["formatGeneration"] == 3
            && policy["purpose"] == "archive-state-approval",
        "unsupported policy"
    );
    let components = policy["components"]
        .as_array()
        .context("expected component list")?;
    ensure!(
        components.len() == 2 && carriers.len() == 2,
        "expected pair"
    );
    let mut reports = Vec::new();
    for ((component, suite), carrier) in components.iter().zip(SUITES).zip(carriers) {
        ensure!(
            component["signatureSuite"] == suite,
            "unsupported suite order"
        );
        let request = json!({
            "authorizationContext": {
                "actionContextRef": null,
                "governanceRootRef": reference("governance-root", &"22".repeat(64)),
                "policyRef": reference("archive-approval-policy", pin)
            },
            "formatGeneration": 3,
            "purpose": "archive-state-approval",
            "schema": SCHEMA,
            "signatureSuite": suite,
            "signerKeyRef": component["signerKeyRef"],
            "target": target,
            "version": 3
        });
        let report = verify(carrier, &serde_json::to_vec(&request)?)?;
        ensure!(
            report.request_matched && report.verification.valid,
            "invalid component"
        );
        reports.push(report);
    }
    Ok(reports)
}

#[test]
fn both_bound_signatures_verify_without_authorizing() {
    let (policy, carriers) = fixture();
    assert_eq!(policy["epoch"], 7);
    let target = reference("archive-state", &"11".repeat(64));
    let pair = verify_pair(&policy, POLICY_PIN, &target, &carriers, verify_component).unwrap();
    assert_eq!(pair.len(), 2);
    for report in pair {
        assert_eq!(report.verification.authorization_decision, "not-evaluated");
        assert_eq!(report.verification.signer_trust, "not-evaluated");
        assert!(!report.verification.valid_signature_can_authorize);
        assert!(!report.verification.production_eligible);
        assert!(!report.import_operationally_enabled);
    }
}

#[test]
fn policy_target_and_epoch_substitutions_reject() {
    let (mut policy, carriers) = fixture();
    let target = reference("archive-state", &"11".repeat(64));
    let other = reference("archive-state", &"33".repeat(64));
    let check = |policy: &Value, pin: &str, target: &Value| {
        verify_pair(policy, pin, target, &carriers, verify_component)
            .unwrap_err()
            .to_string()
    };
    let mismatch = QsigError::new(QsigErrorCode::RequestResponseMismatch).to_string();
    assert_eq!(check(&policy, POLICY_PIN, &other), mismatch);
    policy["epoch"] = json!(8);
    assert_eq!(check(&policy, POLICY_PIN, &target), "policy pin mismatch");
    // Simulate a genuinely updated local policy. Old evidence belongs to the old epoch.
    assert_eq!(check(&policy, &policy_digest(&policy), &target), mismatch);
    policy["epoch"] = json!(7);
    let mut other_key = policy.clone();
    other_key["components"][0]["signerKeyRef"]["digestValue"] = json!("33".repeat(64));
    assert_eq!(
        check(&other_key, POLICY_PIN, &target),
        "policy pin mismatch"
    );
    assert_eq!(
        check(&other_key, &policy_digest(&other_key), &target),
        mismatch
    );
    for (field, value) in [
        ("rule", json!("ANY")),
        ("domain", json!("other-protocol")),
        ("version", json!(2)),
        ("formatGeneration", json!(4)),
        ("purpose", json!("governance-root-issuance")),
    ] {
        let mut changed = policy.clone();
        changed[field] = value;
        assert_eq!(
            check(&changed, &policy_digest(&changed), &target),
            "unsupported policy"
        );
    }
    let components = policy["components"].as_array_mut().unwrap();
    components.push(components[0].clone());
    assert_eq!(
        check(&policy, &policy_digest(&policy), &target),
        "expected pair"
    );
}

#[test]
fn stripped_duplicate_swapped_or_invalid_signatures_reject() {
    let (policy, carriers) = fixture();
    let target = reference("archive-state", &"11".repeat(64));
    let rejected = |pair: &[Vec<u8>]| {
        verify_pair(&policy, POLICY_PIN, &target, pair, verify_component).is_err()
    };
    assert!(rejected(&carriers[..1]));
    assert!(rejected(&[
        carriers[0].clone(),
        carriers[1].clone(),
        carriers[0].clone()
    ]));
    assert!(rejected(&[carriers[0].clone(), carriers[0].clone()]));
    assert!(rejected(&[carriers[1].clone(), carriers[0].clone()]));
    for i in 0..2 {
        let mut corrupt = carriers.clone();
        let input = u32::from_be_bytes(corrupt[i][12..16].try_into().unwrap()) as usize;
        corrupt[i][HEADER_BYTES + input] ^= 1;
        assert!(rejected(&corrupt));
    }
}

#[test]
fn independently_valid_standalone_signature_cannot_replace_either_component() {
    let (policy, carriers) = fixture();
    let target = reference("archive-state", &"11".repeat(64));
    let standalone = [
        include_str!("data/corpus/v3/vectors/qsig/ml-dsa-87-node-24.20.0.json"),
        include_str!("data/corpus/v3/vectors/qsig/slh-dsa-sha2-256s-noble-0.7.0.json"),
    ];
    for (i, bytes) in standalone.iter().enumerate() {
        let vector: Value = serde_json::from_str(bytes).unwrap();
        let expected = &vector["expected"];
        let carrier = hex::decode(expected["carrierHex"].as_str().unwrap()).unwrap();
        let request = hex::decode(expected["signatureInputHex"].as_str().unwrap()).unwrap();
        assert!(
            verify_component(&carrier, &request)
                .unwrap()
                .verification
                .valid
        );
        let mut mixed = carriers.clone();
        mixed[i] = carrier;
        let error = verify_pair(&policy, POLICY_PIN, &target, &mixed, verify_component)
            .unwrap_err()
            .downcast::<QsigError>()
            .unwrap();
        assert_eq!(error.code(), QsigErrorCode::RequestResponseMismatch);
    }
}

#[test]
fn simulated_unavailable_verifier_cannot_count_as_a_valid_component() {
    let (policy, carriers) = fixture();
    let target = reference("archive-state", &"11".repeat(64));
    for unavailable in &carriers {
        let result = verify_pair(
            &policy,
            POLICY_PIN,
            &target,
            &carriers,
            |carrier, request| {
                if carrier == unavailable {
                    return Err(QsigError::new(QsigErrorCode::UnsupportedSuite));
                }
                verify_component(carrier, request)
            },
        );
        let error = result.unwrap_err().downcast::<QsigError>().unwrap();
        assert_eq!(error.code(), QsigErrorCode::UnsupportedSuite);
    }
}
