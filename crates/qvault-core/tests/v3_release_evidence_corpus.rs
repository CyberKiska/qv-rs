use qvault_core::hash::sha3_512_hex;
use qvault_core::manifest::strict_json::parse_json_bytes_strict;
use qvault_core::v3::release_evidence::{
    verify_release_evidence_carrier, ReleaseEvidenceErrorCode,
};

const CARRIER: &[u8] = include_bytes!("data/corpus/v3/release-evidence/positive.qvre");
const INDEX: &[u8] = include_bytes!("data/corpus/v3/release-evidence/index.json");

fn mutate(bytes: &[u8], mutation: &str) -> Vec<u8> {
    let mut output = bytes.to_vec();
    match mutation {
        "flip-first-magic-byte" => output[0] ^= 1,
        "increment-prefix-entry-count" => {
            let count = u32::from_be_bytes(output[12..16].try_into().expect("entry count"));
            output[12..16].copy_from_slice(&(count + 1).to_be_bytes());
        }
        "flip-final-payload-byte" => *output.last_mut().expect("carrier payload") ^= 1,
        "remove-final-byte" => {
            output.pop();
        }
        other => panic!("unsupported corpus mutation {other}"),
    }
    output
}

#[test]
fn rust_verifies_the_synthetic_release_evidence_carrier_and_transitive_closure() {
    let index = parse_json_bytes_strict(INDEX).expect("strict release-evidence index");
    assert_eq!(
        index["format"],
        "quantum-vault-v3-release-evidence-instance-index/v1"
    );
    assert_eq!(
        index["status"],
        "proposed-disabled-synthetic-test-data-not-release-evidence"
    );
    assert_eq!(
        sha3_512_hex(CARRIER),
        index["positive"]["carrierSha3_512"]
            .as_str()
            .expect("carrier digest")
    );
    let report = verify_release_evidence_carrier(CARRIER).expect("valid synthetic carrier");
    assert_eq!(report.entries, 24);
    assert_eq!(report.object_records, 10);
    assert_eq!(report.resource_records, 14);
    assert!(report.relationships_valid);
    assert!(!report.release_evidence_established);
    assert!(!report.conforming_v3_bytes_enabled);
    assert!(!report.production_eligible);
    assert_eq!(report.status, "exploratory-disabled");
}

#[test]
fn rust_matches_every_shared_release_evidence_rejection_code() {
    let index = parse_json_bytes_strict(INDEX).expect("strict release-evidence index");
    let cases = index["adversarialCases"]
        .as_array()
        .expect("release-evidence adversarial cases");
    assert_eq!(cases.len(), 4);
    for case in cases {
        let mutation = case["mutation"].as_str().expect("mutation");
        let expected = case["expectedCode"].as_str().expect("expected code");
        let error = verify_release_evidence_carrier(&mutate(CARRIER, mutation))
            .expect_err("adversarial carrier must fail");
        assert_eq!(error.code().as_str(), expected, "{mutation}");
    }
}

#[test]
fn carrier_bounds_and_version_fail_before_manifest_or_payload_processing() {
    assert_eq!(
        verify_release_evidence_carrier(b"QVRE")
            .expect_err("truncated prefix")
            .code(),
        ReleaseEvidenceErrorCode::Truncated
    );
    let mut version = CARRIER.to_vec();
    version[5] = 2;
    assert_eq!(
        verify_release_evidence_carrier(&version)
            .expect_err("unsupported version")
            .code(),
        ReleaseEvidenceErrorCode::UnsupportedVersion
    );
    let mut trailing = CARRIER.to_vec();
    trailing.push(0);
    assert_eq!(
        verify_release_evidence_carrier(&trailing)
            .expect_err("trailing bytes")
            .code(),
        ReleaseEvidenceErrorCode::Truncated
    );
}
