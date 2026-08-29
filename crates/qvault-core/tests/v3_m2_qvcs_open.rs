use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use qvault_core::hash::sha3_512;
use qvault_core::v3::m2::{with_opened_qvcs, M2ErrorCode, QvcsCandidate, QvcsOpenCounters};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Corpus {
    candidate: Candidate,
    #[serde(rename = "innerCapsuleSha3_512")]
    inner_capsule_sha3_512: String,
    network_resolution_count: u64,
    status: String,
    vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Candidate {
    claimed_public_key_ref: TypedReference,
    kem_suite_id: String,
    key_object_generation: String,
    private_key_der_hex: String,
    private_key_encoding_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypedReference {
    digest_algorithm: String,
    digest_value: String,
    object_type: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    allocation_ceiling_bytes: u64,
    expected_inner_capsule_callback_count: u64,
    expected_work: Work,
    file: String,
    first_failing_stage: Option<u64>,
    outcome: String,
    public_error_class: Option<String>,
    #[serde(rename = "sha3_512")]
    sha3_512: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Work {
    carrier_decapsulation_calls: u64,
    #[serde(default)]
    gcm_decrypt_calls: u64,
    kmac256_calls: u64,
    pairwise_decapsulation_calls: u64,
    pairwise_encapsulation_calls: u64,
    preflight_calls: u64,
    seed_expand_calls: u64,
    #[serde(rename = "sha3_256Calls")]
    sha3_256_calls: u64,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/qvcs-open")
}

fn corpus() -> Corpus {
    serde_json::from_slice(&fs::read(root().join("index.json")).unwrap()).unwrap()
}

fn fixed<const N: usize>(hex_value: &str) -> [u8; N] {
    hex::decode(hex_value).unwrap().try_into().unwrap()
}

#[test]
fn independent_rust_opens_exact_javascript_qvcs_corpus() {
    let corpus = corpus();
    assert_eq!(corpus.status, "exploratory-disabled");
    assert_eq!(corpus.network_resolution_count, 0);
    assert_eq!(
        corpus.candidate.claimed_public_key_ref.digest_algorithm,
        "QV-DIGEST-SHA3-512-v1"
    );
    assert_eq!(
        corpus.candidate.claimed_public_key_ref.object_type,
        "public-key"
    );
    let private_key_der = hex::decode(&corpus.candidate.private_key_der_hex).unwrap();
    let candidate = QvcsCandidate {
        claimed_public_key_digest: fixed(&corpus.candidate.claimed_public_key_ref.digest_value),
        kem_suite_id: &corpus.candidate.kem_suite_id,
        key_object_generation: &corpus.candidate.key_object_generation,
        private_key_der: &private_key_der,
        private_key_encoding_id: &corpus.candidate.private_key_encoding_id,
    };
    for vector in corpus.vectors {
        let bytes = fs::read(root().join(&vector.file)).unwrap();
        assert_eq!(hex::encode(sha3_512(&bytes)), vector.sha3_512);
        assert!(bytes.len() as u64 <= vector.allocation_ceiling_bytes);
        let callback_count = Cell::new(0_u64);
        let mut counters = QvcsOpenCounters::default();
        let result = with_opened_qvcs(
            &bytes,
            &[candidate],
            || true,
            |inner, verified| {
                callback_count.set(callback_count.get() + 1);
                assert_eq!(hex::encode(sha3_512(inner)), corpus.inner_capsule_sha3_512);
                assert!(verified.stage9_eligible);
                assert!(!verified.plaintext_release_enabled);
            },
            &mut counters,
            || false,
        );
        assert_eq!(
            counters,
            QvcsOpenCounters {
                carrier_decapsulation_calls: vector.expected_work.carrier_decapsulation_calls,
                gcm_decrypt_calls: vector.expected_work.gcm_decrypt_calls,
                kmac256_calls: vector.expected_work.kmac256_calls,
                pairwise_decapsulation_calls: vector.expected_work.pairwise_decapsulation_calls,
                pairwise_encapsulation_calls: vector.expected_work.pairwise_encapsulation_calls,
                preflight_calls: vector.expected_work.preflight_calls,
                seed_expand_calls: vector.expected_work.seed_expand_calls,
                sha3_256_calls: vector.expected_work.sha3_256_calls,
            }
        );
        assert_eq!(
            callback_count.get(),
            vector.expected_inner_capsule_callback_count
        );
        if vector.outcome == "positive" {
            result.expect("shared positive QVCS");
            assert!(vector.first_failing_stage.is_none());
        } else {
            let error = result.expect_err("shared QVCS tamper vector");
            assert_eq!(error.code().as_str(), vector.public_error_class.unwrap());
            assert!(matches!(vector.first_failing_stage, Some(6 | 7)));
        }
    }
}

#[test]
fn rust_qvcs_rejects_cancel_and_bad_candidate_before_provider_work() {
    let corpus = corpus();
    let bytes = fs::read(root().join("positive.qvcs")).unwrap();
    let private_key_der = hex::decode(&corpus.candidate.private_key_der_hex).unwrap();
    let candidate = QvcsCandidate {
        claimed_public_key_digest: fixed(&corpus.candidate.claimed_public_key_ref.digest_value),
        kem_suite_id: &corpus.candidate.kem_suite_id,
        key_object_generation: &corpus.candidate.key_object_generation,
        private_key_der: &private_key_der,
        private_key_encoding_id: &corpus.candidate.private_key_encoding_id,
    };
    let mut counters = QvcsOpenCounters::default();
    let error = with_opened_qvcs(
        &bytes,
        &[candidate],
        || true,
        |_, _| panic!("cancelled open released an inner capsule"),
        &mut counters,
        || true,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::Cancelled);
    assert_eq!(counters, QvcsOpenCounters::default());

    let invalid = QvcsCandidate {
        private_key_der: &private_key_der[..85],
        ..candidate
    };
    let error = with_opened_qvcs(
        &bytes,
        &[invalid],
        || true,
        |_, _| panic!("invalid candidate released an inner capsule"),
        &mut counters,
        || false,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::PolicyIneligible);
    assert_eq!(counters.preflight_calls, 0);
    assert_eq!(counters.gcm_decrypt_calls, 0);
}
