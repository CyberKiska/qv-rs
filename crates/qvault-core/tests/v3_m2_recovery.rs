use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use qvault_core::hash::sha3_512;
use qvault_core::v3::m2::{
    read_qvrp, reconstruct_qvic_archive, M2ErrorCode, Stage11Counters, Stage11Limits,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Corpus {
    expected_entry_hex: String,
    network_resolution_count: u64,
    status: String,
    vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    allocation_ceiling_bytes: u64,
    capsules: Vec<Capsule>,
    expected_plaintext_callback_count: u64,
    expected_provider_work_count: u64,
    expected_state_ref: TypedReference,
    expected_work_count: u64,
    first_failing_stage: Option<u64>,
    outcome: String,
    public_error_class: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Capsule {
    file: String,
    #[serde(rename = "sha3_512")]
    sha3_512: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypedReference {
    digest_algorithm: String,
    digest_value: String,
    object_type: String,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/recovery-pipeline")
}

fn corpus() -> Corpus {
    serde_json::from_slice(&fs::read(root().join("index.json")).unwrap()).unwrap()
}

fn state_digest(reference: &TypedReference) -> [u8; 64] {
    assert_eq!(reference.digest_algorithm, "QV-DIGEST-SHA3-512-v1");
    assert_eq!(reference.object_type, "archive-state");
    hex::decode(&reference.digest_value)
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn independent_rust_stage11_consumes_exact_javascript_corpus() {
    let corpus = corpus();
    assert_eq!(corpus.status, "exploratory-disabled");
    assert_eq!(corpus.network_resolution_count, 0);
    let expected_entry = hex::decode(&corpus.expected_entry_hex).unwrap();
    for vector in corpus.vectors {
        let owned: Vec<Vec<u8>> = vector
            .capsules
            .iter()
            .map(|capsule| {
                let bytes = fs::read(root().join(&capsule.file)).unwrap();
                assert_eq!(hex::encode(sha3_512(&bytes)), capsule.sha3_512);
                assert!(bytes.len() as u64 <= vector.allocation_ceiling_bytes);
                bytes
            })
            .collect();
        let borrowed: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let mut counters = Stage11Counters::default();
        let result = reconstruct_qvic_archive(
            &borrowed,
            Stage11Limits {
                expected_state_digest: state_digest(&vector.expected_state_ref),
                maximum_rs_work_units: 64 * 1024 * 1024,
            },
            || true,
            |_| true,
            |plaintext, _, info| {
                assert!(info.stage11_complete);
                assert_eq!(info.provider_work_count, 8);
                let qvrp = read_qvrp(plaintext).expect("authenticated QVRP");
                assert_eq!(qvrp.entries, [expected_entry.as_slice()]);
            },
            &mut counters,
            || false,
        );
        assert_eq!(
            counters.rs_charged_work_units, vector.expected_work_count,
            "{}",
            vector.outcome
        );
        assert_eq!(
            counters.provider_work_count,
            vector.expected_provider_work_count
        );
        assert_eq!(
            counters.plaintext_callback_count,
            vector.expected_plaintext_callback_count
        );
        if vector.outcome == "positive" {
            result.expect("shared positive stage-11 vector");
            assert!(vector.first_failing_stage.is_none());
            assert!(vector.public_error_class.is_none());
        } else {
            assert_eq!(vector.first_failing_stage, Some(11));
            assert_eq!(
                result
                    .expect_err("shared negative stage-11 vector")
                    .code()
                    .as_str(),
                vector.public_error_class.as_deref().unwrap()
            );
        }
    }
}

#[test]
fn rust_stage11_cancellation_and_work_limit_release_no_plaintext() {
    let corpus = corpus();
    let vector = &corpus.vectors[0];
    let owned: Vec<Vec<u8>> = vector
        .capsules
        .iter()
        .map(|capsule| fs::read(root().join(&capsule.file)).unwrap())
        .collect();
    let borrowed: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let mut counters = Stage11Counters::default();
    let error = reconstruct_qvic_archive(
        &borrowed,
        Stage11Limits {
            expected_state_digest: state_digest(&vector.expected_state_ref),
            maximum_rs_work_units: u64::MAX,
        },
        || true,
        |_| true,
        |_, _, _| panic!("cancelled recovery released plaintext"),
        &mut counters,
        || true,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::Cancelled);
    assert_eq!(counters, Stage11Counters::default());

    let error = reconstruct_qvic_archive(
        &borrowed,
        Stage11Limits {
            expected_state_digest: state_digest(&vector.expected_state_ref),
            maximum_rs_work_units: vector.expected_work_count - 1,
        },
        || true,
        |_| true,
        |_, _, _| panic!("resource-limited recovery released plaintext"),
        &mut counters,
        || false,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::ResourceLimit);
    assert_eq!(counters.plaintext_callback_count, 0);
    assert_eq!(counters.provider_work_count, 0);
}

#[test]
fn rust_stage11_denial_precedes_matrix_shamir_provider_and_plaintext_work() {
    let corpus = corpus();
    let vector = &corpus.vectors[0];
    let owned: Vec<Vec<u8>> = vector
        .capsules
        .iter()
        .map(|capsule| fs::read(root().join(&capsule.file)).unwrap())
        .collect();
    let borrowed: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let authorization_count = Cell::new(0_u64);
    let mut counters = Stage11Counters::default();
    let error = reconstruct_qvic_archive(
        &borrowed,
        Stage11Limits {
            expected_state_digest: state_digest(&vector.expected_state_ref),
            maximum_rs_work_units: u64::MAX,
        },
        || {
            authorization_count.set(authorization_count.get() + 1);
            false
        },
        |_| panic!("denied recovery evaluated plaintext release policy"),
        |_, _, _| panic!("denied recovery released plaintext"),
        &mut counters,
        || false,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::PolicyIneligible);
    assert_eq!(authorization_count.get(), 1);
    assert_eq!(counters, Stage11Counters::default());
}
