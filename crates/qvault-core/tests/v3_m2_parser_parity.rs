use std::fs;
use std::path::{Path, PathBuf};

use qvault_core::hash::sha3_512;
use qvault_core::v3::m2::{
    read_qvcl, read_qvcs_structure, read_qvct, read_qvfr, read_qvic, read_qvrp, read_qvsh,
    verify_qvcl, verify_qvic, M2ErrorCode,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    implementation_scope: String,
    later_phases_evaluated: bool,
    status: String,
    vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    allocation_ceiling_bytes: u64,
    expected_secret_provider_call_count: u64,
    expected_work_count: u64,
    file: String,
    first_failing_stage: Option<u64>,
    outcome: String,
    plaintext_callback_count: u64,
    public_error_class: Option<String>,
    #[serde(rename = "sha3_512")]
    sha3_512: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphIndex {
    implementation_scope: String,
    network_resolution_count: u64,
    status: String,
    vectors: Vec<Vector>,
}

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/structural-readers")
}

fn parse(file: &str, bytes: &[u8]) -> Result<(), M2ErrorCode> {
    let result = if file.ends_with(".qvrp") {
        read_qvrp(bytes).map(|_| ())
    } else if file.ends_with(".qvsh") {
        read_qvsh(bytes).map(|_| ())
    } else if file.ends_with(".qvfr") {
        read_qvfr(bytes).map(|_| ())
    } else if file.ends_with(".qvcl") {
        read_qvcl(bytes).map(|_| ())
    } else if file.ends_with(".qvic") {
        read_qvic(bytes).map(|_| ())
    } else if file.ends_with(".qvct") {
        read_qvct(bytes).map(|_| ())
    } else {
        read_qvcs_structure(bytes).map(|_| ())
    };
    result.map_err(|error| error.code())
}

#[test]
fn exact_javascript_structural_corpus_has_identical_rust_outcomes() {
    let root = corpus_root();
    let index: Index = serde_json::from_slice(&fs::read(root.join("index.json")).unwrap()).unwrap();
    assert_eq!(index.status, "exploratory-disabled");
    assert_eq!(
        index.implementation_scope,
        "standalone-structural-framing-only"
    );
    assert!(!index.later_phases_evaluated);
    for vector in index.vectors {
        let bytes = fs::read(root.join(&vector.file)).unwrap();
        assert_eq!(hex::encode(sha3_512(&bytes)), vector.sha3_512);
        assert!(
            vector.allocation_ceiling_bytes >= bytes.len() as u64 || vector.outcome != "positive"
        );
        assert_eq!(vector.expected_secret_provider_call_count, 0);
        assert_eq!(vector.expected_work_count, 0);
        assert_eq!(vector.plaintext_callback_count, 0);
        let outcome = parse(&vector.file, &bytes);
        if vector.outcome == "positive" {
            outcome.expect("shared positive vector");
            assert!(vector.first_failing_stage.is_none());
            assert!(vector.public_error_class.is_none());
        } else {
            let code = outcome.expect_err("shared negative vector");
            assert_eq!(Some(code.as_str().to_owned()), vector.public_error_class);
            assert!(vector.first_failing_stage.is_some());
        }
    }
}

#[test]
fn rust_independently_reads_every_shared_qvsh_and_qvfr_math_frame() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/mathematics.kat.json");
    let corpus: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    for case in corpus["shamir"]["qvshCases"].as_array().unwrap() {
        for share in case["shares"].as_array().unwrap() {
            let bytes = hex::decode(share["wireHex"].as_str().unwrap()).unwrap();
            let parsed = read_qvsh(&bytes).expect("shared QVSH frame");
            assert_eq!(
                u64::from(parsed.coordinate),
                share["coordinate"].as_u64().unwrap()
            );
            assert_eq!(hex::encode(parsed.evaluations), share["evaluationsHex"]);
            assert!(!parsed.conforming_bytes_enabled);
            assert!(!parsed.release_eligible);
        }
    }
    for case in corpus["erasure"]["qvfrCases"].as_array().unwrap() {
        for fragment in case["fragments"].as_array().unwrap() {
            let bytes = hex::decode(fragment["frameHex"].as_str().unwrap()).unwrap();
            let parsed = read_qvfr(&bytes).expect("shared QVFR frame");
            assert_eq!(
                u64::from(parsed.fragment_index),
                fragment["fragmentIndex"].as_u64().unwrap()
            );
            assert_eq!(parsed.block_count, case["blockCount"].as_u64().unwrap());
            assert_eq!(
                parsed.original_length,
                case["originalLength"].as_u64().unwrap()
            );
            assert!(!parsed.conforming_bytes_enabled);
            assert!(!parsed.release_eligible);
        }
    }
}

#[test]
fn parsed_carriers_preserve_the_exploratory_disabled_boundary() {
    let root = corpus_root();
    let qvrp_bytes = fs::read(root.join("qvrp-positive.qvrp")).unwrap();
    let qvrp = read_qvrp(&qvrp_bytes).unwrap();
    assert_eq!(qvrp.entries, [b"\x00\x80\xff".as_slice()]);
    assert!(!qvrp.production_eligible);
    let qvic_bytes = fs::read(root.join("qvic-positive.qvic")).unwrap();
    let qvic = read_qvic(&qvic_bytes).unwrap();
    assert!(qvic.standalone_framing_validated);
    assert!(!qvic.closure.inventory_identity_evaluated);
    assert!(!qvic.closure.graph_closure_evaluated);
    assert!(!qvic.ordered_joins_evaluated);
    assert!(!qvic.release_eligible);
    let qvct_bytes = fs::read(root.join("qvct-positive.qvct")).unwrap();
    let qvct = read_qvct(&qvct_bytes).unwrap();
    assert_eq!(qvct.disclosure, "complete-inner-capsule-public");
    assert!(!qvct.disclosure_floor_evaluated);
    assert!(!qvct.release_eligible);
    let qvcs_bytes = fs::read(root.join("qvcs-positive.qvcs")).unwrap();
    let qvcs = read_qvcs_structure(&qvcs_bytes).unwrap();
    assert_eq!(qvcs.records.len(), 1);
    assert_eq!(qvcs.records[0].ciphertext.len(), 65_536);
    assert_eq!(qvcs.provider_calls, 0);
    assert!(!qvcs.authenticated);
    assert!(!qvcs.plaintext_parsed);
    assert!(!qvcs.release_eligible);
}

#[test]
fn independent_rust_verifier_consumes_exact_qvcl_graph_corpus() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/qvcl-graph");
    let index: GraphIndex =
        serde_json::from_slice(&fs::read(root.join("index.json")).unwrap()).unwrap();
    assert_eq!(
        index.implementation_scope,
        "inventory-identity-and-closed-reference-graph"
    );
    assert_eq!(index.network_resolution_count, 0);
    assert_eq!(index.status, "exploratory-disabled");
    for vector in index.vectors {
        let bytes = fs::read(root.join(&vector.file)).unwrap();
        assert_eq!(hex::encode(sha3_512(&bytes)), vector.sha3_512);
        assert!(vector.allocation_ceiling_bytes >= bytes.len() as u64);
        assert_eq!(vector.expected_secret_provider_call_count, 0);
        assert_eq!(vector.plaintext_callback_count, 0);
        let outcome = verify_qvcl(&bytes, || false);
        if vector.outcome == "positive" {
            let verified = outcome.expect("shared positive graph vector");
            assert_eq!(
                verified.qvcl.records.len() as u64,
                vector.expected_work_count
            );
            assert_eq!(verified.breadth_first_trace.len(), 5);
            assert_eq!(verified.topological_trace.len(), 5);
            assert!(verified.inventory_identity_evaluated);
            assert!(verified.graph_closure_evaluated);
            assert!(!verified.plaintext_release_enabled);
            assert!(vector.first_failing_stage.is_none());
        } else {
            assert_eq!(
                outcome
                    .expect_err("shared negative graph vector")
                    .code()
                    .as_str(),
                vector.public_error_class.as_deref().unwrap()
            );
            assert_eq!(vector.first_failing_stage, Some(9));
        }
    }
}

#[test]
fn independent_rust_qvcl_verifier_cancels_before_work() {
    let bytes = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/corpus/v3/m2/qvcl-graph/five-root-dag.qvcl"),
    )
    .unwrap();
    assert_eq!(
        verify_qvcl(&bytes, || true).unwrap_err().code(),
        M2ErrorCode::Cancelled
    );
}

#[test]
fn independent_rust_verifier_consumes_exact_qvic_join_corpus() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/qvic-joins");
    let index: GraphIndex =
        serde_json::from_slice(&fs::read(root.join("index.json")).unwrap()).unwrap();
    assert_eq!(
        index.implementation_scope,
        "transparent-qvic-stage-9-ordered-joins"
    );
    assert_eq!(index.network_resolution_count, 0);
    assert_eq!(index.status, "exploratory-disabled");
    for vector in index.vectors {
        let bytes = fs::read(root.join(&vector.file)).unwrap();
        assert_eq!(hex::encode(sha3_512(&bytes)), vector.sha3_512);
        assert!(vector.allocation_ceiling_bytes >= bytes.len() as u64);
        assert_eq!(vector.expected_secret_provider_call_count, 0);
        assert_eq!(vector.plaintext_callback_count, 0);
        let outcome = verify_qvic(&bytes, || false);
        if vector.outcome == "positive" {
            let verified = outcome.expect("shared positive QVIC join vector");
            assert_eq!(
                verified.ordered_join_trace.len() as u64,
                vector.expected_work_count
            );
            assert_eq!(
                &verified.ordered_join_trace[..6],
                ["1.1", "2.1", "3.1", "3.2", "4.1", "5.1"]
            );
            assert!(verified.ordered_joins_evaluated);
            assert!(verified.stage9_eligible);
            assert!(!verified.plaintext_release_enabled);
        } else {
            assert_eq!(
                outcome
                    .expect_err("shared negative QVIC join vector")
                    .code()
                    .as_str(),
                vector.public_error_class.as_deref().unwrap()
            );
            assert_eq!(vector.first_failing_stage, Some(9));
        }
    }
}

#[test]
fn independent_rust_qvic_verifier_cancels_before_work() {
    let bytes = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/corpus/v3/m2/qvic-joins/personal-three-leaf.qvic"),
    )
    .unwrap();
    assert_eq!(
        verify_qvic(&bytes, || true).unwrap_err().code(),
        M2ErrorCode::Cancelled
    );
}
