use std::fs;
use std::path::{Path, PathBuf};

use qvault_core::carrier::{
    read_qvcl, read_qvcs_structure, read_qvct, read_qvfr, read_qvic, read_qvrp, read_qvsh,
    representation_entry_digest, verify_qvcl, verify_qvic, write_qvcl, write_qvct, write_qvfr_set,
    write_qvic, write_qvrp, write_qvsh_set, CarrierError, CarrierErrorCode, QvicCarrier,
};
use qvault_core::hash::sha3_512;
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

fn parse(file: &str, bytes: &[u8]) -> Result<(), CarrierErrorCode> {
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
fn rust_writes_every_shared_qvsh_and_qvfr_math_frame_byte_for_byte() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/mathematics.kat.json");
    let corpus: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let number = |value: &Value| u8::try_from(value.as_u64().unwrap()).unwrap();
    for case in corpus["shamir"]["qvshCases"].as_array().unwrap() {
        let secret: [u8; 32] = hex::decode(case["secretHex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let coefficients: Vec<u8> = case["coefficientRowsHex"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|row| hex::decode(row.as_str().unwrap()).unwrap())
            .collect();
        let frames = write_qvsh_set(
            &secret,
            number(&case["threshold"]),
            number(&case["shareCount"]),
            |output| {
                output.copy_from_slice(&coefficients);
                Ok(())
            },
        )
        .unwrap();
        let expected: Vec<&str> = case["shares"]
            .as_array()
            .unwrap()
            .iter()
            .map(|share| share["wireHex"].as_str().unwrap())
            .collect();
        let written: Vec<String> = frames.iter().map(hex::encode).collect();
        assert_eq!(written, expected, "{}", case["caseId"]);
    }
    for case in corpus["erasure"]["qvfrCases"].as_array().unwrap() {
        let source = hex::decode(case["originalHex"].as_str().unwrap()).unwrap();
        let frames = write_qvfr_set(
            &source,
            number(&case["recoveryCount"]),
            number(&case["fragmentCount"]),
            || false,
        )
        .unwrap();
        let expected: Vec<&str> = case["fragments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|fragment| fragment["frameHex"].as_str().unwrap())
            .collect();
        let written: Vec<String> = frames.iter().map(hex::encode).collect();
        assert_eq!(written, expected, "{}", case["caseId"]);
    }
}

#[test]
fn rust_rewrites_the_shared_qvrp_frames_from_their_manifest_and_entries() {
    for file in ["qvrp-positive.qvrp", "qvrp-stream-multi-positive.qvrp"] {
        let bytes = fs::read(corpus_root().join(file)).unwrap();
        let parsed = read_qvrp(&bytes).unwrap();
        let written = write_qvrp(&parsed.manifest, &parsed.entries).unwrap();
        assert_eq!(written.as_slice(), bytes.as_slice(), "{file}");
        for (entry, listed) in parsed
            .entries
            .iter()
            .zip(parsed.manifest["entries"].as_array().unwrap())
        {
            assert_eq!(
                hex::encode(representation_entry_digest(entry).unwrap()),
                listed["digest"]["digestValue"]
            );
        }
        // An entry that differs from its manifest digest is refused by the readback.
        let target = parsed
            .entries
            .iter()
            .position(|entry| !entry.is_empty())
            .unwrap();
        let mut altered = parsed.entries[target].to_vec();
        altered[0] ^= 1;
        let mut entries = parsed.entries.clone();
        entries[target] = &altered;
        assert_eq!(
            write_qvrp(&parsed.manifest, &entries).unwrap_err().code(),
            CarrierErrorCode::FixityFailed
        );
        assert_eq!(
            write_qvrp(&parsed.manifest, &entries[1..])
                .unwrap_err()
                .code(),
            CarrierErrorCode::FormatInvalid
        );
    }
    let parsed_bytes = fs::read(corpus_root().join("qvrp-positive.qvrp")).unwrap();
    let parsed = read_qvrp(&parsed_bytes).unwrap();
    let oversized = vec![0_u8; 8 * 1024 * 1024];
    assert_eq!(
        write_qvrp(&parsed.manifest, &[&oversized])
            .unwrap_err()
            .code(),
        CarrierErrorCode::ResourceLimit
    );
}

fn be(bytes: &[u8], at: usize, width: usize) -> usize {
    bytes[at..at + width]
        .iter()
        .fold(0, |value, byte| (value << 8) | usize::from(*byte))
}

/// Every transparent kit capsule of the shared corpora is rewritten byte for byte from its
/// parts: the closure carrier from its closure, snapshot and records, the inner capsule from
/// its descriptor, share, closure carrier and fragment, and the carrier around it.
#[test]
fn rust_rewrites_every_shared_transparent_capsule_from_its_parts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2");
    let mut rewritten = 0;
    for directory in fs::read_dir(&root).unwrap() {
        let directory = directory.unwrap().path();
        if !directory.is_dir() {
            continue;
        }
        for file in fs::read_dir(&directory).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_none_or(|extension| extension != "qvct") {
                continue;
            }
            let bytes = fs::read(&path).unwrap();
            let Ok(_) = read_qvct(&bytes) else { continue };
            let inner = &bytes[16..];
            if verify_qvic(inner, || false).is_err() {
                continue;
            }
            let descriptor_end = 32 + be(inner, 8, 4);
            let share_end = descriptor_end + be(inner, 12, 2);
            let closure_end = share_end + be(inner, 16, 8);
            let closure = &inner[share_end..closure_end];
            let (closure_length, snapshot_length) = (be(closure, 8, 4), be(closure, 12, 4));
            let mut records = Vec::new();
            let mut offset = 28 + closure_length + snapshot_length;
            while offset < closure.len() {
                let length = be(closure, offset, 8);
                records.push(&closure[offset + 8..offset + 8 + length]);
                offset += 8 + length;
            }
            assert_eq!(
                write_qvcl(
                    &closure[28..28 + closure_length],
                    &closure[28 + closure_length..28 + closure_length + snapshot_length],
                    &records,
                )
                .unwrap(),
                closure,
                "{path:?} closure"
            );
            let written = write_qvic(
                &inner[32..descriptor_end],
                inner[descriptor_end..share_end].try_into().unwrap(),
                closure,
                &inner[closure_end..],
                QvicCarrier::Transparent,
            )
            .unwrap();
            assert_eq!(written.as_slice(), inner, "{path:?} inner");
            assert_eq!(write_qvct(&written).unwrap().as_slice(), bytes.as_slice());
            rewritten += 1;
        }
    }
    assert!(rewritten >= 28, "{rewritten}");
}

#[test]
fn writers_refuse_bad_geometry_and_oversized_or_cancelled_work_before_output() {
    let refused = |code| move |error: CarrierError| assert_eq!(error.code(), code);
    let random = |output: &mut [u8]| {
        output.fill(7);
        Ok(())
    };
    for (threshold, count) in [(1, 3), (3, 3), (4, 3)] {
        write_qvsh_set(&[1; 32], threshold, count, random)
            .map(drop)
            .unwrap_or_else(refused(CarrierErrorCode::FormatInvalid));
    }
    // A randomness failure is returned as is and no share is written.
    write_qvsh_set(&[1; 32], 2, 3, |_| {
        Err(CarrierError::new(CarrierErrorCode::Cancelled))
    })
    .map(drop)
    .unwrap_or_else(refused(CarrierErrorCode::Cancelled));
    assert_eq!(
        write_qvsh_set(&[1; 32], 16, 255, random).unwrap().len(),
        255
    );
    for (k, n) in [(1, 3), (3, 3)] {
        write_qvfr_set(&[1; 10], k, n, || false)
            .map(drop)
            .unwrap_or_else(refused(CarrierErrorCode::FormatInvalid));
    }
    write_qvfr_set(&[], 2, 3, || false)
        .map(drop)
        .unwrap_or_else(refused(CarrierErrorCode::FormatInvalid));
    // One fragment frame above 1 MiB, or all bodies above 9 MiB, is refused before encoding.
    write_qvfr_set(&vec![0; 2 * 1024 * 1024 + 1], 2, 3, || panic!("encoded"))
        .map(drop)
        .unwrap_or_else(refused(CarrierErrorCode::ResourceLimit));
    write_qvfr_set(&vec![0; 1024 * 1024], 2, 20, || panic!("encoded"))
        .map(drop)
        .unwrap_or_else(refused(CarrierErrorCode::ResourceLimit));
    write_qvfr_set(&[1; 10], 2, 3, || true)
        .map(drop)
        .unwrap_or_else(refused(CarrierErrorCode::Cancelled));
}

#[test]
fn parsed_carriers_preserve_the_disabled_status_boundary() {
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
            assert_eq!(verified.breadth_first_trace.len(), 4);
            assert_eq!(verified.topological_trace.len(), 4);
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
            .join("tests/data/corpus/v3/m2/qvcl-graph/four-root-dag.qvcl"),
    )
    .unwrap();
    assert_eq!(
        verify_qvcl(&bytes, || true).unwrap_err().code(),
        CarrierErrorCode::Cancelled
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
        CarrierErrorCode::Cancelled
    );
}
