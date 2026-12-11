//! The shared, contract-derived mutation operations (contract 9.4) against the Rust structural readers. The
//! operations file is byte-identical to the JavaScript repository's `tests/data/v3-mutation-operations.json` and
//! pinned by the same SHA3-512; every operation names the result classes the contract allows for it, never taken
//! from either reader. A mutant is accepted only where `allowed` contains `accepted`, and is otherwise refused with
//! a class in `allowed`. Nothing here changes a reader: a disagreement is a finding for the owner. The outcomes file
//! (also byte-identical to the JavaScript repository's, and pinned) is only a parity record: it freezes what the
//! JavaScript reader does with every operation, and the Rust readers must do exactly the same.
use std::collections::BTreeMap;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use qvault_core::bytes::from_hex;
use qvault_core::carrier::{
    read_qvcl, read_qvcs_structure, read_qvct, read_qvfr, read_qvic, read_qvrp, read_qvsh,
};
use qvault_core::hash::sha3_512_hex;
use serde_json::Value;

/// SHA3-512 of the operations file; the JavaScript test pins the same constant.
const OPERATIONS_SHA3_512: &str = "9a6b18b68155eba749cb7b108c11b48a170c64197421c81a663387c7a8bdaf4e1007ce0dec7d72df07d4e1866c4151167d2f6f925830a3230e51da51ffd2b4e9";

/// SHA3-512 of the outcomes file; the JavaScript test pins the same constant.
const OUTCOMES_SHA3_512: &str = "a723a411e2f3326148b1661d1b69248bf688c4cb4b193e198e02673ca00bb5589873466880c8a26660e123975fbf15ed4d14aa337c176a493d48a5bfb28e01f2";

/// Operations per source file, as the JavaScript test counts them.
const OPERATION_COUNTS: [(&str, usize); 8] = [
    ("qvsh-positive.qvsh", 159),
    ("qvfr-positive.qvfr", 226),
    ("qvrp-positive.qvrp", 208),
    ("qvrp-stream-multi-positive.qvrp", 209),
    ("qvcl-positive.qvcl", 227),
    ("qvic-positive.qvic", 230),
    ("qvct-positive.qvct", 176),
    ("qvcs-positive.qvcs", 297),
];

fn data() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data"))
}

fn text<'a>(operation: &'a Value, field: &str) -> &'a str {
    operation[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field}"))
}

fn number(operation: &Value, field: &str) -> usize {
    usize::try_from(
        operation[field]
            .as_u64()
            .unwrap_or_else(|| panic!("{field}")),
    )
    .expect("operation number")
}

/// One operation applied to the original bytes: `flip` xors `mask` into the byte at `offset`; `set` overwrites
/// bytes at `offset` with `hex`; `truncate` keeps the first `length` bytes; `append` adds `hex`.
fn apply(operation: &Value, original: &[u8]) -> Vec<u8> {
    let mut bytes = original.to_vec();
    match text(operation, "op") {
        "flip" => {
            bytes[number(operation, "offset")] ^=
                u8::try_from(number(operation, "mask")).expect("mask");
        }
        "set" => {
            let value = from_hex(text(operation, "hex")).expect("hexadecimal value");
            let offset = number(operation, "offset");
            bytes[offset..offset + value.len()].copy_from_slice(&value);
        }
        "truncate" => bytes.truncate(number(operation, "length")),
        "append" => bytes.extend(from_hex(text(operation, "hex")).expect("hexadecimal value")),
        other => panic!("unknown mutation operation {other}"),
    }
    bytes
}

/// The class of a refusal, or `None` when the reader accepted the bytes.
fn refusal(source: &str, bytes: &[u8]) -> Option<&'static str> {
    let code = |error: qvault_core::carrier::CarrierError| error.code().as_str();
    match source.rsplit('.').next().expect("extension") {
        "qvsh" => read_qvsh(bytes).err().map(code),
        "qvfr" => read_qvfr(bytes).err().map(code),
        "qvrp" => read_qvrp(bytes).err().map(code),
        "qvcl" => read_qvcl(bytes).err().map(code),
        "qvic" => read_qvic(bytes).err().map(code),
        "qvct" => read_qvct(bytes).err().map(code),
        "qvcs" => read_qvcs_structure(bytes).err().map(code),
        other => panic!("no reader for .{other}"),
    }
}

#[test]
fn the_operations_file_is_the_pinned_shared_test_data() {
    let bytes = fs::read(data().join("v3-mutation-operations.json")).expect("operations file");
    assert_eq!(sha3_512_hex(&bytes), OPERATIONS_SHA3_512);
    let file: Value = serde_json::from_slice(&bytes).expect("operations JSON");
    let mut keys: Vec<&String> = file.as_object().expect("object").keys().collect();
    keys.sort();
    assert_eq!(keys, ["format", "operations", "seed"]);
    assert_eq!(file["format"], "quantum-vault-v3-mutation-operations/v1");
    assert_eq!(file["seed"], 2_654_435_769_u64);
}

/// The pinned outcome of every operation, by id.
fn pinned_outcomes() -> BTreeMap<String, String> {
    let file: Value = serde_json::from_slice(
        &fs::read(data().join("v3-mutation-outcomes.json")).expect("outcomes file"),
    )
    .expect("outcomes JSON");
    file["outcomes"]
        .as_object()
        .expect("outcomes")
        .iter()
        .map(|(id, outcome)| (id.clone(), outcome.as_str().expect("outcome").to_owned()))
        .collect()
}

#[test]
fn the_outcomes_file_is_the_pinned_parity_record_of_these_operations_and_this_corpus() {
    let bytes = fs::read(data().join("v3-mutation-outcomes.json")).expect("outcomes file");
    assert_eq!(sha3_512_hex(&bytes), OUTCOMES_SHA3_512);
    let file: Value = serde_json::from_slice(&bytes).expect("outcomes JSON");
    let mut keys: Vec<&String> = file.as_object().expect("object").keys().collect();
    keys.sort();
    assert_eq!(keys, ["format", "operations", "outcomes", "sources"]);
    assert_eq!(file["format"], "quantum-vault-v3-mutation-outcomes/v1");
    assert_eq!(file["operations"], OPERATIONS_SHA3_512);
    let operations = fs::read(data().join("v3-mutation-operations.json")).expect("operations file");
    assert_eq!(file["operations"], sha3_512_hex(&operations));
    let corpus = data().join("corpus/v3/m2/structural-readers");
    let sources = file["sources"].as_object().expect("sources");
    let mut names: Vec<&str> = sources.keys().map(String::as_str).collect();
    names.sort_unstable();
    let mut expected: Vec<&str> = OPERATION_COUNTS.iter().map(|(name, _)| *name).collect();
    expected.sort_unstable();
    assert_eq!(names, expected);
    for (name, digest) in sources {
        let original = fs::read(corpus.join(name)).expect("corpus file");
        assert_eq!(
            digest.as_str(),
            Some(sha3_512_hex(&original).as_str()),
            "{name}"
        );
    }
    let operations: Value = serde_json::from_slice(&operations).expect("operations JSON");
    let ids: Vec<&str> = operations["operations"]
        .as_array()
        .expect("operations")
        .iter()
        .map(|operation| text(operation, "id"))
        .collect();
    let mut pinned: Vec<String> = pinned_outcomes().into_keys().collect();
    let mut wanted: Vec<String> = ids.iter().map(|id| (*id).to_owned()).collect();
    pinned.sort_unstable();
    wanted.sort_unstable();
    assert_eq!(pinned, wanted, "one pinned outcome per operation");
}

#[test]
fn every_shared_mutant_is_accepted_only_where_the_contract_leaves_bytes_free() {
    let file: Value = serde_json::from_slice(
        &fs::read(data().join("v3-mutation-operations.json")).expect("operations file"),
    )
    .expect("operations JSON");
    let operations = file["operations"].as_array().expect("operations");
    let corpus = data().join("corpus/v3/m2/structural-readers");
    let pinned = pinned_outcomes();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut rejected: BTreeMap<String, usize> = BTreeMap::new();
    let mut disagreements = Vec::new();
    for operation in operations {
        let source = text(operation, "source");
        let id = text(operation, "id");
        let original = fs::read(corpus.join(source)).expect("corpus file");
        assert_eq!(
            refusal(source, &original),
            None,
            "{source}: the positive vector parses"
        );
        *counts.entry(source.to_owned()).or_default() += 1;
        let mutant = apply(operation, &original);
        assert_ne!(mutant, original, "{id} changes nothing");
        let allowed: Vec<&str> = operation["allowed"]
            .as_array()
            .expect("allowed")
            .iter()
            .map(|class| class.as_str().expect("class"))
            .collect();
        let outcome = match catch_unwind(AssertUnwindSafe(|| refusal(source, &mutant))) {
            Err(_) => {
                disagreements.push(format!("{id}: the reader panicked"));
                continue;
            }
            Ok(outcome) => outcome.unwrap_or("accepted"),
        };
        if !allowed.contains(&outcome) {
            let what = if outcome == "accepted" {
                "accepted".to_owned()
            } else {
                format!("gave {outcome}")
            };
            disagreements.push(format!("{id}: {what}, the contract allows {allowed:?}"));
        } else if outcome != "accepted" {
            *rejected.entry(source.to_owned()).or_default() += 1;
        }
        match pinned.get(id) {
            Some(expected) if expected == outcome => {}
            Some(expected) => disagreements.push(format!(
                "{id}: gave {outcome}, the pinned outcome is {expected}"
            )),
            None => disagreements.push(format!("{id}: no pinned outcome")),
        }
    }
    assert!(
        disagreements.is_empty(),
        "{} disagreements: {disagreements:#?}",
        disagreements.len()
    );
    for (source, expected) in OPERATION_COUNTS {
        assert_eq!(
            counts.get(source),
            Some(&expected),
            "{source}: the number of operations"
        );
        assert!(
            rejected.get(source).copied().unwrap_or(0) > 40,
            "{source}: too few rejections"
        );
    }
    assert_eq!(counts.len(), OPERATION_COUNTS.len());
}
