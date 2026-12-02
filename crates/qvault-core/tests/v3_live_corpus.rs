use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use qvault_core::hash::{sha3_512, sha3_512_hex};
use qvault_core::manifest::strict_json::parse_json_bytes_strict;
use serde_json::Value;

const CORPUS_ROOT: &str = "tests/data/corpus/v3";
const INDEX_BYTES: &[u8] = include_bytes!("data/corpus/v3/index.json");
const INDEX_SHA3_512: &str = "86e1290cbb1f8e5fd172e483393645bd44a2598d64bf2a405a68774f3008e4f9dea8ce024254556257fe2a5ee146f98117b9e2f14a36ddc1929b0946d93440b3";
const RUST_HANDLER_TEST_TARGETS: &[(&str, &str)] = &[
    ("crypto-suite-composition", "v3_crypto_corpus.rs"),
    ("format-decoder", "v3_format_corpus.rs"),
    ("merkle", "v3_merkle_corpus.rs"),
    ("m2-qenc-records", "v3_m2_parser_parity.rs"),
    ("m2-qvcl-graph", "v3_m2_parser_parity.rs"),
    ("m2-qvic-joins", "v3_m2_parser_parity.rs"),
    ("m2-qvcs-open", "v3_m2_source_carriers.rs"),
    ("m2-sealed-recovery", "v3_m2_transactional_recovery.rs"),
    ("m2-recovery-pipeline", "v3_m2_transactional_recovery.rs"),
    ("m2-structural-readers", "v3_m2_parser_parity.rs"),
    ("ml-kem-key-object", "v3_crypto_corpus.rs"),
    ("preimage-identities", "v3_live_corpus.rs"),
    ("provider-public-kats", "v3_crypto_corpus.rs"),
    ("qsig", "v3_qsig_corpus.rs"),
    (
        "release-evidence-instances",
        "v3_release_evidence_corpus.rs",
    ),
];

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    value
        .get(name)
        .unwrap_or_else(|| panic!("missing corpus field {name}"))
}

fn string<'a>(value: &'a Value, name: &str) -> &'a str {
    field(value, name)
        .as_str()
        .unwrap_or_else(|| panic!("corpus field {name} must be a string"))
}

fn mirrored_path(repository_path: &str) -> PathBuf {
    const PREFIX: &str = "docs/schema/corpus/v3/";
    let relative = repository_path.strip_prefix(PREFIX).unwrap_or_else(|| {
        panic!("V3 corpus path is outside the public corpus: {repository_path}")
    });
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(CORPUS_ROOT)
        .join(relative)
}

fn parse_file(path: &Path) -> Value {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    parse_json_bytes_strict(&bytes)
        .unwrap_or_else(|error| panic!("strict JSON {}: {error}", path.display()))
}

fn u16_be(value: usize) -> [u8; 2] {
    u16::try_from(value)
        .expect("V3 test frame u16 geometry")
        .to_be_bytes()
}

fn encode_preimage_frame(kat: &Value) -> Vec<u8> {
    let purpose = string(kat, "purpose").as_bytes();
    let fields = field(kat, "fields")
        .as_array()
        .expect("preimage KAT fields must be an array");
    let generation = b"qv-v3";
    let profile = b"qv-hash-frame-v1";
    let mut frame = Vec::new();
    frame.extend_from_slice(b"QVHF");
    frame.extend_from_slice(&1_u16.to_be_bytes());
    for value in [generation.as_slice(), profile.as_slice(), purpose] {
        frame.extend_from_slice(&u16_be(value.len()));
        frame.extend_from_slice(value);
    }
    frame.extend_from_slice(&u16_be(fields.len()));
    let mut previous_id = 0_u16;
    for record in fields {
        let id = u16::try_from(
            field(record, "id")
                .as_u64()
                .expect("preimage field id must be unsigned"),
        )
        .expect("preimage field id must fit u16");
        assert!(
            id > previous_id,
            "preimage field IDs must be strictly increasing"
        );
        previous_id = id;
        let type_code = match string(record, "type") {
            "OCTETS" => 0x01,
            "ASCII_ID" => 0x02,
            "UINT64" => 0x03,
            "BOOLEAN" => 0x04,
            "NULL" => 0x05,
            "CANONICAL_JCS" => 0x06,
            other => panic!("unsupported preimage field type {other}"),
        };
        let bytes = hex::decode(string(record, "encodedValueHex"))
            .expect("preimage field bytes must be lowercase hexadecimal");
        frame.extend_from_slice(&id.to_be_bytes());
        frame.push(type_code);
        frame.push(0);
        frame.extend_from_slice(
            &u64::try_from(bytes.len())
                .expect("preimage field length must fit u64")
                .to_be_bytes(),
        );
        frame.extend_from_slice(&bytes);
    }
    frame
}

#[test]
fn shared_live_manifest_has_a_closed_offline_disabled_handler_inventory() {
    assert_eq!(sha3_512_hex(INDEX_BYTES), INDEX_SHA3_512);
    let index = parse_json_bytes_strict(INDEX_BYTES).expect("strict V3 corpus index");
    assert_eq!(string(&index, "format"), "quantum-vault-v3-corpus-index/v1");
    assert_eq!(
        string(&index, "status"),
        "partial-proposed-disabled-vectors"
    );
    let live = field(&index, "liveExecution");
    assert_eq!(
        string(live, "format"),
        "quantum-vault-v3-live-corpus-plan/v1"
    );
    assert_eq!(string(live, "networkPolicy"), "forbidden");
    assert_eq!(string(live, "status"), "exploratory-disabled");
    let handlers = field(live, "handlers")
        .as_array()
        .expect("live handlers must be an array");
    let ids: Vec<_> = handlers
        .iter()
        .map(|handler| string(handler, "id"))
        .collect();
    let registered_ids = RUST_HANDLER_TEST_TARGETS
        .iter()
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();
    assert_eq!(ids, registered_ids);
    assert_eq!(
        ids.iter().copied().collect::<BTreeSet<_>>().len(),
        ids.len()
    );
    for (_, target) in RUST_HANDLER_TEST_TARGETS {
        assert!(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join(target)
                .is_file(),
            "missing Rust live-handler test target {target}"
        );
    }

    for handler in handlers {
        let path = string(handler, "path");
        assert!(
            mirrored_path(path).is_file(),
            "missing mirrored vector {path}"
        );
        let lanes = field(handler, "resultLanes")
            .as_array()
            .expect("result lanes must be an array");
        assert!(
            !lanes.is_empty(),
            "{} has no result lanes",
            string(handler, "id")
        );
        assert!(lanes.iter().all(Value::is_string));
    }
}

#[test]
fn rust_reconstructs_and_hashes_all_twenty_one_shared_preimage_kats() {
    let index = parse_file(&mirrored_path("docs/schema/corpus/v3/preimages/index.json"));
    assert_eq!(
        string(&index, "format"),
        "quantum-vault-v3-preimage-vector-index/v1"
    );
    assert_eq!(string(&index, "status"), "proposed-disabled-groundwork");
    let vectors = field(&index, "vectors")
        .as_array()
        .expect("preimage vectors must be an array");
    assert_eq!(vectors.len(), 21);
    let mut ids = BTreeSet::new();
    for vector in vectors {
        let id = string(vector, "preimageId");
        assert!(ids.insert(id), "duplicate preimage vector {id}");
        for (path_field, digest_field) in
            [("katPath", "katSha3_512"), ("sourcePath", "sourceSha3_512")]
        {
            let bytes = fs::read(mirrored_path(string(vector, path_field)))
                .unwrap_or_else(|error| panic!("read {id}/{path_field}: {error}"));
            assert_eq!(sha3_512_hex(&bytes), string(vector, digest_field), "{id}");
        }
        let kat = parse_file(&mirrored_path(string(vector, "katPath")));
        assert_eq!(string(&kat, "format"), "quantum-vault-v3-preimage-kat/v1");
        assert_eq!(string(&kat, "preimageId"), id);
        assert_eq!(string(&kat, "preimageProfile"), "qv-hash-frame-v1");
        assert_eq!(string(&kat, "expectedDigestAlgorithm"), "SHA3-512");
        let frame = encode_preimage_frame(&kat);
        assert_eq!(
            hex::encode(&frame),
            string(&kat, "expectedFrameHex"),
            "{id}"
        );
        let digest = hex::encode(sha3_512(&frame));
        assert_eq!(digest, string(&kat, "expectedDigestValue"), "{id}");
        assert_eq!(digest, string(vector, "expectedDigestValue"), "{id}");
    }
}
