use qvault_core::manifest::jcs::canonicalize_json_to_bytes;
use qvault_core::manifest::strict_json::parse_json_bytes_strict;
use qvault_core::v3::qenc::{
    read_envelope_frame, read_payload_frame, QencErrorCode,
    PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES, STATUS,
};
use serde_json::Value;

const COMPOSITION_BYTES: &[u8] = include_bytes!("data/corpus/v3/crypto-suite/composition.kat.json");

fn corpus() -> Value {
    parse_json_bytes_strict(COMPOSITION_BYTES).expect("strict composition corpus")
}

fn expected_bytes(name: &str) -> Vec<u8> {
    hex::decode(
        corpus()["expected"][name]
            .as_str()
            .unwrap_or_else(|| panic!("missing expected {name}")),
    )
    .expect("lowercase corpus hex")
}

fn envelope_frame(document: &Value) -> Vec<u8> {
    let document = canonicalize_json_to_bytes(document).expect("canonical envelope");
    let mut output = Vec::with_capacity(12 + document.len());
    output.extend_from_slice(b"QVEN");
    output.extend_from_slice(&1_u16.to_be_bytes());
    output.extend_from_slice(&0_u16.to_be_bytes());
    output.extend_from_slice(&u32::try_from(document.len()).unwrap().to_be_bytes());
    output.extend_from_slice(&document);
    output
}

#[test]
fn rust_parser_matches_shared_payload_and_envelope_identities() {
    let payload = read_payload_frame(&expected_bytes("payloadFrameHex"), || false)
        .expect("closed payload frame");
    assert_eq!(payload.header.plaintext_length, 42);
    assert_eq!(payload.records.len(), 1);
    assert_eq!(payload.records[0].ciphertext.len(), 42);
    assert_eq!(payload.identity.object_type, "immutable-payload");
    assert_eq!(
        hex::encode(payload.identity.digest),
        corpus()["expected"]["payloadId"].as_str().unwrap()
    );

    let envelope = read_envelope_frame(&expected_bytes("envelopeFrameHex"), || false)
        .expect("closed envelope frame");
    assert_eq!(envelope.identity.object_type, "envelope");
    assert_eq!(
        hex::encode(envelope.identity.digest),
        corpus()["expected"]["envelopeId"].as_str().unwrap()
    );
    assert_eq!(STATUS, "exploratory-disabled");
}

#[test]
fn payload_parser_rejects_prefix_length_geometry_and_trailing_tamper() {
    let original = expected_bytes("payloadFrameHex");
    let header_length = u32::from_be_bytes(original[8..12].try_into().unwrap()) as usize;
    let record_offset = 24 + header_length;
    let cases = [
        (0, b'X'),
        (5, 2),
        (7, 1),
        (record_offset + 3, 1),
        (record_offset + 7, 41),
    ];
    for (offset, value) in cases {
        let mut altered = original.clone();
        altered[offset] = value;
        assert_eq!(
            read_payload_frame(&altered, || false)
                .expect_err("tampered payload")
                .code(),
            QencErrorCode::FormatInvalid
        );
    }
    let mut trailing = original;
    trailing.push(0);
    assert_eq!(
        read_payload_frame(&trailing, || false)
            .expect_err("trailing payload data")
            .code(),
        QencErrorCode::FormatInvalid
    );
}

#[test]
fn envelope_parser_rejects_noncanonical_unknown_and_duplicate_slots() {
    let original = expected_bytes("envelopeFrameHex");
    let mut noncanonical = Vec::with_capacity(original.len() + 1);
    noncanonical.extend_from_slice(&original[..12]);
    noncanonical.push(b' ');
    noncanonical.extend_from_slice(&original[12..]);
    let noncanonical_length = u32::try_from(noncanonical.len() - 12).unwrap();
    noncanonical[8..12].copy_from_slice(&noncanonical_length.to_be_bytes());
    assert_eq!(
        read_envelope_frame(&noncanonical, || false)
            .expect_err("noncanonical envelope")
            .code(),
        QencErrorCode::FormatInvalid
    );

    let parsed = read_envelope_frame(&original, || false).unwrap();
    let mut unknown = parsed.document.clone();
    unknown
        .as_object_mut()
        .unwrap()
        .insert("unknown".to_string(), Value::Bool(false));
    assert_eq!(
        read_envelope_frame(&envelope_frame(&unknown), || false)
            .expect_err("unknown envelope field")
            .code(),
        QencErrorCode::FormatInvalid
    );

    let mut duplicate = parsed.document;
    let slots = duplicate["manifest"]["slots"].as_array_mut().unwrap();
    slots.push(slots[0].clone());
    assert_eq!(
        read_envelope_frame(&envelope_frame(&duplicate), || false)
            .expect_err("duplicate slot")
            .code(),
        QencErrorCode::FormatInvalid
    );
}

#[test]
fn parsers_enforce_resource_limits_cancellation_and_normalized_errors() {
    let oversized = vec![0_u8; PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES + 1];
    let error = read_payload_frame(&oversized, || false).expect_err("payload limit");
    assert_eq!(error.code(), QencErrorCode::ResourceLimit);
    assert_eq!(error.to_string(), "V3 QENC resource limit exceeded");

    let mut checks = 0;
    let error = read_payload_frame(&expected_bytes("payloadFrameHex"), || {
        checks += 1;
        checks > 1
    })
    .expect_err("cancelled during records");
    assert_eq!(error.code(), QencErrorCode::Cancelled);
    assert!(!error.to_string().contains("secret"));

    let oversized_envelope = vec![0_u8; 1024 * 1024 + 13];
    assert_eq!(
        read_envelope_frame(&oversized_envelope, || false)
            .expect_err("envelope limit")
            .code(),
        QencErrorCode::ResourceLimit
    );
}
