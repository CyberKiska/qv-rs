use qvault_core::hash::sha3_512_hex;
use qvault_core::manifest::strict_json::parse_json_bytes_strict;
use qvault_core::v3::format::{
    assert_closed_object, assert_supported_generation, decode_canonical_json, BoundedReader,
    DecoderErrorCode, DecoderResult, JsonDecoderLimits,
};
use serde_json::Value;

const CORPUS_BYTES: &[u8] = include_bytes!("data/corpus/v3/vectors/format-decoder.json");
const CORPUS_SHA3_512: &str = "91954fc7e119b88dffbd5a385184f3f34cf52b5243aaaf6288690197bc51b35e99be1a96ef6b067b04e7440308553cf5bf48feb2dc3d26c3c6167ec57069ab57";
const FRAME_MAGIC: &[u8] = b"QV3F";

fn required_field<'a>(value: &'a Value, name: &str) -> &'a Value {
    value
        .get(name)
        .unwrap_or_else(|| panic!("missing corpus field {name}"))
}

fn required_string<'a>(value: &'a Value, name: &str) -> &'a str {
    required_field(value, name)
        .as_str()
        .unwrap_or_else(|| panic!("corpus field {name} must be a string"))
}

fn decode_hex(value: &str) -> Vec<u8> {
    hex::decode(value).expect("corpus inputHex must be lowercase even-length hex")
}

fn option_u64(options: &Value, name: &str, default: u64) -> u64 {
    match options.get(name) {
        None => default,
        Some(Value::Number(value)) => value
            .as_u64()
            .unwrap_or_else(|| panic!("corpus option {name} must be an unsigned integer")),
        Some(Value::String(value)) => value
            .parse()
            .unwrap_or_else(|_| panic!("corpus option {name} must be an unsigned decimal string")),
        Some(_) => panic!("corpus option {name} has an invalid type"),
    }
}

fn option_usize(options: &Value, name: &str, default: usize) -> usize {
    usize::try_from(option_u64(options, name, default as u64))
        .unwrap_or_else(|_| panic!("corpus option {name} does not fit usize"))
}

fn execute_case(corpus_case: &Value) -> DecoderResult<()> {
    let input = decode_hex(required_string(corpus_case, "inputHex"));
    let kind = required_string(corpus_case, "kind");
    let options = required_field(corpus_case, "options");
    if matches!(kind, "canonical-json" | "canonical-generation") {
        let defaults = JsonDecoderLimits::default();
        let limits = JsonDecoderLimits {
            maximum_bytes: option_usize(options, "maximumBytes", defaults.maximum_bytes),
            maximum_depth: option_usize(options, "maximumDepth", defaults.maximum_depth),
            maximum_object_members: option_usize(
                options,
                "maximumObjectMembers",
                defaults.maximum_object_members,
            ),
            maximum_array_items: option_usize(
                options,
                "maximumArrayItems",
                defaults.maximum_array_items,
            ),
            maximum_string_utf8_bytes: option_usize(
                options,
                "maximumStringUtf8Bytes",
                defaults.maximum_string_utf8_bytes,
            ),
        };
        let decoded = decode_canonical_json(&input, limits)?;
        if kind == "canonical-generation" {
            assert_closed_object(&decoded.value, &["schema", "version"], &[])?;
            assert_supported_generation(&decoded.value, "example/v3", 3)?;
        }
        return Ok(());
    }
    if kind == "binary-frame" {
        let mut reader = BoundedReader::new(&input)?;
        reader.read_expected_bytes(FRAME_MAGIC)?;
        reader.read_supported_generation_u16_be(3)?;
        let payload_length =
            reader.read_bounded_length_u64_be(option_u64(options, "maximumPayloadBytes", 0))?;
        reader.read_bytes(payload_length)?;
        return reader.assert_exhausted();
    }
    panic!("unknown corpus case kind {kind}");
}

#[test]
fn mirrored_corpus_has_the_pinned_identity_and_disabled_status() {
    assert_eq!(sha3_512_hex(CORPUS_BYTES), CORPUS_SHA3_512);
    let corpus = parse_json_bytes_strict(CORPUS_BYTES).expect("strict corpus JSON");
    assert_eq!(
        required_string(&corpus, "format"),
        "quantum-vault-v3-format-decoder-corpus/v1"
    );
    assert_eq!(
        required_string(&corpus, "status"),
        "proposed-disabled-public-test-data"
    );
    assert_eq!(
        required_field(&corpus, "cases")
            .as_array()
            .expect("cases must be an array")
            .len(),
        23
    );
}

#[test]
fn rust_decoder_matches_every_shared_format_corpus_result() {
    let corpus = parse_json_bytes_strict(CORPUS_BYTES).expect("strict corpus JSON");
    let cases = required_field(&corpus, "cases")
        .as_array()
        .expect("cases must be an array");
    for corpus_case in cases {
        let id = required_string(corpus_case, "id");
        let expected = required_string(corpus_case, "expected");
        match execute_case(corpus_case) {
            Ok(()) => assert_eq!(expected, "accept", "case {id}"),
            Err(error) => assert_eq!(expected, error.code().as_str(), "case {id}"),
        }
    }
}

#[test]
fn corpus_rejection_classes_are_the_closed_public_set() {
    let corpus = parse_json_bytes_strict(CORPUS_BYTES).expect("strict corpus JSON");
    let cases = required_field(&corpus, "cases")
        .as_array()
        .expect("cases must be an array");
    let allowed = [
        "accept",
        DecoderErrorCode::FormatInvalid.as_str(),
        DecoderErrorCode::ResourceLimit.as_str(),
        DecoderErrorCode::UnsupportedGeneration.as_str(),
        DecoderErrorCode::UnsupportedSuite.as_str(),
    ];
    for corpus_case in cases {
        assert!(
            allowed.contains(&required_string(corpus_case, "expected")),
            "unknown expected class in {}",
            required_string(corpus_case, "id")
        );
    }
}
