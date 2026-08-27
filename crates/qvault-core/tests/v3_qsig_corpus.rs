use qvault_core::v3::auth::ml_dsa_87_key::derive_public_key_reference;
use qvault_core::v3::auth::qsig::{
    inspect_qsig, verify_matched_qsig_response, verify_qsig, QsigErrorCode, FORMAT_GENERATION,
    HEADER_BYTES, MAGIC, MAXIMUM_BYTES, ML_DSA_87_SIGNATURE_BYTES, SIGNATURE_INPUT_MAXIMUM_BYTES,
    SUITE_CODE_ML_DSA_87_PURE, WRAPPER_VERSION,
};
use serde_json::Value;

const CORPUS_BYTES: &[u8] =
    include_bytes!("data/corpus/v3/vectors/qsig/ml-dsa-87-node-24.20.0.json");

fn corpus() -> Value {
    serde_json::from_slice(CORPUS_BYTES).expect("valid QSIG corpus JSON")
}

fn expected_bytes(corpus: &Value, field: &str) -> Vec<u8> {
    hex::decode(
        corpus["expected"][field]
            .as_str()
            .expect("hex corpus member"),
    )
    .expect("valid corpus hex")
}

fn set_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn set_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

#[test]
fn node_openssl_golden_carrier_matches_rust_fips204_verification() {
    let corpus = corpus();
    let carrier = expected_bytes(&corpus, "carrierHex");
    let inspected = inspect_qsig(&carrier).expect("valid QSIG");
    assert_eq!(inspected.wrapper_version, WRAPPER_VERSION);
    assert_eq!(inspected.format_generation, FORMAT_GENERATION);
    assert_eq!(inspected.suite_code, SUITE_CODE_ML_DSA_87_PURE);
    assert_eq!(
        hex::encode(&inspected.signature_input.canonical_bytes),
        corpus["expected"]["signatureInputHex"]
            .as_str()
            .expect("input hex")
    );
    assert_eq!(
        hex::encode(inspected.signature),
        corpus["expected"]["signatureHex"]
            .as_str()
            .expect("signature hex")
    );
    assert_eq!(
        hex::encode(inspected.embedded_public_key.expect("embedded key")),
        corpus["expected"]["publicKeyHex"]
            .as_str()
            .expect("key hex")
    );
    let report = verify_qsig(&carrier, None).expect("valid FIPS 204 signature");
    assert!(report.valid);
    assert_eq!(report.signature_math, "valid");
    assert_eq!(report.purpose_eligibility, "proposed-disabled");
    assert_eq!(report.authorization, "not-applicable");
    assert_eq!(report.signer_identity, "unanchored");
    assert!(!report.valid_signature_can_authorize);
    assert!(!report.conforming_bytes_enabled);
    assert!(!report.production_eligible);
    assert!(!report.release_eligible);
}

#[test]
fn response_import_matches_the_exact_outstanding_request_before_verification() {
    let corpus = corpus();
    let carrier = expected_bytes(&corpus, "carrierHex");
    let outstanding = expected_bytes(&corpus, "signatureInputHex");
    let report = verify_matched_qsig_response(&carrier, &outstanding, None)
        .expect("matching response and valid signature");
    assert!(report.request_matched);
    assert!(report.signature_input_bytes_signed_exactly);
    assert!(!report.transport_matching_digest_signed_instead);
    assert!(!report.import_operationally_enabled);
    assert!(report.verification.valid);
    assert!(!report.verification.valid_signature_can_authorize);
    assert_eq!(
        report.request_matching_reference.digest_value,
        corpus["expected"]["requestMatchingReference"]["digestValue"]
            .as_str()
            .expect("request matching digest")
    );

    let mut other = outstanding;
    let target_digest = b"f2f2f2f2f2f2f2f2";
    let offset = other
        .windows(target_digest.len())
        .position(|window| window == target_digest)
        .expect("target digest in request");
    other[offset] = b'0';
    assert_eq!(
        verify_matched_qsig_response(&carrier, &other, None)
            .expect_err("unmatched response")
            .code(),
        QsigErrorCode::RequestResponseMismatch
    );
}

#[test]
fn key_reference_and_detached_local_key_match_javascript() {
    let corpus = corpus();
    let public_key = expected_bytes(&corpus, "publicKeyHex");
    let reference = derive_public_key_reference(&public_key).expect("key reference");
    assert_eq!(
        reference.reference.digest_value,
        corpus["expected"]["signerKeyRef"]["digestValue"]
            .as_str()
            .expect("reference digest")
    );

    let mut detached = expected_bytes(&corpus, "carrierHex");
    set_u16(&mut detached, 8, 0);
    set_u32(&mut detached, 20, 0);
    detached.truncate(detached.len() - public_key.len());
    assert!(
        verify_qsig(&detached, Some(&public_key))
            .expect("local key verification")
            .valid
    );
    assert_eq!(
        verify_qsig(&detached, None)
            .expect_err("missing local key")
            .code(),
        QsigErrorCode::KeyReferenceMismatch
    );
    let mut wrong_key = public_key;
    wrong_key[0] ^= 1;
    assert_eq!(
        verify_qsig(&detached, Some(&wrong_key))
            .expect_err("wrong local key")
            .code(),
        QsigErrorCode::KeyReferenceMismatch
    );
}

#[test]
fn mathematical_failure_stays_separate_from_authority() {
    let corpus = corpus();
    let mut carrier = expected_bytes(&corpus, "carrierHex");
    let input_length = u32::from_be_bytes(carrier[12..16].try_into().expect("input length"));
    let signature_offset = HEADER_BYTES + usize::try_from(input_length).expect("usize input");
    carrier[signature_offset] ^= 1;
    let report = verify_qsig(&carrier, None).expect("well-formed invalid signature");
    assert!(!report.valid);
    assert_eq!(report.signature_math, "invalid");
    assert!(!report.valid_signature_can_authorize);
    assert_eq!(report.signer_identity, "unanchored");
}

#[test]
fn carrier_rejects_generation_flags_suite_lengths_and_extensions() {
    let corpus = corpus();
    let original = expected_bytes(&corpus, "carrierHex");
    let mut cases = Vec::new();

    let mut prototype = original.clone();
    prototype[..4].copy_from_slice(b"PQSG");
    cases.push((prototype, QsigErrorCode::UnsupportedGeneration));
    let mut version = original.clone();
    set_u16(&mut version, 4, WRAPPER_VERSION + 1);
    cases.push((version, QsigErrorCode::UnsupportedGeneration));
    let mut generation = original.clone();
    set_u16(&mut generation, 6, FORMAT_GENERATION - 1);
    cases.push((generation, QsigErrorCode::UnsupportedGeneration));
    let mut flags = original.clone();
    set_u16(&mut flags, 8, 0x8001);
    cases.push((flags, QsigErrorCode::FormatInvalid));
    let mut suite = original.clone();
    set_u16(&mut suite, 10, SUITE_CODE_ML_DSA_87_PURE + 1);
    cases.push((suite, QsigErrorCode::UnsupportedSuite));
    let mut input_length = original.clone();
    set_u32(
        &mut input_length,
        12,
        u32::try_from(SIGNATURE_INPUT_MAXIMUM_BYTES + 1).expect("u32 limit"),
    );
    cases.push((input_length, QsigErrorCode::ResourceLimit));
    let mut signature_length = original.clone();
    set_u32(
        &mut signature_length,
        16,
        u32::try_from(ML_DSA_87_SIGNATURE_BYTES - 1).expect("u32 signature"),
    );
    cases.push((signature_length, QsigErrorCode::FormatInvalid));
    let mut trailing = original.clone();
    trailing.push(0);
    cases.push((trailing, QsigErrorCode::FormatInvalid));
    let mut truncated = original;
    truncated.pop();
    cases.push((truncated, QsigErrorCode::FormatInvalid));

    for (bytes, expected) in cases {
        assert_eq!(
            inspect_qsig(&bytes).expect_err("malformed QSIG").code(),
            expected
        );
    }
    assert_eq!(MAGIC, *b"QVSG");
    assert_eq!(MAXIMUM_BYTES, 23_627);
}

#[test]
fn embedded_key_and_signed_input_substitutions_fail_closed() {
    let corpus = corpus();
    let mut embedded_key = expected_bytes(&corpus, "carrierHex");
    let last = embedded_key.len() - 1;
    embedded_key[last] ^= 1;
    assert_eq!(
        inspect_qsig(&embedded_key)
            .expect_err("key-reference substitution")
            .code(),
        QsigErrorCode::KeyReferenceMismatch
    );

    let mut input = expected_bytes(&corpus, "carrierHex");
    let start = HEADER_BYTES;
    let purpose = b"custody-ceremony-result-attestation";
    let found = input[start..]
        .windows(purpose.len())
        .position(|window| window == purpose)
        .expect("purpose in signed input")
        + start;
    input[found] = b'x';
    assert_eq!(
        inspect_qsig(&input).expect_err("unknown purpose").code(),
        QsigErrorCode::PurposeContextInvalid
    );
}
