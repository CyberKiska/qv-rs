use qvault_core::v3::auth::qsig::{
    inspect_qsig, verify_matched_qsig_response, verify_qsig, QsigErrorCode,
    SUITE_CODE_SLH_DSA_SHA2_256S_PURE,
};
use qvault_core::v3::auth::slh_dsa_sha2_256s_key::derive_public_key_reference;
use serde_json::Value;

const CORPUS: &[u8] =
    include_bytes!("data/corpus/v3/vectors/qsig/slh-dsa-sha2-256s-noble-0.7.0.json");

fn vector() -> Value {
    serde_json::from_slice(CORPUS).expect("valid public SLH-DSA vector")
}

fn bytes(vector: &Value, name: &str) -> Vec<u8> {
    hex::decode(vector["expected"][name].as_str().expect("hex member")).expect("hex bytes")
}

#[test]
fn noble_fips205_signature_verifies_with_independent_rust_openssl() {
    let vector = vector();
    let carrier = bytes(&vector, "carrierHex");
    let inspected = inspect_qsig(&carrier).expect("valid QSIG framing and signed input");
    assert_eq!(inspected.suite_code, SUITE_CODE_SLH_DSA_SHA2_256S_PURE);
    assert_eq!(
        inspected.signature_suite,
        "SLH-DSA-SHA2-256s-FIPS205-PURE-v1"
    );
    assert_eq!(inspected.signature.len(), 29_792);
    assert_eq!(
        inspected
            .embedded_public_key
            .as_ref()
            .expect("embedded key")
            .len(),
        64
    );
    let public_key = bytes(&vector, "publicKeyHex");
    let reference = derive_public_key_reference(&public_key).expect("key reference");
    assert_eq!(
        reference.reference,
        inspected.signature_input.signer_key_ref
    );
    let report = verify_qsig(&carrier, None).expect("math verification");
    assert_eq!(report.signature_math, "valid");
    assert_eq!(report.algorithm_eligibility, "not-evaluated");
    assert_eq!(report.signer_trust, "not-evaluated");
    assert_eq!(report.authorization_decision, "not-evaluated");
    assert!(!report.valid_signature_can_authorize);
    assert!(!report.production_eligible);
    let outstanding = bytes(&vector, "signatureInputHex");
    assert!(
        verify_matched_qsig_response(&carrier, &outstanding, None)
            .expect("exact request matching")
            .request_matched
    );
}

#[test]
fn slh_dsa_mutations_fail_math_or_fail_closed_before_math() {
    let vector = vector();
    let mut carrier = bytes(&vector, "carrierHex");
    let input_length = u32::from_be_bytes(carrier[12..16].try_into().expect("length")) as usize;
    carrier[24 + input_length] ^= 1;
    let report = verify_qsig(&carrier, None).expect("well-framed invalid signature");
    assert_eq!(report.signature_math, "invalid");
    assert!(!report.valid_signature_can_authorize);

    let mut wrong_suite = bytes(&vector, "carrierHex");
    wrong_suite[10..12].copy_from_slice(&1_u16.to_be_bytes());
    assert_eq!(
        inspect_qsig(&wrong_suite).expect_err("wrong suite").code(),
        QsigErrorCode::FormatInvalid
    );
    let mut wrong_key = bytes(&vector, "carrierHex");
    *wrong_key.last_mut().expect("last key byte") ^= 1;
    assert_eq!(
        inspect_qsig(&wrong_key)
            .expect_err("wrong embedded key")
            .code(),
        QsigErrorCode::KeyReferenceMismatch
    );
    let mut other_request = bytes(&vector, "signatureInputHex");
    *other_request.last_mut().expect("last input byte") ^= 1;
    assert_eq!(
        verify_matched_qsig_response(&bytes(&vector, "carrierHex"), &other_request, None)
            .expect_err("request mismatch")
            .code(),
        QsigErrorCode::RequestResponseMismatch
    );
}
