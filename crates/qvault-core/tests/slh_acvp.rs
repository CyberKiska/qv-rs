use qvault_openssl_provider::verify_slh_dsa_sha2_256s;
use serde_json::Value;

#[test]
fn published_acvp_hedged_external_pure_signature_verifies_with_empty_context() {
    let vector: Value = serde_json::from_slice(include_bytes!(
        "data/archive-agility/slh-dsa-acvp-tc510.json"
    ))
    .unwrap();
    let bytes = |key: &str| hex::decode(vector[key].as_str().unwrap()).unwrap();
    let key: [u8; 64] = bytes("publicKeyHex").try_into().unwrap();
    let mut message = bytes("messageHex");
    let signature = bytes("signatureHex");
    assert_eq!(vector["tcId"], 510);
    assert_eq!(vector["deterministic"], false);
    assert_eq!(vector["contextHex"], "");
    assert_eq!(signature.len(), 29_792);
    assert!(verify_slh_dsa_sha2_256s(&key, &message, &signature).unwrap());
    message[0] ^= 1;
    assert!(!verify_slh_dsa_sha2_256s(&key, &message, &signature).unwrap());
}
