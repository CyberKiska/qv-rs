use qvault_core::hash::sha3_512;
use qvault_openssl_provider::kmac256;

#[test]
fn candidate_combiner_matches_fixed_cross_provider_vector() {
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "data/archive-agility/composite-kmac-kat.json"
    ))
    .unwrap();
    let field = |n: usize, tag: usize| (0..n).map(|i| (i + tag) as u8).collect::<Vec<_>>();
    let key = [field(32, 1), field(32, 2)].concat();
    let message = [
        field(1568, 3),
        field(14421, 4),
        sha3_512(&field(1568, 5)).to_vec(),
        sha3_512(&field(7237, 6)).to_vec(),
        field(64, 7),
    ]
    .concat();
    let domain = b"QV-RESEARCH-MLKEM1024-HQC5-KMAC256-v1";
    let out = kmac256(&key, &message, 32, domain).unwrap();
    assert_eq!(hex::encode(&*out), v["expectedHex"].as_str().unwrap());
}
