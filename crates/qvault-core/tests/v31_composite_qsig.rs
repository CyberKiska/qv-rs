use fips205::{
    slh_dsa_sha2_256s::{PublicKey, KG},
    traits::{KeyGen, SerDes, Verifier},
};
use qvault_core::v3::{
    archive_objects::signature_input::COMPOSITE_SIGNATURE_SUITE_ID as SUITE,
    auth::qsig::{inspect_qsig, sign_candidate_composite_qsig, verify_candidate_composite_qsig},
};
use qvault_openssl_provider::MlDsa87SigningKey;
use zeroize::Zeroizing;

const NOBLE: &[u8] = include_bytes!("data/archive-agility/composite-qsig-noble.qsig");

fn sections(wire: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let n = u32::from_be_bytes(wire[12..16].try_into().unwrap()) as usize;
    let sig = 24 + n;
    (
        &wire[24..sig],
        &wire[sig..sig + 34419],
        &wire[sig + 34419..],
    )
}

#[test]
fn independent_math_and_structural_refusals() {
    let (msg, sig, public) = sections(NOBLE);
    let audit = |wire: &[u8]| verify_candidate_composite_qsig(SUITE, wire, Some(public));
    assert!(audit(NOBLE).unwrap().valid);
    assert!(inspect_qsig(NOBLE).is_err());
    assert!(verify_candidate_composite_qsig("foreign", NOBLE, None).is_err());
    let pk = PublicKey::try_from_bytes(public[2592..].try_into().unwrap()).unwrap();
    assert!(pk.verify(msg, sig[4627..].try_into().unwrap(), b""));
    assert!(!pk.verify(msg, sig[4627..].try_into().unwrap(), b"other"));
    let start = 24 + msg.len();
    for offset in [start, start + 4627, start + 34418] {
        let mut changed = NOBLE.to_vec();
        changed[offset] ^= 1;
        assert!(!audit(&changed).unwrap().valid);
    }
    for offset in [10, 11, 16, 20, start + 34419, start + 34419 + 2592] {
        let mut changed = NOBLE.to_vec();
        changed[offset] ^= 1;
        assert!(audit(&changed).is_err());
    }
    assert!(audit(&NOBLE[..NOBLE.len() - 1]).is_err());
    let mut extended = NOBLE.to_vec();
    extended.push(0);
    assert!(audit(&extended).is_err());
    for change in ["refs", "purpose", "suite", "strip", "key"] {
        let mut object: serde_json::Value = serde_json::from_slice(msg).unwrap();
        match change {
            "refs" => object["componentSignerKeyRefs"]
                .as_array_mut()
                .unwrap()
                .reverse(),
            "purpose" => object["purpose"] = "archive-state-approval".into(),
            "suite" => object["signatureSuite"] = "ML-DSA-87-FIPS204-PURE-v1".into(),
            "strip" => {
                object
                    .as_object_mut()
                    .unwrap()
                    .remove("componentSignerKeyRefs");
            }
            _ => object["signerKeyRef"] = object["componentSignerKeyRefs"][0].clone(),
        }
        let new = qvault_core::manifest::jcs::canonicalize_json_to_bytes(&object).unwrap();
        let mut wire = NOBLE[..24].to_vec();
        wire[12..16].copy_from_slice(&(new.len() as u32).to_be_bytes());
        wire.extend_from_slice(&new);
        wire.extend_from_slice(sig);
        wire.extend_from_slice(public);
        assert!(audit(&wire).is_err());
    }
}

#[test]
fn synthetic_rust_signature_matches_the_independent_public_keys() {
    let (msg, _, public) = sections(NOBLE);
    let seed = |offset: u8| std::array::from_fn::<u8, 32, _>(|i| offset + i as u8);
    let (pk, sk) = KG::keygen_with_seeds(&seed(0), &seed(32), &seed(64));
    assert_eq!(pk.into_bytes().as_slice(), &public[2592..]);
    let mut ml_der =
        Zeroizing::new(hex::decode("3034020100300b060960864801650304031304228020").unwrap());
    ml_der.extend_from_slice(&seed(0));
    let mut slh_der =
        Zeroizing::new(hex::decode("308193020100300b0609608648016503040318048180").unwrap());
    slh_der.extend_from_slice(&Zeroizing::new(sk.into_bytes())[..]);
    let ml = MlDsa87SigningKey::from_pkcs8_der(&ml_der).unwrap();
    assert_eq!(ml.raw_public_key().as_slice(), &public[..2592]);
    let signed = sign_candidate_composite_qsig(SUITE, msg, public, &ml, &slh_der).unwrap();
    assert!(
        verify_candidate_composite_qsig(SUITE, &signed, Some(public))
            .unwrap()
            .valid
    );
    if let Some(path) = std::env::var_os("QV_COMPOSITE_QSIG_KAT_OUT") {
        use std::io::Write;
        std::fs::File::create_new(path)
            .unwrap()
            .write_all(&signed)
            .unwrap();
    }
}
