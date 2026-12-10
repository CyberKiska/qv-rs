use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::Aes256;
use aes_gcm::aead::{Aead, AeadCore, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use qvault_core::hash::{sha3_512, sha3_512_hex};
use qvault_core::kdf::kmac256;
use qvault_core::manifest::strict_json::parse_json_bytes_strict;
use serde_json::Value;

const COMPOSITION_BYTES: &[u8] = include_bytes!("data/corpus/v3/crypto-suite/composition.kat.json");
const KEY_OBJECT_BYTES: &[u8] = include_bytes!("data/corpus/v3/key-objects/ml-kem-1024.kat.json");
const PROVIDER_BYTES: &[u8] = include_bytes!("data/corpus/v3/providers/public-kats.json");
const SEED_WRAPPER_PREFIX: &[u8; 22] =
    &hex_literal::<22>("3054020100300b060960864801650304040304428040");
const SPKI_PREFIX: &[u8; 22] = &hex_literal::<22>("30820632300b06096086480165030404030382062100");
type Aes256GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

const fn hex_nibble(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => panic!("invalid const hex"),
    }
}

const fn hex_literal<const N: usize>(value: &str) -> [u8; N] {
    let bytes = value.as_bytes();
    assert!(bytes.len() == N * 2);
    let mut output = [0_u8; N];
    let mut index = 0;
    while index < N {
        output[index] = (hex_nibble(bytes[index * 2]) << 4) | hex_nibble(bytes[index * 2 + 1]);
        index += 1;
    }
    output
}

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

fn bytes(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(string(value, name)).unwrap_or_else(|_| panic!("{name} must be lowercase hex"))
}

fn corpus(input: &[u8]) -> Value {
    parse_json_bytes_strict(input).expect("strict public V3 crypto corpus")
}

fn encode_hash_frame(purpose: &str, fields: &[(u16, u8, Vec<u8>)]) -> Vec<u8> {
    fn lp16(output: &mut Vec<u8>, value: &[u8]) {
        output.extend_from_slice(
            &u16::try_from(value.len())
                .expect("hash-frame field fits u16")
                .to_be_bytes(),
        );
        output.extend_from_slice(value);
    }
    let mut output = Vec::new();
    output.extend_from_slice(b"QVHF");
    output.extend_from_slice(&1_u16.to_be_bytes());
    lp16(&mut output, b"qv-v3");
    lp16(&mut output, b"qv-hash-frame-v1");
    lp16(&mut output, purpose.as_bytes());
    output.extend_from_slice(
        &u16::try_from(fields.len())
            .expect("hash-frame field count fits u16")
            .to_be_bytes(),
    );
    let mut previous = 0;
    for (id, field_type, value) in fields {
        assert!(
            *id > previous,
            "hash-frame field IDs must be strictly increasing"
        );
        previous = *id;
        output.extend_from_slice(&id.to_be_bytes());
        output.push(*field_type);
        output.push(0);
        output.extend_from_slice(
            &u64::try_from(value.len())
                .expect("hash-frame field length fits u64")
                .to_be_bytes(),
        );
        output.extend_from_slice(value);
    }
    output
}

fn framed_identity(purpose: &str, profile: &str, frame: &[u8]) -> String {
    let preimage = encode_hash_frame(
        purpose,
        &[
            (1, 0x02, profile.as_bytes().to_vec()),
            (2, 0x01, frame.to_vec()),
        ],
    );
    hex::encode(sha3_512(&preimage))
}

fn aes_kw_wrap(kek: &[u8], key_data: &[u8]) -> Vec<u8> {
    assert_eq!(kek.len(), 32);
    assert!(key_data.len() >= 16 && key_data.len().is_multiple_of(8));
    let cipher = Aes256::new_from_slice(kek).expect("AES-256 KEK");
    let n = key_data.len() / 8;
    let mut a = [0xa6_u8; 8];
    let mut r = key_data.as_chunks::<8>().0.to_vec();
    for j in 0..6 {
        for (offset, block_r) in r.iter_mut().enumerate() {
            let mut block = aes::cipher::Block::<Aes256>::default();
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(block_r);
            cipher.encrypt_block(&mut block);
            let t = u64::try_from((n * j) + offset + 1).expect("AES-KW t fits u64");
            a.copy_from_slice(&block[..8]);
            for (left, right) in a.iter_mut().zip(t.to_be_bytes()) {
                *left ^= right;
            }
            block_r.copy_from_slice(&block[8..]);
        }
    }
    let mut output = Vec::with_capacity(key_data.len() + 8);
    output.extend_from_slice(&a);
    for block in r {
        output.extend_from_slice(&block);
    }
    output
}

fn aes_kw_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if kek.len() != 32 || wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let cipher = Aes256::new_from_slice(kek).ok()?;
    let n = (wrapped.len() / 8) - 1;
    let mut a = <[u8; 8]>::try_from(&wrapped[..8]).ok()?;
    let mut r = wrapped[8..].as_chunks::<8>().0.to_vec();
    for j in (0..6).rev() {
        for offset in (0..n).rev() {
            let t = u64::try_from((n * j) + offset + 1).ok()?;
            let mut block = aes::cipher::Block::<Aes256>::default();
            let mut first = a;
            for (left, right) in first.iter_mut().zip(t.to_be_bytes()) {
                *left ^= right;
            }
            block[..8].copy_from_slice(&first);
            block[8..].copy_from_slice(&r[offset]);
            cipher.decrypt_block(&mut block);
            a.copy_from_slice(&block[..8]);
            r[offset].copy_from_slice(&block[8..]);
        }
    }
    if a != [0xa6_u8; 8] {
        return None;
    }
    Some(r.into_iter().flatten().collect())
}

struct MlKemKatResult {
    ciphertext: Vec<u8>,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
    shared_secret: [u8; 32],
}

fn execute_ml_kem_kat(seed: &[u8], message: &[u8]) -> MlKemKatResult {
    let d = <[u8; 32]>::try_from(&seed[..32]).expect("ML-KEM d");
    let z = <[u8; 32]>::try_from(&seed[32..]).expect("ML-KEM z");
    let m = <[u8; 32]>::try_from(message).expect("ML-KEM message");
    let (encapsulation_key, decapsulation_key) = ml_kem_1024::KG::keygen_from_seed(d, z);
    let (shared_secret, ciphertext) = encapsulation_key.encaps_from_seed(&m);
    let decapsulated = decapsulation_key
        .try_decaps(&ciphertext)
        .expect("ML-KEM decapsulation");
    let shared_secret = shared_secret.into_bytes();
    assert_eq!(shared_secret, decapsulated.into_bytes());
    MlKemKatResult {
        ciphertext: ciphertext.into_bytes().to_vec(),
        public_key: encapsulation_key.into_bytes().to_vec(),
        secret_key: decapsulation_key.into_bytes().to_vec(),
        shared_secret,
    }
}

#[test]
fn rust_executes_the_shared_composition_crypto_and_identity_kat() {
    let kat = corpus(COMPOSITION_BYTES);
    assert_eq!(
        string(&kat, "format"),
        "quantum-vault-v3-crypto-suite-composition-kat/v1"
    );
    assert_eq!(string(&kat, "status"), "proposed-disabled-public-test-data");
    let inputs = field(&kat, "inputs");
    let expected = field(&kat, "expected");
    let dek = bytes(inputs, "dek");
    let payload_domain = bytes(inputs, "payloadDomain");
    let payload_context = bytes(expected, "payloadContextHex");
    let kenc =
        kmac256(&dek, &payload_context, 32, "QV-v3 payload encryption key").expect("KMAC Kenc");
    let kiv = kmac256(&dek, &payload_context, 32, "QV-v3 payload IV key").expect("KMAC Kiv");
    assert_eq!(hex::encode(&kenc), string(expected, "kencHex"));
    assert_eq!(hex::encode(&kiv), string(expected, "kivHex"));
    let nonce_prefix =
        kmac256(&kiv, &payload_domain, 8, "QV-v3 payload nonce prefix").expect("KMAC nonce prefix");
    let mut nonce = nonce_prefix.clone();
    nonce.extend_from_slice(&[0; 4]);
    assert_eq!(
        hex::encode(&nonce_prefix),
        string(expected, "noncePrefixHex")
    );
    assert_eq!(hex::encode(&nonce), string(expected, "nonceHex"));

    let plaintext = bytes(inputs, "plaintextHex");
    let aad = bytes(expected, "aadHex");
    let cipher = Aes256Gcm::new_from_slice(&kenc).expect("AES-256-GCM key");
    let nonce = Aes256GcmNonce::try_from(nonce.as_slice()).expect("AES-GCM nonce");
    let encrypted = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .expect("AES-256-GCM composition encryption");
    assert_eq!(
        hex::encode(&encrypted[..encrypted.len() - 16]),
        string(expected, "ciphertextHex")
    );
    assert_eq!(
        hex::encode(&encrypted[encrypted.len() - 16..]),
        string(expected, "gcmTagHex")
    );

    let recovery_secret = bytes(inputs, "recoverySecret");
    let slot_context = bytes(expected, "slotContextHex");
    let kek =
        kmac256(&recovery_secret, &slot_context, 32, "QV-v3 slot KEK").expect("KMAC slot KEK");
    assert_eq!(hex::encode(&kek), string(expected, "kekHex"));
    assert_eq!(
        hex::encode(aes_kw_wrap(&kek, &dek)),
        string(expected, "wrappedDekHex")
    );
    // The writers reproduce the payload and envelope frames and identities byte for byte.
    let fixed = |name: &str| -> [u8; 32] { bytes(inputs, name).try_into().unwrap() };
    let representation: [u8; 64] = hex::decode(
        field(
            field(
                field(field(&kat, "source"), "header"),
                "representationRootRef",
            ),
            "digestValue",
        )
        .as_str()
        .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let payload = qvault_core::v3::qenc::encrypt_payload(
        &fixed("dek"),
        &fixed("archiveId"),
        &fixed("payloadDomain"),
        &representation,
        &plaintext,
        || false,
    )
    .expect("payload writer");
    assert_eq!(
        hex::encode(&payload.bytes),
        string(expected, "payloadFrameHex")
    );
    assert_eq!(
        hex::encode(payload.identity.digest),
        string(expected, "payloadId")
    );
    let envelope = qvault_core::v3::qenc::build_threshold_envelope(
        &fixed("dek"),
        &fixed("archiveId"),
        &payload.identity.digest,
        &fixed("slotId"),
        &bytes(inputs, "recoveryRouteDigest").try_into().unwrap(),
        &fixed("recoverySecret"),
    )
    .expect("envelope writer");
    assert_eq!(
        hex::encode(&envelope.bytes),
        string(expected, "envelopeFrameHex")
    );
    assert_eq!(
        hex::encode(envelope.identity.digest),
        string(expected, "envelopeId")
    );
    // The product wrap (OpenSSL) agrees with the KAT and the independent oracle above.
    assert_eq!(
        hex::encode(
            qvault_openssl_provider::aes256_kw_wrap_32(
                kek.as_slice().try_into().expect("32-byte KEK"),
                dek.as_slice().try_into().expect("32-byte DEK"),
            )
            .expect("provider wrap")
        ),
        string(expected, "wrappedDekHex")
    );
    let tag_key_context = bytes(expected, "slotTagKeyContextHex");
    let slot_tag_key =
        kmac256(&dek, &tag_key_context, 32, "QV-v3 slot-set tag key").expect("KMAC slot tag key");
    assert_eq!(hex::encode(&slot_tag_key), string(expected, "kslotTagHex"));
    let tag_input = bytes(expected, "slotTagInputHex");
    let tag =
        kmac256(&slot_tag_key, &tag_input, 32, "QV-v3 slot-set tag").expect("KMAC slot-set tag");
    assert_eq!(hex::encode(tag), string(expected, "slotSetTagHex"));

    let payload_frame = bytes(expected, "payloadFrameHex");
    let envelope_frame = bytes(expected, "envelopeFrameHex");
    assert_eq!(
        framed_identity("payload-id/v1", "QV-PAYLOAD-FRAME-v1", &payload_frame),
        string(expected, "payloadId")
    );
    assert_eq!(
        framed_identity("envelope-id/v1", "QV-ENVELOPE-FRAME-v1", &envelope_frame),
        string(expected, "envelopeId")
    );
}

#[test]
fn written_multi_record_payload_opens_through_the_written_envelope() {
    use qvault_core::v3::qenc::{
        build_threshold_envelope, encrypt_payload, recover_authenticated_dek,
        with_authenticated_payload, ExpectedQencIdentities, RecoveryErrorCode, SlotCandidate,
    };
    let (dek, archive, domain, slot, secret) = ([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]);
    let plaintext: Vec<u8> = (0..2_621_440_u32).map(|value| value as u8).collect();
    let payload = encrypt_payload(&dek, &archive, &domain, &[6; 64], &plaintext, || false).unwrap();
    assert_eq!(payload.records.len(), 3);
    let envelope = build_threshold_envelope(
        &dek,
        &archive,
        &payload.identity.digest,
        &slot,
        &[7; 64],
        &secret,
    )
    .unwrap();
    let expected = ExpectedQencIdentities {
        envelope: envelope.identity.digest,
        payload: payload.identity.digest,
    };
    let slot_id = hex::encode(slot);
    let open = |secret: &[u8; 32]| {
        recover_authenticated_dek(
            &envelope.bytes,
            expected,
            &[SlotCandidate {
                slot_id: &slot_id,
                slot_secret: secret,
            }],
            || true,
            || false,
        )
    };
    let authenticated = open(&secret).unwrap();
    let recovered = with_authenticated_payload(
        &authenticated,
        &payload.bytes,
        |_, _| true,
        |_| true,
        |bytes, _| bytes.to_vec(),
        || false,
    )
    .unwrap();
    assert_eq!(recovered, plaintext);
    assert!(matches!(
        open(&[8; 32]).map(drop).unwrap_err().code(),
        RecoveryErrorCode::SlotNotOpened | RecoveryErrorCode::SlotAuthenticationFailed
    ));
    // A plaintext beyond the in-memory frame cap is refused before any key is derived.
    assert_eq!(
        encrypt_payload(
            &dek,
            &archive,
            &domain,
            &[6; 64],
            &vec![0; 8 * 1024 * 1024],
            || false
        )
        .unwrap_err()
        .code(),
        RecoveryErrorCode::ResourceLimit
    );
    assert_eq!(
        encrypt_payload(&dek, &archive, &domain, &[6; 64], &plaintext, || true)
            .unwrap_err()
            .code(),
        RecoveryErrorCode::Cancelled
    );
}

#[test]
fn rust_executes_the_shared_ml_kem_key_object_kat() {
    let kat = corpus(KEY_OBJECT_BYTES);
    assert_eq!(
        string(&kat, "format"),
        "quantum-vault-v3-ml-kem-1024-key-kat/v1"
    );
    assert_eq!(string(&kat, "status"), "proposed-disabled-public-test-data");
    let inputs = field(&kat, "inputs");
    let expected = field(&kat, "expected");
    let seed = bytes(inputs, "seedHex");
    let pairwise_message = bytes(inputs, "pairwiseMessageHex");
    let result = execute_ml_kem_kat(&seed, &pairwise_message);
    assert_eq!(
        sha3_512_hex(&result.public_key),
        string(expected, "rawEncapsulationKeySha3_512")
    );
    assert_eq!(
        sha3_512_hex(&result.secret_key),
        string(expected, "expandedDecapsulationKeySha3_512")
    );
    assert_eq!(
        sha3_512_hex(&result.ciphertext),
        string(expected, "pairwiseCiphertextSha3_512")
    );
    assert_eq!(
        hex::encode(result.shared_secret),
        string(expected, "pairwiseSharedSecretHex")
    );

    let mut seed_wrapper = SEED_WRAPPER_PREFIX.to_vec();
    seed_wrapper.extend_from_slice(&seed);
    assert_eq!(
        hex::encode(seed_wrapper),
        string(expected, "seedWrapperHex")
    );
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(&result.public_key);
    assert_eq!(sha3_512_hex(&spki), string(expected, "spkiSha3_512"));
    for packed in result.public_key[..1536].as_chunks::<3>().0 {
        let first = u16::from(packed[0]) | (u16::from(packed[1] & 0x0f) << 8);
        let second = u16::from(packed[1] >> 4) | (u16::from(packed[2]) << 4);
        assert!(first < 3329 && second < 3329, "FIPS 203 modulus check");
    }
    let key_ref = field(expected, "publicKeyReference");
    let reference_frame = encode_hash_frame(
        "public-key-reference/v1",
        &[
            (1, 0x02, b"QV-KEY-OBJECT-GENERATION-1".to_vec()),
            (2, 0x02, b"ML-KEM-1024-FIPS203-v1".to_vec()),
            (3, 0x02, b"ML-KEM-1024-RAW-EK-v1".to_vec()),
            (4, 0x01, result.public_key),
        ],
    );
    assert_eq!(
        hex::encode(sha3_512(&reference_frame)),
        string(key_ref, "digestValue")
    );
    assert_eq!(string(key_ref, "digestAlgorithm"), "QV-DIGEST-SHA3-512-v1");
    assert_eq!(string(key_ref, "objectType"), "public-key");
    assert_eq!(field(&kat, "testOnly")["conformingV3Bytes"], false);
    assert_eq!(field(&kat, "testOnly")["productionEntropySource"], false);
    assert_eq!(
        field(&kat, "testOnly")["providerQualificationEvidence"],
        false
    );
}

#[test]
fn rust_provider_primitives_match_public_kats_and_fail_closed_crypto_negatives() {
    let corpus = corpus(PROVIDER_BYTES);
    assert_eq!(
        string(&corpus, "format"),
        "quantum-vault-v3-provider-public-kat-corpus/v1"
    );
    assert_eq!(
        string(&corpus, "status"),
        "proposed-disabled-public-test-data"
    );
    let vectors = field(&corpus, "vectors");
    assert_eq!(
        sha3_512_hex(&[]),
        string(field(vectors, "sha3_512"), "emptyHex")
    );

    let kmac = field(vectors, "kmac");
    let key = bytes(kmac, "keyHex");
    let message = bytes(kmac, "messageHex");
    let customization = string(kmac, "customization");
    assert_eq!(
        hex::encode(kmac256(&key, &message, 8, customization).unwrap()),
        string(kmac, "l64Hex")
    );
    assert_eq!(
        hex::encode(kmac256(&key, &message, 32, customization).unwrap()),
        string(kmac, "l256Hex")
    );
    assert_eq!(
        hex::encode(kmac256(&key, &message, 64, customization).unwrap()),
        string(kmac, "l512Hex")
    );
    assert_ne!(
        hex::encode(kmac256(&key, &message, 64, customization).unwrap()),
        string(kmac, "l64Hex")
    );
    assert_ne!(
        hex::encode(kmac256(&key, &message, 4, customization).unwrap()),
        string(kmac, "l256Hex")
    );

    let gcm = field(vectors, "aesGcm");
    let gcm_key = bytes(gcm, "keyHex");
    let nonce_bytes = bytes(gcm, "nonceHex");
    let plaintext = bytes(gcm, "plaintextHex");
    let aad = bytes(gcm, "aadHex");
    let cipher = Aes256Gcm::new_from_slice(&gcm_key).expect("AES-GCM KAT key");
    let nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice()).expect("AES-GCM KAT nonce");
    let encrypted = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .expect("AES-GCM KAT encrypt");
    assert_eq!(hex::encode(&encrypted), string(gcm, "ciphertextAndTagHex"));
    let mut altered = encrypted;
    *altered.last_mut().expect("GCM tag") ^= 1;
    assert!(cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &altered,
                aad: &aad
            }
        )
        .is_err());
    assert!(Aes256Gcm::new_from_slice(&[0_u8; 31]).is_err());

    let kw = field(vectors, "aesKw");
    let kek = bytes(kw, "kekHex");
    let key_data = bytes(kw, "keyDataHex");
    let wrapped = aes_kw_wrap(&kek, &key_data);
    assert_eq!(hex::encode(&wrapped), string(kw, "wrappedHex"));
    assert_eq!(
        aes_kw_unwrap(&kek, &wrapped).as_deref(),
        Some(key_data.as_slice())
    );
    let mut altered_wrap = wrapped;
    altered_wrap[0] ^= 1;
    assert!(aes_kw_unwrap(&kek, &altered_wrap).is_none());
    assert!(aes_kw_unwrap(&[0_u8; 31], &altered_wrap).is_none());

    let ml_kem = field(vectors, "mlKem1024");
    let result = execute_ml_kem_kat(&bytes(ml_kem, "seedHex"), &bytes(ml_kem, "messageHex"));
    assert_eq!(
        sha3_512_hex(&result.public_key),
        string(ml_kem, "publicKeySha3_512")
    );
    assert_eq!(
        sha3_512_hex(&result.ciphertext),
        string(ml_kem, "ciphertextSha3_512")
    );
    assert_eq!(
        hex::encode(result.shared_secret),
        string(ml_kem, "sharedSecretHex")
    );

    let negative_cases = field(&corpus, "negativeCases")
        .as_array()
        .expect("provider negatives must be an array");
    let ids = negative_cases
        .iter()
        .map(|entry| string(entry, "id"))
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        [
            "aes-gcm-altered-tag",
            "aes-gcm-key-geometry",
            "aes-kw-altered-integrity",
            "aes-kw-kek-geometry",
            "kmac-outputlength-256-as-bytes",
            "kmac-outputlength-32-as-bits",
            "kmac-outputlength-64-as-bytes",
            "kmac-outputlength-8-as-bits",
            "ml-kem-same-length-ciphertext-mismatch",
            "ml-kem-seed-expand-63-byte-seed",
            "ml-kem-seed-expand-output-geometry",
            "node-outputlength-byte-era",
            "node-runtime-version-mismatch",
            "provider-operational-failure",
            "random-bytes-one-over-limit",
            "selftest-cancellation",
        ]
    );
    assert!(negative_cases
        .iter()
        .all(|entry| !string(entry, "expected").is_empty()));
}
