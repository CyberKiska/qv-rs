//! The Rust creator against the seeded creation KAT that the JavaScript creator wrote
//! (`docs/schema/corpus/v3/m2/creation/kits.kat.json`). For the same seeded test stream and
//! source, every random draw has the same size and order, the pin is byte-identical, every
//! transparent capsule is byte-identical, and every sealed carrier holds the byte-identical QVSP
//! plaintext (its ML-KEM encapsulation differs between runs). The stream lives here, in test
//! code only.
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use fips203::ml_kem_1024;
use fips203::traits::{KeyGen, SerDes};
use qvault_core::carrier::{
    audit_transparent_capsule, read_qvcs_structure, CarrierError, CarrierErrorCode, CarrierResult,
    RecoveryIntent,
};
use qvault_core::create::{
    create_personal_kit, CreationEntry, Disclosure, PersonalKit, MAXIMUM_SOURCE_BYTES,
};
use qvault_core::hash::{sha3_512, sha3_512_hex};
use qvault_core::kdf::kmac256;
use qvault_core::manifest::jcs::canonicalize_json_to_bytes;
use serde_json::{json, Value};

fn kat() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/corpus/v3/m2/creation/kits.kat.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// SHA3-512(seed || uint64be(counter)) for counter 0, 1, ..., concatenated and read in order.
struct TestStream {
    seed: Vec<u8>,
    counter: u64,
    pool: Vec<u8>,
}

impl TestStream {
    fn read(&mut self, output: &mut [u8]) {
        while self.pool.len() < output.len() {
            let mut input = self.seed.clone();
            input.extend_from_slice(&self.counter.to_be_bytes());
            self.pool.extend_from_slice(&sha3_512(&input));
            self.counter += 1;
        }
        output.copy_from_slice(&self.pool[..output.len()]);
        self.pool.drain(..output.len());
    }
}

fn source(length: usize, salt: usize) -> Vec<u8> {
    (0..length)
        .map(|i| ((197 * i + 29 * (i / 256) + salt) & 255) as u8)
        .collect()
}

fn numbers(value: &Value) -> Vec<usize> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_u64().unwrap() as usize)
        .collect()
}

/// Run one KAT case through the Rust creator and check its draws and pin.
fn run_case(case: &Value, disclosure: &Disclosure<'_>) -> PersonalKit {
    let id = case["caseId"].as_str().unwrap();
    let lengths: Vec<usize> = case["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["length"].as_u64().unwrap() as usize)
        .collect();
    let bytes = source(
        lengths.iter().sum(),
        case["sourceSalt"].as_u64().unwrap() as usize,
    );
    assert_eq!(sha3_512_hex(&bytes), case["sourceSha3_512"], "{id}");
    let mut offset = 0;
    let entries: Vec<CreationEntry<'_>> = case["entries"]
        .as_array()
        .unwrap()
        .iter()
        .zip(&lengths)
        .map(|(entry, length)| {
            offset += length;
            CreationEntry {
                logical_name: entry["logicalName"].as_str().unwrap(),
                media_type: entry["mediaType"].as_str(),
                bytes: &bytes[offset - length..offset],
            }
        })
        .collect();
    let mut stream = TestStream {
        seed: hex::decode(case["seedHex"].as_str().unwrap()).unwrap(),
        counter: 0,
        pool: Vec::new(),
    };
    let draws = RefCell::new(Vec::new());
    let kit = create_personal_kit(
        case["archiveStateProfileId"].as_str().unwrap(),
        case["threshold"].as_u64().unwrap() as u8,
        case["capsules"].as_u64().unwrap() as u8,
        &entries,
        disclosure,
        |output: &mut [u8]| {
            draws.borrow_mut().push(output.len());
            stream.read(output);
            Ok(())
        },
        || false,
    )
    .unwrap_or_else(|error| panic!("{id}: {error}"));
    assert_eq!(
        draws.into_inner(),
        numbers(&case["drawBytes"]),
        "{id} draws"
    );
    assert_eq!(
        String::from_utf8(kit.recovery_intent.clone()).unwrap(),
        case["pin"],
        "{id} pin"
    );
    kit
}

#[test]
fn rust_creates_every_seeded_transparent_kit_byte_for_byte() {
    let kat = kat();
    assert_eq!(kat["format"], "quantum-vault-v31-creation-kat/v1");
    for case in kat["cases"].as_array().unwrap() {
        let id = case["caseId"].as_str().unwrap();
        let kit = run_case(case, &Disclosure::Transparent);
        assert!(kit.self_check_capsules.is_empty());
        let digests: Vec<String> = kit
            .capsules
            .iter()
            .map(|capsule| sha3_512_hex(capsule))
            .collect();
        assert_eq!(
            Value::from(digests),
            case["capsuleSha3_512"],
            "{id} capsules"
        );
        // Each capsule authenticates without a key and is named by the pin.
        let pin = RecoveryIntent::from_canonical_json(&kit.recovery_intent, || false).unwrap();
        for (index, capsule) in kit.capsules.iter().enumerate() {
            let audited = audit_transparent_capsule(capsule, Some(&pin), || false).unwrap();
            assert_eq!(audited.capsule_index, index as u64);
            assert_eq!(audited.pinned, Some(true), "{id} {index}");
        }
    }
}

struct Recipient {
    public: Vec<u8>,
    private: Vec<u8>,
    digest: String,
}

fn recipient(seed_hex: &str, digest: &Value) -> Recipient {
    let seed = hex::decode(seed_hex).unwrap();
    let (public, private) = ml_kem_1024::KG::keygen_from_seed(
        seed[..32].try_into().unwrap(),
        seed[32..].try_into().unwrap(),
    );
    Recipient {
        public: public.into_bytes().to_vec(),
        private: private.into_bytes().to_vec(),
        digest: digest.as_str().unwrap().to_owned(),
    }
}

fn hash_frame(purpose: &str, fields: &[(u8, &[u8])]) -> Vec<u8> {
    let mut output = b"QVHF\x00\x01".to_vec();
    for value in ["qv-v3", "qv-hash-frame-v1", purpose] {
        output.extend_from_slice(&(value.len() as u16).to_be_bytes());
        output.extend_from_slice(value.as_bytes());
    }
    output.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    for (index, (kind, bytes)) in fields.iter().enumerate() {
        output.extend_from_slice(&((index + 1) as u16).to_be_bytes());
        output.extend_from_slice(&[*kind, 0]);
        output.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        output.extend_from_slice(bytes);
    }
    output
}

/// Open a sealed carrier with its recipient's key, independently of the product reader, and
/// return its padded QVSP plaintext.
fn sealed_qvsp(carrier: &[u8], recipient: &Recipient) -> Vec<u8> {
    let shared = qvault_core::decapsulate(&carrier[36..1_604], &recipient.private).unwrap();
    let reference = canonicalize_json_to_bytes(&json!({
        "digestAlgorithm": "QV-DIGEST-SHA3-512-v1",
        "digestValue": recipient.digest,
        "objectType": "public-key",
    }))
    .unwrap();
    let key_context = hash_frame(
        "sealed-carrier-key-context/v1",
        &[
            (3, &3_u64.to_be_bytes()),
            (2, b"QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1"),
            (2, b"QV-SEALED-CAPSULE-CONTEXT-v1"),
            (1, &carrier[..1_636]),
            (6, &reference),
        ],
    );
    let check = kmac256(&shared, &key_context, 32, "QV-v3 sealed carrier key check").unwrap();
    assert_eq!(check.as_slice(), &carrier[1_636..1_668]);
    let root = kmac256(
        &shared,
        &key_context,
        32,
        "QV-v3 sealed carrier record root",
    )
    .unwrap();
    let iv_key = kmac256(&shared, &key_context, 32, "QV-v3 sealed carrier IV key").unwrap();
    let prefix = kmac256(
        &iv_key,
        &key_context,
        8,
        "QV-v3 sealed carrier nonce prefix",
    )
    .unwrap();
    let count = u32::from_be_bytes(carrier[12..16].try_into().unwrap());
    let mut plaintext = Vec::new();
    let mut offset = 1_668;
    for index in 0..count {
        let length = u32::from_be_bytes(carrier[offset + 4..offset + 8].try_into().unwrap());
        let context = |purpose| {
            hash_frame(
                purpose,
                &[
                    (1, &carrier[..1_668]),
                    (3, &u64::from(index).to_be_bytes()),
                    (3, &u64::from(length).to_be_bytes()),
                    (3, &u64::from(length).to_be_bytes()),
                    (3, &u64::from(count).to_be_bytes()),
                ],
            )
        };
        let key = kmac256(
            &root,
            &context("sealed-carrier-record-key-context/v1"),
            32,
            "QV-v3 sealed carrier record key",
        )
        .unwrap();
        let mut nonce = prefix.to_vec();
        nonce.extend_from_slice(&index.to_be_bytes());
        let body = offset + 8..offset + 8 + length as usize + 16;
        plaintext.extend(
            Aes256Gcm::new_from_slice(&key)
                .unwrap()
                .decrypt(
                    nonce.as_slice().try_into().unwrap(),
                    Payload {
                        msg: &carrier[body.clone()],
                        aad: &context("sealed-carrier-record-aad/v1"),
                    },
                )
                .unwrap(),
        );
        offset = body.end;
    }
    assert_eq!(offset, carrier.len());
    plaintext
}

#[test]
fn rust_seals_every_seeded_kit_to_the_same_qvsp_plaintexts() {
    let kat = kat();
    for case in kat["sealedCases"].as_array().unwrap() {
        let id = case["caseId"].as_str().unwrap();
        let keys: Vec<Recipient> = case["recipientSeedsHex"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["recipientPublicKeyDigests"].as_array().unwrap())
            .map(|(seed, digest)| recipient(seed.as_str().unwrap(), digest))
            .collect();
        let self_check = case
            .get("selfCheckSeedHex")
            .map(|seed| recipient(seed.as_str().unwrap(), &case["selfCheckPublicKeyDigest"]));
        let owners = numbers(&case["recipientOfCapsule"]);
        let recipients: Vec<&[u8]> = owners
            .iter()
            .map(|index| keys[*index].public.as_slice())
            .collect();
        let kit = run_case(
            case,
            &Disclosure::Sealed {
                recipients: &recipients,
                self_check: self_check.as_ref().map(|key| key.public.as_slice()),
                padding_floor_class_id: case["paddingFloorClassId"].as_u64().unwrap() as u16,
            },
        );
        let class = case["paddedSizeClassId"].as_u64().unwrap() as u16;
        let mut salts = BTreeSet::new();
        let mut opened = |carriers: &[zeroize::Zeroizing<Vec<u8>>], keys: &[&Recipient]| {
            carriers
                .iter()
                .enumerate()
                .map(|(index, carrier)| {
                    let structure = read_qvcs_structure(carrier).unwrap();
                    assert_eq!(structure.padded_size_class_id, class, "{id} {index}");
                    assert!(
                        salts.insert(structure.carrier_salt.to_vec()),
                        "{id} salt reused"
                    );
                    sha3_512_hex(&sealed_qvsp(carrier, keys[index]))
                })
                .collect::<Vec<_>>()
        };
        let owner_keys: Vec<&Recipient> = owners.iter().map(|index| &keys[*index]).collect();
        let capsules = opened(&kit.capsules, &owner_keys);
        assert_eq!(Value::from(capsules), case["capsuleQvspSha3_512"], "{id}");
        let checks = match &self_check {
            Some(key) => opened(
                &kit.self_check_capsules,
                &vec![key; kit.self_check_capsules.len()],
            ),
            None => {
                assert!(kit.self_check_capsules.is_empty());
                Vec::new()
            }
        };
        assert_eq!(
            Value::from(checks),
            case["selfCheckQvspSha3_512"],
            "{id} self-check"
        );
        let lengths: Vec<usize> = kit.capsules.iter().map(|carrier| carrier.len()).collect();
        assert_eq!(lengths, numbers(&case["carrierBytes"]), "{id} lengths");
    }
}

#[test]
fn creation_refuses_unusable_requests_before_any_random_draw() {
    let bytes = vec![7_u8; 100];
    let one = [CreationEntry {
        logical_name: "recovered.bin",
        media_type: Some("application/octet-stream"),
        bytes: &bytes,
    }];
    let two = [
        CreationEntry {
            logical_name: "a.bin",
            media_type: Some("application/octet-stream"),
            bytes: &bytes,
        },
        CreationEntry {
            logical_name: "b.bin",
            media_type: Some("application/octet-stream"),
            bytes: &bytes,
        },
    ];
    let large = vec![0_u8; MAXIMUM_SOURCE_BYTES + 1];
    let oversized = [CreationEntry {
        logical_name: "recovered.bin",
        media_type: Some("application/octet-stream"),
        bytes: &large,
    }];
    let refused = |profile: &str, t: u8, n: u8, entries: &[CreationEntry<'_>]| {
        create_personal_kit(
            profile,
            t,
            n,
            entries,
            &Disclosure::Transparent,
            |_: &mut [u8]| -> CarrierResult<()> { panic!("random drawn") },
            || false,
        )
        .map(drop)
        .unwrap_err()
        .code()
    };
    let default = "QV-ARCHIVE-STATE-v1";
    assert_eq!(
        refused(default, 1, 3, &one),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        refused(default, 3, 3, &one),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        refused(default, 2, 17, &one),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        refused(default, 2, 3, &two),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(refused(default, 2, 3, &[]), CarrierErrorCode::FormatInvalid);
    assert_eq!(
        refused(default, 2, 3, &oversized),
        CarrierErrorCode::ResourceLimit
    );
    assert_eq!(
        refused("QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1", 2, 3, &one),
        CarrierErrorCode::UnsupportedSuite
    );
    // A randomness failure and a cancellation stop creation and return their own class.
    let failed = create_personal_kit(
        default,
        2,
        3,
        &one,
        &Disclosure::Transparent,
        |_: &mut [u8]| Err(CarrierError::new(CarrierErrorCode::ProviderFailure)),
        || false,
    );
    assert_eq!(
        failed.map(drop).unwrap_err().code(),
        CarrierErrorCode::ProviderFailure
    );
    let cancelled = create_personal_kit(
        default,
        2,
        3,
        &one,
        &Disclosure::Transparent,
        |_: &mut [u8]| Ok(()),
        || true,
    );
    assert_eq!(
        cancelled.map(drop).unwrap_err().code(),
        CarrierErrorCode::Cancelled
    );
    // A multi-entry tree needs 2 to 16 entries in ascending order and one spelling per directory.
    let multi = "QV-PERSONAL-MULTI-ENTRY-v1";
    assert_eq!(refused(multi, 2, 3, &one), CarrierErrorCode::ResourceLimit);
    let names: Vec<String> = (0..17).map(|index| format!("f{index:02}.bin")).collect();
    let many: Vec<CreationEntry<'_>> = names
        .iter()
        .map(|name| CreationEntry {
            logical_name: name,
            media_type: Some("application/octet-stream"),
            bytes: &bytes,
        })
        .collect();
    assert_eq!(refused(multi, 2, 3, &many), CarrierErrorCode::ResourceLimit);
    let mixed_case = [
        CreationEntry {
            logical_name: "Docs/a.txt",
            media_type: Some("text/plain"),
            bytes: &bytes,
        },
        CreationEntry {
            logical_name: "docs/b.txt",
            media_type: Some("text/plain"),
            bytes: &bytes,
        },
    ];
    assert_eq!(
        refused(multi, 2, 3, &mixed_case),
        CarrierErrorCode::FormatInvalid
    );
    let unsafe_name = [CreationEntry {
        logical_name: "../escape.bin",
        media_type: Some("application/octet-stream"),
        bytes: &bytes,
    }];
    assert_eq!(
        refused(default, 2, 3, &unsafe_name),
        CarrierErrorCode::FormatInvalid
    );
    let unordered = [
        CreationEntry {
            logical_name: "b.bin",
            media_type: Some("application/octet-stream"),
            bytes: &bytes,
        },
        CreationEntry {
            logical_name: "a.bin",
            media_type: Some("application/octet-stream"),
            bytes: &bytes,
        },
    ];
    assert_eq!(
        refused(multi, 2, 3, &unordered),
        CarrierErrorCode::FormatInvalid
    );
    // A sealed kit takes the ordinary or multi-entry profile, one 1,568-byte key per capsule
    // and a padding floor of class 1 to 5.
    let key = vec![0_u8; 1_568];
    let short = vec![0_u8; 1_567];
    let sealed = |profile: &str, recipients: &[&[u8]], self_check: Option<&[u8]>, floor: u16| {
        create_personal_kit(
            profile,
            2,
            3,
            &one,
            &Disclosure::Sealed {
                recipients,
                self_check,
                padding_floor_class_id: floor,
            },
            |_: &mut [u8]| -> CarrierResult<()> { panic!("random drawn") },
            || false,
        )
        .map(drop)
        .unwrap_err()
        .code()
    };
    let three: [&[u8]; 3] = [&key, &key, &key];
    for profile in [
        "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1",
        "QV-PERSONAL-TRANSPARENT-INVENTORY-v1",
    ] {
        assert_eq!(
            sealed(profile, &three, None, 1),
            CarrierErrorCode::UnsupportedSuite
        );
    }
    assert_eq!(
        sealed(default, &three[..2], None, 1),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        sealed(default, &[&key, &key, &short], None, 1),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        sealed(default, &three, Some(&short), 1),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        sealed(default, &three, None, 0),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        sealed(default, &three, None, 6),
        CarrierErrorCode::ResourceLimit
    );
    // A recipient key that fails the FIPS 203 modulus check is refused when its carrier is sealed.
    let mut unreduced = key.clone();
    unreduced[..2].copy_from_slice(&[0xff, 0xff]);
    let result = create_personal_kit(
        default,
        2,
        3,
        &one,
        &Disclosure::Sealed {
            recipients: &[&unreduced, &unreduced, &unreduced],
            self_check: None,
            padding_floor_class_id: 1,
        },
        |output: &mut [u8]| {
            output.fill(1);
            Ok(())
        },
        || false,
    );
    assert_eq!(
        result.map(drop).unwrap_err().code(),
        CarrierErrorCode::FormatInvalid
    );
    // A media type the representation profile refuses fails at the QVRP readback, after the draws.
    let bad_media = [CreationEntry {
        logical_name: "recovered.bin",
        media_type: Some("not a media type"),
        bytes: &bytes,
    }];
    let result = create_personal_kit(
        default,
        2,
        3,
        &bad_media,
        &Disclosure::Transparent,
        |output: &mut [u8]| {
            output.fill(1);
            Ok(())
        },
        || false,
    );
    assert_eq!(
        result.map(drop).unwrap_err().code(),
        CarrierErrorCode::FormatInvalid
    );
}
