//! Public synthetic KAT construction. No carrier reader or writer invokes it.
use fips203::{ml_kem_1024::EncapsKey, traits::SerDes};
use zeroize::Zeroizing;

use super::{
    archive_objects::TypedReference,
    carrier::recipient_public_key_digest,
    digest::{
        encode_hash_frame, HashField, HashFieldValue, Purpose, COMPOSITE_CARRIER_CONTEXT,
        COMPOSITE_FIXED_INFO, PUBLIC_KEY_REFERENCE,
    },
};
use crate::{
    error::err, hash::sha3_512, manifest::jcs::canonicalize_json_to_bytes, QvError, Result,
};
use HashFieldValue::{AsciiId, CanonicalJcs, Octets, Uint64};

pub const SUITE_ID: &str = "QV-CAPSULE-ML-KEM-1024-HQC-5-KMAC256-AES-256-GCM-RECORDS-v1";

pub struct Components<'a> {
    pub ml_secret: &'a [u8],
    pub hqc_secret: &'a [u8],
    pub ml_ciphertext: &'a [u8],
    pub hqc_ciphertext: &'a [u8],
    pub ml_key: &'a [u8],
    pub hqc_key: &'a [u8],
}

/// Obtain all four fields from the authenticated operation that selects the recipient.
pub struct CarrierContext<'a> {
    pub format_generation: u16,
    pub suite_code: u16,
    pub carrier_salt: &'a [u8],
    pub recipient_key_ref: &'a TypedReference,
}

fn invalid() -> QvError {
    err("invalid composite KEM input")
}

fn frame(purpose: Purpose, values: &[HashFieldValue<'_>]) -> Result<Vec<u8>> {
    let fields: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(i, &value)| HashField {
            id: (i + 1) as u16,
            value,
        })
        .collect();
    encode_hash_frame(purpose, &fields).map_err(|_| invalid())
}

fn key_ref(algorithm: &str, encoding: &str, key: &[u8]) -> Result<TypedReference> {
    let data = frame(
        PUBLIC_KEY_REFERENCE,
        &[
            AsciiId("QV-KEY-OBJECT-GENERATION-1"),
            AsciiId(algorithm),
            AsciiId(encoding),
            Octets(key),
        ],
    )?;
    Ok(TypedReference::from_digest("public-key", &sha3_512(&data)))
}

fn as_jcs(reference: &TypedReference) -> Result<Vec<u8>> {
    canonicalize_json_to_bytes(&serde_json::json!({
        "digestAlgorithm": reference.digest_algorithm, "digestValue": reference.digest_value,
        "objectType": reference.object_type,
    }))
}

pub fn composite_recipient_ref(ml_key: &[u8], hqc_key: &[u8]) -> Result<TypedReference> {
    if hqc_key.len() != 7237 || hqc_key[7236] & 0xe0 != 0 {
        return Err(invalid());
    }
    EncapsKey::try_from_bytes(ml_key.try_into().map_err(|_| invalid())?).map_err(|_| invalid())?;
    key_ref(
        "ML-KEM-1024-HQC-5-SPEC-5.1-v1",
        "ML-KEM-1024-HQC-5-SPEC-5.1-RAW-EK-v1",
        &[ml_key, hqc_key].concat(),
    )
}

fn combine_with(
    suite: &str,
    f: &Components<'_>,
    ctx: &CarrierContext<'_>,
    provider: impl FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Vec<u8>>> {
    if suite != SUITE_ID
        || ctx.format_generation != 3
        || ctx.suite_code != 2
        || ctx.carrier_salt.len() != 32
        || f.ml_ciphertext.len() != 1568
        || f.hqc_ciphertext.len() != 14421
        || f.hqc_ciphertext[7204] & 0xe0 != 0
        || f.ml_secret.len() != 32
        || f.hqc_secret.len() != 32
    {
        return Err(invalid());
    }
    let recipient = composite_recipient_ref(f.ml_key, f.hqc_key)?;
    if &recipient != ctx.recipient_key_ref {
        return Err(invalid());
    }

    let ml = TypedReference::from_digest(
        "public-key",
        &recipient_public_key_digest(f.ml_key).map_err(|_| invalid())?,
    );
    let hqc = key_ref("HQC-5-SPEC-5.1-v1", "HQC-5-SPEC-5.1-RAW-EK-v1", f.hqc_key)?;
    let carrier = frame(
        COMPOSITE_CARRIER_CONTEXT,
        &[
            Uint64(ctx.format_generation.into()),
            Uint64(ctx.suite_code.into()),
            Octets(ctx.carrier_salt),
            CanonicalJcs(&as_jcs(&recipient)?),
        ],
    )?;
    let fixed = frame(
        COMPOSITE_FIXED_INFO,
        &[
            AsciiId(suite),
            Octets(f.ml_ciphertext),
            Octets(f.hqc_ciphertext),
            CanonicalJcs(&as_jcs(&ml)?),
            CanonicalJcs(&as_jcs(&hqc)?),
            Octets(&carrier),
        ],
    )?;
    // Allocate the final exact capacity before copying either shared secret.
    let mut message = Zeroizing::new(Vec::with_capacity(4 + 32 + 32 + fixed.len()));
    message.extend_from_slice(&1u32.to_be_bytes());
    message.extend_from_slice(f.ml_secret);
    message.extend_from_slice(f.hqc_secret);
    message.extend_from_slice(&fixed);
    let result = provider(&message)?;
    if result.len() != 32 {
        return Err(invalid());
    }
    Ok(result)
}

pub fn combine_candidate_kem(
    suite: &str,
    components: &Components<'_>,
    context: &CarrierContext<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    combine_with(suite, components, context, |message| {
        crate::kdf::kmac256(&[0; 132], message, 32, "KDF")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips203::{
        ml_kem_1024::KG,
        traits::{Decaps, Encaps, KeyGen},
    };

    #[derive(Clone)]
    struct Inputs {
        ml_key: Vec<u8>,
        hqc_key: Vec<u8>,
        ml_ct: Vec<u8>,
        hqc_ct: Vec<u8>,
        ml_secret: Vec<u8>,
        hqc_secret: Vec<u8>,
        salt: Vec<u8>,
    }
    impl Inputs {
        fn fixture() -> Self {
            let seed = |offset: u8| std::array::from_fn(|i| offset.wrapping_add(i as u8));
            let buf = |n: usize, offset: u8| {
                (0..n)
                    .map(|i| offset.wrapping_add(i as u8))
                    .collect::<Vec<_>>()
            };
            let (ek, dk) = KG::keygen_from_seed(seed(0), seed(32));
            let (secret, ct) = ek.encaps_from_seed(&seed(0xa0));
            let recovered = dk.try_decaps(&ct).unwrap().into_bytes();
            let ml_secret = secret.into_bytes();
            assert_eq!(recovered, ml_secret);
            let mut hqc_key = buf(7237, 0x23);
            hqc_key[7236] &= 0x1f;
            let mut hqc_ct = buf(14421, 0x41);
            hqc_ct[7204] &= 0x1f;
            Self {
                ml_key: ek.into_bytes().to_vec(),
                hqc_key,
                ml_ct: ct.into_bytes().to_vec(),
                hqc_ct,
                ml_secret: ml_secret.to_vec(),
                hqc_secret: buf(32, 0x51),
                salt: buf(32, 0x61),
            }
        }
        fn components(&self) -> Components<'_> {
            Components {
                ml_key: &self.ml_key,
                hqc_key: &self.hqc_key,
                ml_secret: &self.ml_secret,
                hqc_secret: &self.hqc_secret,
                ml_ciphertext: &self.ml_ct,
                hqc_ciphertext: &self.hqc_ct,
            }
        }
        fn context<'a>(&'a self, recipient: &'a TypedReference) -> CarrierContext<'a> {
            CarrierContext {
                format_generation: 3,
                suite_code: 2,
                carrier_salt: &self.salt,
                recipient_key_ref: recipient,
            }
        }
    }

    #[test]
    fn seeded_ml_kem_and_openssl_match_the_shared_kat() {
        let kat: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/data/archive-agility/composite-kem-v1.kat.json"
        ))
        .unwrap();
        let base = Inputs::fixture();
        assert_eq!(kat["suiteId"], SUITE_ID);
        assert_eq!(
            kat["mlPublicKeySha3_512"],
            hex::encode(sha3_512(&base.ml_key))
        );
        assert_eq!(
            kat["mlCiphertextSha3_512"],
            hex::encode(sha3_512(&base.ml_ct))
        );
        let cases = kat["cases"].as_object().unwrap();
        assert_eq!(cases.len(), 9);
        let mut distinct = std::collections::BTreeSet::new();
        for (name, expected) in cases {
            let mut input = base.clone();
            match name.as_str() {
                "base" => {}
                "ml-secret" => input.ml_secret[0] ^= 1,
                "hqc-secret" => input.hqc_secret[0] ^= 1,
                "ml-ciphertext" => input.ml_ct[0] ^= 1,
                "hqc-ciphertext" => input.hqc_ct[0] ^= 1,
                "ml-key" => input.ml_key[1567] ^= 1,
                "hqc-key" => input.hqc_key[0] ^= 1,
                "carrier-salt" => input.salt[0] ^= 1,
                "both-ciphertexts" => {
                    input.ml_ct[0] ^= 1;
                    input.hqc_ct[0] ^= 1;
                }
                _ => panic!("unknown KAT case {name}"),
            }
            let recipient = composite_recipient_ref(&input.ml_key, &input.hqc_key).unwrap();
            let result =
                combine_candidate_kem(SUITE_ID, &input.components(), &input.context(&recipient))
                    .unwrap();
            let output = hex::encode(&*result);
            assert_eq!(expected, &output, "{name}");
            assert!(distinct.insert(output));
        }
    }

    /// Run explicitly with the pinned, public HQC-5 response file on fd 3.
    #[cfg(unix)]
    #[test]
    #[ignore = "requires the official HQC-5 v5.1 known-answer file on fd 3"]
    fn official_hqc5_components_match_both_javascript_providers() {
        use std::io::Read;

        let file = std::fs::File::open("/dev/fd/3").unwrap();
        let mut bytes = Vec::new();
        file.take(4_358_400).read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 4_358_399);
        assert_eq!(
            hex::encode(sha3_512(&bytes)),
            concat!(
                "4fa232f9df653632fb6be64df7261daf48f37c3c489016d5f9acb1fd9883aea1",
                "d98589ff867f810d82fc6f1539c3d313c82371be36173e6d3c4ab2a0376b309b"
            )
        );
        let text = std::str::from_utf8(&bytes).unwrap();
        let mut input = Inputs::fixture();
        let mut outputs = Vec::new();
        for (number, record) in text
            .split("\n\n")
            .filter(|s| s.contains("count = "))
            .enumerate()
        {
            let field = |prefix| {
                record
                    .lines()
                    .find_map(|line| line.strip_prefix(prefix))
                    .unwrap()
            };
            assert_eq!(field("count = ").parse::<usize>().unwrap(), number);
            input.hqc_key = hex::decode(field("pk = ")).unwrap();
            input.hqc_ct = hex::decode(field("ct = ")).unwrap();
            input.hqc_secret = hex::decode(field("ss = ")).unwrap();
            let recipient = composite_recipient_ref(&input.ml_key, &input.hqc_key).unwrap();
            let value =
                combine_candidate_kem(SUITE_ID, &input.components(), &input.context(&recipient))
                    .unwrap();
            outputs.extend_from_slice(&value);
            input.salt[0] ^= 1;
            let changed =
                combine_candidate_kem(SUITE_ID, &input.components(), &input.context(&recipient))
                    .unwrap();
            assert_ne!(&*value, &*changed);
            input.salt[0] ^= 1;
        }
        assert_eq!(outputs.len(), 100 * 32);
        assert_eq!(
            hex::encode(sha3_512(&outputs)),
            concat!(
                "333919c30a08d4c332c52ee03c3c3994ebb5cc70b3dc0a35edc191a6449491a",
                "485db5587e4bcb4b4d4e1c4399b65d9003e4a8d3fe92426b196f162c0d079402a"
            )
        );
    }

    #[test]
    fn invalid_inputs_never_enter_the_provider() {
        let base = Inputs::fixture();
        let recipient = composite_recipient_ref(&base.ml_key, &base.hqc_key).unwrap();
        let reject = |suite: &str, f: Components<'_>, ctx: CarrierContext<'_>| {
            assert!(combine_with(suite, &f, &ctx, |_| panic!("provider must not run")).is_err());
        };
        reject("foreign", base.components(), base.context(&recipient));
        reject(
            SUITE_ID,
            base.components(),
            CarrierContext {
                suite_code: 1,
                ..base.context(&recipient)
            },
        );
        reject(
            SUITE_ID,
            base.components(),
            CarrierContext {
                format_generation: 2,
                ..base.context(&recipient)
            },
        );
        for length in [31, 33] {
            reject(
                SUITE_ID,
                base.components(),
                CarrierContext {
                    carrier_salt: &vec![0; length],
                    ..base.context(&recipient)
                },
            );
        }
        let foreign_recipient = TypedReference::from_digest("public-key", &[0; 64]);
        reject(
            SUITE_ID,
            base.components(),
            base.context(&foreign_recipient),
        );
        let wrong_type = TypedReference {
            object_type: "manifest".into(),
            ..recipient.clone()
        };
        reject(SUITE_ID, base.components(), base.context(&wrong_type));
        for field in 0..6 {
            for longer in [false, true] {
                let mut changed = base.clone();
                let data = match field {
                    0 => &mut changed.ml_secret,
                    1 => &mut changed.hqc_secret,
                    2 => &mut changed.ml_ct,
                    3 => &mut changed.hqc_ct,
                    4 => &mut changed.ml_key,
                    _ => &mut changed.hqc_key,
                };
                if longer {
                    data.push(0);
                } else {
                    data.pop();
                }
                reject(SUITE_ID, changed.components(), changed.context(&recipient));
            }
        }
        let mut malformed = base.clone();
        malformed.ml_key[..2].fill(0xff);
        reject(
            SUITE_ID,
            malformed.components(),
            malformed.context(&recipient),
        );
        malformed = base.clone();
        malformed.hqc_key[7236] |= 0x80;
        reject(
            SUITE_ID,
            malformed.components(),
            malformed.context(&recipient),
        );
        malformed = base.clone();
        malformed.hqc_ct[7204] |= 0x80;
        reject(
            SUITE_ID,
            malformed.components(),
            malformed.context(&recipient),
        );
        reject(
            SUITE_ID,
            Components {
                ml_ciphertext: &base.hqc_ct,
                hqc_ciphertext: &base.ml_ct,
                ..base.components()
            },
            base.context(&recipient),
        );
        let mut calls = 0;
        assert!(combine_with(
            SUITE_ID,
            &base.components(),
            &base.context(&recipient),
            |_| {
                calls += 1;
                Err(err("test provider failed"))
            }
        )
        .is_err());
        assert_eq!(calls, 1);
    }
}
