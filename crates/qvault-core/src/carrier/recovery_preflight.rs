//! Carrier-independent recovery provider preflight.
//!
//! This module is deliberately not exported while the recovery
//! facade is being frozen.  Every input below is published, non-secret test
//! material.  Artifact, candidate, share, fragment, KEK, DEK, and payload bytes
//! are forbidden from this preflight.

use aes_gcm::aead::{Aead, AeadCore, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use fips203::ml_kem_1024;
use fips203::traits::{KeyGen, SerDes};
use qvault_openssl_provider::aes256_kw_unwrap_32;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::timing_safe_equal;
use crate::hash::sha3_512;
use crate::kdf::kmac256;
use crate::manifest::strict_json::parse_json_bytes_strict;
use crate::mlkem::{decapsulate, encapsulate};

use super::qvcs::{key_context_parts, record_context_parts};
use super::{
    encode_local_spool_record_aad, CarrierError, CarrierErrorCode, CarrierResult, SpoolPurpose,
};

const RANDOM_PROBE_BYTES: usize = 40;
const COMPOSITION_KAT_BYTES: &[u8] =
    include_bytes!("../../tests/data/corpus/v3/crypto-suite/composition.kat.json");
const LOCAL_SPOOL_KAT_BYTES: &[u8] =
    include_bytes!("../../tests/data/corpus/v3/m2/local-spool-contexts.kat.json");
const PROVIDER_PREFLIGHT_KAT_BYTES: &[u8] =
    include_bytes!("../../tests/data/corpus/v3/m2/provider-preflight.kat.json");
const ML_KEM_SEED_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const ML_KEM_PUBLIC_KEY_DIGEST_HEX: &str = "51557ffe635255199247df6ce698ff688c3f56e5def423533d543e34dce39d02930b358c150f4300920df104d85b9f62f3a0f525d11c9bb88162a21d36d5af6f";
const ML_KEM_PRIVATE_KEY_DIGEST_HEX: &str = "a1d0bd1cc897b8d250bb45a124abb059df5a3d8f26430675c57b3a46417e053667b3682c7940768e2c8e44a5e016c34ee9dd4a10ba80d89c6d5ae3cdc63cf3af";
const ML_KEM_CIPHERTEXT_DIGEST_HEX: &str = "0b9ddac8f64ab278f35b9ee6e86235cfd5dee3a259b525c02aa93c121194f2e1a31a6d7126272541dfda9fc61a7ad7ca9bfed3013a04b0d69971a9992463713b";
const ML_KEM_SHARED_SECRET_HEX: &str =
    "c5960fa68784df41af3d9defaf85b76c6363d85595a3c8603a7e1be0ef697ffc";

type Aes256GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecoveryPreflightProfile {
    Qvct,
    Qvcs,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RecoveryPreflightCounters {
    pub random_bytes: u64,
    pub ml_kem_seed_expand: u64,
    pub ml_kem_encapsulate: u64,
    pub ml_kem_decapsulate: u64,
    pub kmac256_l256: u64,
    pub kmac256_l64: u64,
    pub aes_256_kw_unwrap_32: u64,
    pub aes_256_gcm_encrypt: u64,
    pub aes_256_gcm_decrypt: u64,
}

impl RecoveryPreflightCounters {
    pub(crate) const fn expected(profile: RecoveryPreflightProfile) -> Self {
        match profile {
            RecoveryPreflightProfile::Qvct => Self {
                random_bytes: 1,
                ml_kem_seed_expand: 0,
                ml_kem_encapsulate: 0,
                ml_kem_decapsulate: 0,
                kmac256_l256: 5,
                kmac256_l64: 1,
                aes_256_kw_unwrap_32: 1,
                aes_256_gcm_encrypt: 1,
                aes_256_gcm_decrypt: 2,
            },
            RecoveryPreflightProfile::Qvcs => Self {
                random_bytes: 1,
                ml_kem_seed_expand: 1,
                ml_kem_encapsulate: 1,
                ml_kem_decapsulate: 1,
                kmac256_l256: 9,
                kmac256_l64: 2,
                aes_256_kw_unwrap_32: 1,
                aes_256_gcm_encrypt: 1,
                aes_256_gcm_decrypt: 3,
            },
        }
    }
}

/// Published test-only continuation material.  These bytes must never be
/// accepted as an artifact candidate even though their algorithmic roles are
/// key/ciphertext/shared-secret shaped.
pub(crate) struct PublicMlKemDummyContinuation {
    public_key: Zeroizing<[u8; 1_568]>,
    private_key: Zeroizing<[u8; 3_168]>,
    ciphertext: Zeroizing<Vec<u8>>,
    shared_secret: Zeroizing<[u8; 32]>,
}

impl PublicMlKemDummyContinuation {
    pub(crate) fn public_key(&self) -> &[u8] {
        self.public_key.as_slice()
    }

    pub(crate) fn private_key(&self) -> &[u8] {
        self.private_key.as_slice()
    }

    pub(crate) fn ciphertext(&self) -> &[u8] {
        self.ciphertext.as_slice()
    }

    pub(crate) fn shared_secret(&self) -> &[u8; 32] {
        &self.shared_secret
    }
}

impl core::fmt::Debug for PublicMlKemDummyContinuation {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PublicMlKemDummyContinuation(<published test tuple>)")
    }
}

#[derive(Debug)]
pub(crate) struct RecoveryPreflightResult {
    pub counters: RecoveryPreflightCounters,
    pub dummy_continuation: Option<PublicMlKemDummyContinuation>,
    pub trace: Vec<&'static str>,
}

fn provider_failure<T>() -> CarrierResult<T> {
    Err(CarrierError::new(CarrierErrorCode::ProviderFailure))
}

fn check_cancelled(cancelled: &mut impl FnMut() -> bool) -> CarrierResult<()> {
    if cancelled() {
        return Err(CarrierError::new(CarrierErrorCode::Cancelled));
    }
    Ok(())
}

fn fixed_hex<const N: usize>(value: &str) -> CarrierResult<[u8; N]> {
    let mut decoded = Zeroizing::new(
        hex::decode(value).map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    let fixed = decoded
        .as_slice()
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure));
    decoded.zeroize();
    fixed
}

fn corpus_bytes(value: &Value, section: &str, name: &str) -> CarrierResult<Zeroizing<Vec<u8>>> {
    let encoded = value
        .get(section)
        .and_then(|section| section.get(name))
        .and_then(Value::as_str)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    hex::decode(encoded)
        .map(Zeroizing::new)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))
}

#[allow(clippy::too_many_arguments)]
fn checked_kmac(
    key: &[u8],
    input: &[u8],
    output_bytes: usize,
    customization: &str,
    expected: &[u8],
    trace_entry: &'static str,
    trace: &mut Vec<&'static str>,
    counters: &mut RecoveryPreflightCounters,
    cancelled: &mut impl FnMut() -> bool,
) -> CarrierResult<()> {
    check_cancelled(cancelled)?;
    match output_bytes {
        32 => counters.kmac256_l256 += 1,
        8 => counters.kmac256_l64 += 1,
        _ => return provider_failure(),
    }
    trace.push(trace_entry);
    let output = kmac256(key, input, output_bytes, customization)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    if output.len() != output_bytes || !timing_safe_equal(output.as_slice(), expected) {
        return provider_failure();
    }
    Ok(())
}

fn run_qvct_composition_kats(
    composition: &Value,
    counters: &mut RecoveryPreflightCounters,
    trace: &mut Vec<&'static str>,
    cancelled: &mut impl FnMut() -> bool,
) -> CarrierResult<()> {
    let recovery_secret = corpus_bytes(composition, "inputs", "recoverySecret")?;
    let dek = corpus_bytes(composition, "inputs", "dek")?;
    let slot_context = corpus_bytes(composition, "expected", "slotContextHex")?;
    let kek = corpus_bytes(composition, "expected", "kekHex")?;
    checked_kmac(
        &recovery_secret,
        &slot_context,
        32,
        "QV-v3 slot KEK",
        &kek,
        "slot:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;

    check_cancelled(cancelled)?;
    let wrapped = corpus_bytes(composition, "expected", "wrappedDekHex")?;
    let kek_fixed: [u8; 32] = kek
        .as_slice()
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let wrapped_fixed: [u8; 40] = wrapped
        .as_slice()
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    counters.aes_256_kw_unwrap_32 += 1;
    trace.push("slot:aes-256-kw-unwrap-32");
    let unwrapped = aes256_kw_unwrap_32(&kek_fixed, &wrapped_fixed)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    if !timing_safe_equal(&*unwrapped, &dek) {
        return provider_failure();
    }

    let tag_key_context = corpus_bytes(composition, "expected", "slotTagKeyContextHex")?;
    let tag_key = corpus_bytes(composition, "expected", "kslotTagHex")?;
    checked_kmac(
        &dek,
        &tag_key_context,
        32,
        "QV-v3 slot-set tag key",
        &tag_key,
        "slot:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;
    let tag_input = corpus_bytes(composition, "expected", "slotTagInputHex")?;
    let tag = corpus_bytes(composition, "expected", "slotSetTagHex")?;
    checked_kmac(
        &tag_key,
        &tag_input,
        32,
        "QV-v3 slot-set tag",
        &tag,
        "slot:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;

    let payload_context = corpus_bytes(composition, "expected", "payloadContextHex")?;
    let encryption_key = corpus_bytes(composition, "expected", "kencHex")?;
    checked_kmac(
        &dek,
        &payload_context,
        32,
        "QV-v3 payload encryption key",
        &encryption_key,
        "payload:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;
    let iv_key = corpus_bytes(composition, "expected", "kivHex")?;
    checked_kmac(
        &dek,
        &payload_context,
        32,
        "QV-v3 payload IV key",
        &iv_key,
        "payload:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;
    let payload_domain = corpus_bytes(composition, "inputs", "payloadDomain")?;
    let nonce_prefix = corpus_bytes(composition, "expected", "noncePrefixHex")?;
    checked_kmac(
        &iv_key,
        &payload_domain,
        8,
        "QV-v3 payload nonce prefix",
        &nonce_prefix,
        "payload:kmac256-l64",
        trace,
        counters,
        cancelled,
    )?;

    check_cancelled(cancelled)?;
    let key_fixed: [u8; 32] = encryption_key
        .as_slice()
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let nonce_bytes = corpus_bytes(composition, "expected", "nonceHex")?;
    let nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let aad = corpus_bytes(composition, "expected", "aadHex")?;
    let ciphertext = corpus_bytes(composition, "expected", "ciphertextHex")?;
    let gcm_tag = corpus_bytes(composition, "expected", "gcmTagHex")?;
    let expected_plaintext = corpus_bytes(composition, "inputs", "plaintextHex")?;
    let mut sealed = Zeroizing::new(Vec::with_capacity(ciphertext.len() + gcm_tag.len()));
    sealed.extend_from_slice(&ciphertext);
    sealed.extend_from_slice(&gcm_tag);
    counters.aes_256_gcm_decrypt += 1;
    trace.push("payload:aes-256-gcm-decrypt");
    let cipher = Aes256Gcm::new_from_slice(&key_fixed)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    if !timing_safe_equal(&plaintext, &expected_plaintext) {
        return provider_failure();
    }
    Ok(())
}

fn run_spool_kat(
    local_spool: &Value,
    counters: &mut RecoveryPreflightCounters,
    trace: &mut Vec<&'static str>,
    cancelled: &mut impl FnMut() -> bool,
) -> CarrierResult<()> {
    let key = corpus_bytes(local_spool, "publicInputs", "spoolKeyHex")?;
    let nonce_bytes = corpus_bytes(local_spool, "publicInputs", "nonceHex")?;
    let plaintext = corpus_bytes(local_spool, "publicInputs", "plaintextHex")?;
    let source_binding = corpus_bytes(local_spool, "publicInputs", "sourceBindingSha3_512Hex")?;
    let aad = Zeroizing::new(encode_local_spool_record_aad(
        SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
        &source_binding,
        0,
        1,
        plaintext.len(),
        plaintext.len() as u64,
    )?);
    let expected_aad = corpus_bytes(local_spool, "aes256Gcm", "aadHex")?;
    if aad.len() != 276 || !timing_safe_equal(&aad, &expected_aad) {
        return provider_failure();
    }
    let ciphertext = corpus_bytes(local_spool, "aes256Gcm", "ciphertextHex")?;
    let tag = corpus_bytes(local_spool, "aes256Gcm", "tagHex")?;
    let mut expected = Zeroizing::new(Vec::with_capacity(ciphertext.len() + tag.len()));
    expected.extend_from_slice(&ciphertext);
    expected.extend_from_slice(&tag);
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    check_cancelled(cancelled)?;
    counters.aes_256_gcm_encrypt += 1;
    trace.push("transactional-spool:aes-256-gcm-encrypt");
    let encrypted = Zeroizing::new(
        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    if encrypted.len() != plaintext.len() + 16 || !timing_safe_equal(&encrypted, &expected) {
        return provider_failure();
    }
    check_cancelled(cancelled)?;
    counters.aes_256_gcm_decrypt += 1;
    trace.push("transactional-spool:aes-256-gcm-decrypt");
    let decrypted = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &expected,
                    aad: &aad,
                },
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    if decrypted.len() != plaintext.len() || !timing_safe_equal(&decrypted, &plaintext) {
        return provider_failure();
    }
    Ok(())
}

fn run_sealed_composition_kats(
    preflight: &Value,
    counters: &mut RecoveryPreflightCounters,
    trace: &mut Vec<&'static str>,
    cancelled: &mut impl FnMut() -> bool,
) -> CarrierResult<()> {
    let mut header = Zeroizing::new(vec![0_u8; 1_668]);
    header[..4].copy_from_slice(b"QVCS");
    header[4..6].copy_from_slice(&3_u16.to_be_bytes());
    header[8..10].copy_from_slice(&1_u16.to_be_bytes());
    header[10..12].copy_from_slice(&1_u16.to_be_bytes());
    header[12..16].copy_from_slice(&1_u32.to_be_bytes());
    header[16..20].copy_from_slice(&1_048_576_u32.to_be_bytes());
    header[20..28].copy_from_slice(&65_536_u64.to_be_bytes());
    header[28..36].copy_from_slice(&65_560_u64.to_be_bytes());
    for (index, byte) in header[36..1_604].iter_mut().enumerate() {
        *byte = ((index * 13 + 7) & 0xff) as u8;
    }
    for index in 0..32 {
        header[1_604 + index] = 0xa0 + index as u8;
        header[1_636 + index] = 0xc0 + index as u8;
    }
    let public_key_digest = [0x11_u8; 64];
    let key_context = Zeroizing::new(key_context_parts(&header[..1_636], &public_key_digest)?);
    let expected_key_context_digest =
        corpus_bytes(preflight, "sealedCarrier", "keyContextSha3_512")?;
    if !timing_safe_equal(&sha3_512(&key_context), &expected_key_context_digest) {
        return provider_failure();
    }
    let shared_secret = corpus_bytes(preflight, "sealedCarrier", "sharedSecretHex")?;
    let key_check = corpus_bytes(preflight, "sealedCarrier", "keyCheckHex")?;
    checked_kmac(
        &shared_secret,
        &key_context,
        32,
        "QV-v3 sealed carrier key check",
        &key_check,
        "carrier:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;
    let record_root = corpus_bytes(preflight, "sealedCarrier", "recordRootHex")?;
    checked_kmac(
        &shared_secret,
        &key_context,
        32,
        "QV-v3 sealed carrier record root",
        &record_root,
        "carrier:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;
    let iv_key = corpus_bytes(preflight, "sealedCarrier", "ivKeyHex")?;
    checked_kmac(
        &shared_secret,
        &key_context,
        32,
        "QV-v3 sealed carrier IV key",
        &iv_key,
        "carrier:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;
    let nonce_prefix = corpus_bytes(preflight, "sealedCarrier", "noncePrefixHex")?;
    checked_kmac(
        &iv_key,
        &key_context,
        8,
        "QV-v3 sealed carrier nonce prefix",
        &nonce_prefix,
        "carrier:kmac256-l64",
        trace,
        counters,
        cancelled,
    )?;
    let record_context = Zeroizing::new(record_context_parts(
        &header,
        0,
        65_536,
        1,
        "sealed-carrier-record-key-context/v1",
    )?);
    let expected_record_context_digest =
        corpus_bytes(preflight, "sealedCarrier", "recordKeyContextSha3_512")?;
    if !timing_safe_equal(&sha3_512(&record_context), &expected_record_context_digest) {
        return provider_failure();
    }
    let record_key = corpus_bytes(preflight, "sealedCarrier", "recordKeyHex")?;
    checked_kmac(
        &record_root,
        &record_context,
        32,
        "QV-v3 sealed carrier record key",
        &record_key,
        "carrier:kmac256-l256",
        trace,
        counters,
        cancelled,
    )?;

    check_cancelled(cancelled)?;
    let aad = Zeroizing::new(record_context_parts(
        &header,
        0,
        65_536,
        1,
        "sealed-carrier-record-aad/v1",
    )?);
    let expected_aad_digest = corpus_bytes(preflight, "sealedCarrier", "recordAadSha3_512")?;
    if !timing_safe_equal(&sha3_512(&aad), &expected_aad_digest) {
        return provider_failure();
    }
    let mut nonce_bytes = Zeroizing::new([0_u8; 12]);
    nonce_bytes[..8].copy_from_slice(&nonce_prefix);
    let nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let cipher = Aes256Gcm::new_from_slice(&record_key)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let tag = corpus_bytes(preflight, "sealedCarrier", "tagHex")?;
    let mut sealed = Zeroizing::new(vec![0_u8; 65_536]);
    sealed.extend_from_slice(&tag);
    counters.aes_256_gcm_decrypt += 1;
    trace.push("carrier:aes-256-gcm-decrypt");
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    let expected_plaintext_digest = corpus_bytes(preflight, "sealedCarrier", "plaintextSha3_512")?;
    if plaintext.len() != 65_536
        || !timing_safe_equal(&sha3_512(&plaintext), &expected_plaintext_digest)
    {
        return provider_failure();
    }
    Ok(())
}

fn run_ml_kem_kats(
    preflight: &Value,
    counters: &mut RecoveryPreflightCounters,
    trace: &mut Vec<&'static str>,
    cancelled: &mut impl FnMut() -> bool,
) -> CarrierResult<PublicMlKemDummyContinuation> {
    check_cancelled(cancelled)?;
    let seed = Zeroizing::new(fixed_hex::<64>(ML_KEM_SEED_HEX)?);
    let mut d = Zeroizing::new([0_u8; 32]);
    let mut z = Zeroizing::new([0_u8; 32]);
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..]);
    counters.ml_kem_seed_expand += 1;
    trace.push("carrier:ml-kem-1024-seed-expand");
    let (public, private) = ml_kem_1024::KG::keygen_from_seed(*d, *z);
    let public = Zeroizing::new(public.into_bytes());
    let private = Zeroizing::new(private.into_bytes());
    if public.len() != 1_568
        || private.len() != 3_168
        || !timing_safe_equal(
            &sha3_512(public.as_slice()),
            &fixed_hex::<64>(ML_KEM_PUBLIC_KEY_DIGEST_HEX)?,
        )
        || !timing_safe_equal(
            &sha3_512(private.as_slice()),
            &fixed_hex::<64>(ML_KEM_PRIVATE_KEY_DIGEST_HEX)?,
        )
    {
        return provider_failure();
    }

    let fixed_ciphertext = preflight
        .get("mlKemDummyContinuation")
        .and_then(|value| value.get("ciphertextBase64"))
        .and_then(Value::as_str)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let ciphertext = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(fixed_ciphertext)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    let shared_secret_bytes = corpus_bytes(preflight, "mlKemDummyContinuation", "sharedSecretHex")?;
    let shared_secret_array: [u8; 32] = shared_secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let shared_secret = Zeroizing::new(shared_secret_array);
    if ciphertext.len() != 1_568
        || !timing_safe_equal(
            &sha3_512(&ciphertext),
            &fixed_hex::<64>(ML_KEM_CIPHERTEXT_DIGEST_HEX)?,
        )
        || !timing_safe_equal(&*shared_secret, &fixed_hex::<32>(ML_KEM_SHARED_SECRET_HEX)?)
    {
        return provider_failure();
    }
    check_cancelled(cancelled)?;
    counters.ml_kem_encapsulate += 1;
    trace.push("carrier:ml-kem-1024-encapsulate");
    let (random_ciphertext, random_shared) = encapsulate(public.as_slice())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let random_ciphertext = Zeroizing::new(random_ciphertext);
    let random_shared = Zeroizing::new(random_shared);
    if random_ciphertext.len() != 1_568 || random_shared.len() != 32 {
        return provider_failure();
    }
    check_cancelled(cancelled)?;
    counters.ml_kem_decapsulate += 1;
    trace.push("carrier:ml-kem-1024-decapsulate");
    let recovered = Zeroizing::new(
        decapsulate(&random_ciphertext, private.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    if recovered.len() != 32 || !timing_safe_equal(&*random_shared, &*recovered) {
        return provider_failure();
    }

    Ok(PublicMlKemDummyContinuation {
        public_key: public,
        private_key: private,
        ciphertext,
        shared_secret,
    })
}

pub(crate) fn run_recovery_preflight<E>(
    profile: RecoveryPreflightProfile,
    mut random_bytes: impl FnMut(usize) -> Result<Vec<u8>, E>,
    mut cancelled: impl FnMut() -> bool,
) -> CarrierResult<RecoveryPreflightResult> {
    let expected = RecoveryPreflightCounters::expected(profile);
    let mut counters = RecoveryPreflightCounters::default();
    let mut trace = Vec::with_capacity(if profile == RecoveryPreflightProfile::Qvct {
        11
    } else {
        20
    });

    let composition = parse_json_bytes_strict(COMPOSITION_KAT_BYTES)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let preflight = parse_json_bytes_strict(PROVIDER_PREFLIGHT_KAT_BYTES)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let local_spool = parse_json_bytes_strict(LOCAL_SPOOL_KAT_BYTES)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    run_qvct_composition_kats(&composition, &mut counters, &mut trace, &mut cancelled)?;
    run_spool_kat(&local_spool, &mut counters, &mut trace, &mut cancelled)?;
    check_cancelled(&mut cancelled)?;
    counters.random_bytes += 1;
    trace.push("transactional-spool:random-bytes");
    let random_probe = Zeroizing::new(
        random_bytes(RANDOM_PROBE_BYTES)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    if random_probe.len() != RANDOM_PROBE_BYTES {
        return provider_failure();
    }
    drop(random_probe);
    let dummy_continuation = match profile {
        RecoveryPreflightProfile::Qvct => None,
        RecoveryPreflightProfile::Qvcs => {
            let dummy = run_ml_kem_kats(&preflight, &mut counters, &mut trace, &mut cancelled)?;
            run_sealed_composition_kats(&preflight, &mut counters, &mut trace, &mut cancelled)?;
            Some(dummy)
        }
    };
    check_cancelled(&mut cancelled)?;
    let trace_name = if profile == RecoveryPreflightProfile::Qvct {
        "qvct"
    } else {
        "qvcs"
    };
    let expected_trace = preflight
        .get("orderedTraces")
        .and_then(|traces| traces.get(trace_name))
        .and_then(Value::as_array)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    if counters != expected
        || expected_trace.len() != trace.len()
        || !expected_trace
            .iter()
            .zip(&trace)
            .all(|(expected, actual)| expected.as_str() == Some(*actual))
    {
        return provider_failure();
    }
    Ok(RecoveryPreflightResult {
        counters,
        dummy_continuation,
        trace,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_random(bytes: usize) -> Result<Vec<u8>, ()> {
        Ok(vec![0x5a; bytes])
    }

    #[test]
    fn qvct_executes_the_exact_public_operation_table() {
        let result = run_recovery_preflight(RecoveryPreflightProfile::Qvct, fixed_random, || false)
            .expect("QVCT public preflight");
        assert_eq!(
            result.counters,
            RecoveryPreflightCounters::expected(RecoveryPreflightProfile::Qvct)
        );
        assert!(result.dummy_continuation.is_none());
    }

    #[test]
    fn qvcs_retains_only_the_exact_public_dummy_tuple() {
        let result = run_recovery_preflight(RecoveryPreflightProfile::Qvcs, fixed_random, || false)
            .expect("QVCS public preflight");
        assert_eq!(
            result.counters,
            RecoveryPreflightCounters::expected(RecoveryPreflightProfile::Qvcs)
        );
        let dummy = result.dummy_continuation.expect("public dummy tuple");
        assert_eq!(dummy.public_key().len(), 1_568);
        assert_eq!(dummy.private_key().len(), 3_168);
        assert_eq!(dummy.ciphertext().len(), 1_568);
        assert_eq!(dummy.shared_secret().len(), 32);
        assert_eq!(
            hex::encode(sha3_512(dummy.public_key())),
            ML_KEM_PUBLIC_KEY_DIGEST_HEX
        );
        assert_eq!(
            hex::encode(sha3_512(dummy.private_key())),
            ML_KEM_PRIVATE_KEY_DIGEST_HEX
        );
        assert_eq!(
            hex::encode(sha3_512(dummy.ciphertext())),
            ML_KEM_CIPHERTEXT_DIGEST_HEX
        );
        assert_eq!(hex::encode(dummy.shared_secret()), ML_KEM_SHARED_SECRET_HEX);
    }

    #[test]
    fn wrong_random_shape_is_provider_failure_at_frozen_trace_position_11() {
        let error = run_recovery_preflight(
            RecoveryPreflightProfile::Qvct,
            |bytes| Ok::<_, ()>(vec![0_u8; bytes - 1]),
            || false,
        )
        .expect_err("wrong shape must fail");
        assert_eq!(error.code(), CarrierErrorCode::ProviderFailure);
    }

    #[test]
    fn cancellation_is_not_coarsened_to_provider_failure() {
        let mut polls = 0_u64;
        let error = run_recovery_preflight(RecoveryPreflightProfile::Qvct, fixed_random, || {
            polls += 1;
            polls == 2
        })
        .expect_err("cancelled preflight");
        assert_eq!(error.code(), CarrierErrorCode::Cancelled);
    }
}
