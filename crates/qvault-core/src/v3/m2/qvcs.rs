use aes_gcm::aead::{Aead, AeadCore, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{KeyGen, SerDes};
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::timing_safe_equal;
use crate::hash::{sha3_256, sha3_512};
use crate::kdf::kmac256;
use crate::manifest::jcs::canonicalize_json_to_bytes;
use crate::mlkem::{decapsulate, encapsulate};
use crate::v3::digest::{digest_hash_frame, HashField, HashFieldValue, PUBLIC_KEY_REFERENCE};

use super::{
    fail, verify_qvic_for_carrier, Cursor, M2Error, M2ErrorCode, M2Result, QvicCarrier,
    QvspParticipantBinding, STATUS,
};

pub const HEADER_BYTES: usize = 1_668;
pub const OUTER_CORE_BYTES: usize = 1_636;
pub const RECORD_MAXIMUM_BYTES: usize = 1_048_576;
pub const RECORD_MAXIMUM_COUNT: usize = 12_288;
pub const WIRE_MAXIMUM_BYTES: u64 = 12_885_198_468;
pub const LOCAL_MAXIMUM_BYTES: usize = 17 * 1024 * 1024;
const PADDING_CAPACITIES: &[u64] = &[
    65_536,
    262_144,
    1_048_576,
    4_194_304,
    16_777_216,
    67_108_864,
    268_435_456,
    536_870_912,
    1_073_741_824,
    2_147_483_648,
    4_294_967_296,
    8_589_934_592,
    12_884_901_888,
];
const PRIVATE_DER_PREFIX_HEX: &str = "3054020100300b060960864801650304040304428040";
const SEALED_SUITE_ID: &str = "QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1";
const SEALED_CONTEXT_ID: &str = "QV-SEALED-CAPSULE-CONTEXT-v1";
const TWO_PASS_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;
type Aes256GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

#[derive(Clone, Copy, Debug)]
pub struct QvcsCandidate<'a> {
    pub claimed_public_key_digest: [u8; 64],
    pub kem_suite_id: &'a str,
    pub key_object_generation: &'a str,
    pub private_key_der: &'a [u8],
    pub private_key_encoding_id: &'a str,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QvcsOpenCounters {
    pub carrier_decapsulation_calls: u64,
    pub gcm_decrypt_calls: u64,
    pub kmac256_calls: u64,
    pub pairwise_decapsulation_calls: u64,
    pub pairwise_encapsulation_calls: u64,
    pub preflight_calls: u64,
    pub seed_expand_calls: u64,
    pub sha3_256_calls: u64,
}

#[derive(Clone)]
struct NormalizedCandidate {
    claimed_digest: [u8; 64],
    private_key: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct CarrierTrialSelection {
    match_count: usize,
    operation_failed: bool,
    selected: Option<(Zeroizing<[u8; 32]>, [u8; 64])>,
}

impl CarrierTrialSelection {
    fn observe(
        &mut self,
        claimed_digest: [u8; 64],
        shared: &[u8; 32],
        matched: bool,
        operation_failed: bool,
    ) {
        self.operation_failed |= operation_failed;
        if matched && !operation_failed {
            self.match_count += 1;
            self.selected = Some((Zeroizing::new(*shared), claimed_digest));
        }
    }

    fn finish(self) -> M2Result<(Zeroizing<[u8; 32]>, [u8; 64])> {
        if self.operation_failed || self.match_count != 1 {
            return fail(M2ErrorCode::LockedOrCorrupt);
        }
        self.selected
            .ok_or_else(|| M2Error::new(M2ErrorCode::LockedOrCorrupt))
    }
}

enum ContextField<'a> {
    Octets(&'a [u8]),
    Ascii(&'a str),
    Uint64(u64),
    Canonical(&'a [u8]),
}

fn append_lp16(output: &mut Vec<u8>, value: &str) -> M2Result<()> {
    let length =
        u16::try_from(value.len()).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn context_frame(purpose: &str, fields: &[ContextField<'_>]) -> M2Result<Vec<u8>> {
    let mut output = Vec::new();
    output.extend_from_slice(b"QVHF");
    output.extend_from_slice(&1_u16.to_be_bytes());
    append_lp16(&mut output, "qv-v3")?;
    append_lp16(&mut output, "qv-hash-frame-v1")?;
    append_lp16(&mut output, purpose)?;
    output.extend_from_slice(
        &u16::try_from(fields.len())
            .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
            .to_be_bytes(),
    );
    for (index, field) in fields.iter().enumerate() {
        let (kind, bytes) = match field {
            ContextField::Octets(bytes) => (1_u8, bytes.to_vec()),
            ContextField::Ascii(value) => (2_u8, value.as_bytes().to_vec()),
            ContextField::Uint64(value) => (3_u8, value.to_be_bytes().to_vec()),
            ContextField::Canonical(bytes) => (6_u8, bytes.to_vec()),
        };
        output.extend_from_slice(
            &u16::try_from(index + 1)
                .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
                .to_be_bytes(),
        );
        output.push(kind);
        output.push(0);
        output.extend_from_slice(
            &u64::try_from(bytes.len())
                .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
                .to_be_bytes(),
        );
        output.extend_from_slice(&bytes);
        if output.len() > 4096 {
            return fail(M2ErrorCode::ResourceLimit);
        }
    }
    Ok(output)
}

fn reference_bytes(digest: &[u8; 64]) -> M2Result<Vec<u8>> {
    canonicalize_json_to_bytes(&json!({
        "digestAlgorithm": "QV-DIGEST-SHA3-512-v1",
        "digestValue": hex::encode(digest),
        "objectType": "public-key",
    }))
    .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))
}

fn public_key_digest(public_key: &[u8]) -> M2Result<[u8; 64]> {
    digest_hash_frame(
        PUBLIC_KEY_REFERENCE,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId("QV-KEY-OBJECT-GENERATION-1"),
            },
            HashField {
                id: 2,
                value: HashFieldValue::AsciiId("ML-KEM-1024-FIPS203-v1"),
            },
            HashField {
                id: 3,
                value: HashFieldValue::AsciiId("ML-KEM-1024-RAW-EK-v1"),
            },
            HashField {
                id: 4,
                value: HashFieldValue::Octets(public_key),
            },
        ],
    )
    .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))
}

fn expand_seed(seed: &[u8]) -> M2Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let seed: [u8; 64] = seed
        .try_into()
        .map_err(|_| M2Error::new(M2ErrorCode::PolicyIneligible))?;
    let mut d = [0_u8; 32];
    let mut z = [0_u8; 32];
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..]);
    let (public, private) = ml_kem_1024::KG::keygen_from_seed(d, z);
    d.zeroize();
    z.zeroize();
    Ok((
        public.into_bytes().to_vec(),
        Zeroizing::new(private.into_bytes().to_vec()),
    ))
}

fn kmac(
    key: &[u8],
    input: &[u8],
    bytes: usize,
    customization: &str,
    counters: &mut QvcsOpenCounters,
) -> M2Result<Zeroizing<Vec<u8>>> {
    counters.kmac256_calls += 1;
    kmac256(key, input, bytes, customization)
        .map(Zeroizing::new)
        .map_err(|_| M2Error::new(M2ErrorCode::LockedOrCorrupt))
}

fn normalize_candidates(
    candidates: &[QvcsCandidate<'_>],
    counters: &mut QvcsOpenCounters,
) -> M2Result<Vec<NormalizedCandidate>> {
    if candidates.is_empty() {
        return fail(M2ErrorCode::LockedOrCorrupt);
    }
    if candidates.len() > 64 {
        return fail(M2ErrorCode::ResourceLimit);
    }
    let private_der_prefix = hex::decode(PRIVATE_DER_PREFIX_HEX)
        .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
    for candidate in candidates {
        if candidate.kem_suite_id != "ML-KEM-1024-FIPS203-v1"
            || candidate.key_object_generation != "QV-KEY-OBJECT-GENERATION-1"
            || candidate.private_key_encoding_id != "ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1"
            || candidate.private_key_der.len() != 86
            || candidate.private_key_der.get(..private_der_prefix.len())
                != Some(private_der_prefix.as_slice())
        {
            return fail(M2ErrorCode::PolicyIneligible);
        }
    }
    let mut ordered = candidates.to_vec();
    ordered.sort_by_key(|candidate| candidate.claimed_public_key_digest);
    if ordered
        .windows(2)
        .any(|pair| pair[0].claimed_public_key_digest == pair[1].claimed_public_key_digest)
    {
        return fail(M2ErrorCode::PolicyIneligible);
    }
    counters.preflight_calls += 1;
    let (preflight_public, preflight_private) = crate::mlkem::generate_key_pair()
        .map_err(|_| M2Error::new(M2ErrorCode::ProviderFailure))?;
    let preflight_private = Zeroizing::new(preflight_private);
    let (preflight_ciphertext, preflight_secret) =
        encapsulate(&preflight_public).map_err(|_| M2Error::new(M2ErrorCode::ProviderFailure))?;
    let preflight_secret = Zeroizing::new(preflight_secret);
    let preflight_recovered = Zeroizing::new(
        decapsulate(&preflight_ciphertext, &preflight_private)
            .map_err(|_| M2Error::new(M2ErrorCode::ProviderFailure))?,
    );
    if !timing_safe_equal(preflight_secret.as_slice(), preflight_recovered.as_slice()) {
        return fail(M2ErrorCode::ProviderFailure);
    }
    let mut failed = false;
    let mut normalized = Vec::with_capacity(candidates.len());
    for candidate in ordered {
        counters.seed_expand_calls += 1;
        let seed = &candidate.private_key_der[private_der_prefix.len()..];
        let (mut public, mut private) = match expand_seed(seed) {
            Ok(value) => value,
            Err(_) => {
                failed = true;
                (preflight_public.clone(), preflight_private.clone())
            }
        };
        counters.sha3_256_calls += 1;
        if private.get(1536..3104) != Some(public.as_slice())
            || private.get(3104..3136) != Some(sha3_256(&public).as_slice())
            || public_key_digest(&public)? != candidate.claimed_public_key_digest
        {
            failed = true;
        }
        counters.pairwise_encapsulation_calls += 1;
        let (ciphertext, secret) = encapsulate(&public).unwrap_or_else(|_| {
            failed = true;
            (preflight_ciphertext.clone(), *preflight_secret)
        });
        let secret = Zeroizing::new(secret);
        counters.pairwise_decapsulation_calls += 1;
        let recovered = Zeroizing::new(decapsulate(&ciphertext, &private).unwrap_or_else(|_| {
            failed = true;
            [0_u8; 32]
        }));
        if !timing_safe_equal(secret.as_slice(), recovered.as_slice()) {
            failed = true;
        }
        normalized.push(NormalizedCandidate {
            claimed_digest: candidate.claimed_public_key_digest,
            private_key: Zeroizing::new(private.to_vec()),
        });
        public.zeroize();
        private.zeroize();
    }
    if failed {
        return fail(M2ErrorCode::PolicyIneligible);
    }
    Ok(normalized)
}

fn key_context(structure: &QvcsResult<'_>, digest: &[u8; 64]) -> M2Result<Vec<u8>> {
    let reference = reference_bytes(digest)?;
    context_frame(
        "sealed-carrier-key-context/v1",
        &[
            ContextField::Uint64(3),
            ContextField::Ascii(SEALED_SUITE_ID),
            ContextField::Ascii(SEALED_CONTEXT_ID),
            ContextField::Octets(structure.outer_core),
            ContextField::Canonical(&reference),
        ],
    )
}

fn record_context(
    structure: &QvcsResult<'_>,
    record: &QvcsRecord<'_>,
    purpose: &str,
) -> M2Result<Vec<u8>> {
    context_frame(
        purpose,
        &[
            ContextField::Octets(structure.header),
            ContextField::Uint64(record.index.into()),
            ContextField::Uint64(record.ciphertext.len() as u64),
            ContextField::Uint64(record.ciphertext.len() as u64),
            ContextField::Uint64(structure.records.len() as u64),
        ],
    )
}

fn decrypt_records(
    structure: &QvcsResult<'_>,
    record_root: &[u8],
    nonce_prefix: &[u8],
    retain: bool,
    counters: &mut QvcsOpenCounters,
    cancel: &mut impl FnMut() -> bool,
) -> M2Result<Zeroizing<Vec<u8>>> {
    let capacity = if retain {
        usize::try_from(structure.padded_plaintext_length)
            .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
    } else {
        0
    };
    let mut output = Zeroizing::new(Vec::with_capacity(capacity));
    for record in &structure.records {
        if cancel() {
            return fail(M2ErrorCode::Cancelled);
        }
        let key_input = record_context(structure, record, "sealed-carrier-record-key-context/v1")?;
        let record_key = kmac(
            record_root,
            &key_input,
            32,
            "QV-v3 sealed carrier record key",
            counters,
        )?;
        let aad = record_context(structure, record, "sealed-carrier-record-aad/v1")?;
        let mut nonce = [0_u8; 12];
        nonce[..8].copy_from_slice(nonce_prefix);
        nonce[8..].copy_from_slice(&record.index.to_be_bytes());
        let mut sealed = Zeroizing::new(Vec::with_capacity(record.ciphertext.len() + 16));
        sealed.extend_from_slice(record.ciphertext);
        sealed.extend_from_slice(record.tag);
        counters.gcm_decrypt_calls += 1;
        let cipher = Aes256Gcm::new_from_slice(record_key.as_slice())
            .map_err(|_| M2Error::new(M2ErrorCode::LockedOrCorrupt))?;
        let gcm_nonce = Aes256GcmNonce::try_from(nonce.as_slice())
            .map_err(|_| M2Error::new(M2ErrorCode::LockedOrCorrupt))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &gcm_nonce,
                    Payload {
                        msg: sealed.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| M2Error::new(M2ErrorCode::LockedOrCorrupt))?,
        );
        if plaintext.len() != record.ciphertext.len() {
            return fail(M2ErrorCode::LockedOrCorrupt);
        }
        if retain {
            output.extend_from_slice(&plaintext);
        }
        nonce.zeroize();
    }
    Ok(output)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvcsRecord<'a> {
    pub ciphertext: &'a [u8],
    pub index: u32,
    pub tag: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvcsResult<'a> {
    pub authenticated: bool,
    pub carrier_salt: &'a [u8],
    pub conforming_bytes_enabled: bool,
    pub header: &'a [u8],
    pub key_check: &'a [u8],
    pub ml_kem_1024_ciphertext: &'a [u8],
    pub operationally_enabled: bool,
    pub outer_core: &'a [u8],
    pub padded_plaintext_length: u64,
    pub padded_size_class_id: u16,
    pub plaintext_parsed: bool,
    pub production_eligible: bool,
    pub provider_calls: u64,
    pub records: Vec<QvcsRecord<'a>>,
    pub release_eligible: bool,
    pub standalone_framing_validated: bool,
    pub status: &'static str,
}

pub fn read_qvcs_structure(bytes: &[u8]) -> M2Result<QvcsResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let generation = reader.u16()?;
    let flags = reader.u16()?;
    let suite = reader.u16()?;
    let padded_size_class_id = reader.u16()?;
    let record_count = reader.u32()? as usize;
    let record_plaintext_maximum = reader.u32()? as usize;
    let padded_plaintext_length = reader.u64()?;
    let record_area_length = reader.u64()?;
    let total = (HEADER_BYTES as u64)
        .checked_add(record_area_length)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if record_count > RECORD_MAXIMUM_COUNT
        || padded_plaintext_length > 12_884_901_888
        || record_area_length > 12_885_196_800
        || total > WIRE_MAXIMUM_BYTES
    {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if magic != b"QVCS" || flags != 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    if generation != 3 {
        return fail(M2ErrorCode::UnsupportedGeneration);
    }
    if suite != 1 {
        return fail(M2ErrorCode::UnsupportedSuite);
    }
    let capacity = padded_size_class_id
        .checked_sub(1)
        .and_then(|index| PADDING_CAPACITIES.get(index as usize))
        .copied()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if record_count == 0
        || record_plaintext_maximum != RECORD_MAXIMUM_BYTES
        || padded_plaintext_length != capacity
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let expected_count = padded_plaintext_length
        .checked_add(RECORD_MAXIMUM_BYTES as u64 - 1)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?
        / RECORD_MAXIMUM_BYTES as u64;
    let expected_area = padded_plaintext_length
        .checked_add(
            (record_count as u64)
                .checked_mul(24)
                .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if record_count as u64 != expected_count
        || record_area_length != expected_area
        || total != bytes.len() as u64
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let ml_kem_1024_ciphertext = reader.bytes(1_568)?;
    let carrier_salt = reader.bytes(32)?;
    let key_check = reader.bytes(32)?;
    let mut records = Vec::with_capacity(record_count);
    for index in 0..record_count {
        let record_index = reader.u32()?;
        let ciphertext_length = reader.u32()? as usize;
        let expected_length = if index + 1 < record_count {
            RECORD_MAXIMUM_BYTES
        } else {
            usize::try_from(
                padded_plaintext_length - ((index as u64) * RECORD_MAXIMUM_BYTES as u64),
            )
            .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
        };
        if record_index != index as u32
            || ciphertext_length == 0
            || ciphertext_length > RECORD_MAXIMUM_BYTES
            || ciphertext_length != expected_length
        {
            return fail(M2ErrorCode::FormatInvalid);
        }
        records.push(QvcsRecord {
            ciphertext: reader.bytes(ciphertext_length)?,
            index: record_index,
            tag: reader.bytes(16)?,
        });
    }
    reader.exhausted()?;
    Ok(QvcsResult {
        authenticated: false,
        carrier_salt,
        conforming_bytes_enabled: false,
        header: &bytes[..HEADER_BYTES],
        key_check,
        ml_kem_1024_ciphertext,
        operationally_enabled: false,
        outer_core: &bytes[..OUTER_CORE_BYTES],
        padded_plaintext_length,
        padded_size_class_id,
        plaintext_parsed: false,
        production_eligible: false,
        provider_calls: 0,
        records,
        release_eligible: false,
        standalone_framing_validated: true,
        status: STATUS,
    })
}

pub fn with_opened_qvcs<T>(
    bytes: &[u8],
    candidates: &[QvcsCandidate<'_>],
    authorize_secret_work: impl FnOnce() -> bool,
    consume: impl FnOnce(&[u8], &super::VerifiedQvicResult<'_>) -> T,
    counters: &mut QvcsOpenCounters,
    mut cancel: impl FnMut() -> bool,
) -> M2Result<T> {
    *counters = QvcsOpenCounters::default();
    if cancel() {
        return fail(M2ErrorCode::Cancelled);
    }
    let structure = read_qvcs_structure(bytes)?;
    if !authorize_secret_work() {
        return fail(M2ErrorCode::PolicyIneligible);
    }
    let normalized = normalize_candidates(candidates, counters)?;
    let mut trials = CarrierTrialSelection::default();
    for candidate in &normalized {
        if cancel() {
            return fail(M2ErrorCode::Cancelled);
        }
        counters.carrier_decapsulation_calls += 1;
        let (shared, mut operation_failed) =
            match decapsulate(structure.ml_kem_1024_ciphertext, &candidate.private_key) {
                Ok(shared) => (Zeroizing::new(shared), false),
                Err(_) => (Zeroizing::new([0_u8; 32]), true),
            };
        let context = key_context(&structure, &candidate.claimed_digest)?;
        let check = match kmac(
            shared.as_slice(),
            &context,
            32,
            "QV-v3 sealed carrier key check",
            counters,
        ) {
            Ok(check) => check,
            Err(_) => {
                operation_failed = true;
                Zeroizing::new(vec![0_u8; 32])
            }
        };
        trials.observe(
            candidate.claimed_digest,
            &shared,
            timing_safe_equal(check.as_slice(), structure.key_check),
            operation_failed,
        );
    }
    let (shared, selected_digest) = trials.finish()?;
    let key_context = key_context(&structure, &selected_digest)?;
    let record_root = kmac(
        shared.as_slice(),
        &key_context,
        32,
        "QV-v3 sealed carrier record root",
        counters,
    )?;
    let iv_key = kmac(
        shared.as_slice(),
        &key_context,
        32,
        "QV-v3 sealed carrier IV key",
        counters,
    )?;
    let nonce_prefix = kmac(
        iv_key.as_slice(),
        &key_context,
        8,
        "QV-v3 sealed carrier nonce prefix",
        counters,
    )?;
    let source_identity = sha3_512(bytes);
    if structure.padded_plaintext_length > TWO_PASS_THRESHOLD_BYTES {
        let discarded = decrypt_records(
            &structure,
            record_root.as_slice(),
            nonce_prefix.as_slice(),
            false,
            counters,
            &mut cancel,
        )?;
        drop(discarded);
        if !timing_safe_equal(&source_identity, &sha3_512(bytes)) {
            return fail(M2ErrorCode::LockedOrCorrupt);
        }
    }
    let plaintext = decrypt_records(
        &structure,
        record_root.as_slice(),
        nonce_prefix.as_slice(),
        true,
        counters,
        &mut cancel,
    )?;
    if plaintext.len() < 184 || plaintext.get(..4) != Some(b"QVSP") {
        return fail(M2ErrorCode::LockedOrCorrupt);
    }
    let version = u16::from_be_bytes(plaintext[4..6].try_into().expect("exact slice"));
    let flags = u16::from_be_bytes(plaintext[6..8].try_into().expect("exact slice"));
    let generation = u16::from_be_bytes(plaintext[8..10].try_into().expect("exact slice"));
    let suite = u16::from_be_bytes(plaintext[10..12].try_into().expect("exact slice"));
    let profile = u16::from_be_bytes(plaintext[12..14].try_into().expect("exact slice"));
    let binding_kind = plaintext[14];
    let reserved = plaintext[15];
    let recipient_digest = &plaintext[16..80];
    let participant_set_digest: [u8; 64] = plaintext[80..144]
        .try_into()
        .map_err(|_| M2Error::new(M2ErrorCode::LockedOrCorrupt))?;
    let participant_id: [u8; 32] = plaintext[144..176]
        .try_into()
        .map_err(|_| M2Error::new(M2ErrorCode::LockedOrCorrupt))?;
    let inner_length = usize::try_from(u64::from_be_bytes(
        plaintext[176..184].try_into().expect("exact slice"),
    ))
    .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
    let inner_end = 184_usize
        .checked_add(inner_length)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if version != 1
        || flags != 0
        || generation != 3
        || suite != 1
        || profile != 1
        || reserved != 0
        || !timing_safe_equal(recipient_digest, &selected_digest)
        || inner_length == 0
        || inner_end > plaintext.len()
        || plaintext[inner_end..]
            .iter()
            .fold(0_u8, |value, byte| value | byte)
            != 0
    {
        return fail(M2ErrorCode::LockedOrCorrupt);
    }
    let binding = QvspParticipantBinding {
        participant_binding_kind: binding_kind,
        participant_set_reference_digest: participant_set_digest,
        participant_id,
    };
    let inner = &plaintext[184..inner_end];
    let verified = verify_qvic_for_carrier(inner, QvicCarrier::Sealed(binding), &mut cancel)
        .map_err(|error| {
            if matches!(
                error.code(),
                M2ErrorCode::Cancelled | M2ErrorCode::ResourceLimit
            ) {
                error
            } else {
                M2Error::new(M2ErrorCode::LockedOrCorrupt)
            }
        })?;
    if cancel() {
        return fail(M2ErrorCode::Cancelled);
    }
    Ok(consume(inner, &verified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_operation_failure_latch_rejects_a_later_match() {
        let mut trials = CarrierTrialSelection::default();
        trials.observe([1_u8; 64], &[2_u8; 32], false, true);
        trials.observe([3_u8; 64], &[4_u8; 32], true, false);

        assert!(trials.operation_failed);
        assert_eq!(trials.match_count, 1);
        assert_eq!(
            trials.finish().unwrap_err().code(),
            M2ErrorCode::LockedOrCorrupt
        );
    }
}
