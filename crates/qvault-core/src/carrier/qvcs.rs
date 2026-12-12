use crate::suite_registry::{admit, Selector, SEALED_1};
use aes_gcm::aead::{Aead, AeadCore, AeadInOut, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{KeyGen, SerDes};
use serde_json::json;
use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

use crate::archive_objects::archive_state::{
    permits_archive_transition, PROFILE_ID as ARCHIVE_STATE_PROFILE_ID,
};
use crate::bytes::timing_safe_equal;
use crate::digest::{digest_hash_frame, HashField, HashFieldValue, PUBLIC_KEY_REFERENCE};
use crate::kdf::kmac256;
use crate::manifest::jcs::canonicalize_json_to_bytes;
use crate::mlkem::{decapsulate, encapsulate};

use super::qvic::{
    verify_qvic_for_carrier, verify_streamed_qvic_control, AdmittedQvicControl,
    StreamedQvfrMetadata,
};
use super::spool::{begin_encrypted_transactional_spool, EncryptedSpoolStager};
use super::{
    byte_source::{check_cancelled, read_exact_at, ByteSourceError},
    fail, CarrierError, CarrierErrorCode, CarrierResult, Cursor, EncryptedTransactionalSpool,
    ImmutableByteSource, QvicCarrier, QvspParticipantBinding, SpoolCounters, SpoolCreateRequest,
    SpoolOperationResult, SpoolPurpose, TransactionalStore, STATUS,
};

pub const HEADER_BYTES: usize = SEALED_1.header_bytes.unwrap();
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
const QVSP_PRELUDE_BYTES: usize = 184;
/// The in-memory bound on a sealed plaintext: padding classes 1 to 5.
pub const QVSP_LOCAL_MAXIMUM_BYTES: u64 = 16 * 1024 * 1024;
type Aes256GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

#[derive(Clone, Copy)]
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
}

/// An admitted key: the seed is its only private input, and the decapsulation key is
/// expanded from it for each trial and wiped right after.
#[derive(Clone)]
struct NormalizedCandidate {
    claimed_digest: [u8; 64],
    seed: Zeroizing<[u8; 64]>,
}

pub(crate) struct NormalizedQvcsCandidates(Vec<NormalizedCandidate>);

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

    fn finish(self) -> CarrierResult<(Zeroizing<[u8; 32]>, [u8; 64])> {
        if self.operation_failed || self.match_count != 1 {
            return fail(CarrierErrorCode::LockedOrCorrupt);
        }
        self.selected
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::LockedOrCorrupt))
    }
}

enum ContextField<'a> {
    Octets(&'a [u8]),
    Ascii(&'a str),
    Uint64(u64),
    Canonical(&'a [u8]),
}

fn append_lp16(output: &mut Vec<u8>, value: &str) -> CarrierResult<()> {
    let length = u16::try_from(value.len())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn context_frame(purpose: &str, fields: &[ContextField<'_>]) -> CarrierResult<Vec<u8>> {
    let mut output = Vec::new();
    output.extend_from_slice(b"QVHF");
    output.extend_from_slice(&1_u16.to_be_bytes());
    append_lp16(&mut output, "qv-v3")?;
    append_lp16(&mut output, "qv-hash-frame-v1")?;
    append_lp16(&mut output, purpose)?;
    output.extend_from_slice(
        &u16::try_from(fields.len())
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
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
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
                .to_be_bytes(),
        );
        output.push(kind);
        output.push(0);
        output.extend_from_slice(
            &u64::try_from(bytes.len())
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
                .to_be_bytes(),
        );
        output.extend_from_slice(&bytes);
        if output.len() > 4096 {
            return fail(CarrierErrorCode::ResourceLimit);
        }
    }
    Ok(output)
}

fn reference_bytes(digest: &[u8; 64]) -> CarrierResult<Vec<u8>> {
    canonicalize_json_to_bytes(&json!({
        "digestAlgorithm": "QV-DIGEST-SHA3-512-v1",
        "digestValue": hex::encode(digest),
        "objectType": "public-key",
    }))
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))
}

/// The SHA3-512 digest of a recipient public key's reference frame: the `digestValue` of its
/// canonical `public-key` reference.
pub fn recipient_public_key_digest(public_key: &[u8]) -> CarrierResult<[u8; 64]> {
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
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))
}

fn expand_seed(seed: &[u8]) -> CarrierResult<(Vec<u8>, Zeroizing<[u8; 3_168]>)> {
    let seed: Zeroizing<[u8; 64]> = Zeroizing::new(
        seed.try_into()
            .map_err(|_| CarrierError::new(CarrierErrorCode::PolicyIneligible))?,
    );
    let mut d = Zeroizing::new([0_u8; 32]);
    let mut z = Zeroizing::new([0_u8; 32]);
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..]);
    let (public, private) = ml_kem_1024::KG::keygen_from_seed(*d, *z);
    let private_bytes = Zeroizing::new(private.into_bytes());
    Ok((public.into_bytes().to_vec(), private_bytes))
}

fn kmac(
    key: &[u8],
    input: &[u8],
    bytes: usize,
    customization: &str,
    counters: &mut QvcsOpenCounters,
) -> CarrierResult<Zeroizing<Vec<u8>>> {
    counters.kmac256_calls += 1;
    kmac256(key, input, bytes, customization)
        .map_err(|_| CarrierError::new(CarrierErrorCode::LockedOrCorrupt))
}

fn normalize_candidates_with_dummy(
    candidates: &[QvcsCandidate<'_>],
    preflight_public: &[u8],
    preflight_private: &[u8],
    preflight_ciphertext: &[u8],
    preflight_secret: &[u8; 32],
    counters: &mut QvcsOpenCounters,
) -> CarrierResult<Vec<NormalizedCandidate>> {
    if candidates.is_empty() {
        return fail(CarrierErrorCode::LockedOrCorrupt);
    }
    if candidates.len() > 64 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let private_der_prefix = hex::decode(PRIVATE_DER_PREFIX_HEX)
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    for candidate in candidates {
        if candidate.kem_suite_id != "ML-KEM-1024-FIPS203-v1"
            || candidate.key_object_generation != "QV-KEY-OBJECT-GENERATION-1"
            || candidate.private_key_encoding_id != "ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1"
            || candidate.private_key_der.len() != 86
            || candidate.private_key_der.get(..private_der_prefix.len())
                != Some(private_der_prefix.as_slice())
        {
            return fail(CarrierErrorCode::PolicyIneligible);
        }
    }
    let mut ordered = candidates.to_vec();
    ordered.sort_by_key(|candidate| candidate.claimed_public_key_digest);
    if ordered
        .windows(2)
        .any(|pair| pair[0].claimed_public_key_digest == pair[1].claimed_public_key_digest)
    {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    let preflight_public = preflight_public.to_vec();
    let preflight_private: Zeroizing<[u8; 3_168]> = Zeroizing::new(
        preflight_private
            .try_into()
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    let preflight_ciphertext = preflight_ciphertext.to_vec();
    let preflight_secret = Zeroizing::new(*preflight_secret);
    let mut failed = false;
    let mut normalized = Vec::with_capacity(candidates.len());
    for candidate in ordered {
        counters.seed_expand_calls += 1;
        let seed = &candidate.private_key_der[private_der_prefix.len()..];
        let (mut public, private) = match expand_seed(seed) {
            Ok(value) => value,
            Err(_) => {
                failed = true;
                (preflight_public.clone(), preflight_private.clone())
            }
        };
        // The key pair comes from the seed by FIPS 203 KeyGen_internal, so the section 7.3
        // decapsulation-key checks hold by construction; the seed is the only private key input
        // (key-trial contract). What can differ is the claimed reference.
        if recipient_public_key_digest(&public)? != candidate.claimed_public_key_digest {
            failed = true;
        }
        counters.pairwise_encapsulation_calls += 1;
        let (ciphertext, secret) = encapsulate(&public).unwrap_or_else(|_| {
            failed = true;
            (preflight_ciphertext.clone(), *preflight_secret)
        });
        let secret = Zeroizing::new(secret);
        counters.pairwise_decapsulation_calls += 1;
        let recovered = Zeroizing::new(
            decapsulate(&ciphertext, private.as_slice()).unwrap_or_else(|_| {
                failed = true;
                [0_u8; 32]
            }),
        );
        if !timing_safe_equal(secret.as_slice(), recovered.as_slice()) {
            failed = true;
        }
        drop(private);
        let mut kept = Zeroizing::new([0_u8; 64]);
        if seed.len() == kept.len() {
            kept.copy_from_slice(seed);
        } else {
            failed = true;
        }
        normalized.push(NormalizedCandidate {
            claimed_digest: candidate.claimed_public_key_digest,
            seed: kept,
        });
        public.zeroize();
    }
    if failed {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    Ok(normalized)
}

fn normalize_candidates(
    candidates: &[QvcsCandidate<'_>],
    counters: &mut QvcsOpenCounters,
) -> CarrierResult<Vec<NormalizedCandidate>> {
    counters.preflight_calls += 1;
    let (preflight_public, preflight_private) = crate::mlkem::generate_key_pair()
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let (preflight_ciphertext, preflight_secret) = encapsulate(&preflight_public)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let preflight_secret = Zeroizing::new(preflight_secret);
    let preflight_recovered = Zeroizing::new(
        decapsulate(&preflight_ciphertext, preflight_private.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
    );
    if !timing_safe_equal(preflight_secret.as_slice(), preflight_recovered.as_slice()) {
        return fail(CarrierErrorCode::ProviderFailure);
    }
    normalize_candidates_with_dummy(
        candidates,
        &preflight_public,
        preflight_private.as_slice(),
        &preflight_ciphertext,
        &preflight_secret,
        counters,
    )
}

pub(crate) fn normalize_qvcs_candidates_after_preflight(
    candidates: &[QvcsCandidate<'_>],
    preflight_public: &[u8],
    preflight_private: &[u8],
    preflight_ciphertext: &[u8],
    preflight_secret: &[u8; 32],
    counters: &mut QvcsOpenCounters,
) -> CarrierResult<NormalizedQvcsCandidates> {
    counters.preflight_calls = counters
        .preflight_calls
        .checked_add(1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    normalize_candidates_with_dummy(
        candidates,
        preflight_public,
        preflight_private,
        preflight_ciphertext,
        preflight_secret,
        counters,
    )
    .map(NormalizedQvcsCandidates)
}

pub(crate) fn key_context_parts(outer_core: &[u8], digest: &[u8; 64]) -> CarrierResult<Vec<u8>> {
    let reference = reference_bytes(digest)?;
    context_frame(
        "sealed-carrier-key-context/v1",
        &[
            ContextField::Uint64(3),
            ContextField::Ascii(SEALED_SUITE_ID),
            ContextField::Ascii(SEALED_CONTEXT_ID),
            ContextField::Octets(outer_core),
            ContextField::Canonical(&reference),
        ],
    )
}

pub(crate) fn record_context_parts(
    header: &[u8],
    index: u32,
    ciphertext_length: usize,
    record_count: usize,
    purpose: &str,
) -> CarrierResult<Vec<u8>> {
    context_frame(
        purpose,
        &[
            ContextField::Octets(header),
            ContextField::Uint64(index.into()),
            ContextField::Uint64(ciphertext_length as u64),
            ContextField::Uint64(ciphertext_length as u64),
            ContextField::Uint64(record_count as u64),
        ],
    )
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvcsSourceResult {
    pub conforming_bytes_enabled: bool,
    pub operationally_enabled: bool,
    pub padded_plaintext_length: u64,
    pub padded_size_class_id: u16,
    pub production_eligible: bool,
    pub record_count: u32,
    pub release_eligible: bool,
    pub source_native: bool,
    pub standalone_framing_validated: bool,
    pub status: &'static str,
}

#[derive(Clone, Copy)]
struct QvcsSourceRecord {
    body_offset: u64,
    ciphertext_length: usize,
    header_offset: u64,
    index: u32,
    tag_offset: u64,
}

pub(crate) struct QvcsSourceStructure {
    header: Zeroizing<Vec<u8>>,
    padded_plaintext_length: u64,
    padded_size_class_id: u16,
    records: Vec<QvcsSourceRecord>,
    total_byte_length: u64,
}

impl QvcsSourceStructure {
    pub(crate) fn result(&self) -> CarrierResult<QvcsSourceResult> {
        Ok(QvcsSourceResult {
            conforming_bytes_enabled: false,
            operationally_enabled: false,
            padded_plaintext_length: self.padded_plaintext_length,
            padded_size_class_id: self.padded_size_class_id,
            production_eligible: false,
            record_count: u32::try_from(self.records.len())
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            release_eligible: false,
            source_native: true,
            standalone_framing_validated: true,
            status: STATUS,
        })
    }
}

/// Select the public sealed carrier generation and suite before any recipient work.
pub fn admit_qvcs_open_selector(generation: u16, suite: u16) -> CarrierResult<()> {
    if generation != 3 {
        return fail(CarrierErrorCode::UnsupportedGeneration);
    }
    admit("sealed", Selector::Code(suite), "open", None)
        .map_err(CarrierError::unsupported_suite)?;
    Ok(())
}

pub(crate) fn read_qvcs_source_structure_internal<S: ImmutableByteSource + ?Sized>(
    source: &mut S,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<QvcsSourceStructure> {
    check_cancelled(cancel)?;
    let total_byte_length = source.total_byte_length();
    if total_byte_length < HEADER_BYTES as u64 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if total_byte_length > WIRE_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let mut header = Zeroizing::new(vec![0_u8; HEADER_BYTES]);
    read_exact_at(source, 0, header.as_mut_slice(), cancel)?;
    let generation = u16::from_be_bytes(header[4..6].try_into().expect("exact header"));
    let flags = u16::from_be_bytes(header[6..8].try_into().expect("exact header"));
    let suite = u16::from_be_bytes(header[8..10].try_into().expect("exact header"));
    let padded_size_class_id = u16::from_be_bytes(header[10..12].try_into().expect("exact header"));
    let record_count =
        u32::from_be_bytes(header[12..16].try_into().expect("exact header")) as usize;
    let record_plaintext_maximum =
        u32::from_be_bytes(header[16..20].try_into().expect("exact header")) as usize;
    let padded_plaintext_length =
        u64::from_be_bytes(header[20..28].try_into().expect("exact header"));
    let record_area_length = u64::from_be_bytes(header[28..36].try_into().expect("exact header"));
    let total = (HEADER_BYTES as u64)
        .checked_add(record_area_length)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if record_count > RECORD_MAXIMUM_COUNT
        || padded_plaintext_length > 12_884_901_888
        || record_area_length > 12_885_196_800
        || total > WIRE_MAXIMUM_BYTES
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if &header[..4] != b"QVCS" || flags != 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    admit_qvcs_open_selector(generation, suite)?;
    let capacity = padded_size_class_id
        .checked_sub(1)
        .and_then(|index| PADDING_CAPACITIES.get(index as usize))
        .copied()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if record_count == 0
        || record_plaintext_maximum != RECORD_MAXIMUM_BYTES
        || padded_plaintext_length != capacity
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let expected_count = padded_plaintext_length
        .checked_add(RECORD_MAXIMUM_BYTES as u64 - 1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?
        / RECORD_MAXIMUM_BYTES as u64;
    let expected_area = padded_plaintext_length
        .checked_add(
            (record_count as u64)
                .checked_mul(24)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if record_count as u64 != expected_count
        || record_area_length != expected_area
        || total != total_byte_length
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let mut records = Vec::with_capacity(record_count);
    let mut offset = HEADER_BYTES as u64;
    for index in 0..record_count {
        let mut record_header = Zeroizing::new([0_u8; 8]);
        read_exact_at(source, offset, record_header.as_mut(), cancel)?;
        let record_index =
            u32::from_be_bytes(record_header[..4].try_into().expect("exact record header"));
        let ciphertext_length =
            u32::from_be_bytes(record_header[4..].try_into().expect("exact record header"))
                as usize;
        let expected_length = if index + 1 < record_count {
            RECORD_MAXIMUM_BYTES
        } else {
            usize::try_from(
                padded_plaintext_length
                    .checked_sub((index as u64) * RECORD_MAXIMUM_BYTES as u64)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
        };
        let body_offset = offset
            .checked_add(8)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let tag_offset = body_offset
            .checked_add(ciphertext_length as u64)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let end = tag_offset
            .checked_add(16)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if record_index != index as u32
            || ciphertext_length == 0
            || ciphertext_length > RECORD_MAXIMUM_BYTES
            || ciphertext_length != expected_length
            || end > total_byte_length
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        records.push(QvcsSourceRecord {
            body_offset,
            ciphertext_length,
            header_offset: offset,
            index: record_index,
            tag_offset,
        });
        offset = end;
    }
    if offset != total_byte_length {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if source.total_byte_length() != total_byte_length {
        return fail(CarrierErrorCode::StagingFailed);
    }
    Ok(QvcsSourceStructure {
        header,
        padded_plaintext_length,
        padded_size_class_id,
        records,
        total_byte_length,
    })
}

pub fn read_qvcs_structure_source<S: ImmutableByteSource + ?Sized>(
    source: &mut S,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<QvcsSourceResult> {
    read_qvcs_source_structure_internal(source, &mut cancel)?.result()
}

struct StreamedQvicControl {
    closure: Zeroizing<Vec<u8>>,
    descriptor: Zeroizing<Vec<u8>>,
    fragment: StreamedQvfrControl,
    share: Zeroizing<[u8; 41]>,
}

struct StreamedQvfrControl {
    block_count: u64,
    fragment_count: u8,
    fragment_digest: Zeroizing<[u8; 64]>,
    fragment_index: u8,
    original_length: u64,
    recovery_count: u8,
    total_length: usize,
}

struct StreamedQvfrDigest {
    hasher: Sha3_512,
    remaining: u64,
}

impl StreamedQvfrDigest {
    fn new(header: &[u8; 36], total_length: usize) -> CarrierResult<(Self, StreamedQvfrControl)> {
        let version = u16::from_be_bytes(header[4..6].try_into().expect("exact QVFR header"));
        let flags = u16::from_be_bytes(header[6..8].try_into().expect("exact QVFR header"));
        let suite = u16::from_be_bytes(header[8..10].try_into().expect("exact QVFR header"));
        let fragment_index = header[10];
        let recovery_count = header[11];
        let fragment_count = header[12];
        let symbol_bits = header[13];
        let reserved = u16::from_be_bytes(header[14..16].try_into().expect("exact QVFR header"));
        let symbol_bytes =
            u32::from_be_bytes(header[16..20].try_into().expect("exact QVFR header"));
        let original_length =
            u64::from_be_bytes(header[20..28].try_into().expect("exact QVFR header"));
        let block_count = u64::from_be_bytes(header[28..36].try_into().expect("exact QVFR header"));
        if original_length > 17_181_311_000 || block_count > 2_097_329 {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        let body_length = block_count
            .checked_mul(u64::from(super::qvfr::SYMBOL_BYTES))
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let expected_total = 36_u64
            .checked_add(body_length)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if &header[..4] != b"QVFR"
            || version != 1
            || flags != 0
            || suite != 1
            || symbol_bits != 8
            || reserved != 0
            || symbol_bytes != super::qvfr::SYMBOL_BYTES
            || original_length == 0
            || recovery_count < 2
            || recovery_count >= fragment_count
            || fragment_count < 3
            || fragment_index >= fragment_count
            || expected_total != total_length as u64
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let source_block = u64::from(recovery_count) * u64::from(super::qvfr::SYMBOL_BYTES);
        let expected_blocks = original_length
            .checked_add(source_block - 1)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?
            / source_block;
        if block_count != expected_blocks {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let hasher = super::qvfr::fragment_hasher(fragment_index, total_length as u64)?;
        Ok((
            Self {
                hasher,
                remaining: total_length as u64,
            },
            StreamedQvfrControl {
                block_count,
                fragment_count,
                fragment_digest: Zeroizing::new([0_u8; 64]),
                fragment_index,
                original_length,
                recovery_count,
                total_length,
            },
        ))
    }

    fn update(&mut self, bytes: &[u8]) -> CarrierResult<()> {
        let length = u64::try_from(bytes.len())
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if bytes.is_empty() || length > self.remaining {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        self.hasher.update(bytes);
        self.remaining -= length;
        Ok(())
    }

    fn finish(self) -> CarrierResult<[u8; 64]> {
        if self.remaining != 0 {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        Ok(self.hasher.finalize().into())
    }
}

struct QvicStreamCollector {
    closure: Option<Zeroizing<Vec<u8>>>,
    descriptor: Option<Zeroizing<Vec<u8>>>,
    fragment_control: Option<StreamedQvfrControl>,
    fragment_digest: Option<StreamedQvfrDigest>,
    fragment_header: Zeroizing<[u8; 36]>,
    fragment_length: usize,
    header: Zeroizing<[u8; 32]>,
    inner_capsule_length: usize,
    maximum_fragment_bytes: usize,
    offset: usize,
    share: Zeroizing<[u8; 41]>,
}

impl QvicStreamCollector {
    fn new(inner_capsule_length: usize, maximum_fragment_bytes: usize) -> CarrierResult<Self> {
        if inner_capsule_length < 32 || inner_capsule_length as u64 > 8_659_898_429 {
            return Err(CarrierError::new(CarrierErrorCode::FormatInvalid).at_qvic_admission());
        }
        if maximum_fragment_bytes == 0
            || u64::try_from(maximum_fragment_bytes)
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
                > 8_590_659_620
        {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        Ok(Self {
            closure: None,
            descriptor: None,
            fragment_control: None,
            fragment_digest: None,
            fragment_header: Zeroizing::new([0_u8; 36]),
            fragment_length: 0,
            header: Zeroizing::new([0_u8; 32]),
            inner_capsule_length,
            maximum_fragment_bytes,
            offset: 0,
            share: Zeroizing::new([0_u8; 41]),
        })
    }

    fn parse_header(&mut self) -> CarrierResult<()> {
        let descriptor_length =
            u32::from_be_bytes(self.header[8..12].try_into().expect("exact header")) as usize;
        let share_length =
            u16::from_be_bytes(self.header[12..14].try_into().expect("exact header")) as usize;
        let closure_length =
            u64::from_be_bytes(self.header[16..24].try_into().expect("exact header"));
        let fragment_length =
            u64::from_be_bytes(self.header[24..32].try_into().expect("exact header"));
        let total = 32_u64
            .checked_add(descriptor_length as u64)
            .and_then(|value| value.checked_add(share_length as u64))
            .and_then(|value| value.checked_add(closure_length))
            .and_then(|value| value.checked_add(fragment_length))
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if descriptor_length > 1_048_544
            || 32 + descriptor_length > 1_048_576
            || closure_length > 68_190_192
            || fragment_length > 8_590_659_620
            || total > 8_659_898_429
            || fragment_length > self.maximum_fragment_bytes as u64
        {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        if &self.header[..4] != b"QVIC"
            || u16::from_be_bytes(self.header[4..6].try_into().expect("exact header")) != 3
            || u16::from_be_bytes(self.header[6..8].try_into().expect("exact header")) != 0
            || descriptor_length == 0
            || share_length != 41
            || u16::from_be_bytes(self.header[14..16].try_into().expect("exact header")) != 0
            || total != self.inner_capsule_length as u64
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let closure_length = usize::try_from(closure_length)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if closure_length > super::qvcl::LOCAL_MAXIMUM_BYTES {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        self.fragment_length = usize::try_from(fragment_length)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        self.descriptor = Some(Zeroizing::new(vec![0_u8; descriptor_length]));
        self.closure = Some(Zeroizing::new(vec![0_u8; closure_length]));
        Ok(())
    }

    fn push<C: FnMut() -> bool, F: FnMut(usize, &[u8], &mut C) -> CarrierResult<()>>(
        &mut self,
        bytes: &[u8],
        route_fragment: &mut F,
        cancel: &mut C,
    ) -> CarrierResult<()> {
        if bytes.is_empty() || bytes.len() > RECORD_MAXIMUM_BYTES {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let remaining = self
            .inner_capsule_length
            .checked_sub(self.offset)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if bytes.len() > remaining {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        let mut cursor = 0_usize;
        while cursor < bytes.len() {
            if self.offset < self.header.len() {
                let count = (bytes.len() - cursor).min(self.header.len() - self.offset);
                self.header[self.offset..self.offset + count]
                    .copy_from_slice(&bytes[cursor..cursor + count]);
                self.offset += count;
                cursor += count;
                if self.offset == self.header.len() {
                    self.parse_header()
                        .map_err(CarrierError::at_qvic_admission)?;
                }
                continue;
            }
            let descriptor = self
                .descriptor
                .as_mut()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            let descriptor_start = self.header.len();
            let share_start = descriptor_start + descriptor.len();
            let closure_start = share_start + self.share.len();
            let closure = self
                .closure
                .as_mut()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            let fragment_start = closure_start + closure.len();
            let count = if self.offset < share_start {
                let count = (bytes.len() - cursor).min(share_start - self.offset);
                descriptor[self.offset - descriptor_start..self.offset - descriptor_start + count]
                    .copy_from_slice(&bytes[cursor..cursor + count]);
                count
            } else if self.offset < closure_start {
                let count = (bytes.len() - cursor).min(closure_start - self.offset);
                self.share[self.offset - share_start..self.offset - share_start + count]
                    .copy_from_slice(&bytes[cursor..cursor + count]);
                count
            } else if self.offset < fragment_start {
                let count = (bytes.len() - cursor).min(fragment_start - self.offset);
                closure[self.offset - closure_start..self.offset - closure_start + count]
                    .copy_from_slice(&bytes[cursor..cursor + count]);
                count
            } else {
                let count = bytes.len() - cursor;
                let fragment_offset = self.offset - fragment_start;
                let chunk = &bytes[cursor..cursor + count];
                route_fragment(self.fragment_length, chunk, cancel)?;
                if fragment_offset < self.fragment_header.len() {
                    let header_count = count.min(self.fragment_header.len() - fragment_offset);
                    self.fragment_header[fragment_offset..fragment_offset + header_count]
                        .copy_from_slice(&chunk[..header_count]);
                    if fragment_offset + header_count == self.fragment_header.len() {
                        let (mut digest, control) =
                            StreamedQvfrDigest::new(&self.fragment_header, self.fragment_length)?;
                        digest.update(self.fragment_header.as_slice())?;
                        if header_count < count {
                            digest.update(&chunk[header_count..])?;
                        }
                        self.fragment_digest = Some(digest);
                        self.fragment_control = Some(control);
                    }
                } else {
                    self.fragment_digest
                        .as_mut()
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
                        .update(chunk)?;
                }
                count
            };
            self.offset += count;
            cursor += count;
        }
        Ok(())
    }

    fn finish(mut self) -> CarrierResult<StreamedQvicControl> {
        if self.offset != self.inner_capsule_length || self.fragment_length < 36 {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let fragment_digest = self
            .fragment_digest
            .take()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
            .finish()?;
        let mut fragment = self
            .fragment_control
            .take()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        fragment.fragment_digest = Zeroizing::new(fragment_digest);
        Ok(StreamedQvicControl {
            closure: self
                .closure
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
            descriptor: self
                .descriptor
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
            fragment,
            share: self.share,
        })
    }
}

pub(crate) fn admit_transparent_qvic_source_with_fragment_route<
    S: ImmutableByteSource + ?Sized,
    C: FnMut() -> bool,
    F: FnMut(usize, &[u8], &mut C) -> CarrierResult<()>,
>(
    source: &mut S,
    maximum_fragment_bytes: usize,
    maximum_carrier_bytes: u64,
    route_fragment: &mut F,
    cancel: &mut C,
) -> CarrierResult<AdmittedQvicControl> {
    let inner_length = usize::try_from(source.total_byte_length())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if inner_length == 0 || inner_length as u64 > maximum_carrier_bytes {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let mut collector = QvicStreamCollector::new(inner_length, maximum_fragment_bytes)?;
    let mut offset = 0_u64;
    let mut buffer = Zeroizing::new(vec![0_u8; RECORD_MAXIMUM_BYTES.min(inner_length)]);
    while offset < inner_length as u64 {
        check_cancelled(cancel)?;
        let remaining = usize::try_from(inner_length as u64 - offset)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let length = remaining.min(buffer.len());
        read_exact_at(source, offset, &mut buffer[..length], cancel)?;
        collector.push(&buffer[..length], route_fragment, cancel)?;
        buffer[..length].zeroize();
        offset = offset
            .checked_add(length as u64)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    }
    let StreamedQvicControl {
        closure,
        descriptor,
        fragment,
        share,
    } = collector.finish()?;
    verify_streamed_qvic_control(
        descriptor,
        closure,
        share,
        StreamedQvfrMetadata {
            block_count: fragment.block_count,
            fragment_count: fragment.fragment_count,
            fragment_digest: *fragment.fragment_digest,
            fragment_index: fragment.fragment_index,
            original_length: fragment.original_length,
            recovery_count: fragment.recovery_count,
            total_length: u64::try_from(fragment.total_length)
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        },
        QvicCarrier::Transparent,
        cancel,
    )
}

pub(crate) fn verify_transparent_qvic_source<S: ImmutableByteSource + ?Sized>(
    source: &mut S,
    maximum_fragment_bytes: usize,
    maximum_carrier_bytes: u64,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<AdmittedQvicControl> {
    let mut discard_fragment = |_: usize, _: &[u8], _: &mut _| -> CarrierResult<()> { Ok(()) };
    admit_transparent_qvic_source_with_fragment_route(
        source,
        maximum_fragment_bytes,
        maximum_carrier_bytes,
        &mut discard_fragment,
        cancel,
    )
}

struct QvspPassResult {
    binding: QvspParticipantBinding,
    control: StreamedQvicControl,
    recipient_public_key_digest: Zeroizing<[u8; 64]>,
}

struct QvspStreamRouter {
    collector: Option<QvicStreamCollector>,
    inner_length: usize,
    maximum_fragment_bytes: usize,
    offset: u64,
    padded_plaintext_length: u64,
    padding_mismatch: u8,
    parsed_binding: Option<(u8, [u8; 64], [u8; 32])>,
    prelude: Zeroizing<[u8; 184]>,
    recipient_public_key_digest: Zeroizing<[u8; 64]>,
}

impl QvspStreamRouter {
    fn new(padded_plaintext_length: u64, maximum_fragment_bytes: usize) -> CarrierResult<Self> {
        if padded_plaintext_length < 184 || !PADDING_CAPACITIES.contains(&padded_plaintext_length) {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        Ok(Self {
            collector: None,
            inner_length: 0,
            maximum_fragment_bytes,
            offset: 0,
            padded_plaintext_length,
            padding_mismatch: 0,
            parsed_binding: None,
            prelude: Zeroizing::new([0_u8; 184]),
            recipient_public_key_digest: Zeroizing::new([0_u8; 64]),
        })
    }

    fn parse_prelude(&mut self) -> CarrierResult<()> {
        if &self.prelude[..4] != b"QVSP"
            || u16::from_be_bytes(self.prelude[4..6].try_into().expect("exact prelude")) != 1
            || u16::from_be_bytes(self.prelude[6..8].try_into().expect("exact prelude")) != 0
            || u16::from_be_bytes(self.prelude[8..10].try_into().expect("exact prelude")) != 3
            || u16::from_be_bytes(self.prelude[10..12].try_into().expect("exact prelude")) != 1
            || u16::from_be_bytes(self.prelude[12..14].try_into().expect("exact prelude")) != 1
            || self.prelude[15] != 0
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let binding_kind = self.prelude[14];
        let participant_set: [u8; 64] = self.prelude[80..144]
            .try_into()
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let participant_id: [u8; 32] = self.prelude[144..176]
            .try_into()
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        if binding_kind == 0 {
            if participant_set != [0_u8; 64] || participant_id != [0_u8; 32] {
                return fail(CarrierErrorCode::ContextMismatch);
            }
        } else if binding_kind != 1 {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let inner_length =
            u64::from_be_bytes(self.prelude[176..184].try_into().expect("exact prelude"));
        if inner_length == 0
            || inner_length
                > self
                    .padded_plaintext_length
                    .checked_sub(184)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        self.inner_length = usize::try_from(inner_length)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        self.recipient_public_key_digest
            .copy_from_slice(&self.prelude[16..80]);
        self.parsed_binding = Some((binding_kind, participant_set, participant_id));
        self.collector = Some(QvicStreamCollector::new(
            self.inner_length,
            self.maximum_fragment_bytes,
        )?);
        Ok(())
    }

    fn push<C: FnMut() -> bool, F: FnMut(usize, &[u8], &mut C) -> CarrierResult<()>>(
        &mut self,
        bytes: &[u8],
        route_fragment: &mut F,
        cancel: &mut C,
    ) -> CarrierResult<()> {
        if bytes.is_empty()
            || bytes.len() > RECORD_MAXIMUM_BYTES
            || bytes.len() as u64
                > self
                    .padded_plaintext_length
                    .checked_sub(self.offset)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?
        {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        let start = self.offset;
        let end = start
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if start < self.prelude.len() as u64 {
            let copy_end = end.min(self.prelude.len() as u64);
            let count = usize::try_from(copy_end - start)
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            let start_index = usize::try_from(start)
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            self.prelude[start_index..start_index + count].copy_from_slice(&bytes[..count]);
            if copy_end == self.prelude.len() as u64 && self.collector.is_none() {
                self.parse_prelude()?;
            }
        }
        if self.collector.is_some() {
            let inner_start = self.prelude.len() as u64;
            let inner_end = inner_start
                .checked_add(self.inner_length as u64)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            let overlap_start = start.max(inner_start);
            let overlap_end = end.min(inner_end);
            if overlap_start < overlap_end {
                let from = usize::try_from(overlap_start - start)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                let to = usize::try_from(overlap_end - start)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                self.collector
                    .as_mut()
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
                    .push(&bytes[from..to], route_fragment, cancel)?;
            }
            let padding_start = start.max(inner_end);
            if padding_start < end {
                let from = usize::try_from(padding_start - start)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                self.padding_mismatch |= bytes[from..].iter().fold(0_u8, |sum, byte| sum | byte);
            }
        }
        self.offset = end;
        Ok(())
    }

    fn finish(mut self) -> CarrierResult<QvspPassResult> {
        if self.offset != self.padded_plaintext_length
            || self.padding_mismatch != 0
            || self.collector.is_none()
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        let (binding_kind, participant_set_reference_digest, participant_id) = self
            .parsed_binding
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let control = self
            .collector
            .take()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?
            .finish()?;
        Ok(QvspPassResult {
            binding: QvspParticipantBinding {
                participant_binding_kind: binding_kind,
                participant_set_reference_digest,
                participant_id,
            },
            control,
            recipient_public_key_digest: self.recipient_public_key_digest,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_qvcs_source_pass<
    S: ImmutableByteSource + ?Sized,
    C: FnMut() -> bool,
    F: FnMut(usize, &[u8], &mut C) -> CarrierResult<()>,
>(
    source: &mut S,
    structure: &QvcsSourceStructure,
    record_root: &[u8],
    nonce_prefix: &[u8],
    mut router: Option<&mut QvspStreamRouter>,
    route_fragment: &mut F,
    mut collected: Option<&mut Zeroizing<Vec<u8>>>,
    counters: &mut QvcsOpenCounters,
    cancel: &mut C,
) -> CarrierResult<[u8; 64]> {
    if source.total_byte_length() != structure.total_byte_length {
        return fail(CarrierErrorCode::StagingFailed);
    }
    let mut identity = Sha3_512::new();
    let mut header = Zeroizing::new(vec![0_u8; HEADER_BYTES]);
    read_exact_at(source, 0, header.as_mut_slice(), cancel)?;
    if !timing_safe_equal(header.as_slice(), structure.header.as_slice()) {
        return fail(CarrierErrorCode::StagingFailed);
    }
    identity.update(header.as_slice());
    for record in &structure.records {
        check_cancelled(cancel)?;
        let mut record_header = Zeroizing::new([0_u8; 8]);
        read_exact_at(source, record.header_offset, record_header.as_mut(), cancel)?;
        if u32::from_be_bytes(record_header[..4].try_into().expect("exact record header"))
            != record.index
            || u32::from_be_bytes(record_header[4..].try_into().expect("exact record header"))
                as usize
                != record.ciphertext_length
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        let mut ciphertext = Zeroizing::new(vec![0_u8; record.ciphertext_length]);
        read_exact_at(
            source,
            record.body_offset,
            ciphertext.as_mut_slice(),
            cancel,
        )?;
        let mut tag = Zeroizing::new([0_u8; 16]);
        read_exact_at(source, record.tag_offset, tag.as_mut(), cancel)?;
        identity.update(record_header.as_slice());
        identity.update(ciphertext.as_slice());
        identity.update(tag.as_slice());
        let key_input = record_context_parts(
            structure.header.as_slice(),
            record.index,
            record.ciphertext_length,
            structure.records.len(),
            "sealed-carrier-record-key-context/v1",
        )?;
        let record_key = kmac(
            record_root,
            &key_input,
            32,
            "QV-v3 sealed carrier record key",
            counters,
        )?;
        let aad = record_context_parts(
            structure.header.as_slice(),
            record.index,
            record.ciphertext_length,
            structure.records.len(),
            "sealed-carrier-record-aad/v1",
        )?;
        let mut nonce = Zeroizing::new([0_u8; 12]);
        nonce[..8].copy_from_slice(nonce_prefix);
        nonce[8..].copy_from_slice(&record.index.to_be_bytes());
        let mut sealed = Zeroizing::new(Vec::with_capacity(record.ciphertext_length + 16));
        sealed.extend_from_slice(ciphertext.as_slice());
        sealed.extend_from_slice(tag.as_slice());
        counters.gcm_decrypt_calls = counters
            .gcm_decrypt_calls
            .checked_add(1)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let cipher = Aes256Gcm::new_from_slice(record_key.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::LockedOrCorrupt))?;
        let gcm_nonce = Aes256GcmNonce::try_from(nonce.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::LockedOrCorrupt))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &gcm_nonce,
                    Payload {
                        msg: sealed.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| CarrierError::new(CarrierErrorCode::LockedOrCorrupt))?,
        );
        if plaintext.len() != record.ciphertext_length {
            return fail(CarrierErrorCode::LockedOrCorrupt);
        }
        check_cancelled(cancel)?;
        if let Some(router) = router.as_deref_mut() {
            router.push(plaintext.as_slice(), route_fragment, cancel)?;
        }
        // Only into the capacity reserved for the whole padded plaintext: never reallocated.
        if let Some(output) = collected.as_deref_mut() {
            if plaintext.len() > output.capacity() - output.len() {
                return fail(CarrierErrorCode::ResourceLimit);
            }
            output.extend_from_slice(plaintext.as_slice());
        }
    }
    if source.total_byte_length() != structure.total_byte_length {
        return fail(CarrierErrorCode::StagingFailed);
    }
    check_cancelled(cancel)?;
    Ok(identity.finalize().into())
}

fn coarsen_source_open<T>(result: CarrierResult<T>) -> CarrierResult<T> {
    result.map_err(|error| match error.code() {
        CarrierErrorCode::Cancelled | CarrierErrorCode::ResourceLimit => error,
        _ => CarrierError::new(CarrierErrorCode::LockedOrCorrupt),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceBackedQvcsCapsuleInfo {
    pub authenticated_qvfr_spool_handoff: bool,
    pub decryption_passes: u8,
    pub fragment_length: u64,
    pub ordered_join_count: usize,
    pub ordered_joins_evaluated: bool,
    pub plaintext_release_enabled: bool,
    pub source_native: bool,
    pub spool_counters: SpoolCounters,
    pub stage9_eligible: bool,
    pub status: &'static str,
}

pub struct SourceBackedQvcsCapsule<S: TransactionalStore> {
    pub(crate) binding: QvspParticipantBinding,
    pub(crate) control: AdmittedQvicControl,
    pub(crate) source_binding_sha3_512: Zeroizing<[u8; 64]>,
    pub(crate) spool: EncryptedTransactionalSpool<S>,
}

impl<S: TransactionalStore> SourceBackedQvcsCapsule<S> {
    pub fn info(&self) -> SourceBackedQvcsCapsuleInfo {
        SourceBackedQvcsCapsuleInfo {
            authenticated_qvfr_spool_handoff: true,
            decryption_passes: 2,
            fragment_length: self.control.fragment.total_length,
            ordered_join_count: self.control.ordered_join_count,
            ordered_joins_evaluated: true,
            plaintext_release_enabled: false,
            source_native: true,
            spool_counters: self.spool.counters(),
            stage9_eligible: true,
            status: STATUS,
        }
    }

    pub fn rollback(&mut self) -> CarrierResult<()> {
        self.spool.rollback()
    }

    /// The SHA3-512 of the authenticated descriptor. Its Merkle leaf commits to
    /// cohort, position, share and fragment, so two carriers of one inner
    /// capsule have one identity and two different inner capsules never do.
    pub fn counting_identity(&self) -> [u8; 64] {
        Sha3_512::digest(self.control.descriptor_bytes.as_slice()).into()
    }
}

pub(crate) struct PreparedQvcsSourceOpen {
    nonce_prefix: Zeroizing<Vec<u8>>,
    record_root: Zeroizing<Vec<u8>>,
    selected_digest: [u8; 64],
}

pub(crate) fn prepare_authorized_qvcs_source_open(
    structure: &QvcsSourceStructure,
    normalized: &NormalizedQvcsCandidates,
    counters: &mut QvcsOpenCounters,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<PreparedQvcsSourceOpen> {
    let mut trials = CarrierTrialSelection::default();
    for candidate in &normalized.0 {
        check_cancelled(cancel)?;
        counters.carrier_decapsulation_calls = counters
            .carrier_decapsulation_calls
            .checked_add(1)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let decapsulated = expand_seed(candidate.seed.as_slice()).and_then(|(_, private)| {
            decapsulate(&structure.header[36..1_604], private.as_slice())
                .map_err(|_| CarrierError::new(CarrierErrorCode::LockedOrCorrupt))
        });
        let (shared, mut operation_failed) = match decapsulated {
            Ok(shared) => (Zeroizing::new(shared), false),
            Err(_) => (Zeroizing::new([0_u8; 32]), true),
        };
        let context = key_context_parts(
            &structure.header[..OUTER_CORE_BYTES],
            &candidate.claimed_digest,
        )?;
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
            timing_safe_equal(check.as_slice(), &structure.header[1_636..1_668]),
            operation_failed,
        );
    }
    let (shared, selected_digest) = trials.finish()?;
    let key_context = key_context_parts(&structure.header[..OUTER_CORE_BYTES], &selected_digest)?;
    let (record_root, nonce_prefix) = carrier_keys(shared.as_slice(), &key_context, counters)?;
    Ok(PreparedQvcsSourceOpen {
        nonce_prefix,
        record_root,
        selected_digest,
    })
}

/// The record root key and the 8-byte nonce prefix of a sealed carrier.
type CarrierKeys = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

fn carrier_keys(
    shared: &[u8],
    key_context: &[u8],
    counters: &mut QvcsOpenCounters,
) -> CarrierResult<CarrierKeys> {
    let record_root = kmac(
        shared,
        key_context,
        32,
        "QV-v3 sealed carrier record root",
        counters,
    )?;
    let iv_key = kmac(
        shared,
        key_context,
        32,
        "QV-v3 sealed carrier IV key",
        counters,
    )?;
    let nonce_prefix = kmac(
        iv_key.as_slice(),
        key_context,
        8,
        "QV-v3 sealed carrier nonce prefix",
        counters,
    )?;
    Ok((record_root, nonce_prefix))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn complete_authorized_qvcs_source_open<
    R: ImmutableByteSource + ?Sized,
    S: TransactionalStore,
>(
    source: &mut R,
    structure: &QvcsSourceStructure,
    prepared: PreparedQvcsSourceOpen,
    maximum_authenticated_qvfr_bytes: u64,
    create_store: impl FnOnce() -> SpoolOperationResult<S>,
    random_bytes: impl FnOnce(&mut [u8]) -> SpoolOperationResult<()>,
    counters: &mut QvcsOpenCounters,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<SourceBackedQvcsCapsule<S>> {
    if maximum_authenticated_qvfr_bytes == 0
        || maximum_authenticated_qvfr_bytes > 8_590_659_620
        || maximum_authenticated_qvfr_bytes > usize::MAX as u64
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let maximum_fragment_bytes = usize::try_from(maximum_authenticated_qvfr_bytes)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let mut discard_fragment = |_: usize, _: &[u8], _: &mut _| -> CarrierResult<()> { Ok(()) };
    let first_identity = Zeroizing::new(coarsen_source_open(decrypt_qvcs_source_pass(
        source,
        structure,
        prepared.record_root.as_slice(),
        prepared.nonce_prefix.as_slice(),
        None,
        &mut discard_fragment,
        None,
        counters,
        cancel,
    ))?);

    let mut second_router =
        QvspStreamRouter::new(structure.padded_plaintext_length, maximum_fragment_bytes)?;
    let mut store_factory = Some(create_store);
    let mut random_factory = Some(random_bytes);
    let mut stager: Option<EncryptedSpoolStager<S>> = None;
    let mut finished_spool: Option<EncryptedTransactionalSpool<S>> = None;
    let second_pass = {
        let mut stage_fragment =
            |fragment_length: usize, bytes: &[u8], cancel: &mut _| -> CarrierResult<()> {
                if stager.is_none() {
                    stager = Some(begin_encrypted_transactional_spool(
                        SpoolCreateRequest {
                            maximum_total_plaintext_bytes: maximum_authenticated_qvfr_bytes,
                            source_binding_sha3_512: first_identity.as_slice(),
                            spool_purpose: SpoolPurpose::AuthenticatedQvfrFromQvcsPass2,
                            total_plaintext_length: fragment_length as u64,
                        },
                        store_factory
                            .take()
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
                        random_factory
                            .take()
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
                        cancel,
                    )?);
                }
                stager
                    .as_mut()
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
                    .push(bytes, cancel)
            };
        decrypt_qvcs_source_pass(
            source,
            structure,
            prepared.record_root.as_slice(),
            prepared.nonce_prefix.as_slice(),
            Some(&mut second_router),
            &mut stage_fragment,
            None,
            counters,
            cancel,
        )
    };
    let result = (|| {
        let second_identity = Zeroizing::new(coarsen_source_open(second_pass)?);
        let second = coarsen_source_open(second_router.finish())?;
        if !timing_safe_equal(first_identity.as_slice(), second_identity.as_slice())
            || !timing_safe_equal(
                second.recipient_public_key_digest.as_slice(),
                &prepared.selected_digest,
            )
        {
            return fail(CarrierErrorCode::LockedOrCorrupt);
        }
        let StreamedQvicControl {
            closure,
            descriptor,
            fragment,
            share,
        } = second.control;
        let admitted = verify_streamed_qvic_control(
            descriptor,
            closure,
            share,
            StreamedQvfrMetadata {
                block_count: fragment.block_count,
                fragment_count: fragment.fragment_count,
                fragment_digest: *fragment.fragment_digest,
                fragment_index: fragment.fragment_index,
                original_length: fragment.original_length,
                recovery_count: fragment.recovery_count,
                total_length: u64::try_from(fragment.total_length)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            },
            QvicCarrier::Sealed(second.binding),
            &mut *cancel,
        )?;
        finished_spool = Some(
            stager
                .take()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
                .finish(cancel)?,
        );
        if finished_spool
            .as_ref()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
            .info()
            .total_plaintext_length
            != admitted.fragment.total_length
        {
            return fail(CarrierErrorCode::LockedOrCorrupt);
        }
        check_cancelled(cancel)?;
        Ok(SourceBackedQvcsCapsule {
            binding: second.binding,
            control: admitted,
            source_binding_sha3_512: first_identity,
            spool: finished_spool
                .take()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
        })
    })();
    if result.is_err() {
        let mut cleanup_failed = false;
        if let Some(stager) = stager.as_mut() {
            if stager.rollback().is_err() {
                cleanup_failed = true;
            }
        }
        if let Some(spool) = finished_spool.as_mut() {
            if spool.rollback().is_err() {
                cleanup_failed = true;
            }
        }
        if cleanup_failed {
            return fail(CarrierErrorCode::LockedOrCorrupt);
        }
    }
    coarsen_source_open(result)
}

#[allow(clippy::too_many_arguments)]
pub fn open_qvcs_source<R: ImmutableByteSource + ?Sized, S: TransactionalStore>(
    source: &mut R,
    candidates: &[QvcsCandidate<'_>],
    resources: impl Into<super::RecoveryResourceLimits>,
    authorize_secret_work: impl FnOnce(QvcsSourceResult) -> bool,
    create_store: impl FnOnce() -> SpoolOperationResult<S>,
    random_bytes: impl FnOnce(&mut [u8]) -> SpoolOperationResult<()>,
    counters: &mut QvcsOpenCounters,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<SourceBackedQvcsCapsule<S>> {
    let resources = resources.into();
    let maximum_authenticated_qvfr_bytes = resources.fragment;
    *counters = QvcsOpenCounters::default();
    if source.total_byte_length() > resources.carrier() {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let structure = read_qvcs_source_structure_internal(source, &mut cancel)?;
    let public_structure = structure.result()?;
    check_cancelled(&mut cancel)?;
    if !authorize_secret_work(public_structure) {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    check_cancelled(&mut cancel)?;
    if maximum_authenticated_qvfr_bytes == 0
        || maximum_authenticated_qvfr_bytes > 8_590_659_620
        || maximum_authenticated_qvfr_bytes > usize::MAX as u64
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let normalized = NormalizedQvcsCandidates(normalize_candidates(candidates, counters)?);
    let prepared =
        prepare_authorized_qvcs_source_open(&structure, &normalized, counters, &mut cancel)?;
    complete_authorized_qvcs_source_open(
        source,
        &structure,
        prepared,
        maximum_authenticated_qvfr_bytes,
        create_store,
        random_bytes,
        counters,
        &mut cancel,
    )
}

/// The smallest padding class whose capacity holds the QVSP of an inner capsule of this length.
pub fn qvsp_padded_size_class_for(inner_length: usize) -> CarrierResult<u16> {
    let required = (inner_length as u64)
        .checked_add(QVSP_PRELUDE_BYTES as u64)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    PADDING_CAPACITIES
        .iter()
        .position(|capacity| *capacity >= required)
        .filter(|index| PADDING_CAPACITIES[*index] <= QVSP_LOCAL_MAXIMUM_BYTES)
        .map(|index| index as u16 + 1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))
}

const PERSONAL_BINDING: QvspParticipantBinding = QvspParticipantBinding {
    participant_binding_kind: 0,
    participant_set_reference_digest: [0; 64],
    participant_id: [0; 32],
};

/// Write the padded sealed plaintext of an inner capsule for one recipient, with the personal
/// participant binding. `padded_size_class_id` may name a larger class than the smallest fit, so
/// that siblings and reseals share one size; it never names a smaller one.
pub fn write_qvsp(
    inner: &[u8],
    padded_size_class_id: Option<u16>,
    recipient_public_key_digest: &[u8; 64],
) -> CarrierResult<Zeroizing<Vec<u8>>> {
    if inner.is_empty() {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let smallest = qvsp_padded_size_class_for(inner.len())?;
    let class = padded_size_class_id.unwrap_or(smallest);
    if class == 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let capacity = PADDING_CAPACITIES
        .get(usize::from(class) - 1)
        .copied()
        .filter(|capacity| class >= smallest && *capacity <= QVSP_LOCAL_MAXIMUM_BYTES)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let mut output = Zeroizing::new(vec![
        0_u8;
        usize::try_from(capacity).map_err(|_| {
            CarrierError::new(CarrierErrorCode::ResourceLimit)
        })?
    ]);
    output[..4].copy_from_slice(b"QVSP");
    output[4..6].copy_from_slice(&1_u16.to_be_bytes());
    output[8..10].copy_from_slice(&3_u16.to_be_bytes());
    output[10..12].copy_from_slice(&1_u16.to_be_bytes());
    output[12..14].copy_from_slice(&1_u16.to_be_bytes());
    output[14] = PERSONAL_BINDING.participant_binding_kind;
    output[16..80].copy_from_slice(recipient_public_key_digest);
    output[176..184].copy_from_slice(&(inner.len() as u64).to_be_bytes());
    output[QVSP_PRELUDE_BYTES..QVSP_PRELUDE_BYTES + inner.len()].copy_from_slice(inner);
    Ok(output)
}

/// Return the smallest class admitted by the large carrier profile, including its record overhead.
pub fn large_qvsp_class(inner_length: u64, floor: u16) -> CarrierResult<u16> {
    if floor == 0 || inner_length == 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let needed = inner_length
        .checked_add(QVSP_PRELUDE_BYTES as u64)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    PADDING_CAPACITIES
        .iter()
        .enumerate()
        .find(|(index, n)| {
            *index + 1 >= usize::from(floor)
                && **n >= needed
                && **n + 24 * n.div_ceil(RECORD_MAXIMUM_BYTES as u64) + HEADER_BYTES as u64
                    <= super::LARGE_CARRIER_BYTES
        })
        .map(|(i, _)| (i + 1) as u16)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))
}

/// Complete size on disk for the admitted class of a prospective inner capsule.
pub fn large_sealed_carrier_bytes(inner_length: u64, floor: u16) -> CarrierResult<u64> {
    let class = large_qvsp_class(inner_length, floor)?;
    let bytes = PADDING_CAPACITIES[usize::from(class) - 1];
    Ok(bytes + 24 * bytes.div_ceil(RECORD_MAXIMUM_BYTES as u64) + HEADER_BYTES as u64)
}

/// Seal and verify a private, provisional QVCS store. No raw share or QVSP is written to it.
pub(crate) fn seal_large_qvic(
    inner_length: u64,
    inner: &mut impl std::io::Read,
    store: &mut (impl std::io::Read + std::io::Write + std::io::Seek),
    key: &[u8],
    class: u16,
    salt: &[u8; 32],
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<()> {
    use std::io::Read;
    admit("sealed", Selector::Id(SEALED_1.id), "create", None)
        .map_err(CarrierError::unsupported_suite)?;
    if large_qvsp_class(inner_length, class)? != class {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let padded = PADDING_CAPACITIES[usize::from(class) - 1];
    let key: &[u8; 1568] = key
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    ml_kem_1024::EncapsKey::try_from_bytes(*key)
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let digest = recipient_public_key_digest(key)?;
    let mut prefix = Zeroizing::new([0_u8; QVSP_PRELUDE_BYTES]);
    prefix[..4].copy_from_slice(b"QVSP");
    prefix[4..6].copy_from_slice(&1u16.to_be_bytes());
    prefix[8..10].copy_from_slice(&3u16.to_be_bytes());
    prefix[10..12].copy_from_slice(&1u16.to_be_bytes());
    prefix[12..14].copy_from_slice(&1u16.to_be_bytes());
    prefix[14] = PERSONAL_BINDING.participant_binding_kind;
    prefix[16..80].copy_from_slice(&digest);
    prefix[176..184].copy_from_slice(&inner_length.to_be_bytes());
    let zero = std::io::repeat(0).take(padded - QVSP_PRELUDE_BYTES as u64 - inner_length);
    let mut limited = (&mut *inner).take(inner_length);
    let mut qvsp = prefix.as_slice().chain(&mut limited).chain(zero);
    stream_sealed_qvsp(
        inner_length as usize,
        padded as usize,
        &mut qvsp,
        store,
        key,
        &digest,
        salt,
        cancel,
    )?;
    if limited.limit() != 0
        || inner
            .read(&mut [0; 1])
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
            != 0
    {
        return fail(CarrierErrorCode::FixityFailed);
    }
    Ok(())
}

pub(crate) struct SliceSource<'a>(pub(crate) &'a [u8]);

impl ImmutableByteSource for SliceSource<'_> {
    fn total_byte_length(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        let start = usize::try_from(offset).map_err(|_| ByteSourceError)?;
        let end = start.checked_add(output.len()).ok_or(ByteSourceError)?;
        output.copy_from_slice(self.0.get(start..end).ok_or(ByteSourceError)?);
        Ok(output.len())
    }
}

/// Seal a sealed-carrier inner capsule to one ML-KEM-1024 recipient (a raw 1,568-byte
/// encapsulation key) as a QVCS carrier, with the personal participant binding. The inner capsule
/// is verified first. `random_bytes` supplies the 32-byte carrier salt; the encapsulation draws its
/// own randomness. The written carrier is decrypted again with the derived keys and its QVSP and
/// inner capsule are read back through the reader's own pass before it is returned. A failure
/// after the inputs are accepted is a provider failure.
pub fn seal_qvcs(
    inner: &[u8],
    recipient_public_key: &[u8],
    padded_size_class_id: Option<u16>,
    random_bytes: impl FnOnce(&mut [u8]) -> CarrierResult<()>,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<Zeroizing<Vec<u8>>> {
    seal_qvcs_for_suite(
        SEALED_1.id,
        inner,
        recipient_public_key,
        padded_size_class_id,
        random_bytes,
        cancel,
    )
}

pub fn seal_qvcs_for_suite(
    suite_id: &str,
    inner: &[u8],
    recipient_public_key: &[u8],
    padded_size_class_id: Option<u16>,
    random_bytes: impl FnOnce(&mut [u8]) -> CarrierResult<()>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<Zeroizing<Vec<u8>>> {
    check_cancelled(&mut cancel)?;
    admit("sealed", Selector::Id(suite_id), "create", None)
        .map_err(CarrierError::unsupported_suite)?;
    let public_key: [u8; 1_568] = recipient_public_key
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    ml_kem_1024::EncapsKey::try_from_bytes(public_key)
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let recipient_digest = recipient_public_key_digest(&public_key)?;
    verify_qvic_for_carrier(inner, QvicCarrier::Sealed(PERSONAL_BINDING), &mut cancel)?;
    let plaintext = write_qvsp(inner, padded_size_class_id, &recipient_digest)?;
    let mut salt = [0_u8; 32];
    random_bytes(&mut salt)?;
    check_cancelled(&mut cancel)?;
    seal_written_qvsp(
        inner.len(),
        &plaintext,
        &public_key,
        &recipient_digest,
        &salt,
        &mut cancel,
    )
    .map_err(|error| match error.code() {
        CarrierErrorCode::Cancelled => error,
        _ => CarrierError::new(CarrierErrorCode::ProviderFailure),
    })
}

/// Contract 7.7 rotation: open one personal sealed carrier of the ordinary archive state with
/// `candidates`, authenticate its inner capsule and check its cohort against the pin, then seal
/// the same inner capsule to another key in the same padding class, so the visible size does
/// not change. The old carrier is only read. Failing to open is one coarse class; a foreign
/// cohort is `Unanchored`; another archive-state profile or the same key is
/// `PolicyIneligible`.
pub fn reseal_qvcs(
    bytes: &[u8],
    candidates: &[QvcsCandidate<'_>],
    expected_cohort_digest: &[u8; 64],
    recipient_public_key: &[u8],
    random_bytes: impl FnOnce(&mut [u8]) -> CarrierResult<()>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<Zeroizing<Vec<u8>>> {
    check_cancelled(&mut cancel)?;
    if bytes.len() > LOCAL_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let mut source = SliceSource(bytes);
    let structure = read_qvcs_source_structure_internal(&mut source, &mut cancel)?;
    let mut counters = QvcsOpenCounters::default();
    let normalized = NormalizedQvcsCandidates(normalize_candidates(candidates, &mut counters)?);
    let prepared =
        prepare_authorized_qvcs_source_open(&structure, &normalized, &mut counters, &mut cancel)?;
    let padded = usize::try_from(structure.padded_plaintext_length)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext
        .try_reserve_exact(padded)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let mut router = QvspStreamRouter::new(structure.padded_plaintext_length, padded)?;
    let mut discard = |_: usize, _: &[u8], _: &mut _| -> CarrierResult<()> { Ok(()) };
    let opened = coarsen_source_open((|| {
        decrypt_qvcs_source_pass(
            &mut source,
            &structure,
            prepared.record_root.as_slice(),
            prepared.nonce_prefix.as_slice(),
            Some(&mut router),
            &mut discard,
            Some(&mut plaintext),
            &mut counters,
            &mut cancel,
        )?;
        let pass = router.finish()?;
        if plaintext.len() != padded
            || !timing_safe_equal(
                pass.recipient_public_key_digest.as_slice(),
                &prepared.selected_digest,
            )
        {
            return fail(CarrierErrorCode::LockedOrCorrupt);
        }
        Ok(pass)
    })())?;
    // The router has checked the prelude, the padding and that the inner length fits.
    let inner_length = u64::from_be_bytes(plaintext[176..184].try_into().expect("prelude"));
    let inner = &plaintext[QVSP_PRELUDE_BYTES..QVSP_PRELUDE_BYTES + inner_length as usize];
    let verified =
        verify_qvic_for_carrier(inner, QvicCarrier::Sealed(opened.binding), &mut cancel)?;
    if verified.capsule.descriptor["cohortRef"]["digestValue"].as_str()
        != Some(hex::encode(expected_cohort_digest).as_str())
    {
        return fail(CarrierErrorCode::Unanchored);
    }
    let profile = verified
        .closure
        .records
        .iter()
        .find(|record| record.reference["objectType"] == "archive-state")
        .and_then(|record| record.value["archiveStateProfileId"].as_str());
    let target = recipient_public_key_digest(recipient_public_key)?;
    if !permits_archive_transition("rotate", profile, ARCHIVE_STATE_PROFILE_ID)
        || opened.binding != PERSONAL_BINDING
        || timing_safe_equal(&target, opened.recipient_public_key_digest.as_slice())
    {
        return fail(CarrierErrorCode::PolicyIneligible);
    }
    let class = PADDING_CAPACITIES
        .iter()
        .position(|capacity| *capacity == structure.padded_plaintext_length)
        .map(|index| index as u16 + 1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    seal_qvcs(
        inner,
        recipient_public_key,
        Some(class),
        random_bytes,
        cancel,
    )
}

fn seal_written_qvsp(
    inner_length: usize,
    plaintext: &[u8],
    public_key: &[u8; 1_568],
    recipient_digest: &[u8; 64],
    salt: &[u8; 32],
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<Zeroizing<Vec<u8>>> {
    let mut output = std::io::Cursor::new(Vec::new());
    stream_sealed_qvsp(
        inner_length,
        plaintext.len(),
        &mut &plaintext[..],
        &mut output,
        public_key,
        recipient_digest,
        salt,
        cancel,
    )?;
    Ok(Zeroizing::new(output.into_inner()))
}

struct SeekSource<'a, R> {
    file: &'a mut R,
    length: u64,
}

impl<R: std::io::Read + std::io::Seek> ImmutableByteSource for SeekSource<'_, R> {
    fn total_byte_length(&self) -> u64 {
        self.length
    }
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        self.file
            .seek(std::io::SeekFrom::Start(offset))
            .map_err(|_| ByteSourceError)?;
        self.file.read_exact(output).map_err(|_| ByteSourceError)?;
        Ok(output.len())
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_sealed_qvsp(
    inner_length: usize,
    padded_length: usize,
    plaintext: &mut impl std::io::Read,
    store: &mut (impl std::io::Read + std::io::Write + std::io::Seek),
    public_key: &[u8; 1568],
    recipient_digest: &[u8; 64],
    salt: &[u8; 32],
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<()> {
    let io = |_| CarrierError::new(CarrierErrorCode::StagingFailed);
    if store.seek(std::io::SeekFrom::End(0)).map_err(io)? != 0 {
        return fail(CarrierErrorCode::StagingFailed);
    }
    let (ciphertext, shared) = encapsulate(public_key)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
    let shared = Zeroizing::new(shared);
    let class = PADDING_CAPACITIES
        .iter()
        .position(|capacity| *capacity == padded_length as u64)
        .map(|index| index as u16 + 1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let record_count = padded_length.div_ceil(RECORD_MAXIMUM_BYTES);
    let area = padded_length + 24 * record_count;
    // Exactly sized, so that no reallocation leaves a copy of plaintext behind.
    let mut header = Vec::with_capacity(HEADER_BYTES);
    header.extend_from_slice(b"QVCS");
    header.extend_from_slice(&3_u16.to_be_bytes());
    header.extend_from_slice(&0_u16.to_be_bytes());
    header.extend_from_slice(&1_u16.to_be_bytes());
    header.extend_from_slice(&class.to_be_bytes());
    header.extend_from_slice(&(record_count as u32).to_be_bytes());
    header.extend_from_slice(&(RECORD_MAXIMUM_BYTES as u32).to_be_bytes());
    header.extend_from_slice(&(padded_length as u64).to_be_bytes());
    header.extend_from_slice(&(area as u64).to_be_bytes());
    header.extend_from_slice(&ciphertext);
    header.extend_from_slice(salt);
    let mut counters = QvcsOpenCounters::default();
    let key_context = key_context_parts(&header[..OUTER_CORE_BYTES], recipient_digest)?;
    let key_check = kmac(
        shared.as_slice(),
        &key_context,
        32,
        "QV-v3 sealed carrier key check",
        &mut counters,
    )?;
    header.extend_from_slice(&key_check);
    if header.len() != HEADER_BYTES {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let (record_root, nonce_prefix) = carrier_keys(shared.as_slice(), &key_context, &mut counters)?;
    store.write_all(&header).map_err(io)?;
    let mut buffer = Zeroizing::new(vec![0u8; padded_length.min(RECORD_MAXIMUM_BYTES)]);
    let mut left = padded_length;
    for index in 0..record_count {
        check_cancelled(cancel)?;
        let index =
            u32::try_from(index).map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let n = left.min(buffer.len());
        let record = &mut buffer[..n];
        plaintext.read_exact(record).map_err(io)?;
        let key_input = record_context_parts(
            &header,
            index,
            record.len(),
            record_count,
            "sealed-carrier-record-key-context/v1",
        )?;
        let record_key = kmac(
            record_root.as_slice(),
            &key_input,
            32,
            "QV-v3 sealed carrier record key",
            &mut counters,
        )?;
        let aad = record_context_parts(
            &header,
            index,
            record.len(),
            record_count,
            "sealed-carrier-record-aad/v1",
        )?;
        let mut nonce = Zeroizing::new([0_u8; 12]);
        nonce[..8].copy_from_slice(nonce_prefix.as_slice());
        nonce[8..].copy_from_slice(&index.to_be_bytes());
        let tag = Aes256Gcm::new_from_slice(record_key.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?
            .encrypt_inout_detached(
                &Aes256GcmNonce::try_from(nonce.as_slice())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?,
                &aad,
                (&mut *record).into(),
            )
            .map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))?;
        store.write_all(&index.to_be_bytes()).map_err(io)?;
        store
            .write_all(&(record.len() as u32).to_be_bytes())
            .map_err(io)?;
        store.write_all(record).map_err(io)?;
        store.write_all(&tag).map_err(io)?;
        left -= n;
    }
    if plaintext.read(&mut [0; 1]).map_err(io)? != 0 {
        return fail(CarrierErrorCode::FixityFailed);
    }
    store.flush().map_err(io)?;
    let length = store.seek(std::io::SeekFrom::End(0)).map_err(io)?;
    if length != (HEADER_BYTES + area) as u64 {
        return fail(CarrierErrorCode::FixityFailed);
    }
    let mut source = SeekSource {
        file: store,
        length,
    };
    let structure = read_qvcs_source_structure_internal(&mut source, cancel)?;
    let mut router = QvspStreamRouter::new(structure.padded_plaintext_length, inner_length)?;
    let mut discard = |_: usize, _: &[u8], _: &mut _| -> CarrierResult<()> { Ok(()) };
    decrypt_qvcs_source_pass(
        &mut source,
        &structure,
        record_root.as_slice(),
        nonce_prefix.as_slice(),
        Some(&mut router),
        &mut discard,
        None,
        &mut counters,
        cancel,
    )?;
    let pass = router.finish()?;
    if !timing_safe_equal(&structure.header[OUTER_CORE_BYTES..], key_check.as_slice())
        || !timing_safe_equal(
            pass.recipient_public_key_digest.as_slice(),
            recipient_digest,
        )
        || pass.binding != PERSONAL_BINDING
    {
        return fail(CarrierErrorCode::ProviderFailure);
    }
    let StreamedQvicControl {
        closure,
        descriptor,
        fragment,
        share,
    } = pass.control;
    verify_streamed_qvic_control(
        descriptor,
        closure,
        share,
        StreamedQvfrMetadata {
            block_count: fragment.block_count,
            fragment_count: fragment.fragment_count,
            fragment_digest: *fragment.fragment_digest,
            fragment_index: fragment.fragment_index,
            original_length: fragment.original_length,
            recovery_count: fragment.recovery_count,
            total_length: u64::try_from(fragment.total_length)
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        },
        QvicCarrier::Sealed(pass.binding),
        &mut *cancel,
    )?;
    Ok(())
}

pub fn read_qvcs_structure(bytes: &[u8]) -> CarrierResult<QvcsResult<'_>> {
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
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if record_count > RECORD_MAXIMUM_COUNT
        || padded_plaintext_length > 12_884_901_888
        || record_area_length > 12_885_196_800
        || total > WIRE_MAXIMUM_BYTES
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if magic != b"QVCS" || flags != 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    admit_qvcs_open_selector(generation, suite)?;
    let capacity = padded_size_class_id
        .checked_sub(1)
        .and_then(|index| PADDING_CAPACITIES.get(index as usize))
        .copied()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if record_count == 0
        || record_plaintext_maximum != RECORD_MAXIMUM_BYTES
        || padded_plaintext_length != capacity
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let expected_count = padded_plaintext_length
        .checked_add(RECORD_MAXIMUM_BYTES as u64 - 1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?
        / RECORD_MAXIMUM_BYTES as u64;
    let expected_area = padded_plaintext_length
        .checked_add(
            (record_count as u64)
                .checked_mul(24)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if record_count as u64 != expected_count
        || record_area_length != expected_area
        || total != bytes.len() as u64
    {
        return fail(CarrierErrorCode::FormatInvalid);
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
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
        };
        if record_index != index as u32
            || ciphertext_length == 0
            || ciphertext_length > RECORD_MAXIMUM_BYTES
            || ciphertext_length != expected_length
        {
            return fail(CarrierErrorCode::FormatInvalid);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_debug_redacts_borrowed_der() {
        let candidate = QvcsCandidate {
            claimed_public_key_digest: [0; 64],
            kem_suite_id: "suite",
            key_object_generation: "generation",
            private_key_der: &[17; 86],
            private_key_encoding_id: "encoding",
        };
        assert!(format!("{candidate:?}").contains("[REDACTED]"));
        assert!(!format!("{candidate:#?}").contains("17"));
    }

    #[test]
    fn carrier_operation_failure_latch_rejects_a_later_match() {
        let mut trials = CarrierTrialSelection::default();
        trials.observe([1_u8; 64], &[2_u8; 32], false, true);
        trials.observe([3_u8; 64], &[4_u8; 32], true, false);

        assert!(trials.operation_failed);
        assert_eq!(trials.match_count, 1);
        assert_eq!(
            trials.finish().unwrap_err().code(),
            CarrierErrorCode::LockedOrCorrupt
        );
    }
}
