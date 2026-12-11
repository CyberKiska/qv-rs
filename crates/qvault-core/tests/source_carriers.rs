use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use aes_gcm::aead::{Aead, AeadCore, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{KeyGen, SerDes};
use qvault_core::carrier::{
    open_qvcs_source, read_qvcs_structure, read_qvcs_structure_source, read_qvct_source, seal_qvcs,
    verify_qvct_source, write_qvsp, ByteSourceError, CarrierError, CarrierErrorCode,
    ImmutableByteSource, QvcsCandidate, QvcsOpenCounters, SpoolOperationError, TransactionalStore,
    BYTE_SOURCE_READ_MAXIMUM_BYTES,
};
use qvault_core::kdf::kmac256;
use qvault_core::manifest::jcs::canonicalize_json_to_bytes;
use serde_json::{json, Value};

type Aes256GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

#[derive(Default)]
struct SourceObservations {
    header_reads: u64,
    maximum_read: usize,
    offset_reads: BTreeMap<u64, u64>,
    reads: u64,
}

struct MemorySource {
    bytes: Vec<u8>,
    declared_length: Rc<Cell<u64>>,
    flip_byte_at: Option<u64>,
    flip_enabled: Rc<Cell<bool>>,
    flip_on_offset_read: Option<(u64, u64)>,
    observations: Rc<RefCell<SourceObservations>>,
}

impl MemorySource {
    fn new(bytes: Vec<u8>) -> Self {
        let length = bytes.len() as u64;
        Self {
            bytes,
            declared_length: Rc::new(Cell::new(length)),
            flip_byte_at: None,
            flip_enabled: Rc::new(Cell::new(false)),
            flip_on_offset_read: None,
            observations: Rc::new(RefCell::new(SourceObservations::default())),
        }
    }
}

impl ImmutableByteSource for MemorySource {
    fn total_byte_length(&self) -> u64 {
        self.declared_length.get()
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        let offset_usize = usize::try_from(offset).map_err(|_| ByteSourceError)?;
        let end = offset_usize
            .checked_add(output.len())
            .ok_or(ByteSourceError)?;
        let bytes = self.bytes.get(offset_usize..end).ok_or(ByteSourceError)?;
        output.copy_from_slice(bytes);
        let mut observations = self.observations.borrow_mut();
        observations.reads += 1;
        observations.maximum_read = observations.maximum_read.max(output.len());
        if offset == 0 {
            observations.header_reads += 1;
        }
        let offset_reads = observations.offset_reads.entry(offset).or_default();
        *offset_reads += 1;
        let current_offset_reads = *offset_reads;
        drop(observations);
        if let Some(position) = self.flip_byte_at {
            if self.flip_enabled.get()
                && position >= offset
                && position < offset + output.len() as u64
            {
                output[usize::try_from(position - offset).map_err(|_| ByteSourceError)?] ^= 1;
            }
        }
        if self.flip_on_offset_read == Some((offset, current_offset_reads)) && !output.is_empty() {
            output[output.len() - 1] ^= 1;
        }
        Ok(output.len())
    }
}

struct WireMaximumQvcsSource {
    header: [u8; 1_668],
    reads: u64,
    maximum_read: usize,
}

#[derive(Default)]
struct WireMaximumQvctSource {
    reads: u64,
    maximum_read: usize,
}

impl ImmutableByteSource for WireMaximumQvctSource {
    fn total_byte_length(&self) -> u64 {
        8_659_898_445
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        self.reads += 1;
        self.maximum_read = self.maximum_read.max(output.len());
        if offset != 0 || output.len() != 16 {
            return Err(ByteSourceError);
        }
        output[..4].copy_from_slice(b"QVCT");
        output[4..6].copy_from_slice(&3_u16.to_be_bytes());
        output[6..8].copy_from_slice(&0_u16.to_be_bytes());
        output[8..].copy_from_slice(&8_659_898_429_u64.to_be_bytes());
        Ok(output.len())
    }
}

impl WireMaximumQvcsSource {
    const BYTE_LENGTH: u64 = 12_885_198_468;
    const RECORD_COUNT: u32 = 12_288;
    const RECORD_STRIDE: u64 = 1_048_600;

    fn new() -> Self {
        let padded = 12_884_901_888_u64;
        let mut header = [0_u8; 1_668];
        header[..4].copy_from_slice(b"QVCS");
        header[4..6].copy_from_slice(&3_u16.to_be_bytes());
        header[8..10].copy_from_slice(&1_u16.to_be_bytes());
        header[10..12].copy_from_slice(&13_u16.to_be_bytes());
        header[12..16].copy_from_slice(&Self::RECORD_COUNT.to_be_bytes());
        header[16..20].copy_from_slice(&1_048_576_u32.to_be_bytes());
        header[20..28].copy_from_slice(&padded.to_be_bytes());
        header[28..36]
            .copy_from_slice(&(padded + 24 * u64::from(Self::RECORD_COUNT)).to_be_bytes());
        Self {
            header,
            reads: 0,
            maximum_read: 0,
        }
    }
}

impl ImmutableByteSource for WireMaximumQvcsSource {
    fn total_byte_length(&self) -> u64 {
        Self::BYTE_LENGTH
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        self.reads += 1;
        self.maximum_read = self.maximum_read.max(output.len());
        if offset == 0 && output.len() == self.header.len() {
            output.copy_from_slice(&self.header);
            return Ok(output.len());
        }
        let relative = offset.checked_sub(1_668).ok_or(ByteSourceError)?;
        if output.len() != 8 || relative % Self::RECORD_STRIDE != 0 {
            return Err(ByteSourceError);
        }
        let index = relative / Self::RECORD_STRIDE;
        if index >= u64::from(Self::RECORD_COUNT) {
            return Err(ByteSourceError);
        }
        output[..4].copy_from_slice(&(index as u32).to_be_bytes());
        output[4..].copy_from_slice(&1_048_576_u32.to_be_bytes());
        Ok(output.len())
    }
}

#[derive(Default)]
struct StoreState {
    bytes: Vec<u8>,
    quarantined: bool,
    removed: bool,
}

struct MemoryStore(Rc<RefCell<StoreState>>);

impl TransactionalStore for MemoryStore {
    fn append(&mut self, bytes: &[u8]) -> Result<bool, SpoolOperationError> {
        let mut state = self.0.borrow_mut();
        if state.removed || state.quarantined {
            return Err(SpoolOperationError);
        }
        state.bytes.extend_from_slice(bytes);
        Ok(true)
    }

    fn finish(&mut self, expected_byte_length: u64) -> Result<bool, SpoolOperationError> {
        Ok(self.0.borrow().bytes.len() as u64 == expected_byte_length)
    }

    fn quarantine(&mut self) -> Result<bool, SpoolOperationError> {
        let mut state = self.0.borrow_mut();
        state.quarantined = true;
        state.bytes.fill(0);
        state.bytes.clear();
        Ok(true)
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, SpoolOperationError> {
        let state = self.0.borrow();
        if state.removed || state.quarantined {
            return Err(SpoolOperationError);
        }
        let offset = usize::try_from(offset).map_err(|_| SpoolOperationError)?;
        let bytes = state.bytes.get(offset..).ok_or(SpoolOperationError)?;
        let count = output.len().min(bytes.len());
        output[..count].copy_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn remove(&mut self) -> Result<bool, SpoolOperationError> {
        let mut state = self.0.borrow_mut();
        state.removed = true;
        state.bytes.fill(0);
        state.bytes.clear();
        Ok(true)
    }
}

fn qvcs_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/qvcs-open")
}

fn qvcs_corpus() -> Value {
    serde_json::from_slice(&fs::read(qvcs_root().join("index.json")).unwrap()).unwrap()
}

fn fixed<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}

fn candidate<'a>(corpus: &'a Value, private_der: &'a [u8]) -> QvcsCandidate<'a> {
    let candidate = &corpus["candidate"];
    QvcsCandidate {
        claimed_public_key_digest: fixed(
            candidate["claimedPublicKeyRef"]["digestValue"]
                .as_str()
                .unwrap(),
        ),
        kem_suite_id: candidate["kemSuiteId"].as_str().unwrap(),
        key_object_generation: candidate["keyObjectGeneration"].as_str().unwrap(),
        private_key_der: private_der,
        private_key_encoding_id: candidate["privateKeyEncodingId"].as_str().unwrap(),
    }
}

fn run_source_open(
    source: &mut MemorySource,
    candidate: QvcsCandidate<'_>,
    store_state: Rc<RefCell<StoreState>>,
    counters: &mut QvcsOpenCounters,
    cancel: impl FnMut() -> bool,
    admitted_count: &Cell<u64>,
) -> Result<(), CarrierError> {
    let mut capsule = open_qvcs_source(
        source,
        &[candidate],
        8 * 1024 * 1024,
        |_| true,
        || Ok(MemoryStore(store_state)),
        |bytes| {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = index as u8;
            }
            Ok(())
        },
        counters,
        cancel,
    )?;
    let info = capsule.info();
    assert!(info.stage9_eligible);
    assert!(info.ordered_joins_evaluated);
    assert_eq!(info.ordered_join_count, 31);
    assert!(info.authenticated_qvfr_spool_handoff);
    assert!(!info.plaintext_release_enabled);
    admitted_count.set(admitted_count.get() + 1);
    capsule.rollback()
}

fn lp16(output: &mut Vec<u8>, value: &str) {
    output.extend_from_slice(&(value.len() as u16).to_be_bytes());
    output.extend_from_slice(value.as_bytes());
}

fn context_frame(purpose: &str, fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(b"QVHF");
    output.extend_from_slice(&1_u16.to_be_bytes());
    lp16(&mut output, "qv-v3");
    lp16(&mut output, "qv-hash-frame-v1");
    lp16(&mut output, purpose);
    output.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    for (index, (kind, bytes)) in fields.iter().enumerate() {
        output.extend_from_slice(&((index + 1) as u16).to_be_bytes());
        output.push(*kind);
        output.push(0);
        output.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        output.extend_from_slice(bytes);
    }
    output
}

fn authenticated_plaintext_tamper(
    bytes: &[u8],
    candidate: QvcsCandidate<'_>,
    tamper: impl FnOnce(&mut [u8]),
) -> Vec<u8> {
    let mut output = bytes.to_vec();
    let seed: [u8; 64] = candidate.private_key_der[22..].try_into().unwrap();
    let mut d = [0_u8; 32];
    let mut z = [0_u8; 32];
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..]);
    let (_, private) = ml_kem_1024::KG::keygen_from_seed(d, z);
    let shared = qvault_core::decapsulate(&bytes[36..1_604], &private.into_bytes()).unwrap();
    let reference = canonicalize_json_to_bytes(&json!({
        "digestAlgorithm": "QV-DIGEST-SHA3-512-v1",
        "digestValue": hex::encode(candidate.claimed_public_key_digest),
        "objectType": "public-key",
    }))
    .unwrap();
    let key_context = context_frame(
        "sealed-carrier-key-context/v1",
        &[
            (3, 3_u64.to_be_bytes().to_vec()),
            (
                2,
                b"QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1".to_vec(),
            ),
            (2, b"QV-SEALED-CAPSULE-CONTEXT-v1".to_vec()),
            (1, bytes[..1_636].to_vec()),
            (6, reference),
        ],
    );
    let record_root = kmac256(
        &shared,
        &key_context,
        32,
        "QV-v3 sealed carrier record root",
    )
    .unwrap();
    let iv_key = kmac256(&shared, &key_context, 32, "QV-v3 sealed carrier IV key").unwrap();
    let nonce_prefix = kmac256(
        &iv_key,
        &key_context,
        8,
        "QV-v3 sealed carrier nonce prefix",
    )
    .unwrap();
    let record_count = u32::from_be_bytes(bytes[12..16].try_into().unwrap());
    assert_eq!(record_count, 1);
    let index = u32::from_be_bytes(bytes[1_668..1_672].try_into().unwrap());
    let length = u32::from_be_bytes(bytes[1_672..1_676].try_into().unwrap()) as usize;
    let record_context = |purpose: &str| {
        context_frame(
            purpose,
            &[
                (1, bytes[..1_668].to_vec()),
                (3, u64::from(index).to_be_bytes().to_vec()),
                (3, (length as u64).to_be_bytes().to_vec()),
                (3, (length as u64).to_be_bytes().to_vec()),
                (3, u64::from(record_count).to_be_bytes().to_vec()),
            ],
        )
    };
    let record_key = kmac256(
        &record_root,
        &record_context("sealed-carrier-record-key-context/v1"),
        32,
        "QV-v3 sealed carrier record key",
    )
    .unwrap();
    let aad = record_context("sealed-carrier-record-aad/v1");
    let mut nonce = [0_u8; 12];
    nonce[..8].copy_from_slice(&nonce_prefix);
    nonce[8..].copy_from_slice(&index.to_be_bytes());
    let nonce = Aes256GcmNonce::try_from(nonce.as_slice()).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&record_key).unwrap();
    let body = 1_676;
    let mut sealed = output[body..body + length + 16].to_vec();
    let mut plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &sealed,
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(&plaintext[..4], b"QVSP");
    tamper(&mut plaintext);
    sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .unwrap();
    output[body..body + length + 16].copy_from_slice(&sealed);
    output
}

#[test]
fn source_native_qvct_structural_reader_accepts_wire_maximum_with_one_bounded_read() {
    let mut source = WireMaximumQvctSource::default();
    let structure = read_qvct_source(&mut source, || false).unwrap();
    assert_eq!(structure.inner_capsule_length, 8_659_898_429);
    assert_eq!(source.reads, 1);
    assert_eq!(source.maximum_read, 16);
}

#[test]
fn source_native_qvct_verifies_opaque_qvic_before_return_and_detects_mutation() {
    let inner = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/corpus/v3/m2/recovery-pipeline/positive-capsule-0.qvic"),
    )
    .unwrap();
    let mut bytes = Vec::with_capacity(16 + inner.len());
    bytes.extend_from_slice(b"QVCT");
    bytes.extend_from_slice(&3_u16.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&(inner.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&inner);

    let mut source = MemorySource::new(bytes.clone());
    let verified = verify_qvct_source(&mut source, 8 * 1024 * 1024, || false).unwrap();
    let info = verified.info();
    assert!(info.stage9_eligible);
    assert!(info.ordered_joins_evaluated);
    assert_eq!(info.ordered_join_count, 30);
    assert_eq!(info.disclosure, "complete-inner-capsule-public");
    assert!(!info.disclosure_floor_evaluated);
    assert!(!info.recovery_count_eligible);
    assert!(!info.plaintext_release_enabled);
    assert!(source.observations.borrow().maximum_read <= BYTE_SOURCE_READ_MAXIMUM_BYTES);

    let mut mutated = MemorySource::new(bytes);
    mutated.flip_on_offset_read = Some((0, 3));
    let error = verify_qvct_source(&mut mutated, 8 * 1024 * 1024, || false)
        .err()
        .expect("source mutation must not return the opaque admission result");
    assert_eq!(error.code(), CarrierErrorCode::StagingFailed);
    assert!(mutated.observations.borrow().maximum_read <= BYTE_SOURCE_READ_MAXIMUM_BYTES);
}

#[test]
fn source_native_qvcs_structural_reader_accepts_wire_maximum_without_body_reads() {
    let mut source = WireMaximumQvcsSource::new();
    let structure = read_qvcs_structure_source(&mut source, || false).unwrap();
    assert_eq!(structure.record_count, WireMaximumQvcsSource::RECORD_COUNT);
    assert_eq!(structure.padded_plaintext_length, 12_884_901_888);
    assert_eq!(
        source.reads,
        u64::from(WireMaximumQvcsSource::RECORD_COUNT) + 1
    );
    assert_eq!(source.maximum_read, 1_668);
}

#[test]
fn source_native_qvcs_opens_in_two_passes_and_cleans_encrypted_handoff() {
    let corpus = qvcs_corpus();
    let bytes = fs::read(qvcs_root().join("positive.qvcs")).unwrap();
    let private_der =
        hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
    let candidate = candidate(&corpus, &private_der);
    let store = Rc::new(RefCell::new(StoreState::default()));
    let callback_count = Cell::new(0);
    let mut counters = QvcsOpenCounters::default();
    let mut source = MemorySource::new(bytes);
    run_source_open(
        &mut source,
        candidate,
        store.clone(),
        &mut counters,
        || false,
        &callback_count,
    )
    .unwrap();
    assert_eq!(counters.gcm_decrypt_calls, 2);
    assert_eq!(callback_count.get(), 1);
    assert!(source.observations.borrow().maximum_read <= BYTE_SOURCE_READ_MAXIMUM_BYTES);
    assert!(store.borrow().removed);
    assert!(store.borrow().bytes.is_empty());
}

#[test]
fn source_native_qvcs_consumes_the_shared_positive_and_tamper_corpus() {
    let corpus = qvcs_corpus();
    let private_der =
        hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
    let candidate = candidate(&corpus, &private_der);
    for vector in corpus["vectors"].as_array().unwrap() {
        let bytes = fs::read(qvcs_root().join(vector["file"].as_str().unwrap())).unwrap();
        assert_eq!(
            hex::encode(qvault_core::hash::sha3_512(&bytes)),
            vector["sha3_512"].as_str().unwrap()
        );
        let store = Rc::new(RefCell::new(StoreState::default()));
        let admitted_count = Cell::new(0);
        let mut counters = QvcsOpenCounters::default();
        let mut source = MemorySource::new(bytes);
        let result = run_source_open(
            &mut source,
            candidate,
            store.clone(),
            &mut counters,
            || false,
            &admitted_count,
        );
        let expected = &vector["expectedWork"];
        assert_eq!(
            counters.carrier_decapsulation_calls,
            expected["carrierDecapsulationCalls"].as_u64().unwrap()
        );
        // The source reader reauthenticates before stage 9, including a hidden
        // obsolete profile. The shared whole-buffer reader needs only one pass.
        let second_pass =
            u64::from(vector["outcome"] == "positive" || vector["firstFailingStage"] == 9);
        assert_eq!(
            counters.kmac256_calls,
            expected["kmac256Calls"].as_u64().unwrap() + second_pass
        );
        assert_eq!(
            counters.pairwise_decapsulation_calls,
            expected["pairwiseDecapsulationCalls"].as_u64().unwrap()
        );
        assert_eq!(
            counters.pairwise_encapsulation_calls,
            expected["pairwiseEncapsulationCalls"].as_u64().unwrap()
        );
        assert_eq!(
            counters.preflight_calls,
            expected["preflightCalls"].as_u64().unwrap()
        );
        assert_eq!(
            counters.seed_expand_calls,
            expected["seedExpandCalls"].as_u64().unwrap()
        );
        if vector["outcome"] == "positive" {
            result.expect("shared positive QVCS must reach the encrypted QVFR handoff");
            assert_eq!(counters.gcm_decrypt_calls, 2);
            assert_eq!(admitted_count.get(), 1);
            assert!(store.borrow().removed);
        } else {
            assert_eq!(
                result.unwrap_err().code().as_str(),
                vector["publicErrorClass"].as_str().unwrap()
            );
            assert_eq!(
                counters.gcm_decrypt_calls,
                expected["gcmDecryptCalls"].as_u64().unwrap_or(0) + second_pass
            );
            assert_eq!(admitted_count.get(), 0);
        }
        assert!(store.borrow().bytes.is_empty());
        assert!(source.observations.borrow().maximum_read <= BYTE_SOURCE_READ_MAXIMUM_BYTES);
    }
}

#[test]
fn source_native_qvcs_fixed_schedule_rejects_hidden_control_and_source_mutation() {
    let corpus = qvcs_corpus();
    let bytes = fs::read(qvcs_root().join("positive.qvcs")).unwrap();
    let private_der =
        hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
    let candidate = candidate(&corpus, &private_der);
    let hidden_control = authenticated_plaintext_tamper(&bytes, candidate, |plaintext| {
        plaintext[0] ^= 1;
    });
    let store = Rc::new(RefCell::new(StoreState::default()));
    let callback_count = Cell::new(0);
    let mut counters = QvcsOpenCounters::default();
    let mut source = MemorySource::new(hidden_control);
    let error = run_source_open(
        &mut source,
        candidate,
        store,
        &mut counters,
        || false,
        &callback_count,
    )
    .unwrap_err();
    assert_eq!(error.code(), CarrierErrorCode::LockedOrCorrupt);
    assert_eq!(counters.gcm_decrypt_calls, 2);
    assert_eq!(callback_count.get(), 0);

    for authenticated_control_tamper in [
        authenticated_plaintext_tamper(&bytes, candidate, |plaintext| {
            let inner_start = 184_usize;
            let descriptor_length = u32::from_be_bytes(
                plaintext[inner_start + 8..inner_start + 12]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let share_evaluation = inner_start + 32 + descriptor_length + 9;
            plaintext[share_evaluation] ^= 1;
        }),
        authenticated_plaintext_tamper(&bytes, candidate, |plaintext| {
            // A personal capsule with participant binding kind 1 is
            // structurally valid QVSP but must fail the ordered 14.4 join.
            plaintext[14] = 1;
        }),
    ] {
        let store = Rc::new(RefCell::new(StoreState::default()));
        let mut source = MemorySource::new(authenticated_control_tamper);
        let mut counters = QvcsOpenCounters::default();
        let error = run_source_open(
            &mut source,
            candidate,
            store.clone(),
            &mut counters,
            || false,
            &callback_count,
        )
        .unwrap_err();
        assert_eq!(error.code(), CarrierErrorCode::LockedOrCorrupt);
        assert_eq!(counters.gcm_decrypt_calls, 2);
        assert_eq!(callback_count.get(), 0);
        assert!(store.borrow().removed);
        assert!(store.borrow().bytes.is_empty());
    }

    let mut source = MemorySource::new(bytes);
    let tag_offset = source.bytes.len() as u64 - 16;
    source.flip_on_offset_read = Some((tag_offset, 2));
    let mut counters = QvcsOpenCounters::default();
    let error = run_source_open(
        &mut source,
        candidate,
        Rc::new(RefCell::new(StoreState::default())),
        &mut counters,
        || false,
        &callback_count,
    )
    .unwrap_err();
    assert_eq!(error.code(), CarrierErrorCode::LockedOrCorrupt);
    assert_eq!(counters.gcm_decrypt_calls, 2);
    assert_eq!(callback_count.get(), 0);
}

#[test]
fn source_native_qvcs_cancellation_and_advertised_limit_precede_release() {
    let corpus = qvcs_corpus();
    let bytes = fs::read(qvcs_root().join("positive.qvcs")).unwrap();
    let private_der =
        hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
    let candidate = candidate(&corpus, &private_der);
    let mut source = MemorySource::new(bytes);
    let header_reads = source.observations.clone();
    let callback_count = Cell::new(0);
    let mut counters = QvcsOpenCounters::default();
    let error = run_source_open(
        &mut source,
        candidate,
        Rc::new(RefCell::new(StoreState::default())),
        &mut counters,
        || header_reads.borrow().header_reads >= 3,
        &callback_count,
    )
    .unwrap_err();
    assert_eq!(error.code(), CarrierErrorCode::Cancelled);
    assert_eq!(counters.gcm_decrypt_calls, 1);
    assert_eq!(callback_count.get(), 0);

    struct OversizedSource(Rc<Cell<u64>>);
    impl ImmutableByteSource for OversizedSource {
        fn total_byte_length(&self) -> u64 {
            17 * 1024 * 1024 + 1
        }

        fn read_at(&mut self, _: u64, _: &mut [u8]) -> Result<usize, ByteSourceError> {
            self.0.set(self.0.get() + 1);
            Err(ByteSourceError)
        }
    }
    let reads = Rc::new(Cell::new(0));
    let mut oversized = OversizedSource(reads.clone());
    let authorization_calls = Cell::new(0);
    let mut counters = QvcsOpenCounters::default();
    let error = open_qvcs_source(
        &mut oversized,
        &[candidate],
        8 * 1024 * 1024,
        |_| {
            authorization_calls.set(authorization_calls.get() + 1);
            true
        },
        || Ok(MemoryStore(Rc::new(RefCell::new(StoreState::default())))),
        |_| Ok(()),
        &mut counters,
        || false,
    )
    .err()
    .expect("oversized source must fail before returning an opaque capsule");
    assert_eq!(error.code(), CarrierErrorCode::ResourceLimit);
    assert_eq!(reads.get(), 0);
    assert_eq!(authorization_calls.get(), 0);
    assert_eq!(counters, QvcsOpenCounters::default());
}

fn recipient_public_key(private_der: &[u8]) -> Vec<u8> {
    let seed: [u8; 64] = private_der[22..].try_into().unwrap();
    let (public, _) = ml_kem_1024::KG::keygen_from_seed(
        seed[..32].try_into().unwrap(),
        seed[32..].try_into().unwrap(),
    );
    public.into_bytes().to_vec()
}

#[test]
fn rust_writes_the_shared_qvsp_and_seals_carriers_the_reader_opens() {
    let corpus = qvcs_corpus();
    let private_der =
        hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
    let candidate = candidate(&corpus, &private_der);
    let public = recipient_public_key(&private_der);
    let inner = fs::read(qvcs_root().join("../qvic-joins/personal-three-leaf.qvic")).unwrap();
    assert_eq!(
        hex::encode(qvault_core::hash::sha3_512(&inner)),
        corpus["innerCapsuleSha3_512"].as_str().unwrap()
    );
    // The QVSP inside each JavaScript carrier is the one Rust writes for the same class.
    for (file, class) in [("positive.qvcs", None), ("nonminimal-class.qvcs", Some(2))] {
        let sealed = fs::read(qvcs_root().join(file)).unwrap();
        let mut javascript = Vec::new();
        authenticated_plaintext_tamper(&sealed, candidate, |plaintext| {
            javascript = plaintext.to_vec()
        });
        let written = write_qvsp(&inner, class, &candidate.claimed_public_key_digest).unwrap();
        assert!(written.as_slice() == javascript.as_slice(), "{file}");
    }
    // Each sealed carrier opens through the reader, at the smallest and at a raised class.
    for (class, expected) in [(None, 1_u16), (Some(3), 3), (Some(4), 4)] {
        let draws = Cell::new(0);
        let sealed = seal_qvcs(
            &inner,
            &public,
            class,
            |salt: &mut [u8]| {
                draws.set(draws.get() + 1);
                salt.fill(7);
                Ok(())
            },
            || false,
        )
        .unwrap();
        assert_eq!(draws.get(), 1);
        let structure = read_qvcs_structure(&sealed).unwrap();
        assert_eq!(structure.padded_size_class_id, expected);
        assert_eq!(structure.carrier_salt, &[7_u8; 32]);
        let store = Rc::new(RefCell::new(StoreState::default()));
        let admitted = Cell::new(0);
        let mut counters = QvcsOpenCounters::default();
        let mut source = MemorySource::new(sealed.to_vec());
        run_source_open(
            &mut source,
            candidate,
            store,
            &mut counters,
            || false,
            &admitted,
        )
        .unwrap();
        assert_eq!(admitted.get(), 1);
    }
    // Two seals of one capsule to one key differ: the encapsulation is fresh each time.
    let seal = || {
        seal_qvcs(
            &inner,
            &public,
            None,
            |salt: &mut [u8]| {
                salt.fill(7);
                Ok(())
            },
            || false,
        )
        .unwrap()
    };
    assert!(seal().as_slice() != seal().as_slice());
}

#[test]
fn sealing_refuses_bad_inputs_before_drawing_a_salt() {
    let corpus = qvcs_corpus();
    let private_der =
        hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
    let public = recipient_public_key(&private_der);
    let inner = fs::read(qvcs_root().join("../qvic-joins/personal-three-leaf.qvic")).unwrap();
    let refused = |inner: &[u8], public: &[u8], class: Option<u16>| {
        seal_qvcs(
            inner,
            public,
            class,
            |_: &mut [u8]| -> Result<(), CarrierError> { panic!("salt drawn") },
            || false,
        )
        .map(drop)
        .unwrap_err()
        .code()
    };
    assert_eq!(
        refused(&inner, &public[1..], None),
        CarrierErrorCode::FormatInvalid
    );
    // An encapsulation key with a coefficient at or above q fails the FIPS 203 modulus check.
    let mut unreduced = public.clone();
    unreduced[..2].copy_from_slice(&[0xff, 0xff]);
    assert_eq!(
        refused(&inner, &unreduced, None),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        refused(&inner, &public, Some(0)),
        CarrierErrorCode::FormatInvalid
    );
    assert_eq!(
        refused(&inner, &public, Some(6)),
        CarrierErrorCode::ResourceLimit
    );
    assert_eq!(
        refused(&vec![0_u8; 70_000], &public, Some(1)),
        CarrierErrorCode::FormatInvalid
    );
    let mut altered = inner.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert_ne!(
        refused(&altered, &public, None),
        CarrierErrorCode::ProviderFailure
    );
    let cancelled = seal_qvcs(&inner, &public, None, |_: &mut [u8]| Ok(()), || true);
    assert_eq!(
        cancelled.map(drop).unwrap_err().code(),
        CarrierErrorCode::Cancelled
    );
    let failed = seal_qvcs(
        &inner,
        &public,
        None,
        |_: &mut [u8]| Err(CarrierError::new(CarrierErrorCode::ProviderFailure)),
        || false,
    );
    assert_eq!(
        failed.map(drop).unwrap_err().code(),
        CarrierErrorCode::ProviderFailure
    );
}

#[test]
fn reserved_sealed_suite_precedes_authorization_and_candidate_work() {
    use qvault_core::suite_registry::{SEALED_1, SEALED_2};
    for row in [SEALED_1, SEALED_2] {
        let mut bytes = vec![0; row.header_bytes.unwrap()];
        bytes[..4].copy_from_slice(b"QVCS");
        bytes[4..6].copy_from_slice(&3_u16.to_be_bytes());
        bytes[8..10].copy_from_slice(&2_u16.to_be_bytes());
        let mut counts = QvcsOpenCounters::default();
        let err = open_qvcs_source(
            &mut MemorySource::new(bytes),
            &[],
            0,
            |_| panic!("authorization called"),
            || -> Result<MemoryStore, _> { panic!("store created") },
            |_| panic!("randomness used"),
            &mut counts,
            || false,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), CarrierErrorCode::UnsupportedSuite);
        assert_eq!(err.detail(), Some("provider-unavailable"));
        assert_eq!(counts, QvcsOpenCounters::default());
    }
}
