use std::cell::{Cell, RefCell};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use qvault_core::hash::sha3_512;
use qvault_core::v3::archive_objects::TypedReference;
use qvault_core::v3::m2::{
    recover_qvcs_sources_to_transactional_publication,
    recover_qvct_sources_to_transactional_publication, ByteSourceError,
    ExploratoryImmutableByteSource, ExploratoryQvrpStagedPublication,
    ExploratoryTransactionalStore, M2Error, M2ErrorCode, QvcsCandidate,
    QvrpEntryPublicationContext, QvrpPublicationAuthorization, RecoveryIntent,
    RecoveryPublicationCounters, RecoveryPublicationResult, SpoolOperationError, SpoolPurpose,
    Stage11Limits,
};
use serde_json::Value;

#[derive(Default)]
struct StoreState {
    bytes: Vec<u8>,
    quarantined: bool,
    removed: bool,
}

struct MemoryStore(Rc<RefCell<StoreState>>);

struct MemoryByteSource(Vec<u8>);

type ReadLog = Rc<RefCell<Vec<(u64, usize)>>>;

struct TrackedByteSource {
    bytes: Vec<u8>,
    reads: ReadLog,
}

impl TrackedByteSource {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            reads: Rc::new(RefCell::new(Vec::new())),
        }
    }

    fn read_log(&self) -> ReadLog {
        self.reads.clone()
    }
}

impl ExploratoryImmutableByteSource for MemoryByteSource {
    fn total_byte_length(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        let offset = usize::try_from(offset).map_err(|_| ByteSourceError)?;
        let end = offset.checked_add(output.len()).ok_or(ByteSourceError)?;
        output.copy_from_slice(self.0.get(offset..end).ok_or(ByteSourceError)?);
        Ok(output.len())
    }
}

impl ExploratoryImmutableByteSource for TrackedByteSource {
    fn total_byte_length(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        self.reads.borrow_mut().push((offset, output.len()));
        let offset = usize::try_from(offset).map_err(|_| ByteSourceError)?;
        let end = offset.checked_add(output.len()).ok_or(ByteSourceError)?;
        output.copy_from_slice(self.bytes.get(offset..end).ok_or(ByteSourceError)?);
        Ok(output.len())
    }
}

impl ExploratoryTransactionalStore for MemoryStore {
    fn append(&mut self, bytes: &[u8]) -> Result<bool, SpoolOperationError> {
        if self.0.borrow().removed || self.0.borrow().quarantined {
            return Err(SpoolOperationError);
        }
        self.0.borrow_mut().bytes.extend_from_slice(bytes);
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

#[derive(Default)]
struct EntryTransaction {
    bytes: Vec<u8>,
    expected_length: u64,
    logical_name: String,
}

#[derive(Default)]
struct Transaction {
    entries: Vec<(String, Vec<u8>)>,
}

struct Publication {
    abort_entry_calls: u64,
    cancel_on_write: Option<Rc<Cell<bool>>>,
    commit_calls: u64,
    fail_write: bool,
    rollback_calls: u64,
    store: Rc<RefCell<StoreState>>,
    visible: Vec<(String, Vec<u8>)>,
}

impl Publication {
    fn new(store: Rc<RefCell<StoreState>>) -> Self {
        Self {
            abort_entry_calls: 0,
            cancel_on_write: None,
            commit_calls: 0,
            fail_write: false,
            rollback_calls: 0,
            store,
            visible: Vec::new(),
        }
    }
}

impl ExploratoryQvrpStagedPublication for Publication {
    type EntryTransaction = EntryTransaction;
    type Transaction = Transaction;

    fn begin(
        &mut self,
        _authorization: QvrpPublicationAuthorization,
    ) -> Result<Self::Transaction, SpoolOperationError> {
        Ok(Transaction::default())
    }

    fn begin_entry(
        &mut self,
        transaction: &mut Self::Transaction,
        context: QvrpEntryPublicationContext<'_>,
    ) -> Result<Self::EntryTransaction, SpoolOperationError> {
        if context.index as usize != transaction.entries.len() {
            return Err(SpoolOperationError);
        }
        Ok(EntryTransaction {
            bytes: Vec::new(),
            expected_length: context.expected_byte_length,
            logical_name: context.logical_name.to_owned(),
        })
    }

    fn rollback_entry(
        &mut self,
        _transaction: &mut Self::Transaction,
        entry: &mut Self::EntryTransaction,
    ) -> Result<bool, SpoolOperationError> {
        self.abort_entry_calls += 1;
        entry.bytes.fill(0);
        entry.bytes.clear();
        entry.logical_name.clear();
        Ok(true)
    }

    fn commit(&mut self, transaction: &mut Self::Transaction) -> Result<bool, SpoolOperationError> {
        self.commit_calls += 1;
        if !self.store.borrow().removed && !self.store.borrow().quarantined {
            return Ok(false);
        }
        self.visible = std::mem::take(&mut transaction.entries);
        Ok(true)
    }

    fn finish(
        &mut self,
        transaction: &mut Self::Transaction,
        authorization: QvrpPublicationAuthorization,
    ) -> Result<bool, SpoolOperationError> {
        Ok(
            transaction.entries.len() as u32 == authorization.entry_count
                && transaction
                    .entries
                    .iter()
                    .map(|(_, bytes)| bytes.len() as u64)
                    .sum::<u64>()
                    == authorization.aggregate_entry_bytes,
        )
    }

    fn finish_entry(
        &mut self,
        transaction: &mut Self::Transaction,
        entry: &mut Self::EntryTransaction,
        context: QvrpEntryPublicationContext<'_>,
    ) -> Result<bool, SpoolOperationError> {
        if entry.bytes.len() as u64 != entry.expected_length
            || entry.logical_name != context.logical_name
        {
            return Ok(false);
        }
        transaction.entries.push((
            std::mem::take(&mut entry.logical_name),
            std::mem::take(&mut entry.bytes),
        ));
        Ok(true)
    }

    fn rollback(
        &mut self,
        transaction: &mut Self::Transaction,
    ) -> Result<bool, SpoolOperationError> {
        self.rollback_calls += 1;
        for (_, bytes) in &mut transaction.entries {
            bytes.fill(0);
        }
        transaction.entries.clear();
        Ok(true)
    }

    fn write_entry(
        &mut self,
        _transaction: &mut Self::Transaction,
        entry: &mut Self::EntryTransaction,
        bytes: &[u8],
        offset: u64,
        _context: QvrpEntryPublicationContext<'_>,
    ) -> Result<bool, SpoolOperationError> {
        if self.fail_write || entry.bytes.len() as u64 != offset {
            return Ok(false);
        }
        entry.bytes.extend_from_slice(bytes);
        if let Some(cancelled) = &self.cancel_on_write {
            cancelled.set(true);
        }
        Ok(true)
    }
}

fn sealed_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/sealed-recovery")
}

fn sealed_corpus() -> Value {
    serde_json::from_slice(&fs::read(sealed_root().join("index.json")).unwrap()).unwrap()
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

fn sealed_inputs(corpus: &Value) -> Vec<Vec<u8>> {
    corpus["vectors"][0]["capsules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|capsule| fs::read(sealed_root().join(capsule["file"].as_str().unwrap())).unwrap())
        .collect()
}

fn typed_reference(reference: &Value) -> TypedReference {
    TypedReference {
        digest_algorithm: reference["digestAlgorithm"].as_str().unwrap().to_owned(),
        digest_value: reference["digestValue"].as_str().unwrap().to_owned(),
        object_type: reference["objectType"].as_str().unwrap().to_owned(),
    }
}

fn recovery_intent_from_reference(reference: &Value) -> RecoveryIntent {
    RecoveryIntent::from_deployment_local_cohort_reference(&typed_reference(reference)).unwrap()
}

fn recovery_intent(corpus: &Value) -> RecoveryIntent {
    recovery_intent_from_reference(&corpus["expectedCohortRef"])
}

fn state_limits() -> Stage11Limits {
    Stage11Limits {
        maximum_rs_work_units: 64 * 1024 * 1024,
    }
}

fn provider_work(counters: &RecoveryPublicationCounters) -> u64 {
    let outer = counters.qvcs_open;
    let preflight = counters.provider_preflight;
    preflight.random_bytes
        + preflight.ml_kem_seed_expand
        + preflight.ml_kem_encapsulate
        + preflight.ml_kem_decapsulate
        + preflight.kmac256_l256
        + preflight.kmac256_l64
        + preflight.aes_256_kw_unwrap_32
        + preflight.aes_256_gcm_encrypt
        + preflight.aes_256_gcm_decrypt
        + outer.carrier_decapsulation_calls
        + outer.gcm_decrypt_calls
        + outer.kmac256_calls
        + outer.pairwise_decapsulation_calls
        + outer.pairwise_encapsulation_calls
        + outer.preflight_calls
        + outer.seed_expand_calls
        + outer.sha3_256_calls
        + counters.stage11.provider_work_count
}

fn assert_only_qvcs_structure_reads(logs: &[ReadLog]) {
    for log in logs {
        let reads = log.borrow();
        assert!(!reads.is_empty());
        assert!(reads.iter().all(|(_, length)| matches!(*length, 1_668 | 8)));
    }
}

#[test]
fn source_native_sealed_vector_reaches_the_same_transactional_stage12_boundary() {
    let corpus = sealed_corpus();
    let private_der =
        hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
    let candidate = candidate(&corpus, &private_der);
    let mut source_values: Vec<_> = sealed_inputs(&corpus)
        .into_iter()
        .map(MemoryByteSource)
        .collect();
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = source_values
        .iter_mut()
        .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    let final_store = Rc::new(RefCell::new(StoreState::default()));
    let qvpl_store = final_store.clone();
    let qvfr_stores = Rc::new(RefCell::new(Vec::<Rc<RefCell<StoreState>>>::new()));
    let mut publication = Publication::new(final_store.clone());
    let mut counters = RecoveryPublicationCounters::default();
    let carrier_authorizations = Cell::new(0_usize);
    let result = recover_qvcs_sources_to_transactional_publication(
        &mut sources,
        &[candidate],
        8 * 1024 * 1024,
        &recovery_intent(&corpus),
        state_limits(),
        |_| {
            carrier_authorizations.set(carrier_authorizations.get() + 1);
            true
        },
        || true,
        |_| true,
        |purpose, _| match purpose {
            SpoolPurpose::AuthenticatedQvfrFromQvcsPass2 => {
                let state = Rc::new(RefCell::new(StoreState::default()));
                qvfr_stores.borrow_mut().push(state.clone());
                Ok(MemoryStore(state))
            }
            SpoolPurpose::AuthenticatedQvfrFromQvctSource => {
                panic!("sealed recovery requested a transparent-carrier spool")
            }
            SpoolPurpose::ValidatedQvrpBeforeStage12Release => {
                panic!("bounded recovery must not create a QVRP spool")
            }
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication => {
                Ok(MemoryStore(qvpl_store.clone()))
            }
        },
        |_, index, bytes| {
            bytes.fill(0x40_u8.wrapping_add(index as u8));
            Ok(())
        },
        &mut publication,
        |authorization| authorization.entry_count == 1,
        &mut counters,
        || false,
    )
    .expect("source-native sealed vector must reach disabled Stage 12");
    assert!(result.publication.committed);
    assert!(result.publication.cleanup_completed_before_commit);
    assert_eq!(carrier_authorizations.get(), 3);
    assert_eq!(publication.commit_calls, 1);
    assert_eq!(publication.rollback_calls, 0);
    assert_eq!(publication.visible.len(), 1);
    assert_eq!(
        publication.visible[0].1,
        hex::decode(corpus["expectedEntryHex"].as_str().unwrap()).unwrap()
    );
    assert_eq!(qvfr_stores.borrow().len(), 3);
    assert!(qvfr_stores
        .borrow()
        .iter()
        .all(|store| store.borrow().removed && store.borrow().bytes.is_empty()));
    assert!(final_store.borrow().removed);
    assert!(final_store.borrow().bytes.is_empty());
    assert!(qvpl_store.borrow().removed);
    assert!(qvpl_store.borrow().bytes.is_empty());
    assert_eq!(provider_work(&counters), 60);
    assert_eq!(counters.stage11.plaintext_callback_count, 0);
    assert_eq!(counters.source_qvfr_spool.encrypt_calls, 3);
    assert_eq!(counters.source_qvfr_spool.decrypt_calls, 3);
    assert_eq!(counters.reconstructed_qvpl_spool.encrypt_calls, 1);
    assert_eq!(counters.reconstructed_qvpl_spool.decrypt_calls, 2);
    assert_eq!(counters.stage12_spool.encrypt_calls, 0);
    // Authenticated records stay in bounded memory; no QVRP spool is allocated.
    assert_eq!(counters.stage12_spool.decrypt_calls, 0);
}

#[test]
fn source_batch_finishes_all_structure_checks_before_authorization_or_provider_work() {
    let corpus = sealed_corpus();
    let mut bytes = sealed_inputs(&corpus);
    bytes.last_mut().unwrap().pop();
    let mut source_values: Vec<_> = bytes.into_iter().map(TrackedByteSource::new).collect();
    let logs: Vec<_> = source_values
        .iter()
        .map(TrackedByteSource::read_log)
        .collect();
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = source_values
        .iter_mut()
        .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    let authorization_calls = Cell::new(0_u64);
    let random_calls = Cell::new(0_u64);
    let store_calls = Cell::new(0_u64);
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut publication = Publication::new(store.clone());
    let mut counters = RecoveryPublicationCounters::default();
    let error = recover_qvcs_sources_to_transactional_publication(
        &mut sources,
        &[],
        8 * 1024 * 1024,
        &recovery_intent(&corpus),
        state_limits(),
        |_| {
            authorization_calls.set(authorization_calls.get() + 1);
            true
        },
        || panic!("structural failure reached recovery authorization"),
        |_| panic!("structural failure reached plaintext authorization"),
        |_, _| {
            store_calls.set(store_calls.get() + 1);
            Ok(MemoryStore(store.clone()))
        },
        |_, _, bytes| {
            random_calls.set(random_calls.get() + 1);
            bytes.fill(0x55);
            Ok(())
        },
        &mut publication,
        |_| panic!("structural failure reached publication authorization"),
        &mut counters,
        || false,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::LockedOrCorrupt);
    assert_eq!(authorization_calls.get(), 0);
    assert_eq!(random_calls.get(), 0);
    assert_eq!(store_calls.get(), 0);
    assert_eq!(provider_work(&counters), 0);
    assert_only_qvcs_structure_reads(&logs);
}

#[test]
fn source_batch_authorizes_every_structure_before_the_single_public_preflight() {
    let corpus = sealed_corpus();
    let mut source_values: Vec<_> = sealed_inputs(&corpus)
        .into_iter()
        .map(TrackedByteSource::new)
        .collect();
    let logs: Vec<_> = source_values
        .iter()
        .map(TrackedByteSource::read_log)
        .collect();
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = source_values
        .iter_mut()
        .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    let authorization_calls = Cell::new(0_u64);
    let random_calls = Cell::new(0_u64);
    let store_calls = Cell::new(0_u64);
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut publication = Publication::new(store.clone());
    let mut counters = RecoveryPublicationCounters::default();
    let error = recover_qvcs_sources_to_transactional_publication(
        &mut sources,
        &[],
        8 * 1024 * 1024,
        &recovery_intent(&corpus),
        state_limits(),
        |index| {
            authorization_calls.set(authorization_calls.get() + 1);
            index != 1
        },
        || panic!("carrier denial reached recovery authorization"),
        |_| panic!("carrier denial reached plaintext authorization"),
        |_, _| {
            store_calls.set(store_calls.get() + 1);
            Ok(MemoryStore(store.clone()))
        },
        |_, _, bytes| {
            random_calls.set(random_calls.get() + 1);
            bytes.fill(0x55);
            Ok(())
        },
        &mut publication,
        |_| panic!("carrier denial reached publication authorization"),
        &mut counters,
        || false,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::PolicyIneligible);
    assert_eq!(authorization_calls.get(), 2);
    assert_eq!(random_calls.get(), 0);
    assert_eq!(store_calls.get(), 0);
    assert_eq!(provider_work(&counters), 0);
    assert_only_qvcs_structure_reads(&logs);
}

#[test]
fn source_batch_runs_one_public_preflight_before_candidate_rejection_and_no_body_work() {
    let corpus = sealed_corpus();
    let invalid_der = [0_u8; 85];
    let invalid_candidate = candidate(&corpus, &invalid_der);
    let mut source_values: Vec<_> = sealed_inputs(&corpus)
        .into_iter()
        .map(TrackedByteSource::new)
        .collect();
    let logs: Vec<_> = source_values
        .iter()
        .map(TrackedByteSource::read_log)
        .collect();
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = source_values
        .iter_mut()
        .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    let authorization_calls = Cell::new(0_u64);
    let random_calls = Cell::new(0_u64);
    let store_calls = Cell::new(0_u64);
    let store = Rc::new(RefCell::new(StoreState::default()));
    let mut publication = Publication::new(store.clone());
    let mut counters = RecoveryPublicationCounters::default();
    let error = recover_qvcs_sources_to_transactional_publication(
        &mut sources,
        &[invalid_candidate],
        8 * 1024 * 1024,
        &recovery_intent(&corpus),
        state_limits(),
        |_| {
            authorization_calls.set(authorization_calls.get() + 1);
            true
        },
        || panic!("candidate rejection reached recovery authorization"),
        |_| panic!("candidate rejection reached plaintext authorization"),
        |_, _| {
            store_calls.set(store_calls.get() + 1);
            Ok(MemoryStore(store.clone()))
        },
        |_, _, bytes| {
            random_calls.set(random_calls.get() + 1);
            bytes.fill(0x55);
            Ok(())
        },
        &mut publication,
        |_| panic!("candidate rejection reached publication authorization"),
        &mut counters,
        || false,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::PolicyIneligible);
    assert_eq!(authorization_calls.get(), source_values.len() as u64);
    assert_eq!(random_calls.get(), 1);
    assert_eq!(store_calls.get(), 0);
    assert_eq!(provider_work(&counters), 21);
    assert_eq!(counters.qvcs_open.preflight_calls, 1);
    assert_only_qvcs_structure_reads(&logs);
}

fn transparent_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/recovery-pipeline")
}

fn qvct(inner: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16 + inner.len());
    bytes.extend_from_slice(b"QVCT");
    bytes.extend_from_slice(&3_u16.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&(inner.len() as u64).to_be_bytes());
    bytes.extend_from_slice(inner);
    bytes
}

#[test]
fn transparent_source_recovery_consumes_the_shared_stage11_corpus() {
    let corpus: Value =
        serde_json::from_slice(&fs::read(transparent_root().join("index.json")).unwrap()).unwrap();
    let expected_entry = hex::decode(corpus["expectedEntryHex"].as_str().unwrap()).unwrap();
    for vector in corpus["vectors"].as_array().unwrap() {
        let mut source_values: Vec<_> = vector["capsules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|capsule| {
                let inner =
                    fs::read(transparent_root().join(capsule["file"].as_str().unwrap())).unwrap();
                assert_eq!(
                    hex::encode(sha3_512(&inner)),
                    capsule["sha3_512"].as_str().unwrap()
                );
                MemoryByteSource(qvct(&inner))
            })
            .collect();
        let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = source_values
            .iter_mut()
            .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
            .collect();
        let final_store = Rc::new(RefCell::new(StoreState::default()));
        let qvpl_store = final_store.clone();
        let qvfr_stores = Rc::new(RefCell::new(Vec::<Rc<RefCell<StoreState>>>::new()));
        let mut publication = Publication::new(final_store.clone());
        let mut counters = RecoveryPublicationCounters::default();
        let result = recover_qvct_sources_to_transactional_publication(
            &mut sources,
            8 * 1024 * 1024,
            &recovery_intent_from_reference(&vector["expectedCohortRef"]),
            state_limits(),
            || true,
            |_| true,
            |purpose, _| match purpose {
                SpoolPurpose::AuthenticatedQvfrFromQvctSource => {
                    let state = Rc::new(RefCell::new(StoreState::default()));
                    qvfr_stores.borrow_mut().push(state.clone());
                    Ok(MemoryStore(state))
                }
                SpoolPurpose::AuthenticatedQvfrFromQvcsPass2 => {
                    panic!("transparent recovery requested a sealed-carrier spool")
                }
                SpoolPurpose::ValidatedQvrpBeforeStage12Release => {
                    panic!("bounded recovery must not create a QVRP spool")
                }
                SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication => {
                    Ok(MemoryStore(qvpl_store.clone()))
                }
            },
            |purpose, index, bytes| {
                bytes.fill((purpose.as_str().len() as u8).wrapping_add(index as u8));
                Ok(())
            },
            &mut publication,
            |_| true,
            &mut counters,
            || false,
        );
        assert_eq!(
            counters.stage11.rs_charged_work_units,
            // Rust reports the conservative RS charge B*4096*k*n + 2*k^3.
            // The shared JS work tally omits that matrix allowance and adds
            // Shamir work later; before Shamir these are distinct quantities.
            vector["expectedWorkCount"].as_u64().unwrap()
                + if vector["firstFailingSuborder"] == 4 {
                    16
                } else {
                    0
                }
        );
        assert_eq!(
            counters.stage11.provider_work_count,
            vector["expectedProviderWorkCount"].as_u64().unwrap()
        );
        assert_eq!(counters.stage11.plaintext_callback_count, 0);
        if vector["outcome"] == "positive" {
            let info = result.expect("shared positive QVCT vector");
            assert!(info.publication.committed);
            assert!(info.publication.cleanup_completed_before_commit);
            assert_eq!(publication.visible.len(), 1);
            assert_eq!(publication.visible[0].1, expected_entry);
            publication.visible[0].1.fill(0);
            publication.visible.clear();
        } else {
            assert_eq!(
                result.unwrap_err().code().as_str(),
                vector["publicErrorClass"].as_str().unwrap()
            );
            assert!(publication.visible.is_empty());
        }
        assert!(qvfr_stores
            .borrow()
            .iter()
            .all(|state| state.borrow().removed && state.borrow().bytes.is_empty()));
        assert!(qvpl_store.borrow().removed || qvpl_store.borrow().bytes.is_empty());
        assert!(qvpl_store.borrow().bytes.is_empty());
        assert!(final_store.borrow().removed || final_store.borrow().bytes.is_empty());
        assert!(final_store.borrow().bytes.is_empty());
    }
}

#[test]
fn transparent_source_recovery_rejects_an_unanchored_intent_before_disclosure_or_secret_work() {
    let corpus: Value =
        serde_json::from_slice(&fs::read(transparent_root().join("index.json")).unwrap()).unwrap();
    let vector = corpus["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["id"] == "positive-all-extras")
        .unwrap();
    let first_capsule = &vector["capsules"].as_array().unwrap()[0];
    let inner = fs::read(transparent_root().join(first_capsule["file"].as_str().unwrap())).unwrap();
    let mut source = MemoryByteSource(qvct(&inner));
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = vec![&mut source];
    let wrong_reference = TypedReference {
        digest_algorithm: "QV-DIGEST-SHA3-512-v1".to_owned(),
        digest_value: "00".repeat(64),
        object_type: "custody-cohort".to_owned(),
    };
    let intent = RecoveryIntent::from_deployment_local_cohort_reference(&wrong_reference).unwrap();
    let qvfr_store = Rc::new(RefCell::new(StoreState::default()));
    let publication_store = Rc::new(RefCell::new(StoreState::default()));
    let mut publication = Publication::new(publication_store);
    let mut counters = RecoveryPublicationCounters::default();
    let error = recover_qvct_sources_to_transactional_publication(
        &mut sources,
        8 * 1024 * 1024,
        &intent,
        state_limits(),
        || panic!("unanchored recovery reached secret work"),
        |_| panic!("unanchored recovery reached plaintext authorization"),
        |purpose, _| match purpose {
            SpoolPurpose::AuthenticatedQvfrFromQvctSource => Ok(MemoryStore(qvfr_store.clone())),
            _ => panic!("unanchored recovery created a post-Stage10 spool"),
        },
        |_, _, bytes| {
            bytes.fill(0x5a);
            Ok(())
        },
        &mut publication,
        |_| panic!("unanchored recovery reached publication authorization"),
        &mut counters,
        || false,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::Unanchored);
    assert_eq!(counters.stage10.anchor_evaluation_count, 1);
    assert_eq!(counters.stage10.anchored_capsule_count, 0);
    assert_eq!(counters.stage10.disclosure_evaluation_count, 0);
    assert_eq!(counters.stage10.eligible_capsule_count, 0);
    assert!(qvfr_store.borrow().removed);
    assert!(qvfr_store.borrow().bytes.is_empty());
    assert!(publication.visible.is_empty());
}

#[test]
fn transparent_stage12_write_failure_rolls_back_and_releases_nothing() {
    let corpus: Value =
        serde_json::from_slice(&fs::read(transparent_root().join("index.json")).unwrap()).unwrap();
    let vector = corpus["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["id"] == "positive-all-extras")
        .unwrap();
    let mut source_values: Vec<_> = vector["capsules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|capsule| {
            MemoryByteSource(qvct(
                &fs::read(transparent_root().join(capsule["file"].as_str().unwrap())).unwrap(),
            ))
        })
        .collect();
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = source_values
        .iter_mut()
        .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    let final_store = Rc::new(RefCell::new(StoreState::default()));
    let qvpl_store = final_store.clone();
    let qvfr_stores = Rc::new(RefCell::new(Vec::<Rc<RefCell<StoreState>>>::new()));
    let mut publication = Publication::new(final_store.clone());
    publication.fail_write = true;
    let mut counters = RecoveryPublicationCounters::default();
    let error = recover_qvct_sources_to_transactional_publication(
        &mut sources,
        8 * 1024 * 1024,
        &recovery_intent_from_reference(&vector["expectedCohortRef"]),
        state_limits(),
        || true,
        |_| true,
        |purpose, _| match purpose {
            SpoolPurpose::AuthenticatedQvfrFromQvctSource => {
                let state = Rc::new(RefCell::new(StoreState::default()));
                qvfr_stores.borrow_mut().push(state.clone());
                Ok(MemoryStore(state))
            }
            SpoolPurpose::AuthenticatedQvfrFromQvcsPass2 => {
                panic!("transparent recovery requested a sealed-carrier spool")
            }
            SpoolPurpose::ValidatedQvrpBeforeStage12Release => {
                panic!("bounded recovery must not create a QVRP spool")
            }
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication => {
                Ok(MemoryStore(qvpl_store.clone()))
            }
        },
        |_, _, bytes| {
            bytes.fill(0xa5);
            Ok(())
        },
        &mut publication,
        |_| true,
        &mut counters,
        || false,
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::StagingFailed);
    assert_eq!(publication.commit_calls, 0);
    assert_eq!(publication.abort_entry_calls, 1);
    assert_eq!(publication.rollback_calls, 1);
    assert!(publication.visible.is_empty());
    assert!(final_store.borrow().removed);
    assert!(final_store.borrow().bytes.is_empty());
    assert!(qvpl_store.borrow().removed);
    assert!(qvpl_store.borrow().bytes.is_empty());
    assert!(qvfr_stores
        .borrow()
        .iter()
        .all(|state| state.borrow().removed && state.borrow().bytes.is_empty()));
}

#[test]
fn cancellation_after_private_stage12_write_rolls_back_before_commit() {
    let corpus = sealed_corpus();
    let private_der =
        hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
    let candidate = candidate(&corpus, &private_der);
    let mut source_values: Vec<_> = sealed_inputs(&corpus)
        .into_iter()
        .map(MemoryByteSource)
        .collect();
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = source_values
        .iter_mut()
        .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    let store = Rc::new(RefCell::new(StoreState::default()));
    let qvpl_store = store.clone();
    let qvfr_stores = Rc::new(RefCell::new(Vec::<Rc<RefCell<StoreState>>>::new()));
    let cancelled = Rc::new(Cell::new(false));
    let mut publication = Publication::new(store.clone());
    publication.cancel_on_write = Some(cancelled.clone());
    let mut counters = RecoveryPublicationCounters::default();
    let error = recover_qvcs_sources_to_transactional_publication(
        &mut sources,
        &[candidate],
        8 * 1024 * 1024,
        &recovery_intent(&corpus),
        state_limits(),
        |_| true,
        || true,
        |_| true,
        |purpose, _| match purpose {
            SpoolPurpose::AuthenticatedQvfrFromQvcsPass2 => {
                let state = Rc::new(RefCell::new(StoreState::default()));
                qvfr_stores.borrow_mut().push(state.clone());
                Ok(MemoryStore(state))
            }
            SpoolPurpose::AuthenticatedQvfrFromQvctSource => {
                panic!("sealed recovery requested a transparent-carrier spool")
            }
            SpoolPurpose::ValidatedQvrpBeforeStage12Release => {
                panic!("bounded recovery must not create a QVRP spool")
            }
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication => {
                Ok(MemoryStore(qvpl_store.clone()))
            }
        },
        |_, _, bytes| {
            bytes.fill(0x33);
            Ok(())
        },
        &mut publication,
        |_| true,
        &mut counters,
        || cancelled.get(),
    )
    .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::Cancelled);
    assert_eq!(publication.commit_calls, 0);
    assert_eq!(publication.abort_entry_calls, 1);
    assert_eq!(publication.rollback_calls, 1);
    assert!(publication.visible.is_empty());
    assert!(store.borrow().removed);
    assert!(store.borrow().bytes.is_empty());
    assert!(qvpl_store.borrow().removed);
    assert!(qvpl_store.borrow().bytes.is_empty());
    assert!(qvfr_stores
        .borrow()
        .iter()
        .all(|state| state.borrow().removed && state.borrow().bytes.is_empty()));
}

fn intent_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/recovery-intent")
}

fn admission_probe(
    capsule_bytes: Vec<Vec<u8>>,
    intent: &RecoveryIntent,
    sealed: bool,
    expect_admitted: bool,
) -> (
    Result<RecoveryPublicationResult, M2Error>,
    RecoveryPublicationCounters,
) {
    let mut values: Vec<_> = capsule_bytes
        .into_iter()
        .map(|bytes| MemoryByteSource(if sealed { bytes } else { qvct(&bytes) }))
        .collect();
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = values
        .iter_mut()
        .map(|value| value as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    let final_store = Rc::new(RefCell::new(StoreState::default()));
    let mut stores = Vec::new();
    let mut publication = Publication::new(final_store.clone());
    let mut counters = RecoveryPublicationCounters::default();
    let mut create_store = |purpose: SpoolPurpose, _: usize| {
        if !expect_admitted {
            assert!(matches!(
                purpose,
                SpoolPurpose::AuthenticatedQvfrFromQvctSource
                    | SpoolPurpose::AuthenticatedQvfrFromQvcsPass2
            ));
        }
        assert_ne!(purpose, SpoolPurpose::ValidatedQvrpBeforeStage12Release);
        let state = if purpose == SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication {
            final_store.clone()
        } else {
            Rc::new(RefCell::new(StoreState::default()))
        };
        stores.push(state.clone());
        Ok(MemoryStore(state))
    };
    let mut random_bytes = |_: SpoolPurpose, _: usize, bytes: &mut [u8]| {
        bytes.fill(0x5a);
        Ok(())
    };
    let secret_authorization = || {
        assert!(expect_admitted);
        true
    };
    let release_authorization = |_: &qvault_core::v3::qenc::PayloadHeader| {
        assert!(expect_admitted);
        true
    };
    let publication_authorization = |_| {
        assert!(expect_admitted);
        true
    };
    let result = if sealed {
        let corpus = sealed_corpus();
        let private_der =
            hex::decode(corpus["candidate"]["privateKeyDerHex"].as_str().unwrap()).unwrap();
        recover_qvcs_sources_to_transactional_publication(
            &mut sources,
            &[candidate(&corpus, &private_der)],
            8 * 1024 * 1024,
            intent,
            state_limits(),
            |_| true,
            secret_authorization,
            release_authorization,
            &mut create_store,
            &mut random_bytes,
            &mut publication,
            publication_authorization,
            &mut counters,
            || false,
        )
    } else {
        recover_qvct_sources_to_transactional_publication(
            &mut sources,
            8 * 1024 * 1024,
            intent,
            state_limits(),
            secret_authorization,
            release_authorization,
            &mut create_store,
            &mut random_bytes,
            &mut publication,
            publication_authorization,
            &mut counters,
            || false,
        )
    };
    assert!(stores
        .iter()
        .all(|store| store.borrow().removed && store.borrow().bytes.is_empty()));
    assert_eq!(counters.stage11.plaintext_callback_count, 0);
    if expect_admitted {
        let local = result.as_ref().unwrap();
        assert!(local.publication.committed);
        assert!(local.publication.cleanup_completed_before_commit);
        assert_eq!(publication.commit_calls, 1);
        assert_eq!(publication.visible.len(), 1);
        assert_eq!(publication.visible[0].0, "restored/output.txt");
        assert_eq!(publication.visible[0].1, b"authenticated recovery output\n");
        publication.visible[0].1.fill(0);
        publication.visible.clear();
    } else {
        assert_eq!(result.as_ref().unwrap_err().code(), M2ErrorCode::Unanchored);
        assert_eq!(counters.stage10.anchored_capsule_count, 0);
        assert_eq!(counters.stage10.disclosure_evaluation_count, 0);
        assert_eq!(counters.stage10.eligible_capsule_count, 0);
        assert_eq!(counters.stage11.rs_charged_work_units, 0);
        assert_eq!(counters.stage11.provider_work_count, 0);
        assert_eq!(publication.commit_calls, 0);
        assert!(publication.visible.is_empty());
    }
    (result, counters)
}

fn assert_local_origin(local: &RecoveryPublicationResult, cohort: &Value, state: &Value) {
    assert_eq!(local.anchored_cohort_ref(), typed_reference(cohort));
    assert_eq!(local.anchored_state_ref(), typed_reference(state));
    assert_eq!(
        local.state_origin(),
        "bound-transitively-through-pinned-cohort"
    );
    assert_eq!(
        local.distribution_origin(),
        "bound-to-independent-creation-record"
    );
    let debug = format!("{local:?}");
    assert!(!debug.contains(cohort["digestValue"].as_str().unwrap()));
    assert!(!debug.contains(state["digestValue"].as_str().unwrap()));
    let mut exported = local.anchored_cohort_ref();
    exported.digest_value = "00".repeat(64);
    assert_eq!(local.anchored_cohort_ref(), typed_reference(cohort));
}

#[test]
fn same_state_distribution_replacement_needs_explicit_independent_adoption() {
    let root = intent_root();
    let index: Value = serde_json::from_slice(&fs::read(root.join("index.json")).unwrap()).unwrap();
    let original = RecoveryIntent::from_canonical_json(
        &fs::read(root.join("original-pin.json")).unwrap(),
        || false,
    )
    .unwrap();
    let replacement = RecoveryIntent::from_canonical_json(
        &fs::read(root.join("replacement-pin.json")).unwrap(),
        || false,
    )
    .unwrap();
    let originals: Vec<_> = (0..2)
        .map(|i| fs::read(transparent_root().join(format!("positive-capsule-{i}.qvic"))).unwrap())
        .collect();
    let replacements: Vec<_> = (0..2)
        .map(|i| fs::read(root.join(format!("replacement-capsule-{i}.qvic"))).unwrap())
        .collect();
    let state = &index["expectedResult"]["anchoredStateRef"];
    let attack = fs::read(root.join("substituted-share.qvic")).unwrap();
    // The companion structural test establishes that this audit-B capsule
    // passes stage 9 and retains the original state, so stage 10 must stop it.
    let _ = admission_probe(vec![attack], &original, false, false);
    let _ = admission_probe(replacements.clone(), &original, false, false);
    let _ = admission_probe(originals.clone(), &replacement, false, false);
    let mixed = vec![originals[0].clone(), replacements[1].clone()];
    let (_, counters) = admission_probe(mixed, &original, false, false);
    assert_eq!(counters.stage10.anchor_evaluation_count, 2);

    let (result, counters) = admission_probe(replacements, &replacement, false, true);
    assert_eq!(counters.stage10.anchored_capsule_count, 2);
    assert_local_origin(&result.unwrap(), &index["replacementCohortRef"], state);
    // Explicit adoption does not revoke a separately retained original kit.
    let (result, _) = admission_probe(originals, &original, false, true);
    assert_local_origin(&result.unwrap(), &index["expectedCohortRef"], state);
}

#[test]
fn sealed_local_origin_is_explicit_and_wrong_pin_diagnostics_contain_no_references() {
    let index: Value =
        serde_json::from_slice(&fs::read(intent_root().join("index.json")).unwrap()).unwrap();
    let corpus = sealed_corpus();
    let original = recovery_intent(&corpus);
    let stale = recovery_intent_from_reference(&index["replacementCohortRef"]);
    let (result, counters) = admission_probe(sealed_inputs(&corpus), &stale, true, false);
    let diagnostics = format!("{result:?} {counters:?}");
    for reference in [
        &index["expectedCohortRef"],
        &index["replacementCohortRef"],
        &index["expectedResult"]["anchoredStateRef"],
    ] {
        assert!(!diagnostics.contains(reference["digestValue"].as_str().unwrap()));
    }
    let (result, _) = admission_probe(sealed_inputs(&corpus), &original, true, true);
    assert_local_origin(
        &result.unwrap(),
        &index["expectedCohortRef"],
        &index["expectedResult"]["anchoredStateRef"],
    );

    let replacement_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/fix0203-sealed-replacement");
    let replacement_index: Value =
        serde_json::from_slice(&fs::read(replacement_root.join("index.json")).unwrap()).unwrap();
    assert_eq!(
        replacement_index["testMaterialClassification"],
        "public-deterministic-nonsecret-vector"
    );
    assert_eq!(replacement_index["candidate"], corpus["candidate"]);
    assert_eq!(
        replacement_index["originalCohortRef"],
        index["expectedCohortRef"]
    );
    assert_eq!(
        replacement_index["expectedCohortRef"],
        index["replacementCohortRef"]
    );
    assert_eq!(
        replacement_index["expectedResult"]["anchoredStateRef"],
        index["expectedResult"]["anchoredStateRef"]
    );
    assert_eq!(
        replacement_index["expectedEntryHex"],
        corpus["expectedEntryHex"]
    );
    let replacements: Vec<_> = replacement_index["capsules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|capsule| {
            let bytes = fs::read(replacement_root.join(capsule["file"].as_str().unwrap())).unwrap();
            assert_eq!(
                hex::encode(sha3_512(&bytes)),
                capsule["sha3_512"].as_str().unwrap()
            );
            bytes
        })
        .collect();
    let (result, counters) = admission_probe(replacements.clone(), &original, true, false);
    let diagnostics = format!("{result:?} {counters:?}");
    for reference in [
        &index["expectedCohortRef"],
        &index["replacementCohortRef"],
        &index["expectedResult"]["anchoredStateRef"],
    ] {
        assert!(!diagnostics.contains(reference["digestValue"].as_str().unwrap()));
    }
    let (result, _) = admission_probe(replacements, &stale, true, true);
    assert_local_origin(
        &result.unwrap(),
        &index["replacementCohortRef"],
        &index["expectedResult"]["anchoredStateRef"],
    );
}
