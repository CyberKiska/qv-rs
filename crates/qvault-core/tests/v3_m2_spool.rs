use std::cell::{Cell, RefCell};
use std::io::{Cursor, Read};
use std::rc::Rc;

use aes_gcm::aead::{AeadCore, AeadInOut, KeyInit, Tag as AeadTag};
use aes_gcm::{Aes256Gcm, Nonce};
use qvault_core::hash::sha3_512;
use qvault_core::v3::m2::{
    create_exploratory_encrypted_transactional_spool, encode_local_spool_record_aad,
    ExploratoryStagedPublication, ExploratoryTransactionalStore, M2ErrorCode,
    PublicationRecordContext, SpoolCreateRequest, SpoolOperationError, SpoolPurpose,
};
use serde_json::Value;

type GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

fn kat() -> Value {
    serde_json::from_str(include_str!(
        "data/corpus/v3/m2/local-spool-contexts.kat.json"
    ))
    .unwrap()
}

fn hex_bytes(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap()).unwrap()
}

fn purpose(value: &str) -> SpoolPurpose {
    match value {
        "authenticated-qvfr-from-qvcs-pass2" => SpoolPurpose::AuthenticatedQvfrFromQvcsPass2,
        "authenticated-qvfr-from-qvct-source" => SpoolPurpose::AuthenticatedQvfrFromQvctSource,
        "reconstructed-qvpl-before-payload-authentication" => {
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication
        }
        "validated-qvrp-before-stage12-release" => SpoolPurpose::ValidatedQvrpBeforeStage12Release,
        _ => panic!("unknown shared spool purpose"),
    }
}

struct ChunkedReader {
    bytes: Vec<u8>,
    maximum: usize,
    offset: usize,
}

impl Read for ChunkedReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let count = output
            .len()
            .min(self.maximum)
            .min(self.bytes.len() - self.offset);
        output[..count].copy_from_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

#[derive(Debug)]
struct StoreState {
    bytes: Vec<u8>,
    finish_calls: u64,
    maximum_read_bytes: usize,
    quarantine_calls: u64,
    quarantine_result: bool,
    quarantined: bool,
    remove_calls: u64,
    remove_result: bool,
    removed: bool,
}

impl Default for StoreState {
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            finish_calls: 0,
            maximum_read_bytes: usize::MAX,
            quarantine_calls: 0,
            quarantine_result: false,
            quarantined: false,
            remove_calls: 0,
            remove_result: true,
            removed: false,
        }
    }
}

struct MemoryStore(Rc<RefCell<StoreState>>);

impl ExploratoryTransactionalStore for MemoryStore {
    fn append(&mut self, bytes: &[u8]) -> Result<bool, SpoolOperationError> {
        let mut state = self.0.borrow_mut();
        if state.removed || state.quarantined {
            return Err(SpoolOperationError);
        }
        state.bytes.extend_from_slice(bytes);
        Ok(true)
    }

    fn finish(&mut self, expected_byte_length: u64) -> Result<bool, SpoolOperationError> {
        let mut state = self.0.borrow_mut();
        state.finish_calls += 1;
        Ok(u64::try_from(state.bytes.len()).ok() == Some(expected_byte_length))
    }

    fn quarantine(&mut self) -> Result<bool, SpoolOperationError> {
        let mut state = self.0.borrow_mut();
        state.quarantine_calls += 1;
        if state.quarantine_result {
            state.quarantined = true;
            state.bytes.fill(0);
            state.bytes.clear();
        }
        Ok(state.quarantine_result)
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, SpoolOperationError> {
        let state = self.0.borrow();
        if state.removed || state.quarantined {
            return Err(SpoolOperationError);
        }
        let offset = usize::try_from(offset).map_err(|_| SpoolOperationError)?;
        if offset > state.bytes.len() {
            return Err(SpoolOperationError);
        }
        let count = output
            .len()
            .min(state.maximum_read_bytes)
            .min(state.bytes.len() - offset);
        output[..count].copy_from_slice(&state.bytes[offset..offset + count]);
        Ok(count)
    }

    fn remove(&mut self) -> Result<bool, SpoolOperationError> {
        let mut state = self.0.borrow_mut();
        state.remove_calls += 1;
        if state.remove_result {
            state.removed = true;
            state.bytes.fill(0);
            state.bytes.clear();
        }
        Ok(state.remove_result)
    }
}

#[derive(Default)]
struct Publication {
    begin_calls: u64,
    cleanup_seen_before_commit: bool,
    commit_calls: u64,
    committed: Vec<u8>,
    fail_commit: bool,
    fail_finish: bool,
    fail_write_at: Option<u64>,
    finish_calls: u64,
    rollback_calls: u64,
    store: Option<Rc<RefCell<StoreState>>>,
    write_calls: u64,
}

impl ExploratoryStagedPublication for Publication {
    type Transaction = Vec<u8>;

    fn begin(
        &mut self,
        _expected_byte_length: u64,
    ) -> Result<Self::Transaction, SpoolOperationError> {
        self.begin_calls += 1;
        Ok(Vec::new())
    }

    fn commit(&mut self, transaction: &mut Self::Transaction) -> Result<bool, SpoolOperationError> {
        self.commit_calls += 1;
        self.cleanup_seen_before_commit = self.store.as_ref().is_some_and(|store| {
            let state = store.borrow();
            state.removed || state.quarantined
        });
        if !self.cleanup_seen_before_commit {
            return Ok(false);
        }
        if self.fail_commit {
            return Ok(false);
        }
        self.committed.clone_from(transaction);
        Ok(true)
    }

    fn finish(
        &mut self,
        transaction: &mut Self::Transaction,
        expected_byte_length: u64,
    ) -> Result<bool, SpoolOperationError> {
        self.finish_calls += 1;
        Ok(
            !self.fail_finish
                && u64::try_from(transaction.len()).ok() == Some(expected_byte_length),
        )
    }

    fn rollback(
        &mut self,
        transaction: &mut Self::Transaction,
    ) -> Result<bool, SpoolOperationError> {
        self.rollback_calls += 1;
        transaction.fill(0);
        transaction.clear();
        Ok(true)
    }

    fn write(
        &mut self,
        transaction: &mut Self::Transaction,
        bytes: &[u8],
        context: PublicationRecordContext,
    ) -> Result<bool, SpoolOperationError> {
        self.write_calls += 1;
        if self.fail_write_at == Some(self.write_calls) {
            return Ok(false);
        }
        assert_eq!(context.record_index as u64 + 1, self.write_calls);
        assert_eq!(context.current_record_plaintext_length, bytes.len());
        transaction.extend_from_slice(bytes);
        Ok(true)
    }
}

fn fixed_spool(
    plaintext: Vec<u8>,
    source_binding: &[u8],
    state: Rc<RefCell<StoreState>>,
) -> qvault_core::v3::m2::EncryptedTransactionalSpool<MemoryStore> {
    let total = u64::try_from(plaintext.len()).unwrap();
    let mut source = ChunkedReader {
        bytes: plaintext,
        maximum: 2,
        offset: 0,
    };
    let mut random = [0_u8; 40];
    for (index, byte) in random.iter_mut().enumerate() {
        *byte = u8::try_from(index).unwrap();
    }
    random[32..].copy_from_slice(&[0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7]);
    create_exploratory_encrypted_transactional_spool(
        SpoolCreateRequest {
            maximum_total_plaintext_bytes: total,
            source_binding_sha3_512: source_binding,
            spool_purpose: SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            total_plaintext_length: total,
        },
        &mut source,
        || Ok(MemoryStore(state)),
        |output| {
            output.copy_from_slice(&random);
            Ok(())
        },
        &mut || false,
    )
    .unwrap()
}

#[test]
fn rust_local_spool_matches_shared_qvhf_and_aes_gcm_kat() {
    let kat = kat();
    assert_eq!(
        kat["status"],
        "proposed-disabled-public-test-constants-not-independent-evidence"
    );
    let input = &kat["publicInputs"];
    let source_binding = hex_bytes(input, "sourceBindingSha3_512Hex");
    for frame in kat["context"]["purposeContextFrames"].as_array().unwrap() {
        let encoded = encode_local_spool_record_aad(
            purpose(frame["spoolPurpose"].as_str().unwrap()),
            &source_binding,
            input["recordIndex"].as_u64().unwrap() as u32,
            input["recordCount"].as_u64().unwrap() as u32,
            input["currentRecordPlaintextLength"].as_u64().unwrap() as usize,
            input["totalPlaintextLength"].as_u64().unwrap(),
        )
        .unwrap();
        assert_eq!(encoded.len() as u64, frame["expectedFrameBytes"]);
        assert_eq!(hex::encode(&encoded), frame["expectedFrameHex"]);
        assert_eq!(
            hex::encode(sha3_512(&encoded)),
            frame["expectedFrameSha3_512"]
        );
    }

    let plaintext = hex_bytes(input, "plaintextHex");
    let state = Rc::new(RefCell::new(StoreState {
        maximum_read_bytes: 3,
        ..StoreState::default()
    }));
    let mut spool = fixed_spool(plaintext.clone(), &source_binding, Rc::clone(&state));
    assert_eq!(spool.counters().encrypt_calls, 1);
    assert_eq!(
        spool.counters().maximum_plaintext_record_bytes,
        plaintext.len()
    );
    let stored = state.borrow().bytes.clone();
    assert_eq!(&stored[..8], &[0, 0, 0, 0, 0, 0, 0, 33]);
    assert_eq!(
        hex::encode(&stored[8..41]),
        kat["aes256Gcm"]["ciphertextHex"]
    );
    assert_eq!(hex::encode(&stored[41..]), kat["aes256Gcm"]["tagHex"]);

    let authorization_calls = Cell::new(0_u64);
    let mut publication = Publication {
        store: Some(Rc::clone(&state)),
        ..Publication::default()
    };
    let result = spool
        .publish_reconstructed_qvpl(
            &source_binding,
            &mut publication,
            |info| {
                authorization_calls.set(authorization_calls.get() + 1);
                assert!(!info.release_eligible);
                assert!(!info.production_eligible);
                true
            },
            &mut || false,
        )
        .unwrap();
    assert!(result.committed);
    assert!(!result.release_eligible);
    assert_eq!(authorization_calls.get(), 1);
    assert_eq!(publication.committed, plaintext);
    assert!(publication.cleanup_seen_before_commit);
    assert_eq!(publication.rollback_calls, 0);
    assert_eq!(state.borrow().remove_calls, 1);
    assert_eq!(spool.counters().decrypt_calls, 1);
}

#[test]
fn rust_local_spool_rejects_shared_semantic_and_aad_substitutions() {
    let kat = kat();
    let input = &kat["publicInputs"];
    let binding = hex_bytes(input, "sourceBindingSha3_512Hex");
    let valid = encode_local_spool_record_aad(
        SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
        &binding,
        0,
        1,
        33,
        33,
    )
    .unwrap();
    assert_eq!(hex::encode(&valid), kat["aes256Gcm"]["aadHex"]);

    let key = hex_bytes(input, "spoolKeyHex");
    let nonce = hex_bytes(input, "nonceHex");
    let ciphertext = hex_bytes(&kat["aes256Gcm"], "ciphertextHex");
    let tag = hex_bytes(&kat["aes256Gcm"], "tagHex");
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let nonce = GcmNonce::try_from(nonce.as_slice()).unwrap();
    let tag = AeadTag::<Aes256Gcm>::try_from(tag.as_slice()).unwrap();
    for vector in kat["substitutionNegatives"].as_array().unwrap() {
        let aad = hex_bytes(vector, "substitutedAadHex");
        assert_eq!(
            hex::encode(sha3_512(&aad)),
            vector["substitutedAadSha3_512"]
        );
        let mut candidate = ciphertext.clone();
        assert!(cipher
            .decrypt_inout_detached(&nonce, &aad, candidate.as_mut_slice().into(), &tag)
            .is_err());
    }

    let invalid = [
        encode_local_spool_record_aad(
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            &binding[..63],
            0,
            1,
            33,
            33,
        ),
        encode_local_spool_record_aad(
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            &binding,
            0,
            0,
            33,
            33,
        ),
        encode_local_spool_record_aad(
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            &binding,
            0,
            2,
            33,
            33,
        ),
        encode_local_spool_record_aad(
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            &binding,
            1,
            1,
            33,
            33,
        ),
        encode_local_spool_record_aad(
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            &binding,
            0,
            1,
            0,
            33,
        ),
    ];
    assert!(invalid
        .iter()
        .all(|result| { result.as_ref().unwrap_err().code() == M2ErrorCode::FormatInvalid }));
    assert_eq!(
        encode_local_spool_record_aad(
            SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            &binding,
            0,
            1,
            1,
            17_181_311_001,
        )
        .unwrap_err()
        .code(),
        M2ErrorCode::ResourceLimit
    );
}

#[test]
fn authorization_denial_and_prepass_tamper_release_no_plaintext() {
    let binding = [7_u8; 64];
    for tampered in [false, true] {
        let state = Rc::new(RefCell::new(StoreState::default()));
        let mut spool = fixed_spool(vec![5_u8; 33], &binding, Rc::clone(&state));
        if tampered {
            state.borrow_mut().bytes.push(0);
        }
        let authorization_calls = Cell::new(0_u64);
        let mut publication = Publication::default();
        let error = spool
            .publish_reconstructed_qvpl(
                &binding,
                &mut publication,
                |_| {
                    authorization_calls.set(authorization_calls.get() + 1);
                    false
                },
                &mut || false,
            )
            .unwrap_err();
        assert_eq!(
            error.code(),
            if tampered {
                M2ErrorCode::StagingFailed
            } else {
                M2ErrorCode::PolicyIneligible
            }
        );
        assert_eq!(authorization_calls.get(), u64::from(!tampered));
        assert_eq!(publication.begin_calls, 0);
        assert_eq!(publication.write_calls, 0);
        assert!(publication.committed.is_empty());
        assert_eq!(spool.counters().decrypt_calls, 0);
        assert_eq!(state.borrow().remove_calls, 1);
    }
}

#[test]
fn validated_qvrp_spool_has_no_generic_publication_seam() {
    let binding = [0x5e_u8; 64];
    let state = Rc::new(RefCell::new(StoreState::default()));
    let mut source = Cursor::new(vec![0x44_u8; 33]);
    let mut spool = create_exploratory_encrypted_transactional_spool(
        SpoolCreateRequest {
            maximum_total_plaintext_bytes: 33,
            source_binding_sha3_512: &binding,
            spool_purpose: SpoolPurpose::ValidatedQvrpBeforeStage12Release,
            total_plaintext_length: 33,
        },
        &mut source,
        || Ok(MemoryStore(Rc::clone(&state))),
        |output| {
            output.fill(0x23);
            Ok(())
        },
        &mut || false,
    )
    .unwrap();
    let authorization_calls = Cell::new(0_u64);
    let mut publication = Publication::default();
    let error = spool
        .publish_reconstructed_qvpl(
            &binding,
            &mut publication,
            |_| {
                authorization_calls.set(authorization_calls.get() + 1);
                true
            },
            &mut || false,
        )
        .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::FormatInvalid);
    assert_eq!(authorization_calls.get(), 0);
    assert_eq!(publication.begin_calls, 0);
    assert_eq!(spool.counters().decrypt_calls, 0);
    assert_eq!(state.borrow().remove_calls, 1);
}

#[test]
fn between_pass_tamper_and_publication_failure_rollback_every_staged_byte() {
    let binding = [9_u8; 64];
    let plaintext = vec![0x5a; 1_048_577];
    for scenario in 0..4 {
        let between_pass_tamper = scenario == 0;
        let state = Rc::new(RefCell::new(StoreState::default()));
        let mut spool = fixed_spool(plaintext.clone(), &binding, Rc::clone(&state));
        let mut publication = Publication {
            fail_commit: scenario == 3,
            fail_finish: scenario == 2,
            fail_write_at: (scenario == 1).then_some(2),
            ..Publication::default()
        };
        let error = spool
            .publish_reconstructed_qvpl(
                &binding,
                &mut publication,
                |_| {
                    if between_pass_tamper {
                        let last = state.borrow().bytes.len() - 1;
                        state.borrow_mut().bytes[last] ^= 1;
                    }
                    true
                },
                &mut || false,
            )
            .unwrap_err();
        assert_eq!(error.code(), M2ErrorCode::StagingFailed);
        assert_eq!(publication.begin_calls, 1);
        assert_eq!(publication.rollback_calls, 1);
        assert_eq!(publication.commit_calls, u64::from(scenario == 3));
        assert!(publication.committed.is_empty());
        assert_eq!(state.borrow().remove_calls, 1);
        assert!(spool.counters().maximum_plaintext_record_bytes <= 1_048_576);
    }
}

#[test]
fn cancellation_after_store_or_authorization_cleans_without_publication() {
    let binding = [3_u8; 64];
    let state = Rc::new(RefCell::new(StoreState::default()));
    let polls = Cell::new(0_u64);
    let result = create_exploratory_encrypted_transactional_spool(
        SpoolCreateRequest {
            maximum_total_plaintext_bytes: 17_181_311_000,
            source_binding_sha3_512: &binding,
            spool_purpose: SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            total_plaintext_length: 17_181_311_000,
        },
        &mut Cursor::new(Vec::<u8>::new()),
        || Ok(MemoryStore(Rc::clone(&state))),
        |output| {
            output.fill(1);
            Ok(())
        },
        &mut || {
            polls.set(polls.get() + 1);
            polls.get() == 3
        },
    );
    assert_eq!(result.err().unwrap().code(), M2ErrorCode::Cancelled);
    assert_eq!(state.borrow().remove_calls, 1);
    assert_eq!(state.borrow().finish_calls, 0);

    let state = Rc::new(RefCell::new(StoreState::default()));
    let mut spool = fixed_spool(vec![4_u8; 33], &binding, Rc::clone(&state));
    let cancelled = Cell::new(false);
    let mut publication = Publication::default();
    let error = spool
        .publish_reconstructed_qvpl(
            &binding,
            &mut publication,
            |_| {
                cancelled.set(true);
                true
            },
            &mut || cancelled.get(),
        )
        .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::Cancelled);
    assert_eq!(publication.begin_calls, 0);
    assert!(publication.committed.is_empty());
    assert_eq!(state.borrow().remove_calls, 1);
}

struct ImpossibleCountReader;

impl Read for ImpossibleCountReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        output.fill(0x44);
        Ok(output.len() + 1)
    }
}

#[test]
fn invalid_source_count_and_failed_cleanup_are_terminal() {
    let binding = [2_u8; 64];
    let state = Rc::new(RefCell::new(StoreState::default()));
    let result = create_exploratory_encrypted_transactional_spool(
        SpoolCreateRequest {
            maximum_total_plaintext_bytes: 33,
            source_binding_sha3_512: &binding,
            spool_purpose: SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            total_plaintext_length: 33,
        },
        &mut ImpossibleCountReader,
        || Ok(MemoryStore(Rc::clone(&state))),
        |output| {
            output.fill(1);
            Ok(())
        },
        &mut || false,
    );
    assert_eq!(result.err().unwrap().code(), M2ErrorCode::StagingFailed);
    assert_eq!(state.borrow().remove_calls, 1);
    assert_eq!(state.borrow().finish_calls, 0);

    let state = Rc::new(RefCell::new(StoreState::default()));
    let mut spool = fixed_spool(vec![1_u8; 33], &binding, Rc::clone(&state));
    {
        let mut state = state.borrow_mut();
        state.remove_result = false;
        state.quarantine_result = false;
    }
    let mut publication = Publication::default();
    let error = spool
        .publish_reconstructed_qvpl(&binding, &mut publication, |_| false, &mut || false)
        .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::StagingFailed);
    assert_eq!(state.borrow().remove_calls, 1);
    assert_eq!(state.borrow().quarantine_calls, 1);
    assert_eq!(
        spool
            .publish_reconstructed_qvpl(&binding, &mut publication, |_| true, &mut || false,)
            .unwrap_err()
            .code(),
        M2ErrorCode::FormatInvalid
    );

    let state = Rc::new(RefCell::new(StoreState {
        quarantine_result: true,
        remove_result: false,
        ..StoreState::default()
    }));
    let mut spool = fixed_spool(vec![1_u8; 33], &binding, Rc::clone(&state));
    let error = spool
        .publish_reconstructed_qvpl(
            &binding,
            &mut Publication::default(),
            |_| false,
            &mut || false,
        )
        .unwrap_err();
    assert_eq!(error.code(), M2ErrorCode::PolicyIneligible);
    assert_eq!(state.borrow().remove_calls, 1);
    assert_eq!(state.borrow().quarantine_calls, 1);
    assert!(state.borrow().quarantined);
}
