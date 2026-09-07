//! FIX-01 tests use public synthetic data and the actual disabled Rust reader.
use std::fs;
use std::path::Path;
use std::rc::Rc;

use aes_gcm::aead::{Aead, AeadCore, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use serde_json::json;

use super::*;
use crate::hash::sha3_512;
use crate::kdf::kmac256;
use crate::manifest::jcs::canonicalize_json_to_bytes;
use crate::v3::digest::{digest_hash_frame, REPRESENTATION_ENTRY_ID};
use crate::v3::m2::{open_qvcs_source, read_qvcl, verify_qvcl, verify_qvic, QvicCarrier};

struct Source(Vec<u8>);
impl ExploratoryImmutableByteSource for Source {
    fn total_byte_length(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(
        &mut self,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, super::super::ByteSourceError> {
        let offset = usize::try_from(offset).map_err(|_| super::super::ByteSourceError)?;
        let end = offset
            .checked_add(output.len())
            .ok_or(super::super::ByteSourceError)?;
        output.copy_from_slice(
            self.0
                .get(offset..end)
                .ok_or(super::super::ByteSourceError)?,
        );
        Ok(output.len())
    }
}

#[derive(Default)]
struct StoreState {
    bytes: Vec<u8>,
    removed: bool,
}
struct Store(Rc<RefCell<StoreState>>);
impl ExploratoryTransactionalStore for Store {
    fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool> {
        self.0.borrow_mut().bytes.extend_from_slice(bytes);
        Ok(true)
    }
    fn finish(&mut self, length: u64) -> SpoolOperationResult<bool> {
        Ok(self.0.borrow().bytes.len() as u64 == length)
    }
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize> {
        let state = self.0.borrow();
        let start = usize::try_from(offset).map_err(|_| super::super::SpoolOperationError)?;
        let bytes = state
            .bytes
            .get(start..)
            .ok_or(super::super::SpoolOperationError)?;
        let count = bytes.len().min(output.len());
        output[..count].copy_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn remove(&mut self) -> SpoolOperationResult<bool> {
        let mut state = self.0.borrow_mut();
        state.bytes.zeroize();
        state.removed = true;
        Ok(true)
    }
    fn quarantine(&mut self) -> SpoolOperationResult<bool> {
        self.remove()
    }
}

fn fixture(path: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(path),
    )
    .unwrap()
}
fn probes() -> Vec<Vec<u8>> {
    let guesses = [
        b"authenticated recovery output\n".as_slice(),
        b"unrelated alternative content\n".as_slice(),
    ];
    assert_eq!(guesses[0].len(), guesses[1].len());
    let mut probes = vec![
        b"restored/output.txt".to_vec(),
        b"text/plain".to_vec(),
        "a5".repeat(32).into_bytes(),
    ];
    for guess in guesses {
        let digest = digest_hash_frame(
            REPRESENTATION_ENTRY_ID,
            &[
                HashField {
                    id: 1,
                    value: HashFieldValue::AsciiId("QV-REPRESENTATION-ENTRY-BYTES-v1"),
                },
                HashField {
                    id: 2,
                    value: HashFieldValue::Uint64(guess.len() as u64),
                },
                HashField {
                    id: 3,
                    value: HashFieldValue::Octets(guess),
                },
            ],
        )
        .unwrap();
        probes.extend([
            guess.to_vec(),
            digest.to_vec(),
            hex::encode(digest).into_bytes(),
            format!("{digest:?}").into_bytes(),
        ]);
    }
    probes
}
fn no_sentinels(bytes: &[u8]) {
    for probe in probes() {
        assert!(!bytes.windows(probe.len()).any(|window| window == probe));
    }
}
fn inspect(verified: &VerifiedQvicResult<'_>) {
    assert!(verified.stage9_eligible);
    assert!(!verified.plaintext_release_enabled);
    let closure = &verified.closure;
    let roles: Vec<_> = closure.qvcl.closure.object.value["requiredRoots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|root| root["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["cohort", "envelope", "recovery-route", "state"]);
    assert_eq!(closure.records.len(), 4);
    for record in &closure.records {
        assert!(!["representation-manifest", "representation-entry"]
            .contains(&record.reference["objectType"].as_str().unwrap()));
        assert!(record.value.get("entries").is_none());
        no_sentinels(&serde_json::to_vec(&record.value).unwrap());
        if record.reference["objectType"] == "custody-cohort" {
            assert_eq!(record.value["shareThreshold"], 3);
            assert_eq!(record.value["shareCount"], 4);
        }
    }
    let terminals: Vec<_> = closure
        .extraction_trace
        .iter()
        .filter(|edge| edge.target.starts_with("representation-manifest\0"))
        .collect();
    assert_eq!(terminals.len(), 1);
    assert!(terminals[0].source.starts_with("archive-state\0"));
    assert_eq!(terminals[0].path, "/representationManifestRef");
    assert!(!closure
        .extraction_trace
        .iter()
        .any(|edge| edge.target.starts_with("representation-entry\0")));
    no_sentinels(format!("{verified:?}").as_bytes());
    for record in &closure.qvcl.records {
        no_sentinels(record.bytes);
    }
}

#[test]
fn one_readable_three_of_four_capsule_has_no_private_inventory_or_dictionary_probe() {
    let corpus: Value =
        serde_json::from_slice(&fixture("corpus/v3/m2/qvcs-open/index.json")).unwrap();
    let key = &corpus["candidate"];
    let der = Zeroizing::new(hex::decode(key["privateKeyDerHex"].as_str().unwrap()).unwrap());
    for index in 0..2 {
        let inner = fixture(&format!("fix01-privacy/guess-{index}.qvic"));
        no_sentinels(&inner);
        inspect(&verify_qvic(&inner, || false).unwrap());
        let mut transparent = b"QVCT\0\x03\0\0".to_vec();
        transparent.extend_from_slice(&(inner.len() as u64).to_be_bytes());
        transparent.extend_from_slice(&inner);
        no_sentinels(&transparent);
        let admitted =
            crate::v3::m2::verify_qvct_source(&mut Source(transparent), 8 * 1024 * 1024, || false)
                .unwrap();
        assert!(admitted.info().stage9_eligible);
        assert!(!admitted.info().recovery_count_eligible);
        no_sentinels(format!("{:?}", admitted.info()).as_bytes());
        let wire = fixture(&format!("fix01-privacy/guess-{index}.qvcs"));
        no_sentinels(&wire);
        let state = Rc::new(RefCell::new(StoreState::default()));
        let mut counters = QvcsOpenCounters::default();
        let mut opened = open_qvcs_source(
            &mut Source(wire),
            &[QvcsCandidate {
                claimed_public_key_digest: fixed_hex(&key["claimedPublicKeyRef"]["digestValue"])
                    .unwrap(),
                kem_suite_id: key["kemSuiteId"].as_str().unwrap(),
                key_object_generation: key["keyObjectGeneration"].as_str().unwrap(),
                private_key_der: &der,
                private_key_encoding_id: key["privateKeyEncodingId"].as_str().unwrap(),
            }],
            8 * 1024 * 1024,
            |info| {
                no_sentinels(format!("{info:?}").as_bytes());
                true
            },
            || Ok(Store(state.clone())),
            |bytes| {
                bytes.fill(0x9c);
                Ok(())
            },
            &mut counters,
            || false,
        )
        .unwrap();
        assert_eq!(counters.carrier_decapsulation_calls, 1);
        assert_eq!(counters.gcm_decrypt_calls, 2); // Immutable source authentication passes.
        assert!(!opened.info().plaintext_release_enabled);
        no_sentinels(format!("{:?}", opened.info()).as_bytes());
        no_sentinels(&state.borrow().bytes);
        no_sentinels(&opened.control.closure_bytes);
        no_sentinels(&opened.control.descriptor_bytes);
        opened
            .control
            .with_reverified(
                QvicCarrier::Sealed(opened.binding),
                |value| {
                    inspect(value);
                    Ok(())
                },
                || false,
            )
            .unwrap();
        opened.rollback().unwrap();
        assert!(state.borrow().removed && state.borrow().bytes.is_empty());
    }
}

fn changed_state(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let bytes = fixture("corpus/v3/m2/qvcl-graph/four-root-dag.qvcl");
    let parsed = read_qvcl(&bytes).unwrap();
    let mut records: Vec<_> = parsed
        .records
        .iter()
        .map(|record| record.bytes.to_vec())
        .collect();
    let index = parsed
        .records
        .iter()
        .position(|record| record.reference["objectType"] == "archive-state")
        .unwrap();
    let mut state: Value = serde_json::from_slice(&records[index]).unwrap();
    change(&mut state);
    records[index] = canonicalize_json_to_bytes(&state).unwrap();
    let control_end = 28
        + u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize
        + u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let mut result = bytes[..control_end].to_vec();
    let area_length: u64 = records.iter().map(|record| 8 + record.len() as u64).sum();
    result[20..28].copy_from_slice(&area_length.to_be_bytes());
    for record in records {
        result.extend_from_slice(&(record.len() as u64).to_be_bytes());
        result.extend_from_slice(&record);
    }
    result
}

#[test]
fn state_commitment_grammar_and_location_precede_identity_and_traversal() {
    let mutations: &[fn(&mut Value)] = &[
        |state| {
            state
                .as_object_mut()
                .unwrap()
                .remove("representationManifestRef");
        },
        |state| {
            state["representationManifestRef"] = Value::Null;
        },
        |state| {
            let reference = state
                .as_object_mut()
                .unwrap()
                .remove("representationManifestRef")
                .unwrap();
            state["movedManifestRef"] = reference;
        },
        |state| {
            state["representationManifestRef"]["digestAlgorithm"] = json!("SHA3-512");
        },
        |state| {
            state["representationManifestRef"]["digestValue"] = json!("AA".repeat(64));
        },
        |state| {
            state["representationManifestRef"]["objectType"] = json!("representation-entry");
        },
        |state| {
            state["publicDescriptionRef"] = state["representationManifestRef"].clone();
        },
    ];
    for change in mutations {
        assert_eq!(
            verify_qvcl(&changed_state(change), || false)
                .unwrap_err()
                .code(),
            M2ErrorCode::FormatInvalid
        );
    }
    assert_eq!(
        verify_qvcl(
            &changed_state(
                |state| state["representationManifestRef"]["digestValue"] = json!("aa".repeat(64))
            ),
            || false
        )
        .unwrap_err()
        .code(),
        M2ErrorCode::FixityFailed
    );
}

// QVHF context framing only; cryptographic operations use the existing providers.
fn context(purpose: &str, fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = b"QVHF\0\x01".to_vec();
    for value in ["qv-v3", "qv-hash-frame-v1", purpose] {
        bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }
    bytes.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    for (index, (kind, value)) in fields.iter().enumerate() {
        bytes.extend_from_slice(&((index + 1) as u16).to_be_bytes());
        bytes.extend_from_slice(&[*kind, 0]);
        bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
        bytes.extend_from_slice(value);
    }
    bytes
}

#[test]
fn late_payload_tag_failure_precedes_malformed_first_qvrp_record() {
    let kat: Value =
        serde_json::from_slice(&fixture("corpus/v3/crypto-suite/composition.kat.json")).unwrap();
    let bytes = |name: &str| hex::decode(kat["expected"][name].as_str().unwrap()).unwrap();
    let expected = fixed_hex::<64>(&kat["expected"]["payloadId"]).unwrap();
    let secret = fixed_hex::<32>(&kat["inputs"]["recoverySecret"]).unwrap();
    let dek = crate::v3::qenc::recover_authenticated_dek(
        &bytes("envelopeFrameHex"),
        ExpectedQencIdentities {
            envelope: fixed_hex(&kat["expected"]["envelopeId"]).unwrap(),
            payload: expected,
        },
        &[SlotCandidate {
            slot_id: kat["inputs"]["slotId"].as_str().unwrap(),
            slot_secret: &secret,
        }],
        || true,
        || false,
    )
    .unwrap();
    let mut header = kat["source"]["header"].clone();
    header["chunkCount"] = json!(2);
    header["plaintextLength"] = json!(1_048_577);
    let header_bytes = canonicalize_json_to_bytes(&header).unwrap();
    let domain = fixed_hex::<32>(&header["payloadDomain"]).unwrap();
    let key_context = context(
        "payload-key-context/v1",
        &[
            (
                2,
                header["cryptoSuiteId"]
                    .as_str()
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            ),
            (
                2,
                header["payloadSuiteId"]
                    .as_str()
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            ),
            (1, fixed_hex::<32>(&header["archiveId"]).unwrap().to_vec()),
            (1, domain.to_vec()),
            (6, header_bytes.clone()),
        ],
    );
    let raw_dek = fixed_hex::<32>(&kat["inputs"]["dek"]).unwrap();
    let encryption = kmac256(&raw_dek, &key_context, 32, "QV-v3 payload encryption key").unwrap();
    let iv = kmac256(&raw_dek, &key_context, 32, "QV-v3 payload IV key").unwrap();
    let nonce_prefix = kmac256(&iv, &domain, 8, "QV-v3 payload nonce prefix").unwrap();
    let mut frame = b"QVPL\0\x01\0\0".to_vec();
    frame.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(&2_u32.to_be_bytes());
    frame.extend_from_slice(&1_048_577_u64.to_be_bytes());
    frame.extend_from_slice(&header_bytes);
    for (index, length) in [1_048_576_usize, 1].into_iter().enumerate() {
        let mut nonce = [0_u8; 12];
        nonce[..8].copy_from_slice(&nonce_prefix);
        nonce[8..].copy_from_slice(&(index as u32).to_be_bytes());
        let aad = context(
            "payload-chunk-aad/v1",
            &[
                (6, header_bytes.clone()),
                (3, (index as u64).to_be_bytes().to_vec()),
                (3, (length as u64).to_be_bytes().to_vec()),
                (3, (length as u64).to_be_bytes().to_vec()),
                (3, 2_u64.to_be_bytes().to_vec()),
            ],
        );
        let encrypted = Aes256Gcm::new_from_slice(&encryption)
            .unwrap()
            .encrypt(
                &Nonce::<<Aes256Gcm as AeadCore>::NonceSize>::from(nonce),
                Payload {
                    msg: &vec![0; length],
                    aad: &aad,
                },
            )
            .unwrap();
        frame.extend_from_slice(&(index as u32).to_be_bytes());
        frame.extend_from_slice(&(length as u32).to_be_bytes());
        frame.extend_from_slice(&encrypted);
    }
    *frame.last_mut().unwrap() ^= 1;
    let raw = sha3_512(&frame);
    let state = Rc::new(RefCell::new(StoreState::default()));
    let mut stager = begin_exploratory_encrypted_transactional_spool(
        SpoolCreateRequest {
            maximum_total_plaintext_bytes: SOURCE_RECOVERY_QVPL_MAXIMUM_BYTES,
            source_binding_sha3_512: &expected,
            spool_purpose: SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            total_plaintext_length: frame.len() as u64,
        },
        || Ok(Store(state.clone())),
        |bytes| {
            bytes.fill(0x71);
            Ok(())
        },
        &mut || false,
    )
    .unwrap();
    for chunk in frame.chunks(RECORD_MAXIMUM_BYTES) {
        stager.push(chunk, &mut || false).unwrap();
    }
    let mut spool = stager.finish(&mut || false).unwrap();
    let tentative = Rc::new(RefCell::new(StoreState::default()));
    let work = CheckedProviderCounter::default();
    // This isolates order 8: the previously authenticated KAT DEK is used only
    // to test precedence; no changed payload identity is admitted or published.
    let error = authenticate_qvpl_to_qvrp_spool(
        &mut spool,
        &expected,
        &raw,
        &dek,
        || Ok(Store(tentative.clone())),
        |bytes| {
            bytes.fill(0x72);
            Ok(())
        },
        &work,
        &mut || false,
    )
    .err()
    .unwrap();
    assert_eq!(error.code(), M2ErrorCode::PayloadAuthenticationFailed);
    assert_eq!(work.value().unwrap(), 5); // Three KMAC derivations and both tags.
    assert!(tentative.borrow().removed && tentative.borrow().bytes.is_empty());
    spool.rollback().unwrap();
}
