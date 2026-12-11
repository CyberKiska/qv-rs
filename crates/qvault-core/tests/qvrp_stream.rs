use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;

use qvault_core::carrier::{
    read_qvrp, read_representation_manifest, validate_qvrp_read_at, CarrierErrorCode, QvrpReadAt,
    QvrpReadAtError, QVRP_READ_MAXIMUM_BYTES, QVRP_WIRE_MAXIMUM_BYTES,
};
use qvault_core::digest::{digest_hash_frame, HashField, HashFieldValue, REPRESENTATION_ENTRY_ID};
use qvault_core::hash::sha3_512_hex;
use qvault_core::manifest::jcs::canonicalize_json_to_bytes;
use serde_json::{json, Value};

fn fixture() -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::read(root.join("tests/data/corpus/v3/m2/structural-readers/qvrp-positive.qvrp"))
        .expect("QVRP corpus fixture")
}

struct Source {
    cancelled: Rc<Cell<bool>>,
    data: Vec<u8>,
    maximum_chunk: usize,
    maximum_requested: usize,
    reads: usize,
    reported_length: u64,
    return_error_on_read: Option<usize>,
    set_cancelled_after_read: Option<usize>,
}

impl Source {
    fn new(data: Vec<u8>) -> Self {
        let reported_length = data.len() as u64;
        Self {
            cancelled: Rc::new(Cell::new(false)),
            data,
            maximum_chunk: usize::MAX,
            maximum_requested: 0,
            reads: 0,
            reported_length,
            return_error_on_read: None,
            set_cancelled_after_read: None,
        }
    }
}

impl QvrpReadAt for Source {
    fn total_byte_length(&self) -> u64 {
        self.reported_length
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, QvrpReadAtError> {
        self.reads += 1;
        self.maximum_requested = self.maximum_requested.max(output.len());
        let offset = usize::try_from(offset).map_err(|_| QvrpReadAtError)?;
        let available = self.data.len().saturating_sub(offset);
        let read = output.len().min(self.maximum_chunk).min(available);
        if read != 0 {
            output[..read].copy_from_slice(&self.data[offset..offset + read]);
        }
        if self.set_cancelled_after_read == Some(self.reads) {
            self.cancelled.set(true);
        }
        if self.return_error_on_read == Some(self.reads) {
            return Err(QvrpReadAtError);
        }
        Ok(read)
    }
}

fn entry_digest(bytes: &[u8]) -> String {
    hex::encode(
        digest_hash_frame(
            REPRESENTATION_ENTRY_ID,
            &[
                HashField {
                    id: 1,
                    value: HashFieldValue::AsciiId("QV-REPRESENTATION-ENTRY-BYTES-v1"),
                },
                HashField {
                    id: 2,
                    value: HashFieldValue::Uint64(bytes.len() as u64),
                },
                HashField {
                    id: 3,
                    value: HashFieldValue::Octets(bytes),
                },
            ],
        )
        .expect("representation entry QVHF"),
    )
}

fn entry(digest_value: &str, length: u64, logical_name: &str) -> Value {
    json!({
        "digest": {
            "digestAlgorithm": "QV-DIGEST-SHA3-512-v1",
            "digestValue": digest_value,
            "objectType": "representation-entry"
        },
        "length": length,
        "logicalName": logical_name,
        "mediaType": null
    })
}

fn manifest(entries: Vec<Value>) -> Value {
    json!({
        "entries": entries,
        "profile": "QV-PRIVATE-REPRESENTATION-v1",
        "salt": "a5".repeat(32),
        "schema": "quantum-vault-private-representation-manifest/v3",
        "version": 3
    })
}

fn validate(
    source: &mut Source,
) -> Result<qvault_core::carrier::QvrpValidationResult, CarrierErrorCode> {
    let cancelled = Rc::clone(&source.cancelled);
    validate_qvrp_read_at(source, || cancelled.get()).map_err(|error| error.code())
}

#[test]
fn read_at_validation_matches_the_whole_buffer_metadata_without_releasing_entries() {
    let bytes = fixture();
    let whole = read_qvrp(&bytes).expect("whole-buffer QVRP");
    let mut source = Source::new(bytes.clone());
    let streamed = validate(&mut source).expect("streamed QVRP");

    assert_eq!(streamed.entry_count, 1);
    assert_eq!(streamed.aggregate_entry_bytes, 3);
    assert_eq!(streamed.total_byte_length, bytes.len() as u64);
    assert_eq!(streamed.manifest_bytes, whole.manifest_bytes);
    assert_eq!(streamed.manifest_digest, whole.manifest_digest);
    assert_eq!(streamed.manifest, whole.manifest);
    assert!(!streamed.conforming_bytes_enabled);
    assert!(!streamed.operationally_enabled);
    assert!(!streamed.production_eligible);
    assert!(!streamed.release_eligible);
    assert_eq!(streamed.status, "exploratory-disabled");
    assert!(source.maximum_requested <= QVRP_READ_MAXIMUM_BYTES);
}

#[test]
fn exact_empty_and_two_entry_vector_matches_the_frozen_javascript_evidence() {
    let empty = [];
    let three = [0x00, 0x80, 0xff];
    let empty_digest = entry_digest(&empty);
    let three_digest = entry_digest(&three);
    assert_eq!(
        empty_digest,
        "3b0f5f215a75ad38b376c90d7f2f1d222ec07d7b84307eca6b6086c54f411ff98bf95839c0d26a1b9058b3277a7f5e09aa9747c9175321352851a71c07553a09"
    );
    assert_eq!(
        three_digest,
        "362f4ce2522fb8c12256c9375a1dda4b3042ca80c7feb781e12d7ede0b10fde385286fa642a737e323ef03044d2f7f19d05fb134401193e7bf2ee22135f2e3e6"
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let bytes = fs::read(
        root.join("tests/data/corpus/v3/m2/structural-readers/qvrp-stream-multi-positive.qvrp"),
    )
    .expect("frozen JS multi-entry QVRP corpus vector");
    assert_eq!(bytes.len(), 815);
    assert_eq!(
        sha3_512_hex(&bytes),
        "4c45d21e8712d259f015642f52b39517cc2858d278f544bc7b9da49d6e55d5a70101cf21d1eea53e1a184b83d7b7551c77d653333f13a1176ae62353b546f693"
    );
    let mut source = Source::new(bytes);
    let streamed = validate(&mut source).expect("frozen JS QVRP vector");
    assert_eq!(streamed.entry_count, 2);
    assert_eq!(streamed.aggregate_entry_bytes, 3);
    assert_eq!(
        hex::encode(streamed.manifest_digest),
        "724d3e82641bdfe70fd15b51de5e39addec6d82202cdb8d8dfbc34f0c780e641c091f4922a4bb01cf7f1bc795282584fd8c8a13d0948cb254428a31140eee819"
    );
    assert!(source.maximum_requested <= QVRP_READ_MAXIMUM_BYTES);
}

#[test]
fn short_and_zero_reads_fail_as_staging_errors_without_retry() {
    for maximum_chunk in [0, 3] {
        let mut source = Source::new(fixture());
        source.maximum_chunk = maximum_chunk;
        assert_eq!(validate(&mut source), Err(CarrierErrorCode::StagingFailed));
        assert_eq!(source.reads, 1);
        assert!(source.maximum_requested <= QVRP_READ_MAXIMUM_BYTES);
    }
}

#[test]
fn zero_length_manifest_is_format_invalid_before_any_body_read() {
    let mut bytes = vec![0_u8; 32];
    bytes[..4].copy_from_slice(b"QVRP");
    bytes[4..6].copy_from_slice(&1_u16.to_be_bytes());
    bytes[12..16].copy_from_slice(&1_u32.to_be_bytes());
    let mut source = Source::new(bytes);

    assert_eq!(validate(&mut source), Err(CarrierErrorCode::FormatInvalid));
    assert_eq!(source.reads, 1, "the malformed body must not be read");
}

#[test]
fn cancellation_after_manifest_validation_precedes_body_read() {
    let mut source = Source::new(fixture());
    let polls = Cell::new(0_usize);
    let result = validate_qvrp_read_at(&mut source, || {
        let next = polls.get() + 1;
        polls.set(next);
        next == 6
    })
    .map_err(|error| error.code());

    assert_eq!(result, Err(CarrierErrorCode::Cancelled));
    assert_eq!(polls.get(), 6);
    assert_eq!(source.reads, 2, "no entry prefix or bytes may be read");
}

#[test]
fn entry_prefix_entry_bytes_and_exact_eof_tamper_fail_closed() {
    let original = fixture();
    let manifest_length = u32::from_be_bytes(original[8..12].try_into().unwrap()) as usize;
    let prefix_offset = 24 + manifest_length;

    let mut prefix_tamper = original.clone();
    prefix_tamper[prefix_offset + 7] ^= 1;
    assert_eq!(
        validate(&mut Source::new(prefix_tamper)),
        Err(CarrierErrorCode::FormatInvalid)
    );

    let mut entry_tamper = original.clone();
    *entry_tamper.last_mut().unwrap() ^= 1;
    assert_eq!(
        validate(&mut Source::new(entry_tamper)),
        Err(CarrierErrorCode::FixityFailed)
    );

    let mut hidden_trailing = original.clone();
    hidden_trailing.push(0xa5);
    let mut source = Source::new(hidden_trailing);
    source.reported_length = original.len() as u64;
    assert_eq!(validate(&mut source), Err(CarrierErrorCode::FormatInvalid));

    let mut truncated = original.clone();
    truncated.pop();
    let mut source = Source::new(truncated);
    source.reported_length = original.len() as u64;
    assert_eq!(validate(&mut source), Err(CarrierErrorCode::StagingFailed));
}

fn maximum_geometry() -> (Vec<u8>, Vec<u8>, [u8; 8], u64) {
    let digest = "00".repeat(64);
    let mut entry_length = QVRP_WIRE_MAXIMUM_BYTES - 512;
    let manifest_bytes = loop {
        let candidate = canonicalize_json_to_bytes(&manifest(vec![entry(
            &digest,
            entry_length,
            "maximum.bin",
        )]))
        .expect("maximum manifest");
        let next = QVRP_WIRE_MAXIMUM_BYTES - 24 - candidate.len() as u64 - 8;
        if next == entry_length {
            break candidate;
        }
        entry_length = next;
    };
    let mut header = vec![0_u8; 24];
    header[..4].copy_from_slice(b"QVRP");
    header[4..6].copy_from_slice(&1_u16.to_be_bytes());
    header[8..12].copy_from_slice(&(manifest_bytes.len() as u32).to_be_bytes());
    header[12..16].copy_from_slice(&1_u32.to_be_bytes());
    header[16..24].copy_from_slice(&entry_length.to_be_bytes());
    (
        header,
        manifest_bytes,
        entry_length.to_be_bytes(),
        entry_length,
    )
}

struct MaximumSource {
    body_offset: u64,
    body_reads: usize,
    cancelled: Rc<Cell<bool>>,
    header: Vec<u8>,
    manifest: Vec<u8>,
    maximum_requested: usize,
    prefix: [u8; 8],
    reads: usize,
}

impl QvrpReadAt for MaximumSource {
    fn total_byte_length(&self) -> u64 {
        QVRP_WIRE_MAXIMUM_BYTES
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, QvrpReadAtError> {
        self.reads += 1;
        self.maximum_requested = self.maximum_requested.max(output.len());
        let bytes = if offset == 0 {
            self.header.as_slice()
        } else if offset == self.header.len() as u64 {
            self.manifest.as_slice()
        } else if offset == (self.header.len() + self.manifest.len()) as u64 {
            self.prefix.as_slice()
        } else if offset == self.body_offset {
            self.body_reads += 1;
            output.fill(0);
            self.cancelled.set(true);
            return Ok(output.len());
        } else {
            return Err(QvrpReadAtError);
        };
        if bytes.len() != output.len() {
            return Err(QvrpReadAtError);
        }
        output.copy_from_slice(bytes);
        Ok(bytes.len())
    }
}

#[test]
fn cap_plus_one_fails_without_read_and_exact_maximum_reaches_one_bounded_body_read() {
    let mut over_cap = Source::new(Vec::new());
    over_cap.reported_length = QVRP_WIRE_MAXIMUM_BYTES + 1;
    assert_eq!(
        validate(&mut over_cap),
        Err(CarrierErrorCode::ResourceLimit)
    );
    assert_eq!(over_cap.reads, 0);

    let (header, manifest, prefix, _) = maximum_geometry();
    let cancelled = Rc::new(Cell::new(false));
    let body_offset = (header.len() + manifest.len() + prefix.len()) as u64;
    let mut exact_maximum = MaximumSource {
        body_offset,
        body_reads: 0,
        cancelled: Rc::clone(&cancelled),
        header,
        manifest,
        maximum_requested: 0,
        prefix,
        reads: 0,
    };
    assert_eq!(
        validate_qvrp_read_at(&mut exact_maximum, || cancelled.get()).map_err(|error| error.code()),
        Err(CarrierErrorCode::Cancelled)
    );
    assert_eq!(exact_maximum.reads, 4);
    assert_eq!(exact_maximum.body_reads, 1);
    assert!(exact_maximum.maximum_requested <= QVRP_READ_MAXIMUM_BYTES);
}

#[test]
fn cancellation_is_polled_before_and_after_each_bounded_read() {
    let mut before_read = Source::new(fixture());
    before_read.cancelled.set(true);
    assert_eq!(validate(&mut before_read), Err(CarrierErrorCode::Cancelled));
    assert_eq!(before_read.reads, 0);

    let mut during_read = Source::new(fixture());
    during_read.set_cancelled_after_read = Some(2);
    assert_eq!(validate(&mut during_read), Err(CarrierErrorCode::Cancelled));
    assert_eq!(during_read.reads, 2);
    assert!(during_read.maximum_requested <= QVRP_READ_MAXIMUM_BYTES);

    let mut read_error = Source::new(fixture());
    read_error.return_error_on_read = Some(1);
    assert_eq!(
        validate(&mut read_error),
        Err(CarrierErrorCode::StagingFailed)
    );
    assert_eq!(read_error.reads, 1);

    let mut cancelled_error = Source::new(fixture());
    cancelled_error.return_error_on_read = Some(1);
    cancelled_error.set_cancelled_after_read = Some(1);
    assert_eq!(
        validate(&mut cancelled_error),
        Err(CarrierErrorCode::Cancelled)
    );
    assert_eq!(cancelled_error.reads, 1);
}

#[test]
fn manifest_depth_and_trie_collision_rules_match_the_frozen_javascript_profile() {
    let digest = "00".repeat(64);
    for names in [["a", "a/b"], ["A", "a"]] {
        let bytes = canonicalize_json_to_bytes(&manifest(vec![
            entry(&digest, 0, names[0]),
            entry(&digest, 0, names[1]),
        ]))
        .expect("collision manifest");
        assert_eq!(
            read_representation_manifest(&bytes).map_err(|error| error.code()),
            Err(CarrierErrorCode::FormatInvalid)
        );
    }

    let mut too_deep = manifest(vec![entry(&digest, 0, "a")]);
    too_deep["entries"][0]["digest"]["digestValue"] = json!({"nested": null});
    let bytes = canonicalize_json_to_bytes(&too_deep).expect("over-depth manifest");
    assert_eq!(
        read_representation_manifest(&bytes).map_err(|error| error.code()),
        Err(CarrierErrorCode::ResourceLimit)
    );
}
