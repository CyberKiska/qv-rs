//! The Rust creator against the seeded transparent creation KAT that the JavaScript creator
//! wrote (`docs/schema/corpus/v3/m2/creation/transparent.kat.json`): for the same seeded test
//! stream and source, every capsule and the pin are byte-identical, and every random draw has
//! the same size and order. The stream lives here, in test code only.
use std::cell::RefCell;
use std::path::Path;

use qvault_core::hash::{sha3_512, sha3_512_hex};
use qvault_core::v3::create::{create_transparent_kit, CreationEntry, MAXIMUM_SOURCE_BYTES};
use qvault_core::v3::m2::{
    audit_transparent_capsule, M2Error, M2ErrorCode, M2Result, RecoveryIntent,
};
use serde_json::Value;

fn kat() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/corpus/v3/m2/creation/transparent.kat.json");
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

#[test]
fn rust_creates_every_seeded_transparent_kit_byte_for_byte() {
    let kat = kat();
    assert_eq!(kat["format"], "quantum-vault-v31-creation-kat/v1");
    for case in kat["cases"].as_array().unwrap() {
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
                    media_type: entry["mediaType"].as_str().unwrap(),
                    bytes: &bytes[offset - length..offset],
                }
            })
            .collect();
        let seed = hex::decode(case["seedHex"].as_str().unwrap()).unwrap();
        let mut stream = TestStream {
            seed,
            counter: 0,
            pool: Vec::new(),
        };
        let draws = RefCell::new(Vec::new());
        let kit = create_transparent_kit(
            case["archiveStateProfileId"].as_str().unwrap(),
            case["threshold"].as_u64().unwrap() as u8,
            case["capsules"].as_u64().unwrap() as u8,
            &entries,
            |output: &mut [u8]| {
                draws.borrow_mut().push(output.len());
                stream.read(output);
                Ok(())
            },
            || false,
        )
        .unwrap_or_else(|error| panic!("{id}: {error}"));
        let expected_draws: Vec<usize> = case["drawBytes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_u64().unwrap() as usize)
            .collect();
        assert_eq!(draws.into_inner(), expected_draws, "{id} draws");
        assert_eq!(
            String::from_utf8(kit.recovery_intent.clone()).unwrap(),
            case["pin"],
            "{id} pin"
        );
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

#[test]
fn creation_refuses_unusable_requests_before_any_random_draw() {
    let bytes = vec![7_u8; 100];
    let one = [CreationEntry {
        logical_name: "recovered.bin",
        media_type: "application/octet-stream",
        bytes: &bytes,
    }];
    let two = [
        CreationEntry {
            logical_name: "a.bin",
            media_type: "application/octet-stream",
            bytes: &bytes,
        },
        CreationEntry {
            logical_name: "b.bin",
            media_type: "application/octet-stream",
            bytes: &bytes,
        },
    ];
    let large = vec![0_u8; MAXIMUM_SOURCE_BYTES + 1];
    let oversized = [CreationEntry {
        logical_name: "recovered.bin",
        media_type: "application/octet-stream",
        bytes: &large,
    }];
    let refused = |profile: &str, t: u8, n: u8, entries: &[CreationEntry<'_>]| {
        create_transparent_kit(
            profile,
            t,
            n,
            entries,
            |_: &mut [u8]| -> M2Result<()> { panic!("random drawn") },
            || false,
        )
        .map(drop)
        .unwrap_err()
        .code()
    };
    let default = "QV-ARCHIVE-STATE-v1";
    assert_eq!(refused(default, 1, 3, &one), M2ErrorCode::FormatInvalid);
    assert_eq!(refused(default, 3, 3, &one), M2ErrorCode::FormatInvalid);
    assert_eq!(refused(default, 2, 17, &one), M2ErrorCode::FormatInvalid);
    assert_eq!(refused(default, 2, 3, &two), M2ErrorCode::FormatInvalid);
    assert_eq!(refused(default, 2, 3, &[]), M2ErrorCode::FormatInvalid);
    assert_eq!(
        refused(default, 2, 3, &oversized),
        M2ErrorCode::ResourceLimit
    );
    assert_eq!(
        refused("QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1", 2, 3, &one),
        M2ErrorCode::UnsupportedSuite
    );
    // A randomness failure and a cancellation stop creation and return their own class.
    let failed = create_transparent_kit(
        default,
        2,
        3,
        &one,
        |_: &mut [u8]| Err(M2Error::new(M2ErrorCode::ProviderFailure)),
        || false,
    );
    assert_eq!(
        failed.map(drop).unwrap_err().code(),
        M2ErrorCode::ProviderFailure
    );
    let cancelled = create_transparent_kit(default, 2, 3, &one, |_: &mut [u8]| Ok(()), || true);
    assert_eq!(
        cancelled.map(drop).unwrap_err().code(),
        M2ErrorCode::Cancelled
    );
    // A multi-entry tree needs 2 to 16 entries in ascending order and one spelling per directory.
    let multi = "QV-PERSONAL-MULTI-ENTRY-v1";
    assert_eq!(refused(multi, 2, 3, &one), M2ErrorCode::ResourceLimit);
    let names: Vec<String> = (0..17).map(|index| format!("f{index:02}.bin")).collect();
    let many: Vec<CreationEntry<'_>> = names
        .iter()
        .map(|name| CreationEntry {
            logical_name: name,
            media_type: "application/octet-stream",
            bytes: &bytes,
        })
        .collect();
    assert_eq!(refused(multi, 2, 3, &many), M2ErrorCode::ResourceLimit);
    let mixed_case = [
        CreationEntry {
            logical_name: "Docs/a.txt",
            media_type: "text/plain",
            bytes: &bytes,
        },
        CreationEntry {
            logical_name: "docs/b.txt",
            media_type: "text/plain",
            bytes: &bytes,
        },
    ];
    assert_eq!(
        refused(multi, 2, 3, &mixed_case),
        M2ErrorCode::FormatInvalid
    );
    let unsafe_name = [CreationEntry {
        logical_name: "../escape.bin",
        media_type: "application/octet-stream",
        bytes: &bytes,
    }];
    assert_eq!(
        refused(default, 2, 3, &unsafe_name),
        M2ErrorCode::FormatInvalid
    );
    let unordered = [
        CreationEntry {
            logical_name: "b.bin",
            media_type: "application/octet-stream",
            bytes: &bytes,
        },
        CreationEntry {
            logical_name: "a.bin",
            media_type: "application/octet-stream",
            bytes: &bytes,
        },
    ];
    assert_eq!(refused(multi, 2, 3, &unordered), M2ErrorCode::FormatInvalid);
    // A media type the representation profile refuses fails at the QVRP readback, after the draws.
    let bad_media = [CreationEntry {
        logical_name: "recovered.bin",
        media_type: "not a media type",
        bytes: &bytes,
    }];
    let result = create_transparent_kit(
        default,
        2,
        3,
        &bad_media,
        |output: &mut [u8]| {
            output.fill(1);
            Ok(())
        },
        || false,
    );
    assert_eq!(
        result.map(drop).unwrap_err().code(),
        M2ErrorCode::FormatInvalid
    );
}
