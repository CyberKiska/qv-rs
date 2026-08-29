use std::cell::Cell;

use qvault_core::manifest::jcs::canonicalize_json_to_bytes;
use qvault_core::manifest::strict_json::parse_json_bytes_strict;
use qvault_core::v3::qenc::{
    read_envelope_frame, recover_authenticated_dek, with_authenticated_payload,
    ExpectedQencIdentities, RecoveryErrorCode, SlotCandidate,
};
use serde_json::Value;

const COMPOSITION_BYTES: &[u8] = include_bytes!("data/corpus/v3/crypto-suite/composition.kat.json");
const SLOT_ID: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn corpus() -> Value {
    parse_json_bytes_strict(COMPOSITION_BYTES).expect("strict composition corpus")
}

fn bytes(section: &str, name: &str) -> Vec<u8> {
    hex::decode(corpus()[section][name].as_str().unwrap()).expect("lowercase corpus hex")
}

fn fixed<const N: usize>(section: &str, name: &str) -> [u8; N] {
    bytes(section, name).try_into().unwrap()
}

fn identities() -> ExpectedQencIdentities {
    ExpectedQencIdentities {
        envelope: fixed("expected", "envelopeId"),
        payload: fixed("expected", "payloadId"),
    }
}

fn candidate<'a>(secret: &'a [u8; 32]) -> SlotCandidate<'a> {
    SlotCandidate {
        slot_id: SLOT_ID,
        slot_secret: secret,
    }
}

fn envelope_frame(document: &Value) -> Vec<u8> {
    let document = canonicalize_json_to_bytes(document).unwrap();
    let mut frame = Vec::with_capacity(12 + document.len());
    frame.extend_from_slice(b"QVEN");
    frame.extend_from_slice(&1_u16.to_be_bytes());
    frame.extend_from_slice(&0_u16.to_be_bytes());
    frame.extend_from_slice(&u32::try_from(document.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(&document);
    frame
}

fn authenticated_dek() -> qvault_core::v3::qenc::AuthenticatedDek {
    let secret = fixed::<32>("inputs", "recoverySecret");
    recover_authenticated_dek(
        &bytes("expected", "envelopeFrameHex"),
        identities(),
        &[candidate(&secret)],
        || true,
        || false,
    )
    .expect("authenticated KAT slot")
}

#[test]
fn rust_recovers_and_releases_the_shared_kat_only_after_all_checks() {
    let authenticated = authenticated_dek();
    let validation_called = Cell::new(false);
    let authorization_called = Cell::new(false);
    let consumption_called = Cell::new(false);
    let plaintext = with_authenticated_payload(
        &authenticated,
        &bytes("expected", "payloadFrameHex"),
        |candidate, header| {
            validation_called.set(true);
            assert_eq!(header.plaintext_length, candidate.len() as u64);
            candidate == bytes("inputs", "plaintextHex")
        },
        |_| {
            assert!(validation_called.get());
            authorization_called.set(true);
            true
        },
        |candidate, info| {
            assert!(authorization_called.get());
            consumption_called.set(true);
            assert_eq!(info.envelope_identity, identities().envelope);
            assert_eq!(info.payload_identity, identities().payload);
            candidate.to_vec()
        },
        || false,
    )
    .expect("authenticated plaintext release");
    assert_eq!(plaintext, bytes("inputs", "plaintextHex"));
    assert!(consumption_called.get());
    assert!(format!("{authenticated:?}").contains("[REDACTED]"));
    assert!(!format!("{authenticated:?}").contains(&hex::encode(fixed::<32>("inputs", "dek"))));
}

#[test]
fn wrong_secret_and_slot_tag_tamper_never_create_an_authenticated_handle() {
    let wrong_secret = [0x42_u8; 32];
    assert_eq!(
        recover_authenticated_dek(
            &bytes("expected", "envelopeFrameHex"),
            identities(),
            &[candidate(&wrong_secret)],
            || true,
            || false,
        )
        .expect_err("wrong recovery secret")
        .code(),
        RecoveryErrorCode::SlotNotOpened
    );

    let original = read_envelope_frame(&bytes("expected", "envelopeFrameHex"), || false).unwrap();
    let mut document = original.document;
    document["slotSetTag"] = Value::String("00".repeat(32));
    let altered = envelope_frame(&document);
    let altered_identity = read_envelope_frame(&altered, || false)
        .unwrap()
        .identity
        .digest;
    let secret = fixed::<32>("inputs", "recoverySecret");
    assert_eq!(
        recover_authenticated_dek(
            &altered,
            ExpectedQencIdentities {
                envelope: altered_identity,
                payload: identities().payload,
            },
            &[candidate(&secret)],
            || true,
            || false,
        )
        .expect_err("slot tag tamper")
        .code(),
        RecoveryErrorCode::SlotAuthenticationFailed
    );
}

#[test]
fn external_fixity_and_secret_policy_fail_before_secret_work() {
    let secret = fixed::<32>("inputs", "recoverySecret");
    let authorized = Cell::new(false);
    let mut wrong = identities();
    wrong.envelope[0] ^= 1;
    assert_eq!(
        recover_authenticated_dek(
            &bytes("expected", "envelopeFrameHex"),
            wrong,
            &[candidate(&secret)],
            || {
                authorized.set(true);
                true
            },
            || false,
        )
        .expect_err("untrusted envelope identity")
        .code(),
        RecoveryErrorCode::FixityFailed
    );
    assert!(!authorized.get());

    assert_eq!(
        recover_authenticated_dek(
            &bytes("expected", "envelopeFrameHex"),
            identities(),
            &[candidate(&secret)],
            || false,
            || false,
        )
        .expect_err("secret work denied")
        .code(),
        RecoveryErrorCode::PolicyIneligible
    );
}

#[test]
fn representation_and_release_policy_fail_without_plaintext_consumption() {
    let authenticated = authenticated_dek();
    let authorized = Cell::new(false);
    let consumed = Cell::new(false);
    assert_eq!(
        with_authenticated_payload(
            &authenticated,
            &bytes("expected", "payloadFrameHex"),
            |_, _| false,
            |_| {
                authorized.set(true);
                true
            },
            |_, _| consumed.set(true),
            || false,
        )
        .expect_err("representation rejected")
        .code(),
        RecoveryErrorCode::RepresentationInvalid
    );
    assert!(!authorized.get());
    assert!(!consumed.get());

    assert_eq!(
        with_authenticated_payload(
            &authenticated,
            &bytes("expected", "payloadFrameHex"),
            |_, _| true,
            |_| false,
            |_, _| consumed.set(true),
            || false,
        )
        .expect_err("plaintext release denied")
        .code(),
        RecoveryErrorCode::PolicyIneligible
    );
    assert!(!consumed.get());
}

#[test]
fn cancellation_is_normalized_and_releases_nothing() {
    let secret = fixed::<32>("inputs", "recoverySecret");
    let error = recover_authenticated_dek(
        &bytes("expected", "envelopeFrameHex"),
        identities(),
        &[candidate(&secret)],
        || true,
        || true,
    )
    .expect_err("cancelled parse");
    assert_eq!(error.code(), RecoveryErrorCode::Cancelled);
    assert_eq!(error.to_string(), "V3 recovery work was cancelled");
    assert!(!error.to_string().contains("secret"));
}

#[test]
fn candidate_count_above_frozen_limit_is_a_resource_error_before_candidate_use() {
    let secret = fixed::<32>("inputs", "recoverySecret");
    let candidates = (0..65).map(|_| candidate(&secret)).collect::<Vec<_>>();
    assert_eq!(
        recover_authenticated_dek(
            &bytes("expected", "envelopeFrameHex"),
            identities(),
            &candidates,
            || true,
            || false,
        )
        .expect_err("65 candidates exceed the frozen limit")
        .code(),
        RecoveryErrorCode::ResourceLimit
    );
}
