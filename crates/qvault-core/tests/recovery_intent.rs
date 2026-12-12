use std::fs;
use std::path::PathBuf;

use qvault_core::archive_objects::TypedReference;
use qvault_core::carrier::{verify_qvic, CarrierErrorCode, RecoveryIntent};
use qvault_core::hash::sha3_512;
use serde_json::{json, Value};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/recovery-intent")
}

fn typed(value: &Value) -> TypedReference {
    TypedReference {
        digest_algorithm: value["digestAlgorithm"].as_str().unwrap().to_owned(),
        digest_value: value["digestValue"].as_str().unwrap().to_owned(),
        object_type: value["objectType"].as_str().unwrap().to_owned(),
    }
}

#[test]
fn shared_intent_bytes_and_same_state_capsules_match_the_closed_contract() {
    let index: Value =
        serde_json::from_slice(&fs::read(root().join("index.json")).unwrap()).unwrap();
    assert_eq!(
        index["maximumPortableBytes"],
        RecoveryIntent::MAXIMUM_ENCODED_BYTES
    );
    for vector in index["vectors"].as_array().unwrap() {
        let bytes = fs::read(root().join(vector["file"].as_str().unwrap())).unwrap();
        assert_eq!(
            hex::encode(sha3_512(&bytes)),
            vector["sha3_512"].as_str().unwrap()
        );
        match vector["kind"].as_str().unwrap() {
            "intent" => {
                let result = RecoveryIntent::from_canonical_json(&bytes, || false);
                if vector["outcome"] == "positive" {
                    let intent = result.unwrap();
                    assert_eq!(intent.to_canonical_json(|| false).unwrap(), bytes);
                    let expected = if vector["id"] == "replacement-pin" {
                        &index["replacementCohortRef"]
                    } else {
                        &index["expectedCohortRef"]
                    };
                    assert_eq!(intent.expected_cohort_ref(), typed(expected));
                } else {
                    assert_eq!(result.unwrap_err().code(), CarrierErrorCode::Unanchored);
                    assert_eq!(vector["publicErrorClass"], "unanchored");
                    assert_eq!(vector["sealedPublicErrorClass"], "unanchored");
                }
            }
            "capsule" => {
                // These are identity-checked replacement distributions, not
                // framing failures that could mask a missing stage-10 pin.
                let verified = verify_qvic(&bytes, || false).unwrap();
                assert!(verified.stage9_eligible);
                let roots = verified.closure.qvcl.closure.object.value["requiredRoots"]
                    .as_array()
                    .unwrap();
                let state = roots.iter().find(|value| value["role"] == "state").unwrap();
                assert_eq!(
                    state["reference"],
                    index["expectedResult"]["anchoredStateRef"]
                );
                assert_ne!(
                    verified.capsule.descriptor["cohortRef"],
                    index["expectedCohortRef"]
                );
            }
            kind => panic!("unhandled recovery-intent vector kind: {kind}"),
        }
    }
}

#[test]
fn canonical_import_is_a_snapshot_and_export_reimports_the_exact_pin() {
    let mut bytes = fs::read(root().join("original-pin.json")).unwrap();
    let original = bytes.clone();
    let intent = RecoveryIntent::from_canonical_json(&bytes, || false).unwrap();
    bytes.fill(0xff);
    assert_eq!(intent.to_canonical_json(|| false).unwrap(), original);

    let mut reference = intent.expected_cohort_ref();
    let snapshot = RecoveryIntent::from_deployment_local_cohort_reference(&reference).unwrap();
    reference.digest_value = "00".repeat(64);
    assert_eq!(snapshot.to_canonical_json(|| false).unwrap(), original);
    let debug = format!("{snapshot:?}");
    assert!(!debug.contains(&intent.expected_cohort_ref().digest_value));
    assert!(debug.contains("REDACTED"));

    reference.object_type = "archive-state".to_owned();
    assert_eq!(
        RecoveryIntent::from_deployment_local_cohort_reference(&reference)
            .unwrap_err()
            .code(),
        CarrierErrorCode::Unanchored
    );
}

#[test]
fn malformed_shapes_and_escaped_aliases_never_become_a_pin() {
    let value: Value =
        serde_json::from_slice(&fs::read(root().join("original-pin.json")).unwrap()).unwrap();
    for invalid in [
        Value::Null,
        json!([]),
        json!(false),
        json!(1),
        json!("pin"),
        json!({"expectedCohortRef": null}),
        json!({"expectedCohortRef": []}),
    ] {
        assert_eq!(
            RecoveryIntent::from_canonical_json(&serde_json::to_vec(&invalid).unwrap(), || false)
                .unwrap_err()
                .code(),
            CarrierErrorCode::Unanchored
        );
    }
    let reference = serde_json::to_string(&value["expectedCohortRef"]).unwrap();
    let duplicate =
        format!("{{\"expectedCohortRef\":{reference},\"\\u0065xpectedCohortRef\":{reference}}}");
    assert_eq!(
        RecoveryIntent::from_canonical_json(duplicate.as_bytes(), || false)
            .unwrap_err()
            .code(),
        CarrierErrorCode::Unanchored
    );
    let escaped = serde_json::to_string(&value)
        .unwrap()
        .replace("expectedCohortRef", "\\u0065xpectedCohortRef");
    assert_eq!(
        RecoveryIntent::from_canonical_json(escaped.as_bytes(), || false)
            .unwrap_err()
            .code(),
        CarrierErrorCode::Unanchored
    );
    for length in [4_096, 4_097, 65_536] {
        assert_eq!(
            RecoveryIntent::from_canonical_json(&vec![0xff; length], || false)
                .unwrap_err()
                .code(),
            CarrierErrorCode::Unanchored
        );
    }
}

#[test]
fn deep_archive_pins_round_trip_and_qvic_refuses_a_sealed_carrier_or_extra_slot() {
    use qvault_core::carrier::{verify_qvic_for_carrier, QvicCarrier, QvspParticipantBinding};
    let deep = root().parent().unwrap().join("deep-archive");
    let pin = fs::read(deep.join("positive-pin.json")).unwrap();
    let intent = RecoveryIntent::from_canonical_json(&pin, || false).unwrap();
    assert!(intent.requires_deep_archive());
    assert_eq!(intent.to_canonical_json(|| false).unwrap(), pin);
    let mut fields: Value = serde_json::from_slice(&pin).unwrap();
    for invalid in [Value::Null, json!("QV-ARCHIVE-STATE-v1"), json!("unknown")] {
        fields["expectedArchiveStateProfileId"] = invalid;
        assert_eq!(
            RecoveryIntent::from_canonical_json(&serde_json::to_vec(&fields).unwrap(), || false)
                .unwrap_err()
                .code(),
            CarrierErrorCode::Unanchored
        );
    }
    let capsule = fs::read(deep.join("positive-0.qvct")).unwrap();
    let inner = &capsule[16..];
    let verified = verify_qvic(inner, || false).unwrap();
    assert!(verified.stage9_eligible);
    let trace = &verified.ordered_join_trace;
    assert_eq!(&trace[14..17], ["12.1", "12.2", "12.3"]);
    let index: Value = serde_json::from_slice(&fs::read(deep.join("index.json")).unwrap()).unwrap();
    let attempts = trace.iter().position(|step| step == "12.3").unwrap() + 1;
    for vector in index["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["outcome"] == "negative")
    {
        assert_eq!(vector["expectedWorkCount"], attempts);
        assert_eq!(
            vector["workCountUnit"],
            "stage-9-join-attempts-through-first-refusal"
        );
    }
    let sealed = QvicCarrier::Sealed(QvspParticipantBinding {
        participant_binding_kind: 0,
        participant_set_reference_digest: [0; 64],
        participant_id: [0; 32],
    });
    assert_eq!(
        verify_qvic_for_carrier(inner, sealed, || false)
            .unwrap_err()
            .code(),
        CarrierErrorCode::PolicyIneligible
    );
    for name in ["extra-slot-0.qvct", "unequal-0.qvct"] {
        let invalid = fs::read(deep.join(name)).unwrap();
        assert_eq!(
            verify_qvic(&invalid[16..], || false).unwrap_err().code(),
            CarrierErrorCode::PolicyIneligible
        );
    }
}

#[test]
fn cancellation_aborts_import_and_export_without_mutating_the_snapshot() {
    let bytes = fs::read(root().join("original-pin.json")).unwrap();
    for at in [1, 2] {
        let mut calls = 0;
        let result = RecoveryIntent::from_canonical_json(&bytes, || {
            calls += 1;
            calls == at
        });
        assert_eq!(result.unwrap_err().code(), CarrierErrorCode::Cancelled);
    }
    let intent = RecoveryIntent::from_canonical_json(&bytes, || false).unwrap();
    for at in [1, 2, 3] {
        let mut calls = 0;
        let result = intent.to_canonical_json(|| {
            calls += 1;
            calls == at
        });
        assert_eq!(result.unwrap_err().code(), CarrierErrorCode::Cancelled);
    }
    assert_eq!(intent.to_canonical_json(|| false).unwrap(), bytes);
}

#[test]
fn personal_threshold_vectors_bind_the_profile_and_equal_recovery_thresholds() {
    let fixture = root().parent().unwrap().join("personal-threshold");
    let index: Value =
        serde_json::from_slice(&fs::read(fixture.join("index.json")).unwrap()).unwrap();
    for vector in index["vectors"].as_array().unwrap() {
        let name = vector["file"].as_str().unwrap();
        let bytes = fs::read(fixture.join(name)).unwrap();
        assert_eq!(
            hex::encode(sha3_512(&bytes)),
            vector["sha3_512"].as_str().unwrap()
        );
        if name.ends_with(".json") {
            let intent = RecoveryIntent::from_canonical_json(&bytes, || false).unwrap();
            assert!(intent.requires_transparent_carriers() && intent.requires_distinct_inputs());
            assert!(!intent.requires_deep_archive());
            assert_eq!(intent.to_canonical_json(|| false).unwrap(), bytes);
            continue;
        }
        let checked = verify_qvic(&bytes[16..], || false);
        if vector["outcome"] == "positive" {
            let verified = checked.unwrap();
            assert_eq!(verified.ordered_join_trace[16], "12.3");
        } else {
            assert_eq!(
                checked.unwrap_err().code(),
                CarrierErrorCode::PolicyIneligible
            );
            assert_eq!(vector["expectedWorkCount"], 17);
        }
    }
}

#[test]
fn inventory_vectors_authenticate_the_listed_cohort_against_the_pinned_root() {
    let fixture = root().parent().unwrap().join("inventory");
    let index: Value =
        serde_json::from_slice(&fs::read(fixture.join("index.json")).unwrap()).unwrap();
    let vectors = index["vectors"].as_array().unwrap();
    for vector in vectors {
        let name = vector["file"].as_str().unwrap();
        let bytes = fs::read(fixture.join(name)).unwrap();
        assert_eq!(
            hex::encode(sha3_512(&bytes)),
            vector["sha3_512"].as_str().unwrap()
        );
        if name.ends_with(".json") {
            let intent = RecoveryIntent::from_canonical_json(&bytes, || false).unwrap();
            assert!(intent.requires_transparent_carriers() && intent.requires_distinct_inputs());
            assert_eq!(intent.to_canonical_json(|| false).unwrap(), bytes);
            continue;
        }
        let checked = verify_qvic(&bytes[16..], || false);
        if vector["outcome"] == "positive" {
            let verified = checked.unwrap();
            let trace = &verified.ordered_join_trace;
            assert_eq!(trace.last().unwrap(), "20.4", "{name}");
            for negative in vectors.iter().filter(|v| v["failingSubcheck"].is_string()) {
                let position = trace
                    .iter()
                    .position(|label| *label == negative["failingSubcheck"])
                    .unwrap();
                assert_eq!(negative["expectedWorkCount"], position + 1);
            }
        } else {
            assert_eq!(
                checked.unwrap_err().code().as_str(),
                vector["publicErrorClass"].as_str().unwrap(),
                "{name}"
            );
        }
    }
}
