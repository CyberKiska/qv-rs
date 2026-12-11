//! Resharing a personal transparent threshold archive in Rust: the successor cohort recovers
//! the same entries from every planned subset, and the continuity record reads back under both
//! pins only.
use qvault_core::carrier::{CarrierErrorCode, CarrierResult, RecoveryIntent};
use qvault_core::create::{create_personal_kit, CreationEntry, Disclosure, PersonalKit};
use qvault_core::kit_check::{recovers_entries, self_check_subsets};
use qvault_core::reshare::{read_reshare_receipt, reshare_personal_cohort, reshare_receipt};

fn draw(output: &mut [u8]) -> CarrierResult<()> {
    getrandom::fill(output).unwrap();
    Ok(())
}

fn create(profile: &str, entries: &[CreationEntry<'_>]) -> (PersonalKit, RecoveryIntent) {
    let kit = create_personal_kit(
        profile,
        2,
        3,
        entries,
        &Disclosure::Transparent,
        draw,
        || false,
    )
    .unwrap();
    let pin = RecoveryIntent::from_canonical_json(&kit.recovery_intent, || false).unwrap();
    (kit, pin)
}

#[test]
fn a_reshared_cohort_recovers_the_same_archive_and_binds_both_pins() {
    let bytes: Vec<u8> = (0..30_000_u32).map(|i| (i * 13) as u8).collect();
    let entries = [CreationEntry {
        logical_name: "notes.txt",
        media_type: Some("text/plain"),
        bytes: &bytes,
    }];
    let (kit, pin) = create("QV-PERSONAL-TRANSPARENT-THRESHOLD-v1", &entries);
    let selected = [kit.capsules[0].as_slice(), kit.capsules[2].as_slice()];
    let reshared = reshare_personal_cohort(&selected, &pin, 3, 5, draw, || false).unwrap();
    let successor =
        RecoveryIntent::from_canonical_json(&reshared.kit.recovery_intent, || false).unwrap();
    assert_ne!(successor.expected_cohort_ref(), pin.expected_cohort_ref());
    let plan = self_check_subsets(5, 3).unwrap();
    for subset in &plan.subsets {
        let capsules: Vec<&[u8]> = subset
            .iter()
            .map(|&i| reshared.kit.capsules[i].as_slice())
            .collect();
        assert!(recovers_entries(&capsules, &successor, None, &entries, || false).unwrap());
    }
    let two: Vec<&[u8]> = reshared.kit.capsules[..2]
        .iter()
        .map(|c| c.as_slice())
        .collect();
    assert!(!recovers_entries(&two, &successor, None, &entries, || false).unwrap());
    // The old cohort's pin does not anchor the new capsules.
    let three: Vec<&[u8]> = reshared.kit.capsules[..3]
        .iter()
        .map(|c| c.as_slice())
        .collect();
    assert!(!recovers_entries(&three, &pin, None, &entries, || false).unwrap());

    let record: serde_json::Value = serde_json::from_slice(&reshared.record).unwrap();
    assert_eq!(record["predecessor"]["threshold"], 2);
    assert_eq!(record["successor"]["capsules"], 5);
    let signature = vec![0x5a_u8; 4_627];
    let receipt = reshare_receipt(&reshared.record, &signature).unwrap();
    let (signed, read_signature) = read_reshare_receipt(&receipt, &pin, &successor).unwrap();
    assert_eq!(signed, reshared.record);
    assert_eq!(read_signature, signature);
    let code = |result: CarrierResult<(Vec<u8>, Vec<u8>)>| result.err().map(|e| e.code());
    assert_eq!(
        code(read_reshare_receipt(&receipt, &successor, &pin)),
        Some(CarrierErrorCode::Unanchored)
    );
    assert_eq!(
        code(read_reshare_receipt(&receipt, &pin, &pin)),
        Some(CarrierErrorCode::Unanchored)
    );
    let short = reshare_receipt(&reshared.record, &signature[1..]).unwrap();
    assert_eq!(
        code(read_reshare_receipt(&short, &pin, &successor)),
        Some(CarrierErrorCode::FormatInvalid)
    );
    let mut spaced = receipt.clone();
    spaced.insert(0, b' ');
    assert!(read_reshare_receipt(&spaced, &pin, &successor).is_err());

    // The geometry must change; another profile or an incomplete set is refused.
    let refused = |capsules: &[&[u8]], pin: &RecoveryIntent, t, n| {
        reshare_personal_cohort(capsules, pin, t, n, draw, || false)
            .err()
            .map(|e| e.code())
    };
    assert_eq!(
        refused(&selected, &pin, 2, 3),
        Some(CarrierErrorCode::PolicyIneligible)
    );
    assert_eq!(
        refused(&selected[..1], &pin, 3, 5),
        Some(CarrierErrorCode::ResourceLimit)
    );
    assert_eq!(
        refused(&selected, &pin, 3, 3),
        Some(CarrierErrorCode::FormatInvalid)
    );
    let (default_kit, default_pin) = create("QV-ARCHIVE-STATE-v1", &entries);
    let pair = [
        default_kit.capsules[0].as_slice(),
        default_kit.capsules[1].as_slice(),
    ];
    assert_eq!(
        refused(&pair, &default_pin, 3, 5),
        Some(CarrierErrorCode::PolicyIneligible)
    );
    let (_, inventory_pin) = create("QV-PERSONAL-TRANSPARENT-INVENTORY-v1", &entries);
    assert_eq!(
        refused(&selected, &inventory_pin, 3, 5),
        Some(CarrierErrorCode::PolicyIneligible)
    );
    // Another threshold cohort's capsules do not recover under this pin.
    let (other, _) = create("QV-PERSONAL-TRANSPARENT-THRESHOLD-v1", &entries);
    let foreign = [other.capsules[0].as_slice(), other.capsules[1].as_slice()];
    assert_eq!(
        refused(&foreign, &pin, 3, 5),
        Some(CarrierErrorCode::LockedOrCorrupt)
    );
    // A reshared cohort is at epoch 1 and is not reshared again in this release.
    let again: Vec<&[u8]> = reshared.kit.capsules[..3]
        .iter()
        .map(|c| c.as_slice())
        .collect();
    assert_eq!(
        refused(&again, &successor, 2, 4),
        Some(CarrierErrorCode::PolicyIneligible)
    );
}
