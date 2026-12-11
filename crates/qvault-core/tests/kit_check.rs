//! The creator's in-memory recovery check over kits it has just created: every planned subset
//! and the full set recover the source, and a subset below the threshold, another key or
//! different source bytes do not.
use qvault_core::carrier::{reseal_qvcs, CarrierErrorCode, CarrierResult, RecoveryIntent};
use qvault_core::create::{create_personal_kit, CreationEntry, Disclosure, PersonalKit};
use qvault_core::kit_check::{
    recovers_entries, recovers_expected_entries, self_check_subsets, EntryFingerprint,
    ExpectedEntries, SeedKey,
};

fn random_seed() -> [u8; 64] {
    let mut seed = [0_u8; 64];
    getrandom::fill(&mut seed).unwrap();
    seed
}

fn create(
    profile: &str,
    threshold: u8,
    capsules: u8,
    entries: &[CreationEntry<'_>],
    disclosure: &Disclosure<'_>,
) -> (PersonalKit, RecoveryIntent) {
    let kit = create_personal_kit(
        profile,
        threshold,
        capsules,
        entries,
        disclosure,
        |output: &mut [u8]| -> CarrierResult<()> {
            getrandom::fill(output).unwrap();
            Ok(())
        },
        || false,
    )
    .unwrap();
    let pin = RecoveryIntent::from_canonical_json(&kit.recovery_intent, || false).unwrap();
    (kit, pin)
}

fn pick<'a>(capsules: &'a [zeroize::Zeroizing<Vec<u8>>], positions: &[usize]) -> Vec<&'a [u8]> {
    positions.iter().map(|&i| capsules[i].as_slice()).collect()
}

fn every_subset_recovers(
    capsules: &[zeroize::Zeroizing<Vec<u8>>],
    threshold: usize,
    pin: &RecoveryIntent,
    key: Option<&SeedKey>,
    entries: &[CreationEntry<'_>],
) {
    let plan = self_check_subsets(capsules.len(), threshold).unwrap();
    for subset in &plan.subsets {
        assert!(
            recovers_entries(&pick(capsules, subset), pin, key, entries, || false).unwrap(),
            "{subset:?}"
        );
    }
    let all: Vec<usize> = (0..capsules.len()).collect();
    assert!(recovers_entries(&pick(capsules, &all), pin, key, entries, || false).unwrap());
    let below: Vec<usize> = (0..threshold - 1).collect();
    assert!(!recovers_entries(&pick(capsules, &below), pin, key, entries, || false).unwrap());
}

#[test]
fn delivered_entries_match_the_original_fingerprints_after_source_wipe() {
    let good = CreationEntry {
        logical_name: "a",
        media_type: None,
        bytes: b"right",
    };
    let key = SeedKey::from_seed(&random_seed()).unwrap();
    let (kit, pin) = create(
        qvault_core::archive_objects::archive_state::PROFILE_ID,
        2,
        3,
        &[good],
        &Disclosure::Sealed {
            recipients: &[key.public_key(); 3],
            self_check: None,
            padding_floor_class_id: 1,
        },
    );
    for (expected, accepted) in [
        (good, true),
        (
            CreationEntry {
                bytes: b"wrong",
                ..good
            },
            false,
        ),
        (CreationEntry { bytes: b"", ..good }, false),
        (
            CreationEntry {
                logical_name: "b",
                ..good
            },
            false,
        ),
        (
            CreationEntry {
                media_type: Some("text/plain"),
                ..good
            },
            false,
        ),
    ] {
        let fingerprint = {
            let source = zeroize::Zeroizing::new(expected.bytes.to_vec());
            EntryFingerprint::capture(&CreationEntry {
                bytes: &source,
                ..expected
            })
            .unwrap()
        };
        assert_eq!(
            recovers_expected_entries(
                &pick(&kit.capsules, &[0, 1]),
                &pin,
                Some(&key),
                ExpectedEntries::Fingerprints(&[fingerprint]),
                || false
            )
            .unwrap(),
            accepted
        );
    }
}

#[test]
fn a_transparent_threshold_kit_recovers_from_every_planned_subset() {
    let bytes: Vec<u8> = (0..70_000_u32).map(|i| (i * 7 + 3) as u8).collect();
    let entries = [CreationEntry {
        logical_name: "notes.txt",
        media_type: Some("text/plain"),
        bytes: &bytes,
    }];
    let (kit, pin) = create(
        "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1",
        3,
        5,
        &entries,
        &Disclosure::Transparent,
    );
    every_subset_recovers(&kit.capsules, 3, &pin, None, &entries);
    // Other source bytes, another name or another media type are not this kit.
    let mut other = bytes.clone();
    other[69_999] ^= 1;
    for changed in [
        CreationEntry {
            bytes: &other,
            ..entries[0]
        },
        CreationEntry {
            logical_name: "notes.md",
            ..entries[0]
        },
        CreationEntry {
            media_type: Some("text/markdown"),
            ..entries[0]
        },
    ] {
        let all = pick(&kit.capsules, &[0, 1, 2]);
        assert!(!recovers_entries(&all, &pin, None, &[changed], || false).unwrap());
    }
    let all = pick(&kit.capsules, &[0, 1, 2]);
    assert_eq!(
        recovers_entries(&all, &pin, None, &entries, || true)
            .unwrap_err()
            .code(),
        CarrierErrorCode::Cancelled
    );
}

#[test]
fn sealed_kits_recover_under_their_own_key_only() {
    let a: Vec<u8> = vec![1; 4_000];
    let b: Vec<u8> = vec![2; 9_000];
    let entries = [
        CreationEntry {
            logical_name: "docs/a.txt",
            media_type: Some("text/plain"),
            bytes: &a,
        },
        CreationEntry {
            logical_name: "docs/b.bin",
            media_type: Some("application/octet-stream"),
            bytes: &b,
        },
    ];
    // Owner-key mode: every capsule to one key.
    let owner = SeedKey::from_seed(&random_seed()).unwrap();
    let recipients = [owner.public_key(); 3];
    let (kit, pin) = create(
        "QV-PERSONAL-MULTI-ENTRY-v1",
        2,
        3,
        &entries,
        &Disclosure::Sealed {
            recipients: &recipients,
            self_check: None,
            padding_floor_class_id: 1,
        },
    );
    every_subset_recovers(&kit.capsules, 2, &pin, Some(&owner), &entries);
    let stranger = SeedKey::from_seed(&random_seed()).unwrap();
    let all = pick(&kit.capsules, &[0, 1, 2]);
    assert!(!recovers_entries(&all, &pin, Some(&stranger), &entries, || false).unwrap());

    // Custodian mode: the throwaway self-check key opens only its own copies.
    let custodians: Vec<SeedKey> = (0..4)
        .map(|_| SeedKey::from_seed(&random_seed()).unwrap())
        .collect();
    let throwaway = SeedKey::from_seed(&random_seed()).unwrap();
    let keys: Vec<&[u8]> = custodians.iter().map(SeedKey::public_key).collect();
    let single = [entries[0]];
    let (kit, pin) = create(
        "QV-ARCHIVE-STATE-v1",
        3,
        4,
        &single,
        &Disclosure::Sealed {
            recipients: &keys,
            self_check: Some(throwaway.public_key()),
            padding_floor_class_id: 2,
        },
    );
    every_subset_recovers(&kit.self_check_capsules, 3, &pin, Some(&throwaway), &single);
    let delivered = pick(&kit.capsules, &[0, 1, 2, 3]);
    assert!(!recovers_entries(&delivered, &pin, Some(&throwaway), &single, || false).unwrap());
    assert_eq!(throwaway.seed().len(), 64);
}

#[test]
fn a_reseal_moves_one_carrier_to_another_key_in_the_same_class() {
    let bytes: Vec<u8> = (0..20_000_u32).map(|i| (i % 251) as u8).collect();
    let entries = [CreationEntry {
        logical_name: "recovered.bin",
        media_type: Some("application/octet-stream"),
        bytes: &bytes,
    }];
    let owner = SeedKey::from_seed(&random_seed()).unwrap();
    let next = SeedKey::from_seed(&random_seed()).unwrap();
    let recipients = [owner.public_key(); 3];
    let sealed = Disclosure::Sealed {
        recipients: &recipients,
        self_check: None,
        padding_floor_class_id: 2,
    };
    let (kit, pin) = create("QV-ARCHIVE-STATE-v1", 2, 3, &entries, &sealed);
    let cohort: [u8; 64] = qvault_core::bytes::from_hex(&pin.expected_cohort_ref().digest_value)
        .unwrap()
        .try_into()
        .unwrap();
    let draw = |output: &mut [u8]| -> CarrierResult<()> {
        getrandom::fill(output).unwrap();
        Ok(())
    };
    let moved = reseal_qvcs(
        &kit.capsules[0],
        &[owner.candidate()],
        &cohort,
        next.public_key(),
        draw,
        || false,
    )
    .unwrap();
    assert_eq!(moved.len(), kit.capsules[0].len());
    assert_ne!(moved[..], kit.capsules[0][..]);
    // Only the new key opens it: moving it back needs that key, and the result recovers.
    assert!(reseal_qvcs(
        &moved,
        &[owner.candidate()],
        &cohort,
        owner.public_key(),
        draw,
        || false
    )
    .is_err());
    let back = reseal_qvcs(
        &moved,
        &[next.candidate()],
        &cohort,
        owner.public_key(),
        draw,
        || false,
    )
    .unwrap();
    let pair = [back.as_slice(), kit.capsules[2].as_slice()];
    assert!(recovers_entries(&pair, &pin, Some(&owner), &entries, || false).unwrap());

    let code = |result: CarrierResult<zeroize::Zeroizing<Vec<u8>>>| result.err().map(|e| e.code());
    let mut foreign = cohort;
    foreign[0] ^= 1;
    let source = &kit.capsules[1];
    assert_eq!(
        code(reseal_qvcs(
            source,
            &[owner.candidate()],
            &foreign,
            next.public_key(),
            draw,
            || false
        )),
        Some(CarrierErrorCode::Unanchored)
    );
    assert_eq!(
        code(reseal_qvcs(
            source,
            &[owner.candidate()],
            &cohort,
            owner.public_key(),
            draw,
            || false
        )),
        Some(CarrierErrorCode::PolicyIneligible)
    );
    assert_eq!(
        code(reseal_qvcs(
            source,
            &[next.candidate()],
            &cohort,
            next.public_key(),
            draw,
            || false
        )),
        Some(CarrierErrorCode::LockedOrCorrupt)
    );
    // A multi-entry kit is not rotated in this release, as in the JavaScript reader.
    // Entries in name order, as the CLI sorts them.
    let two = [
        CreationEntry {
            logical_name: "b.bin",
            ..entries[0]
        },
        entries[0],
    ];
    let (multi, multi_pin) = create("QV-PERSONAL-MULTI-ENTRY-v1", 2, 3, &two, &sealed);
    let multi_cohort: [u8; 64] =
        qvault_core::bytes::from_hex(&multi_pin.expected_cohort_ref().digest_value)
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(
        code(reseal_qvcs(
            &multi.capsules[0],
            &[owner.candidate()],
            &multi_cohort,
            next.public_key(),
            draw,
            || false
        )),
        Some(CarrierErrorCode::PolicyIneligible)
    );
}
