//! Creation of a personal kit, in Rust alone: transparent QVCT capsules, or QVCS
//! carriers sealed to ML-KEM-1024 recipients. For one random stream and one source it writes the
//! inner capsules the JavaScript creator writes: the random draws are taken in the same order,
//! and every object has the same members and RFC 8785 canonical form. A sealed carrier differs
//! between runs only by its encapsulation, which draws its own randomness. Every frame and object
//! is read back through the readers before it is used.

mod streamed;
pub use streamed::{
    create_streamed_sealed_cohort, create_streamed_sealed_kit, create_streamed_sealed_with_checks,
    create_streamed_transparent_cohort, create_streamed_transparent_kit, StreamedSealedKit,
    StreamedTransparentKit, MAXIMUM_STREAMED_ENTRY,
};

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::archive_objects::archive_state::{
    read_archive_state, CANONICALIZATION_PROFILE_ID, CRYPTO_SUITE_ID, DISCLOSURE_POLICY_ID,
    INVENTORY_DESCRIPTOR_PROFILE_ID, INVENTORY_PROFILE_ID, MULTI_ENTRY_PROFILE_ID,
    PERSONAL_MAXIMUM_CAPSULES, PERSONAL_THRESHOLD_PROFILE_ID, PROFILE_ID as DEFAULT_PROFILE_ID,
    REPRESENTATION_PROFILE_ID, SEALED_DISCLOSURE_PROFILE_ID, TRANSPARENT_DISCLOSURE_PROFILE_ID,
};
use crate::archive_objects::custody_cohort::read_custody_cohort;
use crate::archive_objects::recovery_route::read_recovery_route;
use crate::archive_objects::{ArchiveObjectError, ArchiveObjectErrorCode, TypedReference};
use crate::carrier::{
    qvsp_padded_size_class_for, read_qvcl, read_qvfr, read_qvrp, read_qvsh,
    representation_entry_digest, seal_qvcs, validate_portable_entry_name, write_qvcl, write_qvct,
    write_qvfr_set, write_qvic, write_qvrp, write_qvsh_set, CarrierError, CarrierErrorCode,
    CarrierResult, QvicCarrier, QvspParticipantBinding, RecoveryIntent,
};
use crate::manifest::jcs::canonicalize_json_to_bytes;
use crate::merkle::build_tree;
use crate::qenc::{build_threshold_envelope, encrypt_payload, RecoveryError, RecoveryErrorCode};

/// The creation cap on the concatenated entries, equal to the JavaScript creator's.
pub const MAXIMUM_SOURCE_BYTES: usize = 2_000_000;
const SHARE_PROFILE_ID: &str = "QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1";
const FRAGMENT_PROFILE_ID: &str = "QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1";
const THRESHOLD_SLOT_SUITE_ID: &str = "QV-SLOT-THRESHOLD-32-KMAC256-AES-256-KW-v1";
const RECOVERY_SECRET_PROFILE_ID: &str = "QV-RECOVERY-SECRET-32-v1";
/// A multi-entry kit holds 2 to 16 entries, as the JavaScript creator admits.
const MULTI_ENTRY_MAXIMUM_ENTRIES: usize = 16;

/// One private entry: its name and media type live only inside the encrypted payload.
#[derive(Clone, Copy)]
pub struct CreationEntry<'a> {
    pub logical_name: &'a str,
    pub media_type: Option<&'a str>,
    pub bytes: &'a [u8],
}

/// How the capsules are carried.
pub enum Disclosure<'a> {
    /// Public QVCT carriers: each shows its inner capsule, share included.
    Transparent,
    /// QVCS carriers: capsule i is sealed to `recipients[i]`, a raw ML-KEM-1024 encapsulation
    /// key (the same key n times is the owner-key mode). `self_check`, when given, also seals
    /// every inner capsule to that key, for a recovery check that needs no custodian key; those
    /// carriers are never delivered. Every carrier takes one padding class: the smallest that
    /// fits every sibling, raised to `padding_floor_class_id` (1 to 5).
    Sealed {
        recipients: &'a [&'a [u8]],
        self_check: Option<&'a [u8]>,
        padding_floor_class_id: u16,
    },
}

pub struct PersonalKit {
    /// Capsule i holds share coordinate i + 1 and fragment i.
    pub capsules: Vec<Zeroizing<Vec<u8>>>,
    /// The self-check carriers of a sealed kit, in capsule order; empty otherwise.
    pub self_check_capsules: Vec<Zeroizing<Vec<u8>>>,
    /// The canonical RecoveryIntent, kept apart from the capsules.
    pub recovery_intent: Vec<u8>,
}

const QVIC_HEADER_BYTES: usize = 32;
const PERSONAL_BINDING: QvspParticipantBinding = QvspParticipantBinding {
    participant_binding_kind: 0,
    participant_set_reference_digest: [0; 64],
    participant_id: [0; 32],
};
const RECIPIENT_PUBLIC_KEY_BYTES: usize = 1_568;
const PADDING_FLOOR_MAXIMUM_CLASS: u16 = 5;

fn object_error(error: ArchiveObjectError) -> CarrierError {
    CarrierError::new(match error.code() {
        ArchiveObjectErrorCode::ResourceLimit => CarrierErrorCode::ResourceLimit,
        _ => CarrierErrorCode::FormatInvalid,
    })
}

fn qenc_error(error: RecoveryError) -> CarrierError {
    CarrierError::new(match error.code() {
        RecoveryErrorCode::ResourceLimit => CarrierErrorCode::ResourceLimit,
        RecoveryErrorCode::Cancelled => CarrierErrorCode::Cancelled,
        RecoveryErrorCode::OperationFailed => CarrierErrorCode::ProviderFailure,
        _ => CarrierErrorCode::FormatInvalid,
    })
}

fn canonical(value: &Value) -> CarrierResult<Vec<u8>> {
    canonicalize_json_to_bytes(value)
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))
}

fn reference(value: &TypedReference) -> Value {
    json!({
        "digestAlgorithm": value.digest_algorithm,
        "digestValue": value.digest_value,
        "objectType": value.object_type,
    })
}

fn typed(object_type: &str, digest: &[u8; 64]) -> Value {
    reference(&TypedReference::from_digest(object_type, digest))
}

fn draw(
    random_bytes: &mut impl FnMut(&mut [u8]) -> CarrierResult<()>,
) -> CarrierResult<Zeroizing<[u8; 32]>> {
    let mut output = Zeroizing::new([0_u8; 32]);
    random_bytes(output.as_mut_slice())?;
    Ok(output)
}

/// The creator's rules for a multi-entry tree, beyond what the representation reader checks:
/// 2 to 16 entries in strictly ascending name order, and one spelling for each directory once
/// letter case is ignored, so the tree restores unambiguously on a case-insensitive volume.
fn check_multi_entry_names(entries: &[CreationEntry<'_>]) -> CarrierResult<()> {
    if !(2..=MULTI_ENTRY_MAXIMUM_ENTRIES).contains(&entries.len()) {
        return Err(CarrierError::new(CarrierErrorCode::ResourceLimit));
    }
    let mut directories = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let name = entry.logical_name;
        validate_portable_entry_name(name)?;
        if index > 0 && name <= entries[index - 1].logical_name {
            return Err(CarrierError::new(CarrierErrorCode::FormatInvalid));
        }
        for (end, _) in name.match_indices('/') {
            let prefix = &name[..=end];
            if *directories
                .entry(prefix.to_ascii_lowercase())
                .or_insert(prefix)
                != prefix
            {
                return Err(CarrierError::new(CarrierErrorCode::FormatInvalid));
            }
        }
    }
    Ok(())
}

fn check(cancel: &mut impl FnMut() -> bool) -> CarrierResult<()> {
    if cancel() {
        return Err(CarrierError::new(CarrierErrorCode::Cancelled));
    }
    Ok(())
}

/// Create a personal kit of `capsules` carriers, any `threshold` of which recover the entries.
/// Transparent kits take the ordinary archive state, the personal threshold, its inventory
/// variant or the multi-entry profile; sealed kits take the ordinary archive state or the
/// multi-entry profile. Only the multi-entry profile takes more than one entry. Geometry, size,
/// entry names, recipient key lengths and the padding floor are checked before the first random
/// draw; media types and the remaining representation rules are checked when the QVRP is read
/// back, and each recipient key when its carrier is sealed.
pub fn create_personal_kit(
    archive_state_profile_id: &str,
    threshold: u8,
    capsules: u8,
    entries: &[CreationEntry<'_>],
    disclosure: &Disclosure<'_>,
    mut random_bytes: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<PersonalKit> {
    crate::suite_registry::admit(
        "archive",
        crate::suite_registry::Selector::Id(CRYPTO_SUITE_ID),
        "create",
        None,
    )
    .map_err(CarrierError::unsupported_suite)?;
    let sealed = matches!(disclosure, Disclosure::Sealed { .. });
    let admitted: &[&str] = if sealed {
        &[DEFAULT_PROFILE_ID, MULTI_ENTRY_PROFILE_ID]
    } else {
        &[
            DEFAULT_PROFILE_ID,
            PERSONAL_THRESHOLD_PROFILE_ID,
            INVENTORY_PROFILE_ID,
            MULTI_ENTRY_PROFILE_ID,
        ]
    };
    let profile = admitted
        .iter()
        .copied()
        .find(|profile| *profile == archive_state_profile_id)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::UnsupportedSuite))?;
    if let Disclosure::Sealed {
        recipients,
        self_check,
        padding_floor_class_id,
    } = disclosure
    {
        if recipients.len() != usize::from(capsules)
            || recipients
                .iter()
                .chain(self_check)
                .any(|key| key.len() != RECIPIENT_PUBLIC_KEY_BYTES)
            || *padding_floor_class_id == 0
        {
            return Err(CarrierError::new(CarrierErrorCode::FormatInvalid));
        }
        if *padding_floor_class_id > PADDING_FLOOR_MAXIMUM_CLASS {
            return Err(CarrierError::new(CarrierErrorCode::ResourceLimit));
        }
    }
    if threshold < 2
        || threshold >= capsules
        || u64::from(capsules) > PERSONAL_MAXIMUM_CAPSULES
        || (profile != MULTI_ENTRY_PROFILE_ID && entries.len() != 1)
    {
        return Err(CarrierError::new(CarrierErrorCode::FormatInvalid));
    }
    if profile == MULTI_ENTRY_PROFILE_ID {
        check_multi_entry_names(entries)?;
    } else {
        validate_portable_entry_name(entries[0].logical_name)?;
    }
    entries
        .iter()
        .try_fold(0_usize, |sum, entry| sum.checked_add(entry.bytes.len()))
        .filter(|total| *total <= MAXIMUM_SOURCE_BYTES)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    check(&mut cancel)?;

    let archive_id = draw(&mut random_bytes)?;
    let distribution_nonce = hex::encode(draw(&mut random_bytes)?);
    let recovery_secret = draw(&mut random_bytes)?;
    let dek = draw(&mut random_bytes)?;
    let payload_domain = draw(&mut random_bytes)?;

    let mut manifest_entries = Vec::with_capacity(entries.len());
    for entry in entries {
        manifest_entries.push(json!({
            "digest": typed("representation-entry", &representation_entry_digest(entry.bytes)?),
            "length": entry.bytes.len(),
            "logicalName": entry.logical_name,
            "mediaType": entry.media_type,
        }));
    }
    let manifest = json!({
        "entries": manifest_entries,
        "profile": REPRESENTATION_PROFILE_ID,
        "salt": hex::encode(draw(&mut random_bytes)?),
        "schema": "quantum-vault-private-representation-manifest/v3",
        "version": 3,
    });
    let contents: Vec<&[u8]> = entries.iter().map(|entry| entry.bytes).collect();
    let qvrp = write_qvrp(&manifest, &contents)?;
    let representation_root = read_qvrp(&qvrp)?.manifest_digest;
    check(&mut cancel)?;
    let payload = encrypt_payload(
        &dek,
        &archive_id,
        &payload_domain,
        &representation_root,
        &qvrp,
        &mut cancel,
    )
    .map_err(qenc_error)?;
    drop(qvrp);

    let metadata = prepare_archive(
        profile,
        sealed,
        &archive_id,
        &dek,
        &recovery_secret,
        &representation_root,
        &payload.identity.digest,
        &mut random_bytes,
    )?;
    drop(dek);
    check(&mut cancel)?;
    let kit = emit_cohort(
        &metadata.borrow(profile),
        &payload.bytes,
        &recovery_secret,
        threshold,
        capsules,
        0,
        &distribution_nonce,
        disclosure,
        &mut random_bytes,
        &mut cancel,
    );
    drop(recovery_secret);
    kit
}

struct ArchiveMetadata {
    archive_hex: String,
    state: TypedReference,
    state_bytes: Vec<u8>,
    route: TypedReference,
    route_bytes: Vec<u8>,
    envelope: TypedReference,
    envelope_bytes: Vec<u8>,
}

impl ArchiveMetadata {
    fn borrow<'a>(&'a self, profile: &'a str) -> ArchiveObjects<'a> {
        ArchiveObjects {
            archive_hex: &self.archive_hex,
            profile,
            state: &self.state,
            state_bytes: &self.state_bytes,
            route: &self.route,
            route_bytes: &self.route_bytes,
            envelope: &self.envelope,
            envelope_bytes: &self.envelope_bytes,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_archive(
    profile: &str,
    sealed: bool,
    archive_id: &[u8; 32],
    dek: &[u8; 32],
    recovery_secret: &[u8; 32],
    representation_root: &[u8; 64],
    payload_digest: &[u8; 64],
    mut random_bytes: impl FnMut(&mut [u8]) -> CarrierResult<()>,
) -> CarrierResult<ArchiveMetadata> {
    let archive_hex = hex::encode(archive_id);
    let route_bytes = canonical(&json!({
        "archiveId": archive_hex,
        "recoverySecretProfileId": RECOVERY_SECRET_PROFILE_ID,
        "routeNonce": hex::encode(draw(&mut random_bytes)?),
        "schema": "quantum-vault-recovery-route/v3",
        "thresholdSlotSuiteId": THRESHOLD_SLOT_SUITE_ID,
        "version": 3,
    }))?;
    let route = read_recovery_route(&route_bytes)
        .map_err(object_error)?
        .object
        .reference;
    let route_digest: [u8; 64] = hex::decode(&route.digest_value)
        .ok()
        .and_then(|digest| digest.try_into().ok())
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let slot_id = draw(&mut random_bytes)?;
    let envelope = build_threshold_envelope(
        dek,
        archive_id,
        payload_digest,
        &slot_id,
        &route_digest,
        recovery_secret,
    )
    .map_err(qenc_error)?;
    let payload_ref = typed(crate::digest::PAYLOAD_ID.object_type(), payload_digest);
    let envelope_ref = typed(envelope.identity.object_type, &envelope.identity.digest);

    let state_bytes = canonical(&json!({
        "archiveApprovalPolicyRef": null,
        "archiveId": archive_hex,
        "archiveStateProfileId": profile,
        "canonicalizationProfileId": CANONICALIZATION_PROFILE_ID,
        "cryptoSuiteId": CRYPTO_SUITE_ID,
        "disclosurePolicyId": DISCLOSURE_POLICY_ID,
        "envelopeRef": envelope_ref,
        "formatGeneration": 3,
        "governanceRootRef": null,
        "minimumDisclosureProfileId": if sealed {
            SEALED_DISCLOSURE_PROFILE_ID
        } else {
            TRANSPARENT_DISCLOSURE_PROFILE_ID
        },
        "operatingProfileId": "QV-OPERATING-PERSONAL-BACKUP-v1",
        "payloadRef": payload_ref,
        "publicDescriptionRef": null,
        "representationManifestRef": typed("representation-manifest", representation_root),
        "representationProfileId": REPRESENTATION_PROFILE_ID,
        "schema": "quantum-vault-archive-state/v3",
        "version": 3,
    }))?;
    let state = read_archive_state(&state_bytes)
        .map_err(object_error)?
        .reference;

    let envelope_reference =
        TypedReference::from_digest(envelope.identity.object_type, &envelope.identity.digest);
    Ok(ArchiveMetadata {
        archive_hex,
        state,
        state_bytes,
        route,
        route_bytes,
        envelope: envelope_reference,
        envelope_bytes: envelope.bytes,
    })
}

/// The objects a cohort shares with its archive: written once at creation, copied unchanged
/// into a reshared cohort.
#[derive(Clone, Copy)]
pub(crate) struct ArchiveObjects<'a> {
    pub(crate) archive_hex: &'a str,
    pub(crate) profile: &'a str,
    pub(crate) state: &'a TypedReference,
    pub(crate) state_bytes: &'a [u8],
    pub(crate) route: &'a TypedReference,
    pub(crate) route_bytes: &'a [u8],
    pub(crate) envelope: &'a TypedReference,
    pub(crate) envelope_bytes: &'a [u8],
}

/// Split the recovery secret and the payload frame into one cohort of `capsules` capsules at
/// share epoch `share_epoch`, write its closure and every inner capsule, and carry each as
/// `disclosure` says.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_cohort(
    objects: &ArchiveObjects<'_>,
    payload: &[u8],
    recovery_secret: &Zeroizing<[u8; 32]>,
    threshold: u8,
    capsules: u8,
    share_epoch: u8,
    distribution_nonce: &str,
    disclosure: &Disclosure<'_>,
    mut random_bytes: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<PersonalKit> {
    let shares = write_qvsh_set(recovery_secret, threshold, capsules, &mut random_bytes)?;
    let fragments = write_qvfr_set(payload, threshold, capsules, &mut cancel)?;
    let fragment_commitments = fragments
        .iter()
        .map(|frame| Ok((read_qvfr(frame)?.fragment_digest, frame.len() as u64)))
        .collect::<CarrierResult<Vec<_>>>()?;
    let CohortControls {
        descriptors,
        qvcl,
        recovery_intent,
    } = cohort_controls(
        objects,
        threshold,
        capsules,
        share_epoch,
        distribution_nonce,
        &shares,
        &fragment_commitments,
    )?;
    // Descriptors and Merkle proofs differ in length between siblings; one class for all keeps
    // their sealed carriers the same size.
    let mut padded_size_class_id = None;
    if let Disclosure::Sealed {
        padding_floor_class_id,
        ..
    } = disclosure
    {
        let mut class = *padding_floor_class_id;
        for (descriptor, fragment) in descriptors.iter().zip(&fragments) {
            let inner_length =
                QVIC_HEADER_BYTES + descriptor.len() + 41 + qvcl.len() + fragment.len();
            class = class.max(qvsp_padded_size_class_for(inner_length)?);
        }
        padded_size_class_id = Some(class);
    }
    let mut salts = BTreeSet::new();
    let mut seal = |inner: &[u8], recipient: &[u8], cancel: &mut dyn FnMut() -> bool| {
        seal_qvcs(
            inner,
            recipient,
            padded_size_class_id,
            |salt: &mut [u8]| {
                random_bytes(salt)?;
                // A carrier salt is never reused within one creation.
                if salts.insert(salt.to_vec()) {
                    Ok(())
                } else {
                    Err(CarrierError::new(CarrierErrorCode::ProviderFailure))
                }
            },
            cancel,
        )
    };
    let mut written = Vec::with_capacity(usize::from(capsules));
    let mut self_check_written = Vec::new();
    for (index, ((share, fragment), descriptor)) in
        shares.iter().zip(&fragments).zip(&descriptors).enumerate()
    {
        check(&mut cancel)?;
        let carrier = match disclosure {
            Disclosure::Transparent => QvicCarrier::Transparent,
            Disclosure::Sealed { .. } => QvicCarrier::Sealed(PERSONAL_BINDING),
        };
        let inner = write_qvic(descriptor, share, &qvcl, fragment, carrier)?;
        match disclosure {
            Disclosure::Transparent => written.push(write_qvct(&inner)?),
            Disclosure::Sealed {
                recipients,
                self_check,
                ..
            } => {
                written.push(seal(&inner, recipients[index], &mut cancel)?);
                if let Some(recipient) = self_check {
                    self_check_written.push(seal(&inner, recipient, &mut cancel)?);
                }
            }
        }
    }

    Ok(PersonalKit {
        capsules: written,
        self_check_capsules: self_check_written,
        recovery_intent,
    })
}

struct CohortControls {
    descriptors: Vec<Vec<u8>>,
    qvcl: Vec<u8>,
    recovery_intent: Vec<u8>,
}

fn cohort_controls(
    objects: &ArchiveObjects<'_>,
    threshold: u8,
    capsules: u8,
    share_epoch: u8,
    distribution_nonce: &str,
    shares: &[Zeroizing<[u8; 41]>],
    fragments: &[([u8; 64], u64)],
) -> CarrierResult<CohortControls> {
    let ArchiveObjects {
        archive_hex,
        profile,
        state,
        state_bytes,
        route,
        route_bytes,
        envelope: envelope_reference,
        envelope_bytes,
    } = *objects;
    let mut leaves = Vec::with_capacity(usize::from(capsules));
    for (index, (share, fragment)) in shares.iter().zip(fragments).enumerate() {
        leaves.push(json!({
            "capsuleIndex": index,
            "distributionNonce": distribution_nonce,
            "fragmentDigest": typed("payload-fragment", &fragment.0),
            "fragmentIndex": index,
            "fragmentLength": fragment.1,
            "holderKind": "personal",
            "leafProfileId": "QV-STATIC-BINARY-MERKLE-SHA3-512-v1",
            "participantAuthenticationKeyRef": null,
            "participantId": null,
            "participantSetRef": null,
            "shareCoordinate": index + 1,
            "shareDigest": typed("recovery-share", &read_qvsh(share.as_slice())?.share_digest),
            "shareLength": share.len(),
            "stateRef": reference(state),
        }));
    }
    let leaf_bytes = leaves
        .iter()
        .map(canonical)
        .collect::<CarrierResult<Vec<_>>>()?;
    let merkle =
        build_tree(&leaf_bytes).map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let cohort_bytes = canonical(&json!({
        "archiveId": archive_hex,
        "ceremonyResultRef": null,
        "custodySchemeId": "dealer-shamir",
        "distributionNonce": distribution_nonce,
        "fragmentCount": capsules,
        "fragmentProfileId": FRAGMENT_PROFILE_ID,
        "fragmentRecoveryCount": threshold,
        "indexProfileId": "QV-CONTIGUOUS-CAPSULE-INDEX-v1",
        "outputCardinality": capsules,
        "participantSetRef": null,
        "recoveryRouteRef": reference(route),
        "recoverySecretProfileId": RECOVERY_SECRET_PROFILE_ID,
        "rootDescriptor": {
            "hashAlgorithmId": merkle.descriptor.hash_algorithm_id,
            "leafCount": merkle.descriptor.leaf_count,
            "root": hex::encode(merkle.descriptor.root),
            "treeProfileId": merkle.descriptor.tree_profile_id,
        },
        "schema": "quantum-vault-custody-cohort/v3",
        "shareCount": capsules,
        "shareEpoch": share_epoch,
        "shareProfileId": SHARE_PROFILE_ID,
        "shareThreshold": threshold,
        "stateRef": reference(state),
        "version": 3,
    }))?;
    let cohort = read_custody_cohort(&cohort_bytes)
        .map_err(object_error)?
        .object
        .reference;

    // Records are ordered bytewise by object type, digest algorithm and digest value.
    let mut records = [
        (state, state_bytes),
        (&cohort, cohort_bytes.as_slice()),
        (envelope_reference, envelope_bytes),
        (route, route_bytes),
    ];
    records.sort_by(|(left, _), (right, _)| {
        (
            &left.object_type,
            &left.digest_algorithm,
            &left.digest_value,
        )
            .cmp(&(
                &right.object_type,
                &right.digest_algorithm,
                &right.digest_value,
            ))
    });
    let inventory: Vec<Value> = records.iter().map(|(value, _)| reference(value)).collect();
    let roots = json!([
        { "reference": reference(&cohort), "role": "cohort" },
        { "reference": reference(envelope_reference), "role": "envelope" },
        { "reference": reference(route), "role": "recovery-route" },
        { "reference": reference(state), "role": "state" },
    ]);
    let closure_bytes = canonical(&json!({
        "archiveId": archive_hex,
        "closureProfileId": "QV-PERSONAL-OFFLINE-RECOVERY-CLOSURE-v2",
        "dependencies": inventory,
        "requiredRoots": roots,
        "schema": "quantum-vault-recovery-closure/v3",
        "version": 3,
    }))?;
    let snapshot_bytes = canonical(&json!({
        "criticalRoots": roots,
        "inventory": inventory,
        "predecessorSnapshotRef": null,
        "schema": "quantum-vault-archive-package-snapshot-manifest/v3",
        "snapshotProfileId": "QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1",
        "snapshotStage": "pre-acceptance",
        "version": 3,
    }))?;
    let record_bytes: Vec<&[u8]> = records.iter().map(|(_, bytes)| *bytes).collect();
    let qvcl = write_qvcl(&closure_bytes, &snapshot_bytes, &record_bytes)?;
    let (closure_ref, snapshot_ref) = {
        let parsed = read_qvcl(&qvcl)?;
        (
            reference(&parsed.closure.object.reference),
            reference(&parsed.snapshot.object.reference),
        )
    };

    let listed = (profile == INVENTORY_PROFILE_ID).then(|| {
        merkle
            .leaf_hashes
            .iter()
            .map(hex::encode)
            .collect::<Vec<_>>()
    });
    // A reshared cohort's capsules name the reshare; an inventory cohort's list its leaves.
    let descriptor_profile = if share_epoch != 0 {
        "QV-PERSONAL-RESHARED-CAPSULE-v1"
    } else if listed.is_some() {
        INVENTORY_DESCRIPTOR_PROFILE_ID
    } else {
        "QV-INNER-CAPSULE-v1"
    };
    let mut descriptors = Vec::with_capacity(usize::from(capsules));
    for (index, leaf) in leaves.into_iter().enumerate() {
        let mut descriptor = json!({
            "capsuleIndex": index,
            "closureRef": closure_ref,
            "cohortRef": reference(&cohort),
            "fragmentProfileId": FRAGMENT_PROFILE_ID,
            "merkleLeaf": leaf,
            "merkleProofHex": hex::encode(&merkle.proofs[index]),
            "packageSnapshotRef": snapshot_ref,
            "profileId": descriptor_profile,
            "recoveryRouteRef": reference(route),
            "schema": "quantum-vault-inner-capsule-descriptor/v3",
            "shareProfileId": SHARE_PROFILE_ID,
            "version": 3,
        });
        if let Some(hashes) = &listed {
            descriptor["cohortLeafHashesHex"] = json!(hashes);
        }
        descriptors.push(canonical(&descriptor)?);
    }
    let mut pin = json!({ "expectedCohortRef": reference(&cohort) });
    if profile != DEFAULT_PROFILE_ID {
        pin["expectedArchiveStateProfileId"] = json!(profile);
    }
    let recovery_intent = canonical(&pin)?;
    RecoveryIntent::from_canonical_json(&recovery_intent, || false)?;
    Ok(CohortControls {
        descriptors,
        qvcl,
        recovery_intent,
    })
}
