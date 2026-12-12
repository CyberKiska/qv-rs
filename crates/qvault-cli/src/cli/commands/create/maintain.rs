//! `rotate`, `reshare` and `check-reshare`: kit maintenance in the independent Rust
//! creator, in the JavaScript reader's configuration grammar and report vocabulary.
//! - Rotation (contract 7.7) reseals one owner-key capsule to a new key in its padding class.
//!   The old carrier is only read, and the new one is a no-replace file.
//! - Resharing turns a personal transparent threshold archive into another geometry. The owner
//!   signs the continuity record with ML-DSA-87.
//! - check-reshare verifies that signature without any secret.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use qvault_core::bytes::from_hex;
use qvault_core::carrier::{read_qvcs_structure, reseal_qvcs, CarrierError, CarrierErrorCode};
use qvault_core::hash::sha3_512;
use qvault_core::kit_check::{recovers_any, self_check_subsets, SeedKey};
use qvault_core::reshare::{
    check_reshare_pins, read_reshare_receipt, reshare_personal_cohort,
    RESHARE_CONTINUITY_PROFILE_ID,
};
use qvault_core::{
    archive_objects::signature_input::{COMPOSITE_SIGNATURE_SUITE_ID, SIGNATURE_SUITE_ID},
    auth::qsig::{inspect_reshare_qsig, sign_reshare_qsig, verify_reshare_qsig},
};
use qvault_openssl_provider::{
    open_ml_kem_1024_seed_backup, verify_ml_dsa_87, MlDsa87SigningKey, ML_DSA_87_SPKI_PREFIX,
    PKCS8_BACKUP_BYTES,
};
use serde_json::{json, Value};

use super::super::files::{
    public_key_reference, publish_new_file, read_backup_secrets, read_bounded_control,
    read_secret_pipe, refuse,
};
use super::*;

const RESHARE_INPUT_MAXIMUM_BYTES: u64 = 1_048_576;
const RECEIPT_MAXIMUM_BYTES: u64 = 53_483;
const SIGNING_KEY_MAXIMUM_BYTES: usize = 16_384;

fn draw(output: &mut [u8]) -> Result<(), CarrierError> {
    getrandom::fill(output).map_err(|_| CarrierError::new(CarrierErrorCode::ProviderFailure))
}

fn pin(path: &Path) -> Result<RecoveryIntent> {
    let bytes = read_bounded_control(path, "intent", CONTROL_MAXIMUM_BYTES)?;
    RecoveryIntent::from_canonical_json(&bytes, cancelled)
        .map_err(|_| refuse("intent: not a recovery pin"))
}

fn threshold_pin(path: &Path) -> Result<RecoveryIntent> {
    let intent = pin(path)?;
    if intent.archive_state_profile_id() != Some(PERSONAL_THRESHOLD_PROFILE_ID) {
        return Err(refuse("intent: unsupported predecessor"));
    }
    Ok(intent)
}

fn reference_value(reference: &TypedReference) -> Value {
    json!({
        "digestAlgorithm": reference.digest_algorithm,
        "digestValue": reference.digest_value,
        "objectType": reference.object_type,
    })
}

pub(crate) fn run_rotate(config: &Path, ctx: CliContext) -> Result<()> {
    let config = read_config(
        config,
        &[
            "capsule",
            "intent",
            "keyBackup",
            "keyRef",
            "newPublicKey",
            "output",
        ],
        &[],
    )?;
    let capsule = path(&config["capsule"])?;
    let output = path(&config["output"])?;
    qualified_platform()?;
    let intent = pin(&path(&config["intent"])?)?;
    if intent.archive_state_profile_id().is_some() {
        return Err(refuse(
            "intent: unsupported command or custody for pinned profile",
        ));
    }
    let backup = read_bounded_control(
        &path(&config["keyBackup"])?,
        "keyBackup",
        PKCS8_BACKUP_BYTES as u64,
    )?;
    let key_ref = public_key_reference(&read_bounded_control(
        &path(&config["keyRef"])?,
        "keyRef",
        CONTROL_MAXIMUM_BYTES,
    )?)?;
    let (new_key, new_ref) = custodian_key(&path(&config["newPublicKey"])?)?;
    if new_ref == key_ref {
        return Err(refuse("newPublicKey: rotation to the same key"));
    }
    let old = read_bounded_control(&capsule, "capsule", KIT_CAPSULE_MAXIMUM_BYTES)?;
    let old_digest = sha3_512(&old);
    if read_qvcs_structure(&old).is_err() {
        return Err(refuse("capsule: not a sealed capsule"));
    }
    let (directory, name) = split(&output)?;
    let parents = retention_directories(&[directory])?;
    let secret = read_backup_secrets(1)?.remove(0);
    let key = SeedKey::from_seed(&*open_ml_kem_1024_seed_backup(&backup, &secret)?)?;
    drop(secret);
    if key.reference() != key_ref {
        return Err(refuse("keyBackup: the key is not the one keyRef names"));
    }
    let cohort: [u8; 64] = from_hex(&intent.expected_cohort_ref().digest_value)?
        .try_into()
        .map_err(|_| anyhow!("intent: cohort reference"))?;
    let fresh = reseal_qvcs(&old, &[key.candidate()], &cohort, &new_key, draw, cancelled)?;
    drop(key);
    if sha3_512(&fresh) == old_digest {
        return Err(anyhow!("rotation produced the same carrier"));
    }
    if cancelled() {
        return Err(anyhow!("cancelled"));
    }
    let published = publish_new_file(&parents[0], &name, &fresh);
    let mut publication = published.report("capsule");
    publication
        .as_object_mut()
        .expect("an object")
        .remove("kind");
    let mut report = report_base();
    report.insert("publication".into(), publication);
    // A refused publication, such as an existing output, is an outcome rather than an error.
    if !published.complete() {
        report.insert("rotated".into(), json!(false));
        report.insert(
            "readback".into(),
            json!({"framing": false, "byteIdentical": false, "sourceUnchanged": false}),
        );
        return finish("rotate", report, false, ctx);
    }
    // What counts is the delivered file: framed as a sealed capsule, byte-identical to the carrier
    // produced, and the carrier it replaces still untouched.
    let written =
        read_bounded_control(&published.output_path, "capsule", KIT_CAPSULE_MAXIMUM_BYTES)?;
    let source = read_bounded_control(&capsule, "capsule", KIT_CAPSULE_MAXIMUM_BYTES)?;
    let readback = json!({
        "framing": read_qvcs_structure(&written).is_ok(),
        "byteIdentical": written[..] == fresh[..],
        "sourceUnchanged": sha3_512(&source) == old_digest,
    });
    let rotated = readback
        .as_object()
        .expect("an object")
        .values()
        .all(|v| v == true);
    report.insert("rotated".into(), json!(rotated));
    report.insert("readback".into(), readback);
    report.insert("newKeyRef".into(), reference_value(&new_ref));
    report.insert("newKeyFingerprint".into(), json!(fingerprint(&new_ref)));
    finish("rotate", report, rotated, ctx)
}

/// The receipt is well formed, binds both pins, and carries the owner's signature.
fn verify_receipt(
    receipt: &[u8],
    owner: &[u8],
    slh_owner: Option<&[u8]>,
    historical: bool,
    predecessor: &RecoveryIntent,
    successor: &RecoveryIntent,
) -> Result<()> {
    if (receipt.first() == Some(&b'{')) != historical {
        return Err(anyhow!("receipt profile mismatch"));
    }
    if !historical {
        let raw = owner
            .strip_prefix(&ML_DSA_87_SPKI_PREFIX[..])
            .ok_or_else(|| anyhow!("invalid owner key"))?;
        let mut raw = raw.to_vec();
        if raw.len() != 2592 {
            return Err(anyhow!("invalid owner key"));
        }
        let suite = if let Some(key) = slh_owner {
            let pk = key
                .strip_prefix(&qvault_openssl_provider::SLH_SPKI_PREFIX[..])
                .filter(|k| k.len() == 64)
                .ok_or_else(|| anyhow!("invalid SLH owner key"))?;
            raw.extend_from_slice(pk);
            COMPOSITE_SIGNATURE_SUITE_ID
        } else {
            SIGNATURE_SUITE_ID
        };
        let inspected = inspect_reshare_qsig(suite, receipt)?;
        if inspected.embedded_public_key.as_deref() != Some(raw.as_slice()) {
            return Err(anyhow!("wrong receipt owner"));
        }
        check_reshare_pins(
            &inspected.signature_input.value["continuityRecord"],
            predecessor,
            successor,
        )?;
        if verify_reshare_qsig(suite, receipt, &raw)?.valid {
            return Ok(());
        }
        return Err(anyhow!("invalid signed continuity"));
    }
    if slh_owner.is_some() {
        return Err(anyhow!("legacy receipt does not satisfy selected suite"));
    }
    let (record, signature) = read_reshare_receipt(receipt, predecessor, successor)?;
    let context = RESHARE_CONTINUITY_PROFILE_ID.as_bytes();
    if verify_ml_dsa_87(owner, context, &record, &signature)? {
        Ok(())
    } else {
        Err(anyhow!("invalid signed continuity"))
    }
}

pub(crate) fn run_check_reshare(config: &Path, ctx: CliContext) -> Result<()> {
    let config = read_config(
        config,
        &["intent", "ownerPublicKey", "receipt", "successorIntent"],
        &[
            "receiptSuiteId",
            "ownerSlhPublicKey",
            "historicalReceiptProfile",
        ],
    )?;
    qualified_platform()?;
    let predecessor = threshold_pin(&path(&config["intent"])?)?;
    let owner = read_bounded_control(
        &path(&config["ownerPublicKey"])?,
        "ownerPublicKey",
        CONTROL_MAXIMUM_BYTES,
    )?;
    let successor = pin(&path(&config["successorIntent"])?)?;
    let receipt =
        read_bounded_control(&path(&config["receipt"])?, "receipt", RECEIPT_MAXIMUM_BYTES)?;
    let historical = match config.get("historicalReceiptProfile") {
        None => false,
        Some(id)
            if id == RESHARE_CONTINUITY_PROFILE_ID && config.get("receiptSuiteId").is_none() =>
        {
            true
        }
        _ => return Err(invalid_configuration()),
    };
    let slh = match (
        config.get("receiptSuiteId"),
        config.get("ownerSlhPublicKey"),
    ) {
        (None, None) => None,
        (Some(id), Some(filename)) if id == COMPOSITE_SIGNATURE_SUITE_ID => Some(
            read_bounded_control(&path(filename)?, "ownerSlhPublicKey", 82)?,
        ),
        _ => return Err(invalid_configuration()),
    };
    verify_receipt(
        &receipt,
        &owner,
        slh.as_ref().map(|key| key.as_slice()),
        historical,
        &predecessor,
        &successor,
    )
    .map_err(|error| refuse(format!("receipt: {error}")))?;
    let mut report = report_base();
    report.insert("continuityVerified".into(), json!(true));
    finish("check-reshare", report, true, ctx)
}

pub(crate) fn run_reshare(config: &Path, ctx: CliContext) -> Result<()> {
    let config = read_config(
        config,
        &[
            "acknowledgeIndependentRetention",
            "capsuleDirectories",
            "capsules",
            "intent",
            "ownerPublicKey",
            "pinOutputs",
            "receiptOutput",
            "threshold",
        ],
        &[],
    )?;
    let directories = paths(&config["capsuleDirectories"])?;
    let capsules = paths(&config["capsules"])?;
    let pins = paths(&config["pinOutputs"])?;
    let receipt_output = path(&config["receiptOutput"])?;
    let threshold = small(&config["threshold"], 2, PERSONAL_MAXIMUM_CAPSULES - 1)?;
    let count = directories.len();
    if config["acknowledgeIndependentRetention"] != true
        || pins.len() != 2
        || !(2..=PERSONAL_MAXIMUM_CAPSULES as usize).contains(&capsules.len())
        || usize::from(threshold) >= count
        || count > PERSONAL_MAXIMUM_CAPSULES as usize
    {
        return Err(invalid_configuration());
    }
    qualified_platform()?;
    let reader = reader_identity()?;
    let intent = threshold_pin(&path(&config["intent"])?)?;
    let owner = read_bounded_control(
        &path(&config["ownerPublicKey"])?,
        "ownerPublicKey",
        CONTROL_MAXIMUM_BYTES,
    )?;
    let signing_key = read_secret_pipe(SIGNING_KEY_MAXIMUM_BYTES)
        .and_then(|der| MlDsa87SigningKey::from_pkcs8_der(&der).ok())
        .ok_or_else(|| {
            refuse("secret: secret-input-invalid; an ML-DSA-87 PKCS#8 DER key is required on fd 3")
        })?;
    if signing_key.public_key_spki() != owner[..] {
        return finish_reshare(ctx, Outputs::default(), None);
    }
    let pin_targets = pins
        .iter()
        .map(|pin| split(pin))
        .collect::<Result<Vec<_>>>()?;
    let (receipt_directory, receipt_name) = split(&receipt_output)?;
    let mut retained: Vec<&Path> = directories.iter().map(PathBuf::as_path).collect();
    retained.extend(pin_targets.iter().map(|(directory, _)| *directory));
    retained.push(receipt_directory);
    let parents = retention_directories(&retained)?;
    let capsule_parents: Vec<&OutputParent> = parents[..count].iter().collect();
    let pin_parents: Vec<(&OutputParent, OsString)> = pin_targets
        .iter()
        .zip(&parents[count..count + 2])
        .map(|((_, name), parent)| (parent, name.clone()))
        .collect();
    let mut outputs = Outputs::default();
    let checked = (|| -> Result<usize> {
        let inputs = capsules
            .iter()
            .map(|capsule| read_bounded_control(capsule, "capsules", RESHARE_INPUT_MAXIMUM_BYTES))
            .collect::<Result<Vec<_>>>()?;
        let views: Vec<&[u8]> = inputs.iter().map(|bytes| bytes.as_slice()).collect();
        let successor_kit =
            reshare_personal_cohort(&views, &intent, threshold, count as u8, draw, cancelled)?;
        drop(inputs);
        let kit = &successor_kit.kit;
        let successor = RecoveryIntent::from_canonical_json(&kit.recovery_intent, cancelled)?;
        let receipt = sign_reshare_qsig(
            SIGNATURE_SUITE_ID,
            &successor_kit.record,
            signing_key.raw_public_key(),
            &signing_key,
            None,
        )?;
        verify_receipt(&receipt, &owner, None, false, &intent, &successor)?;
        // Every planned subset and the full set authenticate completely, first in memory and
        // then from the delivered files.
        let plan = self_check_subsets(count, threshold.into())?;
        let mut sets = plan.subsets.clone();
        sets.push((0..count).collect());
        let all_recover = |read: &dyn Fn(usize) -> Result<Zeroizing<Vec<u8>>>| -> Result<bool> {
            for set in &sets {
                let bytes = set.iter().map(|&i| read(i)).collect::<Result<Vec<_>>>()?;
                let views: Vec<&[u8]> = bytes.iter().map(|b| b.as_slice()).collect();
                if !recovers_any(&views, &successor, cancelled)? {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        if !all_recover(&|i| Ok(Zeroizing::new(kit.capsules[i].to_vec())))? {
            return Err(anyhow!("reshare self-check failed"));
        }
        publish_capsules(
            &mut outputs,
            kit,
            &capsule_parents,
            false,
            |_| None,
            &mut [0; 2],
        )?;
        let delivered = outputs.capsule_paths();
        if delivered.len() != count
            || !all_recover(&|i| {
                read_bounded_control(&delivered[i], "capsule", KIT_CAPSULE_MAXIMUM_BYTES)
            })?
        {
            return Err(anyhow!("delivery readback mismatch"));
        }
        let receipt_path = outputs.publish(
            "continuity-receipt",
            &parents[count + 2],
            &receipt_name,
            &receipt,
            None,
        )?;
        let readback = read_bounded_control(&receipt_path, "receipt", RECEIPT_MAXIMUM_BYTES)?;
        verify_receipt(&readback, &owner, None, false, &intent, &successor)?;
        outputs.pins(&pin_parents, &kit.recovery_intent)?;
        if reader_identity()? != reader {
            return Err(anyhow!("reader changed"));
        }
        Ok(plan.subsets.len())
    })();
    finish_reshare(ctx, outputs, checked.ok())
}

fn finish_reshare(ctx: CliContext, outputs: Outputs, checked: Option<usize>) -> Result<()> {
    let mut report = report_base();
    report.insert("reshared".into(), json!(checked.is_some()));
    if let Some(subsets_checked) = checked {
        report.insert("subsetsChecked".into(), json!(subsets_checked));
    } else {
        let error = if cancelled() {
            "cancelled"
        } else {
            "reshare-incomplete"
        };
        report.insert("error".into(), json!(error));
    }
    report.insert("outputs".into(), json!(outputs.0));
    finish("reshare", report, checked.is_some(), ctx)
}
