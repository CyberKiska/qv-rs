//! `v3 provision-key` and `v3 create`: the independent Rust creator. It takes the JavaScript
//! creator's canonical JSON configuration and runs the same transaction in each custody mode,
//! in process and with no JavaScript:
//! 1. check the qualified platform tuple and record this executable's digest;
//! 2. hold every source, then create the kit and recover it in memory;
//! 3. revalidate the sources;
//! 4. publish each output as a new file, never replacing one, and read it back;
//! 5. recover the kit again from the delivered files;
//! 6. check that this executable is unchanged.
//!
//! The report uses the JavaScript creator's vocabulary.
//! Nothing here makes bytes conforming or enables production.

use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use qvault_core::bytes::to_hex;
use qvault_core::hash::sha3_512;
use qvault_core::manifest::jcs::canonicalize_json_to_bytes;
use qvault_core::v3::archive_objects::archive_state::{
    INVENTORY_PROFILE_ID, MULTI_ENTRY_PROFILE_ID, PERSONAL_THRESHOLD_PROFILE_ID,
    PROFILE_ID as DEFAULT_PROFILE_ID,
};
use qvault_core::v3::archive_objects::TypedReference;
use qvault_core::v3::create::{
    create_personal_kit, CreationEntry, Disclosure, PersonalKit, MAXIMUM_SOURCE_BYTES,
};
use qvault_core::v3::format::{decode_canonical_json, JsonDecoderLimits};
use qvault_core::v3::kit_check::{
    recovers_entries, recovers_expected_entries, self_check_subsets, EntryFingerprint,
    ExpectedEntries, SeedKey, SubsetPlan, SELF_CHECK_SUBSET_CAP,
};
use qvault_core::v3::m2::{
    read_qvcs_structure, read_qvct_structure, recipient_public_key_digest,
    validate_entry_media_type, M2Error, M2ErrorCode, M2Result, RecoveryIntent,
};
use qvault_directory::process;
use qvault_openssl_provider::{
    open_ml_kem_1024_seed_backup, seal_ml_kem_1024_seed_backup, PKCS8_BACKUP_BYTES,
    PKCS8_BACKUP_SECRET_BYTES,
};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

mod maintain;
mod streamed;
pub(super) use maintain::{run_check_reshare, run_reshare, run_rotate};

use super::super::errors::reported_exit;
use super::super::{CliContext, Custody, V3CreateArgs};
use super::v3_fs::{
    explicit_path, open_regular, public_key_reference, publish_new_file, read_backup_secrets,
    read_bounded_control, refuse, FileIdentity, OutputParent,
};

const CONFIG_MAXIMUM_BYTES: u64 = 16_384;
const CONTROL_MAXIMUM_BYTES: u64 = 4_096;
/// The JavaScript kit's per-capsule read bound (`V3_KIT_CAPSULE_MAXIMUM_BYTES`).
const KIT_CAPSULE_MAXIMUM_BYTES: u64 = 1_050_268;
/// The JavaScript kit's padding floor bound (`V3_KIT_PADDING_FLOOR_MAXIMUM_CLASS`).
const PADDING_FLOOR_MAXIMUM_CLASS: u64 = 3;
const PERSONAL_MAXIMUM_CAPSULES: u64 = 16;
/// The one qualified tuple, as `v3-platform-tuples.js` names it: darwin, arm64, this build.
const QUALIFIED_OS_BUILD: &str = "26B131";
const READER_MAXIMUM_BYTES: u64 = 512 * 1024 * 1024;
/// ML-KEM-1024-RFC9935-SPKI-DER-v1: this prefix, then the 1,568-byte encapsulation key.
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x06, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x03, 0x03, 0x82, 0x06, 0x21, 0x00,
];
const SPKI_BYTES: usize = 1_590;
/// `V3_DEFAULT_PRIVATE_METADATA`: the private entry name and media type when none is chosen.
const DEFAULT_ENTRY: (&str, &str) = ("recovered.bin", "application/octet-stream");

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    OwnerKey,
    Custodian,
    Transparent,
    Threshold,
}

fn invalid_configuration() -> anyhow::Error {
    refuse("config: invalid-configuration")
}

/// Absolute, normalized and without NUL: `path.isAbsolute(p) && path.normalize(p) === p`.
fn is_explicit(text: &str) -> bool {
    text.len() > 1
        && text.starts_with('/')
        && !text.contains('\0')
        && text[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn path(value: &Value) -> Result<PathBuf> {
    value
        .as_str()
        .filter(|text| is_explicit(text))
        .map(PathBuf::from)
        .ok_or_else(invalid_configuration)
}

fn paths(value: &Value) -> Result<Vec<PathBuf>> {
    value
        .as_array()
        .ok_or_else(invalid_configuration)?
        .iter()
        .map(path)
        .collect()
}

fn small(value: &Value, minimum: u64, maximum: u64) -> Result<u8> {
    value
        .as_u64()
        .filter(|number| (minimum..=maximum).contains(number))
        .map(|number| number as u8)
        .ok_or_else(invalid_configuration)
}

/// The closed canonical configuration: every required member, and only the optional ones.
fn read_config(config: &Path, required: &[&str], optional: &[&str]) -> Result<Value> {
    if !config.to_str().is_some_and(is_explicit) {
        return Err(invalid_configuration());
    }
    let bytes = read_bounded_control(config, "config", CONFIG_MAXIMUM_BYTES)?;
    let decoded = decode_canonical_json(
        &bytes,
        JsonDecoderLimits {
            maximum_bytes: CONFIG_MAXIMUM_BYTES as usize,
            maximum_depth: 3,
            maximum_object_members: 16,
            maximum_array_items: 16,
            maximum_string_utf8_bytes: 4_096,
        },
    )
    .map_err(|_| invalid_configuration())?;
    let object = decoded
        .value
        .as_object()
        .ok_or_else(invalid_configuration)?;
    if !required.iter().all(|key| object.contains_key(*key))
        || !object
            .keys()
            .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
    {
        return Err(invalid_configuration());
    }
    Ok(decoded.value)
}

fn harden() -> Result<()> {
    process::disable_core_dumps().context("process: core files cannot be disabled")?;
    process::record_termination_signals().context("process: termination signals cannot be recorded")
}

fn cancelled() -> bool {
    process::termination_requested()
}

fn qualified_platform() -> Result<()> {
    let build = process::os_build().ok();
    if cfg!(all(target_os = "macos", target_arch = "aarch64"))
        && build.as_deref() == Some(QUALIFIED_OS_BUILD)
    {
        return Ok(());
    }
    Err(refuse(format!(
        "unsupported-environment: creation requires the qualified platform darwin/arm64/{QUALIFIED_OS_BUILD}; \
         this is {}/{}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        build.as_deref().unwrap_or("unknown")
    )))
}

/// SHA3-512 of this executable's bytes, taken before and after the transaction.
fn reader_identity() -> Result<String> {
    let executable = fs::canonicalize(std::env::current_exe()?)?;
    let (file, identity) = open_regular(&executable, "reader", READER_MAXIMUM_BYTES)?;
    let mut bytes = vec![0_u8; identity.length as usize];
    file.read_exact_at(&mut bytes, 0)
        .context("reader: executable is unreadable")?;
    Ok(to_hex(&sha3_512(&bytes)))
}

fn uuid_v4() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| anyhow!("entropy unavailable"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = to_hex(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

fn random_seed() -> Result<Zeroizing<[u8; 64]>> {
    let mut seed = Zeroizing::new([0_u8; 64]);
    getrandom::fill(seed.as_mut()).map_err(|_| anyhow!("entropy unavailable"))?;
    Ok(seed)
}

fn reference_bytes(reference: &TypedReference) -> Result<Vec<u8>> {
    Ok(canonicalize_json_to_bytes(&json!({
        "digestAlgorithm": reference.digest_algorithm,
        "digestValue": reference.digest_value,
        "objectType": reference.object_type,
    }))?)
}

/// A display aid for comparing a public key out of band: the first 128 bits of its reference
/// digest in eight groups of four hexadecimal digits.
fn fingerprint(reference: &TypedReference) -> String {
    reference.digest_value.as_bytes()[..32]
        .chunks(4)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

fn spki(public_key: &[u8]) -> Vec<u8> {
    [&SPKI_PREFIX[..], public_key].concat()
}

/// A custodian's public key: the exact SPKI wrapper and its reference.
fn custodian_key(path: &Path) -> Result<(Vec<u8>, TypedReference)> {
    let bytes = read_bounded_control(path, "publicKeys", SPKI_BYTES as u64)?;
    if bytes.len() != SPKI_BYTES || bytes[..SPKI_PREFIX.len()] != SPKI_PREFIX {
        return Err(refuse(
            "publicKeys: not an ML-KEM-1024 SubjectPublicKeyInfo",
        ));
    }
    let key = bytes[SPKI_PREFIX.len()..].to_vec();
    let digest = recipient_public_key_digest(&key)
        .map_err(|_| refuse("publicKeys: not an ML-KEM-1024 SubjectPublicKeyInfo"))?;
    Ok((key, TypedReference::from_digest("public-key", &digest)))
}

/// A source held open from capture to the final revalidation; never reopened by name.
struct Source {
    path: PathBuf,
    file: File,
    identity: FileIdentity,
    bytes: Zeroizing<Vec<u8>>,
}

fn source_entries<'a>(
    layout: &'a [(&str, Option<&str>, PathBuf)],
    sources: &'a [Source],
) -> Vec<CreationEntry<'a>> {
    layout
        .iter()
        .zip(sources)
        .map(|((name, media, _), source)| CreationEntry {
            logical_name: name,
            media_type: *media,
            bytes: &source.bytes,
        })
        .collect()
}

fn capture_sources(paths: &[&Path]) -> Result<Vec<Source>> {
    let mut sources: Vec<Source> = Vec::with_capacity(paths.len());
    let mut total = 0_u64;
    for path in paths {
        let remaining = MAXIMUM_SOURCE_BYTES as u64 - total;
        let (file, identity) = open_regular(path, "source", remaining)?;
        if sources.iter().any(|source| {
            (source.identity.device, source.identity.inode) == (identity.device, identity.inode)
        }) {
            return Err(refuse("source: a source file is repeated"));
        }
        let mut bytes = Zeroizing::new(vec![0_u8; identity.length as usize]);
        file.read_exact_at(&mut bytes, 0)
            .context("source: input is unreadable")?;
        total += identity.length;
        sources.push(Source {
            path: path.to_path_buf(),
            file,
            identity,
            bytes,
        });
    }
    if !sources_unchanged(&sources) {
        return Err(refuse("source: input changed while being read"));
    }
    Ok(sources)
}

/// Each held source still has its identity, its path still names it, and it still has the
/// captured bytes.
fn sources_unchanged(sources: &[Source]) -> bool {
    sources.iter().all(|source| {
        let mut again = Zeroizing::new(vec![0_u8; source.bytes.len() + 1]);
        source
            .file
            .metadata()
            .is_ok_and(|held| FileIdentity::of(&held) == source.identity)
            && fs::symlink_metadata(&source.path).is_ok_and(|named| {
                (named.dev(), named.ino()) == (source.identity.device, source.identity.inode)
            })
            && source.file.read_at(&mut again, 0).ok() == Some(source.bytes.len())
            && again[..source.bytes.len()] == source.bytes[..]
    })
}

/// Separate explicit directories, private to their owner and distinct on disk, each held with a
/// shared lock so that `clean-orphan` refuses them while this transaction runs.
fn retention_directories(directories: &[&Path]) -> Result<Vec<OutputParent>> {
    let mut parents: Vec<OutputParent> = Vec::with_capacity(directories.len());
    for directory in directories {
        let parent = OutputParent::open(&explicit_path(directory, "output")?)?;
        let held = parent.directory.metadata()?;
        if parents.iter().any(|other| {
            other
                .directory
                .metadata()
                .is_ok_and(|seen| (seen.dev(), seen.ino()) == (held.dev(), held.ino()))
        }) {
            return Err(refuse(
                "output: separate retention directories are required for capsules, pins and keys",
            ));
        }
        parent.directory.try_lock_shared().map_err(|_| {
            refuse("output: cannot acquire the creation lock on an output directory")
        })?;
        parents.push(parent);
    }
    Ok(parents)
}

fn split(path: &Path) -> Result<(&Path, OsString)> {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => Ok((parent, name.to_owned())),
        _ => Err(invalid_configuration()),
    }
}

/// The outputs of one transaction, in order; a failed or incomplete output ends it.
#[derive(Default)]
struct Outputs(Vec<Value>);

impl Outputs {
    fn publish(
        &mut self,
        kind: &str,
        parent: &OutputParent,
        name: &OsString,
        bytes: &[u8],
        details: Option<Value>,
    ) -> Result<PathBuf> {
        if cancelled() {
            return Err(anyhow!("cancelled"));
        }
        let published = publish_new_file(parent, name, bytes);
        let mut report = published.report(kind);
        if let Some(Value::Object(details)) = details {
            report.as_object_mut().expect("an object").extend(details);
        }
        self.0.push(report);
        if !published.complete() {
            return Err(anyhow!("output incomplete"));
        }
        Ok(published.output_path)
    }

    fn pins(&mut self, pins: &[(&OutputParent, OsString)], intent: &[u8]) -> Result<()> {
        for (parent, name) in pins {
            let path = self.publish("cohort-pin", parent, name, intent, None)?;
            let readback = read_bounded_control(&path, "pin", CONTROL_MAXIMUM_BYTES)?;
            RecoveryIntent::from_canonical_json(&readback, cancelled)
                .map_err(|_| anyhow!("pin readback"))?;
            if readback[..] != *intent {
                return Err(anyhow!("pin readback mismatch"));
            }
        }
        Ok(())
    }

    fn capsule_paths(&self) -> Vec<PathBuf> {
        self.0
            .iter()
            .filter(|output| output["kind"] == "capsule")
            .filter_map(|output| output["outputPath"].as_str().map(PathBuf::from))
            .collect()
    }
}

/// The subset checks of one plan, recorded as they run so that a stop leaves a true record.
struct Checks<'a> {
    plan: &'a SubsetPlan,
    count: usize,
    subsets: Vec<Value>,
    full_set: Option<bool>,
}

impl<'a> Checks<'a> {
    fn new(plan: &'a SubsetPlan, count: usize) -> Self {
        Self {
            plan,
            count,
            subsets: Vec::new(),
            full_set: None,
        }
    }

    /// `recover` reports whether one set of capsule positions recovers; an error is a stop.
    fn run(&mut self, mut recover: impl FnMut(&[usize]) -> Result<bool>) -> Result<bool> {
        let plan = self.plan;
        for subset in &plan.subsets {
            let recovered = recover(subset.as_slice())?;
            self.subsets
                .push(json!({"capsules": subset, "recovered": recovered}));
        }
        let all: Vec<usize> = (0..self.count).collect();
        self.full_set = Some(recover(&all)?);
        Ok(self.subsets.iter().all(|check| check["recovered"] == true)
            && self.full_set == Some(true))
    }

    fn report(&self) -> Value {
        json!({
            "subsetSize": self.plan.subsets[0].len(),
            "cap": SELF_CHECK_SUBSET_CAP,
            "cover": self.plan.cover.as_str(),
            "planned": self.plan.subsets.len(),
            "subsets": self.subsets,
            "fullSet": self.full_set,
        })
    }
}

fn recover_files(
    paths: &[PathBuf],
    positions: &[usize],
    intent: &RecoveryIntent,
    key: Option<&SeedKey>,
    entries: ExpectedEntries<'_>,
) -> Result<bool> {
    let mut capsules = Vec::with_capacity(positions.len());
    for &position in positions {
        capsules.push(read_bounded_control(
            &paths[position],
            "capsule",
            KIT_CAPSULE_MAXIMUM_BYTES,
        )?);
    }
    let views: Vec<&[u8]> = capsules.iter().map(|bytes| bytes.as_slice()).collect();
    Ok(recovers_expected_entries(
        &views, intent, key, entries, cancelled,
    )?)
}

fn recover_copies(
    copies: &[Zeroizing<Vec<u8>>],
    positions: &[usize],
    intent: &RecoveryIntent,
    key: Option<&SeedKey>,
    entries: &[CreationEntry<'_>],
) -> Result<bool> {
    let views: Vec<&[u8]> = positions.iter().map(|&i| copies[i].as_slice()).collect();
    Ok(recovers_entries(&views, intent, key, entries, cancelled)?)
}

fn create_kit(
    profile: &str,
    geometry: (u8, u8),
    entries: &[CreationEntry<'_>],
    disclosure: &Disclosure<'_>,
) -> Result<(PersonalKit, RecoveryIntent)> {
    let kit = create_personal_kit(
        profile,
        geometry.0,
        geometry.1,
        entries,
        disclosure,
        |output: &mut [u8]| {
            getrandom::fill(output).map_err(|_| M2Error::new(M2ErrorCode::ProviderFailure))
        },
        cancelled,
    )?;
    let intent = RecoveryIntent::from_canonical_json(&kit.recovery_intent, cancelled)?;
    Ok((kit, intent))
}

/// Publish each capsule as `<uuid>.<extension>` in its directory, then read it back: it must
/// have its carrier's framing and be byte-identical.
fn publish_capsules(
    outputs: &mut Outputs,
    kit: &PersonalKit,
    directories: &[&OutputParent],
    sealed: bool,
    details: impl Fn(usize) -> Option<Value>,
    readback: &mut [u64; 2],
) -> Result<()> {
    let extension = if sealed { "qvcs" } else { "qvct" };
    for (index, capsule) in kit.capsules.iter().enumerate() {
        let parent = directories[index.min(directories.len() - 1)];
        let name = OsString::from(format!("{}.{extension}", uuid_v4()?));
        let path = outputs.publish("capsule", parent, &name, capsule, details(index))?;
        let bytes = read_bounded_control(&path, "capsule", KIT_CAPSULE_MAXIMUM_BYTES)?;
        let framed = if sealed {
            read_qvcs_structure(&bytes).is_ok()
        } else {
            read_qvct_structure(&bytes).is_ok()
        };
        let identical = bytes[..] == capsule[..];
        readback[0] += u64::from(framed);
        readback[1] += u64::from(identical);
        if !framed || !identical {
            return Err(anyhow!("capsule readback mismatch"));
        }
    }
    Ok(())
}

pub(super) fn run_provision_key(config: &Path, ctx: CliContext) -> Result<()> {
    harden()?;
    let config = read_config(config, &["keyBackupOutput"], &[])?;
    qualified_platform()?;
    let output = path(&config["keyBackupOutput"])?;
    let (directory, name) = split(&output)?;
    let parents = retention_directories(&[directory])?;
    let parent = &parents[0];
    let secret = read_backup_secrets(1)?.remove(0);
    let key = SeedKey::from_seed(&*random_seed()?)?;
    let reference = key.reference();
    let backup = Zeroizing::new(seal_ml_kem_1024_seed_backup(key.seed(), &secret)?);
    let mut outputs = Outputs::default();
    let mut reference_name = name.clone();
    reference_name.push(".public-ref.json");
    let mut key_name = name.clone();
    key_name.push(".public-key.der");
    // Provisioned only when the written bytes reopen under the secret to the key the written
    // reference and public key name. Visible files stay reported as committed regardless.
    let provisioned = (|| -> Result<()> {
        let backup_path = outputs.publish("protected-key", parent, &name, &backup, None)?;
        let reference_path = outputs.publish(
            "public-key-reference",
            parent,
            &reference_name,
            &reference_bytes(&reference)?,
            None,
        )?;
        let key_path = outputs.publish(
            "public-key",
            parent,
            &key_name,
            &spki(key.public_key()),
            None,
        )?;
        let claimed = public_key_reference(&read_bounded_control(
            &reference_path,
            "public-key-reference",
            CONTROL_MAXIMUM_BYTES,
        )?)?;
        let (_, derived) = custodian_key(&key_path)?;
        let readback =
            read_bounded_control(&backup_path, "protected-key", PKCS8_BACKUP_BYTES as u64)?;
        if readback.as_slice() != backup.as_slice() {
            return Err(anyhow!("protected key readback mismatch"));
        }
        let reopened = SeedKey::from_seed(&*open_ml_kem_1024_seed_backup(&readback, &secret)?)?;
        if claimed != reference || derived != reference || reopened.reference() != reference {
            return Err(anyhow!("readback mismatch"));
        }
        Ok(())
    })()
    .is_ok();
    let mut report = disabled();
    report.insert("keyProvisioned".into(), json!(provisioned));
    if provisioned {
        report.insert("fingerprint".into(), json!(fingerprint(&reference)));
        report.insert(
            "keyBackupSha3_512".into(),
            json!(to_hex(&sha3_512(&backup))),
        );
    }
    report.insert("outputs".into(), json!(outputs.0));
    finish("v3 provision-key", report, provisioned, ctx)
}

fn disabled() -> Map<String, Value> {
    let Value::Object(map) = json!({
        "status": "exploratory-disabled",
        "conformingBytesEnabled": false,
        "productionEligible": false,
        "releaseEligible": false,
        "environment": "qualified",
    }) else {
        unreachable!()
    };
    map
}

fn finish(command: &str, mut report: Map<String, Value>, ok: bool, ctx: CliContext) -> Result<()> {
    report.insert("command".into(), json!(command));
    report.insert("ok".into(), json!(ok));
    report.insert("cliSchemaVersion".into(), json!(1));
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if !ctx.quiet {
        for output in report
            .get("outputs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            println!(
                "{} {} {}",
                output["kind"].as_str().unwrap_or_default(),
                output["visibility"].as_str().unwrap_or_default(),
                output["outputPath"].as_str().unwrap_or_default()
            );
        }
        println!("{command}: {}", if ok { "complete" } else { "incomplete" });
    }
    if ok {
        Ok(())
    } else {
        Err(reported_exit(1))
    }
}

fn resolve(args: &V3CreateArgs) -> Result<(Mode, &'static str)> {
    let custody = |custody: Option<Custody>| match custody.unwrap_or(Custody::OwnerKey) {
        Custody::OwnerKey => Mode::OwnerKey,
        Custody::DistinctCustodian => Mode::Custodian,
        Custody::Transparent => Mode::Transparent,
    };
    match args.profile.as_deref() {
        None => Ok((custody(args.custody), DEFAULT_PROFILE_ID)),
        Some(MULTI_ENTRY_PROFILE_ID) => Ok((custody(args.custody), MULTI_ENTRY_PROFILE_ID)),
        Some(PERSONAL_THRESHOLD_PROFILE_ID) if args.custody.is_none() => {
            Ok((Mode::Threshold, PERSONAL_THRESHOLD_PROFILE_ID))
        }
        Some(INVENTORY_PROFILE_ID) if args.custody.is_none() => {
            Ok((Mode::Threshold, INVENTORY_PROFILE_ID))
        }
        Some(_) => Err(invalid_configuration()),
    }
}

pub(super) fn run_create(args: V3CreateArgs, ctx: CliContext) -> Result<()> {
    harden()?;
    let (mode, profile) = resolve(&args)?;
    let multiple = profile == MULTI_ENTRY_PROFILE_ID;
    let large = args.resource_profile.is_some();
    if large && multiple {
        return Err(refuse(
            "resource-limit: large creation supports single-entry kits",
        ));
    }
    let (mut required, mut optional): (Vec<&str>, Vec<&str>) = match mode {
        Mode::OwnerKey => (
            vec!["capsuleDirectory", "keyBackup", "keyBackupOutput", "keyRef"],
            vec!["paddingFloorClassId", "threshold", "capsuleCount"],
        ),
        Mode::Custodian => (
            vec!["capsuleDirectories", "publicKeys"],
            vec!["paddingFloorClassId", "threshold"],
        ),
        Mode::Transparent => (vec!["capsuleDirectory"], vec![]),
        Mode::Threshold => (vec!["capsuleDirectories", "threshold"], vec![]),
    };
    required.extend([
        "acknowledgeIndependentRetention",
        "pinOutputs",
        if multiple { "sources" } else { "source" },
    ]);
    if !multiple {
        optional.extend(["logicalName", "mediaType"]);
    }
    let config = read_config(&args.config, &required, &optional)?;
    let has = |key: &str| config.get(key).is_some();
    if config["acknowledgeIndependentRetention"] != true {
        return Err(invalid_configuration());
    }
    let pins = paths(&config["pinOutputs"])?;
    if pins.len() != 2 || pins[0] == pins[1] || has("logicalName") != has("mediaType") {
        return Err(invalid_configuration());
    }
    let floor = match config.get("paddingFloorClassId") {
        None => 1,
        Some(value) => small(value, 1, PADDING_FLOOR_MAXIMUM_CLASS)?.into(),
    };
    // Geometry: (threshold, capsules); 2-of-3 unless the configuration names one.
    let threshold = |value: &Value| small(value, 2, PERSONAL_MAXIMUM_CAPSULES - 1);
    let geometry = match mode {
        Mode::OwnerKey => match (config.get("threshold"), config.get("capsuleCount")) {
            (None, None) => (2, 3),
            (Some(t), Some(n)) => (threshold(t)?, small(n, 3, PERSONAL_MAXIMUM_CAPSULES)?),
            _ => return Err(invalid_configuration()),
        },
        Mode::Custodian => {
            let count = config["publicKeys"].as_array().map_or(0, Vec::len) as u8;
            match config.get("threshold") {
                None if count == 3 => (2, 3),
                Some(t) => (threshold(t)?, count),
                None => return Err(invalid_configuration()),
            }
        }
        Mode::Transparent => (2, 3),
        Mode::Threshold => (
            threshold(&config["threshold"])?,
            config["capsuleDirectories"].as_array().map_or(0, Vec::len) as u8,
        ),
    };
    if geometry.0 >= geometry.1 || u64::from(geometry.1) > PERSONAL_MAXIMUM_CAPSULES {
        return Err(invalid_configuration());
    }
    if large && geometry.0 > 5 {
        return Err(refuse(
            "resource-limit: large creation requires a threshold from 2 through 5",
        ));
    }
    // Entries: (logical name, media type, source path), multi-entry sources in name order.
    fn chosen_media(value: &Value) -> Result<Option<&str>> {
        validate_entry_media_type(value).map_err(|_| invalid_configuration())?;
        Ok(value.as_str())
    }
    let mut layout: Vec<(&str, Option<&str>, PathBuf)> = Vec::new();
    if multiple {
        let sources = config["sources"]
            .as_array()
            .ok_or_else(invalid_configuration)?;
        if !(2..=16).contains(&sources.len()) {
            return Err(invalid_configuration());
        }
        for entry in sources {
            let object = entry.as_object().ok_or_else(invalid_configuration)?;
            if object.len() != 3 {
                return Err(invalid_configuration());
            }
            let name = object
                .get("logicalName")
                .and_then(Value::as_str)
                .ok_or_else(invalid_configuration)?;
            let media = chosen_media(object.get("mediaType").ok_or_else(invalid_configuration)?)?;
            layout.push((
                name,
                media,
                path(object.get("source").ok_or_else(invalid_configuration)?)?,
            ));
        }
        layout.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    } else {
        let (name, media) = match config.get("logicalName") {
            Some(name) => (
                name.as_str().ok_or_else(invalid_configuration)?,
                chosen_media(&config["mediaType"])?,
            ),
            None => (DEFAULT_ENTRY.0, Some(DEFAULT_ENTRY.1)),
        };
        layout.push((name, media, path(&config["source"])?));
    }
    let capsule_directories = match mode {
        Mode::OwnerKey | Mode::Transparent => vec![path(&config["capsuleDirectory"])?],
        Mode::Custodian | Mode::Threshold => paths(&config["capsuleDirectories"])?,
    };
    if matches!(mode, Mode::Custodian | Mode::Threshold)
        && capsule_directories.len() != usize::from(geometry.1)
    {
        return Err(invalid_configuration());
    }
    qualified_platform()?;
    let reader = reader_identity()?;

    // Retention directories: capsules, then each pin's, then the key's; all distinct.
    let key_backup_output = match mode {
        Mode::OwnerKey => Some(path(&config["keyBackupOutput"])?),
        _ => None,
    };
    let key_output = key_backup_output.as_deref().map(split).transpose()?;
    let pin_targets = [split(&pins[0])?, split(&pins[1])?];
    let mut directories: Vec<&Path> = capsule_directories.iter().map(PathBuf::as_path).collect();
    directories.extend(pin_targets.iter().map(|(directory, _)| *directory));
    directories.extend(key_output.iter().map(|(directory, _)| *directory));
    let parents = retention_directories(&directories)?;
    let capsule_parents: Vec<&OutputParent> = parents[..capsule_directories.len()].iter().collect();
    let pin_parents = [
        (
            &parents[capsule_directories.len()],
            pin_targets[0].1.clone(),
        ),
        (
            &parents[capsule_directories.len() + 1],
            pin_targets[1].1.clone(),
        ),
    ];

    let source_paths: Vec<&Path> = layout.iter().map(|(_, _, path)| path.as_path()).collect();
    let sources = if large {
        Vec::new()
    } else {
        capture_sources(&source_paths)?
    };
    let plan = self_check_subsets(usize::from(geometry.1), usize::from(geometry.0))?;
    let mut checks = Checks::new(&plan, usize::from(geometry.1));
    let mut outputs = Outputs::default();
    let mut readback = [0_u64; 2];
    let mut report = disabled();

    let complete = match mode {
        Mode::OwnerKey => {
            let key_backup = read_bounded_control(
                &path(&config["keyBackup"])?,
                "keyBackup",
                PKCS8_BACKUP_BYTES as u64,
            )?;
            let key_ref = public_key_reference(&read_bounded_control(
                &path(&config["keyRef"])?,
                "keyRef",
                CONTROL_MAXIMUM_BYTES,
            )?)?;
            let key_parent = &parents[parents.len() - 1];
            let key_name = &key_output.as_ref().expect("owner-key output").1;
            let admitted = if large {
                report.insert("resourceProfile".into(), json!("large"));
                Some(streamed::preflight(
                    &layout[0].2,
                    mode,
                    &capsule_parents,
                    &pin_parents,
                    Some((key_parent, key_name)),
                    floor,
                    geometry,
                )?)
            } else {
                None
            };
            let secret = read_backup_secrets(1)?.remove(0);
            let key = OwnerKey {
                backup: &key_backup,
                reference: &key_ref,
                secret: &secret,
                parent: key_parent,
                name: key_name,
            };
            let result = match admitted {
                Some(admitted) => streamed::create(
                    admitted,
                    profile,
                    mode,
                    &layout[0],
                    &capsule_parents,
                    &pin_parents,
                    &mut checks,
                    &mut outputs,
                    &mut readback,
                    streamed::Keys::Owner(&key, floor),
                ),
                None => owner_key(
                    key,
                    profile,
                    geometry,
                    floor,
                    &layout,
                    sources,
                    &capsule_parents,
                    &pin_parents,
                    &mut outputs,
                    &mut checks,
                ),
            };
            report.insert("deliveryCheck".into(), checks.report());
            if result.is_ok() {
                if let Some(output) = outputs.0.iter().find(|v| v["kind"] == "protected-key") {
                    report.insert(
                        "keyBackupSha3_512".into(),
                        output["keyBackupSha3_512"].clone(),
                    );
                }
            }
            report.insert("custodyMode".into(), json!("owner-key"));
            report.insert(
                "openingKeyConcentration".into(),
                json!("one-owner-key-for-every-capsule"),
            );
            result.is_ok()
        }
        Mode::Custodian => {
            let mut keys = Vec::with_capacity(usize::from(geometry.1));
            for key in paths(&config["publicKeys"])? {
                keys.push(custodian_key(&key)?);
            }
            for (index, (_, reference)) in keys.iter().enumerate() {
                if keys[..index].iter().any(|(_, seen)| seen == reference) {
                    return Err(refuse("publicKeys: a custodian key is repeated"));
                }
            }
            let result = if large {
                report.insert("resourceProfile".into(), json!("large"));
                streamed::preflight(
                    &layout[0].2,
                    mode,
                    &capsule_parents,
                    &pin_parents,
                    None,
                    floor,
                    geometry,
                )
                .and_then(|admitted| {
                    streamed::create(
                        admitted,
                        profile,
                        mode,
                        &layout[0],
                        &capsule_parents,
                        &pin_parents,
                        &mut checks,
                        &mut outputs,
                        &mut readback,
                        streamed::Keys::Custodians(&keys, floor),
                    )
                })
            } else {
                (|| -> Result<()> {
                    let entries = source_entries(&layout, &sources);
                    let throwaway = SeedKey::from_seed(&*random_seed()?)?;

                    let recipients: Vec<&[u8]> =
                        keys.iter().map(|(key, _)| key.as_slice()).collect();
                    let (kit, intent) = create_kit(
                        profile,
                        geometry,
                        &entries,
                        &Disclosure::Sealed {
                            recipients: &recipients,
                            self_check: Some(throwaway.public_key()),
                            padding_floor_class_id: floor,
                        },
                    )?;
                    if !checks.run(|positions| {
                        recover_copies(
                            &kit.self_check_capsules,
                            positions,
                            &intent,
                            Some(&throwaway),
                            &entries,
                        )
                    })? {
                        return Err(anyhow!("creator self-check failed"));
                    }
                    if !sources_unchanged(&sources) {
                        return Err(anyhow!("source changed"));
                    }
                    publish_capsules(
                        &mut outputs,
                        &kit,
                        &capsule_parents,
                        true,
                        |index| {
                            Some(json!({
                                "custodianKeyRef": keys[index].1.digest_value,
                                "custodianKeyFingerprint": fingerprint(&keys[index].1),
                            }))
                        },
                        &mut readback,
                    )?;
                    outputs.pins(&pin_parents, &kit.recovery_intent)
                })()
            };
            report.insert("custodyMode".into(), json!("custodian-keys"));
            report.insert(
                "openingKeyConcentration".into(),
                json!("one-distinct-key-per-capsule"),
            );
            report.insert("creatorHoldsOpeningKey".into(), json!(false));
            let mut check = checks.report();
            check["basis"] = json!("throwaway-key-copies-of-the-same-inner-capsules");
            report.insert("reconstructionCheck".into(), check);
            report.insert(
                "readback".into(),
                json!({"framing": readback[0], "byteIdentical": readback[1], "capsules": geometry.1}),
            );
            result.is_ok()
        }
        Mode::Transparent | Mode::Threshold => {
            let result = if large {
                report.insert("resourceProfile".into(), json!("large"));
                streamed::preflight(
                    &layout[0].2,
                    mode,
                    &capsule_parents,
                    &pin_parents,
                    None,
                    floor,
                    geometry,
                )
                .and_then(|admitted| {
                    streamed::create(
                        admitted,
                        profile,
                        mode,
                        &layout[0],
                        &capsule_parents,
                        &pin_parents,
                        &mut checks,
                        &mut outputs,
                        &mut readback,
                        streamed::Keys::Transparent,
                    )
                })
            } else {
                (|| -> Result<()> {
                    let entries = source_entries(&layout, &sources);
                    let (kit, intent) =
                        create_kit(profile, geometry, &entries, &Disclosure::Transparent)?;
                    if mode == Mode::Threshold {
                        for subset in &plan.subsets {
                            if !recover_copies(&kit.capsules, subset, &intent, None, &entries)? {
                                return Err(anyhow!("creator subset check failed"));
                            }
                        }
                    }
                    let all: Vec<usize> = (0..kit.capsules.len()).collect();
                    if !recover_copies(&kit.capsules, &all, &intent, None, &entries)? {
                        return Err(anyhow!("creator self-check failed"));
                    }
                    if !sources_unchanged(&sources) {
                        return Err(anyhow!("source changed"));
                    }
                    publish_capsules(
                        &mut outputs,
                        &kit,
                        &capsule_parents,
                        false,
                        |_| None,
                        &mut readback,
                    )?;
                    outputs.pins(&pin_parents, &kit.recovery_intent)?;
                    let delivered = outputs.capsule_paths();
                    if !checks.run(|positions| {
                        recover_files(
                            &delivered,
                            positions,
                            &intent,
                            None,
                            ExpectedEntries::Bytes(&entries),
                        )
                    })? {
                        return Err(anyhow!("delivery readback mismatch"));
                    }
                    Ok(())
                })()
            };
            if let Some(reason) = result
                .as_ref()
                .err()
                .map(ToString::to_string)
                .filter(|reason| large && reason.starts_with("resource-limit:"))
            {
                report.insert("resourceError".into(), json!(reason));
            }
            report.insert("deliveryCheck".into(), checks.report());
            report.insert("custodyMode".into(), json!("transparent"));
            report.insert("disclosure".into(), json!("complete-inner-capsule-public"));
            report.insert(
                "openingKeyConcentration".into(),
                json!("none-no-recipient-private-key"),
            );
            report.insert(
                "thresholdShareDisclosure".into(),
                json!("one-unsealed-share-per-capsule-threshold-custody-required"),
            );
            report.insert(
                "readback".into(),
                json!({"framing": readback[0], "byteIdentical": readback[1], "capsules": geometry.1}),
            );
            if mode == Mode::Threshold {
                report.insert("archiveStateProfileId".into(), json!(profile));
            }
            result.is_ok()
        }
    };
    // The kit is complete only if this executable is unchanged at the end.
    let complete = complete && !cancelled() && reader_identity().ok().as_deref() == Some(&*reader);
    if mode == Mode::Custodian {
        // Each custodian confirms their own capsule; the creator cannot open it.
        report.insert("kitDelivered".into(), json!(complete));
        report.insert("kitComplete".into(), json!(false));
        report.insert(
            "custodianConfirmation".into(),
            json!(if complete {
                "pending"
            } else {
                "not-applicable"
            }),
        );
    } else {
        report.insert("kitComplete".into(), json!(complete));
    }
    report.insert("outputs".into(), json!(outputs.0));
    report.insert(
        "errorCode".into(),
        match (complete, cancelled()) {
            (true, _) => Value::Null,
            (false, true) => json!("cancelled"),
            (false, false) => json!("kit-incomplete"),
        },
    );
    report.insert(
        "independentRetention".into(),
        json!("acknowledged-not-proven"),
    );
    report.insert("durableCustody".into(), json!("not-established"));
    report.insert(
        "privateMetadata".into(),
        json!(if multiple || has("logicalName") {
            "operator-chosen"
        } else {
            "minimal-default"
        }),
    );
    report.insert(
        "pinLoss".into(),
        json!("loss-of-all-copies-blocks-anchored-recovery"),
    );
    report.insert("reader".into(), json!(reader));
    finish("v3 create", report, complete, ctx)
}

struct OwnerKey<'a> {
    backup: &'a [u8],
    reference: &'a TypedReference,
    secret: &'a [u8; PKCS8_BACKUP_SECRET_BYTES],
    parent: &'a OutputParent,
    name: &'a OsString,
}

impl OwnerKey<'_> {
    fn unlock(&self) -> Result<SeedKey> {
        let owner = SeedKey::from_seed(&*open_ml_kem_1024_seed_backup(self.backup, self.secret)?)?;
        if owner.reference() != *self.reference {
            return Err(anyhow!("key reference mismatch"));
        }
        Ok(owner)
    }
    fn reopen(&self, backup_path: &Path, expected: &[u8]) -> Result<SeedKey> {
        let bytes = read_bounded_control(backup_path, "protected-key", PKCS8_BACKUP_BYTES as u64)?;
        if bytes.as_slice() != expected {
            return Err(anyhow!("protected key bytes changed"));
        }
        let reopened = SeedKey::from_seed(&*open_ml_kem_1024_seed_backup(&bytes, self.secret)?)?;
        if reopened.reference() != *self.reference {
            return Err(anyhow!("protected key readback mismatch"));
        }
        Ok(reopened)
    }
    fn publish(&self, outputs: &mut Outputs, protected: &[u8]) -> Result<PathBuf> {
        let backup_path = outputs.publish(
            "protected-key",
            self.parent,
            self.name,
            protected,
            Some(json!({"keyBackupSha3_512":to_hex(&sha3_512(protected))})),
        )?;
        drop(self.reopen(&backup_path, protected)?);
        let mut reference_name = self.name.clone();
        reference_name.push(".public-ref.json");
        let reference_path = outputs.publish(
            "public-key-reference",
            self.parent,
            &reference_name,
            &reference_bytes(self.reference)?,
            None,
        )?;
        let readback = public_key_reference(&read_bounded_control(
            &reference_path,
            "public-key-reference",
            CONTROL_MAXIMUM_BYTES,
        )?)?;
        if readback != *self.reference {
            return Err(anyhow!("public reference readback mismatch"));
        }
        Ok(backup_path)
    }
}

/// Owner-key mode: every capsule sealed to the owner's key. The creator recovers the whole kit
/// with that key before writing; it delivers the capsules, the key re-sealed under the same
/// secret with its public reference, and the pins; then it reopens the delivered key and
/// recovers every planned subset and the full set from the delivered files.
#[allow(clippy::too_many_arguments)]
fn owner_key(
    key: OwnerKey<'_>,
    profile: &str,
    geometry: (u8, u8),
    floor: u16,
    layout: &[(&str, Option<&str>, PathBuf)],
    sources: Vec<Source>,
    capsule_parents: &[&OutputParent],
    pins: &[(&OutputParent, OsString)],
    outputs: &mut Outputs,
    checks: &mut Checks<'_>,
) -> Result<()> {
    let entries = source_entries(layout, &sources);
    let owner = key.unlock()?;
    let recipients = vec![owner.public_key(); usize::from(geometry.1)];
    let (kit, intent) = create_kit(
        profile,
        geometry,
        &entries,
        &Disclosure::Sealed {
            recipients: &recipients,
            self_check: None,
            padding_floor_class_id: floor,
        },
    )?;
    let all: Vec<usize> = (0..kit.capsules.len()).collect();
    if !recover_copies(&kit.capsules, &all, &intent, Some(&owner), &entries)? {
        return Err(anyhow!("creator self-check failed"));
    }
    let protected = Zeroizing::new(seal_ml_kem_1024_seed_backup(owner.seed(), key.secret)?);
    drop(owner);
    let fingerprints = entries
        .iter()
        .map(EntryFingerprint::capture)
        .collect::<M2Result<Vec<_>>>()?;
    if !sources_unchanged(&sources) {
        return Err(anyhow!("source changed"));
    }
    drop(sources);
    publish_capsules(outputs, &kit, capsule_parents, true, |_| None, &mut [0; 2])?;
    let backup_path = key.publish(outputs, &protected)?;
    outputs.pins(pins, &kit.recovery_intent)?;
    let delivered = outputs.capsule_paths();
    if delivered.len() != kit.capsules.len() {
        return Err(anyhow!("delivered capsule count differs"));
    }
    drop(kit);
    // Every check reads the delivered files again, with the delivered key.
    let delivered_key = key.reopen(&backup_path, &protected)?;
    if !checks.run(|positions| {
        recover_files(
            &delivered,
            positions,
            &intent,
            Some(&delivered_key),
            ExpectedEntries::Fingerprints(&fingerprints),
        )
    })? {
        return Err(anyhow!("delivery readback mismatch"));
    }
    Ok(())
}
