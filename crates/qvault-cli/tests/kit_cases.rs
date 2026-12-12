#![cfg(unix)]
//! `qvault-cli restore|verify` over the shared kit cases that the JavaScript reader
//! created (`tests/data/v3-kit-cases`, see its README) and that its own test runs too.
//! Every expectation comes from the contract, never from running either reader.
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn cli() -> &'static str {
    env!("CARGO_BIN_EXE_qvault-cli")
}

fn cases() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/v3-kit-cases")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base = fs::canonicalize(std::env::temp_dir()).expect("temporary directory");
        let path = base.join(format!("qv-v3-cases-{name}-{}-{nonce}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("scratch");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One kit of the shared cases.
struct Kit {
    capsules: Vec<PathBuf>,
    keys: Vec<(PathBuf, PathBuf)>,
    pin: PathBuf,
}

fn owner() -> Kit {
    let root = cases().join("owner");
    Kit {
        capsules: [1, 2, 3]
            .map(|i| root.join(format!("capsule-{i}.qvcs")))
            .to_vec(),
        keys: vec![(root.join("key.p8"), root.join("key.p8.public-ref.json"))],
        pin: root.join("pin.json"),
    }
}

fn custodian() -> Kit {
    let root = cases().join("custodian");
    Kit {
        capsules: [1, 2, 3]
            .map(|i| root.join(format!("capsule-{i}.qvcs")))
            .to_vec(),
        keys: [1, 2, 3]
            .map(|i| {
                (
                    root.join(format!("key-{i}.p8")),
                    root.join(format!("key-{i}.p8.public-ref.json")),
                )
            })
            .to_vec(),
        pin: root.join("pin.json"),
    }
}

fn transparent() -> Kit {
    let root = cases().join("transparent");
    Kit {
        capsules: [1, 2, 3]
            .map(|i| root.join(format!("capsule-{i}.qvct")))
            .to_vec(),
        keys: Vec::new(),
        pin: root.join("pin.json"),
    }
}

/// A wider kit: `count` capsules, and one owner key (`keys == 1`), one key per custodian, or none.
fn wider(name: &str, count: usize, extension: &str, keys: usize) -> Kit {
    let root = cases().join(name);
    let key = |i: usize| {
        if keys == 1 {
            "key.p8".to_owned()
        } else {
            format!("key-{i}.p8")
        }
    };
    Kit {
        capsules: (1..=count)
            .map(|i| root.join(format!("capsule-{i}.{extension}")))
            .collect(),
        keys: (1..=keys)
            .map(|i| {
                (
                    root.join(key(i)),
                    root.join(format!("{}.public-ref.json", key(i))),
                )
            })
            .collect(),
        pin: root.join("pin.json"),
    }
}

/// Every `size`-subset of the positions `0..count`, each in increasing order.
fn subsets(count: usize, size: usize) -> Vec<Vec<usize>> {
    (0u32..1 << count)
        .filter(|mask| mask.count_ones() as usize == size)
        .map(|mask| (0..count).filter(|i| mask & (1 << i) != 0).collect())
        .collect()
}

fn entry() -> Vec<u8> {
    let bytes = fs::read(cases().join("entry.bin")).expect("entry");
    assert_eq!(bytes, vec![0x5a; 4096]);
    bytes
}

/// `restore` (with an output) or `verify`, with one secret line per key on fd 3.
fn run(
    command: &str,
    capsules: &[&Path],
    keys: &[&(PathBuf, PathBuf)],
    pin: &Path,
    output: Option<&Path>,
) -> Output {
    run_with_profile(command, capsules, keys, pin, output, None, None)
}

fn run_with_profile(
    command: &str,
    capsules: &[&Path],
    keys: &[&(PathBuf, PathBuf)],
    pin: &Path,
    output: Option<&Path>,
    profile: Option<&str>,
    scratch: Option<&Path>,
) -> Output {
    let mut shell = Command::new("/bin/sh");
    shell.args(["-c", r#"exec "$@" 3<&0 </dev/null"#, "sh", cli()]);
    let mut direct = Command::new(cli());
    let process = if keys.is_empty() {
        &mut direct
    } else {
        &mut shell
    };
    process.args(["--json", command, "--capsule"]);
    process.args(capsules);
    process.arg("--intent").arg(pin);
    if let Some(profile) = profile {
        process.arg("--resource-profile").arg(profile);
    }
    if let Some(path) = scratch {
        process.arg("--scratch-directory").arg(path);
    }
    if let Some(output) = output {
        process.arg("--output").arg(output);
    }
    for (backup, _) in keys {
        process.arg("--key-backup").arg(backup);
    }
    for (_, reference) in keys {
        process.arg("--key-ref").arg(reference);
    }
    process
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = process.spawn().expect("spawn qvault-cli");
    let mut stdin = child.stdin.take().expect("stdin");
    let _ = stdin.write_all(format!("{SECRET}\n").repeat(keys.len()).as_bytes());
    drop(stdin);
    child.wait_with_output().expect("wait")
}

fn report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

fn statuses(output: &Output) -> Vec<String> {
    report(output)["inputs"]
        .as_array()
        .expect("inputs")
        .iter()
        .map(|status| status.as_str().expect("status").to_owned())
        .collect()
}

fn restored(
    scratch: &Scratch,
    name: &str,
    capsules: &[&Path],
    keys: &[&(PathBuf, PathBuf)],
    pin: &Path,
) -> Output {
    let result = run("restore", capsules, keys, pin, Some(&scratch.0.join(name)));
    assert!(result.status.success(), "{name}: {result:?}");
    assert_eq!(
        fs::read(scratch.0.join(name)).expect("output"),
        entry(),
        "{name}"
    );
    result
}

fn paths<'a>(kit: &'a Kit, picks: &[usize]) -> Vec<&'a Path> {
    picks.iter().map(|i| kit.capsules[*i].as_path()).collect()
}

#[test]
fn any_two_capsules_of_the_owner_kit_restore_the_entry() {
    let scratch = Scratch::new("owner");
    let kit = owner();
    let key = [&kit.keys[0]];
    for (name, picks) in [
        ("12", vec![0, 1]),
        ("13", vec![0, 2]),
        ("23", vec![1, 2]),
        ("21", vec![1, 0]),
        ("123", vec![0, 1, 2]),
    ] {
        let result = restored(&scratch, name, &paths(&kit, &picks), &key, &kit.pin);
        assert_eq!(statuses(&result), vec!["opened"; picks.len()], "{name}");
        let drill = run("verify", &paths(&kit, &picks), &key, &kit.pin, None);
        assert!(drill.status.success(), "{name}: {drill:?}");
        assert_eq!(report(&drill)["recoverable"], true);
    }
}

#[test]
fn ordinary_sealed_quorum_recovers_with_a_foreign_generation_spare() {
    let scratch = Scratch::new("foreign-generation");
    let kit = owner();
    let keys = [&kit.keys[0]];
    let foreign = scratch.0.join("foreign.qvcs");
    let mut bytes = fs::read(&kit.capsules[2]).unwrap();
    bytes[4..6].copy_from_slice(&4u16.to_be_bytes());
    fs::write(&foreign, bytes).unwrap();
    let selected = [foreign.as_path(), &kit.capsules[0], &kit.capsules[1]];
    let restored = restored(&scratch, "restored", &selected, &keys, &kit.pin);
    let expected = ["unsupported-generation", "opened", "opened"];
    assert_eq!(statuses(&restored), expected);
    let verified = run("verify", &selected, &keys, &kit.pin, None);
    assert!(verified.status.success(), "{verified:?}");
    assert_eq!(statuses(&verified), expected);
    assert_eq!(report(&verified)["recoverable"], true);
}

#[test]
fn a_flipped_capsule_is_excluded_and_a_copy_counts_once() {
    let scratch = Scratch::new("owner-damage");
    let kit = owner();
    let key = [&kit.keys[0]];
    let flipped = cases().join("owner/capsule-3-flipped.qvcs");
    let result = restored(
        &scratch,
        "flipped",
        &[&kit.capsules[0], &kit.capsules[1], &flipped],
        &key,
        &kit.pin,
    );
    assert_eq!(statuses(&result), ["opened", "opened", "locked-or-corrupt"]);

    // A byte-identical copy of capsule 1 is `duplicate`, wherever it stands.
    let copy = scratch.0.join("copy-of-1.qvcs");
    fs::copy(&kit.capsules[0], &copy).expect("copy");
    let result = restored(
        &scratch,
        "copy",
        &[&kit.capsules[0], &copy, &kit.capsules[1]],
        &key,
        &kit.pin,
    );
    assert_eq!(statuses(&result), ["opened", "duplicate", "opened"]);
    // Counted once, capsule 1 and its copy are one capsule: below the threshold.
    let drill = run("verify", &[&kit.capsules[0], &copy], &key, &kit.pin, None);
    assert!(!drill.status.success());
    assert_eq!(report(&drill)["recoverable"], false);
    assert_eq!(report(&drill)["error"], "locked-or-incomplete");
    assert_eq!(statuses(&drill), ["opened", "duplicate"]);
}

#[test]
fn custodian_capsules_recover_with_their_own_keys_and_one_alone_does_not() {
    let scratch = Scratch::new("custodian");
    let kit = custodian();
    for (name, picks) in [("12", vec![0, 1]), ("13", vec![0, 2]), ("23", vec![1, 2])] {
        let keys: Vec<&(PathBuf, PathBuf)> = picks.iter().map(|i| &kit.keys[*i]).collect();
        let result = restored(&scratch, name, &paths(&kit, &picks), &keys, &kit.pin);
        assert_eq!(statuses(&result), ["opened", "opened"], "{name}");
    }
    // The third capsule is not opened by keys 1 and 2, and is excluded.
    let two = [&kit.keys[0], &kit.keys[1]];
    let result = restored(
        &scratch,
        "all-capsules",
        &paths(&kit, &[0, 1, 2]),
        &two,
        &kit.pin,
    );
    assert_eq!(statuses(&result), ["opened", "opened", "locked-or-corrupt"]);
    // A custodian confirms their own capsule: opened, below the threshold.
    let drill = run(
        "verify",
        &paths(&kit, &[0]),
        &[&kit.keys[0]],
        &kit.pin,
        None,
    );
    assert!(!drill.status.success());
    assert_eq!(report(&drill)["recoverable"], false);
    assert_eq!(statuses(&drill), ["opened"]);
    // Their key does not open another custodian's capsule.
    let drill = run(
        "verify",
        &paths(&kit, &[1]),
        &[&kit.keys[0]],
        &kit.pin,
        None,
    );
    assert_eq!(statuses(&drill), ["locked-or-corrupt"]);
}

#[test]
fn wider_kits_recover_from_every_threshold_set_and_never_from_one_fewer() {
    let scratch = Scratch::new("wider");
    // The owner key opens every capsule; a custodian set takes each picked capsule's own key.
    for (name, count, extension, keys, threshold) in [
        ("owner-2-of-4", 4, "qvcs", 1, 2),
        ("custodian-3-of-5", 5, "qvcs", 5, 3),
        ("threshold-4-of-7", 7, "qvct", 0, 4),
    ] {
        let kit = wider(name, count, extension, keys);
        let keys_for = |picks: &[usize]| -> Vec<&(PathBuf, PathBuf)> {
            match keys {
                0 => Vec::new(),
                1 => vec![&kit.keys[0]],
                _ => picks.iter().map(|i| &kit.keys[*i]).collect(),
            }
        };
        for picks in subsets(count, threshold) {
            let label = format!("{name}-{picks:?}").replace([' ', '[', ']', ','], "");
            let result = restored(
                &scratch,
                &label,
                &paths(&kit, &picks),
                &keys_for(&picks),
                &kit.pin,
            );
            assert_eq!(statuses(&result), vec!["opened"; threshold], "{label}");
        }
        for picks in subsets(count, threshold - 1) {
            let drill = run(
                "verify",
                &paths(&kit, &picks),
                &keys_for(&picks),
                &kit.pin,
                None,
            );
            assert!(!drill.status.success(), "{name} {picks:?}");
            assert_eq!(report(&drill)["recoverable"], false);
            assert_eq!(statuses(&drill), vec!["opened"; threshold - 1]);
        }
    }
    // 8-of-16 has 12,870 quorums: the 16 cyclic windows the creator checks, all 16 together, and one window of 7.
    let kit = wider("threshold-8-of-16", 16, "qvct", 0);
    let window =
        |start: usize, size: usize| -> Vec<usize> { (0..size).map(|i| (start + i) % 16).collect() };
    for start in 0..16 {
        let label = format!("threshold-8-of-16-{start}");
        let result = restored(
            &scratch,
            &label,
            &paths(&kit, &window(start, 8)),
            &[],
            &kit.pin,
        );
        assert_eq!(statuses(&result), vec!["opened"; 8], "{label}");
    }
    let all: Vec<usize> = (0..16).collect();
    let result = restored(
        &scratch,
        "threshold-8-of-16-all",
        &paths(&kit, &all),
        &[],
        &kit.pin,
    );
    assert_eq!(statuses(&result), vec!["opened"; 16]);
    let drill = run("verify", &paths(&kit, &window(1, 7)), &[], &kit.pin, None);
    assert!(!drill.status.success());
    assert_eq!(report(&drill)["recoverable"], false);
}

#[test]
fn any_two_transparent_capsules_restore_the_entry_without_a_key() {
    let scratch = Scratch::new("transparent");
    let kit = transparent();
    for (name, picks) in [
        ("12", vec![0, 1]),
        ("13", vec![0, 2]),
        ("23", vec![1, 2]),
        ("123", vec![0, 1, 2]),
    ] {
        let result = restored(&scratch, name, &paths(&kit, &picks), &[], &kit.pin);
        assert_eq!(statuses(&result), vec!["opened"; picks.len()], "{name}");
    }
    let drill = run("verify", &paths(&kit, &[0, 2]), &[], &kit.pin, None);
    assert!(drill.status.success(), "{drill:?}");
}

#[test]
fn transparent_spare_requires_a_direct_header_or_policy_refusal() {
    let scratch = Scratch::new("transparent-spare");
    let kit = transparent();
    let spare = scratch.0.join("spare.qvct");
    let inputs = [kit.capsules[0].as_path(), kit.capsules[1].as_path(), &spare];
    let original = fs::read(&kit.capsules[2]).unwrap();
    let mut bytes = original.clone();
    bytes[16] ^= 1;
    fs::write(&spare, &bytes).unwrap();
    let result = restored(&scratch, "intact", &inputs, &[], &kit.pin);
    assert_eq!(statuses(&result), ["opened", "opened", "format-invalid"]);
    let ineligible = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qvault-core/tests/data/corpus/v3/m2/deep-archive/extra-slot-0.qvct");
    fs::copy(ineligible, &spare).unwrap();
    let result = restored(&scratch, "policy", &inputs, &[], &kit.pin);
    assert_eq!(statuses(&result), ["opened", "opened", "policy-ineligible"]);
    // Nested descriptor errors and authenticated fragment mismatches are terminal.
    for position in [original.len() - 1, 16 + 32] {
        let mut bytes = original.clone();
        bytes[position] ^= 1;
        fs::write(&spare, &bytes).unwrap();
        let output = scratch.0.join("refused");
        let result = run("restore", &inputs, &[], &kit.pin, Some(&output));
        assert!(!result.status.success(), "{result:?}");
        assert!(!output.exists());
        let drill = run("verify", &inputs, &[], &kit.pin, None);
        assert!(!drill.status.success());
        assert_eq!(report(&drill)["ok"], false);
        assert_eq!(statuses(&drill), ["opened", "opened", "not-evaluated"]);
    }
}

#[test]
fn deep_archive_requires_the_pinned_profile_and_every_selected_carrier() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qvault-core/tests/data/corpus/v3/m2/deep-archive")
        .canonicalize()
        .unwrap();
    let pin = root.join("positive-pin.json");
    let extra_pin = root.join("extra-slot-pin.json");
    let positives = [0, 1, 2].map(|i| root.join(format!("positive-{i}.qvct")));
    let extras = [0, 1].map(|i| root.join(format!("extra-slot-{i}.qvct")));
    let scratch = Scratch::new("deep");
    let output = scratch.0.join("output");
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        let paths = [positives[a].as_path(), positives[b].as_path()];
        assert!(run("verify", &paths, &[], &pin, None).status.success());
        let restored = run("restore", &paths, &[], &pin, Some(&output));
        assert!(restored.status.success(), "{restored:?}");
        assert_eq!(report(&restored)["cleanup"], "complete");
        assert_eq!(
            fs::read(&output).unwrap(),
            b"authenticated recovery output\n"
        );
        fs::remove_file(&output).unwrap();
    }
    let supplied = Scratch::new("deep-inputs");
    let mut deep_pin: Value = serde_json::from_slice(&fs::read(&pin).unwrap()).unwrap();
    let deep_profile = deep_pin
        .as_object_mut()
        .unwrap()
        .remove("expectedArchiveStateProfileId")
        .unwrap();
    let stripped = supplied.0.join("stripped");
    fs::write(&stripped, serde_json::to_vec(&deep_pin).unwrap()).unwrap();
    let legacy = transparent();
    let mut legacy_pin: Value = serde_json::from_slice(&fs::read(&legacy.pin).unwrap()).unwrap();
    legacy_pin["expectedArchiveStateProfileId"] = deep_profile;
    let added = supplied.0.join("added");
    fs::write(&added, serde_json::to_vec(&legacy_pin).unwrap()).unwrap();
    let malformed = supplied.0.join("malformed");
    fs::write(&malformed, b"QVCT").unwrap();
    let missing = supplied.0.join("missing");
    let sealed = owner();
    let first = positives[0].as_path();
    let second = positives[1].as_path();
    let refuse_case = |paths: &[&Path], intent: &Path, keys: &[&(PathBuf, PathBuf)]| {
        for (verb, target) in [("verify", None), ("restore", Some(output.as_path()))] {
            let result = run(verb, paths, keys, intent, target);
            assert!(!result.status.success(), "{verb}: {result:?}");
            assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
        }
    };
    refuse_case(&[first, second], &stripped, &[]);
    refuse_case(&[&legacy.capsules[0], &legacy.capsules[1]], &added, &[]);
    refuse_case(&[first, second], &pin, &[&sealed.keys[0]]);
    refuse_case(&[first, first], &pin, &[]);
    refuse_case(&[&extras[0], &extras[1]], &extra_pin, &[]);
    for extra in [&extras[0], &malformed, &missing, &sealed.capsules[0]] {
        refuse_case(&[first, second, extra], &pin, &[]);
    }
}

#[test]
fn the_pin_of_another_kit_is_unanchored_for_every_case() {
    let (owner, custodian, transparent) = (owner(), custodian(), transparent());
    let owner_key = [&owner.keys[0]];
    let custodian_keys = [&custodian.keys[0], &custodian.keys[1]];
    for (name, kit, keys, pin) in [
        ("owner", &owner, owner_key.to_vec(), &custodian.pin),
        ("custodian", &custodian, custodian_keys.to_vec(), &owner.pin),
        ("transparent", &transparent, Vec::new(), &owner.pin),
    ] {
        let drill = run("verify", &paths(kit, &[0, 1]), &keys, pin, None);
        assert!(!drill.status.success(), "{name}: {drill:?}");
        assert_eq!(report(&drill)["error"], "unanchored", "{name}");
        assert_eq!(statuses(&drill), ["opened", "opened"], "{name}");
    }
    let scratch = Scratch::new("pin");
    let destination = scratch.0.join("restored");
    let directory = fs::File::open(&scratch.0).unwrap();
    let marker = UNIX_EPOCH + std::time::Duration::from_secs(946_684_800);
    directory.set_modified(marker).unwrap();
    let restore = || {
        run(
            "restore",
            &paths(&owner, &[0, 1]),
            &owner_key,
            &custodian.pin,
            Some(&destination),
        )
    };
    let result = restore();
    assert_eq!(result.status.code(), Some(1));
    assert!(report(&result)["error"]
        .as_str()
        .expect("error")
        .contains("unanchored"));
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
    assert_eq!(directory.metadata().unwrap().modified().unwrap(), marker);

    let original = b"existing destination";
    fs::write(&destination, original).unwrap();
    directory.set_modified(marker).unwrap();
    let result = restore();
    assert_eq!(result.status.code(), Some(9));
    assert!(report(&result)["error"]
        .as_str()
        .expect("error")
        .contains("destination exists"));
    assert_eq!(fs::read(&destination).unwrap(), original);
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
    assert_eq!(directory.metadata().unwrap().modified().unwrap(), marker);
}

/// A copy of owner capsule 3 inside `scratch`, changed by `edit`.
fn damaged_copy(scratch: &Scratch, name: &str, edit: impl FnOnce(&mut Vec<u8>)) -> PathBuf {
    let mut bytes = fs::read(&owner().capsules[2]).expect("capsule 3");
    edit(&mut bytes);
    let path = scratch.0.join(name);
    fs::write(&path, bytes).expect("copy");
    path
}

#[test]
fn unreadable_foreign_and_repeated_inputs_are_excluded_not_refused() {
    let scratch = Scratch::new("exclusion");
    let kit = owner();
    let key = [&kit.keys[0]];
    let (one, two) = (kit.capsules[0].as_path(), kit.capsules[1].as_path());
    let restore =
        |name: &str, capsules: &[&Path]| restored(&scratch, name, capsules, &key, &kit.pin);

    let damaged_magic = damaged_copy(&scratch, "magic.qvcs", |bytes| bytes[0] ^= 0x01);
    let result = restore("magic", &[one, two, &damaged_magic]);
    assert_eq!(statuses(&result), ["opened", "opened", "unsupported"]);

    let empty = damaged_copy(&scratch, "empty.qvcs", |bytes| bytes.clear());
    let result = restore("empty", &[one, two, &empty]);
    assert_eq!(statuses(&result), ["opened", "opened", "unsupported"]);

    let missing = scratch.0.join("missing.qvcs");
    let result = restore("missing", &[one, two, &missing]);
    assert_eq!(statuses(&result), ["opened", "opened", "unreadable"]);

    // A file over the 17 MiB capsule bound is never read: it is a resource limit, not an unreadable file.
    let oversize = scratch.0.join("oversize.qvcs");
    fs::File::create(&oversize)
        .and_then(|file| file.set_len(17 * 1024 * 1024 + 1))
        .expect("sparse oversize file");
    let result = restore("oversize", &[one, two, &oversize]);
    assert_eq!(statuses(&result), ["opened", "opened", "resource-limit"]);

    let locked = damaged_copy(&scratch, "locked.qvcs", |_| {});
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod");
    // The superuser reads a mode 000 file; there is then nothing to show.
    if fs::File::open(&locked).is_err() {
        let result = restore("locked", &[one, two, &locked]);
        assert_eq!(statuses(&result), ["opened", "opened", "unreadable"]);
    }

    // The same file supplied twice is one capsule, whatever the position.
    let result = restore("same-file", &[one, one, two]);
    assert_eq!(statuses(&result), ["opened", "duplicate", "opened"]);

    let truncated = damaged_copy(&scratch, "short.qvcs", |bytes| bytes.truncate(100));
    let drill = run(
        "verify",
        &[one, &damaged_magic, &truncated],
        &key,
        &kit.pin,
        None,
    );
    assert_eq!(drill.status.code(), Some(1), "{drill:?}");
    assert_eq!(report(&drill)["recoverable"], false);
    assert_eq!(report(&drill)["error"], "locked-or-incomplete");
    assert_eq!(
        statuses(&drill),
        ["opened", "unsupported", "format-invalid"]
    );
}

#[test]
fn a_run_with_no_readable_capsule_or_with_mixed_kinds_is_refused_with_its_statuses() {
    let scratch = Scratch::new("refusals");
    let kit = owner();
    let key = [&kit.keys[0]];
    let empty = damaged_copy(&scratch, "empty.qvcs", |bytes| bytes.clear());
    let missing = scratch.0.join("missing.qvcs");
    let output = scratch.0.join("restored");
    let result = run(
        "restore",
        &[&empty, &missing],
        &key,
        &kit.pin,
        Some(&output),
    );
    assert!(!result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["unsupported", "unreadable"]);
    assert!(report(&result)["error"]
        .as_str()
        .expect("error")
        .contains("locked-or-incomplete"));
    assert!(!output.exists());

    let drill = run("verify", &[&empty, &missing], &key, &kit.pin, None);
    assert!(!drill.status.success(), "{drill:?}");
    assert_eq!(statuses(&drill), ["unsupported", "unreadable"]);

    // A sealed and a transparent capsule are never recovered together.
    let mixed = [
        kit.capsules[0].as_path(),
        transparent().capsules[0].as_path(),
    ]
    .map(Path::to_path_buf);
    let result = run(
        "restore",
        &[&mixed[0], &mixed[1]],
        &key,
        &kit.pin,
        Some(&output),
    );
    assert!(!result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["not-evaluated", "not-evaluated"]);
    assert!(!output.exists());
}

#[test]
fn personal_transparent_threshold_recovers_every_triple_and_refuses_downgrades_and_duplicates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qvault-core/tests/data/corpus/v3/m2/personal-threshold")
        .canonicalize()
        .unwrap();
    let positives = [0, 1, 2, 3].map(|i| root.join(format!("positive-{i}.qvct")));
    let pin = root.join("positive-pin.json");
    let scratch = Scratch::new("personal-threshold");
    let dest = scratch.0.join("output");
    for omitted in 0..4 {
        let quorum: Vec<_> = positives
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != omitted)
            .map(|(_, path)| path.as_path())
            .collect();
        let outcome = run("restore", &quorum, &[], &pin, Some(&dest));
        assert!(outcome.status.success(), "{outcome:?}");
        assert_eq!(fs::read(&dest).unwrap(), b"authenticated recovery output\n");
        fs::remove_file(&dest).unwrap();
    }
    let copies = Scratch::new("personal-inputs");
    let repeated = copies.0.join("copy");
    fs::copy(&positives[0], &repeated).unwrap();
    let disallowed = |inputs: &[&Path], pin: &Path| {
        for (verb, output) in [("verify", None), ("restore", Some(dest.as_path()))] {
            assert!(!run(verb, inputs, &[], pin, output).status.success());
            assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
        }
    };
    let [a, b, c, _] = positives.each_ref().map(|p| p.as_path());
    disallowed(&[a, b], &pin);
    disallowed(&[a, b, c, a], &pin);
    disallowed(&[a, b, c, &repeated], &pin);
    disallowed(&[a, b, c, &copies.0.join("absent")], &pin);
    for variant in ["extra-slot", "unequal"] {
        let carriers = [0, 1, 2].map(|i| root.join(format!("{variant}-{i}.qvct")));
        disallowed(
            &carriers.each_ref().map(|p| p.as_path()),
            &root.join(format!("{variant}-pin.json")),
        );
    }
    let mut fields: Value = serde_json::from_slice(&fs::read(&pin).unwrap()).unwrap();
    let altered = copies.0.join("changed-pin");
    fields["expectedArchiveStateProfileId"] = "QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1".into();
    fs::write(&altered, serde_json::to_vec(&fields).unwrap()).unwrap();
    disallowed(&[a, b, c], &altered);
    fields
        .as_object_mut()
        .unwrap()
        .remove("expectedArchiveStateProfileId");
    fs::write(&altered, serde_json::to_vec(&fields).unwrap()).unwrap();
    disallowed(&[a, b, c], &altered);
}

#[test]
fn personal_inventory_recovers_every_triple_and_refuses_corrupted_lists_and_pairings() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qvault-core/tests/data/corpus/v3/m2/inventory")
        .canonicalize()
        .unwrap();
    let positives = [0, 1, 2, 3].map(|i| root.join(format!("positive-{i}.qvct")));
    let pin = root.join("positive-pin.json");
    let scratch = Scratch::new("inventory");
    let dest = scratch.0.join("output");
    for omitted in 0..4 {
        let quorum: Vec<_> = positives
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != omitted)
            .map(|(_, path)| path.as_path())
            .collect();
        let outcome = run("restore", &quorum, &[], &pin, Some(&dest));
        assert!(outcome.status.success(), "{outcome:?}");
        assert_eq!(fs::read(&dest).unwrap(), b"authenticated recovery output\n");
        fs::remove_file(&dest).unwrap();
    }
    let disallowed = |inputs: &[&Path], pin: &Path| {
        for (verb, output) in [("verify", None), ("restore", Some(dest.as_path()))] {
            assert!(!run(verb, inputs, &[], pin, output).status.success());
            assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
        }
    };
    let [a, b, c, _] = positives.each_ref().map(|p| p.as_path());
    disallowed(&[a, b], &pin);
    disallowed(&[a, b, c, a], &pin);
    disallowed(&[a, b, c], &root.join("foreign-pin.json"));
    for variant in [
        "altered",
        "reordered",
        "unlisted",
        "foreign",
        "unprofiled",
        "missing",
    ] {
        let carriers = [0, 1, 2].map(|i| root.join(format!("{variant}-{i}.qvct")));
        disallowed(
            &carriers.each_ref().map(|p| p.as_path()),
            &root.join(format!("{variant}-pin.json")),
        );
    }
}

#[test]
fn keyless_audit_groups_authentic_capsules_by_cohort_ordinal_without_naming_them() {
    use serde_json::json;
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qvault-core/tests/data/corpus/v3/m2")
        .canonicalize()
        .unwrap();
    let files = [
        "inventory/positive-0.qvct",
        "inventory/positive-2.qvct",
        "inventory/positive-2.qvct",
        "inventory/altered-1.qvct",
        "structural-readers/qvcs-positive.qvcs",
        "inventory/absent.qvct",
        "personal-threshold/positive-0.qvct",
        "inventory/unlisted-0.qvct",
    ]
    .map(|name| corpus.join(name));
    let audit = |pin: Option<&Path>, large: bool| {
        let mut command = Command::new(cli());
        command.args(["--json", "audit", "--capsule"]).args(&files);
        if large {
            command.args(["--resource-profile", "large"]);
        }
        if let Some(pin) = pin {
            command.arg("--intent").arg(pin);
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        report(&output)
    };
    let pin = corpus.join("inventory/positive-pin.json");
    let pinned = audit(Some(&pin), false);
    assert_eq!(audit(Some(&pin), true), pinned);
    assert_eq!(
        pinned["inputs"],
        json!([
            { "status": "authentic", "cohort": 0, "capsuleIndex": 0 },
            { "status": "authentic", "cohort": 0, "capsuleIndex": 2 },
            { "status": "authentic", "cohort": 0, "capsuleIndex": 2 },
            { "status": "invalid" }, { "status": "sealed" }, { "status": "unreadable" },
            { "status": "authentic", "cohort": 1, "capsuleIndex": 0 }, { "status": "invalid" }
        ])
    );
    assert_eq!(
        pinned["cohorts"],
        json!([
            { "cohort": 0, "pinned": true, "capsules": 4, "threshold": 3, "inventory": "listed",
              "present": [0, 2], "missing": [1, 3], "repeated": [2], "thresholdMet": false },
            { "cohort": 1, "pinned": false, "capsules": 4, "threshold": 3, "inventory": "absent",
              "present": [0], "missing": [1, 2, 3], "repeated": [], "thresholdMet": false }
        ])
    );
    assert_eq!(pinned["pinMatched"], true);
    let unpinned = audit(None, false);
    assert_eq!(audit(None, true), unpinned);
    assert_eq!(unpinned["pinMatched"], Value::Null);
    assert_eq!(unpinned["cohorts"][0]["pinned"], Value::Null);
    let text = serde_json::to_string(&pinned).unwrap();
    assert!(!text.contains('/') && !text.contains("qvct"));
    let too_many = Command::new(cli())
        .args(["--json", "audit", "--capsule"])
        .args(std::iter::repeat_n(&files[0], 17))
        .output()
        .unwrap();
    assert!(!too_many.status.success());
}

#[test]
fn multi_entry_directory_recovers_all_quorums_and_refuses_untrusted_inputs_or_destinations() {
    use std::os::unix::fs::{symlink, MetadataExt};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qvault-core/tests/data/corpus/v3/m2/multi-entry")
        .canonicalize()
        .unwrap();
    let carriers = [0, 1, 2, 3].map(|i| root.join(format!("positive-{i}.qvct")));
    let scratch = Scratch::new("multi-entry");
    let dest = scratch.0.join("destination");
    let pin = root.join("positive-pin.json");
    let invoke = |paths: &[&Path], pin: &Path| {
        Command::new(cli())
            .args(["--json", "restore", "--capsule"])
            .args(paths)
            .arg("--intent")
            .arg(pin)
            .args(["--output-directory", "--output"])
            .arg(&dest)
            .output()
            .unwrap()
    };
    for omit in 0..4 {
        let quorum: Vec<_> = carriers
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != omit)
            .map(|(_, p)| p.as_path())
            .collect();
        let out = invoke(&quorum, &pin);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(fs::read(dest.join("empty.bin")).unwrap(), b"");
        assert_eq!(
            fs::read(dest.join("restored/output.txt")).unwrap(),
            b"authenticated recovery output\n"
        );
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(dest.join("restored/output.txt"))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        assert!(run("verify", &quorum, &[], &pin, None).status.success());
        fs::remove_dir_all(&dest).unwrap();
    }
    let [a, b, c, _] = carriers.each_ref().map(|p| p.as_path());
    let copy = scratch.0.join("copy");
    fs::copy(a, &copy).unwrap();
    for paths in [
        vec![a, b],
        vec![a, b, c, a],
        vec![a, b, c, &copy],
        vec![a, b, c, &dest],
    ] {
        assert!(!invoke(&paths, &pin).status.success());
        assert!(!run("verify", &paths, &[], &pin, None).status.success());
        assert!(!dest.exists());
    }
    for variant in ["extra-slot", "unequal"] {
        let invalid = [0, 1, 2].map(|i| root.join(format!("{variant}-{i}.qvct")));
        assert!(!invoke(
            &invalid.each_ref().map(|p| p.as_path()),
            &root.join(format!("{variant}-pin.json"))
        )
        .status
        .success());
        assert!(!dest.exists());
    }
    assert!(!invoke(&[a, b, c], &transparent().pin).status.success());
    assert!(!run("restore", &[a, b, c], &[], &pin, Some(&dest))
        .status
        .success());
    fs::create_dir(&dest).unwrap();
    assert!(!invoke(&[a, b, c], &pin).status.success());
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
    fs::remove_dir(&dest).unwrap();
    symlink(&copy, &dest).unwrap();
    assert!(!invoke(&[a, b, c], &pin).status.success());
    assert_eq!(fs::read_link(&dest).unwrap(), copy);
}

#[cfg(target_os = "macos")]
#[test]
fn inherited_acl_refuses_file_and_directory_output_before_staging() {
    use std::process::Command;
    let scratch = Scratch::new("acl");
    assert!(Command::new("/bin/chmod")
        .args([
            "+a",
            "everyone allow readattr,file_inherit,directory_inherit"
        ])
        .arg(&scratch.0)
        .status()
        .unwrap()
        .success());
    let kit = transparent();
    let dest = scratch.0.join("out");
    for mode in [false, true] {
        let mut cmd = Command::new(cli());
        cmd.args(["--json", "restore", "--capsule"])
            .args(paths(&kit, &[0, 1]))
            .arg("--intent")
            .arg(&kit.pin)
            .arg("--output")
            .arg(&dest);
        if mode {
            cmd.arg("--output-directory");
        }
        assert!(!cmd.output().unwrap().status.success());
        assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
    }
}

#[test]
fn personal_reshare_epoch_one_preserves_old_state_and_separates_the_quorums() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qvault-core/tests/data/corpus/v3/m2/personal-reshare")
        .canonicalize()
        .unwrap();
    let scratch = Scratch::new("personal-reshare");
    let output = scratch.0.join("restore");
    // The 2-of-5 successor lies outside the first 2-of-3, 2-of-4 and 3-of-4 reshare geometries.
    for (prefix, threshold, count) in [("old", 2usize, 4usize), ("new", 3, 4), ("wide", 2, 5)] {
        let pin = root.join(format!("{prefix}.json"));
        let files: Vec<_> = (0..count)
            .map(|i| root.join(format!("{prefix}{i}.qvct")))
            .collect();
        for mask in 1u8..(1 << count) {
            if mask.count_ones() as usize != threshold {
                continue;
            }
            let quorum: Vec<_> = files
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, file)| file.as_path())
                .collect();
            let result = run("restore", &quorum, &[], &pin, Some(&output));
            assert!(result.status.success(), "{result:?}");
            assert_eq!(fs::read(&output).unwrap(), vec![0u8; 3333]);
            fs::remove_file(&output).unwrap();
        }
    }
    let [old, new1, new2] = ["old0.qvct", "new1.qvct", "new2.qvct"].map(|p| root.join(p));
    for pin in ["old.json", "new.json"] {
        assert!(!run(
            "restore",
            &[&old, &new1, &new2],
            &[],
            &root.join(pin),
            Some(&output)
        )
        .status
        .success());
        assert!(fs::read_dir(&scratch.0).unwrap().next().is_none());
    }
}

#[test]
fn explicit_large_profile_restores_and_verifies_sealed_and_transparent_kits() {
    let scratch = Scratch::new("large-pair");
    for (index, kit) in [owner(), transparent()].into_iter().enumerate() {
        let capsules = paths(&kit, &[0, 1]);
        let keys: Vec<_> = kit.keys.iter().collect();
        let output = scratch.0.join(format!("restored-{index}"));
        let verified = run_with_profile(
            "verify",
            &capsules,
            &keys,
            &kit.pin,
            None,
            Some("large"),
            Some(&scratch.0),
        );
        assert!(verified.status.success(), "{verified:?}");
        assert_eq!(report(&verified)["recoverable"], true);
        let result = run_with_profile(
            "restore",
            &capsules,
            &keys,
            &kit.pin,
            Some(&output),
            Some("large"),
            None,
        );
        assert!(result.status.success(), "{result:?}");
        assert_eq!(fs::read(&output).unwrap(), entry());
        let again = run_with_profile(
            "restore",
            &capsules,
            &keys,
            &kit.pin,
            Some(&output),
            Some("large"),
            None,
        );
        assert!(!again.status.success());
        assert_eq!(fs::read(&output).unwrap(), entry());
    }
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 2);
}

#[test]
fn explicit_scratch_is_private_and_exclusive_to_large_verification() {
    use std::os::unix::fs::symlink;
    let scratch = Scratch::new("large-scratch");
    let kit = transparent();
    let capsules = paths(&kit, &[0, 1]);
    let link = scratch.0.join("alias");
    symlink(&scratch.0, &link).unwrap();
    let check = |directory: &Path| {
        run_with_profile(
            "verify",
            &capsules,
            &[],
            &kit.pin,
            None,
            Some("large"),
            Some(directory),
        )
    };
    for path in [Path::new("."), &link, &scratch.0.join("missing"), &kit.pin] {
        assert_eq!(check(path).status.code(), Some(9));
    }
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(check(&scratch.0).status.code(), Some(9));
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o700)).unwrap();
    let ordinary = run_with_profile(
        "verify",
        &capsules,
        &[],
        &kit.pin,
        None,
        None,
        Some(&scratch.0),
    );
    assert_eq!(ordinary.status.code(), Some(2));
    let destination = scratch.0.join("output");
    let restore = run_with_profile(
        "restore",
        &capsules,
        &[],
        &kit.pin,
        Some(&destination),
        Some("large"),
        Some(&scratch.0),
    );
    assert_eq!(restore.status.code(), Some(2));
    assert!(!destination.exists());
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
}

#[test]
fn large_keyless_audit_reports_short_inputs_and_rejects_an_oversized_batch() {
    let scratch = Scratch::new("audit-bounds");
    let empty = scratch.0.join("empty");
    let short = scratch.0.join("short");
    let sealed = scratch.0.join("sealed");
    let oversized = scratch.0.join("oversized");
    fs::write(&empty, []).unwrap();
    fs::write(&short, b"QV").unwrap();
    fs::write(&sealed, b"QVCS").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&sealed)
        .unwrap()
        .set_len(17 * 1024 * 1024 + 1)
        .unwrap();
    fs::File::create(&oversized)
        .unwrap()
        .set_len(1_073_768_069)
        .unwrap();
    let audit = |inputs: &[&Path]| {
        Command::new(cli())
            .args([
                "--json",
                "audit",
                "--resource-profile",
                "large",
                "--capsule",
            ])
            .args(inputs)
            .output()
            .unwrap()
    };
    let classified = audit(&[&empty, &short, &sealed, &scratch.0]);
    assert!(classified.status.success(), "{classified:?}");
    assert_eq!(
        report(&classified)["inputs"],
        serde_json::json!([
            {"status":"invalid"},{"status":"invalid"},{"status":"sealed"},{"status":"unreadable"}
        ])
    );
    let refused = audit(&[&short, &oversized]);
    assert!(!refused.status.success());
    assert!(format!(
        "{}{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    )
    .contains("resource-limit"));
    assert!(report(&refused).get("inputs").is_none());
}

#[test]
fn explicit_large_profile_refuses_oversized_spare_before_opening_keys() {
    let scratch = Scratch::new("large-cap");
    let kit = owner();
    let oversized = scratch.0.join("oversized.qvcs");
    fs::File::create(&oversized)
        .unwrap()
        .set_len(1_073_768_069)
        .unwrap();
    let output = scratch.0.join("refused");
    // No backup and no descriptor 3. Public preflight must report the size first.
    for command in ["verify", "restore"] {
        let result = run_with_profile(
            command,
            &[&kit.capsules[0], &kit.capsules[1], &oversized],
            &[],
            &kit.pin,
            (command == "restore").then_some(output.as_path()),
            Some("large"),
            None,
        );
        assert!(!result.status.success());
        assert!(
            format!(
                "{}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            )
            .contains("resource-limit"),
            "{result:?}"
        );
    }
    assert!(!output.exists());
}

#[test]
fn ordinary_reader_physically_publishes_maximum_encoded_representation() {
    let scratch = Scratch::new("maximum-audit");
    let corpus = cases().with_file_name("v3-maximum-audit");
    let inputs = [corpus.join("capsule-0.qvct"), corpus.join("capsule-1.qvct")];
    let output = scratch.0.join("entry");
    let restored = run(
        "restore",
        &[&inputs[0], &inputs[1]],
        &[],
        &corpus.join("pin.json"),
        Some(&output),
    );
    assert!(restored.status.success(), "{restored:?}");
    let report = report(&restored);
    assert_eq!(report["committed"], true);
    assert_eq!(report["cleanup"], "complete");
    const ENTRY_BYTES: usize = 8_388_062;
    assert_eq!(report["outputBytes"], ENTRY_BYTES);
    let bytes = fs::read(output).unwrap();
    assert_eq!(bytes.len() + 546, 8_388_608);
    assert!(bytes.iter().all(|b| *b == 0x5a));
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
}
