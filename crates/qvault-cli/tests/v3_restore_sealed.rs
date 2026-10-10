#![cfg(all(unix, feature = "deterministic-test-vectors"))]
//! The test-only key input of `v3 restore`: an unprotected seed-only key on stdin.
//! Production builds do not contain it (see `v3_restore.rs`). Run with
//! `--features deterministic-test-vectors`.
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use qvault_core::bytes::from_hex;
use qvault_core::hash::sha3_512_hex;
use serde_json::Value;

const EXPECTED: &[u8] = b"authenticated recovery output\n";

fn cli() -> &'static str {
    env!("CARGO_BIN_EXE_qvault-cli")
}

fn corpus() -> PathBuf {
    fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../qvault-core/tests/data/corpus/v3/m2"),
    )
    .expect("corpus directory")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base = fs::canonicalize(std::env::temp_dir()).expect("temporary directory");
        let path = base.join(format!(
            "qv-v3-sealed-{name}-{}-{nonce}",
            std::process::id()
        ));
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

fn canonical_reference(digest: &str) -> Vec<u8> {
    format!(
        r#"{{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"{digest}","objectType":"public-key"}}"#
    )
    .into_bytes()
}

struct Sealed {
    capsules: [PathBuf; 3],
    key_ref: PathBuf,
    seed: Vec<u8>,
    pin: PathBuf,
}

fn sealed(scratch: &Scratch) -> Sealed {
    let index: Value = serde_json::from_slice(
        &fs::read(corpus().join("sealed-recovery/index.json")).expect("index"),
    )
    .expect("index JSON");
    let key_ref = scratch.0.join("key-ref.json");
    fs::write(
        &key_ref,
        canonical_reference(
            index["candidate"]["claimedPublicKeyRef"]["digestValue"]
                .as_str()
                .expect("digest"),
        ),
    )
    .expect("key reference");
    Sealed {
        capsules: [0, 1, 2].map(|i| corpus().join(format!("sealed-recovery/capsule-{i}.qvcs"))),
        key_ref,
        seed: from_hex(
            index["candidate"]["privateKeyDerHex"]
                .as_str()
                .expect("seed"),
        )
        .expect("seed wrapper"),
        pin: corpus().join("recovery-intent/original-pin.json"),
    }
}

fn restore(
    capsules: &[&PathBuf],
    pin: &Path,
    output: &Path,
    key_ref: Option<&Path>,
    seed: Option<&[u8]>,
) -> Output {
    let mut command = Command::new(cli());
    command.args(["--json", "v3", "restore", "--capsule"]);
    command.args(capsules);
    command.arg("--intent").arg(pin).arg("--output").arg(output);
    if let Some(key_ref) = key_ref {
        command.arg("--key-ref").arg(key_ref);
    }
    if seed.is_some() {
        command.arg("--unprotected-test-seed-stdin");
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn qvault-cli");
    let mut stdin = child.stdin.take().expect("stdin");
    if let Some(seed) = seed {
        let _ = stdin.write_all(seed);
    }
    drop(stdin);
    child.wait_with_output().expect("wait")
}

fn error_text(output: &Output) -> String {
    assert!(!output.status.success(), "unexpected success: {output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    value["error"].as_str().expect("error text").to_owned()
}

#[test]
fn sealed_capsules_restore_through_the_binary_from_every_threshold_subset() {
    let scratch = Scratch::new("subsets");
    let set = sealed(&scratch);
    for (name, picks) in [("a", vec![0, 1]), ("b", vec![1, 2]), ("c", vec![0, 1, 2])] {
        let output = scratch.0.join(name);
        let capsules: Vec<&PathBuf> = picks.iter().map(|index| &set.capsules[*index]).collect();
        let result = restore(
            &capsules,
            &set.pin,
            &output,
            Some(&set.key_ref),
            Some(&set.seed),
        );
        assert!(result.status.success(), "{name}: {result:?}");
        let value: Value = serde_json::from_slice(&result.stdout).expect("report");
        assert_eq!(value["capsuleKind"], "sealed");
        assert_eq!(value["keyInput"], "unprotected-test-seed");
        assert_eq!(fs::read(&output).expect("output"), EXPECTED);
        // Neither the seed nor the key reference is printed.
        let printed = String::from_utf8_lossy(&result.stdout).into_owned();
        assert!(!printed.contains(&hex_of(&set.seed)));
    }
}

/// The per-position input statuses of a report, success or refusal.
fn statuses(output: &Output) -> Vec<String> {
    let value: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    value["inputs"]
        .as_array()
        .expect("inputs")
        .iter()
        .map(|status| status.as_str().expect("status").to_owned())
        .collect()
}

/// A copy of a corpus capsule with one bit flipped inside its first record.
fn damaged_copy(scratch: &Scratch, source: &Path, name: &str) -> PathBuf {
    let mut bytes = fs::read(source).expect("capsule");
    // The 1,668-byte header, the 8-byte record header, then ciphertext.
    bytes[1_668 + 8 + 100] ^= 1;
    let path = scratch.0.join(name);
    fs::write(&path, bytes).expect("damaged capsule");
    path
}

#[test]
fn capsules_that_no_key_opens_or_that_repeat_are_excluded_and_reported_by_position() {
    let scratch = Scratch::new("exclusion");
    let set = sealed(&scratch);
    let [first, second, third] = &set.capsules;
    let run = |capsules: &[&PathBuf], name: &str| {
        let output = scratch.0.join(name);
        (
            restore(
                capsules,
                &set.pin,
                &output,
                Some(&set.key_ref),
                Some(&set.seed),
            ),
            output,
        )
    };

    // A flipped byte in the record area: it does not open, the other two suffice.
    let damaged = damaged_copy(&scratch, third, "damaged.qvcs");
    let (result, output) = run(&[first, second, &damaged], "damaged-out");
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["opened", "opened", "locked-or-corrupt"]);
    assert_eq!(fs::read(&output).expect("output"), EXPECTED);

    // The position is the caller's own.
    let (result, _) = run(&[&damaged, first, second], "damaged-first-out");
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["locked-or-corrupt", "opened", "opened"]);

    // A capsule whose key check fails is a capsule no supplied key opens.
    let tampered = corpus().join("qvcs-open/key-check-tamper.qvcs");
    let (result, _) = run(&[first, second, &tampered], "tampered-out");
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["opened", "opened", "locked-or-corrupt"]);

    // Truncated framing is its own public class.
    let mut bytes = fs::read(third).expect("capsule");
    bytes.pop();
    let truncated = scratch.0.join("truncated.qvcs");
    fs::write(&truncated, bytes).expect("truncated");
    let (result, _) = run(&[first, second, &truncated], "truncated-out");
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["opened", "opened", "format-invalid"]);

    // A byte-identical copy of an earlier input contributes nothing new.
    let copy = scratch.0.join("copy.qvcs");
    fs::copy(first, &copy).expect("copy");
    let (result, _) = run(&[first, second, third, &copy], "copy-out");
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        statuses(&result),
        ["opened", "opened", "opened", "duplicate"]
    );
}

#[test]
fn opened_capsules_are_never_dropped_and_the_threshold_is_not_lowered() {
    let scratch = Scratch::new("never-dropped");
    let set = sealed(&scratch);
    let [first, second, _] = &set.capsules;
    let output = scratch.0.join("restored");
    let run = |capsules: &[&PathBuf], pin: &Path| {
        restore(capsules, pin, &output, Some(&set.key_ref), Some(&set.seed))
    };

    // One intact capsule plus two that do not open is below the threshold.
    let damaged = damaged_copy(&scratch, &set.capsules[2], "damaged.qvcs");
    let tampered = corpus().join("qvcs-open/key-check-tamper.qvcs");
    let result = run(&[first, &damaged, &tampered], &set.pin);
    assert!(error_text(&result).contains("locked-or-incomplete"));
    assert_eq!(
        statuses(&result),
        ["opened", "locked-or-corrupt", "locked-or-corrupt"]
    );

    // No capsule opens at all.
    let result = run(&[&damaged, &tampered], &set.pin);
    assert!(error_text(&result).contains("locked-or-incomplete"));
    assert_eq!(
        statuses(&result),
        ["locked-or-corrupt", "locked-or-corrupt"]
    );

    // A capsule of another cohort opens with the key, so it is never discarded: the attempt fails whole.
    let foreign = corpus().join("qvcs-open/positive.qvcs");
    let result = run(&[first, second, &foreign], &set.pin);
    let text = error_text(&result);
    assert!(
        text.contains("unanchored") || text.contains("locked-or-incomplete"),
        "{text}"
    );
    assert_eq!(statuses(&result), ["opened", "opened", "opened"]);

    // A pin for another cohort is still unanchored after every input opened.
    let result = run(
        &[first, second],
        &corpus().join("recovery-intent/replacement-pin.json"),
    );
    assert!(error_text(&result).contains("unanchored"));
    assert_eq!(statuses(&result), ["opened", "opened"]);
    assert!(!output.exists());
}

// ---- several keys: one per custodian ------------------------------------------------------

/// The custodian kit of `tests/data/v3-custodian`: capsule N is sealed to key N alone.
struct Custodians {
    capsules: [PathBuf; 3],
    backups: [PathBuf; 3],
    references: [PathBuf; 3],
    pin: PathBuf,
    entry: Vec<u8>,
}

fn custodians() -> Custodians {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/v3-custodian");
    Custodians {
        capsules: [0, 1, 2].map(|i| root.join(format!("capsule-{i}.qvcs"))),
        backups: [0, 1, 2].map(|i| root.join(format!("key-{i}.p8"))),
        references: [0, 1, 2].map(|i| root.join(format!("key-{i}.public-ref.json"))),
        pin: root.join("pin.json"),
        entry: fs::read(root.join("entry.txt")).expect("entry"),
    }
}

const SYNTHETIC_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn secret_lines(count: usize) -> Vec<u8> {
    format!("{SYNTHETIC_SECRET}\n").repeat(count).into_bytes()
}

/// `restore` (with an output) or `verify` over several keys. The secrets reach the
/// process on an anonymous pipe that it sees as descriptor 3; `None` leaves fd 3 closed.
fn with_keys(
    command: &str,
    capsules: &[&Path],
    keys: &[(&Path, &Path)],
    pin: &Path,
    output: Option<&Path>,
    secrets: Option<&[u8]>,
) -> Output {
    let mut shell = Command::new("/bin/sh");
    shell.args(["-c", r#"exec "$@" 3<&0 </dev/null"#, "sh", cli()]);
    let mut direct = Command::new(cli());
    let command_line = if secrets.is_some() {
        &mut shell
    } else {
        &mut direct
    };
    command_line.args(["--json", "v3", command, "--capsule"]);
    command_line.args(capsules);
    command_line.arg("--intent").arg(pin);
    if let Some(output) = output {
        command_line.arg("--output").arg(output);
    }
    for (backup, _) in keys {
        command_line.arg("--key-backup").arg(backup);
    }
    for (_, reference) in keys {
        command_line.arg("--key-ref").arg(reference);
    }
    command_line
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command_line.spawn().expect("spawn qvault-cli");
    let mut stdin = child.stdin.take().expect("stdin");
    if let Some(secrets) = secrets {
        let _ = stdin.write_all(secrets);
    }
    drop(stdin);
    child.wait_with_output().expect("wait")
}

fn paths<'a>(items: &[&'a PathBuf]) -> Vec<&'a Path> {
    items.iter().map(|path| path.as_path()).collect()
}

#[test]
fn two_keys_open_their_own_capsules_and_restore_together() {
    let scratch = Scratch::new("keys-restore");
    let kit = custodians();
    let run = |name: &str, capsules: &[&PathBuf], keys: &[usize]| {
        let output = scratch.0.join(name);
        let pairs: Vec<(&Path, &Path)> = keys
            .iter()
            .map(|i| (kit.backups[*i].as_path(), kit.references[*i].as_path()))
            .collect();
        let result = with_keys(
            "restore",
            &paths(capsules),
            &pairs,
            &kit.pin,
            Some(&output),
            Some(&secret_lines(keys.len())),
        );
        (result, output)
    };
    let [c0, c1, c2] = &kit.capsules;

    // Keys 0 and 2 with their own two capsules, in either order.
    for (name, capsules) in [("a", vec![c0, c2]), ("b", vec![c2, c0])] {
        let (result, output) = run(name, &capsules, &[0, 2]);
        assert!(result.status.success(), "{name}: {result:?}");
        let value: Value = serde_json::from_slice(&result.stdout).expect("report");
        assert_eq!(value["keyInput"], "protected-key-backup");
        assert_eq!(statuses(&result), ["opened", "opened"]);
        assert_eq!(fs::read(&output).expect("output"), kit.entry);
    }
    // The capsule that neither key opens is excluded and the others suffice.
    let (result, output) = run("third", &[c0, c1, c2], &[0, 2]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["opened", "locked-or-corrupt", "opened"]);
    assert_eq!(fs::read(&output).expect("output"), kit.entry);
    // All three keys with all three capsules.
    let (result, output) = run("all", &[c0, c1, c2], &[2, 0, 1]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["opened", "opened", "opened"]);
    assert_eq!(fs::read(&output).expect("output"), kit.entry);
    // No secret is printed.
    assert!(!String::from_utf8_lossy(&result.stdout).contains(SYNTHETIC_SECRET));
}

#[test]
fn one_key_cannot_recover_and_verify_lets_a_custodian_confirm() {
    let scratch = Scratch::new("keys-one");
    let kit = custodians();
    let output = scratch.0.join("restored");
    let [c0, c1, c2] = &kit.capsules;
    let one = [(kit.backups[1].as_path(), kit.references[1].as_path())];
    let result = with_keys(
        "restore",
        &paths(&[c0, c1, c2]),
        &one,
        &kit.pin,
        Some(&output),
        Some(&secret_lines(1)),
    );
    assert!(error_text(&result).contains("locked-or-incomplete"));
    assert_eq!(
        statuses(&result),
        ["locked-or-corrupt", "opened", "locked-or-corrupt"]
    );
    assert!(!output.exists());

    // The custodian's own capsule with their own key: opened, but below the threshold.
    let result = with_keys(
        "verify",
        &paths(&[c1]),
        &one,
        &kit.pin,
        None,
        Some(&secret_lines(1)),
    );
    let value: Value = serde_json::from_slice(&result.stdout).expect("report");
    assert_eq!(value["recoverable"], false);
    assert_eq!(statuses(&result), ["opened"]);
    // Two custodians together are recoverable.
    let two = [
        (kit.backups[0].as_path(), kit.references[0].as_path()),
        (kit.backups[1].as_path(), kit.references[1].as_path()),
    ];
    let result = with_keys(
        "verify",
        &paths(&[c0, c1]),
        &two,
        &kit.pin,
        None,
        Some(&secret_lines(2)),
    );
    assert!(result.status.success(), "{result:?}");
    let value: Value = serde_json::from_slice(&result.stdout).expect("report");
    assert_eq!(value["recoverable"], true);
    assert_eq!(statuses(&result), ["opened", "opened"]);
}

#[test]
fn key_lists_are_counted_and_paired_before_any_secret_is_read() {
    let scratch = Scratch::new("keys-lists");
    let kit = custodians();
    let output = scratch.0.join("restored");
    let capsules = paths(&[&kit.capsules[0], &kit.capsules[2]]);
    let pair = |i: usize| (kit.backups[i].as_path(), kit.references[i].as_path());
    // None of these reads fd 3 (it is not open), so none can fail as a secret fault.
    let refused = |keys: &[(&Path, &Path)], extra: Option<&OsStr>, fragment: &str| {
        let mut command = Command::new(cli());
        command.args(["--json", "v3", "restore", "--capsule"]);
        command.args(&capsules);
        command
            .arg("--intent")
            .arg(&kit.pin)
            .arg("--output")
            .arg(&output);
        for (backup, _) in keys {
            command.arg("--key-backup").arg(backup);
        }
        for (_, reference) in keys {
            command.arg("--key-ref").arg(reference);
        }
        if let Some(extra) = extra {
            command.arg("--key-ref").arg(extra);
        }
        let result = command.output().expect("run");
        let text = error_text(&result);
        assert!(text.contains(fragment), "{text}");
        assert!(!text.contains("secret"), "{text}");
    };
    // More references than backups.
    refused(
        &[pair(0), pair(2)],
        Some(kit.references[1].as_os_str()),
        "used together",
    );
    // Four keys.
    refused(&[pair(0), pair(1), pair(2), pair(0)], None, "used together");
    // The same key twice.
    refused(&[pair(0), pair(0)], None, "supplied twice");
    assert!(!output.exists());

    // Backups and references pair by order: key 0's backup with key 2's reference opens nothing.
    let crossed = [
        (kit.backups[0].as_path(), kit.references[2].as_path()),
        (kit.backups[2].as_path(), kit.references[0].as_path()),
    ];
    let result = with_keys(
        "restore",
        &capsules,
        &crossed,
        &kit.pin,
        Some(&output),
        Some(&secret_lines(2)),
    );
    assert!(error_text(&result).contains("locked-or-incomplete"));
    assert!(!output.exists());
}

#[test]
fn the_secrets_are_one_line_per_key_and_checked_before_any_decryption() {
    let scratch = Scratch::new("keys-secrets");
    let kit = custodians();
    let output = scratch.0.join("restored");
    let capsules = paths(&[&kit.capsules[0], &kit.capsules[2]]);
    let keys = [
        (kit.backups[0].as_path(), kit.references[0].as_path()),
        (kit.backups[2].as_path(), kit.references[2].as_path()),
    ];
    let line = format!("{SYNTHETIC_SECRET}\n");
    let mut crlf = format!("{SYNTHETIC_SECRET}\r\n").into_bytes();
    crlf.extend_from_slice(line.as_bytes());
    for (name, bytes) in [
        ("one line", secret_lines(1)),
        ("three lines", secret_lines(3)),
        ("no final newline", line.trim_end().repeat(2).into_bytes()),
        (
            "missing separator",
            format!("{SYNTHETIC_SECRET}{SYNTHETIC_SECRET}\n").into_bytes(),
        ),
        ("uppercase second line", {
            let mut bytes = secret_lines(1);
            bytes.extend_from_slice(format!("{}\n", SYNTHETIC_SECRET.to_uppercase()).as_bytes());
            bytes
        }),
        ("carriage return", crlf),
        ("empty", Vec::new()),
    ] {
        let result = with_keys(
            "restore",
            &capsules,
            &keys,
            &kit.pin,
            Some(&output),
            Some(&bytes),
        );
        let text = error_text(&result);
        assert!(text.contains("secret-input-invalid"), "{name}: {text}");
        assert!(!output.exists(), "{name}");
    }
    // fd 3 not open at all.
    let result = with_keys("restore", &capsules, &keys, &kit.pin, Some(&output), None);
    assert!(error_text(&result).contains("secret-input-invalid"));

    // A well-formed wrong second secret fails the whole command as one coarse class.
    let mut wrong = secret_lines(1);
    wrong.extend_from_slice(format!("{}\n", "f".repeat(64)).as_bytes());
    let result = with_keys(
        "restore",
        &capsules,
        &keys,
        &kit.pin,
        Some(&output),
        Some(&wrong),
    );
    let text = error_text(&result);
    assert!(text.contains("locked-or-incomplete"), "{text}");
    assert!(!text.contains(SYNTHETIC_SECRET) && !text.contains(&"f".repeat(64)));
    assert!(!output.exists());
    let leftovers = fs::read_dir(&scratch.0)
        .expect("listing")
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".qv-v3-restore-")
        })
        .count();
    assert_eq!(leftovers, 0);
}

fn hex_of(bytes: &[u8]) -> String {
    qvault_core::bytes::to_hex(bytes)
}

#[test]
fn the_test_key_input_is_exact_and_all_or_nothing() {
    let scratch = Scratch::new("input");
    let set = sealed(&scratch);
    let output = scratch.0.join("restored");
    let two = [&set.capsules[0], &set.capsules[1]];
    // Both flags are required together; a flag alone, an empty or a wrong-size seed is refused.
    assert!(
        error_text(&restore(&two, &set.pin, &output, Some(&set.key_ref), None))
            .contains("used together")
    );
    assert!(
        error_text(&restore(&two, &set.pin, &output, None, Some(&set.seed)))
            .contains("takes --key-ref")
    );
    for length in [0, 85, 87] {
        let mut seed = set.seed.clone();
        seed.resize(length, 0x55);
        let text = error_text(&restore(
            &two,
            &set.pin,
            &output,
            Some(&set.key_ref),
            Some(&seed),
        ));
        assert!(text.contains("86 bytes"), "{length}: {text}");
    }
    // A wrong seed or key reference is the one coarse class.
    let mut other = set.seed.clone();
    other[50] ^= 1;
    assert!(error_text(&restore(
        &two,
        &set.pin,
        &output,
        Some(&set.key_ref),
        Some(&other)
    ))
    .contains("locked-or-incomplete"));
    let wrong_reference = scratch.0.join("wrong-reference.json");
    fs::write(&wrong_reference, canonical_reference(&"cd".repeat(64))).expect("reference");
    assert!(error_text(&restore(
        &two,
        &set.pin,
        &output,
        Some(&wrong_reference),
        Some(&set.seed)
    ))
    .contains("locked-or-incomplete"));
    // A malformed key reference is an input fault, named without leaking its content.
    for (name, bytes) in [
        ("short.json", canonical_reference(&"ab".repeat(63))),
        ("typed.json", br#"{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"00","objectType":"custody-cohort"}"#.to_vec()),
        ("loose.json", b"{ }".to_vec()),
    ] {
        let path = scratch.0.join(name);
        fs::write(&path, bytes).expect("reference");
        assert!(error_text(&restore(&two, &set.pin, &output, Some(&path), Some(&set.seed)))
            .contains("key reference"));
    }
    assert!(!output.exists());
    // Transparent capsules take no key input even in a test build.
    let inner =
        fs::read(corpus().join("recovery-pipeline/positive-capsule-0.qvic")).expect("capsule");
    let mut transparent = Vec::new();
    transparent.extend_from_slice(b"QVCT");
    transparent.extend_from_slice(&3_u16.to_be_bytes());
    transparent.extend_from_slice(&0_u16.to_be_bytes());
    transparent.extend_from_slice(&(inner.len() as u64).to_be_bytes());
    transparent.extend_from_slice(&inner);
    let a = scratch.0.join("a.qvct");
    let b = scratch.0.join("b.qvct");
    fs::write(&a, &transparent).expect("capsule");
    fs::write(&b, &transparent).expect("capsule");
    let result = restore(
        &[&a, &b],
        &set.pin,
        &output,
        Some(&set.key_ref),
        Some(&set.seed),
    );
    assert!(error_text(&result).contains("take no key input"));
    assert!(!output.exists());
}

/// The advertised 8 MiB maximum through the binary, over the corpus that the
/// JavaScript gate wrapper generates (`QV_M2_MAX_RECOVERY_CORPUS`).
#[test]
#[ignore = "requires QV_M2_MAX_RECOVERY_CORPUS with the genuine JS-generated maximum corpus"]
fn the_advertised_maximum_restores_through_the_binary() {
    let root = PathBuf::from(
        std::env::var_os("QV_M2_MAX_RECOVERY_CORPUS").expect("QV_M2_MAX_RECOVERY_CORPUS"),
    );
    let index: Value =
        serde_json::from_slice(&fs::read(root.join("index.json")).expect("index")).expect("JSON");
    assert_eq!(index["corpus"], "quantum-vault-v3-m2-maximum-recovery/v1");
    assert_eq!(index["qvrpByteLength"], 8_388_608);
    let scratch = Scratch::new("maximum");
    let key_ref = scratch.0.join("key-ref.json");
    fs::write(
        &key_ref,
        canonical_reference(
            index["candidate"]["claimedPublicKeyRef"]["digestValue"]
                .as_str()
                .expect("digest"),
        ),
    )
    .expect("key reference");
    let pin = scratch.0.join("pin.json");
    fs::write(
        &pin,
        format!(
            r#"{{"expectedCohortRef":{{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"{}","objectType":"custody-cohort"}}}}"#,
            index["expectedCohortRef"]["digestValue"].as_str().expect("cohort")
        ),
    )
    .expect("pin");
    let seed = from_hex(
        index["candidate"]["privateKeyDerHex"]
            .as_str()
            .expect("seed"),
    )
    .expect("seed wrapper");
    let capsules: Vec<PathBuf> = index["capsules"]
        .as_array()
        .expect("capsules")
        .iter()
        .map(|capsule| root.join(capsule["file"].as_str().expect("file")))
        .collect();
    let paths: Vec<&PathBuf> = capsules.iter().collect();
    let output = scratch.0.join("restored");
    let started = std::time::Instant::now();
    let result = restore(&paths, &pin, &output, Some(&key_ref), Some(&seed));
    assert!(result.status.success(), "{result:?}");
    let restored = fs::read(&output).expect("output");
    assert_eq!(
        restored.len() as u64,
        index["expectedEntryLength"].as_u64().expect("length")
    );
    assert_eq!(
        sha3_512_hex(&restored),
        index["expectedEntrySha3_512"].as_str().expect("digest")
    );
    let leftovers = fs::read_dir(&scratch.0)
        .expect("listing")
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".qv-v3-restore-")
        })
        .count();
    assert_eq!(leftovers, 0);
    println!(
        "\nQV_M2_RUST_CLI_RESTORE_RECEIPT {}",
        serde_json::json!({
            "capsuleCount": capsules.len(),
            "elapsedMilliseconds": started.elapsed().as_millis(),
            "outputBytes": restored.len(),
            "qvrpByteLength": index["qvrpByteLength"],
            "status": "passed-exploratory-disabled",
        })
    );
}
