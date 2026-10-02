#![cfg(all(unix, feature = "deterministic-test-vectors"))]
//! The test-only key input of `v3 restore`: an unprotected seed-only key on stdin.
//! Production builds do not contain it (see `v3_restore.rs`). Run with
//! `--features deterministic-test-vectors`.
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
