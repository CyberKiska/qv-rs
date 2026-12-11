#![cfg(unix)]
//! `qvault-cli inspect` over the committed structural and recovery corpora,
//! through the real binary. Expected classes come from the contract's result
//! taxonomy, not from running the JavaScript reader.
use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::{symlink, DirBuilderExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

const SEALED_SUITE: &str = "QV-CAPSULE-ML-KEM-1024-KMAC256-AES-256-GCM-RECORDS-v1";

fn cli() -> &'static str {
    env!("CARGO_BIN_EXE_qvault-cli")
}

fn corpus() -> PathBuf {
    fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../qvault-core/tests/data/corpus/v3/m2"),
    )
    .expect("corpus directory")
}

/// A canonical private directory: the command refuses symbolic-link components.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base = fs::canonicalize(std::env::temp_dir()).expect("temporary directory");
        let path = base.join(format!(
            "qv-v3-inspect-{name}-{}-{nonce}",
            std::process::id()
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("scratch");
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).expect("scratch file");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn inspect(artifacts: &[&Path]) -> Output {
    let mut command = Command::new(cli());
    command.args(["--json", "inspect"]);
    for artifact in artifacts {
        command.arg("--artifact").arg(artifact);
    }
    command.output().expect("run qvault-cli")
}

/// The report of a successful run, with its fixed envelope checked.
fn artifacts(output: &Output) -> Vec<Value> {
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    assert_eq!(report["command"], "inspect");
    assert_eq!(report["ok"], true);
    assert_eq!(report["cliSchemaVersion"], 1);
    for label in ["status", "conformingBytesEnabled", "productionEligible"] {
        assert!(report.get(label).is_none(), "{label}");
    }
    report["artifacts"].as_array().expect("artifacts").clone()
}

fn one(output: &Output) -> Value {
    let mut found = artifacts(output);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

fn sealed_corpus(index: usize) -> PathBuf {
    corpus().join(format!("sealed-recovery/capsule-{index}.qvcs"))
}

fn qvct_corpus() -> PathBuf {
    corpus().join("structural-readers/qvct-positive.qvct")
}

fn invalid(carrier: &str, reason: &str) -> Value {
    json!({ "kind": "invalid", "carrier": carrier, "reason": reason })
}

#[test]
fn each_sealed_recovery_capsule_gives_the_same_outer_facts() {
    let paths: Vec<PathBuf> = (0..3).map(sealed_corpus).collect();
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let found = artifacts(&inspect(&refs));
    let expected = json!({
        "kind": "sealed-capsule",
        "carrier": "qvcs",
        "formatGeneration": 3,
        "suiteId": SEALED_SUITE,
        "paddedSizeClassId": 1,
        "recordCount": 1,
        "byteLength": 67228,
        "innerMetadata": "hidden-until-opened",
        "recipientKeyPrivacy": "not-established",
    });
    assert_eq!(found, vec![expected.clone(), expected.clone(), expected]);
}

#[test]
fn a_transparent_capsule_shows_its_public_inner_length() {
    let path = qvct_corpus();
    let length = fs::metadata(&path).expect("corpus file").len();
    let found = one(&inspect(&[&path]));
    assert_eq!(
        found,
        json!({
            "kind": "transparent-capsule",
            "carrier": "qvct",
            "formatGeneration": 3,
            "innerCapsuleLength": length - 16,
            "byteLength": length,
            "innerMetadata": "public",
        })
    );
}

#[test]
fn results_follow_the_order_of_the_explicit_artifacts() {
    let scratch = Scratch::new("order");
    let unknown = scratch.write("unknown.bin", &[0x11; 32]);
    let qvct = qvct_corpus();
    let sealed = sealed_corpus(1);
    let found = artifacts(&inspect(&[&unknown, &qvct, &sealed]));
    let kinds: Vec<&str> = found.iter().map(|v| v["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        ["unsupported", "transparent-capsule", "sealed-capsule"]
    );
}

#[test]
fn a_copy_truncated_by_one_byte_is_invalid_framing() {
    let scratch = Scratch::new("truncated");
    for (carrier, source) in [("qvcs", sealed_corpus(0)), ("qvct", qvct_corpus())] {
        let mut bytes = fs::read(source).expect("corpus file");
        bytes.pop();
        let path = scratch.write(&format!("short.{carrier}"), &bytes);
        assert_eq!(
            one(&inspect(&[&path])),
            invalid(carrier, "format-invalid"),
            "{carrier}"
        );
    }
}

#[test]
fn another_generation_is_unsupported_for_a_sealed_and_a_transparent_capsule() {
    let scratch = Scratch::new("generation");
    let mut sealed = fs::read(sealed_corpus(0)).expect("corpus file");
    sealed[4..6].copy_from_slice(&[0, 2]);
    let sealed_path = scratch.write("gen2.qvcs", &sealed);
    assert_eq!(
        one(&inspect(&[&sealed_path])),
        invalid("qvcs", "unsupported-generation")
    );
    let mut transparent = fs::read(qvct_corpus()).expect("corpus file");
    transparent[4..6].copy_from_slice(&[0, 2]);
    let transparent_path = scratch.write("gen2.qvct", &transparent);
    assert_eq!(
        one(&inspect(&[&transparent_path])),
        invalid("qvct", "unsupported-generation")
    );
}

#[test]
fn a_declared_length_above_the_wire_maximum_is_a_resource_limit_before_any_format_class() {
    let scratch = Scratch::new("limit");
    // The declared inner length is reported first, although the generation is also wrong.
    let mut transparent = Vec::from(&b"QVCT"[..]);
    transparent.extend_from_slice(&[0, 2, 0, 0]);
    transparent.extend_from_slice(&u64::MAX.to_be_bytes());
    let transparent_path = scratch.write("huge.qvct", &transparent);
    assert_eq!(
        one(&inspect(&[&transparent_path])),
        invalid("qvct", "resource-limit")
    );
    let mut sealed = fs::read(sealed_corpus(0)).expect("corpus file");
    sealed[28..36].copy_from_slice(&u64::MAX.to_be_bytes());
    let sealed_path = scratch.write("huge.qvcs", &sealed);
    assert_eq!(
        one(&inspect(&[&sealed_path])),
        invalid("qvcs", "resource-limit")
    );
}

#[test]
fn anything_else_is_one_unsupported_class() {
    let scratch = Scratch::new("unsupported");
    let noise: Vec<u8> = (0..32_u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
    assert!(!noise.starts_with(b"QVC"));
    for (name, bytes) in [
        ("noise.bin", noise),
        ("empty.bin", Vec::new()),
        ("short.bin", b"QVC".to_vec()),
        ("predecessor.bin", b"QVqcont7 predecessor bytes".to_vec()),
    ] {
        let path = scratch.write(name, &bytes);
        assert_eq!(
            one(&inspect(&[&path])),
            json!({ "kind": "unsupported" }),
            "{name}"
        );
    }
}

#[test]
fn a_file_that_cannot_be_read_as_a_regular_file_is_unreadable() {
    let scratch = Scratch::new("unreadable");
    let missing = scratch.0.join("missing.qvcs");
    let directory = scratch.0.join("directory");
    DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .expect("directory");
    let link = scratch.0.join("link.qvcs");
    symlink(sealed_corpus(0), &link).expect("symlink");
    let linked_directory = scratch.0.join("linked-directory");
    symlink(corpus().join("sealed-recovery"), &linked_directory).expect("symlink");
    let through_link = linked_directory.join("capsule-0.qvcs");
    let oversize = scratch.0.join("oversize.qvcs");
    let file = File::create(&oversize).expect("oversize file");
    file.set_len(17 * 1024 * 1024 + 1).expect("sparse length");
    let paths = [missing, directory, link, through_link, oversize];
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    let found = artifacts(&inspect(&refs));
    assert_eq!(found, vec![json!({ "kind": "unreadable" }); paths.len()]);
}

#[test]
fn between_one_and_sixteen_artifacts_are_accepted() {
    let none = Command::new(cli())
        .args(["--json", "inspect"])
        .output()
        .expect("run qvault-cli");
    assert!(!none.status.success(), "{none:?}");
    let path = qvct_corpus();
    let sixteen = vec![path.as_path(); 16];
    assert_eq!(artifacts(&inspect(&sixteen)).len(), 16);
    let seventeen = vec![path.as_path(); 17];
    let refused = inspect(&seventeen);
    assert!(!refused.status.success(), "{refused:?}");
    let report: Value = serde_json::from_slice(&refused.stdout).expect("JSON report");
    assert_eq!(report["ok"], false);
}

#[test]
fn inspection_never_changes_its_inputs() {
    let scratch = Scratch::new("readonly");
    let bytes = fs::read(sealed_corpus(2)).expect("corpus file");
    let path = scratch.write("copy.qvcs", &bytes);
    let before = fs::metadata(&path).expect("metadata");
    assert!(inspect(&[&path]).status.success());
    assert_eq!(fs::read(&path).expect("copy"), bytes);
    assert_eq!(
        fs::metadata(&path)
            .expect("metadata")
            .modified()
            .expect("mtime"),
        before.modified().expect("mtime")
    );
}

#[test]
fn retired_top_level_commands_fail_at_argument_parsing() {
    let run = |command: &str| {
        let result = Command::new(env!("CARGO_BIN_EXE_qvault-cli"))
            .args(["--json", command])
            .output()
            .expect("run CLI");
        assert_eq!(result.status.code(), Some(2), "{command}");
        let error: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(error["qvCode"], "USAGE");
        error
    };
    // The former `v3` namespace is gone as well: every command is top-level.
    for command in ["keygen", "encrypt", "split", "v3"] {
        let error = run(command);
        assert!(error["error"]
            .as_str()
            .unwrap()
            .contains("unrecognized subcommand"));
        assert!(error["command"].is_null(), "{command}");
    }
    // A known command missing its arguments names itself in the envelope.
    for command in ["inspect", "verify", "restore"] {
        assert_eq!(run(command)["command"], command);
    }
}
