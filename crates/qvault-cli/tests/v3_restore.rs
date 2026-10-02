#![cfg(unix)]
//! `qvault-cli v3 restore` over the committed recovery corpora, through the real
//! binary. Transparent capsules need no key; the sealed path is covered in-crate
//! and, with the test-only key input, in `v3_restore_sealed.rs`.
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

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
            "qv-v3-restore-{name}-{}-{nonce}",
            std::process::id()
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("scratch");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn private_dir(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("directory");
        path
    }

    fn leftovers(&self) -> Vec<String> {
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.0).expect("scratch listing").flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".qv-v3-restore-") {
                found.push(name);
            }
            if entry.path().is_dir() {
                for inner in fs::read_dir(entry.path()).expect("listing").flatten() {
                    let inner_name = inner.file_name().to_string_lossy().into_owned();
                    if inner_name.starts_with(".qv-v3-restore-") {
                        found.push(inner_name);
                    }
                }
            }
        }
        found
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn qvct(inner: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16 + inner.len());
    bytes.extend_from_slice(b"QVCT");
    bytes.extend_from_slice(&3_u16.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&(inner.len() as u64).to_be_bytes());
    bytes.extend_from_slice(inner);
    bytes
}

/// The three transparent capsules of the positive recovery-pipeline vector, the
/// independently retained pin and a pin for another cohort.
struct Distribution {
    capsules: [PathBuf; 3],
    pin: PathBuf,
    other_pin: PathBuf,
}

fn distribution(scratch: &Scratch) -> Distribution {
    let capsules = [0, 1, 2].map(|index| {
        let inner =
            fs::read(corpus().join(format!("recovery-pipeline/positive-capsule-{index}.qvic")))
                .expect("corpus capsule");
        let path = scratch.path(&format!("capsule-{index}.qvct"));
        fs::write(&path, qvct(&inner)).expect("capsule");
        path
    });
    let pin = scratch.path("pin.json");
    fs::copy(corpus().join("recovery-intent/original-pin.json"), &pin).expect("pin");
    let other_pin = scratch.path("other-pin.json");
    fs::copy(
        corpus().join("recovery-intent/replacement-pin.json"),
        &other_pin,
    )
    .expect("pin");
    Distribution {
        capsules,
        pin,
        other_pin,
    }
}

fn restore<A: AsRef<OsStr>>(capsules: &[A], intent: &Path, output: &Path) -> Output {
    let mut command = Command::new(cli());
    command.args(["--json", "v3", "restore", "--capsule"]);
    command.args(capsules);
    command
        .arg("--intent")
        .arg(intent)
        .arg("--output")
        .arg(output);
    command.output().expect("run qvault-cli")
}

fn report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

fn refused(output: &Output, fragment: &str) {
    assert!(!output.status.success(), "unexpected success: {output:?}");
    let value = report(output);
    assert_eq!(value["ok"], false);
    let text = value["error"].as_str().expect("error text");
    assert!(text.contains(fragment), "{text:?} lacks {fragment:?}");
}

/// Damage to a capsule changes the cohort it presents, so the Rust core reports
/// either public class; neither publishes anything.
fn refused_as_damaged(output: &Output) {
    assert!(!output.status.success(), "unexpected success: {output:?}");
    let text = report(output)["error"]
        .as_str()
        .expect("error text")
        .to_owned();
    assert!(
        text.contains("unanchored") || text.contains("locked-or-incomplete"),
        "{text:?}"
    );
}

#[test]
fn every_two_of_three_subset_and_the_full_set_restore_the_corpus_output() {
    let scratch = Scratch::new("subsets");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    for (name, indexes) in [
        ("a", vec![0, 1]),
        ("b", vec![0, 2]),
        ("c", vec![1, 2]),
        ("d", vec![2, 1]),
        ("e", vec![0, 1, 2]),
    ] {
        let output = out_dir.join(name);
        let capsules: Vec<&PathBuf> = indexes.iter().map(|index| &set.capsules[*index]).collect();
        let result = restore(&capsules, &set.pin, &output);
        assert!(result.status.success(), "{name}: {result:?}");
        let value = report(&result);
        assert_eq!(value["ok"], true);
        assert_eq!(value["status"], "exploratory-disabled");
        assert_eq!(value["conformingBytesEnabled"], false);
        assert_eq!(value["productionEligible"], false);
        assert_eq!(value["capsuleKind"], "transparent");
        assert_eq!(value["keyInput"], "none");
        assert_eq!(value["capsulesSupplied"], indexes.len());
        assert_eq!(value["outputBytes"], EXPECTED.len());
        assert_eq!(value["cleanup"], "complete");
        assert_eq!(fs::read(&output).expect("output"), EXPECTED);
        let mode = fs::metadata(&output).expect("metadata").mode() & 0o777;
        assert_eq!(mode, 0o600, "the restored file is private to its owner");
    }
    assert!(scratch.leftovers().is_empty(), "{:?}", scratch.leftovers());
    // The inputs are never altered.
    for (index, path) in set.capsules.iter().enumerate() {
        let inner =
            fs::read(corpus().join(format!("recovery-pipeline/positive-capsule-{index}.qvic")))
                .expect("corpus capsule");
        assert_eq!(fs::read(path).expect("capsule"), qvct(&inner));
    }
}

#[test]
fn a_pin_for_another_cohort_is_unanchored_and_publishes_nothing() {
    let scratch = Scratch::new("pin");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let output = out_dir.join("restored");
    let result = restore(&set.capsules[..2], &set.other_pin, &output);
    refused(&result, "unanchored");
    assert_eq!(report(&result)["qvCode"], "POLICY_NOT_SATISFIED");
    assert_eq!(result.status.code(), Some(1));
    assert!(!output.exists());
    assert!(fs::read_dir(&out_dir).expect("listing").next().is_none());
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn below_threshold_damaged_or_foreign_inputs_are_refused_without_output() {
    let scratch = Scratch::new("threshold");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let output = out_dir.join("restored");
    refused(
        &restore(&set.capsules[..1], &set.pin, &output),
        "between 2 and 16",
    );
    // One intact capsule plus a damaged one is below the threshold: no subset search.
    let mut damaged = fs::read(&set.capsules[1]).expect("capsule");
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    let damaged_path = scratch.path("damaged.qvct");
    fs::write(&damaged_path, damaged).expect("damaged");
    refused_as_damaged(&restore(
        &[&set.capsules[0], &damaged_path],
        &set.pin,
        &output,
    ));
    // A capsule of another distribution (replacement cohort) does not complete this one.
    let foreign_inner =
        fs::read(corpus().join("recovery-intent/replacement-capsule-0.qvic")).expect("capsule");
    let foreign = scratch.path("foreign.qvct");
    fs::write(&foreign, qvct(&foreign_inner)).expect("foreign");
    refused_as_damaged(&restore(&[&set.capsules[0], &foreign], &set.pin, &output));
    let truncated = scratch.path("truncated.qvct");
    let bytes = fs::read(&set.capsules[2]).expect("capsule");
    fs::write(&truncated, &bytes[..bytes.len() - 1]).expect("truncated");
    refused_as_damaged(&restore(&[&set.capsules[0], &truncated], &set.pin, &output));
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn an_existing_destination_is_never_replaced() {
    let scratch = Scratch::new("replace");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let output = out_dir.join("restored");
    assert!(restore(&set.capsules[..2], &set.pin, &output)
        .status
        .success());
    let again = restore(&set.capsules[1..], &set.pin, &output);
    refused(&again, "never replaced");
    assert_eq!(fs::read(&output).expect("output"), EXPECTED);
    // A file or a directory at the destination is refused and left as it was.
    fs::write(out_dir.join("file"), b"mine").expect("file");
    refused(
        &restore(&set.capsules[..2], &set.pin, &out_dir.join("file")),
        "never replaced",
    );
    fs::create_dir(out_dir.join("directory")).expect("directory");
    refused(
        &restore(&set.capsules[..2], &set.pin, &out_dir.join("directory")),
        "never replaced",
    );
    // A symbolic link at the destination, dangling or live, is refused before anything else.
    symlink(out_dir.join("nowhere"), out_dir.join("dangling")).expect("link");
    refused(
        &restore(&set.capsules[..2], &set.pin, &out_dir.join("dangling")),
        "symbolic-link",
    );
    symlink(&output, out_dir.join("live")).expect("link");
    refused(
        &restore(&set.capsules[..2], &set.pin, &out_dir.join("live")),
        "symbolic-link",
    );
    assert_eq!(fs::read(out_dir.join("file")).expect("file"), b"mine");
    assert_eq!(fs::read(&output).expect("output"), EXPECTED);
    assert!(!out_dir.join("nowhere").exists());
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn symbolic_links_and_dot_segments_are_refused_for_every_input_and_the_output() {
    let scratch = Scratch::new("links");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let output = out_dir.join("restored");
    let alias_capsule = scratch.path("alias.qvct");
    symlink(&set.capsules[0], &alias_capsule).expect("link");
    refused(
        &restore(&[&alias_capsule, &set.capsules[1]], &set.pin, &output),
        "symbolic-link",
    );
    let alias_pin = scratch.path("alias-pin.json");
    symlink(&set.pin, &alias_pin).expect("link");
    refused(
        &restore(&set.capsules[..2], &alias_pin, &output),
        "symbolic-link",
    );
    let alias_directory = scratch.path("alias-directory");
    symlink(&out_dir, &alias_directory).expect("link");
    refused(
        &restore(
            &set.capsules[..2],
            &set.pin,
            &alias_directory.join("restored"),
        ),
        "symbolic-link",
    );
    let alias_ancestor = scratch.path("alias-ancestor");
    symlink(&scratch.0, &alias_ancestor).expect("link");
    refused(
        &restore(
            &[
                alias_ancestor.join("capsule-0.qvct"),
                alias_ancestor.join("capsule-1.qvct"),
            ],
            &set.pin,
            &output,
        ),
        "symbolic-link",
    );
    let dotted = format!("{}/out/../out/restored", scratch.0.display());
    refused(
        &restore(&set.capsules[..2], &set.pin, Path::new(&dotted)),
        "parent-directory segments",
    );
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn the_output_directory_must_exist_and_be_private_to_its_owner() {
    let scratch = Scratch::new("parent");
    let set = distribution(&scratch);
    refused(
        &restore(
            &set.capsules[..2],
            &set.pin,
            &scratch.path("absent/restored"),
        ),
        "parent directory",
    );
    let open = scratch.private_dir("open");
    for mode in [0o755, 0o750, 0o770, 0o707] {
        fs::set_permissions(&open, fs::Permissions::from_mode(mode)).expect("mode");
        refused(
            &restore(&set.capsules[..2], &set.pin, &open.join("restored")),
            "private to its owner",
        );
    }
    fs::set_permissions(&open, fs::Permissions::from_mode(0o700)).expect("mode");
    assert!(
        restore(&set.capsules[..2], &set.pin, &open.join("restored"))
            .status
            .success()
    );
    refused(
        &restore(
            &set.capsules[..2],
            &set.pin,
            &scratch.path("pin.json").join("restored"),
        ),
        "output:",
    );
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn capsule_kind_comes_from_clear_framing_and_nothing_is_guessed() {
    let scratch = Scratch::new("kinds");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let output = out_dir.join("restored");
    let inner =
        fs::read(corpus().join("recovery-pipeline/positive-capsule-0.qvic")).expect("capsule");
    // A bare inner capsule, an arbitrary file and an empty file are not V3 capsules.
    for (name, bytes) in [
        ("bare.qvic", inner.clone()),
        ("text.bin", b"not a capsule at all".to_vec()),
        ("empty.bin", Vec::new()),
    ] {
        let path = scratch.path(name);
        fs::write(&path, bytes).expect("input");
        refused(
            &restore(&[&set.capsules[0], &path], &set.pin, &output),
            "is not a V3 capsule",
        );
    }
    // Sealed and transparent capsules cannot be mixed.
    let sealed = corpus().join("sealed-recovery/capsule-0.qvcs");
    refused(
        &restore(&[&set.capsules[0], &sealed], &set.pin, &output),
        "different kinds",
    );
    // The old (V2) container family is simply unsupported.
    let predecessor = scratch.path("old.qcont");
    fs::write(&predecessor, b"QVqcont-7 predecessor bytes").expect("input");
    refused(
        &restore(&[&set.capsules[0], &predecessor], &set.pin, &output),
        "is not a V3 capsule",
    );
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

#[cfg(not(feature = "deterministic-test-vectors"))]
#[test]
fn a_production_build_has_no_key_input_and_refuses_sealed_capsules() {
    let scratch = Scratch::new("sealed-refused");
    let set = distribution(&scratch);
    let output = scratch.private_dir("out").join("restored");
    let sealed = [
        corpus().join("sealed-recovery/capsule-0.qvcs"),
        corpus().join("sealed-recovery/capsule-1.qvcs"),
    ];
    refused(&restore(&sealed, &set.pin, &output), "does not provide");
    for flag in ["--key-ref", "--unprotected-test-seed-stdin"] {
        let result = Command::new(cli())
            .args(["--json", "v3", "restore", "--capsule"])
            .args(&sealed)
            .arg("--intent")
            .arg(&set.pin)
            .arg("--output")
            .arg(&output)
            .arg(flag)
            .output()
            .expect("run");
        assert!(!result.status.success());
        assert_eq!(
            report(&result)["qvCode"],
            "USAGE",
            "{flag} must not exist in a production build"
        );
    }
    assert!(!output.exists());
}

#[test]
fn control_inputs_are_bounded_and_strictly_canonical() {
    let scratch = Scratch::new("control");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let output = out_dir.join("restored");
    let pin = fs::read(&set.pin).expect("pin");
    let mut spaced = pin.clone();
    spaced.push(b'\n');
    for (name, bytes) in [
        ("trailing-newline.json", spaced),
        ("oversize.json", vec![b' '; 4_097]),
        ("empty.json", Vec::new()),
        ("truncated.json", pin[..pin.len() - 3].to_vec()),
        ("not-json.json", b"expectedCohortRef".to_vec()),
    ] {
        let path = scratch.path(name);
        fs::write(&path, bytes).expect("pin");
        refused(&restore(&set.capsules[..2], &path, &output), "intent");
    }
    refused(
        &restore(&set.capsules[..2], &scratch.path("absent.json"), &output),
        "intent",
    );
    let capsules: Vec<&PathBuf> = std::iter::repeat_n(&set.capsules[0], 2).collect();
    refused(
        &restore(&capsules, &set.pin, &output),
        "same file was supplied twice",
    );
    let too_many: Vec<&PathBuf> = (0..17).map(|_| &set.capsules[0]).collect();
    refused(&restore(&too_many, &set.pin, &output), "between 2 and 16");
    let hard_link = scratch.path("hard-link.qvct");
    fs::hard_link(&set.capsules[0], &hard_link).expect("hard link");
    refused(
        &restore(&[&set.capsules[0], &hard_link], &set.pin, &output),
        "same file was supplied twice",
    );
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn text_output_names_no_identifier_and_quiet_prints_nothing() {
    let scratch = Scratch::new("text");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let plain = Command::new(cli())
        .args(["v3", "restore", "--capsule"])
        .args(&set.capsules[..2])
        .arg("--intent")
        .arg(&set.pin)
        .arg("--output")
        .arg(out_dir.join("plain"))
        .output()
        .expect("run");
    assert!(plain.status.success());
    let text = String::from_utf8(plain.stdout).expect("text");
    assert!(text.contains("Restored 30 bytes from 2 transparent capsules"));
    assert!(!text
        .chars()
        .collect::<Vec<_>>()
        .windows(32)
        .any(|run| run.iter().all(char::is_ascii_hexdigit)));
    let quiet = Command::new(cli())
        .args(["--quiet", "v3", "restore", "--capsule"])
        .args(&set.capsules[..2])
        .arg("--intent")
        .arg(&set.pin)
        .arg("--output")
        .arg(out_dir.join("quiet"))
        .output()
        .expect("run");
    assert!(quiet.status.success());
    assert!(quiet.stdout.is_empty());
    assert_eq!(fs::read(out_dir.join("quiet")).expect("output"), EXPECTED);
}
