#![cfg(unix)]
//! `qvault-cli restore` over the committed recovery corpora, through the real
//! binary. Transparent capsules need no key; the sealed path is covered in-crate
//! and, with the test-only key input, in `restore_sealed.rs`.
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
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
    command.args(["--json", "restore", "--capsule"]);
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

#[test]
fn relative_inputs_remain_usable_when_publication_enters_its_private_parent() {
    let scratch = Scratch::new("relative");
    distribution(&scratch);
    let parent = scratch.private_dir("output");
    let result = Command::new(cli())
        .current_dir(&scratch.0)
        .args([
            "--json",
            "restore",
            "--capsule",
            "capsule-0.qvct",
            "capsule-1.qvct",
            "--intent",
            "pin.json",
            "--output",
            "output/recovered",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(report(&result)["pathConfirmed"], true);
    assert_eq!(fs::read(parent.join("recovered")).unwrap(), EXPECTED);
    assert!(scratch.leftovers().is_empty());
}

/// The per-position input statuses of a report, success or refusal.
fn statuses(output: &Output) -> Vec<String> {
    report(output)["inputs"]
        .as_array()
        .expect("inputs")
        .iter()
        .map(|status| status.as_str().expect("status").to_owned())
        .collect()
}

fn refused(output: &Output, fragment: &str) {
    assert!(!output.status.success(), "unexpected success: {output:?}");
    let value = report(output);
    assert_eq!(value["ok"], false);
    let text = value["error"].as_str().expect("error text");
    assert!(text.contains(fragment), "{text:?} lacks {fragment:?}");
}

/// A refusal names exactly one public class, and nothing is published.
fn refused_as(output: &Output, class: &str) {
    assert!(!output.status.success(), "unexpected success: {output:?}");
    let text = report(output)["error"]
        .as_str()
        .expect("error text")
        .to_owned();
    assert!(
        text.starts_with(&format!("restore refused: {class}")),
        "{text:?} is not {class}"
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
        for label in ["status", "conformingBytesEnabled", "productionEligible"] {
            assert!(value.get(label).is_none(), "{label}");
        }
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
    refused_as(
        &restore(&[&set.capsules[0], &damaged_path], &set.pin, &output),
        "locked-or-incomplete",
    );
    // A capsule of another distribution (replacement cohort) does not complete this one.
    let foreign_inner =
        fs::read(corpus().join("recovery-intent/replacement-capsule-0.qvic")).expect("capsule");
    let foreign = scratch.path("foreign.qvct");
    fs::write(&foreign, qvct(&foreign_inner)).expect("foreign");
    refused_as(
        &restore(&[&set.capsules[0], &foreign], &set.pin, &output),
        "unanchored",
    );
    let truncated = scratch.path("truncated.qvct");
    let bytes = fs::read(&set.capsules[2]).expect("capsule");
    fs::write(&truncated, &bytes[..bytes.len() - 1]).expect("truncated");
    refused_as(
        &restore(&[&set.capsules[0], &truncated], &set.pin, &output),
        "locked-or-incomplete",
    );
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn inputs_that_are_not_authenticated_material_are_excluded_and_reported_by_position() {
    let scratch = Scratch::new("exclusion");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let intact = fs::read(&set.capsules[2]).expect("capsule");
    let [first, second, third] = &set.capsules;

    // A truncated capsule has invalid framing: excluded, and the others suffice.
    let truncated = scratch.path("truncated.qvct");
    fs::write(&truncated, &intact[..intact.len() - 1]).expect("truncated");
    let output = out_dir.join("truncated");
    let result = restore(&[first, second, &truncated], &set.pin, &output);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["opened", "opened", "format-invalid"]);
    assert_eq!(fs::read(&output).expect("output"), EXPECTED);

    // The position is the caller's own, wherever the excluded input stands.
    let output = out_dir.join("first");
    let result = restore(&[&truncated, first, second], &set.pin, &output);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["format-invalid", "opened", "opened"]);

    // A damaged body is excluded too, as one of the contract's public classes.
    let mut flipped = intact.clone();
    let middle = flipped.len() / 2;
    flipped[middle] ^= 1;
    let damaged = scratch.path("damaged.qvct");
    fs::write(&damaged, flipped).expect("damaged");
    let output = out_dir.join("damaged");
    let result = restore(&[first, second, &damaged], &set.pin, &output);
    assert!(result.status.success(), "{result:?}");
    let found = statuses(&result);
    assert_eq!(found[..2], ["opened", "opened"]);
    assert!(
        ["locked-or-corrupt", "format-invalid"].contains(&found[2].as_str()),
        "{found:?}"
    );
    assert_eq!(fs::read(&output).expect("output"), EXPECTED);

    // A byte-identical copy of an earlier input contributes nothing new.
    let copy = scratch.path("copy.qvct");
    fs::copy(first, &copy).expect("copy");
    let output = out_dir.join("copy");
    let result = restore(&[first, second, third, &copy], &set.pin, &output);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        statuses(&result),
        ["opened", "opened", "opened", "duplicate"]
    );
    assert_eq!(fs::read(&output).expect("output"), EXPECTED);
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn inputs_that_open_are_never_dropped_and_the_threshold_is_not_lowered() {
    let scratch = Scratch::new("never-dropped");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let output = out_dir.join("restored");
    let intact = fs::read(&set.capsules[2]).expect("capsule");

    // One intact capsule plus two damaged ones is below the threshold.
    let truncated = scratch.path("truncated.qvct");
    fs::write(&truncated, &intact[..intact.len() - 1]).expect("truncated");
    let mut flipped = intact.clone();
    let middle = flipped.len() / 2;
    flipped[middle] ^= 1;
    let damaged = scratch.path("damaged.qvct");
    fs::write(&damaged, flipped).expect("damaged");
    let result = restore(&[&set.capsules[0], &truncated, &damaged], &set.pin, &output);
    refused(&result, "locked-or-incomplete");
    assert_eq!(statuses(&result)[..2], ["opened", "format-invalid"]);

    // Nothing opens: refused, with every position named.
    let shorter = scratch.path("shorter.qvct");
    fs::write(&shorter, &intact[..intact.len() - 2]).expect("shorter");
    let result = restore(&[&truncated, &shorter], &set.pin, &output);
    refused(&result, "locked-or-incomplete");
    assert_eq!(statuses(&result), ["format-invalid", "format-invalid"]);

    // A capsule of another cohort opens, so it is never discarded; the attempt fails as a whole.
    let foreign_inner =
        fs::read(corpus().join("recovery-intent/replacement-capsule-0.qvic")).expect("capsule");
    let foreign = scratch.path("foreign.qvct");
    fs::write(&foreign, qvct(&foreign_inner)).expect("foreign");
    let result = restore(
        &[&set.capsules[0], &set.capsules[1], &foreign],
        &set.pin,
        &output,
    );
    refused_as(&result, "unanchored");
    assert_eq!(statuses(&result), ["opened", "opened", "opened"]);

    // A pin for another cohort is still unanchored after every input opened.
    let result = restore(&set.capsules[..2], &set.other_pin, &output);
    refused(&result, "unanchored");
    assert_eq!(statuses(&result), ["opened", "opened"]);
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
fn symbolic_links_and_dot_segments_refuse_the_pin_and_the_output_and_exclude_a_capsule() {
    let scratch = Scratch::new("links");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let output = out_dir.join("restored");
    // A capsule that is, or lies behind, a symbolic link or has a dot segment is
    // `unreadable`: the others suffice, or the run has nothing usable left.
    let alias_capsule = scratch.path("alias.qvct");
    symlink(&set.capsules[0], &alias_capsule).expect("link");
    let linked = out_dir.join("linked");
    let result = restore(
        &[&alias_capsule, &set.capsules[1], &set.capsules[2]],
        &set.pin,
        &linked,
    );
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["unreadable", "opened", "opened"]);
    assert_eq!(fs::read(&linked).expect("output"), EXPECTED);
    let result = restore(&[&alias_capsule, &set.capsules[1]], &set.pin, &output);
    refused(&result, "locked-or-incomplete");
    assert_eq!(statuses(&result), ["unreadable", "opened"]);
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
    let result = restore(
        &[
            alias_ancestor.join("capsule-0.qvct"),
            alias_ancestor.join("capsule-1.qvct"),
        ],
        &set.pin,
        &output,
    );
    refused(&result, "locked-or-incomplete");
    assert_eq!(statuses(&result), ["unreadable", "unreadable"]);
    let dotted_capsule = PathBuf::from(format!("{}/out/../capsule-0.qvct", scratch.0.display()));
    let dotted_output = out_dir.join("dotted");
    let result = restore(
        &[&dotted_capsule, &set.capsules[1], &set.capsules[2]],
        &set.pin,
        &dotted_output,
    );
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["unreadable", "opened", "opened"]);
    assert_eq!(fs::read(&dotted_output).expect("output"), EXPECTED);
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
    // A bare inner capsule, an arbitrary file and an empty file are not capsules:
    // `unsupported`. One capsule alone is below the threshold; with enough left, the
    // input changes nothing.
    for (name, bytes) in [
        ("bare.qvic", inner.clone()),
        ("text.bin", b"not a capsule at all".to_vec()),
        ("empty.bin", Vec::new()),
    ] {
        let path = scratch.path(name);
        fs::write(&path, bytes).expect("input");
        let result = restore(&[&set.capsules[0], &path], &set.pin, &output);
        refused(&result, "locked-or-incomplete");
        assert_eq!(statuses(&result), ["opened", "unsupported"], "{name}");
        let restored = out_dir.join(format!("with-{name}"));
        let result = restore(
            &[&set.capsules[0], &set.capsules[1], &path],
            &set.pin,
            &restored,
        );
        assert!(result.status.success(), "{name}: {result:?}");
        assert_eq!(
            statuses(&result),
            ["opened", "opened", "unsupported"],
            "{name}"
        );
        assert_eq!(fs::read(&restored).expect("output"), EXPECTED, "{name}");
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
    let result = restore(&[&set.capsules[0], &predecessor], &set.pin, &output);
    refused(&result, "locked-or-incomplete");
    assert_eq!(statuses(&result), ["opened", "unsupported"]);
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

#[cfg(not(feature = "deterministic-test-vectors"))]
#[test]
fn a_production_build_offers_only_the_protected_key_input() {
    let scratch = Scratch::new("production-key-input");
    let set = distribution(&scratch);
    let output = scratch.private_dir("out").join("restored");
    let sealed = [
        corpus().join("sealed-recovery/capsule-0.qvcs"),
        corpus().join("sealed-recovery/capsule-1.qvcs"),
    ];
    refused(
        &restore(&sealed, &set.pin, &output),
        "need --key-backup and --key-ref",
    );
    let run = |extra: &[&str]| {
        Command::new(cli())
            .args(["--json", "restore", "--capsule"])
            .args(&sealed)
            .arg("--intent")
            .arg(&set.pin)
            .arg("--output")
            .arg(&output)
            .args(extra)
            .output()
            .expect("run")
    };
    // The unprotected test input does not exist in this build.
    let result = run(&["--unprotected-test-seed-stdin"]);
    assert!(!result.status.success());
    assert_eq!(report(&result)["qvCode"], "USAGE");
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
    // The same file twice, also by hard link, is one capsule: the second is `duplicate`.
    let capsules: Vec<&PathBuf> = std::iter::repeat_n(&set.capsules[0], 2).collect();
    let result = restore(&capsules, &set.pin, &output);
    refused(&result, "locked-or-incomplete");
    assert_eq!(statuses(&result), ["opened", "duplicate"]);
    let too_many: Vec<&PathBuf> = (0..17).map(|_| &set.capsules[0]).collect();
    refused(&restore(&too_many, &set.pin, &output), "between 2 and 16");
    let hard_link = scratch.path("hard-link.qvct");
    fs::hard_link(&set.capsules[0], &hard_link).expect("hard link");
    let result = restore(&[&set.capsules[0], &hard_link], &set.pin, &output);
    refused(&result, "locked-or-incomplete");
    assert_eq!(statuses(&result), ["opened", "duplicate"]);
    let restored = out_dir.join("with-hard-link");
    let result = restore(
        &[&set.capsules[0], &hard_link, &set.capsules[1]],
        &set.pin,
        &restored,
    );
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["opened", "duplicate", "opened"]);
    assert_eq!(fs::read(&restored).expect("output"), EXPECTED);
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn text_output_names_no_identifier_and_quiet_prints_nothing() {
    let scratch = Scratch::new("text");
    let set = distribution(&scratch);
    let out_dir = scratch.private_dir("out");
    let plain = Command::new(cli())
        .args(["restore", "--capsule"])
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
        .args(["--quiet", "restore", "--capsule"])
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

// ---- the protected key backup: the production key input -------------------------------

const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn backup_vector(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../qvault-openssl-provider/tests/data")
        .join(format!("pkcs8-backup-{name}.hex"));
    let text = fs::read_to_string(path).expect("vector");
    qvault_core::bytes::from_hex(text.trim()).expect("hexadecimal vector")
}

struct Sealed {
    capsules: [PathBuf; 3],
    key_ref: PathBuf,
    backup: PathBuf,
    pin: PathBuf,
}

fn sealed(scratch: &Scratch) -> Sealed {
    let index: Value = serde_json::from_slice(
        &fs::read(corpus().join("sealed-recovery/index.json")).expect("index"),
    )
    .expect("index JSON");
    let key_ref = scratch.path("key-ref.json");
    fs::write(
        &key_ref,
        format!(
            r#"{{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"{}","objectType":"public-key"}}"#,
            index["candidate"]["claimedPublicKeyRef"]["digestValue"]
                .as_str()
                .expect("digest")
        ),
    )
    .expect("key reference");
    let backup = scratch.path("key.p8");
    fs::write(&backup, backup_vector("fixture")).expect("backup");
    Sealed {
        capsules: [0, 1, 2].map(|i| corpus().join(format!("sealed-recovery/capsule-{i}.qvcs"))),
        key_ref,
        backup,
        pin: corpus().join("recovery-intent/original-pin.json"),
    }
}

/// The caller's role: the secret reaches the process on an anonymous pipe that it
/// sees as descriptor 3 (the shell moves its own stdin there). `None` leaves fd 3 closed.
fn restore_protected(
    set: &Sealed,
    capsules: &[&PathBuf],
    backup: &Path,
    key_ref: &Path,
    output: &Path,
    secret: Option<&[u8]>,
    environment: &[(&str, &str)],
) -> Output {
    let mut command = if secret.is_some() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", r#"exec "$@" 3<&0 </dev/null"#, "sh", cli()]);
        command
    } else {
        Command::new(cli())
    };
    command.args(["--json", "restore", "--capsule"]);
    command.args(capsules);
    command
        .arg("--intent")
        .arg(&set.pin)
        .arg("--output")
        .arg(output);
    command
        .arg("--key-backup")
        .arg(backup)
        .arg("--key-ref")
        .arg(key_ref);
    for (name, value) in environment {
        command.env(name, value);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn");
    let mut stdin = child.stdin.take().expect("stdin");
    if let Some(secret) = secret {
        let _ = stdin.write_all(secret);
    }
    drop(stdin);
    child.wait_with_output().expect("wait")
}

fn secret_line() -> Vec<u8> {
    format!("{SECRET}\n").into_bytes()
}

#[test]
fn sealed_capsules_restore_with_the_protected_key_backup_and_a_secret_on_fd_3() {
    let scratch = Scratch::new("protected");
    let set = sealed(&scratch);
    let out_dir = scratch.private_dir("out");
    for (name, picks) in [("a", vec![0, 1]), ("b", vec![1, 2]), ("c", vec![0, 1, 2])] {
        let output = out_dir.join(name);
        let capsules: Vec<&PathBuf> = picks.iter().map(|index| &set.capsules[*index]).collect();
        let result = restore_protected(
            &set,
            &capsules,
            &set.backup,
            &set.key_ref,
            &output,
            Some(&secret_line()),
            &[],
        );
        assert!(result.status.success(), "{name}: {result:?}");
        let value = report(&result);
        assert_eq!(value["capsuleKind"], "sealed");
        assert_eq!(value["keyInput"], "protected-key-backup");
        assert_eq!(fs::read(&output).expect("output"), EXPECTED);
        let printed = String::from_utf8_lossy(&result.stdout).into_owned();
        assert!(
            !printed.contains(SECRET)
                && !printed.contains(&qvault_core::bytes::to_hex(&backup_vector("fixture")))
        );
    }
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn sealed_capsules_that_no_key_opens_are_excluded_through_the_production_key_input() {
    let scratch = Scratch::new("protected-exclusion");
    let set = sealed(&scratch);
    let out_dir = scratch.private_dir("out");
    let [first, second, third] = &set.capsules;
    let mut flipped = fs::read(third).expect("capsule");
    // The 1,668-byte header, the 8-byte record header, then ciphertext.
    flipped[1_668 + 8 + 100] ^= 1;
    let damaged = scratch.path("damaged.qvcs");
    fs::write(&damaged, flipped).expect("damaged");
    let tampered = corpus().join("qvcs-open/key-check-tamper.qvcs");
    let run = |capsules: &[&PathBuf], name: &str| {
        let output = out_dir.join(name);
        let result = restore_protected(
            &set,
            capsules,
            &set.backup,
            &set.key_ref,
            &output,
            Some(&secret_line()),
            &[],
        );
        (result, output)
    };

    let (result, output) = run(&[first, &damaged, second], "damaged");
    assert!(result.status.success(), "{result:?}");
    assert_eq!(statuses(&result), ["opened", "locked-or-corrupt", "opened"]);
    assert_eq!(fs::read(&output).expect("output"), EXPECTED);

    let copy = scratch.path("copy.qvcs");
    fs::copy(second, &copy).expect("copy");
    let (result, _) = run(&[first, second, &copy, &tampered], "copy");
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        statuses(&result),
        ["opened", "opened", "duplicate", "locked-or-corrupt"]
    );

    // One intact capsule and two that do not open: below the threshold, nothing published.
    let (result, output) = run(&[first, &damaged, &tampered], "below");
    refused(&result, "locked-or-incomplete");
    assert_eq!(
        statuses(&result),
        ["opened", "locked-or-corrupt", "locked-or-corrupt"]
    );
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

// ---- the recovery drill: verify ------------------------------------------------------

fn verify<A: AsRef<OsStr>>(capsules: &[A], intent: &Path, directory: &Path) -> Output {
    let mut command = Command::new(cli());
    command.current_dir(directory);
    command.args(["--json", "verify", "--capsule"]);
    command.args(capsules);
    command.arg("--intent").arg(intent);
    command.output().expect("run qvault-cli")
}

/// Every file and directory below a path, so that a run can be shown to add nothing.
fn tree(root: &Path) -> Vec<String> {
    fn walk(path: &Path, found: &mut Vec<String>) {
        for entry in fs::read_dir(path).expect("listing").flatten() {
            found.push(entry.path().display().to_string());
            if entry.path().is_dir() {
                walk(&entry.path(), found);
            }
        }
    }
    let mut found = Vec::new();
    walk(root, &mut found);
    found.sort();
    found
}

fn drill_report(output: &Output, recoverable: bool) -> Value {
    let value = report(output);
    assert_eq!(value["command"], "verify");
    assert_eq!(value["cliSchemaVersion"], 1);
    for label in ["status", "conformingBytesEnabled", "productionEligible"] {
        assert!(value.get(label).is_none(), "{label}");
    }
    assert_eq!(value["ok"], recoverable);
    assert_eq!(value["recoverable"], recoverable);
    assert_eq!(output.status.success(), recoverable, "{output:?}");
    value
}

#[test]
fn ordinary_budget_charges_file_positions_before_classification() {
    let scratch = Scratch::new("budget");
    let set = distribution(&scratch);
    let a = scratch.0.join("a");
    let b = scratch.0.join("b");
    let last = scratch.0.join("last");
    let mib = 1024 * 1024;
    fs::File::create(&a).unwrap().set_len(16 * mib).unwrap();
    fs::hard_link(&a, &b).unwrap();
    let paths = [&a, &a, &b, &last];
    for bytes in [16 * mib - 1, 16 * mib, 16 * mib + 1, 17 * mib, 17 * mib + 1] {
        fs::File::create(&last).unwrap().set_len(bytes).unwrap();
        let output = verify(&paths, &set.pin, &scratch.0);
        if bytes > 16 * mib && bytes <= 17 * mib {
            refused(&output, "capsule batch exceeds local maximum");
        } else {
            refused(&output, "locked-or-incomplete");
        }
    }
}

#[test]
fn verify_runs_the_whole_restore_and_writes_nothing() {
    let scratch = Scratch::new("drill");
    let set = distribution(&scratch);
    let before = tree(&scratch.0);
    for picks in [vec![0, 1], vec![1, 2], vec![0, 1, 2]] {
        let capsules: Vec<&PathBuf> = picks.iter().map(|index| &set.capsules[*index]).collect();
        let result = verify(&capsules, &set.pin, &scratch.0);
        let value = drill_report(&result, true);
        assert!(value.get("error").is_none());
        assert_eq!(statuses(&result), vec!["opened"; picks.len()]);
        // The report names no output, plaintext, size or origin.
        assert_eq!(value.as_object().expect("report").len(), 5);
    }
    assert_eq!(tree(&scratch.0), before, "nothing was created anywhere");
    assert!(scratch.leftovers().is_empty());

    // The drill takes no output and the restore arguments are otherwise the same.
    let with_output = Command::new(cli())
        .args(["--json", "verify", "--capsule"])
        .args(&set.capsules[..2])
        .arg("--intent")
        .arg(&set.pin)
        .arg("--output")
        .arg(scratch.path("restored"))
        .output()
        .expect("run");
    assert!(!with_output.status.success());
    assert_eq!(report(&with_output)["qvCode"], "USAGE");
    assert!(!scratch.path("restored").exists());
}

#[test]
fn a_damaged_spare_still_verifies_and_a_shortfall_does_not() {
    let scratch = Scratch::new("drill-spare");
    let set = distribution(&scratch);
    let intact = fs::read(&set.capsules[2]).expect("capsule");
    let truncated = scratch.path("truncated.qvct");
    fs::write(&truncated, &intact[..intact.len() - 1]).expect("truncated");
    let copy = scratch.path("copy.qvct");
    fs::copy(&set.capsules[0], &copy).expect("copy");

    let result = verify(
        &[&set.capsules[0], &set.capsules[1], &truncated, &copy],
        &set.pin,
        &scratch.0,
    );
    drill_report(&result, true);
    assert_eq!(
        statuses(&result),
        ["opened", "opened", "format-invalid", "duplicate"]
    );

    // One capsule confirms itself but is below the threshold.
    let result = verify(&set.capsules[..1], &set.pin, &scratch.0);
    let value = drill_report(&result, false);
    assert_eq!(value["error"], "locked-or-incomplete");
    assert_eq!(statuses(&result), ["opened"]);

    // Nothing opens at all.
    let result = verify(&[&truncated], &set.pin, &scratch.0);
    let value = drill_report(&result, false);
    assert_eq!(value["error"], "locked-or-incomplete");
    assert_eq!(statuses(&result), ["format-invalid"]);
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn a_pin_for_another_cohort_is_unanchored_in_the_drill() {
    let scratch = Scratch::new("drill-pin");
    let set = distribution(&scratch);
    let result = verify(&set.capsules[..2], &set.other_pin, &scratch.0);
    let value = drill_report(&result, false);
    assert_eq!(value["error"], "unanchored");
    assert_eq!(statuses(&result), ["opened", "opened"]);
}

#[test]
fn the_drill_refuses_unusable_arguments_like_the_restore() {
    let scratch = Scratch::new("drill-refusals");
    let set = distribution(&scratch);
    let too_many: Vec<&PathBuf> = (0..17).map(|_| &set.capsules[0]).collect();
    refused(&verify(&too_many, &set.pin, &scratch.0), "between 1 and 16");
    // The same file twice is one capsule: the second is `duplicate`, and one is below the threshold.
    let result = verify(&[&set.capsules[0], &set.capsules[0]], &set.pin, &scratch.0);
    let value = drill_report(&result, false);
    assert_eq!(value["error"], "locked-or-incomplete");
    assert_eq!(statuses(&result), ["opened", "duplicate"]);
    let sealed = corpus().join("sealed-recovery/capsule-0.qvcs");
    refused(
        &verify(&[&set.capsules[0], &sealed], &set.pin, &scratch.0),
        "different kinds",
    );
    refused(
        &verify(&[&sealed], &set.pin, &scratch.0),
        "need --key-backup",
    );
    let alias = scratch.path("alias.qvct");
    symlink(&set.capsules[0], &alias).expect("link");
    // A symbolic-link capsule is `unreadable`; with nothing usable left the run is refused.
    let result = verify(&[&alias], &set.pin, &scratch.0);
    refused(&result, "locked-or-incomplete");
    assert_eq!(statuses(&result), ["unreadable"]);
    refused(
        &verify(&set.capsules[..1], &scratch.path("absent.json"), &scratch.0),
        "intent",
    );
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn verify_text_output_is_short_and_quiet_prints_nothing() {
    let scratch = Scratch::new("drill-text");
    let set = distribution(&scratch);
    let run = |extra: &[&str], capsules: &[PathBuf]| {
        Command::new(cli())
            .args(extra)
            .args(["verify", "--capsule"])
            .args(capsules)
            .arg("--intent")
            .arg(&set.pin)
            .output()
            .expect("run")
    };
    let plain = run(&[], &set.capsules[..2]);
    assert!(plain.status.success());
    let text = String::from_utf8(plain.stdout).expect("text");
    assert!(text.contains("Recoverable from 2 of 2 transparent capsules; nothing was written"));
    let quiet = run(&["--quiet"], &set.capsules[..2]);
    assert!(quiet.status.success() && quiet.stdout.is_empty());
    let short = run(&[], &set.capsules[..1]);
    assert_eq!(short.status.code(), Some(1));
    let text = String::from_utf8(short.stdout).expect("text");
    assert!(
        text.contains("Not recoverable (locked-or-incomplete)"),
        "{text}"
    );
    assert!(String::from_utf8_lossy(&short.stderr).is_empty());
}

#[test]
fn sealed_capsules_verify_with_the_protected_key_and_a_single_one_is_a_confirmation() {
    let scratch = Scratch::new("drill-sealed");
    let set = sealed(&scratch);
    let before = tree(&scratch.0);
    let run = |capsules: &[&PathBuf], secret: &[u8]| {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", r#"exec "$@" 3<&0 </dev/null"#, "sh", cli()]);
        command.current_dir(&scratch.0);
        command.args(["--json", "verify", "--capsule"]);
        command.args(capsules);
        command
            .arg("--intent")
            .arg(&set.pin)
            .arg("--key-backup")
            .arg(&set.backup)
            .arg("--key-ref")
            .arg(&set.key_ref);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn");
        let mut stdin = child.stdin.take().expect("stdin");
        let _ = stdin.write_all(secret);
        drop(stdin);
        child.wait_with_output().expect("wait")
    };
    let result = run(&[&set.capsules[0], &set.capsules[2]], &secret_line());
    let value = drill_report(&result, true);
    assert_eq!(statuses(&result), ["opened", "opened"]);
    let printed = String::from_utf8_lossy(&result.stdout).into_owned();
    assert!(!printed.contains(SECRET) && value.get("outputBytes").is_none());
    // A custodian confirms a single capsule: it opens, and one is below the threshold.
    let result = run(&[&set.capsules[1]], &secret_line());
    let value = drill_report(&result, false);
    assert_eq!(value["error"], "locked-or-incomplete");
    assert_eq!(statuses(&result), ["opened"]);
    // A wrong secret opens nothing: one coarse class, no output of any kind.
    let wrong = format!("{}\n", "f".repeat(64));
    let result = run(&[&set.capsules[0], &set.capsules[1]], wrong.as_bytes());
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stdout).contains(SECRET));
    assert_eq!(tree(&scratch.0), before, "nothing was created anywhere");
}

#[test]
fn the_secret_is_exact_and_checked_before_any_key_work() {
    let scratch = Scratch::new("secret");
    let set = sealed(&scratch);
    let output = scratch.private_dir("out").join("restored");
    let two = [&set.capsules[0], &set.capsules[1]];
    let mut crlf = SECRET.as_bytes().to_vec();
    crlf.extend_from_slice(b"\r\n");
    let mut trailing = secret_line();
    trailing.push(b'x');
    for (label, bytes) in [
        ("63 characters", format!("{}\n", &SECRET[..63]).into_bytes()),
        ("65 characters", format!("{SECRET}0\n").into_bytes()),
        (
            "upper case",
            format!("{}\n", SECRET.to_uppercase().replace("0123", "0A23")).into_bytes(),
        ),
        (
            "not hexadecimal",
            format!("{}g\n", &SECRET[..63]).into_bytes(),
        ),
        ("a passphrase", b"correct horse battery staple\n".to_vec()),
        ("no line feed", SECRET.as_bytes().to_vec()),
        ("CRLF", crlf),
        ("trailing bytes", trailing),
        ("empty", Vec::new()),
    ] {
        let result = restore_protected(
            &set,
            &two,
            &set.backup,
            &set.key_ref,
            &output,
            Some(&bytes),
            &[],
        );
        refused(&result, "secret:");
        assert!(!output.exists(), "{label}");
    }
    // fd 3 not open at all.
    refused(
        &restore_protected(&set, &two, &set.backup, &set.key_ref, &output, None, &[]),
        "secret:",
    );
    // Transparent capsules never reach the secret.
    let transparent = distribution(&scratch);
    let result = restore_protected(
        &set,
        &[&transparent.capsules[0], &transparent.capsules[1]],
        &set.backup,
        &set.key_ref,
        &output,
        None,
        &[],
    );
    refused(&result, "take no key input");
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn a_wrong_secret_wrong_key_or_damaged_backup_is_one_coarse_refusal() {
    let scratch = Scratch::new("coarse");
    let set = sealed(&scratch);
    let output = scratch.private_dir("out").join("restored");
    let two = [&set.capsules[0], &set.capsules[1]];
    let write = |name: &str, bytes: Vec<u8>| {
        let path = scratch.path(name);
        fs::write(&path, bytes).expect("backup");
        path
    };
    let run = |backup: &Path, secret: &[u8]| {
        restore_protected(&set, &two, backup, &set.key_ref, &output, Some(secret), &[])
    };
    // A well-formed wrong secret is indistinguishable from damage.
    refused(
        &run(&set.backup, &format!("{}\n", "f".repeat(64)).into_bytes()),
        "locked-or-incomplete",
    );
    // The key of another backup, a damaged key, another parameter set and a flipped byte of every region.
    let others = [
        write("provisioned.p8", backup_vector("provisioned")),
        write("ml-kem-512.p8", backup_vector("ml-kem-512")),
        write("ml-kem-768.p8", backup_vector("ml-kem-768")),
    ];
    for path in &others {
        let text = {
            let result = run(path, &secret_line());
            assert!(!result.status.success());
            report(&result)["error"].as_str().expect("error").to_owned()
        };
        assert!(text.contains("locked-or-incomplete"), "{text}");
    }
    let vector = backup_vector("fixture");
    for index in [102, 130, 150, 180, 196, 197] {
        let mut damaged = vector.clone();
        damaged[index] ^= 1;
        let path = write("damaged.p8", damaged);
        let result = run(&path, &secret_line());
        assert!(!result.status.success(), "byte {index} must not restore");
    }
    assert!(!output.exists());
    // The container profile is closed and is named as an input fault, before any decryption.
    let mut old = vec![0x30, 0x81, 0xc4];
    old.resize(199, 0);
    for (label, bytes) in [
        ("truncated", vector[..197].to_vec()),
        ("extended", [vector.clone(), vec![0]].concat()),
        ("old 199-byte profile", old),
        ("zeros", vec![0; 198]),
        ("empty", Vec::new()),
    ] {
        let path = write("profile.p8", bytes);
        refused(
            &run(&path, &secret_line()),
            "closed 198-byte container profile",
        );
        assert!(!output.exists(), "{label}");
    }
    let mut mutated = vector.clone();
    mutated[60] ^= 1;
    refused(
        &run(&write("mutated.p8", mutated), &secret_line()),
        "closed 198-byte container profile",
    );
    assert!(scratch.leftovers().is_empty());
}

#[test]
fn key_inputs_are_explicit_regular_files_used_together_and_never_ambient() {
    let scratch = Scratch::new("key-files");
    let set = sealed(&scratch);
    let output = scratch.private_dir("out").join("restored");
    let two = [&set.capsules[0], &set.capsules[1]];
    let backup_alias = scratch.path("alias.p8");
    symlink(&set.backup, &backup_alias).expect("link");
    refused(
        &restore_protected(
            &set,
            &two,
            &backup_alias,
            &set.key_ref,
            &output,
            Some(&secret_line()),
            &[],
        ),
        "symbolic-link",
    );
    refused(
        &restore_protected(
            &set,
            &two,
            &scratch.path("absent.p8"),
            &set.key_ref,
            &output,
            Some(&secret_line()),
            &[],
        ),
        "key backup",
    );
    let oversize = scratch.path("oversize.p8");
    fs::write(&oversize, vec![0; 4_097]).expect("oversize");
    refused(
        &restore_protected(
            &set,
            &two,
            &oversize,
            &set.key_ref,
            &output,
            Some(&secret_line()),
            &[],
        ),
        "key backup",
    );
    let malformed = scratch.path("malformed-ref.json");
    fs::write(&malformed, br#"{"objectType":"custody-cohort"}"#).expect("reference");
    refused(
        &restore_protected(
            &set,
            &two,
            &set.backup,
            &malformed,
            &output,
            Some(&secret_line()),
            &[],
        ),
        "key reference",
    );
    // One flag alone is a usage fault.
    for extra in [vec!["--key-backup"], vec!["--key-ref"]] {
        let mut command = Command::new(cli());
        command.args(["--json", "restore", "--capsule"]).args(two);
        command
            .arg("--intent")
            .arg(&set.pin)
            .arg("--output")
            .arg(&output);
        command.arg(extra[0]).arg(if extra[0] == "--key-ref" {
            &set.key_ref
        } else {
            &set.backup
        });
        refused(&command.output().expect("run"), "used together");
    }
    // Ambient OpenSSL configuration could change providers: refused, whatever it names.
    for name in ["OPENSSL_CONF", "OPENSSL_CONF_INCLUDE"] {
        let result = restore_protected(
            &set,
            &two,
            &set.backup,
            &set.key_ref,
            &output,
            Some(&secret_line()),
            &[(name, "/dev/null")],
        );
        refused(&result, "refusing ambient configuration");
    }
    assert!(!output.exists());
    assert!(scratch.leftovers().is_empty());
}

/// The advertised 8 MiB maximum through the production key input, over the
/// corpus the JavaScript gate wrapper generates (`QV_MAX_RECOVERY_CORPUS`),
/// whose key is the recipient fixture's.
#[test]
#[ignore = "requires QV_MAX_RECOVERY_CORPUS with the genuine JS-generated maximum corpus"]
fn the_advertised_maximum_restores_with_the_protected_key_backup() {
    let root =
        PathBuf::from(std::env::var_os("QV_MAX_RECOVERY_CORPUS").expect("QV_MAX_RECOVERY_CORPUS"));
    let index: Value =
        serde_json::from_slice(&fs::read(root.join("index.json")).expect("index")).expect("JSON");
    assert_eq!(index["corpus"], "quantum-vault-v3-m2-maximum-recovery/v1");
    assert_eq!(index["qvrpByteLength"], 8_388_608);
    let scratch = Scratch::new("maximum-protected");
    let mut set = sealed(&scratch);
    set.key_ref = scratch.path("maximum-key-ref.json");
    fs::write(
        &set.key_ref,
        format!(
            r#"{{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"{}","objectType":"public-key"}}"#,
            index["candidate"]["claimedPublicKeyRef"]["digestValue"]
                .as_str()
                .expect("digest")
        ),
    )
    .expect("key reference");
    set.pin = scratch.path("maximum-pin.json");
    fs::write(
        &set.pin,
        format!(
            r#"{{"expectedCohortRef":{{"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":"{}","objectType":"custody-cohort"}}}}"#,
            index["expectedCohortRef"]["digestValue"]
                .as_str()
                .expect("cohort")
        ),
    )
    .expect("pin");
    let capsules: Vec<PathBuf> = index["capsules"]
        .as_array()
        .expect("capsules")
        .iter()
        .map(|capsule| root.join(capsule["file"].as_str().expect("file")))
        .collect();
    let paths: Vec<&PathBuf> = capsules.iter().collect();
    let output = scratch.private_dir("out").join("restored");
    let started = std::time::Instant::now();
    let result = restore_protected(
        &set,
        &paths,
        &set.backup,
        &set.key_ref,
        &output,
        Some(&secret_line()),
        &[],
    );
    assert!(result.status.success(), "{result:?}");
    let restored = fs::read(&output).expect("output");
    assert_eq!(
        restored.len() as u64,
        index["expectedEntryLength"].as_u64().expect("length")
    );
    assert_eq!(
        qvault_core::hash::sha3_512_hex(&restored),
        index["expectedEntrySha3_512"].as_str().expect("digest")
    );
    assert!(scratch.leftovers().is_empty());
    println!(
        "\nQV_RUST_CLI_RESTORE_RECEIPT {}",
        serde_json::json!({
            "capsuleCount": capsules.len(),
            "elapsedMilliseconds": started.elapsed().as_millis(),
            "keyInput": "protected-key-backup",
            "outputBytes": restored.len(),
            "qvrpByteLength": index["qvrpByteLength"],
            "status": "passed-exploratory-disabled",
        })
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn orphan_cleanup_checks_layout_and_excludes_live_restores() {
    let scratch = Scratch::new("orphan");
    let name = ".qv-v3-restore-v1-0123456789abcdef0123456789abcdef";
    let stage = scratch.private_dir(name);
    let spools = stage.join("spools");
    DirBuilder::new().mode(0o700).create(&spools).unwrap();
    let output = stage.join("output.stage");
    let spool = spools.join("reconstructed-qvpl-before-payload-authentication-0.spool");
    for f in [&output, &spool] {
        fs::write(f, b"fixture").unwrap();
        fs::set_permissions(f, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let committed = scratch.path("published");
    fs::hard_link(&output, &committed).unwrap();
    let clean = |path: &Path| {
        Command::new(cli())
            .args(["--json", "clean-orphan", "--stage"])
            .arg(path)
            .output()
            .unwrap()
    };

    let writer = fs::File::open(&scratch.0).unwrap();
    writer.try_lock_shared().unwrap();
    assert_eq!(clean(&stage).status.code(), Some(9));
    assert!(spool.exists() && output.exists());
    drop(writer);

    let foreign = spools.join("foreign");
    fs::write(&foreign, b"keep").unwrap();
    assert_eq!(clean(&stage).status.code(), Some(9));
    assert!(spool.exists() && output.exists());
    fs::remove_file(&foreign).unwrap();
    let link = spools.join("validated-qvrp-before-stage12-release-0.spool");
    symlink(&committed, &link).unwrap();
    assert_eq!(clean(&stage).status.code(), Some(9));
    assert!(spool.exists() && output.exists());
    fs::remove_file(&link).unwrap();
    let alias = scratch.path(".qv-v3-restore-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    symlink(&stage, &alias).unwrap();
    assert_eq!(clean(&alias).status.code(), Some(9));
    let old = scratch.private_dir(".qv-v3-restore-0123456789abcdef0123456789abcdef");
    assert_eq!(clean(&old).status.code(), Some(9));
    assert!(old.exists());

    let done = clean(&stage);
    assert!(done.status.success(), "{done:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&done.stdout).unwrap()["cleanup"],
        "complete"
    );
    assert!(!stage.exists());
    assert_eq!(fs::read(&committed).unwrap(), b"fixture");
}

#[test]
fn public_sealed_selector_refuses_the_entire_batch_before_key_input_in_both_profiles() {
    let scratch = Scratch::new("sealed-public-selector");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/v3-custodian");
    let output = scratch.path("entry");
    let third = scratch.path("selected.qvcs");
    let original = fs::read(root.join("capsule-2.qvcs")).unwrap();
    let mut named: Value =
        serde_json::from_slice(&fs::read(root.join("pin.json")).unwrap()).unwrap();
    named["expectedArchiveStateProfileId"] = "QV-PERSONAL-MULTI-ENTRY-v1".into();
    let named_pin = scratch.path("named-pin.json");
    fs::write(&named_pin, serde_json::to_vec(&named).unwrap()).unwrap();
    for (generation, suite, diagnostic) in [
        (3u16, 2u16, "unsupported-suite: provider-unavailable"),
        (3, 0x8000, "unsupported-suite: disabled-by-policy"),
        (3, 49, "unsupported-suite: unknown"),
        (4, 1, "unsupported-generation"),
    ] {
        let mut bytes = original.clone();
        bytes[4..6].copy_from_slice(&generation.to_be_bytes());
        bytes[8..10].copy_from_slice(&suite.to_be_bytes());
        fs::write(&third, bytes).unwrap();
        for op in ["verify", "restore"] {
            let ordinary_pin = root.join("pin.json");
            let selections = if generation == 3 {
                [(false, &ordinary_pin), (true, &ordinary_pin)]
            } else {
                [(false, &named_pin), (true, &ordinary_pin)]
            };
            for (large, pin) in selections {
                let mut command = Command::new("/bin/sh");
                command.args(["-c", r#"exec "$@" 3</dev/null"#, "sh", cli(), "--json", op]);
                if large {
                    command.args(["--resource-profile", "large"]);
                }
                command
                    .arg("--capsule")
                    .arg(root.join("capsule-0.qvcs"))
                    .arg(root.join("capsule-1.qvcs"))
                    .arg(&third)
                    .arg("--intent")
                    .arg(pin)
                    .arg("--key-backup")
                    .arg(root.join("key-0.p8"))
                    .arg("--key-ref")
                    .arg(root.join("key-0.public-ref.json"));
                if op == "restore" {
                    command.arg("--output").arg(&output);
                }
                let result = command.output().unwrap();
                assert!(!result.status.success());
                let found = report(&result);
                assert_eq!(found["error"], diagnostic, "{found}");
                assert_eq!(found["inputs"][2], diagnostic.split(':').next().unwrap());
                assert!(!output.exists());
            }
        }
    }
}
