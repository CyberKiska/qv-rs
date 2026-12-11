#![cfg(unix)]
//! The Rust creator end to end: `provision-key` and `create` in every custody mode, each kit
//! restored by `v3 restore`, and the refusals of the closed configuration. Creation runs only on
//! macOS arm64; elsewhere these tests check that it refuses.
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base = fs::canonicalize(std::env::temp_dir()).expect("temporary directory");
        let path = base.join(format!(
            "qv-v31-create-{name}-{}-{nonce}",
            std::process::id()
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("scratch");
        Self(path)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("directory");
        path
    }

    fn config(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.0.join(name);
        // serde_json writes members in key order with no whitespace: canonical for these values.
        fs::write(&path, serde_json::to_vec(value).expect("config")).expect("write config");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn qualified() -> bool {
    cfg!(all(target_os = "macos", target_arch = "aarch64"))
}

/// Run the CLI with `--json`; `secrets`, when given, arrive on an anonymous pipe as fd 3.
fn qv(args: &[&str], secrets: Option<&[u8]>) -> (Value, bool) {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", r#"exec "$@" 3<&0 </dev/null"#, "sh"]);
    command.arg(env!("CARGO_BIN_EXE_qvault-cli")).arg("--json");
    command.args(args);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn");
    let mut stdin = child.stdin.take().expect("stdin");
    if let Some(secrets) = secrets {
        let _ = stdin.write_all(secrets);
    }
    drop(stdin);
    let output = child.wait_with_output().expect("wait");
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (report, output.status.success())
}

fn create(profile: &[&str], config: &Path, secrets: Option<&[u8]>) -> (Value, bool) {
    let mut args = vec!["v3", "create"];
    args.extend_from_slice(profile);
    args.extend(["--config", config.to_str().unwrap()]);
    qv(&args, secrets)
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn capsules(report: &Value) -> Vec<String> {
    report["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|output| output["kind"] == "capsule")
        .map(|output| output["outputPath"].as_str().unwrap().to_owned())
        .collect()
}

fn assert_committed(report: &Value, count: usize) {
    let outputs = report["outputs"].as_array().unwrap();
    assert_eq!(outputs.len(), count, "{report:#}");
    for output in outputs {
        assert_eq!(output["visibility"], "committed");
        assert_eq!(output["pathConfirmed"], true);
        assert_eq!(output["durability"], "full-sync-confirmed");
        assert_eq!(output["cleanup"], "complete");
        let mode = fs::metadata(output["outputPath"].as_str().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

fn restore(
    scratch: &Scratch,
    name: &str,
    capsules: &[&str],
    pin: &Path,
    keys: &[(&Path, &Path)],
) -> PathBuf {
    let output = scratch.dir(&format!("out-{name}")).join("restored");
    let mut args = vec!["v3", "restore", "--capsule"];
    args.extend_from_slice(capsules);
    args.extend(["--intent", text(pin), "--output", text(&output)]);
    for (backup, reference) in keys {
        args.extend(["--key-backup", text(backup), "--key-ref", text(reference)]);
    }
    let secrets = SECRET.repeat(keys.len());
    let (report, ok) = qv(&args, (!keys.is_empty()).then_some(&secrets[..]));
    assert!(ok, "{report:#}");
    output
}

fn source(scratch: &Scratch, name: &str, length: usize) -> (PathBuf, Vec<u8>) {
    let bytes: Vec<u8> = (0..length).map(|i| (i * 31 + name.len()) as u8).collect();
    let path = scratch.0.join(name);
    fs::write(&path, &bytes).unwrap();
    (path, bytes)
}

fn pins(scratch: &Scratch, tag: &str) -> [PathBuf; 2] {
    [
        scratch.dir(&format!("pin-a-{tag}")).join("pin.json"),
        scratch.dir(&format!("pin-b-{tag}")).join("pin.json"),
    ]
}

#[test]
fn creation_refuses_outside_the_qualified_platform() {
    if qualified() {
        return;
    }
    let scratch = Scratch::new("unqualified");
    let (path, _) = source(&scratch, "source.bin", 10);
    let [pin_a, pin_b] = pins(&scratch, "x");
    let config = scratch.config(
        "config.json",
        &json!({"acknowledgeIndependentRetention": true, "capsuleDirectory": scratch.dir("caps"),
            "pinOutputs": [pin_a, pin_b], "source": path}),
    );
    let (report, ok) = create(&["--custody", "transparent"], &config, None);
    assert!(!ok);
    assert!(report["error"]
        .as_str()
        .unwrap()
        .contains("unsupported-environment"));
}

#[test]
fn transparent_kits_restore_from_every_threshold() {
    if !qualified() {
        return;
    }
    let scratch = Scratch::new("transparent");
    let (path, bytes) = source(&scratch, "source.bin", 70_000);
    let [pin_a, pin_b] = pins(&scratch, "t");
    let config = scratch.config(
        "transparent.json",
        &json!({"acknowledgeIndependentRetention": true, "capsuleDirectory": scratch.dir("caps"),
            "pinOutputs": [pin_a, pin_b], "source": path}),
    );
    let (report, ok) = create(&["--custody", "transparent"], &config, None);
    assert!(ok, "{report:#}");
    assert_eq!(report["kitComplete"], true);
    assert_eq!(report["errorCode"], Value::Null);
    assert_eq!(report["privateMetadata"], "minimal-default");
    assert_eq!(report["deliveryCheck"]["cover"], "exhaustive");
    assert_eq!(report["deliveryCheck"]["planned"], 3);
    assert_eq!(report["readback"]["byteIdentical"], 3);
    assert_committed(&report, 5);
    let found = capsules(&report);
    assert!(found.iter().all(|capsule| capsule.ends_with(".qvct")));
    assert_eq!(fs::read(&pin_a).unwrap(), fs::read(&pin_b).unwrap());
    let restored = restore(&scratch, "t", &[&found[0], &found[2]], &pin_a, &[]);
    assert_eq!(fs::read(restored).unwrap(), bytes);

    // 3-of-5 under the threshold profile: one directory per share, every 3-subset checked.
    let directories: Vec<PathBuf> = (0..5).map(|i| scratch.dir(&format!("share-{i}"))).collect();
    let [pin_a, pin_b] = pins(&scratch, "threshold");
    let config = scratch.config(
        "threshold.json",
        &json!({"acknowledgeIndependentRetention": true, "capsuleDirectories": directories,
            "logicalName": "notes.txt", "mediaType": null,
            "pinOutputs": [pin_a, pin_b], "source": path, "threshold": 3}),
    );
    let (report, ok) = create(
        &["--profile", "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1"],
        &config,
        None,
    );
    assert!(ok, "{report:#}");
    assert_eq!(report["deliveryCheck"]["planned"], 10);
    assert_eq!(report["privateMetadata"], "operator-chosen");
    assert_eq!(
        report["archiveStateProfileId"],
        "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1"
    );
    let found = capsules(&report);
    for (index, capsule) in found.iter().enumerate() {
        assert!(capsule.starts_with(text(&directories[index])));
    }
    let restored = restore(
        &scratch,
        "threshold",
        &[&found[1], &found[3], &found[4]],
        &pin_a,
        &[],
    );
    assert_eq!(fs::read(restored).unwrap(), bytes);

    // Multi-entry, transparent: two sources, restored as a directory tree.
    let (second, second_bytes) = source(&scratch, "second.bin", 5_000);
    let [pin_a, pin_b] = pins(&scratch, "multi");
    let config = scratch.config(
        "multi.json",
        &json!({"acknowledgeIndependentRetention": true, "capsuleDirectory": scratch.dir("multi"),
            "pinOutputs": [pin_a, pin_b], "sources": [
                {"logicalName": "docs/b.bin", "mediaType": null, "source": second},
                {"logicalName": "docs/a.bin", "mediaType": "application/octet-stream", "source": path}]}),
    );
    let (report, ok) = create(
        &[
            "--profile",
            "QV-PERSONAL-MULTI-ENTRY-v1",
            "--custody",
            "transparent",
        ],
        &config,
        None,
    );
    assert!(ok, "{report:#}");
    let found = capsules(&report);
    let tree = scratch.dir("out-multi").join("tree");
    let (restored, ok) = qv(
        &[
            "v3",
            "restore",
            "--capsule",
            &found[0],
            &found[1],
            "--intent",
            text(&pin_a),
            "--output",
            text(&tree),
            "--output-directory",
        ],
        None,
    );
    assert!(ok, "{restored:#}");
    assert_eq!(fs::read(tree.join("docs/a.bin")).unwrap(), bytes);
    assert_eq!(fs::read(tree.join("docs/b.bin")).unwrap(), second_bytes);
}

#[test]
fn invalid_media_hints_are_refused_before_opening_any_source() {
    let scratch = Scratch::new("media-hint");
    let capsules = scratch.dir("capsules");
    let [a, b] = pins(&scratch, "hint");
    let absent = scratch.0.join("missing");
    for hint in [
        json!(false),
        json!(3),
        json!({}),
        json!(["text/plain"]),
        json!("bad type"),
    ] {
        let single = json!({"acknowledgeIndependentRetention": true, "capsuleDirectory": capsules,
            "logicalName": "a", "mediaType": hint, "pinOutputs": [a,b], "source": absent});
        let multi = json!({"acknowledgeIndependentRetention": true, "capsuleDirectory": capsules,
        "pinOutputs": [a,b], "sources": [
           {"logicalName":"a","mediaType":hint,"source":absent},
           {"logicalName":"b","mediaType":null,"source":absent}
        ]});
        for (config, options) in [
            (&single, vec!["--custody", "transparent"]),
            (
                &multi,
                vec![
                    "--profile",
                    "QV-PERSONAL-MULTI-ENTRY-v1",
                    "--custody",
                    "transparent",
                ],
            ),
        ] {
            let file = scratch.config("media.json", config);
            let (report, ok) = create(&options, &file, None);
            assert!(!ok);
            assert!(
                report["error"]
                    .as_str()
                    .unwrap()
                    .contains("invalid-configuration"),
                "{report:#}"
            );
            assert_eq!(fs::read_dir(&capsules).unwrap().count(), 0);
            assert!(!a.exists() && !b.exists());
        }
    }
}

#[test]
fn provisioned_keys_create_owner_and_custodian_kits() {
    if !qualified() {
        return;
    }
    let scratch = Scratch::new("sealed");
    let (path, bytes) = source(&scratch, "source.bin", 40_000);
    let keys: Vec<PathBuf> = (0..3)
        .map(|i| scratch.dir(&format!("key-{i}")).join("key.p8"))
        .collect();
    for (index, key) in keys.iter().enumerate() {
        let config = scratch.config(
            &format!("provision-{index}.json"),
            &json!({"keyBackupOutput": key}),
        );
        let (report, ok) = qv(
            &["v3", "provision-key", "--config", text(&config)],
            Some(SECRET),
        );
        assert!(ok, "{report:#}");
        assert_eq!(report["keyProvisioned"], true);
        assert_eq!(
            report["keyBackupSha3_512"],
            qvault_core::bytes::to_hex(&qvault_core::hash::sha3_512(&fs::read(key).unwrap()))
        );
        assert_eq!(report["fingerprint"].as_str().unwrap().len(), 39);
        assert_committed(&report, 3);
        assert_eq!(fs::metadata(key).unwrap().len(), 198);
    }

    // Owner key, 2-of-4, every carrier raised to class 2.
    let owner_output = scratch.dir("owner-key").join("owner.p8");
    let [pin_a, pin_b] = pins(&scratch, "owner");
    let owner = json!({"acknowledgeIndependentRetention": true, "capsuleCount": 4,
        "capsuleDirectory": scratch.dir("owner-caps"), "keyBackup": keys[0],
        "keyBackupOutput": owner_output, "keyRef": with(&keys[0], ".public-ref.json"),
        "paddingFloorClassId": 2, "pinOutputs": [pin_a, pin_b], "source": path, "threshold": 2});
    let config = scratch.config("owner.json", &owner);
    let (report, ok) = create(&[], &config, Some(SECRET));
    assert!(ok, "{report:#}");
    assert_eq!(report["kitComplete"], true);
    assert_eq!(report["custodyMode"], "owner-key");
    assert_eq!(report["deliveryCheck"]["planned"], 6);
    assert_committed(&report, 8);
    let found = capsules(&report);
    let sizes: Vec<u64> = found
        .iter()
        .map(|c| fs::metadata(c).unwrap().len())
        .collect();
    assert!(sizes.iter().all(|size| *size == sizes[0]), "{sizes:?}");
    let restored = restore(
        &scratch,
        "owner",
        &[&found[3], &found[0]],
        &pin_a,
        &[(&owner_output, &with(&owner_output, ".public-ref.json"))],
    );
    assert_eq!(fs::read(restored).unwrap(), bytes);

    // Another secret opens nothing and writes nothing.
    let mut other = owner.clone();
    let [pin_a2, pin_b2] = pins(&scratch, "wrong");
    other["keyBackupOutput"] = json!(scratch.dir("owner-key-2").join("owner.p8"));
    other["capsuleDirectory"] = json!(scratch.dir("wrong-caps"));
    other["pinOutputs"] = json!([pin_a2, pin_b2]);
    let config = scratch.config("wrong.json", &other);
    let wrong = [b"f".repeat(64), b"\n".to_vec()].concat();
    let (report, ok) = create(&[], &config, Some(&wrong));
    assert!(!ok);
    assert_eq!(report["kitComplete"], false);
    assert_eq!(report["errorCode"], "kit-incomplete");
    assert_eq!(report["outputs"], json!([]));

    // Distinct custodians: one key and one directory per capsule; the creator holds no key.
    let directories: Vec<PathBuf> = (0..3)
        .map(|i| scratch.dir(&format!("custodian-{i}")))
        .collect();
    let public: Vec<PathBuf> = keys
        .iter()
        .map(|key| with(key, ".public-key.der"))
        .collect();
    let [pin_a, pin_b] = pins(&scratch, "custodian");
    let config = scratch.config(
        "custodian.json",
        &json!({"acknowledgeIndependentRetention": true, "capsuleDirectories": directories,
            "pinOutputs": [pin_a, pin_b], "publicKeys": public, "source": path}),
    );
    let (report, ok) = create(&["--custody", "distinct-custodian"], &config, None);
    assert!(ok, "{report:#}");
    assert_eq!(report["kitDelivered"], true);
    assert_eq!(report["kitComplete"], false);
    assert_eq!(report["custodianConfirmation"], "pending");
    assert_eq!(report["reconstructionCheck"]["planned"], 3);
    assert_eq!(report["readback"]["framing"], 3);
    let found = capsules(&report);
    let restored = restore(
        &scratch,
        "custodian",
        &[&found[1], &found[2]],
        &pin_a,
        &[
            (&keys[1], &with(&keys[1], ".public-ref.json")),
            (&keys[2], &with(&keys[2], ".public-ref.json")),
        ],
    );
    assert_eq!(fs::read(restored).unwrap(), bytes);

    let (big, big_bytes) = source(&scratch, "large-source.bin", 2_000_001);
    let large_dirs: Vec<_> = (0..3)
        .map(|i| scratch.dir(&format!("large-custodian-{i}")))
        .collect();
    let large_pins = pins(&scratch, "large-custodian");
    let config=scratch.config("large-custodian.json",&json!({"acknowledgeIndependentRetention":true,"capsuleDirectories":large_dirs,"pinOutputs":large_pins,"publicKeys":public,"source":big}));
    let (large, ok) = create(
        &[
            "--custody",
            "distinct-custodian",
            "--resource-profile",
            "large",
        ],
        &config,
        None,
    );
    assert!(ok, "{large:#}");
    assert_eq!(large["kitDelivered"], true);
    assert_eq!(large["kitComplete"], false);
    assert_eq!(large["custodianConfirmation"], "pending");
    assert_eq!(large["reconstructionCheck"]["fullSet"], true);
    assert_eq!(large["reconstructionCheck"]["planned"], 3);
    assert_eq!(large["readback"]["byteIdentical"], 3);
    assert_committed(&large, 5);
    let selected = capsules(&large);
    let output = scratch.0.join("after-custodians");
    let one = with(&keys[0], ".public-ref.json");
    let two = with(&keys[2], ".public-ref.json");
    let command = [
        "v3",
        "restore",
        "--resource-profile",
        "large",
        "--intent",
        text(&large_pins[1]),
        "--output",
        text(&output),
        "--key-backup",
        text(&keys[0]),
        "--key-ref",
        text(&one),
        "--key-backup",
        text(&keys[2]),
        "--key-ref",
        text(&two),
        "--capsule",
        &selected[0],
        &selected[2],
    ];
    assert!(!qv(&command, Some(SECRET)).1);
    assert!(!output.exists());
    let (restored, ok) = qv(&command, Some(&SECRET.repeat(2)));
    assert!(ok, "{restored}");
    assert_eq!(fs::read(output).unwrap(), big_bytes);

    // A repeated custodian key is refused before anything is created.
    let config = scratch.config(
        "repeated.json",
        &json!({"acknowledgeIndependentRetention": true,
            "capsuleDirectories": [scratch.dir("r0"), scratch.dir("r1"), scratch.dir("r2")],
            "pinOutputs": pins(&scratch, "repeated"), "publicKeys": [public[0], public[1], public[0]],
            "source": path}),
    );
    let (report, ok) = create(&["--custody", "distinct-custodian"], &config, None);
    assert!(!ok);
    assert!(
        report["error"].as_str().unwrap().contains("repeated"),
        "{report:#}"
    );
}

#[test]
fn the_configuration_and_retention_directories_are_closed() {
    if !qualified() {
        return;
    }
    let scratch = Scratch::new("closed");
    let (path, _) = source(&scratch, "source.bin", 100);
    let caps = scratch.dir("caps");
    let [pin_a, pin_b] = pins(&scratch, "c");
    let base = json!({"acknowledgeIndependentRetention": true, "capsuleDirectory": caps,
        "pinOutputs": [pin_a, pin_b], "source": path});
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut extra = base.clone();
    extra["outputMode"] = json!("directory");
    cases.push(("an unknown member", extra));
    let mut unacknowledged = base.clone();
    unacknowledged["acknowledgeIndependentRetention"] = json!(false);
    cases.push(("an unacknowledged retention", unacknowledged));
    let mut relative = base.clone();
    relative["source"] = json!("source.bin");
    cases.push(("a relative path", relative));
    let mut dotted = base.clone();
    dotted["source"] = json!(format!("{}/../source.bin", caps.display()));
    cases.push(("a dot segment", dotted));
    let mut lone = base.clone();
    lone["logicalName"] = json!("x.txt");
    cases.push(("a name without a media type", lone));
    let mut shared = base.clone();
    shared["pinOutputs"] = json!([pin_a, caps.join("pin.json")]);
    cases.push(("a pin beside the capsules", shared));
    for (case, value) in cases {
        let config = scratch.config("case.json", &value);
        let (report, ok) = create(&["--custody", "transparent"], &config, None);
        assert!(!ok, "{case}");
        assert!(report["error"].is_string(), "{case}: {report:#}");
        assert_eq!(fs::read_dir(&caps).unwrap().count(), 0, "{case}");
    }
    // Not canonical JSON.
    let config = scratch.0.join("spaced.json");
    fs::write(
        &config,
        format!(" {}", serde_json::to_string(&base).unwrap()),
    )
    .unwrap();
    assert!(!create(&["--custody", "transparent"], &config, None).1);
    // A threshold profile takes no custody mode.
    let config = scratch.config("base.json", &base);
    assert!(
        !create(
            &[
                "--profile",
                "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1",
                "--custody",
                "transparent"
            ],
            &config,
            None
        )
        .1
    );
}

#[test]
fn clean_orphan_removes_an_abandoned_creation_stage() {
    let scratch = Scratch::new("orphan");
    let parent = scratch.dir("caps");
    let stage = parent.join(format!(".qv-v3-create-v1-{}", "0123456789abcdef".repeat(2)));
    DirBuilder::new().mode(0o700).create(&stage).unwrap();
    let staged = stage.join("output.stage");
    fs::write(&staged, b"partial").unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();
    let (report, ok) = qv(&["v3", "clean-orphan", "--stage", text(&stage)], None);
    assert!(ok, "{report:#}");
    assert!(!stage.exists());
}

fn provision(scratch: &Scratch, name: &str) -> PathBuf {
    let key = scratch.dir(name).join("key.p8");
    let config = scratch.config(&format!("{name}.json"), &json!({"keyBackupOutput": key}));
    let (report, ok) = qv(
        &["v3", "provision-key", "--config", text(&config)],
        Some(SECRET),
    );
    assert!(ok, "{report:#}");
    key
}

fn with(key: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", key.display()))
}

#[test]
fn rotation_moves_one_owner_key_capsule_to_another_key() {
    if !qualified() {
        return;
    }
    let scratch = Scratch::new("rotate");
    let (path, bytes) = source(&scratch, "source.bin", 20_000);
    let old = provision(&scratch, "old");
    let new = provision(&scratch, "new");
    let [pin_a, pin_b] = pins(&scratch, "owner");
    let config = scratch.config(
        "owner.json",
        &json!({"acknowledgeIndependentRetention": true, "capsuleDirectory": scratch.dir("caps"),
            "keyBackup": old, "keyBackupOutput": scratch.dir("owner").join("owner.p8"),
            "keyRef": with(&old, ".public-ref.json"), "pinOutputs": [pin_a, pin_b],
            "source": path}),
    );
    let (report, ok) = create(&[], &config, Some(SECRET));
    assert!(ok, "{report:#}");
    let found = capsules(&report);
    let rotated = scratch.dir("rotated").join("capsule.qvcs");
    let rotation = |capsule: &str, intent: &Path, new_key: &Path, output: &Path| {
        json!({"capsule": capsule, "intent": intent, "keyBackup": old,
            "keyRef": with(&old, ".public-ref.json"), "newPublicKey": new_key, "output": output})
    };
    let config = scratch.config(
        "rotate.json",
        &rotation(&found[0], &pin_a, &with(&new, ".public-key.der"), &rotated),
    );
    let (report, ok) = qv(&["v3", "rotate", "--config", text(&config)], Some(SECRET));
    assert!(ok, "{report:#}");
    assert_eq!(report["rotated"], true);
    assert_eq!(
        report["readback"],
        json!({"byteIdentical": true, "framing": true, "sourceUnchanged": true})
    );
    assert_eq!(report["publication"]["visibility"], "committed");
    assert_eq!(report["newKeyFingerprint"].as_str().unwrap().len(), 39);
    let original = fs::read(&found[0]).unwrap();
    let moved = fs::read(&rotated).unwrap();
    assert_eq!(original.len(), moved.len());
    assert_ne!(original, moved);
    // The moved carrier and an untouched one restore with their two keys.
    let restored = restore(
        &scratch,
        "rotated",
        &[text(&rotated), &found[2]],
        &pin_a,
        &[
            (&new, &with(&new, ".public-ref.json")),
            (&old, &with(&old, ".public-ref.json")),
        ],
    );
    assert_eq!(fs::read(restored).unwrap(), bytes);

    // An existing output is a refused publication, reported as an outcome.
    let (report, ok) = qv(&["v3", "rotate", "--config", text(&config)], Some(SECRET));
    assert!(!ok);
    assert_eq!(report["rotated"], false);
    assert_eq!(report["publication"]["visibility"], "not-committed");
    assert_eq!(fs::read(&rotated).unwrap(), moved);
    // The same key, a profile pin and a wrong secret are refused before any output.
    let refused = |name: &str, value: Value, secret: &[u8], expected: &str| {
        let config = scratch.config(name, &value);
        let (report, ok) = qv(&["v3", "rotate", "--config", text(&config)], Some(secret));
        assert!(!ok);
        let error = report["error"].as_str().unwrap_or_default();
        assert!(error.contains(expected), "{report:#}");
    };
    let fresh = |name: &str| scratch.dir(name).join("capsule.qvcs");
    refused(
        "same.json",
        rotation(
            &found[1],
            &pin_a,
            &with(&old, ".public-key.der"),
            &fresh("same"),
        ),
        SECRET,
        "rotation to the same key",
    );
    let [threshold_pin, _] = pins(&scratch, "threshold");
    let directories: Vec<PathBuf> = (0..3).map(|i| scratch.dir(&format!("t{i}"))).collect();
    let threshold = scratch.config(
        "threshold.json",
        &json!({"acknowledgeIndependentRetention": true, "capsuleDirectories": directories,
            "pinOutputs": [threshold_pin, scratch.dir("pin-t2").join("pin.json")],
            "source": path, "threshold": 2}),
    );
    let (report, ok) = create(
        &["--profile", "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1"],
        &threshold,
        None,
    );
    assert!(ok, "{report:#}");
    refused(
        "profile.json",
        rotation(
            &found[1],
            &threshold_pin,
            &with(&new, ".public-key.der"),
            &fresh("profile"),
        ),
        SECRET,
        "pinned profile",
    );
    let wrong = [b"f".repeat(64), b"\n".to_vec()].concat();
    let output = fresh("wrong");
    refused(
        "wrong.json",
        rotation(&found[1], &pin_a, &with(&new, ".public-key.der"), &output),
        &wrong,
        "",
    );
    assert!(!output.exists());
}

/// An ML-DSA-87 PKCS#8 key from its 32-byte seed, and its SubjectPublicKeyInfo.
fn owner_key(seed: u8) -> (Vec<u8>, Vec<u8>) {
    let der = [
        &[
            0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x03, 0x13, 0x04, 0x22, 0x80, 0x20,
        ][..],
        &[seed; 32],
    ]
    .concat();
    let spki = qvault_openssl_provider::MlDsa87SigningKey::from_pkcs8_der(&der)
        .expect("ML-DSA-87 key")
        .public_key_spki();
    (der, spki)
}

#[test]
fn reshare_changes_the_geometry_under_a_signed_continuity_receipt() {
    if !qualified() {
        return;
    }
    let scratch = Scratch::new("reshare");
    let (path, bytes) = source(&scratch, "source.bin", 50_000);
    let [pin_a, pin_b] = pins(&scratch, "before");
    let directories: Vec<PathBuf> = (0..3).map(|i| scratch.dir(&format!("old-{i}"))).collect();
    let config = scratch.config(
        "threshold.json",
        &json!({"acknowledgeIndependentRetention": true, "capsuleDirectories": directories,
            "pinOutputs": [pin_a, pin_b], "source": path, "threshold": 2}),
    );
    let (report, ok) = create(
        &["--profile", "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1"],
        &config,
        None,
    );
    assert!(ok, "{report:#}");
    let before = capsules(&report);
    let (der, spki) = owner_key(7);
    let owner = scratch.0.join("owner.spki");
    fs::write(&owner, &spki).unwrap();
    let (_, other_spki) = owner_key(8);
    let other = scratch.0.join("other.spki");
    fs::write(&other, &other_spki).unwrap();

    let new_directories: Vec<PathBuf> = (0..5).map(|i| scratch.dir(&format!("new-{i}"))).collect();
    let [after_a, after_b] = pins(&scratch, "after");
    let receipt = scratch.dir("receipt").join("receipt.json");
    let reshare = json!({"acknowledgeIndependentRetention": true,
        "capsuleDirectories": new_directories, "capsules": [before[0], before[2]],
        "intent": pin_a, "ownerPublicKey": owner, "pinOutputs": [after_a, after_b],
        "receiptOutput": receipt, "threshold": 3});
    let config = scratch.config("reshare.json", &reshare);
    let (report, ok) = qv(&["v3", "reshare", "--config", text(&config)], Some(&der));
    assert!(ok, "{report:#}");
    assert_eq!(report["reshared"], true);
    assert_eq!(report["subsetsChecked"], 10);
    assert_committed(&report, 8);
    let after = capsules(&report);
    let restored = restore(
        &scratch,
        "after",
        &[&after[0], &after[2], &after[4]],
        &after_a,
        &[],
    );
    assert_eq!(fs::read(restored).unwrap(), bytes);

    let check = |name: &str, intent: &Path, successor: &Path, owner: &Path| {
        let config = scratch.config(
            name,
            &json!({"intent": intent, "ownerPublicKey": owner, "receipt": receipt,
                "successorIntent": successor}),
        );
        qv(&["v3", "check-reshare", "--config", text(&config)], None)
    };
    let (report, ok) = check("check.json", &pin_a, &after_a, &owner);
    assert!(ok, "{report:#}");
    assert_eq!(report["continuityVerified"], true);
    assert!(!check("swapped.json", &after_a, &pin_a, &owner).1);
    assert!(!check("foreign.json", &pin_a, &pin_a, &owner).1);
    assert!(!check("other.json", &pin_a, &after_a, &other).1);

    // A key that is not the owner's is refused before any output; the same geometry writes
    // nothing and reports the reshare incomplete.
    let mut refused = reshare.clone();
    refused["capsuleDirectories"] = json!((0..5)
        .map(|i| scratch.dir(&format!("x-{i}")))
        .collect::<Vec<_>>());
    refused["pinOutputs"] = json!(pins(&scratch, "x"));
    refused["receiptOutput"] = json!(scratch.dir("receipt-x").join("receipt.json"));
    let config = scratch.config("not-owner.json", &refused);
    let (other_der, _) = owner_key(8);
    let (report, ok) = qv(
        &["v3", "reshare", "--config", text(&config)],
        Some(&other_der),
    );
    assert!(!ok);
    assert_eq!(report["error"], "reshare-incomplete");
    assert_eq!(report["reshared"], false);
    assert_eq!(report["outputs"], json!([]));
    for dir in refused["capsuleDirectories"].as_array().unwrap() {
        assert_eq!(fs::read_dir(dir.as_str().unwrap()).unwrap().count(), 0);
    }
    assert!(!Path::new(refused["receiptOutput"].as_str().unwrap()).exists());
    assert!(refused["pinOutputs"]
        .as_array()
        .unwrap()
        .iter()
        .all(|p| !Path::new(p.as_str().unwrap()).exists()));
    let (report, ok) = qv(
        &["v3", "reshare", "--config", text(&config)],
        Some(b"invalid"),
    );
    assert!(!ok);
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("secret-input-invalid"),
        "{report:#}"
    );
    refused["capsuleDirectories"] = json!(refused["capsuleDirectories"].as_array().unwrap()[..3]);
    refused["threshold"] = json!(2);
    let config = scratch.config("same-geometry.json", &refused);
    let (report, ok) = qv(&["v3", "reshare", "--config", text(&config)], Some(&der));
    assert!(!ok);
    assert_eq!(report["reshared"], false);
    assert_eq!(report["error"], "reshare-incomplete");
    assert_eq!(report["outputs"], json!([]));
}

#[test]
fn large_transparent_creator_restores_above_the_ordinary_cap_and_refuses_oversized_inputs() {
    let scratch = Scratch::new("streamed");
    let (source, expected) = source(&scratch, "source.bin", 2_000_001);
    let targets = pins(&scratch, "large");
    let caps = scratch.dir("caps");
    let request = json!({"acknowledgeIndependentRetention":true,"capsuleDirectory":caps,
        "pinOutputs":targets,"source":source});
    let config = scratch.config("config.json", &request);
    let large = ["--custody", "transparent", "--resource-profile", "large"];
    let (report, ok) = create(&large, &config, None);
    if !qualified() {
        assert!(
            !ok && report["error"]
                .as_str()
                .unwrap_or("")
                .contains("unsupported-environment")
        );
        return;
    }
    assert!(ok, "{report}");
    assert_eq!(report["resourceProfile"], "large");
    assert_eq!(report["kitComplete"], true);
    assert_committed(&report, 5);
    let files = capsules(&report);
    let output = scratch.0.join("restored");
    let (restored, ok) = qv(
        &[
            "v3",
            "restore",
            "--resource-profile",
            "large",
            "--intent",
            text(&targets[1]),
            "--output",
            text(&output),
            "--capsule",
            &files[0],
            &files[2],
        ],
        None,
    );
    assert!(ok, "{restored}");
    assert_eq!(fs::read(output).unwrap(), expected);
    let too_large = scratch.0.join("cap-plus-one");
    fs::File::create(&too_large)
        .unwrap()
        .set_len(1_000_000_001)
        .unwrap();
    let rejected = scratch.dir("caps-refused");
    let pin_refused = pins(&scratch, "refused");
    let refusals = scratch.config(
        "refused.json",
        &json!({"acknowledgeIndependentRetention":true,"capsuleDirectory":rejected,
        "pinOutputs":pin_refused,"source":too_large}),
    );
    let (report, ok) = create(&large, &refusals, None);
    assert!(!ok, "{report}");
    assert_eq!(fs::read_dir(rejected).unwrap().count(), 0);
    assert!(pin_refused.iter().all(|pin| !pin.exists()));
}

#[test]
fn large_owner_key_admits_all_paths_before_fd3_and_recovers_with_delivered_backup() {
    if !qualified() {
        return;
    }
    let scratch = Scratch::new("large-owner");
    let key = scratch.dir("key").join("owner.p8");
    let provision = scratch.config("key.json", &json!({"keyBackupOutput":key}));
    assert!(
        qv(
            &["v3", "provision-key", "--config", text(&provision)],
            Some(SECRET)
        )
        .1
    );
    let (source, expected) = source(&scratch, "single.bin", 2_000_001);
    let backup = scratch.dir("retained").join("owner.p8");
    let caps = scratch.dir("caps");
    let targets = pins(&scratch, "owner");
    let config = scratch.config("kit.json", &json!({"acknowledgeIndependentRetention":true,"capsuleDirectory":caps,"keyBackup":key,"keyBackupOutput":backup,"keyRef":with(&key,".public-ref.json"),"pinOutputs":targets,"source":source,"mediaType":null,"logicalName":"entry"}));
    let large = ["--resource-profile", "large"];
    fs::write(&targets[1], b"existing").unwrap();
    let (rejected, ok) = create(&large, &config, None);
    assert!(
        !ok && rejected["error"]
            .as_str()
            .is_some_and(|e| e.contains("destination already exists")),
        "{rejected}"
    );
    assert_eq!(fs::read(&targets[1]).unwrap(), b"existing");
    assert!(!backup.exists() && fs::read_dir(&caps).unwrap().count() == 0);
    fs::remove_file(&targets[1]).unwrap();
    let (report, ok) = create(&large, &config, Some(SECRET));
    assert!(ok && report["kitComplete"] == true, "{report:#}");
    assert_eq!(report["resourceProfile"], "large");
    assert_eq!(report["deliveryCheck"]["planned"], 3);
    assert_eq!(
        report["keyBackupSha3_512"],
        qvault_core::bytes::to_hex(&qvault_core::hash::sha3_512(&fs::read(&backup).unwrap()))
    );
    assert_committed(&report, 7);
    let files = capsules(&report);
    let sizes: Vec<_> = files
        .iter()
        .map(|path| fs::metadata(path).unwrap().len())
        .collect();
    assert!(sizes[0] > 1_000_000 && sizes.iter().all(|n| *n == sizes[0]));
    let out = scratch.0.join("restored");
    let reference = with(&backup, ".public-ref.json");
    let (report, ok) = qv(
        &[
            "v3",
            "restore",
            "--resource-profile",
            "large",
            "--intent",
            text(&targets[1]),
            "--output",
            text(&out),
            "--key-backup",
            text(&backup),
            "--key-ref",
            text(&reference),
            "--capsule",
            &files[0],
            &files[2],
        ],
        Some(SECRET),
    );
    assert!(ok, "{report}");
    assert_eq!(fs::read(out).unwrap(), expected);
}

#[test]
fn large_threshold_covers_nondefault_geometries_and_rejects_oversized_threshold_before_source() {
    let scratch = Scratch::new("large-geometry");
    let (source, expected) = source(&scratch, "source", 81_923);
    let args = [
        "--resource-profile",
        "large",
        "--profile",
        "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1",
    ];
    let refused = scratch.config(
        "too-many.json",
        &json!({
        "threshold":7,"capsuleDirectories":["a","b","c","d","e","f","g"],
        "source":"/nonexistent","pinOutputs":["/unused/a","/unused/b"],"acknowledgeIndependentRetention":true}),
    );
    let (report, ok) = create(&args, &refused, None);
    assert!(
        !ok && report["error"]
            .as_str()
            .is_some_and(|e| e.contains("configuration")),
        "{report}"
    );
    if !qualified() {
        return;
    }
    for k in [2, 3] {
        let dirs: Vec<_> = (0..4)
            .map(|i| scratch.dir(&format!("share-{k}-{i}")))
            .collect();
        let targets = pins(&scratch, &format!("k-{k}"));
        let config = scratch.config(
            &format!("{k}.json"),
            &json!({"threshold":k,"capsuleDirectories":dirs,
            "source":source,"pinOutputs":targets,"acknowledgeIndependentRetention":true}),
        );
        let (report, ok) = create(&args, &config, None);
        assert!(ok && report["kitComplete"] == true, "{report:#}");
        assert_eq!(
            report["deliveryCheck"]["planned"],
            if k == 2 { 6 } else { 4 }
        );
        assert_eq!(report["deliveryCheck"]["fullSet"], true);
        let files = capsules(&report);
        let out = scratch.0.join(format!("restored-{k}"));
        let mut command = vec![
            "v3",
            "restore",
            "--resource-profile",
            "large",
            "--intent",
            text(&targets[1]),
            "--output",
            text(&out),
            "--capsule",
        ];
        command.extend(files.iter().skip(4 - k).map(String::as_str));
        let (restored, ok) = qv(&command, None);
        assert!(ok, "{restored}");
        assert_eq!(fs::read(out).unwrap(), expected);
    }
}

#[test]
#[ignore = "about 17 minutes in a debug build; run with --ignored"]
fn large_seven_of_eight_restores_through_partial_record_windows() {
    if !qualified() {
        return;
    }
    // Seven 1 MiB fragment records plus the fixed buffers exceed the 9 MiB recovery ceiling,
    // so the creator's subset checks and both restores below read each record in windows.
    let scratch = Scratch::new("large-windows");
    let (source, expected) = source(&scratch, "source", 10 * 1024 * 1024 + 12_345);
    let args = [
        "--resource-profile",
        "large",
        "--profile",
        "QV-PERSONAL-TRANSPARENT-THRESHOLD-v1",
    ];
    let dirs: Vec<_> = (0..8).map(|i| scratch.dir(&format!("share-{i}"))).collect();
    let targets = pins(&scratch, "windows");
    let config = scratch.config(
        "7-of-8.json",
        &json!({"threshold":7,"capsuleDirectories":dirs,
        "source":source,"pinOutputs":targets,"acknowledgeIndependentRetention":true}),
    );
    let (report, ok) = create(&args, &config, None);
    assert!(ok && report["kitComplete"] == true, "{report:#}");
    assert_eq!(report["deliveryCheck"]["fullSet"], true);
    let files = capsules(&report);
    for (name, chosen) in [("seven", &files[1..]), ("eight", &files[..])] {
        let out = scratch.0.join(format!("restored-{name}"));
        let mut command = vec![
            "v3",
            "restore",
            "--resource-profile",
            "large",
            "--intent",
            text(&targets[1]),
            "--output",
            text(&out),
            "--capsule",
        ];
        command.extend(chosen.iter().map(String::as_str));
        let (restored, ok) = qv(&command, None);
        assert!(ok, "{restored}");
        assert_eq!(fs::read(out).unwrap(), expected);
    }
}
