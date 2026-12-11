//! Optional byte-for-byte parity between this crate's mirrored corpus and a checkout of
//! `quantum-vault` (`docs/schema/corpus/`).
//!
//! When the environment variable `QV_ORACLE_ROOT` is set to the absolute path of the
//! `quantum-vault` repository root, every regular file under
//! `crates/qvault-core/tests/data/corpus/` must match the complete inventory and bytes at
//! `{QV_ORACLE_ROOT}/docs/schema/corpus/`.
//!
//! This does **not** pull in a JSON Schema engine; it keeps the committed frozen bytes identical
//! to the oracle corpus. Grammar validation for JSON Schemas remains in the JS repo
//! (`npm run corpus:verify`, `npm run schema:fixtures`).
//!
//! CI example (optional):
//! ```sh
//! QV_ORACLE_ROOT=/path/to/quantum-vault cargo test --locked --offline -p qvault-core \
//!     --test corpus_oracle_parity corpus_bytes_match_oracle_when_qv_oracle_root_set \
//!     -- --exact --ignored
//! ```

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn corpus_json_files_are_valid_json() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus");
    // RecoveryIntent grammar vectors deliberately preserve malformed raw JSON.
    // v3_m2_recovery_intent validates every indexed raw vector and its hash.
    let intent_root = root.join("v3/m2/recovery-intent");
    let intent_index: serde_json::Value =
        serde_json::from_slice(&fs::read(intent_root.join("index.json")).unwrap()).unwrap();
    let raw_intents: BTreeSet<_> = intent_index["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vector| vector["kind"] == "intent")
        .map(|vector| intent_root.join(vector["file"].as_str().unwrap()))
        .collect();
    walk_corpus_json(&root, &mut |path| {
        if raw_intents.contains(path) {
            return;
        }
        let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        serde_json::from_slice::<serde_json::Value>(&bytes)
            .unwrap_or_else(|e| panic!("{}: invalid JSON: {e}", path.display()));
    });
}

fn walk_corpus_json(dir: &Path, f: &mut impl FnMut(&Path)) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            walk_corpus_json(&path, f);
        } else if path.extension().and_then(|s| s.to_str()) == Some("json") {
            f(&path);
        }
    }
}

fn regular_file_inventory(root: &Path) -> BTreeSet<PathBuf> {
    fn walk(root: &Path, dir: &Path, files: &mut BTreeSet<PathBuf>) {
        for entry in fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read corpus directory {}: {error}", dir.display()))
        {
            let entry = entry.unwrap_or_else(|error| panic!("read corpus entry: {error}"));
            let path = entry.path();
            let file_type = entry.file_type().unwrap_or_else(|error| {
                panic!("read corpus file type {}: {error}", path.display())
            });
            if file_type.is_dir() {
                walk(root, &path, files);
            } else if file_type.is_file() {
                files.insert(
                    path.strip_prefix(root)
                        .unwrap_or_else(|error| panic!("strip corpus prefix: {error}"))
                        .to_path_buf(),
                );
            } else {
                panic!("corpus contains a non-regular entry: {}", path.display());
            }
        }
    }

    let mut files = BTreeSet::new();
    walk(root, root, &mut files);
    files
}

#[test]
#[ignore = "requires QV_ORACLE_ROOT and an explicit --ignored parity run"]
fn corpus_bytes_match_oracle_when_qv_oracle_root_set() {
    let oracle_root = std::env::var("QV_ORACLE_ROOT").expect(
        "QV_ORACLE_ROOT is required; this test must never report parity without an oracle checkout",
    );
    let oracle_root = PathBuf::from(oracle_root);
    let oracle_corpus = oracle_root.join("docs/schema/corpus");
    assert!(
        oracle_corpus.is_dir(),
        "QV_ORACLE_ROOT must point at quantum-vault repo root (missing {}); got QV_ORACLE_ROOT={}",
        oracle_corpus.display(),
        oracle_root.display()
    );

    let mirror_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus");
    let mirror_files = regular_file_inventory(&mirror_root);
    let oracle_files = regular_file_inventory(&oracle_corpus);
    assert_eq!(
        mirror_files,
        oracle_files,
        "corpus inventories differ between mirror {} and oracle {}",
        mirror_root.display(),
        oracle_corpus.display(),
    );
    for relative_path in mirror_files {
        let mirror_path = mirror_root.join(&relative_path);
        let oracle_path = oracle_corpus.join(&relative_path);
        let mirror_bytes = fs::read(&mirror_path)
            .unwrap_or_else(|error| panic!("read mirror {}: {error}", mirror_path.display()));
        let oracle_bytes = fs::read(&oracle_path)
            .unwrap_or_else(|error| panic!("read oracle {}: {error}", oracle_path.display()));
        assert_eq!(
            mirror_bytes,
            oracle_bytes,
            "corpus drift: mirror {} differs from oracle {}",
            mirror_path.display(),
            oracle_path.display()
        );
    }
}
