use qvault_core::hash::sha3_512_hex;
use qvault_core::v3::merkle::{
    build_tree, hash_leaf, hash_node, root_from_leaf_hashes, verify_proof, wrap_root,
    CapsuleCounter, MerkleError, MerkleErrorCode, MerkleResult, HASH_ALGORITHM_ID, STATUS,
    TREE_PROFILE_ID,
};
use serde::Deserialize;
use serde_json::{json, Value};

const CORPUS_BYTES: &[u8] = include_bytes!("data/corpus/v3/vectors/merkle/cohort-merkle.json");
const CORPUS_SHA3_512: &str = "900e38ee30d035e411f42b90ef88eeac69ca4a9e729727651cc071620b768378371dc153a45ccfe9d7c10d12fc811b57f22e811f6896012d904747f854baa66f";

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LeafRecipe {
    distribution_nonce_hex: String,
    fragment_digest_byte_base: u8,
    fragment_length_base: u64,
    fragment_length_stride: u64,
    holder_kind: String,
    share_digest_byte_base: u8,
    share_length: u64,
    state_digest_byte: u8,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProofVector {
    capsule_index: usize,
    proof_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TreeVector {
    leaf_count: usize,
    proofs: Vec<ProofVector>,
    recursive_root_hex: String,
    root_hex: String,
}

#[derive(Debug, Deserialize)]
struct NegativeVector {
    expected: String,
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KnownAnswerBindings {
    leaf_zero_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MerkleCorpus {
    format: String,
    known_answer_bindings: KnownAnswerBindings,
    leaf_recipe: LeafRecipe,
    negative_cases: Vec<NegativeVector>,
    status: String,
    trees: Vec<TreeVector>,
}

fn corpus() -> MerkleCorpus {
    serde_json::from_slice(CORPUS_BYTES).expect("committed Merkle corpus parses")
}

fn typed_reference(object_type: &str, digest_byte: u8) -> Value {
    json!({
        "digestAlgorithm": HASH_ALGORITHM_ID,
        "digestValue": format!("{digest_byte:02x}").repeat(64),
        "objectType": object_type,
    })
}

fn fixture_leaf(recipe: &LeafRecipe, index: usize) -> Value {
    json!({
        "capsuleIndex": index,
        "distributionNonce": recipe.distribution_nonce_hex,
        "fragmentDigest": typed_reference(
            "payload-fragment",
            recipe.fragment_digest_byte_base.wrapping_add(index as u8),
        ),
        "fragmentIndex": index,
        "fragmentLength": recipe.fragment_length_base + recipe.fragment_length_stride * index as u64,
        "holderKind": recipe.holder_kind,
        "leafProfileId": TREE_PROFILE_ID,
        "participantAuthenticationKeyRef": null,
        "participantId": null,
        "participantSetRef": null,
        "shareCoordinate": index + 1,
        "shareDigest": typed_reference(
            "recovery-share",
            recipe.share_digest_byte_base.wrapping_add(index as u8),
        ),
        "shareLength": recipe.share_length,
        "stateRef": typed_reference("archive-state", recipe.state_digest_byte),
    })
}

fn canonical(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("fixture serializes")
}

fn fixture_leaves(recipe: &LeafRecipe, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| canonical(&fixture_leaf(recipe, index)))
        .collect()
}

#[test]
fn corpus_identity_is_pinned_and_proposed_disabled() {
    let corpus = corpus();
    assert_eq!(sha3_512_hex(CORPUS_BYTES), CORPUS_SHA3_512);
    assert_eq!(corpus.format, "quantum-vault-v3-cohort-merkle-corpus/v1");
    assert_eq!(corpus.status, "proposed-disabled-public-test-data");
    assert_eq!(corpus.trees.len(), 9);
    assert_eq!(
        corpus
            .trees
            .iter()
            .map(|tree| tree.leaf_count)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5, 7, 8, 9, 255]
    );
    assert_eq!(
        corpus.known_answer_bindings.leaf_zero_hash,
        "4f38bb8d2431c985b7e33878e299ead5f33a39a573e82f5167bbf65073d7b22daddf7b254ba32adc547cfce34dedc43d334529d95b515e809d7f1e623c538392"
    );
    assert_eq!(corpus.negative_cases.len(), 15);
}

#[test]
fn rust_matches_all_committed_roots_and_294_proofs() {
    let corpus = corpus();
    let mut proof_count = 0;
    for vector in &corpus.trees {
        let leaves = fixture_leaves(&corpus.leaf_recipe, vector.leaf_count);
        let tree = build_tree(&leaves).expect("tree builds");
        assert_eq!(hex::encode(tree.recursive_root), vector.recursive_root_hex);
        assert_eq!(hex::encode(tree.descriptor.root), vector.root_hex);
        // An inventory list rebuilds the same root from the leaf hashes alone.
        assert_eq!(
            root_from_leaf_hashes(&tree.leaf_hashes).unwrap(),
            tree.descriptor
        );
        for (index, leaf) in leaves.iter().enumerate() {
            assert_eq!(
                hash_leaf(leaf, vector.leaf_count, index).unwrap(),
                tree.leaf_hashes[index]
            );
        }
        assert_eq!(
            root_from_leaf_hashes(&[]).unwrap_err().code(),
            MerkleErrorCode::InvalidRoot
        );
        assert_eq!(tree.proofs.len(), vector.proofs.len());
        assert_eq!(tree.status, STATUS);
        assert!(!tree.conforming_bytes_enabled);
        assert!(!tree.operationally_enabled);
        assert!(!tree.production_eligible);
        assert!(!tree.release_eligible);
        for expected in &vector.proofs {
            let proof = &tree.proofs[expected.capsule_index];
            assert_eq!(hex::encode(proof), expected.proof_hex);
            let result = verify_proof(&leaves[expected.capsule_index], &tree.descriptor, proof)
                .expect("proof verifies");
            assert_eq!(result.membership, "established");
            assert_eq!(result.malicious_dealer_consistency, "not-established");
            assert_eq!(result.delivery, "not-established");
            assert_eq!(result.availability, "not-established");
            proof_count += 1;
        }
    }
    assert_eq!(proof_count, 294);
}

fn run_negative_case(corpus: &MerkleCorpus, id: &str) -> MerkleResult<String> {
    let recipe = &corpus.leaf_recipe;
    let leaves = fixture_leaves(recipe, 5);
    let tree = build_tree(&leaves)?;
    match id {
        "conflicting-duplicate-index" => {
            let cohort_ref = typed_reference("custody-cohort", 0x77);
            let mut counter = CapsuleCounter::new();
            counter.add(&leaves[0], &cohort_ref, &tree.descriptor, &tree.proofs[0])?;
            let mut changed_recipe = recipe.clone();
            changed_recipe.distribution_nonce_hex = "aa".repeat(32);
            let changed_leaves = fixture_leaves(&changed_recipe, 5);
            let changed_tree = build_tree(&changed_leaves)?;
            counter.add(
                &changed_leaves[0],
                &cohort_ref,
                &changed_tree.descriptor,
                &changed_tree.proofs[0],
            )?;
        }
        "cross-distribution-substitution" => {
            let mut leaf = fixture_leaf(recipe, 0);
            leaf["distributionNonce"] = Value::String("aa".repeat(32));
            verify_proof(&canonical(&leaf), &tree.descriptor, &tree.proofs[0])?;
        }
        "cross-state-substitution" => {
            let mut leaf = fixture_leaf(recipe, 0);
            leaf["stateRef"] = typed_reference("archive-state", 0xaa);
            verify_proof(&canonical(&leaf), &tree.descriptor, &tree.proofs[0])?;
        }
        "duplicate-last-alternate-shape" => {
            let three_leaves = fixture_leaves(recipe, 3);
            let three = build_tree(&three_leaves)?;
            let left = hash_node(&three.leaf_hashes[0], &three.leaf_hashes[1]);
            let right = hash_node(&three.leaf_hashes[2], &three.leaf_hashes[2]);
            let alternate = wrap_root(3, &hash_node(&left, &right))?;
            verify_proof(&three_leaves[0], &alternate, &three.proofs[0])?;
        }
        "half-null-participant-tuple" => {
            let mut leaf = fixture_leaf(recipe, 0);
            leaf["holderKind"] = Value::String("participant".to_owned());
            leaf["participantId"] = Value::String("44".repeat(32));
            build_tree(&[canonical(&leaf)])?;
        }
        "identical-proof-reuse" => {
            let cohort_ref = typed_reference("custody-cohort", 0x77);
            let mut counter = CapsuleCounter::new();
            counter.add(&leaves[0], &cohort_ref, &tree.descriptor, &tree.proofs[0])?;
            let duplicate =
                counter.add(&leaves[0], &cohort_ref, &tree.descriptor, &tree.proofs[0])?;
            return Ok(
                if !duplicate.counted && duplicate.duplicate && counter.count() == 1 {
                    "count-once".to_owned()
                } else {
                    "unexpected-count".to_owned()
                },
            );
        }
        "noncanonical-leaf-json" => {
            let pretty =
                serde_json::to_vec_pretty(&fixture_leaf(recipe, 0)).expect("fixture serializes");
            build_tree(&[pretty])?;
        }
        "proof-extra-sibling" => {
            let mut proof = tree.proofs[0].clone();
            proof[0] += 1;
            proof.extend_from_slice(&[0; 64]);
            verify_proof(&leaves[0], &tree.descriptor, &proof)?;
        }
        "proof-missing-sibling" => {
            let mut proof = tree.proofs[0].clone();
            proof[0] -= 1;
            proof.truncate(proof.len() - 64);
            verify_proof(&leaves[0], &tree.descriptor, &proof)?;
        }
        "proof-sibling-reorder" => {
            let mut proof = tree.proofs[0].clone();
            let first = proof[1..65].to_vec();
            let second = proof[65..129].to_vec();
            proof[1..65].copy_from_slice(&second);
            proof[65..129].copy_from_slice(&first);
            verify_proof(&leaves[0], &tree.descriptor, &proof)?;
        }
        "reordered-leaf-index" => {
            build_tree(&[leaves[1].clone(), leaves[0].clone()])?;
        }
        "share-fragment-type-swap" => {
            let mut leaf = fixture_leaf(recipe, 0);
            let share = leaf["shareDigest"].clone();
            leaf["shareDigest"] = leaf["fragmentDigest"].clone();
            leaf["fragmentDigest"] = share;
            build_tree(&[canonical(&leaf)])?;
        }
        "tree-profile-case-alias" => {
            let mut descriptor = tree.descriptor.clone();
            descriptor.tree_profile_id.make_ascii_lowercase();
            verify_proof(&leaves[0], &descriptor, &tree.proofs[0])?;
        }
        "tree-size-256" => {
            build_tree(&fixture_leaves(recipe, 256))?;
        }
        "tree-size-zero" => {
            build_tree(&[])?;
        }
        _ => panic!("unknown Merkle corpus negative case {id}"),
    }
    Ok("unexpected-accept".to_owned())
}

#[test]
fn rust_matches_all_committed_rejection_classes_and_duplicate_result() {
    let corpus = corpus();
    for vector in &corpus.negative_cases {
        let actual = match run_negative_case(&corpus, &vector.id) {
            Ok(result) => result,
            Err(error) => error.code().as_str().to_owned(),
        };
        assert_eq!(actual, vector.expected, "case {}", vector.id);
    }
}

#[test]
fn merkle_errors_do_not_echo_attacker_controlled_input() {
    let malicious = b"{\"attacker-secret-marker\":true}";
    let error: MerkleError = build_tree(&[malicious.to_vec()]).expect_err("invalid leaf rejected");
    assert!(!error.to_string().contains("attacker-secret-marker"));
}
