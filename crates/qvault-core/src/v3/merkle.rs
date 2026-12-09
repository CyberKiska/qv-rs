use std::collections::HashMap;
use std::fmt::{Display, Formatter};

use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::hash::sha3_512;

use super::format::{
    assert_closed_object, decode_canonical_json, DecoderErrorCode, JsonDecoderLimits,
};

pub const STATUS: &str = "exploratory-disabled";
pub const TREE_PROFILE_ID: &str = "QV-STATIC-BINARY-MERKLE-SHA3-512-v1";
pub const HASH_ALGORITHM_ID: &str = "QV-DIGEST-SHA3-512-v1";
pub const MAXIMUM_LEAVES: usize = 255;
pub const MAXIMUM_SIBLINGS: usize = 8;
pub const HASH_BYTES: usize = 64;
pub const PROOF_MAXIMUM_BYTES: usize = 1 + MAXIMUM_SIBLINGS * HASH_BYTES;

const LEAF_FIELDS: &[&str] = &[
    "capsuleIndex",
    "distributionNonce",
    "fragmentDigest",
    "fragmentIndex",
    "fragmentLength",
    "holderKind",
    "leafProfileId",
    "participantAuthenticationKeyRef",
    "participantId",
    "participantSetRef",
    "shareCoordinate",
    "shareDigest",
    "shareLength",
    "stateRef",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MerkleErrorCode {
    Conflict,
    InvalidLeaf,
    InvalidProof,
    InvalidRoot,
    ResourceLimit,
    RootMismatch,
}

impl MerkleErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Conflict => "merkle-index-conflict",
            Self::InvalidLeaf => "merkle-leaf-invalid",
            Self::InvalidProof => "merkle-proof-invalid",
            Self::InvalidRoot => "merkle-root-invalid",
            Self::ResourceLimit => "merkle-resource-limit",
            Self::RootMismatch => "merkle-root-mismatch",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::Conflict => "V3 cohort Merkle index conflicts",
            Self::InvalidLeaf => "V3 cohort Merkle leaf is invalid",
            Self::InvalidProof => "V3 cohort Merkle proof is invalid",
            Self::InvalidRoot => "V3 cohort Merkle root is invalid",
            Self::ResourceLimit => "V3 cohort Merkle resource limit exceeded",
            Self::RootMismatch => "V3 cohort Merkle root does not match",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MerkleError {
    code: MerkleErrorCode,
}

impl MerkleError {
    pub const fn new(code: MerkleErrorCode) -> Self {
        Self { code }
    }

    pub const fn code(self) -> MerkleErrorCode {
        self.code
    }
}

impl Display for MerkleError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code.message())
    }
}

impl std::error::Error for MerkleError {}

pub type MerkleResult<T> = Result<T, MerkleError>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerkleRootDescriptor {
    pub tree_profile_id: String,
    pub hash_algorithm_id: String,
    pub leaf_count: usize,
    pub root: [u8; HASH_BYTES],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerkleTree {
    pub conforming_bytes_enabled: bool,
    pub descriptor: MerkleRootDescriptor,
    pub leaf_hashes: Vec<[u8; HASH_BYTES]>,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub proofs: Vec<Vec<u8>>,
    pub recursive_root: [u8; HASH_BYTES],
    pub release_eligible: bool,
    pub status: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MembershipResult {
    pub availability: &'static str,
    pub capsule_index: usize,
    pub delivery: &'static str,
    pub leaf_count: usize,
    pub malicious_dealer_consistency: &'static str,
    pub membership: &'static str,
    pub status: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CountResult {
    pub counted: bool,
    pub duplicate: bool,
    pub total: usize,
}

#[derive(Clone, Debug)]
struct ParsedLeaf {
    canonical_bytes: Vec<u8>,
    capsule_index: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AcceptedCapsule {
    canonical_leaf_entry: Vec<u8>,
    descriptor: MerkleRootDescriptor,
}

#[derive(Default)]
pub struct CapsuleCounter {
    accepted_by_index: HashMap<(String, usize), AcceptedCapsule>,
    count: usize,
}

fn fail<T>(code: MerkleErrorCode) -> MerkleResult<T> {
    Err(MerkleError::new(code))
}

fn checked_leaf_count(value: usize) -> MerkleResult<usize> {
    if value == 0 {
        return fail(MerkleErrorCode::InvalidRoot);
    }
    if value > MAXIMUM_LEAVES {
        return fail(MerkleErrorCode::ResourceLimit);
    }
    Ok(value)
}

fn is_lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn value_string<'a>(value: &'a Value, field: &str) -> MerkleResult<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| MerkleError::new(MerkleErrorCode::InvalidLeaf))
}

fn value_u64(value: &Value, field: &str) -> MerkleResult<u64> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| MerkleError::new(MerkleErrorCode::InvalidLeaf))
}

fn value_index(value: &Value, field: &str) -> MerkleResult<usize> {
    usize::try_from(value_u64(value, field)?)
        .map_err(|_| MerkleError::new(MerkleErrorCode::InvalidLeaf))
}

fn validate_typed_reference(value: &Value, expected_type: &str) -> MerkleResult<String> {
    assert_closed_object(
        value,
        &["digestAlgorithm", "digestValue", "objectType"],
        &[],
    )
    .map_err(|_| MerkleError::new(MerkleErrorCode::InvalidLeaf))?;
    let algorithm = value_string(value, "digestAlgorithm")?;
    let digest = value_string(value, "digestValue")?;
    let object_type = value_string(value, "objectType")?;
    if algorithm != HASH_ALGORITHM_ID
        || object_type != expected_type
        || !is_lower_hex(digest, HASH_BYTES)
    {
        return fail(MerkleErrorCode::InvalidLeaf);
    }
    Ok(digest.to_owned())
}

fn parse_leaf(
    canonical_leaf_entry: &[u8],
    leaf_count: usize,
    expected_capsule_index: usize,
) -> MerkleResult<ParsedLeaf> {
    let limits = JsonDecoderLimits {
        maximum_depth: 2,
        maximum_array_items: 0,
        maximum_string_utf8_bytes: 128,
        ..JsonDecoderLimits::default()
    };
    let decoded = decode_canonical_json(canonical_leaf_entry, limits).map_err(|error| {
        MerkleError::new(if error.code() == DecoderErrorCode::ResourceLimit {
            MerkleErrorCode::ResourceLimit
        } else {
            MerkleErrorCode::InvalidLeaf
        })
    })?;
    assert_closed_object(&decoded.value, LEAF_FIELDS, &[])
        .map_err(|_| MerkleError::new(MerkleErrorCode::InvalidLeaf))?;
    let leaf = &decoded.value;
    let capsule_index = value_index(leaf, "capsuleIndex")?;
    let fragment_index = value_index(leaf, "fragmentIndex")?;
    let share_coordinate = value_index(leaf, "shareCoordinate")?;
    let distribution_nonce = value_string(leaf, "distributionNonce")?;
    if value_string(leaf, "leafProfileId")? != TREE_PROFILE_ID
        || !is_lower_hex(distribution_nonce, 32)
        || capsule_index >= leaf_count
        || capsule_index != expected_capsule_index
        || fragment_index != capsule_index
        || share_coordinate != capsule_index + 1
        || share_coordinate > MAXIMUM_LEAVES
    {
        return fail(MerkleErrorCode::InvalidLeaf);
    }
    value_u64(leaf, "shareLength")?;
    value_u64(leaf, "fragmentLength")?;
    validate_typed_reference(&leaf["stateRef"], "archive-state")?;
    validate_typed_reference(&leaf["shareDigest"], "recovery-share")?;
    validate_typed_reference(&leaf["fragmentDigest"], "payload-fragment")?;

    match value_string(leaf, "holderKind")? {
        "personal" => {
            if !leaf["participantSetRef"].is_null()
                || !leaf["participantId"].is_null()
                || !leaf["participantAuthenticationKeyRef"].is_null()
            {
                return fail(MerkleErrorCode::InvalidLeaf);
            }
        }
        "participant" => {
            let participant_id = value_string(leaf, "participantId")?;
            if !is_lower_hex(participant_id, 32) {
                return fail(MerkleErrorCode::InvalidLeaf);
            }
            validate_typed_reference(&leaf["participantSetRef"], "participant-set")?;
            validate_typed_reference(&leaf["participantAuthenticationKeyRef"], "public-key")?;
        }
        _ => return fail(MerkleErrorCode::InvalidLeaf),
    }

    Ok(ParsedLeaf {
        canonical_bytes: decoded.canonical_bytes,
        capsule_index,
    })
}

fn append_lp16(output: &mut Vec<u8>, value: &[u8]) {
    let length = u16::try_from(value.len()).expect("fixed V3 frame label fits u16");
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
}

fn append_field(output: &mut Vec<u8>, field_id: u16, field_type: u8, value: &[u8]) {
    output.extend_from_slice(&field_id.to_be_bytes());
    output.push(field_type);
    output.push(0);
    output.extend_from_slice(&(value.len() as u64).to_be_bytes());
    output.extend_from_slice(value);
}

fn hash_frame(purpose: &str, fields: &[(u16, u8, &[u8])]) -> [u8; HASH_BYTES] {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"QVHF");
    frame.extend_from_slice(&1_u16.to_be_bytes());
    append_lp16(&mut frame, b"qv-v3");
    append_lp16(&mut frame, b"qv-hash-frame-v1");
    append_lp16(&mut frame, purpose.as_bytes());
    frame.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    for (field_id, field_type, value) in fields {
        append_field(&mut frame, *field_id, *field_type, value);
    }
    sha3_512(&frame)
}

fn hash_leaf_bytes(canonical_leaf_entry: &[u8]) -> [u8; HASH_BYTES] {
    hash_frame(
        "cohort-merkle-leaf/v1",
        &[(1, 0x01, &[0]), (2, 0x06, canonical_leaf_entry)],
    )
}

pub fn hash_node(left: &[u8; HASH_BYTES], right: &[u8; HASH_BYTES]) -> [u8; HASH_BYTES] {
    hash_frame(
        "cohort-merkle-node/v1",
        &[(1, 0x01, &[1]), (2, 0x01, left), (3, 0x01, right)],
    )
}

fn root_bytes(leaf_count: usize, tree_hash: &[u8; HASH_BYTES]) -> MerkleResult<[u8; 64]> {
    checked_leaf_count(leaf_count)?;
    let count = (leaf_count as u64).to_be_bytes();
    Ok(hash_frame(
        "cohort-merkle-root/v1",
        &[
            (1, 0x02, TREE_PROFILE_ID.as_bytes()),
            (2, 0x02, HASH_ALGORITHM_ID.as_bytes()),
            (3, 0x03, &count),
            (4, 0x01, tree_hash),
        ],
    ))
}

pub fn wrap_root(
    leaf_count: usize,
    tree_hash: &[u8; HASH_BYTES],
) -> MerkleResult<MerkleRootDescriptor> {
    Ok(MerkleRootDescriptor {
        tree_profile_id: TREE_PROFILE_ID.to_owned(),
        hash_algorithm_id: HASH_ALGORITHM_ID.to_owned(),
        leaf_count,
        root: root_bytes(leaf_count, tree_hash)?,
    })
}

fn largest_power_of_two_less_than(value: usize) -> usize {
    debug_assert!(value > 1);
    1 << ((usize::BITS - (value - 1).leading_zeros() - 1) as usize)
}

pub fn expected_sibling_count(capsule_index: usize, leaf_count: usize) -> MerkleResult<usize> {
    checked_leaf_count(leaf_count)?;
    if capsule_index >= leaf_count {
        return fail(MerkleErrorCode::InvalidProof);
    }
    let mut index = capsule_index;
    let mut count = leaf_count;
    let mut siblings = 0;
    while count > 1 {
        let split = largest_power_of_two_less_than(count);
        if index < split {
            count = split;
        } else {
            index -= split;
            count -= split;
        }
        siblings += 1;
    }
    if siblings > MAXIMUM_SIBLINGS {
        return fail(MerkleErrorCode::ResourceLimit);
    }
    Ok(siblings)
}

fn tree_hash_range(
    leaf_hashes: &[[u8; HASH_BYTES]],
    start: usize,
    end: usize,
    cache: &mut HashMap<(usize, usize), [u8; HASH_BYTES]>,
) -> [u8; HASH_BYTES] {
    if let Some(cached) = cache.get(&(start, end)) {
        return *cached;
    }
    let count = end - start;
    let result = if count == 1 {
        leaf_hashes[start]
    } else {
        let split = largest_power_of_two_less_than(count);
        let left = tree_hash_range(leaf_hashes, start, start + split, cache);
        let right = tree_hash_range(leaf_hashes, start + split, end, cache);
        hash_node(&left, &right)
    };
    cache.insert((start, end), result);
    result
}

/// The leaf hash of one validated leaf entry, for comparison with an inventory list.
pub fn hash_leaf(
    canonical_leaf_entry: &[u8],
    leaf_count: usize,
    capsule_index: usize,
) -> MerkleResult<[u8; HASH_BYTES]> {
    let leaf = parse_leaf(
        canonical_leaf_entry,
        checked_leaf_count(leaf_count)?,
        capsule_index,
    )?;
    Ok(hash_leaf_bytes(&leaf.canonical_bytes))
}

/// The root descriptor that a complete list of leaf hashes, in capsule-index order, commits to.
pub fn root_from_leaf_hashes(
    leaf_hashes: &[[u8; HASH_BYTES]],
) -> MerkleResult<MerkleRootDescriptor> {
    let leaf_count = checked_leaf_count(leaf_hashes.len())?;
    wrap_root(
        leaf_count,
        &tree_hash_range(leaf_hashes, 0, leaf_count, &mut HashMap::new()),
    )
}

fn proof_path(
    leaf_hashes: &[[u8; HASH_BYTES]],
    index: usize,
    start: usize,
    end: usize,
    cache: &mut HashMap<(usize, usize), [u8; HASH_BYTES]>,
) -> Vec<[u8; HASH_BYTES]> {
    if end - start == 1 {
        return Vec::new();
    }
    let split = largest_power_of_two_less_than(end - start);
    let midpoint = start + split;
    if index < midpoint {
        let mut result = proof_path(leaf_hashes, index, start, midpoint, cache);
        result.push(tree_hash_range(leaf_hashes, midpoint, end, cache));
        result
    } else {
        let mut result = proof_path(leaf_hashes, index, midpoint, end, cache);
        result.push(tree_hash_range(leaf_hashes, start, midpoint, cache));
        result
    }
}

fn encode_proof(siblings: &[[u8; HASH_BYTES]]) -> MerkleResult<Vec<u8>> {
    if siblings.len() > MAXIMUM_SIBLINGS {
        return fail(MerkleErrorCode::ResourceLimit);
    }
    let mut output = Vec::with_capacity(1 + siblings.len() * HASH_BYTES);
    output.push(siblings.len() as u8);
    for sibling in siblings {
        output.extend_from_slice(sibling);
    }
    Ok(output)
}

pub fn build_tree(canonical_leaf_entries: &[Vec<u8>]) -> MerkleResult<MerkleTree> {
    let leaf_count = checked_leaf_count(canonical_leaf_entries.len())?;
    let parsed = canonical_leaf_entries
        .iter()
        .enumerate()
        .map(|(index, entry)| parse_leaf(entry, leaf_count, index))
        .collect::<MerkleResult<Vec<_>>>()?;
    let leaf_hashes = parsed
        .iter()
        .map(|leaf| hash_leaf_bytes(&leaf.canonical_bytes))
        .collect::<Vec<_>>();
    let mut cache = HashMap::new();
    let recursive_root = tree_hash_range(&leaf_hashes, 0, leaf_count, &mut cache);
    let proofs = (0..leaf_count)
        .map(|index| encode_proof(&proof_path(&leaf_hashes, index, 0, leaf_count, &mut cache)))
        .collect::<MerkleResult<Vec<_>>>()?;
    Ok(MerkleTree {
        conforming_bytes_enabled: false,
        descriptor: wrap_root(leaf_count, &recursive_root)?,
        leaf_hashes,
        operationally_enabled: false,
        production_eligible: false,
        proofs,
        recursive_root,
        release_eligible: false,
        status: STATUS,
    })
}

fn validate_descriptor(descriptor: &MerkleRootDescriptor) -> MerkleResult<()> {
    checked_leaf_count(descriptor.leaf_count)?;
    if descriptor.tree_profile_id != TREE_PROFILE_ID
        || descriptor.hash_algorithm_id != HASH_ALGORITHM_ID
    {
        return fail(MerkleErrorCode::InvalidRoot);
    }
    Ok(())
}

fn decode_proof(proof: &[u8], expected_count: usize) -> MerkleResult<Vec<[u8; HASH_BYTES]>> {
    if proof.len() > PROOF_MAXIMUM_BYTES {
        return fail(MerkleErrorCode::ResourceLimit);
    }
    let sibling_count = proof
        .first()
        .copied()
        .ok_or_else(|| MerkleError::new(MerkleErrorCode::InvalidProof))?
        as usize;
    if sibling_count != expected_count {
        return fail(MerkleErrorCode::InvalidProof);
    }
    let expected_length = 1_usize
        .checked_add(
            sibling_count
                .checked_mul(HASH_BYTES)
                .ok_or_else(|| MerkleError::new(MerkleErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| MerkleError::new(MerkleErrorCode::ResourceLimit))?;
    if proof.len() != expected_length {
        return fail(MerkleErrorCode::InvalidProof);
    }
    // The exact-length check above leaves no remainder.
    let (siblings, _) = proof[1..].as_chunks::<HASH_BYTES>();
    Ok(siblings.to_vec())
}

fn rebuild(
    index: usize,
    count: usize,
    current: [u8; HASH_BYTES],
    siblings: &[[u8; HASH_BYTES]],
    position: &mut usize,
) -> MerkleResult<[u8; HASH_BYTES]> {
    if count == 1 {
        return Ok(current);
    }
    let split = largest_power_of_two_less_than(count);
    if index < split {
        let left = rebuild(index, split, current, siblings, position)?;
        let right = siblings
            .get(*position)
            .ok_or_else(|| MerkleError::new(MerkleErrorCode::InvalidProof))?;
        *position += 1;
        Ok(hash_node(&left, right))
    } else {
        let right = rebuild(index - split, count - split, current, siblings, position)?;
        let left = siblings
            .get(*position)
            .ok_or_else(|| MerkleError::new(MerkleErrorCode::InvalidProof))?;
        *position += 1;
        Ok(hash_node(left, &right))
    }
}

pub fn verify_proof(
    canonical_leaf_entry: &[u8],
    descriptor: &MerkleRootDescriptor,
    proof: &[u8],
) -> MerkleResult<MembershipResult> {
    validate_descriptor(descriptor)?;
    let preliminary = decode_canonical_json(
        canonical_leaf_entry,
        JsonDecoderLimits {
            maximum_depth: 2,
            maximum_array_items: 0,
            maximum_string_utf8_bytes: 128,
            ..JsonDecoderLimits::default()
        },
    )
    .map_err(|error| {
        MerkleError::new(if error.code() == DecoderErrorCode::ResourceLimit {
            MerkleErrorCode::ResourceLimit
        } else {
            MerkleErrorCode::InvalidLeaf
        })
    })?;
    let capsule_index = value_index(&preliminary.value, "capsuleIndex")?;
    let leaf = parse_leaf(canonical_leaf_entry, descriptor.leaf_count, capsule_index)?;
    let expected_count = expected_sibling_count(leaf.capsule_index, descriptor.leaf_count)?;
    let siblings = decode_proof(proof, expected_count)?;
    let mut position = 0;
    let recursive_root = rebuild(
        leaf.capsule_index,
        descriptor.leaf_count,
        hash_leaf_bytes(&leaf.canonical_bytes),
        &siblings,
        &mut position,
    )?;
    if position != siblings.len() {
        return fail(MerkleErrorCode::InvalidProof);
    }
    let root = root_bytes(descriptor.leaf_count, &recursive_root)?;
    if root.ct_eq(&descriptor.root).unwrap_u8() != 1 {
        return fail(MerkleErrorCode::RootMismatch);
    }
    Ok(MembershipResult {
        availability: "not-established",
        capsule_index: leaf.capsule_index,
        delivery: "not-established",
        leaf_count: descriptor.leaf_count,
        malicious_dealer_consistency: "not-established",
        membership: "established",
        status: STATUS,
    })
}

impl CapsuleCounter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn add(
        &mut self,
        canonical_leaf_entry: &[u8],
        cohort_ref: &Value,
        descriptor: &MerkleRootDescriptor,
        proof: &[u8],
    ) -> MerkleResult<CountResult> {
        let canonical_snapshot = canonical_leaf_entry.to_vec();
        let result = verify_proof(&canonical_snapshot, descriptor, proof)?;
        let cohort_digest = validate_typed_reference(cohort_ref, "custody-cohort")
            .map_err(|_| MerkleError::new(MerkleErrorCode::Conflict))?;
        let key = (cohort_digest, result.capsule_index);
        if let Some(existing) = self.accepted_by_index.get(&key) {
            if existing.descriptor != *descriptor
                || existing.canonical_leaf_entry != canonical_snapshot
            {
                return fail(MerkleErrorCode::Conflict);
            }
            return Ok(CountResult {
                counted: false,
                duplicate: true,
                total: self.count,
            });
        }
        self.accepted_by_index.insert(
            key,
            AcceptedCapsule {
                canonical_leaf_entry: canonical_snapshot,
                descriptor: descriptor.clone(),
            },
        );
        self.count += 1;
        Ok(CountResult {
            counted: true,
            duplicate: false,
            total: self.count,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn reference(object_type: &str, byte: u8) -> Value {
        json!({
            "digestAlgorithm": HASH_ALGORITHM_ID,
            "digestValue": format!("{byte:02x}").repeat(64),
            "objectType": object_type,
        })
    }

    fn leaf(index: usize) -> Vec<u8> {
        let value = json!({
            "capsuleIndex": index,
            "distributionNonce": "55".repeat(32),
            "fragmentDigest": reference("payload-fragment", 0x10_u8.wrapping_add(index as u8)),
            "fragmentIndex": index,
            "fragmentLength": index,
            "holderKind": "personal",
            "leafProfileId": TREE_PROFILE_ID,
            "participantAuthenticationKeyRef": null,
            "participantId": null,
            "participantSetRef": null,
            "shareCoordinate": index + 1,
            "shareDigest": reference("recovery-share", 0x20_u8.wrapping_add(index as u8)),
            "shareLength": 32,
            "stateRef": reference("archive-state", 0x30),
        });
        serde_json::to_vec(&value).expect("fixture serializes")
    }

    #[test]
    fn singleton_root_uses_pinned_leaf_kat_and_empty_proof() {
        let tree = build_tree(&[leaf(0)]).expect("singleton builds");
        assert_eq!(
            hex::encode(tree.recursive_root),
            "a8fbb32aa9acfba89d1a376561c5dbdfda44689743eb5ee15a99bc64df39c8300ba8f93f91b1a24a2f1dae55a86d5170b6f4a46a16e568f33c74c5ee2dcaa8a0"
        );
        assert_eq!(tree.proofs, vec![vec![0]]);
        assert_eq!(
            verify_proof(&leaf(0), &tree.descriptor, &tree.proofs[0])
                .expect("proof verifies")
                .membership,
            "established"
        );
        assert!(!tree.conforming_bytes_enabled);
        assert!(!tree.operationally_enabled);
        assert!(!tree.production_eligible);
        assert!(!tree.release_eligible);
    }

    #[test]
    fn zero_and_alternate_profile_fail_closed() {
        assert_eq!(
            build_tree(&[]).expect_err("zero rejected").code(),
            MerkleErrorCode::InvalidRoot
        );
        let tree = build_tree(&[leaf(0)]).expect("singleton builds");
        let mut descriptor = tree.descriptor.clone();
        descriptor.tree_profile_id.make_ascii_lowercase();
        assert_eq!(
            verify_proof(&leaf(0), &descriptor, &tree.proofs[0])
                .expect_err("alias rejected")
                .code(),
            MerkleErrorCode::InvalidRoot
        );
    }
}
