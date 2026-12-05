//! Disabled local audit over a governed ArchiveState and independently retained
//! current pins. This API does not publish plaintext or issue authorizations.
use super::{ml_dsa_87_key, qsig, slh_dsa_sha2_256s_key};
use crate::manifest::jcs::canonicalize_json_to_bytes;
use crate::v3::archive_objects::{archive_state, signature_input, TypedReference};
use crate::v3::format::{decode_canonical_json, JsonDecoderLimits};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};

pub const PROFILE: &str = "QV-LOCAL-GOVERNED-APPROVAL-EXPERIMENT-v1";

#[derive(Debug)]
pub struct AuditRefused;
impl std::fmt::Display for AuditRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("governed approval audit refused")
    }
}
impl std::error::Error for AuditRefused {}

fn require(ok: bool) -> Result<(), AuditRefused> {
    if ok {
        Ok(())
    } else {
        Err(AuditRefused)
    }
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    #[serde(rename = "ML-DSA")]
    MlDsa,
    #[serde(rename = "SLH-DSA")]
    SlhDsa,
}
impl Family {
    fn suite(self) -> &'static str {
        match self {
            Self::MlDsa => ml_dsa_87_key::SIGNATURE_SUITE_ID,
            Self::SlhDsa => slh_dsa_sha2_256s_key::SIGNATURE_SUITE_ID,
        }
    }
    fn key_reference(self, bytes: &[u8]) -> Result<TypedReference, AuditRefused> {
        match self {
            Self::MlDsa => ml_dsa_87_key::derive_public_key_reference(bytes).map(|x| x.reference),
            Self::SlhDsa => {
                slh_dsa_sha2_256s_key::derive_public_key_reference(bytes).map(|x| x.reference)
            }
        }
        .map_err(|_| AuditRefused)
    }
}
#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    IntegrityOnly,
    AnyEligible,
    RequiredFamilies,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Signer {
    family: Family,
    public_key_hex: String,
    eligible: bool,
    authorized: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Checkpoint {
    profile: String,
    governance_root_ref: Value,
    epoch: u64,
    mode: Mode,
    required_families: Vec<Family>,
    signers: Vec<Signer>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    family: Family,
    signature_valid: Option<bool>,
    signer_pinned: bool,
    algorithm_eligible: Option<bool>,
    signer_authorized: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    state_integrity: &'static str,
    epoch: u64,
    mode: Mode,
    pub signature_rule_satisfied: Option<bool>,
    observations: Vec<Observation>,
    plaintext_release_authorized: bool,
    evidence_time: &'static str,
}

fn reference_value(r: &TypedReference) -> Value {
    json!({"digestAlgorithm":r.digest_algorithm,"digestValue":r.digest_value,"objectType":r.object_type})
}

pub fn audit_governed_approval(
    profile: &str,
    state_bytes: &[u8],
    expected_state_digest: &[u8; 64],
    checkpoint_bytes: &[u8],
    current_checkpoint_digest: &[u8; 64],
    current_epoch: u64,
    responses: &[&[u8]],
) -> Result<Report, AuditRefused> {
    require(
        profile == PROFILE
            && checkpoint_bytes.len() <= 8192
            && responses.len() <= 2
            && (1..=9_007_199_254_740_991).contains(&current_epoch),
    )?;
    let digest: [u8; 64] = Sha3_512::new()
        .chain_update(PROFILE)
        .chain_update([0])
        .chain_update(checkpoint_bytes)
        .finalize()
        .into();
    require(digest == *current_checkpoint_digest)?;
    let decoded = decode_canonical_json(
        checkpoint_bytes,
        JsonDecoderLimits {
            maximum_bytes: 8192,
            maximum_array_items: 2,
            maximum_object_members: 6,
            maximum_depth: 4,
            maximum_string_utf8_bytes: 5184,
        },
    )
    .map_err(|_| AuditRefused)?;
    let cp: Checkpoint = serde_json::from_value(decoded.value).map_err(|_| AuditRefused)?;
    require(cp.epoch == current_epoch && cp.profile == PROFILE)?;
    let state = archive_state::read_archive_state(state_bytes).map_err(|_| AuditRefused)?;
    let root = &state.value["governanceRootRef"];
    let policy = &state.value["archiveApprovalPolicyRef"];
    require(
        state.identity_digest == *expected_state_digest
            && !root.is_null()
            && !policy.is_null()
            && root == &cp.governance_root_ref
            && policy["digestValue"] == hex::encode(digest),
    )?;
    require(
        cp.signers.len() <= 2
            && cp.required_families.len() <= 2
            && cp.required_families.windows(2).all(|w| w[0] < w[1])
            && cp.signers.windows(2).all(|w| w[0].family < w[1].family)
            && (cp.mode == Mode::RequiredFamilies) != cp.required_families.is_empty()
            && (cp.mode == Mode::IntegrityOnly) == cp.signers.is_empty()
            && (cp.mode != Mode::IntegrityOnly || responses.is_empty())
            && cp
                .required_families
                .iter()
                .all(|f| cp.signers.iter().any(|s| s.family == *f)),
    )?;
    let mut roster = Vec::new();
    for signer in &cp.signers {
        require(
            signer
                .public_key_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        )?;
        let key = hex::decode(&signer.public_key_hex).map_err(|_| AuditRefused)?;
        let reference = signer.family.key_reference(&key)?;
        roster.push((signer, key, reference));
    }
    let mut observations = Vec::<Observation>::new();
    for response in responses {
        let q = qsig::inspect_qsig(response).map_err(|_| AuditRefused)?;
        let family = match q.signature_suite {
            ml_dsa_87_key::SIGNATURE_SUITE_ID => Family::MlDsa,
            slh_dsa_sha2_256s_key::SIGNATURE_SUITE_ID => Family::SlhDsa,
            _ => return Err(AuditRefused),
        };
        require(
            q.embedded_public_key.is_none() && !observations.iter().any(|s| s.family == family),
        )?;
        let claimed_key = &q.signature_input.signer_key_ref;
        let request = canonicalize_json_to_bytes(&json!({
            "authorizationContext": {"actionContextRef": null, "governanceRootRef": root, "policyRef": policy},
            "formatGeneration": 3, "purpose": "archive-state-approval", "schema": signature_input::SCHEMA,
            "signatureSuite": family.suite(), "signerKeyRef": reference_value(claimed_key),
            "target": reference_value(&state.reference), "version": 3,
        })).map_err(|_| AuditRefused)?;
        require(q.signature_input.canonical_bytes == request)?;
        let known_family = roster.iter().find(|(s, _, _)| s.family == family);
        let Some((signer, key, _)) = known_family.filter(|(_, _, r)| r == claimed_key) else {
            observations.push(Observation {
                family,
                signature_valid: None,
                signer_pinned: false,
                algorithm_eligible: known_family.map(|(s, _, _)| s.eligible),
                signer_authorized: false,
            });
            continue;
        };
        let math = qsig::verify_matched_qsig_response(response, &request, Some(key))
            .map_err(|_| AuditRefused)?;
        observations.push(Observation {
            family: signer.family,
            signature_valid: Some(math.verification.valid),
            signer_pinned: true,
            algorithm_eligible: Some(signer.eligible),
            signer_authorized: signer.authorized,
        });
    }
    let effective: Vec<_> = observations
        .iter()
        .filter(|s| {
            s.signature_valid == Some(true)
                && s.algorithm_eligible == Some(true)
                && s.signer_authorized
        })
        .map(|s| s.family)
        .collect();
    let satisfied = match cp.mode {
        Mode::IntegrityOnly => None,
        Mode::AnyEligible => Some(!effective.is_empty()),
        Mode::RequiredFamilies => Some(cp.required_families.iter().all(|f| effective.contains(f))),
    }
    .map(|v| v && observations.iter().all(|s| s.signature_valid == Some(true)));
    Ok(Report {
        state_integrity: "matches-independent-state-pin",
        epoch: cp.epoch,
        mode: cp.mode,
        signature_rule_satisfied: satisfied,
        observations,
        plaintext_release_authorized: false,
        evidence_time: "not-evaluated",
    })
}
