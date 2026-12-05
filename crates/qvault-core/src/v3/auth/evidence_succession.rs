//! Disabled single-object proof renewal and predecessor-authorized root rotation.
use super::{qsig, slh_dsa_sha2_256s_key as slh};
use crate::manifest::jcs::canonicalize_json_to_bytes;
use crate::v3::format::{decode_canonical_json, JsonDecoderLimits};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};

pub const PROFILE: &str = "QV-LOCAL-EVIDENCE-SUCCESSION-EXPERIMENT-v1";
const MAX_SAFE: u64 = 9_007_199_254_740_991;
#[derive(Debug)]
pub struct Refused;
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("evidence or succession refused")
    }
}
impl std::error::Error for Refused {}
type Checked<T> = Result<T, Refused>;
fn require(ok: bool) -> Checked<()> {
    if ok {
        Ok(())
    } else {
        Err(Refused)
    }
}
fn digest(label: &str, parts: &[&[u8]]) -> Checked<String> {
    let mut h = Sha3_512::new()
        .chain_update(PROFILE)
        .chain_update([0])
        .chain_update(label)
        .chain_update([0]);
    for bytes in parts {
        h.update(
            u32::try_from(bytes.len())
                .map_err(|_| Refused)?
                .to_be_bytes(),
        );
        h.update(bytes);
    }
    Ok(hex::encode(h.finalize()))
}
fn canonical(v: &Value) -> Checked<Vec<u8>> {
    canonicalize_json_to_bytes(v).map_err(|_| Refused)
}
fn keyhex(v: &Value, n: usize) -> Checked<&str> {
    v.as_str()
        .filter(|s| {
            s.len() == n
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(Refused)
}
fn uint(v: &Value) -> Checked<u64> {
    v.as_u64().filter(|n| *n <= MAX_SAFE).ok_or(Refused)
}
fn raw_key(v: &Value) -> Checked<[u8; 64]> {
    hex::decode(keyhex(v, 128)?)
        .map_err(|_| Refused)?
        .try_into()
        .map_err(|_| Refused)
}
fn record(bytes: &[u8], action: &str, extra: &[&str]) -> Checked<Value> {
    let v = decode_canonical_json(
        bytes,
        JsonDecoderLimits {
            maximum_bytes: 4096,
            maximum_array_items: 0,
            maximum_depth: 2,
            maximum_object_members: 16,
            maximum_string_utf8_bytes: 128,
        },
    )
    .map_err(|_| Refused)?
    .value;
    let obj = v.as_object().ok_or(Refused)?;
    require(
        obj.len() == extra.len() + 3
            && v["profile"] == PROFILE
            && v["action"] == action
            && keyhex(&v["realm"], 64).is_ok()
            && extra.iter().all(|key| obj.contains_key(*key)),
    )?;
    Ok(v)
}
pub struct CurrentCheckpoint<'a> {
    pub bytes: &'a [u8],
    pub independently_pinned_digest: &'a str,
    pub current_epoch: u64,
}
impl CurrentCheckpoint<'_> {
    fn validate(&self, action: &str, fields: &[&str]) -> Checked<Value> {
        require(
            self.bytes.len() <= 4096
                && digest("checkpoint", &[self.bytes])? == self.independently_pinned_digest
                && (1..=MAX_SAFE).contains(&self.current_epoch),
        )?;
        let v = record(self.bytes, action, fields)?;
        require(uint(&v["epoch"])? == self.current_epoch)?;
        Ok(v)
    }
}
pub struct Observation<'a> {
    pub earliest: u64,
    pub latest: u64,
    pub signature: &'a [u8],
}
pub fn audit_evidence(
    profile: &str,
    subject: &[u8],
    checkpoint: CurrentCheckpoint<'_>,
    observations: &[Observation<'_>],
) -> Checked<Value> {
    require(
        profile == PROFILE
            && !subject.is_empty()
            && subject.len() <= 8 * 1024 * 1024
            && observations.len() <= 8,
    )?;
    let cp = checkpoint.validate(
        "evidence-checkpoint",
        &[
            "epoch",
            "subjectDigest",
            "tip",
            "count",
            "witnessKey",
            "witnessFrom",
            "witnessUntil",
            "asOf",
            "ineligibleFrom",
        ],
    )?;
    let count = uint(&cp["count"])?;
    let tip = keyhex(&cp["tip"], 128)?;
    let key = raw_key(&cp["witnessKey"])?;
    let from = uint(&cp["witnessFrom"])?;
    let until = uint(&cp["witnessUntil"])?;
    let as_of = uint(&cp["asOf"])?;
    let cutoff = uint(&cp["ineligibleFrom"])?;
    require(count <= 8 && from < until && cp["subjectDigest"] == digest("subject", &[subject])?)?;
    let report = |historical: &str, n: usize| {
        json!({"historicalExistence":historical,"verifiedWitnessSignatures":n,
     "historicalAuthorship":"not-established","archiveApprovalGranted":false,"currentAuthorizationGranted":false})
    };
    if observations.is_empty() && count > 0 {
        return Ok(report("indeterminate-missing-chain", 0));
    }
    require(observations.len() as u64 == count)?;
    // Owned frames are tiny canonical messages. Originals and signatures stay borrowed.
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let parts = |msgs: &[Vec<u8>], label: &str| {
        let mut input = vec![subject];
        for (message, obs) in msgs.iter().zip(observations) {
            input.push(message.as_slice());
            input.push(obs.signature);
        }
        digest(label, &input)
    };
    let mut previous = 0;
    let mut trusted = as_of >= from && as_of < until;
    for (index, obs) in observations.iter().enumerate() {
        require(
            obs.signature.len() == 29_792
                && obs.earliest >= previous
                && obs.earliest <= obs.latest
                && obs.latest <= as_of,
        )?;
        trusted &= obs.earliest >= from && obs.latest < until;
        let message = canonical(
            &json!({"profile":PROFILE,"action":"witness-time","realm":cp["realm"],"index":index,
      "imprint":parts(&messages,"witness-imprint")?,"earliest":obs.earliest,"latest":obs.latest}),
        )?;
        require(
            qvault_openssl_provider::verify_slh_dsa_sha2_256s(&key, &message, obs.signature)
                .map_err(|_| Refused)?,
        )?;
        messages.push(message);
        previous = obs.latest;
    }
    require(tip == parts(&messages, "evidence-tip")?)?;
    let status = match observations.first() {
        None => "indeterminate-missing-chain",
        Some(_) if !trusted => "indeterminate-witness-trust",
        Some(first) if first.latest < cutoff => "witnessed-before-cutoff",
        Some(_) => "indeterminate-at-or-after-cutoff",
    };
    Ok(report(status, observations.len()))
}
fn reference(kind: &str, d: &str) -> Value {
    json!({"objectType":kind,"digestAlgorithm":"QV-DIGEST-SHA3-512-v1","digestValue":d})
}
pub fn audit_succession(
    profile: &str,
    predecessor: &[u8],
    successor: &[u8],
    checkpoint: CurrentCheckpoint<'_>,
    rotation_response: &[u8],
    issuance_response: &[u8],
) -> Checked<Value> {
    require(profile == PROFILE)?;
    let cp = checkpoint.validate(
        "rotation-checkpoint",
        &["epoch", "oldRoot", "newRoot", "allowRotation"],
    )?;
    require(cp["allowRotation"] == true)?;
    let root = |bytes: &[u8]| -> Checked<(Value, u64, [u8; 64], String)> {
        let v = record(bytes, "root", &["epoch", "previous", "signerKey"])?;
        let epoch = uint(&v["epoch"])?;
        require(
            epoch > 0
                && if epoch == 1 {
                    v["previous"].is_null()
                } else {
                    keyhex(&v["previous"], 128).is_ok()
                },
        )?;
        let key = raw_key(&v["signerKey"])?;
        Ok((v, epoch, key, digest("root", &[bytes])?))
    };
    let (old, old_epoch, old_key, old_digest) = root(predecessor)?;
    let (next, next_epoch, new_key, new_digest) = root(successor)?;
    require(
        cp["realm"] == old["realm"]
            && cp["realm"] == next["realm"]
            && cp["oldRoot"] == old_digest
            && cp["newRoot"] == new_digest
            && next_epoch == old_epoch + 1
            && next["previous"] == old_digest
            && old_key != new_key,
    )?;
    let target = reference("governance-root", &new_digest);
    let old_ref = reference("governance-root", &old_digest);
    let policy = reference("governance-policy", checkpoint.independently_pinned_digest);
    for (purpose, authority, policy_ref, key, response) in [
        (
            "governance-root-rotation",
            &old_ref,
            &policy,
            old_key,
            rotation_response,
        ),
        (
            "governance-root-issuance",
            &target,
            &Value::Null,
            new_key,
            issuance_response,
        ),
    ] {
        let r = slh::derive_public_key_reference(&key)
            .map_err(|_| Refused)?
            .reference;
        let request = canonical(
            &json!({"authorizationContext":{"actionContextRef":null,"governanceRootRef":authority,"policyRef":policy_ref},
    "formatGeneration":3,"purpose":purpose,"schema":"quantum-vault-signature-input/v3","signatureSuite":slh::SIGNATURE_SUITE_ID,
    "signerKeyRef":reference("public-key",&r.digest_value),"target":target,"version":3}),
        )?;
        require(
            qsig::inspect_qsig(response)
                .map_err(|_| Refused)?
                .embedded_public_key
                .is_none(),
        )?;
        require(
            qsig::verify_matched_qsig_response(response, &request, Some(&key))
                .map_err(|_| Refused)?
                .verification
                .valid,
        )?;
    }
    Ok(
        json!({"authorizedCandidate":true,"successorEpoch":next_epoch,"successorDigest":new_digest,"installed":false}),
    )
}
