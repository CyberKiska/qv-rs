use base64::{engine::general_purpose::STANDARD, Engine};
use qvault_core::manifest::jcs::canonicalize_json_to_bytes;
use qvault_core::v3::auth::evidence_succession::{
    audit_evidence, audit_succession, CurrentCheckpoint, Observation, PROFILE,
};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_512};

fn fixture() -> Value {
    serde_json::from_slice(include_bytes!("data/archive-agility/renewal/vectors.json")).unwrap()
}
fn canonical(v: &Value) -> Vec<u8> {
    canonicalize_json_to_bytes(v).unwrap()
}
fn decode(v: &Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}
fn pin(cp: &[u8]) -> String {
    let len = u32::try_from(cp.len()).unwrap().to_be_bytes();
    hex::encode(
        Sha3_512::new()
            .chain_update(PROFILE)
            .chain_update(b"\0checkpoint\0")
            .chain_update(len)
            .chain_update(cp)
            .finalize(),
    )
}
fn current<'a>(cp: &'a [u8], pin: &'a str, epoch: u64) -> CurrentCheckpoint<'a> {
    CurrentCheckpoint {
        bytes: cp,
        independently_pinned_digest: pin,
        current_epoch: epoch,
    }
}
#[test]
fn eligible_time_and_later_renewals_never_create_approval() {
    let f = fixture();
    let original = decode(&f["subject"]);
    let signatures: Vec<_> = f["proofs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| decode(&p["signature"]))
        .collect();
    let proofs: Vec<_> = f["proofs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(&signatures)
        .map(|(p, signature)| Observation {
            earliest: p["earliest"].as_u64().unwrap(),
            latest: p["latest"].as_u64().unwrap(),
            signature,
        })
        .collect();
    let candidate = |cp: &Value, original: &[u8], obs: &[Observation<'_>]| {
        let bytes = canonical(cp);
        audit_evidence(PROFILE, original, current(&bytes, &pin(&bytes), 17), obs)
    };
    let cp = &f["evidence"];
    assert_eq!(f["evidenceDigest"], pin(&canonical(cp)));
    for (field, value, result) in [
        ("ineligibleFrom", 150, "witnessed-before-cutoff"),
        ("ineligibleFrom", 102, "indeterminate-at-or-after-cutoff"),
        ("ineligibleFrom", 101, "indeterminate-at-or-after-cutoff"),
        ("ineligibleFrom", 70, "indeterminate-at-or-after-cutoff"),
        ("witnessUntil", 210, "indeterminate-witness-trust"),
        ("witnessFrom", 101, "indeterminate-witness-trust"),
    ] {
        let mut cp = cp.clone();
        cp[field] = value.into();
        assert_eq!(
            candidate(&cp, &original, &proofs).unwrap(),
            json!({"historicalExistence":result,"verifiedWitnessSignatures":2,
   "historicalAuthorship":"not-established","archiveApprovalGranted":false,"currentAuthorizationGranted":false})
        );
    }
    assert_eq!(
        candidate(cp, &original, &[]).unwrap()["historicalExistence"],
        "indeterminate-missing-chain"
    );
    assert!(candidate(cp, b"other", &proofs).is_err());
    assert!(candidate(cp, &original, &proofs[1..]).is_err());
    let alt = decode(&f["alternateFirst"]);
    assert_ne!(alt, signatures[0]);
    let fork = [
        Observation {
            earliest: 100,
            latest: 102,
            signature: &alt,
        },
        Observation {
            earliest: 180,
            latest: 184,
            signature: &signatures[1],
        },
    ];
    assert!(candidate(cp, &original, &fork).is_err());
    for key in cp.as_object().unwrap().keys() {
        let mut stale = cp.clone();
        stale.as_object_mut().unwrap().remove(key);
        assert!(candidate(&stale, &original, &proofs).is_err());
    }
}
#[test]
fn both_governance_signatures_are_required_and_cannot_be_substituted() {
    let f = fixture();
    let old = canonical(&f["old"]);
    let new = canonical(&f["next"]);
    let rotation = decode(&f["responses"][0]);
    let issuance = decode(&f["responses"][1]);
    let policy = &f["policy"];
    let cp = canonical(policy);
    let pinned = pin(&cp);
    assert_eq!(f["policyDigest"], pinned);
    let check =
        |policy: &Value, epoch: u64, old: &[u8], next: &[u8], first: &[u8], second: &[u8]| {
            let bytes = canonical(policy);
            audit_succession(
                PROFILE,
                old,
                next,
                current(&bytes, &pin(&bytes), epoch),
                first,
                second,
            )
        };
    assert_eq!(
        check(policy, 24, &old, &new, &rotation, &issuance).unwrap(),
        json!({"authorizedCandidate":true,"successorEpoch":2,
   "successorDigest":policy["newRoot"],"installed":false})
    );
    for (a, b) in [
        (&rotation, &rotation),
        (&issuance, &issuance),
        (&issuance, &rotation),
    ] {
        assert!(check(policy, 24, &old, &new, a, b).is_err());
    }
    assert!(check(policy, 24, &new, &old, &rotation, &issuance).is_err());
    assert!(check(policy, 23, &old, &new, &rotation, &issuance).is_err());
    let mut revoked = policy.clone();
    revoked["allowRotation"] = false.into();
    assert!(check(&revoked, 24, &old, &new, &rotation, &issuance).is_err());
    let mut wrong = f["next"].clone();
    wrong["epoch"] = 3.into();
    assert!(check(policy, 24, &old, &canonical(&wrong), &rotation, &issuance).is_err());
    for key in policy.as_object().unwrap().keys() {
        let mut bad = policy.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(check(&bad, 24, &old, &new, &rotation, &issuance).is_err());
    }
}
