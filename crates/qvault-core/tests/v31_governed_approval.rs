use base64::{engine::general_purpose::STANDARD, Engine};
use qvault_core::{
    manifest::jcs::canonicalize_json_to_bytes,
    v3::auth::governed_approval::{audit_governed_approval, PROFILE},
};
use serde_json::{json, Value};

fn vectors() -> Vec<Value> {
    serde_json::from_slice(include_bytes!(
        "data/archive-agility/governed-approval/vectors.json"
    ))
    .unwrap()
}
fn canonical(v: &Value) -> Vec<u8> {
    canonicalize_json_to_bytes(v).unwrap()
}
fn digest(v: &Value) -> [u8; 64] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn signatures(v: &Value) -> Vec<Vec<u8>> {
    v["responses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| STANDARD.decode(b.as_str().unwrap()).unwrap())
        .collect()
}
fn audit(v: &Value, responses: &[Vec<u8>]) -> Result<Value, Box<dyn std::error::Error>> {
    let responses: Vec<_> = responses.iter().map(Vec::as_slice).collect();
    Ok(serde_json::to_value(audit_governed_approval(
        PROFILE,
        &canonical(&v["state"]),
        &digest(&v["stateDigest"]),
        &canonical(&v["checkpoint"]),
        &digest(&v["checkpointDigest"]),
        17,
        &responses,
    )?)?)
}
#[test]
fn shared_signed_agreement_covers_any_dual_retired_unauthorized_and_integrity_only() {
    for v in vectors() {
        let responses = signatures(&v);
        let r = audit(&v, &responses).unwrap();
        let expected = match v["name"].as_str().unwrap() {
            "dual" | "any" => json!(true),
            "unauthorized" => json!(false),
            "integrity" => Value::Null,
            _ => panic!(),
        };
        assert_eq!(r["signatureRuleSatisfied"], expected);
        assert_eq!(r["stateIntegrity"], "matches-independent-state-pin");
        assert_eq!(r["evidenceTime"], "not-evaluated");
        assert_eq!(r["plaintextReleaseAuthorized"], false);
        let expected_obs:Vec<_>=v["checkpoint"]["signers"].as_array().unwrap().iter().map(|s|json!({
            "family":s["family"],"signatureValid":true,"signerPinned":true,"algorithmEligible":s["eligible"],"signerAuthorized":s["authorized"]
        })).collect();
        assert_eq!(r["observations"], json!(expected_obs));
        for (i, response) in responses.iter().enumerate() {
            assert_eq!(
                audit(&v, std::slice::from_ref(response)).unwrap()["signatureRuleSatisfied"],
                v["name"] == "any" && i == 1
            );
        }
        if !responses.is_empty() {
            assert_eq!(audit(&v, &[]).unwrap()["signatureRuleSatisfied"], false);
            let mut damaged = responses;
            *damaged[0].last_mut().unwrap() ^= 1;
            assert_eq!(
                audit(&v, &damaged).unwrap()["signatureRuleSatisfied"],
                false
            );
        }
    }
}
#[test]
fn checked_state_checkpoint_and_all_submissions_are_bound_to_one_rule() {
    let cases = vectors();
    let v = &cases[0];
    let sig = signatures(v);
    let state = canonical(&v["state"]);
    let cp = canonical(&v["checkpoint"]);
    let state_pin = digest(&v["stateDigest"]);
    let cp_pin = digest(&v["checkpointDigest"]);
    for (profile, state_pin, cp_pin, epoch) in [
        ("", state_pin, cp_pin, 17),
        (PROFILE, [0; 64], cp_pin, 17),
        (PROFILE, state_pin, [0; 64], 17),
        (PROFILE, state_pin, cp_pin, 16),
        (PROFILE, state_pin, cp_pin, 18),
    ] {
        assert!(
            audit_governed_approval(profile, &state, &state_pin, &cp, &cp_pin, epoch, &[]).is_err()
        );
    }
    assert!(audit(v, &[sig[0].clone(), sig[0].clone()]).is_err());
    assert!(audit(v, &[sig[0].clone(), signatures(&cases[1])[1].clone()]).is_err());
    let mut foreign = v.clone();
    foreign["state"] = cases[1]["state"].clone();
    foreign["stateDigest"] = cases[1]["stateDigest"].clone();
    assert!(audit(&foreign, &sig).is_err());
    let mut wrong = v.clone();
    wrong["checkpoint"]["signers"] = json!([]);
    assert!(audit(&wrong, &sig).is_err());
}

#[test]
fn a_foreign_key_has_no_local_authority_even_with_a_mathematically_valid_detached_response() {
    let cases = vectors();
    let v = &cases[0];
    let foreign = STANDARD
        .decode(v["foreignResponse"].as_str().unwrap())
        .unwrap();
    let embedded = STANDARD
        .decode(v["embeddedForeignResponse"].as_str().unwrap())
        .unwrap();
    let report = audit(v, &[foreign, signatures(v)[1].clone()]).unwrap();
    assert_eq!(report["signatureRuleSatisfied"], false);
    assert_eq!(
        report["observations"][0],
        json!({"family":"ML-DSA","signatureValid":null,
        "signerPinned":false,"algorithmEligible":true,"signerAuthorized":false})
    );
    assert!(audit(v, &[embedded]).is_err());
}

#[test]
fn closed_checkpoint_refuses_every_missing_field_even_after_rebinding_the_state_and_pins() {
    use qvault_core::v3::archive_objects::archive_state;
    use sha3::{Digest, Sha3_512};
    let v = &vectors()[0];
    let mut mutations = Vec::new();
    for key in v["checkpoint"].as_object().unwrap().keys() {
        let mut cp = v["checkpoint"].clone();
        cp.as_object_mut().unwrap().remove(key);
        mutations.push(cp);
    }
    for key in v["checkpoint"]["signers"][0].as_object().unwrap().keys() {
        let mut cp = v["checkpoint"].clone();
        cp["signers"][0].as_object_mut().unwrap().remove(key);
        mutations.push(cp);
    }
    let mut cp = v["checkpoint"].clone();
    cp["extra"] = true.into();
    mutations.push(cp);
    let mut cp = v["checkpoint"].clone();
    cp["signers"][1] = cp["signers"][0].clone();
    mutations.push(cp);
    for cp in mutations {
        let bytes = canonical(&cp);
        let pin: [u8; 64] = Sha3_512::new()
            .chain_update(PROFILE)
            .chain_update([0])
            .chain_update(&bytes)
            .finalize()
            .into();
        let mut state = v["state"].clone();
        state["archiveApprovalPolicyRef"]["digestValue"] = hex::encode(pin).into();
        let state = canonical(&state);
        let expected = archive_state::read_archive_state(&state)
            .unwrap()
            .identity_digest;
        assert!(
            audit_governed_approval(PROFILE, &state, &expected, &bytes, &pin, 17, &[]).is_err()
        );
    }
}
