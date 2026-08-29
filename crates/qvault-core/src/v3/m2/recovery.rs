use std::cell::Cell;
use std::collections::BTreeMap;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::bytes::timing_safe_equal;
use crate::v3::qenc::{
    read_payload_frame, recover_authenticated_dek_observed, with_authenticated_payload_observed,
    AuthenticatedPayloadInfo, ExpectedQencIdentities, PayloadHeader, QencErrorCode,
    RecoveryErrorCode, SlotCandidate,
};

use super::{
    fail, read_qvrp, verify_qvic, M2Error, M2ErrorCode, M2Result, QvfrResult, QvshResult,
    VerifiedQvicResult,
};

const QVPL_LOCAL_MAXIMUM_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Stage11Info {
    pub basis_fragment_indices: Vec<u8>,
    pub basis_share_coordinates: Vec<u8>,
    pub extra_fragments: usize,
    pub extra_shares: usize,
    pub provider_work_count: u64,
    pub rs_charged_work_units: u64,
    pub stage11_complete: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stage11Counters {
    pub plaintext_callback_count: u64,
    pub provider_work_count: u64,
    pub rs_charged_work_units: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stage11Limits {
    pub expected_state_digest: [u8; 64],
    pub maximum_rs_work_units: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RecoveryContext {
    archive_id: [u8; 32],
    envelope_ref: Value,
    fragment_count: u8,
    fragment_recovery_count: u8,
    payload_ref: Value,
    recovery_route_ref: Value,
    representation_manifest_ref: Value,
    share_count: u8,
    share_threshold: u8,
    state_ref: Value,
}

fn cancelled(cancel: &mut impl FnMut() -> bool) -> M2Result<()> {
    if cancel() {
        return fail(M2ErrorCode::Cancelled);
    }
    Ok(())
}

fn fixed_hex<const N: usize>(value: &Value) -> M2Result<[u8; N]> {
    let text = value
        .as_str()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    hex::decode(text)
        .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?
        .try_into()
        .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))
}

fn root<'a>(verified: &'a VerifiedQvicResult<'_>, role: &str) -> M2Result<&'a Value> {
    verified.capsule.closure.closure.object.value["requiredRoots"]
        .as_array()
        .and_then(|roots| roots.iter().find(|candidate| candidate["role"] == role))
        .map(|candidate| &candidate["reference"])
        .ok_or_else(|| M2Error::new(M2ErrorCode::ContextMismatch))
}

fn verified_record<'a>(
    verified: &'a VerifiedQvicResult<'_>,
    reference: &Value,
) -> M2Result<&'a Value> {
    verified
        .closure
        .records
        .iter()
        .find(|record| record.reference == *reference)
        .map(|record| &record.value)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ContextMismatch))
}

fn raw_record<'a>(verified: &'a VerifiedQvicResult<'a>, reference: &Value) -> M2Result<&'a [u8]> {
    verified
        .capsule
        .closure
        .records
        .iter()
        .find(|record| record.reference == *reference)
        .map(|record| record.bytes)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ContextMismatch))
}

fn context(verified: &VerifiedQvicResult<'_>) -> M2Result<RecoveryContext> {
    let state_ref = root(verified, "state")?.clone();
    let state = verified_record(verified, &state_ref)?;
    let cohort = verified_record(verified, root(verified, "cohort")?)?;
    let archive_id = fixed_hex::<32>(&state["archiveId"])?;
    let count = |name: &str| {
        cohort[name]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))
    };
    Ok(RecoveryContext {
        archive_id,
        envelope_ref: root(verified, "envelope")?.clone(),
        fragment_count: count("fragmentCount")?,
        fragment_recovery_count: count("fragmentRecoveryCount")?,
        payload_ref: state["payloadRef"].clone(),
        recovery_route_ref: root(verified, "recovery-route")?.clone(),
        representation_manifest_ref: state["representationManifestRef"].clone(),
        share_count: count("shareCount")?,
        share_threshold: count("shareThreshold")?,
        state_ref,
    })
}

fn gf_mul(left: u8, right: u8, reduction: u8) -> u8 {
    let mut a = left;
    let mut b = right;
    let mut result = 0_u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            result ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= reduction;
        }
        b >>= 1;
    }
    result
}

fn gf_pow(value: u8, exponent: usize, reduction: u8) -> u8 {
    let mut result = 1_u8;
    let mut base = value;
    let mut remaining = exponent;
    while remaining > 0 {
        if remaining & 1 != 0 {
            result = gf_mul(result, base, reduction);
        }
        base = gf_mul(base, base, reduction);
        remaining >>= 1;
    }
    result
}

fn invert_matrix(input: &[Vec<u8>], reduction: u8) -> M2Result<Vec<Vec<u8>>> {
    let size = input.len();
    let mut augmented = Vec::with_capacity(size);
    for (index, row) in input.iter().enumerate() {
        let mut value = vec![0_u8; size * 2];
        value[..size].copy_from_slice(row);
        value[size + index] = 1;
        augmented.push(value);
    }
    for column in 0..size {
        let pivot = (column..size)
            .find(|row| augmented[*row][column] != 0)
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        augmented.swap(column, pivot);
        let scale = gf_pow(augmented[column][column], 254, reduction);
        for value in &mut augmented[column] {
            *value = gf_mul(*value, scale, reduction);
        }
        let pivot_row = augmented[column].clone();
        for (row, row_values) in augmented.iter_mut().enumerate() {
            if row == column {
                continue;
            }
            let factor = row_values[column];
            for (value, pivot_value) in row_values.iter_mut().zip(&pivot_row) {
                *value ^= gf_mul(factor, *pivot_value, reduction);
            }
        }
    }
    Ok(augmented
        .into_iter()
        .map(|row| row[size..].to_vec())
        .collect())
}

fn generator_matrix(recovery_count: usize, fragment_count: usize) -> M2Result<Vec<Vec<u8>>> {
    let mut vandermonde = vec![vec![0_u8; fragment_count]; recovery_count];
    for (row, values) in vandermonde.iter_mut().enumerate() {
        for (column, value) in values.iter_mut().enumerate() {
            *value = gf_pow(2, (row * column) % 255, 0x1d);
        }
    }
    let square: Vec<Vec<u8>> = vandermonde
        .iter()
        .map(|row| row[..recovery_count].to_vec())
        .collect();
    let inverse = invert_matrix(&square, 0x1d)?;
    let mut output = vec![vec![0_u8; fragment_count]; recovery_count];
    for row in 0..recovery_count {
        for column in 0..fragment_count {
            for inner in 0..recovery_count {
                output[row][column] ^=
                    gf_mul(inverse[row][inner], vandermonde[inner][column], 0x1d);
            }
        }
    }
    Ok(output)
}

fn reconstruct_qvpl(
    fragments: &[QvfrResult<'_>],
    maximum_work_units: u64,
    cancel: &mut impl FnMut() -> bool,
) -> M2Result<(Zeroizing<Vec<u8>>, u64, Vec<u8>)> {
    let first = fragments
        .first()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    let recovery_count = usize::from(first.recovery_count);
    if recovery_count == 0 || fragments.len() < recovery_count {
        return fail(M2ErrorCode::InsufficientFragmentCoverage);
    }
    if first.original_length > QVPL_LOCAL_MAXIMUM_BYTES as u64 {
        return fail(M2ErrorCode::ResourceLimit);
    }
    let charged = first
        .block_count
        .checked_mul(4096)
        .and_then(|value| value.checked_mul(first.recovery_count.into()))
        .and_then(|value| value.checked_mul(fragments.len() as u64))
        .and_then(|value| value.checked_add(2 * u64::from(first.recovery_count).pow(3)))
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if charged > maximum_work_units {
        return fail(M2ErrorCode::ResourceLimit);
    }
    let generator = generator_matrix(recovery_count, usize::from(first.fragment_count))?;
    let basis = &fragments[..recovery_count];
    let selected: Vec<Vec<u8>> = (0..recovery_count)
        .map(|symbol| {
            basis
                .iter()
                .map(|fragment| generator[symbol][usize::from(fragment.fragment_index)])
                .collect()
        })
        .collect();
    let decoding = invert_matrix(&selected, 0x1d)?;
    let decoding_by_symbol: Vec<Vec<u8>> = (0..recovery_count)
        .map(|symbol| decoding.iter().map(|row| row[symbol]).collect())
        .collect();
    let original_length = usize::try_from(first.original_length)
        .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
    let mut staged = Zeroizing::new(vec![0_u8; original_length]);
    let mut tail_mismatch = 0_u8;
    for block in 0..usize::try_from(first.block_count)
        .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
    {
        for offset in 0..4096 {
            cancelled(cancel)?;
            for (symbol, coefficients) in decoding_by_symbol.iter().enumerate() {
                let mut value = 0_u8;
                for (fragment, coefficient) in basis.iter().zip(coefficients) {
                    value ^= gf_mul(fragment.body[block * 4096 + offset], *coefficient, 0x1d);
                }
                let source_offset = block * recovery_count * 4096 + symbol * 4096 + offset;
                if source_offset < original_length {
                    staged[source_offset] = value;
                } else {
                    tail_mismatch |= value;
                }
            }
        }
    }
    if tail_mismatch != 0 {
        return fail(M2ErrorCode::FixityFailed);
    }
    let mut mismatch = 0_u8;
    for extra in &fragments[recovery_count..] {
        for block in 0..usize::try_from(first.block_count)
            .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
        {
            for offset in 0..4096 {
                cancelled(cancel)?;
                let mut expected = 0_u8;
                for (symbol, generator_row) in generator.iter().enumerate().take(recovery_count) {
                    let source_offset = block * recovery_count * 4096 + symbol * 4096 + offset;
                    let source = staged.get(source_offset).copied().unwrap_or(0);
                    expected ^= gf_mul(
                        source,
                        generator_row[usize::from(extra.fragment_index)],
                        0x1d,
                    );
                }
                mismatch |= expected ^ extra.body[block * 4096 + offset];
            }
        }
    }
    if mismatch != 0 {
        return fail(M2ErrorCode::FixityFailed);
    }
    Ok((
        staged,
        charged,
        basis
            .iter()
            .map(|fragment| fragment.fragment_index)
            .collect(),
    ))
}

fn shamir_evaluate(shares: &[QvshResult<'_>], target: u8, byte: usize) -> u8 {
    let mut result = 0_u8;
    for (index, share) in shares.iter().enumerate() {
        let mut coefficient = 1_u8;
        for (other_index, other) in shares.iter().enumerate() {
            if index == other_index {
                continue;
            }
            let inverse = gf_pow(share.coordinate ^ other.coordinate, 254, 0x1b);
            coefficient = gf_mul(
                coefficient,
                gf_mul(target ^ other.coordinate, inverse, 0x1b),
                0x1b,
            );
        }
        result ^= gf_mul(share.evaluations[byte], coefficient, 0x1b);
    }
    result
}

fn reconstruct_secret(
    shares: &[QvshResult<'_>],
    threshold: u8,
    cancel: &mut impl FnMut() -> bool,
) -> M2Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    let threshold = usize::from(threshold);
    if threshold == 0 || shares.len() < threshold {
        return fail(M2ErrorCode::InsufficientShareCoverage);
    }
    let basis = &shares[..threshold];
    let mut secret = Zeroizing::new([0_u8; 32]);
    for byte in 0..32 {
        cancelled(cancel)?;
        secret[byte] = shamir_evaluate(basis, 0, byte);
    }
    let mut mismatch = 0_u8;
    for extra in &shares[threshold..] {
        for byte in 0..32 {
            cancelled(cancel)?;
            mismatch |= shamir_evaluate(basis, extra.coordinate, byte) ^ extra.evaluations[byte];
        }
    }
    if mismatch != 0 {
        return fail(M2ErrorCode::FixityFailed);
    }
    Ok((secret, basis.iter().map(|share| share.coordinate).collect()))
}

fn map_qenc(error: crate::v3::qenc::QencErrorCode) -> M2Error {
    M2Error::new(match error {
        QencErrorCode::Cancelled => M2ErrorCode::Cancelled,
        QencErrorCode::ResourceLimit => M2ErrorCode::ResourceLimit,
        QencErrorCode::UnsupportedSuite => M2ErrorCode::UnsupportedSuite,
        QencErrorCode::FormatInvalid => M2ErrorCode::FormatInvalid,
    })
}

fn map_slot(error: RecoveryErrorCode) -> M2Error {
    M2Error::new(match error {
        RecoveryErrorCode::Cancelled => M2ErrorCode::Cancelled,
        RecoveryErrorCode::ResourceLimit => M2ErrorCode::ResourceLimit,
        RecoveryErrorCode::PolicyIneligible => M2ErrorCode::PolicyIneligible,
        RecoveryErrorCode::UnsupportedSuite => M2ErrorCode::UnsupportedSuite,
        RecoveryErrorCode::FixityFailed => M2ErrorCode::FixityFailed,
        _ => M2ErrorCode::SlotAuthenticationFailed,
    })
}

fn map_payload(error: RecoveryErrorCode) -> M2Error {
    M2Error::new(match error {
        RecoveryErrorCode::Cancelled => M2ErrorCode::Cancelled,
        RecoveryErrorCode::ResourceLimit => M2ErrorCode::ResourceLimit,
        RecoveryErrorCode::PolicyIneligible => M2ErrorCode::PolicyIneligible,
        RecoveryErrorCode::UnsupportedSuite => M2ErrorCode::UnsupportedSuite,
        RecoveryErrorCode::FixityFailed | RecoveryErrorCode::RepresentationInvalid => {
            M2ErrorCode::FixityFailed
        }
        _ => M2ErrorCode::PayloadAuthenticationFailed,
    })
}

pub fn reconstruct_qvic_archive<T>(
    capsule_bytes: &[&[u8]],
    limits: Stage11Limits,
    authorize_secret_work: impl FnOnce() -> bool,
    authorize_plaintext_release: impl FnOnce(&PayloadHeader) -> bool,
    consume: impl FnOnce(&[u8], AuthenticatedPayloadInfo, Stage11Info) -> T,
    counters: &mut Stage11Counters,
    mut cancel: impl FnMut() -> bool,
) -> M2Result<T> {
    *counters = Stage11Counters::default();
    let provider_work_count = Cell::new(0_u64);
    let plaintext_callback_count = Cell::new(0_u64);
    cancelled(&mut cancel)?;
    if capsule_bytes.is_empty() {
        return fail(M2ErrorCode::FormatInvalid);
    }
    if capsule_bytes.len() > 255 {
        return fail(M2ErrorCode::ResourceLimit);
    }
    let mut ordered = BTreeMap::<u64, (&[u8], VerifiedQvicResult<'_>)>::new();
    for bytes in capsule_bytes {
        cancelled(&mut cancel)?;
        let verified = verify_qvic(bytes, &mut cancel)?;
        let index = verified.capsule.descriptor["capsuleIndex"]
            .as_u64()
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        if let Some((existing, _)) = ordered.get(&index) {
            if !timing_safe_equal(existing, bytes) {
                return fail(M2ErrorCode::ContextMismatch);
            }
        } else {
            ordered.insert(index, (bytes, verified));
        }
    }
    let verified: Vec<_> = ordered.into_values().map(|(_, value)| value).collect();
    let first = verified
        .first()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    let expected_context = context(first)?;
    let actual_state_digest = fixed_hex::<64>(&expected_context.state_ref["digestValue"])?;
    if !timing_safe_equal(&limits.expected_state_digest, &actual_state_digest) {
        return fail(M2ErrorCode::ContextMismatch);
    }
    for candidate in &verified[1..] {
        cancelled(&mut cancel)?;
        if context(candidate)? != expected_context {
            return fail(M2ErrorCode::ContextMismatch);
        }
    }
    if verified.len() < usize::from(expected_context.fragment_recovery_count) {
        return fail(M2ErrorCode::InsufficientFragmentCoverage);
    }
    if verified.len() < usize::from(expected_context.share_threshold) {
        return fail(M2ErrorCode::InsufficientShareCoverage);
    }
    if expected_context.fragment_count != first.capsule.fragment.fragment_count
        || expected_context.share_count < expected_context.share_threshold
    {
        return fail(M2ErrorCode::ContextMismatch);
    }
    if !authorize_secret_work() {
        return fail(M2ErrorCode::PolicyIneligible);
    }
    let fragments: Vec<_> = verified.iter().map(|item| item.capsule.fragment).collect();
    let (qvpl, rs_charged_work_units, basis_fragment_indices) =
        reconstruct_qvpl(&fragments, limits.maximum_rs_work_units, &mut cancel)?;
    counters.rs_charged_work_units = rs_charged_work_units;
    let payload =
        read_payload_frame(qvpl.as_slice(), &mut cancel).map_err(|error| map_qenc(error.code()))?;
    let expected_payload_digest = fixed_hex::<64>(&expected_context.payload_ref["digestValue"])?;
    if !timing_safe_equal(&payload.identity.digest, &expected_payload_digest)
        || !timing_safe_equal(&payload.header.archive_id, &expected_context.archive_id)
        || payload.header.value["representationRootRef"]
            != expected_context.representation_manifest_ref
    {
        return fail(M2ErrorCode::FixityFailed);
    }
    let shares: Vec<_> = verified.iter().map(|item| item.capsule.share).collect();
    let (secret, basis_share_coordinates) =
        reconstruct_secret(&shares, expected_context.share_threshold, &mut cancel)?;
    let envelope_bytes = raw_record(first, &expected_context.envelope_ref)?;
    let representation_bytes = raw_record(first, &expected_context.representation_manifest_ref)?;
    let envelope = verified_record(first, &expected_context.envelope_ref)?;
    let matching: Vec<_> = envelope["manifest"]["slots"]
        .as_array()
        .ok_or_else(|| M2Error::new(M2ErrorCode::ContextMismatch))?
        .iter()
        .filter(|slot| {
            slot["slotKind"] == "threshold-recovery"
                && slot["recoveryRouteRef"] == expected_context.recovery_route_ref
        })
        .collect();
    if matching.len() != 1 {
        return fail(M2ErrorCode::ContextMismatch);
    }
    let slot_id = matching[0]["slotId"]
        .as_str()
        .ok_or_else(|| M2Error::new(M2ErrorCode::ContextMismatch))?;
    let envelope_digest = fixed_hex::<64>(&expected_context.envelope_ref["digestValue"])?;
    let candidates = [SlotCandidate {
        slot_id,
        slot_secret: &secret,
    }];
    let authenticated_result = recover_authenticated_dek_observed(
        envelope_bytes,
        ExpectedQencIdentities {
            envelope: envelope_digest,
            payload: expected_payload_digest,
        },
        &candidates,
        || true,
        || provider_work_count.set(provider_work_count.get() + 1),
        &mut cancel,
    );
    counters.provider_work_count = provider_work_count.get();
    let authenticated = authenticated_result.map_err(|error| map_slot(error.code()))?;
    let extra_fragments = verified.len() - usize::from(expected_context.fragment_recovery_count);
    let extra_shares = verified.len() - usize::from(expected_context.share_threshold);
    let info = Stage11Info {
        basis_fragment_indices,
        basis_share_coordinates,
        extra_fragments,
        extra_shares,
        provider_work_count: 8,
        rs_charged_work_units,
        stage11_complete: true,
    };
    let result = with_authenticated_payload_observed(
        &authenticated,
        qvpl.as_slice(),
        |plaintext, _| {
            read_qvrp(plaintext).is_ok_and(|qvrp| {
                timing_safe_equal(qvrp.manifest_bytes, representation_bytes)
                    && timing_safe_equal(
                        &qvrp.manifest_digest,
                        &fixed_hex::<64>(
                            &expected_context.representation_manifest_ref["digestValue"],
                        )
                        .unwrap_or([0_u8; 64]),
                    )
            })
        },
        authorize_plaintext_release,
        |plaintext, authenticated_info| {
            plaintext_callback_count.set(plaintext_callback_count.get() + 1);
            consume(plaintext, authenticated_info, info)
        },
        || provider_work_count.set(provider_work_count.get() + 1),
        &mut cancel,
    );
    counters.provider_work_count = provider_work_count.get();
    counters.plaintext_callback_count = plaintext_callback_count.get();
    result.map_err(|error| map_payload(error.code()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v3::m2::STATUS;

    #[test]
    fn reconstructs_three_of_five_rs_and_shamir_without_subset_search() {
        let original: Vec<u8> = (0..8_193).map(|index| index as u8).collect();
        let generator = generator_matrix(3, 5).unwrap();
        let mut bodies = vec![vec![0_u8; 4_096]; 5];
        for (fragment_index, body) in bodies.iter_mut().enumerate() {
            for (offset, encoded) in body.iter_mut().enumerate() {
                for (symbol, generator_row) in generator.iter().enumerate().take(3) {
                    let source = original.get(symbol * 4_096 + offset).copied().unwrap_or(0);
                    *encoded ^= gf_mul(source, generator_row[fragment_index], 0x1d);
                }
            }
        }
        let order = [0_usize, 2, 4, 1, 3];
        let fragments: Vec<_> = order
            .iter()
            .map(|index| QvfrResult {
                block_count: 1,
                body: bodies[*index].as_slice(),
                conforming_bytes_enabled: false,
                fragment_count: 5,
                fragment_digest: [0_u8; 64],
                fragment_index: *index as u8,
                operationally_enabled: false,
                original_length: original.len() as u64,
                production_eligible: false,
                recovery_count: 3,
                release_eligible: false,
                status: STATUS,
            })
            .collect();
        let (reconstructed, _, basis) =
            reconstruct_qvpl(&fragments, u64::MAX, &mut || false).unwrap();
        assert_eq!(reconstructed.as_slice(), original);
        assert_eq!(basis, [0, 2, 4]);

        let secret = [0x5a_u8; 32];
        let coefficients = [[0x31_u8; 32], [0xc7_u8; 32]];
        let mut evaluations = [[0_u8; 32]; 5];
        for (index, values) in evaluations.iter_mut().enumerate() {
            let x = (index + 1) as u8;
            let x_squared = gf_mul(x, x, 0x1b);
            for byte in 0..32 {
                values[byte] = secret[byte]
                    ^ gf_mul(coefficients[0][byte], x, 0x1b)
                    ^ gf_mul(coefficients[1][byte], x_squared, 0x1b);
            }
        }
        let shares: Vec<_> = order
            .iter()
            .map(|index| QvshResult {
                conforming_bytes_enabled: false,
                coordinate: (*index + 1) as u8,
                evaluations: evaluations[*index].as_slice(),
                operationally_enabled: false,
                production_eligible: false,
                release_eligible: false,
                share_digest: [0_u8; 64],
                status: STATUS,
            })
            .collect();
        let (reconstructed_secret, basis) = reconstruct_secret(&shares, 3, &mut || false).unwrap();
        assert_eq!(*reconstructed_secret, secret);
        assert_eq!(basis, [1, 3, 5]);
    }
}
