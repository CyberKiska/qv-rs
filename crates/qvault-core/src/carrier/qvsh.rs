use crate::digest::{digest_hash_frame, HashField, HashFieldValue, RECOVERY_SHARE_ID};

use zeroize::Zeroizing;

use super::gf256::gf_mul;
use super::{fail, CarrierError, CarrierErrorCode, CarrierResult, Cursor, STATUS};

pub const BYTES: usize = 41;
pub const PROFILE_ID: &str = "QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvshResult<'a> {
    pub conforming_bytes_enabled: bool,
    pub coordinate: u8,
    pub evaluations: &'a [u8],
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub share_digest: [u8; 64],
    pub status: &'static str,
}

pub fn read_qvsh(bytes: &[u8]) -> CarrierResult<QvshResult<'_>> {
    if bytes.len() != BYTES {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let mut reader = Cursor::new(bytes, BYTES)?;
    reader.expect(b"QVSH")?;
    if reader.u16()? != 1 || reader.u16()? != 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let coordinate = reader.u8()?;
    if coordinate == 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let evaluations = reader.bytes(32)?;
    reader.exhausted()?;
    let digest = digest_hash_frame(
        RECOVERY_SHARE_ID,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId(PROFILE_ID),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Uint64(u64::from(coordinate)),
            },
            HashField {
                id: 3,
                value: HashFieldValue::Uint64(BYTES as u64),
            },
            HashField {
                id: 4,
                value: HashFieldValue::Octets(bytes),
            },
        ],
    )
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    Ok(QvshResult {
        conforming_bytes_enabled: false,
        coordinate,
        evaluations,
        operationally_enabled: false,
        production_eligible: false,
        release_eligible: false,
        share_digest: digest,
        status: STATUS,
    })
}

/// Split one 32-byte secret into `share_count` QVSH frames at coordinates 1..=n, with a
/// degree t - 1 polynomial per byte over the AES field. All t - 1 coefficient rows are drawn in
/// one call, row by degree, as the JavaScript writer draws them. Every frame is read back.
pub fn write_qvsh_set(
    secret: &[u8; 32],
    threshold: u8,
    share_count: u8,
    random_bytes: impl FnOnce(&mut [u8]) -> CarrierResult<()>,
) -> CarrierResult<Vec<Zeroizing<[u8; BYTES]>>> {
    if threshold < 2 || threshold >= share_count {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let degree = usize::from(threshold) - 1;
    let mut coefficients = Zeroizing::new(vec![0_u8; 32 * degree]);
    random_bytes(&mut coefficients)?;
    let mut frames = Vec::with_capacity(usize::from(share_count));
    for coordinate in 1..=share_count {
        let mut frame = Zeroizing::new([0_u8; BYTES]);
        frame[..4].copy_from_slice(b"QVSH");
        frame[4..6].copy_from_slice(&1_u16.to_be_bytes());
        frame[8] = coordinate;
        for (byte, output) in frame[9..].iter_mut().enumerate() {
            let mut value = secret[byte];
            let mut power = coordinate;
            for row in coefficients.as_chunks::<32>().0 {
                value ^= gf_mul(row[byte], power, 0x1b);
                power = gf_mul(power, coordinate, 0x1b);
            }
            *output = value;
        }
        read_qvsh(frame.as_slice())?;
        frames.push(frame);
    }
    Ok(frames)
}

#[cfg(test)]
mod polynomial_oracle {
    use super::super::recovery::reconstruct_secret;
    use super::*;
    use serde::Deserialize;
    use sha3::{Digest, Sha3_512};

    #[derive(Deserialize)]
    struct Vector {
        threshold: u8,
        secret: String,
        coefficients: String,
        #[serde(rename = "framesSha3_512")]
        frames_sha3_512: String,
    }

    fn check_personal_shamir(exhaustive: bool) {
        let vectors: Vec<Vector> =
            serde_json::from_str(include_str!("../../tests/data/v31-shamir-oracle.json")).unwrap();
        let mut checked = 0;
        for vector in vectors {
            let t = vector.threshold;
            let secret: [u8; 32] = hex::decode(vector.secret).unwrap().try_into().unwrap();
            let frames = write_qvsh_set(&secret, t, 16, |out| {
                out.copy_from_slice(&hex::decode(vector.coefficients).unwrap());
                Ok(())
            })
            .unwrap();
            let mut hash = Sha3_512::new();
            for frame in &frames {
                hash.update(frame.as_slice());
            }
            assert_eq!(hex::encode(hash.finalize()), vector.frames_sha3_512);
            let shares: Vec<_> = frames
                .iter()
                .map(|f| read_qvsh(f.as_slice()).unwrap())
                .collect();
            for n in t + 1..=16 {
                let first = (1u32 << t) - 1;
                let last = first << (n - t);
                let check = |mask: u32| {
                    let basis: Vec<_> = shares[..usize::from(n)]
                        .iter()
                        .enumerate()
                        .filter_map(|(i, s)| (mask & (1 << i) != 0).then_some(*s))
                        .collect();
                    let (recovered, _) = reconstruct_secret(&basis, t, &mut || false).unwrap();
                    assert_eq!(*recovered, secret);
                };
                if exhaustive {
                    for mask in (first..=last).filter(|m| m.count_ones() == u32::from(t)) {
                        check(mask);
                        checked += 1;
                    }
                } else {
                    check(first);
                    check(last);
                    checked += 2;
                }
            }
            let mut changed = frames[usize::from(t)].clone();
            changed[9] ^= 1;
            let mut extras = shares[..usize::from(t)].to_vec();
            extras.push(read_qvsh(changed.as_slice()).unwrap());
            assert_eq!(
                reconstruct_secret(&extras, t, &mut || false)
                    .unwrap_err()
                    .code(),
                CarrierErrorCode::FixityFailed
            );
        }
        assert_eq!(checked, if exhaustive { 130_903 } else { 210 });
    }

    #[test]
    fn sampled_personal_shamir_bases() {
        check_personal_shamir(false);
    }

    #[test]
    #[ignore = "exhaustive personal geometry, run with --release -- --ignored"]
    fn exhaustive_personal_shamir_bases() {
        check_personal_shamir(true);
    }
}
