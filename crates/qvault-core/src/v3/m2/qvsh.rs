use crate::v3::digest::{digest_hash_frame, HashField, HashFieldValue, RECOVERY_SHARE_ID};

use zeroize::Zeroizing;

use super::gf256::gf_mul;
use super::{fail, Cursor, M2Error, M2ErrorCode, M2Result, STATUS};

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

pub fn read_qvsh(bytes: &[u8]) -> M2Result<QvshResult<'_>> {
    if bytes.len() != BYTES {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let mut reader = Cursor::new(bytes, BYTES)?;
    reader.expect(b"QVSH")?;
    if reader.u16()? != 1 || reader.u16()? != 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let coordinate = reader.u8()?;
    if coordinate == 0 {
        return fail(M2ErrorCode::FormatInvalid);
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
    .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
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
    random_bytes: impl FnOnce(&mut [u8]) -> M2Result<()>,
) -> M2Result<Vec<Zeroizing<[u8; BYTES]>>> {
    if threshold < 2 || threshold >= share_count {
        return fail(M2ErrorCode::FormatInvalid);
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
