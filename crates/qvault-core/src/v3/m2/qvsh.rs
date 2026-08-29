use crate::v3::digest::{digest_hash_frame, HashField, HashFieldValue, RECOVERY_SHARE_ID};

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
