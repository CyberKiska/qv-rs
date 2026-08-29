use super::{
    fail, read_qvic, usize_length, Cursor, M2Error, M2ErrorCode, M2Result, QvicResult, STATUS,
};

pub const HEADER_BYTES: usize = 16;
pub const WIRE_MAXIMUM_BYTES: u64 = 8_659_898_445;
pub const LOCAL_MAXIMUM_BYTES: usize = 17 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvctResult<'a> {
    pub conforming_bytes_enabled: bool,
    pub disclosure: &'static str,
    pub disclosure_floor_evaluated: bool,
    pub inner: QvicResult<'a>,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub standalone_framing_validated: bool,
    pub status: &'static str,
}

pub fn read_qvct(bytes: &[u8]) -> M2Result<QvctResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let generation = reader.u16()?;
    let flags = reader.u16()?;
    let inner_length = reader.u64()?;
    let total = (HEADER_BYTES as u64)
        .checked_add(inner_length)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if inner_length > 8_659_898_429 || total > WIRE_MAXIMUM_BYTES {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if magic != b"QVCT"
        || generation != 3
        || flags != 0
        || inner_length == 0
        || total != bytes.len() as u64
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let inner_bytes = reader.bytes(usize_length(inner_length, 8_659_898_429)?)?;
    reader.exhausted()?;
    Ok(QvctResult {
        conforming_bytes_enabled: false,
        disclosure: "complete-inner-capsule-public",
        disclosure_floor_evaluated: false,
        inner: read_qvic(inner_bytes)?,
        operationally_enabled: false,
        production_eligible: false,
        release_eligible: false,
        standalone_framing_validated: true,
        status: STATUS,
    })
}
