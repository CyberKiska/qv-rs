use super::{fail, Cursor, M2Error, M2ErrorCode, M2Result, STATUS};

pub const HEADER_BYTES: usize = 1_668;
pub const OUTER_CORE_BYTES: usize = 1_636;
pub const RECORD_MAXIMUM_BYTES: usize = 1_048_576;
pub const RECORD_MAXIMUM_COUNT: usize = 12_288;
pub const WIRE_MAXIMUM_BYTES: u64 = 12_885_198_468;
pub const LOCAL_MAXIMUM_BYTES: usize = 17 * 1024 * 1024;
const PADDING_CAPACITIES: &[u64] = &[
    65_536,
    262_144,
    1_048_576,
    4_194_304,
    16_777_216,
    67_108_864,
    268_435_456,
    536_870_912,
    1_073_741_824,
    2_147_483_648,
    4_294_967_296,
    8_589_934_592,
    12_884_901_888,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvcsRecord<'a> {
    pub ciphertext: &'a [u8],
    pub index: u32,
    pub tag: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvcsResult<'a> {
    pub authenticated: bool,
    pub carrier_salt: &'a [u8],
    pub conforming_bytes_enabled: bool,
    pub header: &'a [u8],
    pub key_check: &'a [u8],
    pub ml_kem_1024_ciphertext: &'a [u8],
    pub operationally_enabled: bool,
    pub outer_core: &'a [u8],
    pub padded_plaintext_length: u64,
    pub padded_size_class_id: u16,
    pub plaintext_parsed: bool,
    pub production_eligible: bool,
    pub provider_calls: u64,
    pub records: Vec<QvcsRecord<'a>>,
    pub release_eligible: bool,
    pub standalone_framing_validated: bool,
    pub status: &'static str,
}

pub fn read_qvcs_structure(bytes: &[u8]) -> M2Result<QvcsResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let generation = reader.u16()?;
    let flags = reader.u16()?;
    let suite = reader.u16()?;
    let padded_size_class_id = reader.u16()?;
    let record_count = reader.u32()? as usize;
    let record_plaintext_maximum = reader.u32()? as usize;
    let padded_plaintext_length = reader.u64()?;
    let record_area_length = reader.u64()?;
    let total = (HEADER_BYTES as u64)
        .checked_add(record_area_length)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if record_count > RECORD_MAXIMUM_COUNT
        || padded_plaintext_length > 12_884_901_888
        || record_area_length > 12_885_196_800
        || total > WIRE_MAXIMUM_BYTES
    {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if magic != b"QVCS" || flags != 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    if generation != 3 {
        return fail(M2ErrorCode::UnsupportedGeneration);
    }
    if suite != 1 {
        return fail(M2ErrorCode::UnsupportedSuite);
    }
    let capacity = padded_size_class_id
        .checked_sub(1)
        .and_then(|index| PADDING_CAPACITIES.get(index as usize))
        .copied()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if record_count == 0
        || record_plaintext_maximum != RECORD_MAXIMUM_BYTES
        || padded_plaintext_length != capacity
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let expected_count = padded_plaintext_length
        .checked_add(RECORD_MAXIMUM_BYTES as u64 - 1)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?
        / RECORD_MAXIMUM_BYTES as u64;
    let expected_area = padded_plaintext_length
        .checked_add(
            (record_count as u64)
                .checked_mul(24)
                .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if record_count as u64 != expected_count
        || record_area_length != expected_area
        || total != bytes.len() as u64
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let ml_kem_1024_ciphertext = reader.bytes(1_568)?;
    let carrier_salt = reader.bytes(32)?;
    let key_check = reader.bytes(32)?;
    let mut records = Vec::with_capacity(record_count);
    for index in 0..record_count {
        let record_index = reader.u32()?;
        let ciphertext_length = reader.u32()? as usize;
        let expected_length = if index + 1 < record_count {
            RECORD_MAXIMUM_BYTES
        } else {
            usize::try_from(
                padded_plaintext_length - ((index as u64) * RECORD_MAXIMUM_BYTES as u64),
            )
            .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
        };
        if record_index != index as u32
            || ciphertext_length == 0
            || ciphertext_length > RECORD_MAXIMUM_BYTES
            || ciphertext_length != expected_length
        {
            return fail(M2ErrorCode::FormatInvalid);
        }
        records.push(QvcsRecord {
            ciphertext: reader.bytes(ciphertext_length)?,
            index: record_index,
            tag: reader.bytes(16)?,
        });
    }
    reader.exhausted()?;
    Ok(QvcsResult {
        authenticated: false,
        carrier_salt,
        conforming_bytes_enabled: false,
        header: &bytes[..HEADER_BYTES],
        key_check,
        ml_kem_1024_ciphertext,
        operationally_enabled: false,
        outer_core: &bytes[..OUTER_CORE_BYTES],
        padded_plaintext_length,
        padded_size_class_id,
        plaintext_parsed: false,
        production_eligible: false,
        provider_calls: 0,
        records,
        release_eligible: false,
        standalone_framing_validated: true,
        status: STATUS,
    })
}
