use crate::digest::{digest_hash_frame, HashField, HashFieldValue, PAYLOAD_FRAGMENT_ID};

use super::gf256::{generator_matrix, gf_mul};
use super::{fail, usize_length, CarrierError, CarrierErrorCode, CarrierResult, Cursor, STATUS};

pub const HEADER_BYTES: usize = 36;
pub const SYMBOL_BYTES: u32 = 4_096;
pub const PROFILE_ID: &str = "QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1";
pub const WIRE_MAXIMUM_BYTES: u64 = 8_590_659_620;
pub const LOCAL_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
/// The in-memory writer's bounds, equal to the JavaScript writer's: one fragment frame and
/// all fragment bodies together.
const WRITE_FRAME_MAXIMUM_BYTES: usize = 1024 * 1024;
const WRITE_RETAINED_MAXIMUM_BYTES: usize = 9 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvfrResult<'a> {
    pub block_count: u64,
    pub body: &'a [u8],
    pub conforming_bytes_enabled: bool,
    pub fragment_count: u8,
    pub fragment_digest: [u8; 64],
    pub fragment_index: u8,
    pub operationally_enabled: bool,
    pub original_length: u64,
    pub production_eligible: bool,
    pub recovery_count: u8,
    pub release_eligible: bool,
    pub status: &'static str,
}

pub fn read_qvfr(bytes: &[u8]) -> CarrierResult<QvfrResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let version = reader.u16()?;
    let flags = reader.u16()?;
    let suite = reader.u16()?;
    let fragment_index = reader.u8()?;
    let recovery_count = reader.u8()?;
    let fragment_count = reader.u8()?;
    let symbol_bits = reader.u8()?;
    let reserved = reader.u16()?;
    let symbol_bytes = reader.u32()?;
    let original_length = reader.u64()?;
    let block_count = reader.u64()?;
    if original_length > 17_181_311_000 || block_count > 2_097_329 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let body_length = block_count
        .checked_mul(u64::from(SYMBOL_BYTES))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let total = (HEADER_BYTES as u64)
        .checked_add(body_length)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if total > WIRE_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if magic != b"QVFR"
        || version != 1
        || flags != 0
        || suite != 1
        || symbol_bits != 8
        || reserved != 0
        || symbol_bytes != SYMBOL_BYTES
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if original_length == 0
        || recovery_count < 2
        || recovery_count >= fragment_count
        || fragment_count < 3
        || fragment_index >= fragment_count
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let source_block = u64::from(recovery_count) * u64::from(SYMBOL_BYTES);
    let expected_blocks = original_length
        .checked_add(source_block - 1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?
        / source_block;
    if block_count != expected_blocks || total != bytes.len() as u64 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let body = reader.bytes(usize_length(body_length, WIRE_MAXIMUM_BYTES)?)?;
    reader.exhausted()?;
    let digest = digest_hash_frame(
        PAYLOAD_FRAGMENT_ID,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId(PROFILE_ID),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Uint64(u64::from(fragment_index)),
            },
            HashField {
                id: 3,
                value: HashFieldValue::Uint64(total),
            },
            HashField {
                id: 4,
                value: HashFieldValue::Octets(bytes),
            },
        ],
    )
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    Ok(QvfrResult {
        block_count,
        body,
        conforming_bytes_enabled: false,
        fragment_count,
        fragment_digest: digest,
        fragment_index,
        operationally_enabled: false,
        original_length,
        production_eligible: false,
        recovery_count,
        release_eligible: false,
        status: STATUS,
    })
}

/// Encode one source into `fragment_count` systematic RFC 5510 fragments of which any
/// `recovery_count` recover it. The source is read as zero-padded 4096-byte symbols, k per
/// block. Every frame is read back before it is returned.
pub fn write_qvfr_set(
    source: &[u8],
    recovery_count: u8,
    fragment_count: u8,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<Vec<Vec<u8>>> {
    if recovery_count < 2 || recovery_count >= fragment_count || source.is_empty() {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let symbol = SYMBOL_BYTES as usize;
    let recovery = usize::from(recovery_count);
    let fragments = usize::from(fragment_count);
    let block_count = source.len().div_ceil(recovery * symbol);
    let body_bytes = block_count * symbol;
    if source.len() > LOCAL_MAXIMUM_BYTES
        || HEADER_BYTES + body_bytes > WRITE_FRAME_MAXIMUM_BYTES
        || body_bytes * fragments > WRITE_RETAINED_MAXIMUM_BYTES
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let generator = generator_matrix(recovery, fragments)?;
    let mut output = Vec::with_capacity(fragments);
    for (fragment_index, index_byte) in (0..fragment_count).enumerate() {
        let mut frame = vec![0_u8; HEADER_BYTES + body_bytes];
        frame[..4].copy_from_slice(b"QVFR");
        frame[4..6].copy_from_slice(&1_u16.to_be_bytes());
        frame[8..10].copy_from_slice(&1_u16.to_be_bytes());
        frame[10] = index_byte;
        frame[11] = recovery_count;
        frame[12] = fragment_count;
        frame[13] = 8;
        frame[16..20].copy_from_slice(&SYMBOL_BYTES.to_be_bytes());
        frame[20..28].copy_from_slice(&(source.len() as u64).to_be_bytes());
        frame[28..36].copy_from_slice(&(block_count as u64).to_be_bytes());
        for (block, body) in frame[HEADER_BYTES..].chunks_exact_mut(symbol).enumerate() {
            if cancel() {
                return fail(CarrierErrorCode::Cancelled);
            }
            for (offset, output_byte) in body.iter_mut().enumerate() {
                let mut value = 0_u8;
                for (symbol_index, row) in generator.iter().enumerate() {
                    let source_offset = (block * recovery + symbol_index) * symbol + offset;
                    let byte = source.get(source_offset).copied().unwrap_or(0);
                    value ^= gf_mul(byte, row[fragment_index], 0x1d);
                }
                *output_byte = value;
            }
        }
        read_qvfr(&frame)?;
        output.push(frame);
    }
    Ok(output)
}

pub(crate) fn fragment_hasher(
    fragment_index: u8,
    total_length: u64,
) -> CarrierResult<sha3::Sha3_512> {
    use crate::digest::encode_hash_frame;
    use sha3::{Digest, Sha3_512};
    let mut prefix = encode_hash_frame(
        PAYLOAD_FRAGMENT_ID,
        &[
            HashField {
                id: 1,
                value: HashFieldValue::AsciiId(PROFILE_ID),
            },
            HashField {
                id: 2,
                value: HashFieldValue::Uint64(u64::from(fragment_index)),
            },
            HashField {
                id: 3,
                value: HashFieldValue::Uint64(total_length),
            },
            HashField {
                id: 4,
                value: HashFieldValue::Octets(&[]),
            },
        ],
    )
    .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let length_offset = prefix
        .len()
        .checked_sub(8)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    prefix[length_offset..].copy_from_slice(&(total_length).to_be_bytes());
    let mut hasher = Sha3_512::new();
    hasher.update(&prefix);
    Ok(hasher)
}

/// Stream each systematic or parity fragment of the encrypted QVPL using the canonical generator.
pub(crate) fn write_large_audit_fragments<W: std::io::Write>(
    payload: &mut impl std::io::Read,
    length: u64,
    recovery_count: u8,
    outputs: &mut [W],
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<Vec<([u8; 64], u64)>> {
    use sha3::Digest;
    if !(1..=1_100_000_000).contains(&length) {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let k = usize::from(recovery_count);
    let n = outputs.len();
    if !(2..16).contains(&k) || !(k + 1..=16).contains(&n) {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let symbol = SYMBOL_BYTES as usize;
    let blocks = length.div_ceil(u64::from(recovery_count) * u64::from(SYMBOL_BYTES));
    let fragment_bytes = HEADER_BYTES as u64 + blocks * u64::from(SYMBOL_BYTES);
    let io = |_| CarrierError::new(CarrierErrorCode::StagingFailed);
    let mut hashers = Vec::with_capacity(n);
    for (i, out) in outputs.iter_mut().enumerate() {
        let mut header = [0; HEADER_BYTES];
        header[..4].copy_from_slice(b"QVFR");
        header[4..6].copy_from_slice(&1u16.to_be_bytes());
        header[8..10].copy_from_slice(&1u16.to_be_bytes());
        header[10..14].copy_from_slice(&[i as u8, recovery_count, n as u8, 8]);
        header[16..20].copy_from_slice(&SYMBOL_BYTES.to_be_bytes());
        header[20..28].copy_from_slice(&length.to_be_bytes());
        header[28..36].copy_from_slice(&blocks.to_be_bytes());
        let mut hash = fragment_hasher(i as u8, fragment_bytes)?;
        hash.update(header);
        out.write_all(&header).map_err(io)?;
        hashers.push(hash);
    }
    let matrix = generator_matrix(k, n)?;
    let mut stripe = vec![0_u8; k * symbol];
    let mut parity = vec![0_u8; symbol];
    let mut left = length;
    while left != 0 {
        if cancel() {
            return fail(CarrierErrorCode::Cancelled);
        }
        let n = left.min(stripe.len() as u64) as usize;
        payload.read_exact(&mut stripe[..n]).map_err(io)?;
        stripe[n..].fill(0);
        for (index, (out, hash)) in outputs.iter_mut().zip(&mut hashers).enumerate() {
            let part = if index < k {
                &stripe[index * symbol..(index + 1) * symbol]
            } else {
                parity.fill(0);
                for (input, row) in stripe.chunks_exact(symbol).zip(&matrix) {
                    for (dst, byte) in parity.iter_mut().zip(input) {
                        *dst ^= gf_mul(*byte, row[index], 0x1d);
                    }
                }
                &parity
            };
            out.write_all(part).map_err(io)?;
            hash.update(part);
        }
        left -= n as u64;
    }
    if payload.read(&mut [0; 1]).map_err(io)? != 0 {
        return fail(CarrierErrorCode::FixityFailed);
    }
    Ok(hashers
        .into_iter()
        .map(|hash| (hash.finalize().into(), fragment_bytes))
        .collect())
}
