use super::{DecoderErrorCode, DecoderLimits, DecoderResult};

const JAVASCRIPT_MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

fn resource_limit<T>() -> DecoderResult<T> {
    Err(DecoderErrorCode::ResourceLimit.into())
}

fn format_invalid<T>() -> DecoderResult<T> {
    Err(DecoderErrorCode::FormatInvalid.into())
}

pub fn checked_add_unsigned(left: u64, right: u64, maximum: u64) -> DecoderResult<u64> {
    let value = left
        .checked_add(right)
        .ok_or_else(|| super::DecoderError::new(DecoderErrorCode::ResourceLimit))?;
    if value > maximum {
        return resource_limit();
    }
    Ok(value)
}

pub fn checked_multiply_unsigned(left: u64, right: u64, maximum: u64) -> DecoderResult<u64> {
    let value = left
        .checked_mul(right)
        .ok_or_else(|| super::DecoderError::new(DecoderErrorCode::ResourceLimit))?;
    if value > maximum {
        return resource_limit();
    }
    Ok(value)
}

pub struct BoundedReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> BoundedReader<'a> {
    pub fn new(bytes: &'a [u8]) -> DecoderResult<Self> {
        Self::with_maximum_bytes(
            bytes,
            DecoderLimits::PROPOSED_DISABLED.binary_control_region_maximum_bytes,
        )
    }

    pub fn with_maximum_bytes(bytes: &'a [u8], maximum_bytes: usize) -> DecoderResult<Self> {
        if maximum_bytes > DecoderLimits::PROPOSED_DISABLED.binary_control_region_maximum_bytes
            || bytes.len() > maximum_bytes
        {
            return resource_limit();
        }
        Ok(Self { bytes, offset: 0 })
    }

    pub const fn byte_length(&self) -> usize {
        self.bytes.len()
    }

    pub const fn offset(&self) -> usize {
        self.offset
    }

    pub const fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn read_unsigned(&mut self, width: usize) -> DecoderResult<u64> {
        if width > self.remaining() {
            return format_invalid();
        }
        let mut value = 0_u64;
        for byte in &self.bytes[self.offset..self.offset + width] {
            value = (value << 8) | u64::from(*byte);
        }
        self.offset += width;
        Ok(value)
    }

    pub fn read_u8(&mut self) -> DecoderResult<u8> {
        Ok(self.read_unsigned(1)? as u8)
    }

    pub fn read_u16_be(&mut self) -> DecoderResult<u16> {
        Ok(self.read_unsigned(2)? as u16)
    }

    pub fn read_u32_be(&mut self) -> DecoderResult<u32> {
        Ok(self.read_unsigned(4)? as u32)
    }

    pub fn read_u64_be(&mut self) -> DecoderResult<u64> {
        self.read_unsigned(8)
    }

    pub fn read_bounded_length_u64_be(&mut self, maximum: u64) -> DecoderResult<usize> {
        let value = self.read_u64_be()?;
        if value > maximum || value > JAVASCRIPT_MAX_SAFE_INTEGER {
            return resource_limit();
        }
        let narrowed = usize::try_from(value)
            .map_err(|_| super::DecoderError::new(DecoderErrorCode::ResourceLimit))?;
        if narrowed > self.remaining() {
            return format_invalid();
        }
        Ok(narrowed)
    }

    pub fn read_bytes(&mut self, byte_length: usize) -> DecoderResult<&'a [u8]> {
        if byte_length > self.remaining() {
            return format_invalid();
        }
        let start = self.offset;
        self.offset += byte_length;
        Ok(&self.bytes[start..self.offset])
    }

    pub fn read_length_prefixed_bytes_u64_be(&mut self, maximum: u64) -> DecoderResult<&'a [u8]> {
        let byte_length = self.read_bounded_length_u64_be(maximum)?;
        self.read_bytes(byte_length)
    }

    pub fn read_expected_bytes(&mut self, expected: &[u8]) -> DecoderResult<&'a [u8]> {
        let actual = self.read_bytes(expected.len())?;
        let difference = actual
            .iter()
            .zip(expected)
            .fold(0_u8, |result, (left, right)| result | (left ^ right));
        if difference != 0 {
            return format_invalid();
        }
        Ok(actual)
    }

    pub fn read_supported_generation_u16_be(
        &mut self,
        supported_generation: u16,
    ) -> DecoderResult<u16> {
        let actual = self.read_u16_be()?;
        if actual != supported_generation {
            return Err(DecoderErrorCode::UnsupportedGeneration.into());
        }
        Ok(actual)
    }

    pub fn assert_exhausted(&self) -> DecoderResult<()> {
        if self.remaining() != 0 {
            return format_invalid();
        }
        Ok(())
    }
}
