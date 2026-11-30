use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

use super::{fail, M2Error, M2ErrorCode, M2Result};

pub const READ_MAXIMUM_BYTES: usize = 1_048_576;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteSourceError;

impl std::fmt::Display for ByteSourceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("exploratory immutable byte source read failed")
    }
}

impl std::error::Error for ByteSourceError {}

pub trait ExploratoryImmutableByteSource {
    /// The declared immutable length. Both length and bytes must remain fixed
    /// for the complete operation using this source.
    fn total_byte_length(&self) -> u64;
    /// Performs one positional read. A successful in-range read must fill the
    /// requested output exactly; implementations must not panic.
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError>;
}

pub(crate) fn check_cancelled(cancel: &mut impl FnMut() -> bool) -> M2Result<()> {
    if cancel() {
        return fail(M2ErrorCode::Cancelled);
    }
    Ok(())
}

pub(crate) fn read_exact_at<S: ExploratoryImmutableByteSource + ?Sized>(
    source: &mut S,
    offset: u64,
    output: &mut [u8],
    cancel: &mut impl FnMut() -> bool,
) -> M2Result<()> {
    check_cancelled(cancel)?;
    if output.is_empty() || output.len() > READ_MAXIMUM_BYTES {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let end = offset
        .checked_add(
            u64::try_from(output.len()).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    let declared_length = source.total_byte_length();
    if end > declared_length {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let read_result = source.read_at(offset, output);
    let validated = (|| {
        check_cancelled(cancel)?;
        if source.total_byte_length() != declared_length {
            return fail(M2ErrorCode::StagingFailed);
        }
        if read_result.map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))? != output.len() {
            return fail(M2ErrorCode::StagingFailed);
        }
        Ok(())
    })();
    if validated.is_err() {
        output.zeroize();
    }
    validated
}

/// Hashes the complete source in bounded chunks and clears the read buffer on every exit.
pub fn sha3_512_source<S: ExploratoryImmutableByteSource + ?Sized>(
    source: &mut S,
    cancel: &mut impl FnMut() -> bool,
) -> M2Result<[u8; 64]> {
    let declared_length = source.total_byte_length();
    let mut hasher = Sha3_512::new();
    let chunk_size = declared_length.min(READ_MAXIMUM_BYTES as u64) as usize;
    let mut chunk = Zeroizing::new(vec![0_u8; chunk_size]);
    let mut offset = 0_u64;
    while offset < declared_length {
        if source.total_byte_length() != declared_length {
            return fail(M2ErrorCode::StagingFailed);
        }
        let remaining = declared_length
            .checked_sub(offset)
            .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
        let count = usize::try_from(remaining.min(READ_MAXIMUM_BYTES as u64))
            .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
        read_exact_at(source, offset, &mut chunk[..count], cancel)?;
        hasher.update(&chunk[..count]);
        chunk[..count].zeroize();
        offset = offset
            .checked_add(count as u64)
            .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    }
    check_cancelled(cancel)?;
    if source.total_byte_length() != declared_length {
        return fail(M2ErrorCode::StagingFailed);
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    struct TestSource<'a> {
        bytes: &'a [u8],
        fail_after_write: bool,
    }

    impl ExploratoryImmutableByteSource for TestSource<'_> {
        fn total_byte_length(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
            assert!(output.len() <= READ_MAXIMUM_BYTES);
            let start = offset as usize;
            output.copy_from_slice(&self.bytes[start..start + output.len()]);
            if self.fail_after_write {
                Err(ByteSourceError)
            } else {
                Ok(output.len())
            }
        }
    }

    #[test]
    fn complete_source_hash_covers_the_short_final_chunk() {
        let mut bytes = vec![0x5a; READ_MAXIMUM_BYTES + 13];
        bytes[READ_MAXIMUM_BYTES..].fill(0x2a);
        let mut source = TestSource {
            bytes: &bytes,
            fail_after_write: false,
        };
        assert_eq!(
            sha3_512_source(&mut source, &mut || false).unwrap(),
            crate::hash::sha3_512(&bytes)
        );
    }

    #[test]
    fn wipes_partial_output_on_source_error_and_post_read_cancellation() {
        let mut source = TestSource {
            bytes: &[0x5a; 8],
            fail_after_write: true,
        };
        let mut output = [0xa5; 8];
        let error = read_exact_at(&mut source, 0, &mut output, &mut || false).unwrap_err();
        assert_eq!(error.code(), M2ErrorCode::StagingFailed);
        assert_eq!(output, [0_u8; 8]);

        source.fail_after_write = false;
        output.fill(0xa5);
        let cancellation_checks = Cell::new(0_u8);
        let error = read_exact_at(&mut source, 0, &mut output, &mut || {
            cancellation_checks.set(cancellation_checks.get() + 1);
            cancellation_checks.get() == 2
        })
        .unwrap_err();
        assert_eq!(error.code(), M2ErrorCode::Cancelled);
        assert_eq!(output, [0_u8; 8]);
    }
}
