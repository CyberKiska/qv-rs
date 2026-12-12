//! Resource admission from public file lengths. These bounds do not grant release authority.
use super::{fail, CarrierErrorCode, CarrierResult};

pub const ORDINARY_BATCH_BYTES: u64 = 64 * 1024 * 1024;
pub const LARGE_CARRIER_BYTES: u64 = 1_073_768_068;
const MAXIMUM_FRAMED_BYTES: u64 = 1_100_000_000;
const MAXIMUM_ENTRY_BYTES: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LargeRecoveryAdmission {
    count: usize,
    total_input: u64,
    largest_input: u64,
    framed_bytes: u64,
    work_units: u64,
    spool_bytes: u64,
}

fn encrypted_length(bytes: u64) -> u64 {
    bytes + 24 * bytes.div_ceil(1_048_576)
}

impl LargeRecoveryAdmission {
    pub fn from_lengths(lengths: &[u64]) -> CarrierResult<Self> {
        if !(1..=16).contains(&lengths.len())
            || lengths
                .iter()
                .any(|size| !(1..=LARGE_CARRIER_BYTES).contains(size))
        {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        // At most 16 admitted u32-sized inputs. All intermediate products fit in u64.
        let count = lengths.len();
        let total_input = lengths.iter().sum::<u64>();
        let largest_input = *lengths.iter().max().expect("nonempty admitted list");
        let framed_bytes = total_input.min(MAXIMUM_FRAMED_BYTES);
        let k = (count as u64).min(15);
        let work_units = (framed_bytes + k * 4096 - 1) * count as u64 + 2 * k.pow(3);
        let spool_bytes = lengths.iter().map(|n| encrypted_length(*n)).sum::<u64>()
            + 2 * encrypted_length(framed_bytes);
        Ok(Self {
            count,
            total_input,
            largest_input,
            framed_bytes,
            work_units,
            spool_bytes,
        })
    }

    pub fn maximum_entry_bytes(self) -> u64 {
        self.framed_bytes.min(MAXIMUM_ENTRY_BYTES)
    }
    pub fn maximum_work_units(self) -> u64 {
        self.work_units
    }
    pub fn maximum_store_count(self) -> usize {
        self.count + 2
    }
    pub fn maximum_store_bytes(self) -> u64 {
        encrypted_length(self.framed_bytes.max(self.largest_input))
    }
    pub fn maximum_spool_bytes(self) -> u64 {
        self.spool_bytes
    }
    pub fn required_free_bytes(self, restore: bool) -> u64 {
        self.spool_bytes
            + if restore {
                self.maximum_entry_bytes()
            } else {
                0
            }
    }
}

/// Former callers supply the fragment ceiling directly and retain the original profile.
#[derive(Clone, Copy)]
pub struct RecoveryResourceLimits {
    pub(crate) fragment: u64,
    pub(crate) large: Option<LargeRecoveryAdmission>,
}

impl From<u64> for RecoveryResourceLimits {
    fn from(fragment: u64) -> Self {
        Self {
            fragment,
            large: None,
        }
    }
}

impl From<LargeRecoveryAdmission> for RecoveryResourceLimits {
    fn from(admission: LargeRecoveryAdmission) -> Self {
        Self {
            fragment: admission.largest_input,
            large: Some(admission),
        }
    }
}

impl RecoveryResourceLimits {
    pub(crate) fn carrier(self) -> u64 {
        self.large
            .map_or(super::qvcs::LOCAL_MAXIMUM_BYTES as u64, |a| a.largest_input)
    }
    pub(crate) fn reconstructed(self) -> u64 {
        self.large.map_or(17 * 1024 * 1024, |a| a.framed_bytes)
    }
    pub(crate) fn representation(self) -> u64 {
        self.large
            .map_or(super::qvrp::ADVERTISED_TOTAL_MAXIMUM_BYTES, |a| {
                a.framed_bytes
            })
    }
    pub(crate) fn entries(self) -> u64 {
        self.large.map_or(
            super::qvrp::ADVERTISED_AGGREGATE_ENTRY_MAXIMUM_BYTES,
            LargeRecoveryAdmission::maximum_entry_bytes,
        )
    }
    pub(crate) fn check_batch(
        self,
        sources: &[&mut dyn super::ImmutableByteSource],
    ) -> CarrierResult<()> {
        if self.large.is_none() {
            let mut remaining = ORDINARY_BATCH_BYTES;
            for source in sources {
                let size = source.total_byte_length();
                if size > self.carrier() || size > remaining {
                    return fail(CarrierErrorCode::ResourceLimit);
                }
                remaining -= size;
            }
        }
        if let Some(admission) = self.large {
            if sources.len() > admission.count {
                return fail(CarrierErrorCode::ResourceLimit);
            }
            let mut remaining = admission.total_input;
            for source in sources {
                let length = source.total_byte_length();
                if !(1..=admission.largest_input).contains(&length) || length > remaining {
                    return fail(CarrierErrorCode::ResourceLimit);
                }
                remaining -= length;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_bounds_use_separate_rounding_and_hard_product_caps() {
        for n in 1..=16 {
            for length in [1, 1_048_575, 1_048_576, 1_048_577, LARGE_CARRIER_BYTES] {
                let a = LargeRecoveryAdmission::from_lengths(&vec![length; n]).unwrap();
                let q = (n as u64 * length).min(1_100_000_000);
                let k = n.min(15) as u64;
                assert_eq!(a.maximum_store_count(), n + 2);
                assert_eq!(
                    a.maximum_work_units(),
                    (q + k * 4096 - 1) * n as u64 + 2 * k.pow(3)
                );
                assert_eq!(
                    a.maximum_spool_bytes(),
                    n as u64 * encrypted_length(length) + 2 * encrypted_length(q)
                );
                assert_eq!(
                    a.required_free_bytes(true) - a.required_free_bytes(false),
                    q.min(1_000_000_000)
                );
            }
        }
        for bad in [
            vec![],
            vec![1; 17],
            vec![0],
            vec![LARGE_CARRIER_BYTES + 1],
            vec![u64::MAX, 1],
        ] {
            assert_eq!(
                LargeRecoveryAdmission::from_lengths(&bad)
                    .unwrap_err()
                    .code(),
                CarrierErrorCode::ResourceLimit
            );
        }
    }
}
