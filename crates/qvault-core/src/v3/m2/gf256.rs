//! GF(2^8) arithmetic shared by the readers and writers: the AES field (0x1b) for
//! Shamir shares and the RFC 5510 field (0x1d) for erasure fragments.
//! `invert_matrix` and `generator_matrix` work on public coordinates only.

use super::{M2Error, M2ErrorCode, M2Result};

// Branch-free on both operands: masks replace the tests on secret bits. This is constant-flow in the
// source, not a constant-time claim: the compiler and the processor are not controlled here.
pub(super) fn gf_mul(left: u8, right: u8, reduction: u8) -> u8 {
    let mut a = left;
    let mut b = right;
    let mut result = 0_u8;
    for _ in 0..8 {
        result ^= a & 0_u8.wrapping_sub(b & 1);
        let high = a >> 7;
        a = (a << 1) ^ (reduction & 0_u8.wrapping_sub(high));
        b >>= 1;
    }
    result
}

pub(super) fn gf_pow(value: u8, exponent: usize, reduction: u8) -> u8 {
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

pub(super) fn invert_matrix(input: &[Vec<u8>], reduction: u8) -> M2Result<Vec<Vec<u8>>> {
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

pub(super) fn generator_matrix(
    recovery_count: usize,
    fragment_count: usize,
) -> M2Result<Vec<Vec<u8>>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    // The branching definition this replaced, kept as the reference for an exhaustive comparison.
    fn gf_mul_branching(left: u8, right: u8, reduction: u8) -> u8 {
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

    #[test]
    fn branch_free_gf_mul_equals_the_branching_definition_for_every_pair_in_both_fields() {
        for reduction in [0x1b_u8, 0x1d] {
            for left in 0..=255_u8 {
                for right in 0..=255_u8 {
                    assert_eq!(
                        gf_mul(left, right, reduction),
                        gf_mul_branching(left, right, reduction),
                        "{left:#04x} * {right:#04x} with {reduction:#04x}"
                    );
                }
            }
        }
        // Spot values fixed by the field definitions (FIPS 197 for 0x1b; RFC 5510 for 0x1d).
        assert_eq!(gf_mul(0x57, 0x83, 0x1b), 0xc1);
        assert_eq!(gf_mul(0x80, 0x02, 0x1d), 0x1d);
    }

    #[test]
    fn inverse_by_the_public_exponent_still_inverts_every_nonzero_element() {
        for reduction in [0x1b_u8, 0x1d] {
            for value in 1..=255_u8 {
                assert_eq!(gf_mul(value, gf_pow(value, 254, reduction), reduction), 1);
            }
        }
    }
}
