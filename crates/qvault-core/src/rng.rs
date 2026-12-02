use zeroize::Zeroizing;

use crate::error::{coded, QvCode, Result};

pub(crate) fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|error| {
        coded(
            QvCode::EntropyFailed,
            format!("OS randomness is unavailable: {error}"),
        )
    })
}

pub(crate) fn secret_random_array<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    fill_random(bytes.as_mut())?;
    Ok(bytes)
}
