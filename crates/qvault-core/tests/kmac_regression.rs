use anyhow::Result;

use qvault_core::kdf::kmac256;

#[test]
fn kmac_wrapper_matches_qv_hotfix_vectors() -> Result<()> {
    let key = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let message = b"Quantum Vault KMAC regression test";

    let out32 = kmac256(&key, message, 32, "quantum-vault:test:v2")?;
    let out8 = kmac256(&key, message, 8, "quantum-vault:test:v2")?;
    let out32_alt = kmac256(&key, message, 32, "quantum-vault:test:alt:v2")?;

    assert_eq!(
        hex::encode(&out32),
        "e4c32540bbeba9c4ada8e0b74df68e0dd9280181d1ee95cabe61a7f290a7253d"
    );
    assert_eq!(hex::encode(&out8), "166add657780655a");
    assert_eq!(
        hex::encode(&out32_alt),
        "e691cf1c1df8c2a55415532c0b1076e1891f11dc0af86c9cab46cc98485bbf88"
    );
    assert_ne!(out8.as_slice(), &out32[..8]);
    Ok(())
}
