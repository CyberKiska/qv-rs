use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bytes::timing_safe_equal;
use crate::error::{err, Result};
use crate::hash::sha3_256;
use crate::qenc::metadata::DomainStrings;

pub const AES_KEY_SIZE: usize = 32;
pub const KDF_SALT_SIZE: usize = 16;
pub const KMAC256_DEFAULT_DKLEN: usize = 32;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeys {
    pub kraw: [u8; 32],
    pub kenc: [u8; 32],
    pub kiv: [u8; 32],
}

pub fn kmac256(
    key: &[u8],
    message: &[u8],
    output_len: usize,
    customization: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    qvault_openssl_provider::kmac256(key, message, output_len, customization.as_bytes())
        .map_err(|error| err(format!("KMAC256 provider failure: {error}")))
}

pub fn derive_key_with_kmac(
    shared_secret: &[u8],
    salt: &[u8],
    meta_bytes: &[u8],
    domain_strings: &DomainStrings,
) -> Result<DerivedKeys> {
    if salt.len() != KDF_SALT_SIZE {
        return Err(err(format!("KMAC KDF salt must be {KDF_SALT_SIZE} bytes")));
    }
    if domain_strings.kdf.is_empty() {
        return Err(err("KMAC KDF customization domain is required"));
    }
    if domain_strings.kenc.is_empty() {
        return Err(err("KMAC Kenc customization domain is required"));
    }
    if domain_strings.kiv.is_empty() {
        return Err(err("KMAC Kiv customization domain is required"));
    }
    if domain_strings.kdf == domain_strings.kenc
        || domain_strings.kdf == domain_strings.kiv
        || domain_strings.kdf == domain_strings.iv
        || domain_strings.kenc == domain_strings.kiv
        || domain_strings.kenc == domain_strings.iv
        || domain_strings.kiv == domain_strings.iv
    {
        return Err(err("KMAC customization domains must be distinct"));
    }

    let mut message = Zeroizing::new(Vec::with_capacity(salt.len() + meta_bytes.len()));
    message.extend_from_slice(salt);
    message.extend_from_slice(meta_bytes);

    let kraw = to_fixed_32(kmac256(
        shared_secret,
        &message,
        KMAC256_DEFAULT_DKLEN,
        &domain_strings.kdf,
    )?)?;
    let kenc = to_fixed_32(kmac256(
        kraw.as_slice(),
        &[1],
        AES_KEY_SIZE,
        &domain_strings.kenc,
    )?)?;
    let kiv = to_fixed_32(kmac256(
        kraw.as_slice(),
        &[2],
        AES_KEY_SIZE,
        &domain_strings.kiv,
    )?)?;

    Ok(DerivedKeys {
        kraw: *kraw,
        kenc: *kenc,
        kiv: *kiv,
    })
}

pub fn compute_key_commitment(kenc: &[u8; 32]) -> [u8; 32] {
    sha3_256(kenc)
}

pub fn verify_key_commitment(kenc: &[u8; 32], expected_commitment: &[u8; 32]) -> bool {
    let computed = compute_key_commitment(kenc);
    timing_safe_equal(&computed, expected_commitment)
}

fn to_fixed_32(bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
    if bytes.len() != 32 {
        return Err(err("Expected 32-byte KMAC output"));
    }
    let mut fixed = Zeroizing::new([0_u8; 32]);
    fixed.copy_from_slice(bytes.as_slice());
    Ok(fixed)
}

#[cfg(test)]
mod tests {
    #[test]
    fn kmac_provider_build_and_runtime_pins_match() {
        assert_eq!(
            qvault_openssl_provider::reviewed_source_sha256(),
            qvault_openssl_provider::EXPECTED_OPENSSL_SOURCE_SHA256
        );
        assert_eq!(
            qvault_openssl_provider::configured_openssl_version_number(),
            qvault_openssl_provider::EXPECTED_OPENSSL_BUILD_VERSION_NUMBER
        );
        assert_eq!(
            qvault_openssl_provider::runtime_version_number(),
            qvault_openssl_provider::EXPECTED_OPENSSL_RUNTIME_VERSION
        );
    }

    #[test]
    fn no_vendored_openssl_source_is_in_the_build() {
        // The reviewed OpenSSL is linked from third_party/openssl; a vendored
        // build enabled anywhere in the graph would put openssl-src here.
        let lock = include_str!("../../../Cargo.lock");
        assert!(!lock.contains("name = \"openssl-src\""));
    }

    #[test]
    fn reviewed_m2_crypto_dependencies_are_exact_pinned_with_required_features() {
        let manifest = include_str!("../../../Cargo.toml");
        for required in [
            r#"aes = { version = "=0.9.2", default-features = false, features = ["zeroize"] }"#,
            r#"aes-gcm = { version = "=0.11.0", default-features = false, features = ["aes", "alloc", "zeroize"] }"#,
            r#"fips203 = { version = "=0.4.3", default-features = false, features = ["ml-kem-1024"] }"#,
            r#"ghash = { version = "=0.6.0", default-features = false, features = ["zeroize"] }"#,
            r#"openssl-sys = { version = "=0.9.117" }"#,
            r#"openssl = { version = "=0.10.81", default-features = false }"#,
            r#"sha3 = { version = "=0.12.0", default-features = false, features = ["zeroize"] }"#,
            r#"qvault-openssl-provider = { path = "crates/qvault-openssl-provider", version = "=0.3.0" }"#,
        ] {
            assert!(
                manifest.contains(required),
                "missing exact M2 crypto pin: {required}"
            );
        }
    }
}
