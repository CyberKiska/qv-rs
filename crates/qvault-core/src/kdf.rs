use zeroize::Zeroizing;

use crate::error::{err, Result};

pub fn kmac256(
    key: &[u8],
    message: &[u8],
    output_len: usize,
    customization: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    qvault_openssl_provider::kmac256(key, message, output_len, customization.as_bytes())
        .map_err(|error| err(format!("KMAC256 provider failure: {error}")))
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
            r#"aes = { version = "=0.9.4", default-features = false, features = ["zeroize"] }"#,
            r#"aes-gcm = { version = "=0.11.1", default-features = false, features = ["aes", "alloc", "zeroize"] }"#,
            r#"fips203 = { version = "=0.5.0", default-features = false, features = ["ml-kem-1024"] }"#,
            r#"ghash = { version = "=0.6.0", default-features = false, features = ["zeroize"] }"#,
            r#"openssl-sys = { version = "=0.9.118" }"#,
            r#"openssl = { version = "=0.10.82", default-features = false }"#,
            r#"sha3 = { version = "=0.12.0", default-features = false, features = ["zeroize"] }"#,
            r#"qvault-openssl-provider = { path = "crates/qvault-openssl-provider", version = "=3.1.0-rc.1" }"#,
        ] {
            assert!(
                manifest.contains(required),
                "missing exact M2 crypto pin: {required}"
            );
        }
    }
}
