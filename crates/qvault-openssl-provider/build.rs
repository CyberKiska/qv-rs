use std::env;

const EXPECTED_OPENSSL_SOURCE_CRATE_VERSION: &str = "300.6.1+3.6.3";
const EXPECTED_OPENSSL_BUILD_VERSION_NUMBER: &str = "30600030";

fn main() {
    reject_non_vendored_build();

    let source_version = openssl_src::version();
    assert_eq!(
        source_version, EXPECTED_OPENSSL_SOURCE_CRATE_VERSION,
        "qvault-openssl-provider requires the reviewed vendored OpenSSL source release"
    );

    // `openssl-sys` declares `links = "openssl"` and emits `version_number`,
    // so Cargo exposes this metadata to this dependent build script. This
    // attests the OpenSSL headers/library configuration selected by that exact
    // build dependency. The runtime check in the adapter remains independent.
    let build_version = env::var("DEP_OPENSSL_VERSION_NUMBER")
        .expect("openssl-sys did not expose its links metadata version_number");
    assert!(
        build_version.eq_ignore_ascii_case(EXPECTED_OPENSSL_BUILD_VERSION_NUMBER),
        "qvault-openssl-provider requires OpenSSL build version {EXPECTED_OPENSSL_BUILD_VERSION_NUMBER}, got {build_version}"
    );

    println!("cargo:rustc-env=QV_OPENSSL_SOURCE_CRATE_VERSION={source_version}");
    println!("cargo:rustc-env=QV_OPENSSL_BUILD_VERSION_NUMBER={build_version}");
}

fn reject_non_vendored_build() {
    let target = env::var("TARGET").expect("Cargo did not expose TARGET to build.rs");
    let target_override = format!(
        "{}_OPENSSL_NO_VENDOR",
        target.to_ascii_uppercase().replace('-', "_")
    );

    println!("cargo:rerun-if-env-changed={target_override}");
    println!("cargo:rerun-if-env-changed=OPENSSL_NO_VENDOR");

    // Match openssl-sys's precedence: the target-specific value shadows the
    // unprefixed value. Any effective value other than the documented "0"
    // would allow a system OpenSSL and is therefore rejected fail closed.
    let effective = env::var_os(&target_override)
        .map(|value| (target_override.as_str(), value))
        .or_else(|| env::var_os("OPENSSL_NO_VENDOR").map(|value| ("OPENSSL_NO_VENDOR", value)));
    if let Some((name, value)) = effective {
        assert!(
            value == "0",
            "{name} must be unset or exactly 0; system OpenSSL is outside the reviewed provider profile"
        );
    }
}
