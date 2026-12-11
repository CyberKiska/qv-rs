use std::env;
use std::fs;
use std::path::{Path, PathBuf};

// The reviewed upstream release, built by third_party/openssl/build.sh into the install that
// .cargo/config.toml names. Changing the release changes all three and that directory name.
const EXPECTED_OPENSSL_RELEASE: &str = "3.5.10";
const EXPECTED_OPENSSL_SOURCE_SHA256: &str =
    "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03";
const EXPECTED_OPENSSL_BUILD_VERSION_NUMBER: &str = "305000a0";

fn main() {
    let install = require_reviewed_static_install();
    let provenance = install.join("qv-provenance.txt");
    println!("cargo:rerun-if-changed={}", provenance.display());
    let text = fs::read_to_string(&provenance).unwrap_or_else(|_| {
        panic!(
            "{} is missing: build the reviewed OpenSSL with third_party/openssl/build.sh",
            provenance.display()
        )
    });
    for line in [
        format!("version {EXPECTED_OPENSSL_RELEASE}"),
        format!("source-sha256 {EXPECTED_OPENSSL_SOURCE_SHA256}"),
    ] {
        assert!(
            text.lines().any(|candidate| candidate == line),
            "the OpenSSL install was not built from the reviewed release ({line})"
        );
    }

    // `openssl-sys` declares `links = "openssl"` and emits `version_number`,
    // so Cargo exposes this metadata to this dependent build script. This
    // attests the OpenSSL headers the build selected. The runtime check in
    // the adapter remains independent.
    let build_version = env::var("DEP_OPENSSL_VERSION_NUMBER")
        .expect("openssl-sys did not expose its links metadata version_number");
    assert!(
        build_version.eq_ignore_ascii_case(EXPECTED_OPENSSL_BUILD_VERSION_NUMBER),
        "qvault-openssl-provider requires OpenSSL build version {EXPECTED_OPENSSL_BUILD_VERSION_NUMBER}, got {build_version}"
    );

    println!("cargo:rustc-env=QV_OPENSSL_SOURCE_SHA256={EXPECTED_OPENSSL_SOURCE_SHA256}");
    println!("cargo:rustc-env=QV_OPENSSL_BUILD_VERSION_NUMBER={build_version}");
}

/// The effective `openssl-sys` configuration must be exactly the static,
/// library-only install of the reviewed release: no system OpenSSL, no other
/// directory, no dynamic library. `openssl-sys` reads a target-prefixed name
/// before the plain one, so those must be unset for the forced plain values
/// of .cargo/config.toml to be the effective ones.
fn require_reviewed_static_install() -> PathBuf {
    let target = env::var("TARGET")
        .expect("Cargo did not expose TARGET to build.rs")
        .to_ascii_uppercase()
        .replace('-', "_");
    let read = |name: &str| {
        println!("cargo:rerun-if-env-changed={name}");
        env::var_os(name)
    };
    for name in [
        "OPENSSL_LIB_DIR",
        "OPENSSL_INCLUDE_DIR",
        "OPENSSL_LIBS",
        "OPENSSL_DIR",
        "OPENSSL_STATIC",
    ] {
        assert!(
            read(&format!("{target}_{name}")).is_none(),
            "{target}_{name} must be unset: only the reviewed static OpenSSL is linked"
        );
    }
    for name in ["OPENSSL_LIB_DIR", "OPENSSL_INCLUDE_DIR", "OPENSSL_LIBS"] {
        assert!(
            read(name).is_none(),
            "{name} must be unset: only the reviewed static OpenSSL is linked"
        );
    }
    assert!(
        read("OPENSSL_STATIC").is_some_and(|value| value == "1"),
        "OPENSSL_STATIC must be 1 (set by .cargo/config.toml)"
    );
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let expected = canonical(&manifest.join(format!(
        "../../third_party/openssl/{EXPECTED_OPENSSL_RELEASE}"
    )));
    let configured = canonical(Path::new(
        &read("OPENSSL_DIR").expect("OPENSSL_DIR must be set (by .cargo/config.toml)"),
    ));
    assert_eq!(
        configured, expected,
        "OPENSSL_DIR must name the reviewed install built by third_party/openssl/build.sh"
    );
    let lib = expected.join("lib");
    assert!(
        lib.join("libcrypto.a").is_file(),
        "the reviewed install has no static libcrypto"
    );
    for entry in fs::read_dir(&lib).expect("the reviewed install has no lib directory") {
        let name = entry.expect("lib directory entry").file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.ends_with(".dylib") && !name.ends_with(".so") && !name.contains(".so."),
            "the reviewed install must be static only"
        );
    }
    expected
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| {
        panic!(
            "{} is missing: build the reviewed OpenSSL with third_party/openssl/build.sh",
            path.display()
        )
    })
}
