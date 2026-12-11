use std::{env, path::PathBuf, process::Command};

fn run(command: &mut Command) {
    assert!(command.status().expect("native build tool").success());
}

fn main() {
    if env::var_os("CARGO_FEATURE_OQS_0_17").is_none() {
        return;
    }
    for key in ["QV_OQS_BUILD", "QV_OQS_OPENSSL"] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let build = PathBuf::from(env::var_os("QV_OQS_BUILD").expect("set QV_OQS_BUILD"));
    let openssl = PathBuf::from(env::var_os("QV_OQS_OPENSSL").expect("set QV_OQS_OPENSSL"));
    assert!(
        build.is_absolute() && openssl.is_absolute(),
        "use absolute paths"
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=shape.c");
    for file in [
        build.join("include/oqs/kem.h"),
        build.join("lib/liboqs.a"),
        openssl.join("lib/libcrypto.a"),
    ] {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    run(Command::new("cc")
        .arg("-I")
        .arg(build.join("include"))
        .args(["-c", "shape.c", "-o"])
        .arg(out.join("shape.o")));
    run(Command::new("ar")
        .arg("rcs")
        .arg(out.join("libqv_shape.a"))
        .arg(out.join("shape.o")));
    for dir in [&out, &build.join("lib"), &openssl.join("lib")] {
        println!("cargo:rustc-link-search=native={}", dir.display());
    }
    for lib in ["qv_shape", "oqs", "crypto"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
}
