# OpenSSL for `qvault-openssl-provider`

The provider crate links one reviewed upstream OpenSSL release statically: today **OpenSSL 3.5.10**. The 3.5 line is OpenSSL's long-term-support line, supported until 2030-04-08, and it is the line that Node.js bundles. The provider uses OpenSSL for KMAC256 and AES-256-KW; ML-KEM, AES-GCM and SHA-3 come from Rust crates.

The `openssl-src` crate is not used because it publishes only the newest OpenSSL line: its 3.5 releases stopped at 3.5.5, and the current `openssl-sys` cannot vendor 4.x.

## Source

| Item | Value |
| --- | --- |
| Archive | `openssl-3.5.10.tar.gz` from <https://github.com/openssl/openssl/releases/tag/openssl-3.5.10> (the same file as <https://www.openssl.org/source/>) |
| SHA-256 | `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`, pinned in `build.sh` and in the provider's `build.rs` |
| Signature | `openssl-3.5.10.tar.gz.asc`; good signature by the OpenSSL signing certificate, primary key `B146 647E 45A7 B339 47AB 226B 2A2C 87D1 6169 2D40` (the fingerprint openssl-library.org publishes), signing subkey `C46E D3F2 CBEF DA1F DAAD A442 64ED 7B1D CCE7 1CB2` |

The SHA-256 was confirmed against both published checksum files before it was pinned.

## Build

```sh
third_party/openssl/build.sh /path/to/openssl-3.5.10.tar.gz
```

The build records object-file permissions in the static archive. It fixes the compilation umask at 0022 inside the private temporary directory. Installation uses the caller's umask. To check reproducibility, run the script from two clean checkouts with umasks 0022 and 0077, then compare their `lib/libcrypto.a` files using `cmp`.

The script checks the SHA-256 and builds static libraries only into `third_party/openssl/3.5.10`, which Git ignores. Nothing is downloaded. `.cargo/config.toml` then points `openssl-sys` at that directory with forced `OPENSSL_DIR` and `OPENSSL_STATIC=1`. The provider's `build.rs` refuses any other OpenSSL:
- another directory;
- a target-prefixed or library-directory override;
- a dynamic library;
- an install whose `qv-provenance.txt` names another archive;
- headers of another version.

At run time the adapter also requires `OpenSSL_version_num()` to equal the reviewed release.

The build also compiles out the classical public-key and legacy algorithms the reader does not use: `no-ec no-ecx no-ec2m no-sm2` (elliptic curves, including X25519, Ed25519 and SM2), `no-dh`, `no-dsa`, `no-des no-rc2 no-rc4 no-md4 no-mdc2 no-idea no-seed no-bf no-cast no-whirlpool no-rmd160` and `no-legacy`. KMAC256, SHA-3, AES-256 (GCM, key wrap and CBC), PBKDF2 with HMAC-SHA-256 for the PKCS#8 PBES2 backup and ML-KEM key handling remain. RSA cannot be disabled in OpenSSL 3.5, so its code stays in `libcrypto.a`, and MD5 stays too; neither is called by the reader. The option list is part of `build.sh`, so changing it changes the CI cache key.

The configuration builds no loadable modules, engines or command-line tools and never loads a configuration file (`no-autoload-config`, `--openssldir=/var/empty/qv-openssl`). The provider uses its own library context with the built-in default provider.

## Continuous integration

Linux and macOS runners verify the official release archive against the pinned SHA-256 before invoking the same build script. The cache key covers the source checksum, build script, runner OS and architecture, compiler and build tools, and the platform SDK or distribution. Set `clean_openssl` when dispatching the workflow to build from source on both runners without restoring the cache. Each run verifies the installed static archive against its recorded digest.

The workflow installs the exact toolchain from `rust-toolchain.toml`, fetches the locked crates, and then runs offline formatting, Clippy, and the default and all-features suites. The cargo-deny binary has a pinned release digest and uses a freshly fetched advisory database. Set `oracle_revision` to a full commit SHA from `CyberKiska/quantum-vault` to also compare the corpus trees.

## Moving to another release

Change the workflow version and digest in `.github/workflows/ci.yml`, the version and SHA-256 in `build.sh`, the three constants in `crates/qvault-openssl-provider/build.rs` and the `EXPECTED_OPENSSL_*` constants in `src/lib.rs`, and the directory in `.cargo/config.toml`. Verify the new archive's signature as above, build it, and run the full test suite.
