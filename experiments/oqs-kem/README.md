# Research-only HQC and salted FrodoKEM probe

This standalone Cargo workspace exercises the liboqs C implementation. The product, including all product features, has no dependency on this crate. The executable requires the explicit `oqs-0-17` feature and an exact parameter-set name. It generates a new synthetic key, checks encapsulation and decapsulation, then checks implicit rejection of a modified ciphertext. Output contains public lengths and operation status only. The probe offers no file, wire, creation or recovery interface.

## Offline source preparation

Cache the following public inputs before running the experiment. Fetch the GitHub API tarball at the exact commit using `gh api repos/open-quantum-safe/liboqs/tarball/53cad902c0e2b9104de2497c0cf2c86d1f6a2b83 > liboqs.tar.gz`. Its SHA-256 is `0bc2cedeb23971e9fb2ddd84659021c6050fdeedf7e5aa742b7f51d69d85241d`. GitHub archive URLs with a different prefix can return different gzip bytes. The source release is [liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0). Its authors recommend research and prototyping and advise against relying on it in production or for sensitive data.

Use the repository toolchain, the hash-checked OpenSSL 3.5.10 static prefix built by `third_party/openssl/build.sh`, make, and CMake 3.31.9. From this directory with an empty temporary working directory in `LAB`, the cached tarball in `ARCHIVE`, and an absolute path to the companion prefix in `QV_OQS_OPENSSL`, run:

```sh
set -eu
test "$(shasum -a 256 "$ARCHIVE" | cut -d ' ' -f 1)" = 0bc2cedeb23971e9fb2ddd84659021c6050fdeedf7e5aa742b7f51d69d85241d
tar -xzf "$ARCHIVE" -C "$LAB"
export QV_OQS_BUILD="$LAB/build" QV_OQS_OPENSSL
cmake -S "$LAB/open-quantum-safe-liboqs-53cad90" -B "$QV_OQS_BUILD" \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DOPENSSL_USE_STATIC_LIBS=TRUE \
  -DOPENSSL_ROOT_DIR="$QV_OQS_OPENSSL" -DOPENSSL_INCLUDE_DIR="$QV_OQS_OPENSSL/include" \
  -DOPENSSL_CRYPTO_LIBRARY="$QV_OQS_OPENSSL/lib/libcrypto.a" \
  -DOPENSSL_SSL_LIBRARY="$QV_OQS_OPENSSL/lib/libssl.a" \
  '-DOQS_MINIMAL_BUILD=KEM_hqc_1;KEM_hqc_3;KEM_hqc_5;KEM_frodokem_1344_aes;KEM_frodokem_1344_shake'
cmake --build "$QV_OQS_BUILD" --target kat_kem test_kem speed_kem -j2
cargo run --offline --locked --features oqs-0-17 -- HQC-5
cargo run --offline --locked --features oqs-0-17 -- FrodoKEM-1344-SHAKE
cargo run --offline --locked --features oqs-0-17 -- FrodoKEM-1344-AES
```

HQC-5 uses [HQC specification v5.1](https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf), including the 32-byte private seed. The two FrodoKEM names denote the salted scheme. The probe compares the supplier's byte lengths with the selected layout before key generation. Passing checks is development evidence for that library build. Product status remains `provider-unavailable`.

## Known answers and independent comparison

Run `python3 verify-kats.py "$LAB/open-quantum-safe-liboqs-53cad90" "$QV_OQS_BUILD"` to verify the complete five sets of 100 KATs against the digests supplied by liboqs. The driver also checks that an altered transcript fails the same digest comparison.

For an independent salted FrodoKEM implementation, cache [Botan 3.14.1](https://github.com/randombit/botan/tree/01af88c039fcfaedc418b1af4d6d3a139674e591) using `gh api repos/randombit/botan/tarball/01af88c039fcfaedc418b1af4d6d3a139674e591 > botan.tar.gz`. SHA-256 of the API tarball is `3d688f53c16581db7add51abc4d5f53381649747f8bca99759afc291dac1bd72`. Verify the digest, extract into the lab, and set `BOTAN` to the extracted absolute source directory. On macOS arm64:

```sh
(cd "$BOTAN" && python3 configure.py --minimized-build \
  --enable-modules=frodokem,frodokem_aes,system_rng,shake_xof \
  --build-targets=static --without-documentation --cc=clang && make -j2 libs)
clang++ -std=c++20 -O2 -I"$BOTAN/build/include/public" -I"$QV_OQS_BUILD/include" \
  compare-botan.cpp "$BOTAN/libbotan-3.a" "$QV_OQS_BUILD/lib/liboqs.a" \
  "$QV_OQS_OPENSSL/lib/libcrypto.a" -framework Security -framework CoreFoundation \
  -o "$LAB/compare-botan"
# In bash with pipefail, keep the synthetic KAT data off the terminal.
set -o pipefail
for suite in FrodoKEM-1344-AES FrodoKEM-1344-SHAKE; do
  "$QV_OQS_BUILD/tests/kat_kem" "$suite" --all | "$LAB/compare-botan" "$suite" 3<&0 </dev/null || exit 1
done
```

For every vector, Botan reconstructs the public key, decapsulates the liboqs ciphertext and freshly encapsulates to the same key for liboqs to open. The two implementations also compare their implicit-rejection keys after a one-bit change. This driver accepts only synthetic transcripts produced by the pinned vendor KAT executable.

Run `python3 test-transcript.py "$LAB/compare-botan"` to check 32 reproducible truncations at the comparator's input boundary.

### Real HQC-5 components in the reserved combiner

The standalone test combines the independently seeded ML-KEM-1024 fixture with all 100 official HQC-5 v5.1 response records. It checks the SHA3-512 of the concatenation of 100 derived values against both JavaScript providers and changes the carrier salt once per record. Use the same public response file pinned by the paired HQC experiment. Pass it on an anonymous fd 3. The input size and digest are checked before parsing. The normal product keeps the reserved provider unavailable.

Run in the repository root on the pinned toolchain:

```sh
cargo test --locked --offline -p qvault-core --lib --no-run --message-format=json > build-events.jsonl
bin=$(python3 -c 'import json,sys; print(next(v["executable"] for line in sys.stdin if (v:=json.loads(line)).get("executable") and v["target"]["name"]=="qvault_core" and v["profile"]["test"]))' < build-events.jsonl)
cat "$HQC5_PUBLIC_RSP" | sh -c 'exec 3<&0; exec "$@" </dev/null' kat "$bin" v3::kem_combiner::tests::official_hqc5_components_match_both_javascript_providers --exact --ignored
```
