# Quantum Vault V3 Rust reader

`qvault-cli` is the experimental Unix companion to the Quantum Vault V3 command-line product. It inspects capsule framing, verifies an independently pinned quorum and restores authenticated entries. Default kits produce a single file. Named multi-entry kits require a new private directory. The Rust reader operates offline and implements its own parsing, authentication and recovery. It also creates and maintains kits independently, with no JavaScript at runtime. `provision-key`, `create`, `rotate`, `reshare` and `check-reshare` take the JavaScript product's canonical JSON configuration and run only on the qualified platform tuple darwin/arm64/26B131. Its reports carry `exploratory-disabled`, `conformingBytesEnabled: false` and `productionEligible: false`.

## Build and run

Install the toolchain pinned in `rust-toolchain.toml` and obtain the official OpenSSL 3.5.10 source archive. Use the [source verification and build instructions](third_party/openssl/README.md).

```sh
third_party/openssl/build.sh /path/to/openssl-3.5.10.tar.gz
rustup run 1.100.1 cargo fetch --locked
rustup run 1.100.1 cargo build -p qvault-cli --no-default-features --locked --offline
./target/debug/qvault-cli --version
./target/debug/qvault-cli v3 --help
```

Run the [transparent recovery drill](USAGE.md) with the public sample kit. The [architecture notes](ARCHITECTURE.md) explain what the reader authenticates and when it writes to disk. The [V3 corpus](crates/qvault-core/tests/data/corpus/v3/README.md) describes the shared format vectors. Keep the independently retained recovery pin with your recovery instructions.

## Algorithm policy

The current capsule suite uses ML-KEM-1024. The ordinary owner-signature path uses ML-DSA-87. Purpose-scoped signature research also covers SLH-DSA and a two-key ML-DSA-87/SLH-DSA profile. Its symmetric primitives are AES-256-GCM, AES-256-KW, KMAC256 and SHA3-512. The protected key backup is a PKCS#8 PBES2 container (PBKDF2-HMAC-SHA-256 with AES-256-CBC) under a generated 256-bit secret. SLH-DSA-SHA2-256s is a disabled research suite and is not part of CNSA 2.0. RSA, elliptic-curve cryptography (including Ed25519 and X25519), finite-field Diffie-Hellman and DSA are not supported. Two checks enforce this. `deny.toml` bans the classical public-key crates, so `cargo deny check` fails if one enters the dependency graph. `third_party/openssl/build.sh` compiles OpenSSL without EC, DH, DSA or legacy ciphers. RSA cannot be compiled out of OpenSSL 3.5, and the reader never calls it. The policy follows the [NSA's advice of 2026-12-02](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) to transition to post-quantum cryptography.

## Privacy, audit and agility claims

| Use | What the current evidence supports | Visible data or operating assumption |
| --- | --- | --- |
| Private QVCS | Cohort-uniform padding and per-custodian delivery paths for the private creator. | The outer suite code, padding class, transfer size and delivery metadata remain visible. Custody independence depends on the operator. |
| Transparent QVCT inventory | Keyless audit against an independently retained cohort pin. | Clear inventory descriptors expose cohort relationships; successful inventory checks alone do not establish recoverability. |
| Key and suite diversity | Isolated ML-KEM/HQC combiner, native HQC/Frodo KATs and a named composite signature experiment. | HQC and Frodo are unavailable for product creation. Distinct signature public keys must both be retained and trusted for the two-key policy. |
| Large entry | Explicit large-profile single-entry recovery and transparent 2-of-3 streamed creation on the documented local platform. | Available scratch, geometry, carrier and per-stage budgets are checked separately. Confirm exact coverage in the paired drill evidence. |

## Historical archives

For predecessor archives, work on copies using the implementation and instructions from their recorded revision. The preserved Rust reader is [qv-rs at 05a30136dc59e822b96e0e87ab9f198f4e0fd81e](https://github.com/CyberKiska/qv-rs/tree/05a30136dc59e822b96e0e87ab9f198f4e0fd81e). The matching historical JavaScript route is [quantum-vault at 485a51388d0d26ee6cae9cd4785753a12eee9d32](https://github.com/CyberKiska/quantum-vault/tree/485a51388d0d26ee6cae9cd4785753a12eee9d32).
