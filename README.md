# Quantum Vault V3 Rust reader

`qvault-cli` is the experimental Unix companion to the Quantum Vault V3 command-line product. It inspects capsule framing, verifies whether a set of capsules can recover a single file, and restores that file to a new path. The JavaScript product creates kits. The Rust reader operates offline and implements its own parsing, authentication and recovery. Its reports carry `exploratory-disabled`, `conformingBytesEnabled: false` and `productionEligible: false`.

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

## Historical archives

For predecessor archives, work on copies using the implementation and instructions from their recorded revision. The preserved Rust reader is [qv-rs at 05a30136dc59e822b96e0e87ab9f198f4e0fd81e](https://github.com/CyberKiska/qv-rs/tree/05a30136dc59e822b96e0e87ab9f198f4e0fd81e). The matching historical JavaScript route is [quantum-vault at 485a51388d0d26ee6cae9cd4785753a12eee9d32](https://github.com/CyberKiska/quantum-vault/tree/485a51388d0d26ee6cae9cd4785753a12eee9d32).
