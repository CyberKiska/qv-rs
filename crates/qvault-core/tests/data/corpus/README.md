# Mirrored binary corpus (`docs/schema/corpus`)

These JSON fixtures are a **byte-identical mirror** of the pinned
`quantum-vault/docs/schema/corpus/` interoperability oracle (successor `.qsig`, `.pqpk`, `.ots`, `QVqcont-7`). They are committed so normal Rust builds/tests remain standalone and require neither Node.js nor a JavaScript checkout.

- **Committed bytes are authoritative** (`bytes` base64 + `expectedDigest` SHA3-512).
- Rust tests under `corpus_*` enforce digest, parse/verify behavior, and (optionally) parity with a local oracle checkout.

## Optional: verify mirror has not drifted from `quantum-vault`

With an absolute path to the `quantum-vault` repository root:

```bash
export QV_ORACLE_ROOT=/path/to/quantum-vault
cargo test -p qvault-core --test corpus_oracle_parity -- --ignored
```

The parity test is intentionally ignored by the default suite so a missing oracle checkout cannot be mistaken for a successful comparison.

CI checks against `CyberKiska/quantum-vault` revision `01c99ed212b1dcceb22380f84fb39d999d36bb70`. A manual checkout should use that revision unless the purpose of the change is an explicitly reviewed oracle update.

The `v3/vectors/format-decoder.json` mirror is proposed-disabled parser data. Its binary frame is a parity harness only and does not assign production V3 wire bytes.

The `v3/vectors/merkle/cohort-merkle.json` mirror is proposed-disabled public Merkle data. It binds the RFC 9162 tree shape to QV purpose-framed SHA3-512 roots and proofs, while making no VSS, delivery, availability, or production-format claim.

The complete `v3/` mirror also carries the public live-handler manifest and every
concrete fixture it names. Rust reconstructs every committed V3 preimage frame
and SHA3-512 identity locally; it never invokes JavaScript or the network. These
tests remain exploratory-disabled and do not alter the shipped V2 reader or CLI.

## JSON Schema grammar layer (oracle only)

The normative JSON Schema files live under `quantum-vault/docs/schema/*.schema.json`.
The JS repo validates fixtures via:

- `npm run schema:fixtures` — canonical JSON fixtures
- `npm run corpus:verify` — this binary corpus

This Rust crate intentionally does **not** add a JSON Schema dependency; semantic validation stays in `qvault-core`, while schema grammar stays anchored in the oracle tooling above.
