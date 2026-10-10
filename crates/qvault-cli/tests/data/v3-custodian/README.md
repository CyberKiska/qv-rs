# Custodian-keys kit (test data)

Public synthetic test data for `v3 restore` and `v3 verify` with several keys. It holds no
real secret: every key backup opens with the public synthetic secret
`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`.

Created once by the JavaScript offline reader (Quantum Vault JS repository, commit `3633b2a`),
never by this crate:

1. `provision-key` three times, each with the synthetic secret on fd 3, giving
   `key-N.p8` (the 198-byte protected key backup) and `key-N.public-ref.json`
   (the canonical public key reference), plus the public key files that only the creator needs.
2. `create-custodian` with the three public key files and `entry.txt` as the source, with
   both pin copies identical. Capsule N is sealed to key N and to no other key
   (`custodianKeyRef` of output N equals the digest in `key-N.public-ref.json`).

| File | Content |
| --- | --- |
| `capsule-0.qvcs`, `capsule-1.qvcs`, `capsule-2.qvcs` | sealed capsules, one per key; any two recover the entry |
| `key-0.p8`, `key-1.p8`, `key-2.p8` | protected key backups |
| `key-0.public-ref.json`, `key-1.public-ref.json`, `key-2.public-ref.json` | canonical public-key references |
| `pin.json` | the independently retained `RecoveryIntent` of this cohort |
| `entry.txt` | the 34-byte entry that recovery must output |

The tests that use it are in `crates/qvault-cli/tests/v3_restore_sealed.rs`.
