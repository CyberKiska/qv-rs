# Shared kit cases (test data)

Public synthetic test data for the kit-level behaviour that the JavaScript reader and the Rust
`qvault-cli v3 restore|verify` must show identically. No file is a real secret: every key backup
opens with the public synthetic secret `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`.

Created by `tests/helpers/v3-kit-case-export.mjs` of the Quantum Vault JavaScript repository
(base commit `d944244`; the script is committed together with the JavaScript test that runs
these files), through the reader's own commands. Keys, salts and encapsulation randomness are fresh
on every run, so a rerun produces different bytes with the same structure.

| Path | Content |
| --- | --- |
| `entry.bin` | the 4,096-byte entry (`0x5a` repeated) that every recovery must output |
| `owner/capsule-{1,2,3}.qvcs`, `owner/key.p8`, `owner/key.p8.public-ref.json`, `owner/pin.json` | owner-key kit: one key opens all three capsules |
| `owner/capsule-3-flipped.qvcs` | capsule 3 with one bit flipped at byte 2000 |
| `custodian/capsule-{1,2,3}.qvcs`, `custodian/key-{1,2,3}.p8`, `custodian/key-{1,2,3}.p8.public-ref.json`, `custodian/pin.json` | custodian kit: capsule N is sealed to key N alone |
| `transparent/capsule-{1,2,3}.qvct`, `transparent/pin.json` | transparent kit: no key |
| `owner-2-of-4/capsule-{1..4}.qvcs`, `owner-2-of-4/key.p8`, `owner-2-of-4/key.p8.public-ref.json`, `owner-2-of-4/pin.json` | 2-of-4 owner-key kit |
| `custodian-3-of-5/capsule-{1..5}.qvcs`, `custodian-3-of-5/key-{1..5}.p8`, `custodian-3-of-5/key-{1..5}.p8.public-ref.json`, `custodian-3-of-5/pin.json` | 3-of-5 custodian kit |
| `threshold-4-of-7/capsule-{1..7}.qvct`, `threshold-4-of-7/pin.json` | 4-of-7 personal transparent threshold kit |
| `threshold-8-of-16/capsule-{1..16}.qvct`, `threshold-8-of-16/pin.json` | 8-of-16 personal transparent threshold kit |

Expected results (from the contract, never from running either reader): any two capsules of a kit
recover `entry.bin`; capsules 1, 2 and 3-flipped of the owner kit report
`opened, opened, locked-or-corrupt`; a byte-identical copy of a capsule is `duplicate`;
custodian capsules 1 and 2 recover with keys 1 and 2, and capsule 1 alone with key 1 is `opened`
but not recoverable; a pin of another kit is `unanchored` for every case. In the wider kits any
threshold-sized set of distinct capsules recovers and one fewer does not: 2 of the 2-of-4 owner kit with its key, 3 of the
3-of-5 custodian kit with their own keys, 4 of 7 and 8 of 16 transparent capsules without a key; all 16 capsules of the
8-of-16 kit recover together.

An input that is never used is reported by position: a file over the 17 MiB capsule bound is
`resource-limit` and is never read, and a missing or unopenable file is `unreadable`.

Only these recovery classes and per-input statuses are shared. A refusal before recovery (a malformed
pin, mixed carrier kinds, a key supplied to a transparent kit or none to a sealed one) or at
publication (an existing destination) belongs to each command-line interface's own vocabulary: the
JavaScript reader names it in `error` and exits 1, and the Rust CLI reports `AMBIGUOUS_INPUTS` and
exits 9. Neither recovers or publishes anything in these cases, and their parity is not part of this
shared contract.
