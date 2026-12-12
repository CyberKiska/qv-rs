# Using the Rust reader

Build the default-feature executable as described in the [README](README.md). The following Unix shell commands run from the repository root and use the public synthetic transparent kit. Repeating the restore requires a fresh output path.

```sh
QV="$PWD/target/debug/qvault-cli"
kit="$PWD/crates/qvault-cli/tests/data/v3-kit-cases"
capsules="$kit/transparent"
pin="$capsules/pin.json"
"$QV" --json inspect --artifact "$capsules/capsule-1.qvct"
"$QV" --json verify --capsule "$capsules/capsule-1.qvct" "$capsules/capsule-2.qvct" --intent "$pin"
out=$(mktemp -d)
out=$(cd "$out" && pwd -P)
"$QV" --json restore --capsule "$capsules/capsule-1.qvct" "$capsules/capsule-2.qvct" --intent "$pin" --output "$out/recovered.bin"
cmp "$out/recovered.bin" "$kit/entry.bin"
```

For a real drill, supply your own independently retained canonical `RecoveryIntent`. Use explicit regular files and paths with no symbolic-link component or `..` segment; on macOS the physical temporary directory is typically under `/private`. Each capsule can be up to 17 MiB. A control file can be up to 4,096 bytes.

| Command | Inputs and result |
| --- | --- |
| `inspect --artifact FILE…` | Accepts 1–16 paths. Classifies the clear outer framing and reports sealed, transparent, invalid, unsupported or unreadable. Inspect can succeed with an unsupported input. |
| `audit --capsule FILE… [--intent PIN]` | Accepts 1–16 paths and needs no key. Authenticates each transparent capsule (and an inventory capsule's list) without recovering anything, and reports each input by position as authentic with a cohort ordinal and capsule index, invalid, sealed or unreadable. Each cohort reports its size, threshold, present, missing and repeated indices, whether the present ones meet the threshold, whether it carries an inventory and, with a pin, whether the pin names it. The report names no archive, cohort or path; meeting the threshold does not show the payload is recoverable. |
| `verify --capsule FILE… --intent PIN` | Accepts 1–16 capsules of one kind. Runs recovery with a discard sink. Read the exit status, `recoverable` and the per-input `inputs` array. A custodian can check whether their single capsule opened even when the threshold requires more. |
| `restore --capsule FILE… --intent PIN --output NEW_FILE` | Accepts 2–16 capsules of one kind. After authentication, it publishes one file at a previously unused path in an existing directory owned by the caller with mode 0700. Check the exit status and the cleanup result. |

For ordinary transparent recovery, a direct inner header or policy refusal may exclude a spare. A nested parsing, fragment or Merkle error stops the selection even when two other capsules opened. Retry with an intact quorum and the same independent pin. An `opened` result alone establishes neither pin agreement nor recoverability.

Ordinary recovery admits at most 17 MiB per capsule and 64 MiB in total.
Each opened regular file within the per-file limit counts once per supplied position,
including repeated paths, hard links and unrecognized headers. Unreadable files and
oversized files contribute no bytes and cannot supply a share. Large recovery uses
its own admission rules.

A foreign pin is reported as `unanchored`. Inputs that cannot be opened with the supplied keys are reported as `locked-or-corrupt`; an insufficient set can yield `locked-or-incomplete`. A capsule file over the 17 MiB bound is reported as `resource-limit` and is never read; one that cannot be opened or read is `unreadable`. The default profile counts copies once. The named personal threshold and multi-entry profiles refuse duplicate coordinates and require every selected capsule to authenticate. A 3-of-4 cohort requires three distinct coordinates. The `inputs` array preserves argument order. `--json` selects machine-readable output, and `--help` on each command lists its options.

After a successful restore, `pathConfirmed` records whether the requested path
still named the committed file when checked. If the directory moved after
publication, the file stays in the originally selected directory.

## Create and maintain a kit

The creator commands take one absolute canonical JSON configuration, in the JavaScript product's grammar, through `--config FILE`. They run on macOS arm64 (any OS build) with local APFS and refuse elsewhere with `unsupported-environment`.

Every output is a new file: nothing is replaced. The commands that write capsules need separate private directories, distinct on disk, for the capsules, each pin and the key or receipt. They read every output back before reporting it. The report lists each output's `visibility`, `pathConfirmed`, `durability` and `cleanup` in the JavaScript reader's vocabulary.

| Command | Configuration and result |
| --- | --- |
| `provision-key` | `keyBackupOutput`. Writes a protected key sealed under the fd-3 secret, its `.public-ref.json` and its `.public-key.der`. It reports `keyProvisioned` only when all three read back to the same key. |
| `create [--custody owner-key\|distinct-custodian\|transparent] [--profile ID]` | Owner key by default, with its secret on fd 3. Distinct custodians need only their public keys. Transparent kits need no key. The threshold and inventory profiles take one directory per capsule and a `threshold`. Sources total at most 2,000,000 bytes. The creator recovers the kit in memory, revalidates the sources, publishes, then recovers every planned subset and the full set again from the delivered files. |
| `rotate` | `capsule`, `intent`, `keyBackup`, `keyRef`, `newPublicKey`, `output`. Reseals one owner-key or custodian capsule to the new key in the same padding class, with the old key's secret on fd 3. The old carrier is only read. Pins that name an archive-state profile are refused. |
| `reshare` | `acknowledgeIndependentRetention`, `capsuleDirectories`, `capsules`, `intent`, `ownerPublicKey`, `pinOutputs`, `receiptOutput`, `threshold`. Turns a personal transparent threshold archive into another geometry at share epoch 1. The archive and its payload stay the same. The owner's ML-DSA-87 PKCS#8 DER key, matching `ownerPublicKey`, arrives on fd 3 and signs the continuity receipt. A well-formed key belonging to a different owner ends the operation with `reshare-incomplete` and zero outputs. A malformed key or invalid secret channel gives `secret-input-invalid`. |
| `check-reshare` | `intent`, `ownerPublicKey`, `receipt`, `successorIntent`. Verifies the receipt against both pins and the owner's key, with no secret. |

Keep the successful `keyBackupSha3_512` value on independently retained media. Before using that encrypted backup, compare `openssl dgst -sha3-512 BACKUP` with the retained value. Each fresh encryption of the same key produces its own digest. The public key fingerprint identifies the recipient.

For one source, omit both `logicalName` and `mediaType` to select `recovered.bin` and `application/octet-stream`. When specifying a name, supply `mediaType` as a valid lower-case media type or JSON `null` to omit the hint. Every multi-entry record requires `logicalName`, `mediaType` and `source`.

In owner-key mode the creator releases the held source files and wipes their plaintext buffers after the last source revalidation, before publishing the first capsule. Its delivery checks compare the authenticated name, media type, length and representation-entry digest against a private fingerprint of each captured source. These fingerprints exist only in memory.

Commands that may hold a secret disable core files first. A termination signal stops a transaction before its next output. An interrupted creation can leave a `.qv-v3-create-v1-<32 lowercase hex digits>` stage, which `clean-orphan` removes.

## Exit status

| Status | Meaning (`qvCode` in a JSON refusal) |
| --- | --- |
| 0 | The command succeeded. For `verify`, the set is recoverable. |
| 1 | The set is not recoverable or recovery was refused: the pin does not anchor the capsules (`POLICY_NOT_SATISFIED`), or the set is locked or incomplete or the run was cancelled (`RECOVERY_REFUSED`). An unexpected failure also exits 1 (`UNEXPECTED`). |
| 2 | Usage error (`USAGE`). |
| 3 | The operating system's random source is unavailable (`ENTROPY_FAILED`). |
| 5 | A supplied ML-KEM key was refused (`KEY_REJECTED`). |
| 9 | An input path, count or selection was refused (`AMBIGUOUS_INPUTS`). |

Statuses 4, 6, 7, 8, 10, 11 and 12 are reserved. No command returns them, and they will not be reused for another meaning.

## Sealed capsules

For QVCS inputs, supply one to three protected `--key-backup FILE` options and the same number of canonical public `--key-ref FILE` options. The nth backup pairs with the nth reference. A protected backup is a 198-byte container. The caller supplies one line of 64 lowercase hex characters plus a newline per key, in order, through an anonymous pipe on descriptor 3. On macOS an unnamed local stream socket pair, as used for a Node child-process pipe,
is also supported. The reader refuses a regular file, terminal, named FIFO
(including one that was unlinked) or named socket on fd 3 before reading
secret bytes. Give the reader exclusive use of the read end. It temporarily enables
nonblocking I/O on that file description. Have the secret provider write only
the requested lines and close the write end within 30 seconds. A timeout or
termination request during input aborts the read. Keep secrets out of command
arguments, environment variables and logs.

In this shell example `provide_backup_secret` stands for the caller's local secret provider. The shell gives the reader's descriptor 3 the pipe and connects its ordinary stdin to `/dev/null`. The same options and descriptor apply to `restore`.

```sh
provide_backup_secret | "$QV" --json verify \
  --capsule "$first_capsule" "$second_capsule" --intent "$independent_pin" \
  --key-backup "$protected_backup" --key-ref "$public_reference" 3<&0 </dev/null
```

A QVCT transparent kit uses capsule files and the independent pin alone. Its envelope exposes inner metadata. For older archive families, use the [historical readers](README.md#historical-archives).

## Verify or recover a large entry

For a single-entry kit, pass `--resource-profile large` to `verify` or `restore` to use encrypted disk scratch. Omit the option for the ordinary 8 MiB representation limit. The explicit profile accepts at most 16 carriers, each at most 1,073,768,068 bytes. The reconstructed payload and representation capacity is at most 1,100,000,000 bytes and the entry capacity is at most 1,000,000,000 bytes. Actual limits also depend on the input lengths, available storage and recovery geometry. The decoder retains a 9 MiB live-secret budget. For larger quorums it authenticates complete spool records and retains bounded ranges for the basis rows. Large directory recovery is unsupported.

Restore always uses the held private output parent for scratch. Verify uses the operating system's private per-user directory by default. On Linux, `/run/user/<uid>` often uses tmpfs, which the reader refuses. To choose a disk directory explicitly, run

```sh
"$QV" --json verify --resource-profile large --scratch-directory "$private_disk_dir" \
  --capsule "$first_capsule" "$second_capsule" --intent "$independent_pin"
```

For a sealed kit, supply the key options and fd 3 as above. Use an existing absolute directory owned by the effective user, mode 0700, without symlink components or extended ACLs. The reader checks free space and accepts local APFS on macOS or Linux filesystem types matching the ext4, XFS or Btrfs magic values. That check cannot establish the physical backing of a mount. Verify uses the held directory and refuses an invalid selection without falling back to another location. Neither command uses TMPDIR to select a scratch directory. The measurements below use macOS with local APFS.

## Recover several entries

Use `restore --output-directory --output "$out/new-directory"` with the capsule and intent arguments for a multi-entry kit. The final name must be absent and the parent private. The reader authenticates the representation before staging plaintext, checks each staged file against its length-bound digest, and publishes the whole directory with an exclusive rename. It creates directories with mode 0700 and files with mode 0600. It copies only names and bytes. Timestamps, ownership, xattrs and ACLs from the source are discarded. The local limit is 128 files and 512 directories including the root.

An interrupted directory restore can leave authenticated plaintext and names under `.qv-v3-tree-v1-<32 lowercase hex digits>`. Use `clean-orphan --stage "$stage"` in a separate invocation. The cleaner checks the private journal and inode receipts before removing the tree. It refuses unexpected objects. After publication a cleanup failure leaves the complete destination available.

## After an interrupted restore

A restore stages its output in a private `.qv-v3-restore-v1-<32 lowercase hex digits>` directory beside the output path. It attempts removal before reporting a result, including on refusal. A successful restore reports `cleanup: complete` only after stage removal and output-directory synchronization succeed. An incomplete cleanup after publication leaves the committed output in place. A refusal reports any cleanup failure.

If cleanup fails, the process is killed or the machine loses power, the directory can remain. It holds `output.stage` (mode 0600), which can contain recovered plaintext, and spool files under `spools/`. The reader does not resume an interrupted restore.

On macOS or Linux, pass the exact stage path to the Rust reader:

```sh
"$QV" --json clean-orphan --stage "$out/.qv-v3-restore-v1-<32 lowercase hex digits>"
```

Use the actual directory name in place of the placeholder. The cleaner refuses
while any restore in the same output directory is active. It also refuses an
unexpected name, owner, permission, link or directory entry. A committed file
stays in place. Deleting names does not prove physical erasure.

Older Rust stages named `.qv-v3-restore-<32 hex digits>` predate locking.
After confirming that their writer has exited, inspect those stages and
remove them manually. JavaScript stages have their own `qv clean-orphan`.

## Audit a detached governed-state approval

Use the named engineering profile and independently authenticated current
pins. The state digest is the typed ArchiveState identity. The checkpoint
digest is the local policy identity specified in the architecture notes.
For a previously issued checkpoint, establish that it is still current
before using it. All paths name explicit regular files.

```sh
"$QV" --json audit-approval \
  --profile QV-LOCAL-GOVERNED-APPROVAL-EXPERIMENT-v1 \
  --state "$state" --expected-state-digest "$state_digest" \
  --checkpoint "$checkpoint" --current-checkpoint-digest "$checkpoint_digest" \
  --current-epoch "$epoch" --response "$first_qsig" --response "$second_qsig"
```

An integrity-only checkpoint takes no responses. Read `signatureRuleSatisfied`
and the per-family observations in the JSON audit. An unsatisfied signature
rule exits 1; integrity-only reports a null signature verdict. The command
has no restore or output-file option.

### Large creator

For single-entry creation on the qualified creator platform, pass `--resource-profile large` to `create`. Owner-key and distinct-custodian delivery seal the private capsules. Transparent, personal-threshold and inventory creation use the existing explicit custody or profile selector. Personal geometry supports 2 ≤ threshold < capsules ≤ 16. Distinct-custodian mode requires a different trusted public key for each delivery. The source cap is 1,000,000,000 bytes. The ordinary creator accepts up to 2,000,000 bytes. Large creation verifies staged carrier commitments and checks the delivered kit using the held source fingerprint. The JSON report includes the visible outputs and their durability and cleanup results. Use `clean-orphan --stage PATH` for each managed stage left by an interrupted run.

### Opening paths and paired CLI errors

The ordinary envelope requires exactly one slot that matches the selected threshold route. Existing ordinary envelopes can contain additional registered slots to the same DEK. Current product creators emit only a threshold slot. The named personal threshold, inventory and multi-entry profiles enforce a sole threshold slot. A claim that every ordinary archive requires a quorum would exceed the reader grammar.

Keep the existing Rust refusal classes and exit values in integrations. The JS and Rust wrappers validate different request shapes; the JS wrapper gives a general nonzero exit for some pre-recovery or destination errors that the Rust CLI maps to a specific class. Both preserve a pre-existing destination. Check the reported visibility, cleanup and durability when an output transaction fails after commit.

## Recognize suite diagnostics

| Case | What to retain or expect |
| --- | --- |
| Sealed suite 1 | Keep the original ML-KEM-1024 key backup and the cohort pin. |
| Reserved sealed suite 2 | Expect `unsupported-suite` / `provider-unavailable` before key or provider work. The public suite code and header length identify the layout. |
| Ordinary reshare | Keep both old and new pins, together with the independent ML-DSA-87 owner public key. |
| Composite receipt | Explicitly set `receiptSuiteId` to `QV-QSIG-ML-DSA-87-SLH-DSA-SHA2-256s-PURE-v1` and provide the independently retained SLH SPKI file as `ownerSlhPublicKey`. Verification also requires the ML owner key and both cohort pins. |

The default `check-reshare` policy accepts QSIG only. For a previously retained JSON receipt,
set `"historicalReceiptProfile": "QV-PERSONAL-RESHARE-CONTINUITY-ML-DSA-87-v1"`
in the local check configuration. This read-only profile uses the exact ASCII profile ID as
the ML-DSA-87 native context and signs the canonical record. QSIG uses an empty native
context and signs the complete signature input. A format mismatch ends verification.
Never derive the policy or the expected owner key from the receipt. Verify both cohorts
separately. A valid statement alone cannot establish which successor is current.

The kit creator emits a one-key receipt. Explicitly selecting a composite receipt policy requires both signatures over the same continuity record.


For large creation on qualified local APFS, the creator publishes complete capsule files exclusively. A stop before publication drops the unlinked working file. If unlinked-file setup fails before confirming that its temporary directory was removed, the report gives `cleanup: incomplete`. A leftover setup directory can contain an empty file. A stop after publication can leave valid individual capsules without a completed kit. Both cohort pins are written only after the required delivery checks. Owner and transparent modes recover every planned minimum subset and the full set from staging and delivered files. Distinct-custodian mode verifies the disposable-key copies and the exact recipient carrier bytes; custodians still need to confirm their individual keys.
