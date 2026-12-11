# V3 reader architecture

`qvault-cli` handles explicit paths, protected key input, machine-readable reports and single-file publication on Unix. `qvault-core` implements the V3 format, capsule authentication, cohort selection and recovery. `qvault-openssl-provider` links the reviewed static OpenSSL release for the protected-key and cryptographic operations it supplies. The [provider build](third_party/openssl/README.md) records the archive and compiler. The public [V3 corpus](crates/qvault-core/tests/data/corpus/v3/README.md) supplies shared test vectors for both implementations.

## From a capsule to a file

The supported secret transport for protected backups is an anonymous pipe on
descriptor 3. On macOS, the unnamed local socket pair used for a Node child
process pipe is also supported. The reader checks the open descriptor before
reading any bytes.
Regular files, terminals, named FIFOs, named sockets and unidentified descriptor types must
fail before the key provider runs.

1. Inspection reads the clear outer framing. A QVCS envelope reveals its padded size class and record count. QVCT exposes the inner capsule. Successful inspection establishes only the framing facts in its report.
2. Recovery opens each input independently, records its status, and excludes unusable and duplicate inputs. It authenticates the surviving capsules together and checks their cohort against the caller's independent canonical recovery intent, the disclosure policy and the threshold.
3. Until these checks pass, candidate ciphertext stays in zeroizing memory. The probes and authenticated fragment stores share a 512 MiB ciphertext budget. That bound covers store contents; allocator overhead, parser state and process RSS are separate.
4. Restore uses private reconstruction spools in the caller's output directory after the checks pass. The reader validates the recovered payload, stages one authenticated entry, and rechecks input identities before publishing by a no-replace hard link. The caller's explicit output path determines its name. An existing destination is preserved.
5. Verify runs the authenticated recovery with in-memory spools and discards the entry. The drill reports recoverability and per-input outcomes. It creates no stage or output file.

Restore holds the validated output parent open. After opening all inputs and
keys, the single-command process enters that directory and verifies its device,
inode, owner and private permissions against the held descriptor. Staging,
publication and cleanup use names relative to that pinned working directory.
The binary dispatches restore through a non-returning process entry point. It
finishes cleanup and produces its result before exiting, on success or refusal.
The reusable core and the verify command never select a process working
directory. An application invoking restore must run the CLI as a child.
The requested parent must still resolve to the held directory before the
no-replace link. After a successful link the reader checks the requested name
again and reports the result as `pathConfirmed`. Losing that name after the
commit does not roll back the published file.

The local reader limits each capsule and the recovered entry to 17 MiB and accepts at most 16 input capsules. It reports cleanup separately after a successful commit. Crash durability and production qualification remain open. Build without `deterministic-test-vectors` for the ordinary CLI. The optional feature exists for the reviewed corpus tests.

### Independent creation

`qvault-core` writes every V3 object itself:
- Shamir shares and the striped Reed-Solomon fragments;
- the payload and its envelope;
- the archive state, recovery route, cohort, closure and inner capsules;
- QVCT, and QVSP/QVCS sealed in a chosen padding class.

Randomness is injected. Seeded creation KATs reproduce the JavaScript product's QVCT kits and QVSP plaintexts byte for byte. Node's ML-KEM encapsulation takes no seed, so sealed QVCS bytes are instead proven by opening them across languages.

The CLI transaction follows the JavaScript creator:
1. It checks the platform tuple and digests its own executable.
2. It holds every source open, creates the kit and recovers it in memory.
3. It revalidates the sources.
4. It publishes each capsule with no replacement and reads it back. The owner also receives a verified protected backup.
5. It recovers every planned subset and the full set from the delivered files in owner and transparent modes. Both pins follow the required delivery checks. Distinct-custodian creation verifies disposable-key copies and checks the exact recipient bytes.
6. It checks that its executable is unchanged.

The subset plan is exhaustive up to 35 subsets and cyclic windows beyond that. Core files are disabled and termination signals are recorded, so a transaction stops before its next output.

Limits:
- Creation runs on macOS arm64 (any OS build) with local APFS.
- The physical tests cover interrupted staging, failed delivery checks and no-replace publication. Sudden power loss remains unqualified.
- Owner-key creation releases the source after its final descriptor identity check. Verification of the delivered files uses the retained source fingerprint.

### Interrupted Rust publication

New restore stages use a versioned name under the selected private output
directory. Restore holds a shared kernel lock on that directory from before
the stage can exist through final cleanup. The explicit orphan cleaner takes
an exclusive non-blocking lock on the same directory. A kernel process exit
releases the lock. Two restores can run concurrently; cleanup waits for the
owner to retry after all restores in that directory exit.

The cleaner accepts one exact versioned name, checks the owner against a fresh
anonymous pipe from the process, and validates each directory and file before
deletion. It pins the parent, stage and spool directory identities while
walking them. Only the writer's fixed filenames can be unlinked. A legacy
stage, an unknown entry or a symbolic link fails closed. The cleaner never
follows an archived pathname and never attempts recursive removal.

### Experimental Deep Archive

The local canonical recovery intent for Deep Archive pins
`expectedArchiveStateProfileId: QV-DEEP-ARCHIVE-THRESHOLD-QVCT-v1` alongside
the independent cohort reference. The authenticated archive state must select
that exact profile, the personal operating profile and the transparent-audit
disclosure profile. A legacy cohort-only intent cannot recover a Deep Archive
state. A Deep Archive intent cannot recover a legacy state.

Every selected input must be a valid transparent QVCT carrier. The reader
refuses sealed, unreadable, malformed and unknown inputs even when other
inputs meet threshold. Key inputs are refused. Before reconstruction, every
authenticated envelope must contain exactly one threshold slot matching its
recovery route. These restrictions apply to both verify and restore. The
profile stays in disabled experimental development.

### Experimental personal transparent threshold

The independent intent can select `QV-PERSONAL-TRANSPARENT-THRESHOLD-v1`.
It binds that exact state profile and cohort. Stage 9 join 12.3 requires a
transparent carrier, exactly one matching threshold slot and equal recovery
counts for shares and fragments. Every supplied input must authenticate.
Repeated inputs refuse the whole selection, even with enough distinct
capsules. A Deep Archive pin or a cohort-only legacy pin cannot authorize
this selection. Existing reader resource ceilings remain in force.

## Verification

After fetching locked crate dependencies and building the static provider, run the default and all-features suites.

```sh
rustup run 1.100.1 cargo fmt --all -- --check
rustup run 1.100.1 cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
rustup run 1.100.1 cargo test --workspace --locked --offline
rustup run 1.100.1 cargo test --workspace --all-features --locked --offline
```

The CI workflow also checks dependency advisories, licenses and sources. Its optional oracle check compares the complete checked-in corpus with an explicitly selected JavaScript commit. Local development and recovery use the checked-in Rust sources and corpus.

## Candidate directory restore

Directory restore is an explicitly selected output transaction for authenticated QVRP names. The caller supplies an unused destination in a private directory. Each archive path has already passed the portable ASCII grammar, ordering, uniqueness and prefix checks. Filesystem operations independently limit the walk to ordinary components, 128 files, 512 directories including the root and 32 levels. Follow no symbolic links. Create private directories and regular files exclusively relative to held directory descriptors. Preserve only names and verified bytes. No archive owner, time, ACL, mode or xattr becomes filesystem metadata.

Synchronize and validate the private tree, remove encrypted scratch and revalidate input identity before committing the entire directory with macOS RENAME_EXCL or Linux RENAME_NOREPLACE. A syscall or filesystem without that operation refuses. Preserve the existing regular-file hard-link publication. A crash before the directory rename may leave private recovered names and bytes; a crash after the rename may leave the entire destination. Cleanup must hold the writer exclusion lock, limit traversal to recorded names and types, and refuse symlinks, hard-linked files, an unexpected entry or an identity mismatch. Synchronize the parent after publication and report the actual cleanup outcome. This design does not establish power-loss qualification.
### Detached governed-state approval audit

The explicitly named `QV-LOCAL-GOVERNED-APPROVAL-EXPERIMENT-v1` audit takes
an independently pinned canonical state identity and current local checkpoint
digest and epoch. It checks a governed state's root and policy identity
before verifying a maximum of two detached QSIG responses against the
checkpoint roster. The candidate policy digest is SHA3-512 over the ASCII
profile name, a zero octet, and the complete canonical checkpoint bytes.
The report separates signature validity, trusted key, current algorithm eligibility
and permission to approve archives. It can evaluate an any-eligible rule or a
named set of required families. Integrity-only yields no approval. The
caller must supply the current checkpoint through an authenticated,
rollback-resistant external channel. Verification supplies no evidence of time
and never authorizes plaintext release. The current kit closure requires null
governance references at stage 9 join 19.2.

### Offline witness renewal and root succession

`v3::auth::evidence_succession` exposes a disabled, named, single-object
audit. A timestamp-shaped field supplied by an archive has no authority.
The independently current checkpoint pins the witness, subject, observation
chain tip, time horizon and eligibility cutoff. Every witness imprint covers
the exact original and all preceding messages and signatures. A signed
observation first established after loss of eligibility leaves authorship
indeterminate. New authorization is always a separate process.

For signer succession a separate checkpoint binds the precise old and new
root records. The old key must sign the canonical governed root rotation,
and the new key must sign its genesis-consistency request. This local audit
never installs the candidate. Durable activation requires an external
anti-rollback compare-and-swap. These time witnesses use the pinned
SLH-DSA provider. RFC 3161 TSA tokens require a separately trusted adapter.

### Recovery field verification

The Shamir byte field uses the polynomial `0x11b`. The erasure field uses `0x11d` with evaluation points `2^j`. Test-only polynomial long division provides an independent multiplication oracle. Interpolating the first k unit vectors at the evaluation points gives an independent construction of the systematic generator. The exhaustive personal-geometry matrix test runs separately in release mode because it inverts every admissible k-column subset.

The public QVSH polynomial-oracle vectors pin the concatenation of all 16 wire frames for each personal threshold. Ordinary tests recover from first and last bases at every allowed share count. Run `cargo test --release -p qvault-core --lib exhaustive_personal_shamir -- --ignored` for all 130,903 bases. The vectors are reproducible from the companion's `tests/fixtures/recovery-math/shamir-oracle.py`.

### Creator publication failures

A write or stage-sync failure before the exclusive link leaves the destination absent. After the link succeeds the result retains committed visibility. Failure to remove the private stage produces incomplete cleanup and identifies the stage for inspection. Failure to sync the parent produces incomplete durability. Every incomplete result stops the creator before its next output. Unit tests inject these errors inside the filesystem transaction. Production callers have no fault controls.


### Threshold slot provider errors

The fixed-size RFC 3394 opener accepts an integrity mismatch as a closed slot only when the pinned OpenSSL default provider reports its exact wrap-integrity failure during update. Any other update failure, any finalization failure or an unexpected successful output length terminates the slot search and discards every candidate DEK. The caller never proceeds to payload decryption after an operational error. The provider and algorithm do not change between candidates.

### Explicit single-entry large reader resource profile

The opt-in reader profile admits one to sixteen held carrier lengths for verify,
or two to sixteen for restore. Each length is in 1..=1,073,768,068 bytes. From
their sum S derive the QVPL and QVRP ceiling Q = min(S, 1,100,000,000) and
the entry ceiling E = min(Q, 1,000,000,000). This is local admission policy.
The pin and wire profiles continue to govern authenticity and disclosure.

With m inputs and k = min(m, 15), reserve at most
(Q + k × 4096 − 1) × m + 2 × k³ Reed–Solomon work units. Check the actual
work again before creating the matrix. Retain the 9 MiB live-secret bound.
Let enc(x) = x + 24 × ceil(x / 1 MiB). The total scratch budget is
sum(enc(carrier length)) + 2 × enc(Q). Bound the largest store by
enc(max(Q, largest carrier)) and the number of live stores by m + 2. Restore
also needs E bytes for its tentative output. A disk-space observation races
other writers, so write limits and rollback remain mandatory.

Single-entry large recovery uses descriptor-relative 0600 ciphertext stores
unlinked before data is written. It authenticates the complete payload before
interpreting its private representation and publishing any plaintext. The
ordinary profile retains its existing resource policy.

### Explicit streamed transparent creation

The large creator accepts one held regular source of at most 1,000,000,000 bytes, including an empty file. Its first supported geometry is a transparent 2-of-3 kit. The selector and geometry are checked before source processing, local scratch and secret generation. The ordinary creator retains its original limits. The source identity, framed entry digest and canonical representation manifest bind the source read for encryption. Each QVPL record contains at most one MiB of plaintext. Systematic 4096-byte Reed–Solomon symbols feed three bounded fragment stores. Encrypted scratch and per-capsule stages live on the private destination filesystem. Only the canonical controls, one record and a bounded stripe batch are retained in memory.

Each transparent capsule is validated against its fragment commitment before publication. Every planned subset and the full set must recover at staging and delivery before either pin is published. Carrier bytes are staged on an already unlinked mode-0600 file in the target volume. After byte readback and full sync, APFS fclonefileat installs the complete file exclusively. The creator verifies and syncs the delivered inode and its held parent, then confirms the named identity. A stopped process can leave complete published capsules; partial transparent shares have no staging name. The independent pin is committed only after every named capsule has been read back. A complete kit additionally requires the threshold checks on the delivered files and matching recovery of the independently hashed source. Completed names use exclusive publication; interruption reports the subset already committed.

Owner-key 2-of-3 creation uses the same explicit large selector. The creator admits the held source, reserve for the rounded cohort padding class, all control destinations, and their private directory identities before reading fd 3. It authenticates every planned staged subset and the complete set. It compares the source pathname and held descriptor against the recorded identity before the first publication, then closes the source and releases the opening key. All later recovery checks compare against the retained source fingerprint; they never reopen the original source. The delivered-key check compares the exact re-encrypted backup bytes before private-key import. Its successful report includes `keyBackupSha3_512` for independent retention. The three delivered threshold pairs and the full set must recover the expected source fingerprint before `kitComplete` becomes true.

The large sealed carrier writer uses the same QVSP prefix, ML-KEM-1024 encapsulation, outer KMAC key check, per-record keys, nonces and AEAD contexts as the ordinary writer. It chooses one padding class that fits the entire cohort before sealing the first sibling. Each QVSP has its fixed 184-byte prefix, the exact QVIC byte stream and zero padding to that class. Only QVCS ciphertext goes to the private carrier store. Readback checks framing, recipient binding, all record tags, padding, fragment commitment and sealed QVIC controls before any carrier publication. The original in-memory writer cap stays in force for its callers.

The streamed writer uses the systematic RFC 5510 generator for every personal geometry. During large-profile recovery the decoder checks all extra rows and the zero tail. It keeps the 9 MiB secret budget by authenticating a complete encrypted spool record and retaining only its current range per basis row. When a range is smaller than a record, the decoder authenticates the same record again for the next range. Each ciphertext record contributes once to the frozen spool digest, and every range advances the plaintext position in order. Ordinary recovery keeps its existing admission ceiling.

In distinct-custodian large creation the supplied public keys are unique and every key is parsed before secret generation. Every exact inner capsule is sealed twice in the same cohort padding class, with independent salts and encapsulations. Its recipient gets the first ciphertext. An ephemeral private key opens the second ciphertext to self-check every planned subset and the full set in private unlinked storage. The verifier discards the temporary key and these copies before publication. Original recipient carriers receive byte-identical staged and delivered readback. The result reports delivery and pending custodian confirmation.

The large sealed reader admits at most 16 candidate keys on a batch of at most 16 carriers. Ordinary CLI recovery keeps its three-key ceiling. The CLI opens and validates public inputs before consuming the bounded key lines on fd 3. Creator free-space checks accumulate all co-located placements by the device of the held directory. The first capsule volume bears private scratch and decoder stores, and each output volume bears its own delivered files.

Ordinary and large physical restore and verify select the public sealed generation and suite from every admitted QVCS header before reading recipient backups or fd 3. An unsupported suite in the active generation ends the entire batch before key input. The ordinary unnamed profile marks a foreign-generation capsule as `unsupported-generation` at its input position and attempts recovery from the remaining eligible capsules under the original quorum. Named profiles and large recovery reject the batch for that generation mismatch. An ordinary damaged capsule in the active suite retains its per-position classification.
