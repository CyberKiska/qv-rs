//! The creator's own recovery checks: a kit is recovered in memory from chosen subsets of its
//! capsules, through the unchanged M2 recovery, and every recovered entry is compared with the
//! source. Nothing here writes a file; the caller decides which capsule bytes to present (the
//! creator's copies before delivery, or the delivered files read back after it).

use fips203::ml_kem_1024;
use fips203::traits::{KeyGen, SerDes};
use zeroize::Zeroizing;

use crate::v3::archive_objects::TypedReference;
use crate::v3::create::CreationEntry;
use crate::v3::m2::{
    recipient_public_key_digest, recover_qvcs_sources_to_transactional_publication,
    recover_qvct_sources_to_transactional_publication, representation_entry_digest,
    ExploratoryImmutableByteSource, ExploratoryQvrpStagedPublication,
    ExploratoryTransactionalStore, M2Error, M2ErrorCode, M2Result, QvcsCandidate,
    QvrpEntryPublicationContext, QvrpPublicationAuthorization, RecoveryIntent,
    RecoveryPublicationCounters, SliceSource, SpoolOperationError, SpoolOperationResult,
    Stage11Limits,
};

/// Beyond this many subsets of the threshold size, the check uses cyclic windows.
pub const SELF_CHECK_SUBSET_CAP: usize = 35;
const CHUNK: usize = 1_048_576;
/// One spool of a check: the creation cap bounds every payload far below this.
const STORE_MAXIMUM_BYTES: usize = 64 * 1024 * 1024;
const AUTHENTICATED_QVFR_MAXIMUM_BYTES: u64 = 8_590_659_620;
const RS_WORK_UNITS: u64 = 64 * 1024 * 1024;
/// RFC 9935 seed-only ML-KEM-1024 private key: this prefix, then the 64-byte seed.
const SEED_KEY_PREFIX: [u8; 22] = [
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x03, 0x04, 0x42, 0x80, 0x40,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubsetCover {
    /// Every subset of the threshold size.
    Exhaustive,
    /// `min(count, cap)` windows of consecutive positions, wrapping: not exhaustive.
    CyclicWindows,
}

impl SubsetCover {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exhaustive => "exhaustive",
            Self::CyclicWindows => "cyclic-windows",
        }
    }
}

pub struct SubsetPlan {
    pub cover: SubsetCover,
    pub subsets: Vec<Vec<usize>>,
}

/// The JavaScript creator's plan: every subset of `size` of `count` positions when there are at
/// most `SELF_CHECK_SUBSET_CAP`, in lexicographic order; otherwise `min(count, cap)` windows of
/// `size` consecutive positions, wrapping, window j starting at floor(j * count / windows).
pub fn self_check_subsets(count: usize, size: usize) -> M2Result<SubsetPlan> {
    if size < 2 || size >= count || count > 255 {
        return Err(M2Error::new(M2ErrorCode::FormatInvalid));
    }
    let choose = size.min(count - size);
    let mut total: usize = 1;
    for step in 1..=choose {
        if total > SELF_CHECK_SUBSET_CAP {
            break;
        }
        total = total * (count - choose + step) / step;
    }
    if total <= SELF_CHECK_SUBSET_CAP {
        let mut subsets = Vec::with_capacity(total);
        let mut pick: Vec<usize> = (0..size).collect();
        loop {
            subsets.push(pick.clone());
            let Some(position) = (0..size).rev().find(|&i| pick[i] < count - size + i) else {
                break;
            };
            pick[position] += 1;
            for i in position + 1..size {
                pick[i] = pick[i - 1] + 1;
            }
        }
        return Ok(SubsetPlan {
            cover: SubsetCover::Exhaustive,
            subsets,
        });
    }
    let windows = count.min(SELF_CHECK_SUBSET_CAP);
    let subsets = (0..windows)
        .map(|window| {
            let start = window * count / windows;
            let mut subset: Vec<usize> = (0..size).map(|i| (start + i) % count).collect();
            subset.sort_unstable();
            subset
        })
        .collect();
    Ok(SubsetPlan {
        cover: SubsetCover::CyclicWindows,
        subsets,
    })
}

/// An ML-KEM-1024 key held as its seed-only RFC 9935 encoding: the owner's key, or a throwaway
/// key for checking carriers sealed to custodians. The public key is expanded from the seed by
/// FIPS 203 key generation. No `Debug`.
pub struct SeedKey {
    encoded: Zeroizing<[u8; 86]>,
    public_key: Vec<u8>,
    digest: [u8; 64],
}

impl SeedKey {
    pub fn from_seed(seed: &[u8; 64]) -> M2Result<Self> {
        let mut d = Zeroizing::new([0_u8; 32]);
        let mut z = Zeroizing::new([0_u8; 32]);
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);
        let (public, private) = ml_kem_1024::KG::keygen_from_seed(*d, *z);
        drop(Zeroizing::new(private.into_bytes()));
        let public_key = public.into_bytes().to_vec();
        let digest = recipient_public_key_digest(&public_key)?;
        let mut encoded = Zeroizing::new([0_u8; 86]);
        encoded[..SEED_KEY_PREFIX.len()].copy_from_slice(&SEED_KEY_PREFIX);
        encoded[SEED_KEY_PREFIX.len()..].copy_from_slice(seed);
        Ok(Self {
            encoded,
            public_key,
            digest,
        })
    }

    /// The raw 1,568-byte encapsulation key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn reference(&self) -> TypedReference {
        TypedReference::from_digest("public-key", &self.digest)
    }

    pub fn seed(&self) -> &[u8; 64] {
        self.encoded[SEED_KEY_PREFIX.len()..]
            .try_into()
            .expect("the seed is the last 64 bytes")
    }

    /// The candidate the M2 opener takes: this key's seed-only encoding and its claimed digest.
    pub fn candidate(&self) -> QvcsCandidate<'_> {
        QvcsCandidate {
            claimed_public_key_digest: self.digest,
            kem_suite_id: "ML-KEM-1024-FIPS203-v1",
            key_object_generation: "QV-KEY-OBJECT-GENERATION-1",
            private_key_der: self.encoded.as_slice(),
            private_key_encoding_id: "ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1",
        }
    }
}

/// One spool, held as one allocation per append so that growth never leaves a copy behind.
#[derive(Default)]
struct MemoryStore {
    chunks: Vec<(usize, Zeroizing<Vec<u8>>)>,
    length: usize,
}

impl ExploratoryTransactionalStore for MemoryStore {
    fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool> {
        if bytes.len() > CHUNK || bytes.len() > STORE_MAXIMUM_BYTES - self.length {
            return Err(SpoolOperationError);
        }
        if !bytes.is_empty() {
            let mut chunk = Vec::new();
            chunk
                .try_reserve_exact(bytes.len())
                .map_err(|_| SpoolOperationError)?;
            self.chunks
                .try_reserve(1)
                .map_err(|_| SpoolOperationError)?;
            chunk.extend_from_slice(bytes);
            self.length += bytes.len();
            self.chunks.push((self.length, Zeroizing::new(chunk)));
        }
        Ok(true)
    }

    fn finish(&mut self, expected_byte_length: u64) -> SpoolOperationResult<bool> {
        Ok(self.length as u64 == expected_byte_length)
    }

    fn quarantine(&mut self) -> SpoolOperationResult<bool> {
        self.remove()
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize> {
        let mut position = usize::try_from(offset).map_err(|_| SpoolOperationError)?;
        if output.len() > CHUNK || position > self.length {
            return Err(SpoolOperationError);
        }
        let first = self.chunks.partition_point(|(end, _)| *end <= position);
        let mut written = 0;
        for (end, chunk) in &self.chunks[first..] {
            let count = (end - position).min(output.len() - written);
            let start = position - (end - chunk.len());
            output[written..written + count].copy_from_slice(&chunk[start..start + count]);
            written += count;
            position += count;
            if written == output.len() {
                break;
            }
        }
        Ok(written)
    }

    fn remove(&mut self) -> SpoolOperationResult<bool> {
        self.chunks.clear();
        self.length = 0;
        Ok(true)
    }
}

/// Source-derived private metadata for delivery checks after source plaintext is dropped.
pub struct EntryFingerprint {
    name: Zeroizing<String>,
    media: Option<Zeroizing<String>>,
    length: u64,
    digest: Zeroizing<[u8; 64]>,
}

impl EntryFingerprint {
    pub fn from_digest(
        name: &str,
        media: Option<&str>,
        length: u64,
        digest: Zeroizing<[u8; 64]>,
    ) -> Self {
        Self {
            name: Zeroizing::new(name.to_owned()),
            media: media.map(|m| Zeroizing::new(m.to_owned())),
            length,
            digest,
        }
    }
    pub fn capture(entry: &CreationEntry<'_>) -> M2Result<Self> {
        Ok(Self::from_digest(
            entry.logical_name,
            entry.media_type,
            entry.bytes.len() as u64,
            Zeroizing::new(representation_entry_digest(entry.bytes)?),
        ))
    }
}

#[derive(Clone, Copy)]
pub enum ExpectedEntries<'a> {
    Bytes(&'a [CreationEntry<'a>]),
    Fingerprints(&'a [EntryFingerprint]),
}

/// The reader verifies each emitted entry's bytes against its authenticated, length-bound
/// digest. In fingerprint mode the independent source digest must match that context. In
/// byte mode every emitted chunk is additionally compared with the original source bytes.
struct Comparison<'a> {
    expected: Option<ExpectedEntries<'a>>,
    entry_count: usize,
    committed: bool,
}

struct Entry {
    index: usize,
    written: usize,
}

impl ExploratoryQvrpStagedPublication for Comparison<'_> {
    type EntryTransaction = Entry;
    type Transaction = usize;

    fn begin(
        &mut self,
        authorization: QvrpPublicationAuthorization,
    ) -> SpoolOperationResult<usize> {
        let count = authorization.entry_count as usize;
        if let Some(expected) = self.expected {
            let (entries, total) = match expected {
                ExpectedEntries::Bytes(entries) => (
                    entries.len(),
                    entries
                        .iter()
                        .map(|entry| entry.bytes.len() as u64)
                        .sum::<u64>(),
                ),
                ExpectedEntries::Fingerprints(entries) => (
                    entries.len(),
                    entries.iter().map(|entry| entry.length).sum::<u64>(),
                ),
            };
            if count != entries || authorization.aggregate_entry_bytes != total {
                return Err(SpoolOperationError);
            }
        }
        if count == 0 {
            return Err(SpoolOperationError);
        }
        self.entry_count = count;
        Ok(0)
    }

    fn begin_entry(
        &mut self,
        entries: &mut usize,
        context: QvrpEntryPublicationContext<'_>,
    ) -> SpoolOperationResult<Entry> {
        let index = context.index as usize;
        if index != *entries || index >= self.entry_count {
            return Err(SpoolOperationError);
        }
        if let Some(expected) = self.expected {
            let (name, media, length) = match expected {
                ExpectedEntries::Bytes(entries) => {
                    let entry = &entries[index];
                    (
                        entry.logical_name,
                        entry.media_type,
                        entry.bytes.len() as u64,
                    )
                }
                ExpectedEntries::Fingerprints(entries) => {
                    let entry = &entries[index];
                    if *entry.digest != *context.representation_entry_digest {
                        return Err(SpoolOperationError);
                    }
                    (
                        entry.name.as_str(),
                        entry.media.as_ref().map(|m| m.as_str()),
                        entry.length,
                    )
                }
            };
            if context.logical_name != name
                || context.media_type != media
                || context.expected_byte_length != length
            {
                return Err(SpoolOperationError);
            }
        }
        Ok(Entry { index, written: 0 })
    }

    fn rollback_entry(&mut self, _: &mut usize, _: &mut Entry) -> SpoolOperationResult<bool> {
        Ok(true)
    }

    fn commit(&mut self, entries: &mut usize) -> SpoolOperationResult<bool> {
        self.committed = *entries == self.entry_count;
        Ok(self.committed)
    }

    fn finish(
        &mut self,
        entries: &mut usize,
        authorization: QvrpPublicationAuthorization,
    ) -> SpoolOperationResult<bool> {
        Ok(*entries == authorization.entry_count as usize)
    }

    fn finish_entry(
        &mut self,
        entries: &mut usize,
        entry: &mut Entry,
        context: QvrpEntryPublicationContext<'_>,
    ) -> SpoolOperationResult<bool> {
        if entry.written as u64 != context.expected_byte_length {
            return Ok(false);
        }
        *entries += 1;
        Ok(true)
    }

    fn rollback(&mut self, _: &mut usize) -> SpoolOperationResult<bool> {
        Ok(true)
    }

    fn write_entry(
        &mut self,
        _: &mut usize,
        entry: &mut Entry,
        bytes: &[u8],
        offset: u64,
        context: QvrpEntryPublicationContext<'_>,
    ) -> SpoolOperationResult<bool> {
        let end = entry.written + bytes.len();
        let fits = match self.expected {
            Some(ExpectedEntries::Bytes(entries)) => {
                entries[entry.index].bytes.get(entry.written..end) == Some(bytes)
            }
            _ => end as u64 <= context.expected_byte_length,
        };
        if offset != entry.written as u64 || !fits {
            return Ok(false);
        }
        entry.written = end;
        Ok(true)
    }
}

/// Reopen large transparent carriers through the same release transaction and compare the
/// authenticated entry metadata with an independent digest of the held creator source.
pub fn check_streamed_transparent_kit<S: ExploratoryTransactionalStore>(
    sources: &mut [&mut dyn ExploratoryImmutableByteSource],
    intent: &RecoveryIntent,
    expected: &EntryFingerprint,
    admission: crate::v3::m2::LargeRecoveryAdmission,
    create_store: impl FnMut() -> SpoolOperationResult<S>,
    cancel: impl FnMut() -> bool,
) -> M2Result<bool> {
    check_streamed_kit(
        sources,
        intent,
        expected,
        admission,
        None,
        create_store,
        cancel,
    )
}

/// Run the bounded, authenticated transaction against independently fingerprinted input.
pub fn check_streamed_kit<S: ExploratoryTransactionalStore>(
    sources: &mut [&mut dyn ExploratoryImmutableByteSource],
    intent: &RecoveryIntent,
    expected: &EntryFingerprint,
    admission: crate::v3::m2::LargeRecoveryAdmission,
    key: Option<&SeedKey>,
    mut create_store: impl FnMut() -> SpoolOperationResult<S>,
    cancel: impl FnMut() -> bool,
) -> M2Result<bool> {
    let mut publication = Comparison {
        expected: Some(ExpectedEntries::Fingerprints(std::slice::from_ref(
            expected,
        ))),
        entry_count: 0,
        committed: false,
    };
    let limits = Stage11Limits {
        maximum_rs_work_units: admission.maximum_work_units(),
    };
    let store = |_, _| create_store();
    let random = |_, _, out: &mut [u8]| getrandom::fill(out).map_err(|_| SpoolOperationError);
    let authorize = |auth: QvrpPublicationAuthorization| auth.entry_count == 1;
    let mut counters = RecoveryPublicationCounters::default();
    let result = match key {
        Some(key) => recover_qvcs_sources_to_transactional_publication(
            sources,
            &[key.candidate()],
            admission,
            intent,
            limits,
            |_| true,
            || true,
            |_| true,
            store,
            random,
            &mut publication,
            authorize,
            &mut counters,
            cancel,
        ),
        None => recover_qvct_sources_to_transactional_publication(
            sources,
            admission,
            intent,
            limits,
            || true,
            |_| true,
            store,
            random,
            &mut publication,
            authorize,
            &mut counters,
            cancel,
        ),
    }?;
    Ok(result.publication.committed && publication.committed)
}

/// Recover the kit from `capsules` (all transparent, or all sealed to `key`) under the pin, in
/// memory, and report whether every entry came back equal to `expected`, in order, with its
/// name and media type. A refusal or a mismatch is `Ok(false)`; only a cancellation is an error.
pub fn recovers_entries(
    capsules: &[&[u8]],
    recovery_intent: &RecoveryIntent,
    key: Option<&SeedKey>,
    expected: &[CreationEntry<'_>],
    cancel: impl FnMut() -> bool,
) -> M2Result<bool> {
    recovers_expected_entries(
        capsules,
        recovery_intent,
        key,
        ExpectedEntries::Bytes(expected),
        cancel,
    )
}

/// Verify a delivered kit against the original source bytes or their retained fingerprints.
pub fn recovers_expected_entries(
    capsules: &[&[u8]],
    recovery_intent: &RecoveryIntent,
    key: Option<&SeedKey>,
    expected: ExpectedEntries<'_>,
    cancel: impl FnMut() -> bool,
) -> M2Result<bool> {
    recover(capsules, recovery_intent, key, Some(expected), cancel)
}

/// Recover transparent capsules under the pin in memory and discard the entries: the whole
/// chain is authenticated, payload included, with no source to compare. A refusal is false.
pub fn recovers_any(
    capsules: &[&[u8]],
    recovery_intent: &RecoveryIntent,
    cancel: impl FnMut() -> bool,
) -> M2Result<bool> {
    recover(capsules, recovery_intent, None, None, cancel)
}

fn recover(
    capsules: &[&[u8]],
    recovery_intent: &RecoveryIntent,
    key: Option<&SeedKey>,
    expected: Option<ExpectedEntries<'_>>,
    mut cancel: impl FnMut() -> bool,
) -> M2Result<bool> {
    let mut sources: Vec<SliceSource<'_>> =
        capsules.iter().map(|bytes| SliceSource(bytes)).collect();
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = sources
        .iter_mut()
        .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    let limits = Stage11Limits {
        maximum_rs_work_units: RS_WORK_UNITS,
    };
    let mut publication = Comparison {
        expected,
        entry_count: 0,
        committed: false,
    };
    let mut counters = RecoveryPublicationCounters::default();
    let mut cancelled = false;
    let mut cancel = || {
        cancelled |= cancel();
        cancelled
    };
    let create_store = |_, _| Ok(MemoryStore::default());
    let random_bytes =
        |_, _, output: &mut [u8]| getrandom::fill(output).map_err(|_| SpoolOperationError);
    let authorize = |authorization: QvrpPublicationAuthorization| authorization.entry_count >= 1;
    let result = match key {
        None => recover_qvct_sources_to_transactional_publication(
            &mut sources,
            AUTHENTICATED_QVFR_MAXIMUM_BYTES,
            recovery_intent,
            limits,
            || true,
            |_| true,
            create_store,
            random_bytes,
            &mut publication,
            authorize,
            &mut counters,
            &mut cancel,
        ),
        Some(key) => recover_qvcs_sources_to_transactional_publication(
            &mut sources,
            &[key.candidate()],
            AUTHENTICATED_QVFR_MAXIMUM_BYTES,
            recovery_intent,
            limits,
            |_| true,
            || true,
            |_| true,
            create_store,
            random_bytes,
            &mut publication,
            authorize,
            &mut counters,
            &mut cancel,
        ),
    };
    if cancelled {
        return Err(M2Error::new(M2ErrorCode::Cancelled));
    }
    Ok(result.is_ok_and(|result| result.publication.committed) && publication.committed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subset_plans_match_the_javascript_creator() {
        let plan = self_check_subsets(3, 2).unwrap();
        assert_eq!(plan.cover, SubsetCover::Exhaustive);
        assert_eq!(plan.subsets, vec![vec![0, 1], vec![0, 2], vec![1, 2]]);
        // 3-of-7 has exactly the cap, 35 subsets; 4-of-8 has 70 and switches to windows.
        let plan = self_check_subsets(7, 3).unwrap();
        assert_eq!(
            (plan.cover, plan.subsets.len()),
            (SubsetCover::Exhaustive, 35)
        );
        assert_eq!(plan.subsets[34], vec![4, 5, 6]);
        let plan = self_check_subsets(16, 8).unwrap();
        assert_eq!(plan.cover, SubsetCover::CyclicWindows);
        assert_eq!(plan.subsets.len(), 16);
        assert_eq!(plan.subsets[15], vec![0, 1, 2, 3, 4, 5, 6, 15]);
        for (count, size) in [(2, 2), (3, 1), (3, 3), (256, 2)] {
            assert!(self_check_subsets(count, size).is_err(), "{count} {size}");
        }
    }
}
