//! Restore over explicit local files. It runs the existing
//! recovery and its transactional publication; no parser is added here. Capsule
//! kind is classified from the clear four-byte framing only, nothing is guessed,
//! imported or converted, and nothing is ever replaced.
use anyhow::Result;

use super::super::{CliContext, RestoreArgs, VerifyArgs};

/// Restore owns the process working directory. Finish the transaction, drop its
/// resources, then exit without returning that directory to another command.
pub(super) fn run_restore(args: RestoreArgs, ctx: CliContext) -> ! {
    #[cfg(unix)]
    {
        crate::finish(unix::restore(args, ctx))
    }
    #[cfg(not(unix))]
    {
        let _ = (args, ctx);
        crate::finish(Err(anyhow::anyhow!(
            "restore requires a Unix platform with positional file reads"
        )))
    }
}

pub(super) fn run_clean_orphan(stage: &std::path::Path, ctx: CliContext) -> ! {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    crate::finish(unix::orphan::clean(stage, ctx));
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (stage, ctx);
        crate::finish(Err(anyhow::anyhow!(
            "Rust orphan cleanup requires macOS or Linux"
        )));
    }
}

pub(super) fn run_verify(args: VerifyArgs, ctx: CliContext) -> Result<()> {
    #[cfg(unix)]
    {
        unix::verify(args, ctx)
    }
    #[cfg(not(unix))]
    {
        let _ = (args, ctx);
        anyhow::bail!("verify requires a Unix platform with positional file reads")
    }
}

#[cfg(unix)]
pub(crate) mod unix {
    pub(crate) mod large;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) mod orphan;
    mod tree;
    use large::SpoolPool;
    use qvault_core::carrier::{
        LargeRecoveryAdmission, RecoveryResourceLimits, LARGE_CARRIER_BYTES,
    };
    use std::cell::{Cell, OnceCell};
    use std::fs::{self, File};
    #[cfg(test)]
    use std::fs::{DirBuilder, OpenOptions};
    #[cfg(feature = "deterministic-test-vectors")]
    use std::io::Read;
    use std::io::Write;
    #[cfg(test)]
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    use anyhow::{bail, Context, Result};
    use qvault_core::archive_objects::TypedReference;
    use qvault_core::bytes::to_hex;
    use qvault_core::carrier::{
        admit_qvcs_open_selector, open_qvcs_source, read_qvcs_structure_source, read_qvct_source,
        recover_qvcs_sources_to_transactional_publication,
        recover_qvct_sources_to_transactional_publication, sha3_512_source, verify_qvct_source,
        ByteSourceError, CarrierError, CarrierErrorCode, CarrierResult, ImmutableByteSource,
        QvcsCandidate, QvcsOpenCounters, QvrpEntryPublicationContext, QvrpPublicationAuthorization,
        QvrpStagedPublication, RecoveryIntent, RecoveryPublicationCounters,
        RecoveryPublicationResult, SpoolOperationError, SpoolOperationResult, SpoolPurpose,
        Stage11Limits, TransactionalStore, ORDINARY_BATCH_BYTES,
    };
    use qvault_core::error::{coded, QvCode};
    use qvault_directory::process;
    use qvault_openssl_provider::{open_ml_kem_1024_seed_backup, Pkcs8BackupError};
    use serde_json::json;
    use zeroize::Zeroizing;

    use super::super::super::errors::qv_code_string;
    use super::super::super::{
        command_name_from_args, exit_code, reported_exit, CliContext, RestoreArgs, VerifyArgs,
    };
    #[cfg(test)]
    use super::super::files::is_anonymous_secret_pipe;
    use super::super::files::FileSource;
    use super::super::files::{
        explicit_path, inputs_unchanged, open_regular, public_key_reference, read_backup_secrets,
        read_bounded_control, refuse, FileIdentity, OutputParent,
    };

    const MINIMUM_CAPSULES: usize = 2;
    /// A custodian confirms their own capsule alone, so a drill may take one.
    const MINIMUM_DRILL_CAPSULES: usize = 1;
    const MAXIMUM_CAPSULES: usize = 16;
    /// One key per custodian of the initial 3-capsule geometry.
    const MAXIMUM_KEYS: usize = 3;
    /// Aggregate ciphertext budget for memory-backed spools in a restore or drill.
    const SPOOL_MEMORY_BYTES: usize = 512 * 1024 * 1024;
    const MAXIMUM_CAPSULE_BYTES: u64 = 17 * 1024 * 1024;
    const MAXIMUM_ENTRY_BYTES: u64 = 17 * 1024 * 1024;
    const MAXIMUM_CONTROL_BYTES: u64 = 4_096;
    const CHUNK: usize = 1_048_576;
    // The QVFR wire maximum and the 64 Mi charged Reed-Solomon work units that the
    // advertised-maximum recovery qualifies.
    const AUTHENTICATED_QVFR_MAXIMUM_BYTES: u64 = 8_590_659_620;
    const RS_WORK_UNITS: u64 = 64 * 1024 * 1024;
    const SEED_WRAPPER_BYTES: usize = 86;
    /// RFC 9935 seed-only ML-KEM-1024 private key: this prefix, then the 64-byte seed.
    const SEED_WRAPPER_PREFIX: [u8; 22] = [
        0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x04, 0x03, 0x04, 0x42, 0x80, 0x40,
    ];
    const QVCS_MAGIC: &[u8; 4] = b"QVCS";
    const QVCT_MAGIC: &[u8; 4] = b"QVCT";
    const KEM_SUITE_ID: &str = "ML-KEM-1024-FIPS203-v1";
    const KEY_OBJECT_GENERATION: &str = "QV-KEY-OBJECT-GENERATION-1";
    const KEY_ENCODING_ID: &str = "ML-KEM-1024-RFC9935-SEED-ONEASYMMETRICKEY-v1";
    const STAGING_PREFIX: &str = ".qv-v3-restore-v1-";

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum CapsuleKind {
        Sealed,
        Transparent,
    }

    impl CapsuleKind {
        fn as_str(self) -> &'static str {
            match self {
                Self::Sealed => "sealed",
                Self::Transparent => "transparent",
            }
        }
    }

    /// What one supplied input contributed, by the caller's own position. Nothing
    /// here is secret: a wrong key and damage are deliberately not distinguished.
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum InputStatus {
        NotEvaluated,
        Opened,
        PolicyIneligible,
        LockedOrCorrupt,
        Duplicate,
        FormatInvalid,
        ResourceLimit,
        UnsupportedGeneration,
        UnsupportedSuite,
        Unreadable,
        Unsupported,
    }

    impl InputStatus {
        fn as_str(self) -> &'static str {
            match self {
                Self::NotEvaluated => "not-evaluated",
                Self::Opened => "opened",
                Self::PolicyIneligible => "policy-ineligible",
                Self::LockedOrCorrupt => "locked-or-corrupt",
                Self::Duplicate => "duplicate",
                Self::FormatInvalid => "format-invalid",
                Self::ResourceLimit => "resource-limit",
                Self::UnsupportedGeneration => "unsupported-generation",
                Self::UnsupportedSuite => "unsupported-suite",
                Self::Unreadable => "unreadable",
                Self::Unsupported => "unsupported",
            }
        }

        /// The public class of an input's own failure. Any other failure is not a
        /// fact about this input, and is not turned into one.
        fn of_failure(error: CarrierError, authentication: &[CarrierErrorCode]) -> Option<Self> {
            match error.code() {
                CarrierErrorCode::FormatInvalid => Some(Self::FormatInvalid),
                CarrierErrorCode::ResourceLimit => Some(Self::ResourceLimit),
                CarrierErrorCode::UnsupportedGeneration => Some(Self::UnsupportedGeneration),
                CarrierErrorCode::UnsupportedSuite => Some(Self::UnsupportedSuite),
                code if authentication.contains(&code) => Some(Self::LockedOrCorrupt),
                _ => None,
            }
        }
    }

    fn read_control(path: &Path, role: &str) -> Result<Zeroizing<Vec<u8>>> {
        read_bounded_control(path, role, MAXIMUM_CONTROL_BYTES)
    }

    struct FileStore {
        file: Option<File>,
        length: u64,
        path: PathBuf,
        directory: Option<File>,
    }

    impl TransactionalStore for FileStore {
        fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool> {
            if bytes.len() > CHUNK {
                return Err(SpoolOperationError);
            }
            let file = self.file.as_mut().ok_or(SpoolOperationError)?;
            file.write_all_at(bytes, self.length)
                .map_err(|_| SpoolOperationError)?;
            self.length = self
                .length
                .checked_add(bytes.len() as u64)
                .ok_or(SpoolOperationError)?;
            Ok(true)
        }

        fn finish(&mut self, expected_byte_length: u64) -> SpoolOperationResult<bool> {
            let file = self.file.as_mut().ok_or(SpoolOperationError)?;
            file.flush().map_err(|_| SpoolOperationError)?;
            Ok(self.length == expected_byte_length
                && file.metadata().map_err(|_| SpoolOperationError)?.len() == expected_byte_length)
        }

        fn quarantine(&mut self) -> SpoolOperationResult<bool> {
            self.remove()
        }

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize> {
            if output.len() > CHUNK || offset > self.length {
                return Err(SpoolOperationError);
            }
            let wanted = output.len().min((self.length - offset) as usize);
            let file = self.file.as_ref().ok_or(SpoolOperationError)?;
            file.read_exact_at(&mut output[..wanted], offset)
                .map_err(|_| SpoolOperationError)?;
            Ok(wanted)
        }

        fn remove(&mut self) -> SpoolOperationResult<bool> {
            if let Some(dir) = &self.directory {
                let Some(held) = self.file.take() else {
                    return Ok(true);
                };
                let name = self.path.file_name().ok_or(SpoolOperationError)?;
                let current =
                    qvault_directory::regular(dir, name).map_err(|_| SpoolOperationError)?;
                let a = current.metadata().map_err(|_| SpoolOperationError)?;
                let b = held.metadata().map_err(|_| SpoolOperationError)?;
                if a.ino() != b.ino() || a.dev() != b.dev() || a.nlink() != 1 {
                    return Err(SpoolOperationError);
                }
                qvault_directory::remove(dir, name, false).map_err(|_| SpoolOperationError)?;
                return Ok(true);
            }
            drop(self.file.take());
            match fs::remove_file(&self.path) {
                Ok(()) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
                Err(_) => Err(SpoolOperationError),
            }
        }
    }

    #[cfg(test)]
    fn private_file(path: &Path) -> std::io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        qvault_directory::no_extended_acl(&file)?;
        Ok(file)
    }

    struct Staged {
        file: Option<File>,
        expected: u64,
        written: u64,
    }

    struct Transaction {
        single: Option<(File, [u8; 64])>,
        tree: Option<tree::Tree>,
        #[cfg(test)]
        staged: PathBuf,
        aggregate: u64,
        entries: u32,
    }

    /// One output file, committed by a no-replace hard link from a private stage.
    struct SingleFilePublication {
        directory_output: bool,
        output: PathBuf,
        parent: OutputParent,
        staging: Rc<OnceCell<Staging>>,
        memory_remaining: Rc<Cell<usize>>,
        disk_pool: Option<Rc<SpoolPool>>,
        maximum_entry_bytes: u64,
        inputs: Vec<(File, FileIdentity)>,
        committed_file: Option<File>,
        cleanup_incomplete: bool,
        entry_bytes: u64,
    }

    impl SingleFilePublication {
        fn inputs_unchanged(&self) -> bool {
            inputs_unchanged(&self.inputs)
        }

        fn path_confirmed(&self, requested: &Path) -> bool {
            self.parent.name_is_current()
                && self.committed_file.as_ref().is_some_and(|file| {
                    file.metadata().is_ok_and(|held| {
                        fs::symlink_metadata(requested).is_ok_and(|named| {
                            named.dev() == held.dev() && named.ino() == held.ino()
                        })
                    })
                })
        }
    }

    impl QvrpStagedPublication for SingleFilePublication {
        type EntryTransaction = Staged;
        type Transaction = Transaction;

        fn begin(
            &mut self,
            authorization: QvrpPublicationAuthorization,
        ) -> SpoolOperationResult<Transaction> {
            if !(1..=if self.directory_output {
                tree::FILES as u32
            } else {
                1
            })
                .contains(&authorization.entry_count)
                || authorization.aggregate_entry_bytes > self.maximum_entry_bytes
            {
                return Err(SpoolOperationError);
            }
            let stage = self.staging.get().ok_or(SpoolOperationError)?;
            let tree = if self.directory_output {
                let name = stage.path.file_name().ok_or(SpoolOperationError)?;
                let held = stage.held.try_clone().map_err(|_| SpoolOperationError)?;
                Some(
                    tree::Tree::create(held, name.to_str().ok_or(SpoolOperationError)?)
                        .map_err(|_| SpoolOperationError)?,
                )
            } else {
                None
            };
            Ok(Transaction {
                single: None,
                tree,
                #[cfg(test)]
                staged: stage.path.join("output.stage"),
                aggregate: 0,
                entries: 0,
            })
        }

        fn begin_entry(
            &mut self,
            transaction: &mut Transaction,
            context: QvrpEntryPublicationContext<'_>,
        ) -> SpoolOperationResult<Staged> {
            // Authenticated entry names never select the destination.
            if context.index != transaction.entries
                || (transaction.tree.is_none() && context.index != 0)
                || context.expected_byte_length > self.maximum_entry_bytes
            {
                return Err(SpoolOperationError);
            }
            let file = if let Some(tree) = &mut transaction.tree {
                tree.entry(
                    context.logical_name,
                    context.expected_byte_length,
                    *context.representation_entry_digest,
                )
            } else {
                let stage = self.staging.get().ok_or(SpoolOperationError)?;
                qvault_directory::make_file(&stage.held, "output.stage".as_ref())
            }
            .map_err(|_| SpoolOperationError)?;
            qvault_directory::no_extended_acl(&file).map_err(|_| SpoolOperationError)?;
            if transaction.tree.is_none() {
                transaction.single = Some((
                    file.try_clone().map_err(|_| SpoolOperationError)?,
                    *context.representation_entry_digest,
                ));
            }
            Ok(Staged {
                file: Some(file),
                expected: context.expected_byte_length,
                written: 0,
            })
        }

        fn rollback_entry(
            &mut self,
            transaction: &mut Transaction,
            entry: &mut Staged,
        ) -> SpoolOperationResult<bool> {
            drop(entry.file.take());
            if transaction.tree.is_some() {
                return Ok(true);
            }
            remove_staged(
                self.staging.get(),
                transaction.single.as_ref().map(|(file, _)| file),
            )
        }

        fn commit(&mut self, transaction: &mut Transaction) -> SpoolOperationResult<bool> {
            let staging = self.staging.get().ok_or(SpoolOperationError)?;
            let named = qvault_directory::directory(
                &self.parent.directory,
                staging.path.file_name().ok_or(SpoolOperationError)?,
            )
            .map_err(|_| SpoolOperationError)?
            .metadata()
            .map_err(|_| SpoolOperationError)?;
            let held = staging.held.metadata().map_err(|_| SpoolOperationError)?;
            if (named.dev(), named.ino()) != (held.dev(), held.ino()) {
                return Ok(false);
            }
            let spools_remain = self.memory_remaining.get() != SPOOL_MEMORY_BYTES
                || self.disk_pool.as_ref().is_some_and(|pool| !pool.empty())
                || qvault_directory::directory(&staging.held, "spools".as_ref())
                    .and_then(|d| qvault_directory::names(&d, 0))
                    .is_err();
            if self.committed_file.is_some()
                || spools_remain
                || !self.inputs_unchanged()
                || !self.parent.name_is_current()
            {
                return Ok(false);
            }
            if let Some(tree) = &transaction.tree {
                match tree.check_and_commit(&self.parent.directory, self.output.as_os_str()) {
                    Ok(file) => self.committed_file = Some(file),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
                    Err(_) => return Err(SpoolOperationError),
                }
                self.cleanup_incomplete |= self.parent.directory.sync_all().is_err();
                return Ok(true);
            }
            let (held, digest) = transaction.single.as_mut().ok_or(SpoolOperationError)?;
            tree::verify_contents(
                held,
                transaction.aggregate,
                digest,
                &mut Zeroizing::new(vec![0; CHUNK]),
            )
            .map_err(|_| SpoolOperationError)?;
            let file = qvault_directory::regular(&staging.held, "output.stage".as_ref())
                .map_err(|_| SpoolOperationError)?;
            if FileIdentity::of(&file.metadata().map_err(|_| SpoolOperationError)?)
                != FileIdentity::of(&held.metadata().map_err(|_| SpoolOperationError)?)
                || qvault_directory::no_extended_acl(&file).is_err()
            {
                return Ok(false);
            }

            match qvault_directory::link_file(
                &staging.held,
                "output.stage".as_ref(),
                &self.parent.directory,
                self.output.file_name().ok_or(SpoolOperationError)?,
            ) {
                Ok(()) => {}
                // The output exists: never replaced, nothing became visible.
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Ok(false)
                }
                Err(_) => return Err(SpoolOperationError),
            }
            // Visible from here on: never report rollback. Cleanup and the directory
            // sync are observations, and a failure of either is only reported.
            self.committed_file = Some(file);
            self.cleanup_incomplete |=
                qvault_directory::remove(&staging.held, "output.stage".as_ref(), false).is_err();
            self.cleanup_incomplete |= self.parent.directory.sync_all().is_err();
            Ok(true)
        }

        fn finish(
            &mut self,
            transaction: &mut Transaction,
            authorization: QvrpPublicationAuthorization,
        ) -> SpoolOperationResult<bool> {
            self.entry_bytes = transaction.aggregate;
            Ok(transaction.aggregate == authorization.aggregate_entry_bytes
                && transaction.entries == authorization.entry_count)
        }

        fn finish_entry(
            &mut self,
            transaction: &mut Transaction,
            entry: &mut Staged,
            context: QvrpEntryPublicationContext<'_>,
        ) -> SpoolOperationResult<bool> {
            let Some(file) = entry.file.take() else {
                return Err(SpoolOperationError);
            };
            file.sync_all().map_err(|_| SpoolOperationError)?;
            let length = file.metadata().map_err(|_| SpoolOperationError)?.len();

            if entry.written != entry.expected
                || entry.expected != context.expected_byte_length
                || length != entry.expected
            {
                return Ok(false);
            }
            transaction.aggregate = transaction
                .aggregate
                .checked_add(entry.written)
                .ok_or(SpoolOperationError)?;
            transaction.entries = transaction
                .entries
                .checked_add(1)
                .ok_or(SpoolOperationError)?;
            Ok(true)
        }

        fn rollback(&mut self, transaction: &mut Transaction) -> SpoolOperationResult<bool> {
            // The outer transaction owns strict, plan-bound directory cleanup.
            if transaction.tree.is_some() {
                return Ok(true);
            }
            // Only the private stage is removed; a committed output is never touched.
            remove_staged(
                self.staging.get(),
                transaction.single.as_ref().map(|(file, _)| file),
            )
        }

        fn write_entry(
            &mut self,
            _transaction: &mut Transaction,
            entry: &mut Staged,
            bytes: &[u8],
            offset: u64,
            _context: QvrpEntryPublicationContext<'_>,
        ) -> SpoolOperationResult<bool> {
            if bytes.len() > CHUNK || offset != entry.written {
                return Ok(false);
            }
            let file = entry.file.as_ref().ok_or(SpoolOperationError)?;
            file.write_all_at(bytes, offset)
                .map_err(|_| SpoolOperationError)?;
            entry.written = entry
                .written
                .checked_add(bytes.len() as u64)
                .ok_or(SpoolOperationError)?;
            Ok(entry.written <= entry.expected)
        }
    }

    /// Ciphertext only. All memory-backed stores in a run share one budget.
    struct MemoryStore {
        // Each append owns one allocation, so growing a spool never abandons a
        // ciphertext copy or reserves spare ciphertext capacity outside the budget.
        chunks: Vec<(usize, Zeroizing<Vec<u8>>)>,
        length: usize,
        remaining: Rc<Cell<usize>>,
    }

    impl MemoryStore {
        fn new(remaining: &Rc<Cell<usize>>) -> Self {
            Self {
                chunks: Vec::new(),
                length: 0,
                remaining: Rc::clone(remaining),
            }
        }

        fn release(&mut self) {
            self.chunks.clear();
            self.remaining.set(self.remaining.get() + self.length);
            self.length = 0;
        }
    }

    impl Drop for MemoryStore {
        fn drop(&mut self) {
            self.release();
        }
    }

    impl TransactionalStore for MemoryStore {
        fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool> {
            if bytes.len() > CHUNK || bytes.len() > self.remaining.get() {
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
                self.remaining.set(self.remaining.get() - bytes.len());
                self.chunks.push((self.length, Zeroizing::new(chunk)));
            }
            Ok(true)
        }

        fn finish(&mut self, expected_byte_length: u64) -> SpoolOperationResult<bool> {
            Ok(self.length as u64 == expected_byte_length)
        }

        fn quarantine(&mut self) -> SpoolOperationResult<bool> {
            self.release();
            Ok(true)
        }

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize> {
            if output.len() > CHUNK || offset > self.length as u64 {
                return Err(SpoolOperationError);
            }
            let mut position = offset as usize;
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
            self.release();
            Ok(true)
        }
    }

    enum RestoreStore {
        Fragment(MemoryStore),
        Reconstruction(FileStore),
        Disk(large::DiskStore),
    }

    impl RestoreStore {
        fn fragment(
            memory: &Rc<Cell<usize>>,
            disk: Option<&Rc<SpoolPool>>,
        ) -> SpoolOperationResult<Self> {
            match disk {
                Some(pool) => pool.create().map(Self::Disk),
                None => Ok(Self::Fragment(MemoryStore::new(memory))),
            }
        }

        fn backend(&mut self) -> &mut dyn TransactionalStore {
            match self {
                Self::Fragment(store) => store,
                Self::Reconstruction(store) => store,
                Self::Disk(store) => store,
            }
        }
    }

    impl TransactionalStore for RestoreStore {
        fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool> {
            self.backend().append(bytes)
        }

        fn finish(&mut self, expected: u64) -> SpoolOperationResult<bool> {
            self.backend().finish(expected)
        }

        fn quarantine(&mut self) -> SpoolOperationResult<bool> {
            self.backend().quarantine()
        }

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize> {
            self.backend().read_at(offset, output)
        }

        fn remove(&mut self) -> SpoolOperationResult<bool> {
            self.backend().remove()
        }
    }

    /// The drill's publication: the whole authenticated restore runs against the
    /// same single-entry bounds, nothing is stored, and the commit boundary only
    /// records that it was reached with every input unchanged.
    struct DiscardPublication {
        maximum_entry_bytes: u64,
        disk_pool: Option<Rc<SpoolPool>>,
        directory: bool,
        inputs: Vec<(File, FileIdentity)>,
        committed: bool,
    }

    struct DiscardEntry {
        expected: u64,
        written: u64,
    }

    struct DiscardTotals {
        layout: Option<tree::Layout>,
        aggregate: u64,
        entries: u32,
    }

    impl QvrpStagedPublication for DiscardPublication {
        type EntryTransaction = DiscardEntry;
        type Transaction = DiscardTotals;

        fn begin(
            &mut self,
            authorization: QvrpPublicationAuthorization,
        ) -> SpoolOperationResult<DiscardTotals> {
            if !(1..=tree::FILES as u32).contains(&authorization.entry_count)
                || authorization.aggregate_entry_bytes > self.maximum_entry_bytes
            {
                return Err(SpoolOperationError);
            }
            Ok(DiscardTotals {
                layout: self.directory.then(tree::Layout::default),
                aggregate: 0,
                entries: 0,
            })
        }

        fn begin_entry(
            &mut self,
            transaction: &mut DiscardTotals,
            context: QvrpEntryPublicationContext<'_>,
        ) -> SpoolOperationResult<DiscardEntry> {
            if context.index != transaction.entries
                || context.expected_byte_length > self.maximum_entry_bytes
            {
                return Err(SpoolOperationError);
            }
            if let Some(layout) = &mut transaction.layout {
                layout
                    .add(context.logical_name)
                    .map_err(|_| SpoolOperationError)?;
            }
            Ok(DiscardEntry {
                expected: context.expected_byte_length,
                written: 0,
            })
        }

        fn rollback_entry(
            &mut self,
            _transaction: &mut DiscardTotals,
            _entry: &mut DiscardEntry,
        ) -> SpoolOperationResult<bool> {
            Ok(true)
        }

        fn commit(&mut self, _transaction: &mut DiscardTotals) -> SpoolOperationResult<bool> {
            if self.committed
                || self.disk_pool.as_ref().is_some_and(|pool| !pool.empty())
                || !inputs_unchanged(&self.inputs)
            {
                return Ok(false);
            }
            self.committed = true;
            Ok(true)
        }

        fn finish(
            &mut self,
            transaction: &mut DiscardTotals,
            authorization: QvrpPublicationAuthorization,
        ) -> SpoolOperationResult<bool> {
            Ok(transaction.aggregate == authorization.aggregate_entry_bytes
                && transaction.entries == authorization.entry_count)
        }

        fn finish_entry(
            &mut self,
            transaction: &mut DiscardTotals,
            entry: &mut DiscardEntry,
            context: QvrpEntryPublicationContext<'_>,
        ) -> SpoolOperationResult<bool> {
            if entry.written != entry.expected || entry.expected != context.expected_byte_length {
                return Ok(false);
            }
            transaction.aggregate = transaction
                .aggregate
                .checked_add(entry.written)
                .ok_or(SpoolOperationError)?;
            transaction.entries = transaction
                .entries
                .checked_add(1)
                .ok_or(SpoolOperationError)?;
            Ok(true)
        }

        fn rollback(&mut self, _transaction: &mut DiscardTotals) -> SpoolOperationResult<bool> {
            Ok(true)
        }

        fn write_entry(
            &mut self,
            _transaction: &mut DiscardTotals,
            entry: &mut DiscardEntry,
            bytes: &[u8],
            offset: u64,
            _context: QvrpEntryPublicationContext<'_>,
        ) -> SpoolOperationResult<bool> {
            if bytes.len() > CHUNK || offset != entry.written {
                return Ok(false);
            }
            entry.written = entry
                .written
                .checked_add(bytes.len() as u64)
                .ok_or(SpoolOperationError)?;
            Ok(entry.written <= entry.expected)
        }
    }

    fn remove_staged(stage: Option<&Staging>, held: Option<&File>) -> SpoolOperationResult<bool> {
        let directory = &stage.ok_or(SpoolOperationError)?.held;
        match qvault_directory::regular(directory, "output.stage".as_ref()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Ok(named) => {
                let m = named.metadata().map_err(|_| SpoolOperationError)?;
                let h = held
                    .ok_or(SpoolOperationError)?
                    .metadata()
                    .map_err(|_| SpoolOperationError)?;
                if (m.dev(), m.ino()) != (h.dev(), h.ino()) {
                    return Err(SpoolOperationError);
                }
                qvault_directory::remove(directory, "output.stage".as_ref(), false)
                    .map_err(|_| SpoolOperationError)?;
                Ok(true)
            }
            Err(_) => Err(SpoolOperationError),
        }
    }

    /// The private working directory next to the output.
    struct Staging {
        held: File,
        path: PathBuf,
        cleanup_attempted: Cell<bool>,
    }

    impl Staging {
        fn create_for_restore(parent: &Path, owner: u32, directory_output: bool) -> Result<Self> {
            let stage = Self::create_with_prefix(
                parent,
                if directory_output {
                    tree::PREFIX
                } else {
                    STAGING_PREFIX
                },
            )?;
            if let Err(error) = stage.prepare_for_restore(owner) {
                if stage.cleanup().is_err() {
                    return Err(error.context("restore stage cleanup incomplete"));
                }
                return Err(error);
            }
            Ok(stage)
        }

        fn prepare_for_restore(&self, owner: u32) -> Result<()> {
            if fs::symlink_metadata(&self.path)?.uid() != owner {
                return Err(refuse(
                    "output: the parent is not owned by the current user",
                ));
            }
            qvault_directory::no_extended_acl(&self.held)?;
            let spools = qvault_directory::make_directory(&self.held, "spools".as_ref())?;
            qvault_directory::no_extended_acl(&spools)?;
            Ok(())
        }

        #[cfg(test)]
        fn create(parent: &Path) -> Result<Self> {
            Self::create_with_prefix(parent, STAGING_PREFIX)
        }

        fn create_with_prefix(parent: &Path, prefix: &str) -> Result<Self> {
            for _ in 0..4 {
                let mut name = [0_u8; 16];
                getrandom::fill(&mut name)
                    .map_err(|_| coded(QvCode::EntropyFailed, "OS randomness is unavailable"))?;
                let path = parent.join(format!("{prefix}{}", to_hex(&name)));
                let created = qvault_directory::make_directory(
                    &File::open(parent)?,
                    path.file_name().unwrap(),
                );
                match created {
                    Ok(held) => {
                        return Ok(Self {
                            held,
                            path,
                            cleanup_attempted: Cell::new(false),
                        })
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => {
                        return Err(error).context("output directory cannot hold a private stage")
                    }
                }
            }
            bail!("could not create a private stage")
        }

        fn cleanup(&self) -> std::io::Result<()> {
            self.cleanup_attempted.set(true);
            let name = self
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(std::io::ErrorKind::InvalidInput)?;
            let parent = File::open(self.path.parent().ok_or(std::io::ErrorKind::InvalidInput)?)?;
            let check = || {
                let named = qvault_directory::directory(&parent, name.as_ref())?.metadata()?;
                let held = self.held.metadata()?;
                if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                Ok::<(), std::io::Error>(())
            };
            check()?;
            tree::clean_contents(&self.held, name)?;
            check()?;
            qvault_directory::remove(&parent, name.as_ref(), true)?;
            parent.sync_all()
        }
    }

    impl Drop for Staging {
        fn drop(&mut self) {
            if !self.cleanup_attempted.get() {
                let _ = self.cleanup();
            }
        }
    }

    /// The kind from the clear four-byte framing; `None` is not a capsule.
    fn classify(source: &mut FileSource) -> Result<Option<CapsuleKind>, ByteSourceError> {
        let mut magic = [0_u8; 4];
        let count = source.read_at(0, &mut magic)?;
        Ok(match (count, &magic) {
            (4, magic) if magic == QVCS_MAGIC => Some(CapsuleKind::Sealed),
            (4, magic) if magic == QVCT_MAGIC => Some(CapsuleKind::Transparent),
            _ => None,
        })
    }

    /// A sealed carrier that no supplied key opens fails closed to this one class.
    const SEALED_NOT_OPENED: [CarrierErrorCode; 1] = [CarrierErrorCode::LockedOrCorrupt];
    /// One input opened alone: its counting identity, or the status that excludes it.
    enum Probe {
        Identity([u8; 64]),
        Excluded(InputStatus),
    }

    fn probe_sealed<S: TransactionalStore>(
        source: &mut FileSource,
        resources: RecoveryResourceLimits,
        candidates: &[QvcsCandidate<'_>],
        create_store: impl FnOnce() -> SpoolOperationResult<S>,
    ) -> Result<Probe> {
        let mut counters = QvcsOpenCounters::default();
        match open_qvcs_source(
            source,
            candidates,
            resources,
            |_| true,
            create_store,
            random_into,
            &mut counters,
            process::termination_requested,
        ) {
            Ok(mut capsule) => {
                let identity = capsule.counting_identity();
                // The probe's spool must be gone before the recovery runs.
                capsule.rollback().map_err(recovery_failure)?;
                Ok(Probe::Identity(identity))
            }
            Err(error) => InputStatus::of_failure(error, &SEALED_NOT_OPENED)
                .map(Probe::Excluded)
                .ok_or_else(|| recovery_failure(error)),
        }
    }

    fn probe_transparent(
        source: &mut FileSource,
        resources: RecoveryResourceLimits,
    ) -> Result<Probe> {
        match verify_qvct_source(source, resources, process::termination_requested) {
            Ok(verified) => Ok(Probe::Identity(verified.counting_identity())),
            Err(error) if error.is_qvic_admission_refusal() => {
                Ok(Probe::Excluded(match error.code() {
                    CarrierErrorCode::PolicyIneligible => InputStatus::PolicyIneligible,
                    CarrierErrorCode::FormatInvalid => InputStatus::FormatInvalid,
                    CarrierErrorCode::ResourceLimit => InputStatus::ResourceLimit,
                    _ => return Err(recovery_failure(error)),
                }))
            }
            Err(error) => Err(recovery_failure(error)),
        }
    }

    /// Every held input alone, in the caller's order: its framing, then whether it is a
    /// byte-identical copy of an earlier input, then whether it opens and is not a
    /// second carrier of an inner capsule already opened. This lowers no threshold
    /// and searches no subset: what opens is all that the recovery is given.
    /// Each surviving input is therefore opened twice, once here and once in the
    /// recovery; that is acceptable at 16 inputs or fewer.
    #[allow(clippy::too_many_arguments)]
    fn classify_inputs<S: TransactionalStore>(
        kind: CapsuleKind,
        intent: &RecoveryIntent,
        sources: &mut [FileSource],
        positions: &[usize],
        candidates: &[QvcsCandidate<'_>],
        resources: RecoveryResourceLimits,
        mut probe_store: impl FnMut(usize) -> SpoolOperationResult<S>,
        statuses: &mut [InputStatus],
    ) -> Result<()> {
        let mut copies: Vec<[u8; 64]> = Vec::new();
        let mut identities: Vec<[u8; 64]> = Vec::new();
        for (source, &position) in sources.iter_mut().zip(positions) {
            let framing = match kind {
                CapsuleKind::Sealed => {
                    read_qvcs_structure_source(source, process::termination_requested).map(|_| ())
                }
                CapsuleKind::Transparent => {
                    read_qvct_source(source, process::termination_requested).map(|_| ())
                }
            };
            if let Err(error) = framing {
                statuses[position] =
                    InputStatus::of_failure(error, &[]).ok_or_else(|| recovery_failure(error))?;
                continue;
            }
            let digest = sha3_512_source(source, &mut process::termination_requested)
                .map_err(|_| refuse("capsule: input is unreadable"))?;
            if copies.contains(&digest) {
                statuses[position] = InputStatus::Duplicate;
                continue;
            }
            copies.push(digest);
            let probe = match kind {
                CapsuleKind::Sealed => {
                    probe_sealed(source, resources, candidates, || probe_store(position))?
                }
                CapsuleKind::Transparent => probe_transparent(source, resources)?,
            };
            statuses[position] = match probe {
                Probe::Excluded(status) => status,
                Probe::Identity(identity) if identities.contains(&identity) => {
                    InputStatus::Duplicate
                }
                Probe::Identity(identity) => {
                    identities.push(identity);
                    InputStatus::Opened
                }
            };
        }
        if (intent.requires_transparent_carriers() || intent.requires_multi_entry())
            && statuses.iter().any(|status| {
                *status != InputStatus::Opened
                    && (*status != InputStatus::Duplicate || intent.requires_distinct_inputs())
            })
        {
            return Err(refuse(
                "the pinned profile requires every selected capsule to authenticate and meet its distinctness policy",
            ));
        }
        Ok(())
    }

    /// A refusal that also names what every input contributed. In JSON mode the
    /// whole report is printed here, with the envelope of any other refusal.
    fn refusal(error: anyhow::Error, statuses: &[InputStatus], ctx: CliContext) -> anyhow::Error {
        let names: Vec<&str> = statuses.iter().map(|status| status.as_str()).collect();
        if ctx.json {
            let report = json!({
                "command": command_name_from_args(),
                "ok": false,
                "cliSchemaVersion": 1,
                "qvCode": qv_code_string(&error),
                "error": format!("{error:#}"),
                "inputs": names,
            });
            if let Ok(text) = serde_json::to_string_pretty(&report) {
                println!("{text}");
                return reported_exit(exit_code(&error));
            }
        } else if !ctx.quiet {
            eprintln!("Inputs: {}", names.join(", "));
        }
        error
    }

    fn recovery_failure(error: CarrierError) -> anyhow::Error {
        // Only facts that are not secret are named. Everything that depends on a key
        // or on capsule content stays one coarse class.
        match error.code() {
            CarrierErrorCode::Unanchored => coded(
                QvCode::PolicyNotSatisfied,
                "restore refused: unanchored (the selected pin does not match the capsules)",
            )
            .into(),
            CarrierErrorCode::Cancelled => {
                coded(QvCode::RestoreFailed, "restore refused: cancelled").into()
            }
            _ => coded(
                QvCode::RestoreFailed,
                "restore refused: locked-or-incomplete",
            )
            .into(),
        }
    }

    fn random_into(output: &mut [u8]) -> SpoolOperationResult<()> {
        getrandom::fill(output).map_err(|_| SpoolOperationError)
    }

    /// Each opening key as a candidate of a sealed recovery: its public reference
    /// and the 86-byte seed-only wrapper, held only in memory.
    type KeyMaterials = Vec<(TypedReference, Zeroizing<Vec<u8>>)>;

    /// Where the opening key comes from. Nothing is read until the capsule kind is
    /// known, so transparent restores never touch a secret.
    enum KeyInput<'a> {
        None,
        /// A profile-bounded list of protected backups with their public references, paired by
        /// order, and one secret line per key on fd 3.
        Protected {
            keys: Vec<(&'a Path, &'a Path)>,
        },
        /// TEST ONLY: an unprotected seed on stdin; absent in production builds.
        #[cfg(feature = "deterministic-test-vectors")]
        TestSeedStdin {
            reference: &'a Path,
        },
        /// Prepared in memory by the in-crate tests.
        #[cfg(test)]
        Prepared(TypedReference, Zeroizing<Vec<u8>>),
    }

    fn key_input<'a>(
        key_backups: &'a [PathBuf],
        key_refs: &'a [PathBuf],
        test_seed_stdin: bool,
        large: bool,
    ) -> Result<KeyInput<'a>> {
        #[cfg(feature = "deterministic-test-vectors")]
        if test_seed_stdin {
            return match (key_backups, key_refs) {
                ([], [reference]) => Ok(KeyInput::TestSeedStdin { reference }),
                _ => Err(refuse(
                    "--unprotected-test-seed-stdin takes --key-ref and no --key-backup",
                )),
            };
        }
        #[cfg(not(feature = "deterministic-test-vectors"))]
        let _ = test_seed_stdin;
        if key_backups.is_empty() && key_refs.is_empty() {
            return Ok(KeyInput::None);
        }
        let maximum = if large { 16 } else { MAXIMUM_KEYS };
        if key_backups.len() != key_refs.len() || key_backups.len() > maximum {
            return Err(refuse(format!(
                "--key-backup and --key-ref are used together, one to {maximum} of each in the same number"
            )));
        }
        Ok(KeyInput::Protected {
            keys: key_backups
                .iter()
                .map(PathBuf::as_path)
                .zip(key_refs.iter().map(PathBuf::as_path))
                .collect(),
        })
    }

    /// Every key is opened before the recovery starts; a key that does not open
    /// fails the whole command, and no key is silently dropped.
    fn protected_keys(keys: &[(&Path, &Path)]) -> Result<KeyMaterials> {
        let mut loaded = Vec::with_capacity(keys.len());
        for (backup, reference) in keys {
            let reference = public_key_reference(&read_control(reference, "key reference")?)?;
            let backup = read_control(backup, "key backup")?;
            if loaded.iter().any(|(earlier, _): &(TypedReference, _)| {
                earlier.digest_value == reference.digest_value
            }) {
                return Err(refuse("key reference: a key was supplied twice"));
            }
            loaded.push((reference, backup));
        }
        let secrets = read_backup_secrets(loaded.len())?;
        let mut materials = Vec::with_capacity(loaded.len());
        for ((reference, backup), secret) in loaded.into_iter().zip(&secrets) {
            let seed =
                open_ml_kem_1024_seed_backup(&backup, secret).map_err(|error| match error {
                    Pkcs8BackupError::UnsupportedProfile => {
                        refuse("key backup: not the closed 198-byte container profile")
                    }
                    Pkcs8BackupError::AmbientConfiguration
                    | Pkcs8BackupError::UnsupportedRuntime
                    | Pkcs8BackupError::InvalidSecret
                    | Pkcs8BackupError::SealFailed => refuse(format!("restore refused: {error}")),
                    Pkcs8BackupError::DecryptionFailed | Pkcs8BackupError::UnexpectedKey => coded(
                        QvCode::RestoreFailed,
                        "restore refused: locked-or-incomplete",
                    )
                    .into(),
                })?;
            let mut wrapper = Zeroizing::new(Vec::with_capacity(SEED_WRAPPER_BYTES));
            wrapper.extend_from_slice(&SEED_WRAPPER_PREFIX);
            wrapper.extend_from_slice(seed.as_slice());
            materials.push((reference, wrapper));
        }
        Ok(materials)
    }

    /// The seed reaches the candidate only through the checks of the recovery
    /// itself: expansion, key checks, the pairwise test and the reference match.
    fn resolve_key(kind: CapsuleKind, input: KeyInput<'_>) -> Result<(KeyMaterials, &'static str)> {
        match (kind, input) {
            (CapsuleKind::Transparent, KeyInput::None) => Ok((Vec::new(), "none")),
            (CapsuleKind::Transparent, _) => Err(refuse("transparent capsules take no key input")),
            (CapsuleKind::Sealed, KeyInput::None) => Err(refuse(
                "sealed capsules need --key-backup and --key-ref, with the secret on fd 3",
            )),
            (CapsuleKind::Sealed, KeyInput::Protected { keys }) => {
                Ok((protected_keys(&keys)?, "protected-key-backup"))
            }
            #[cfg(feature = "deterministic-test-vectors")]
            (CapsuleKind::Sealed, KeyInput::TestSeedStdin { reference }) => {
                let reference = public_key_reference(&read_control(reference, "key reference")?)?;
                let mut wrapper = Zeroizing::new(vec![0_u8; SEED_WRAPPER_BYTES + 1]);
                let read = std::io::stdin()
                    .lock()
                    .read(&mut wrapper)
                    .context("test seed: stdin is unreadable")?;
                if read != SEED_WRAPPER_BYTES {
                    return Err(refuse(
                        "test seed: exactly 86 bytes of seed-only DER on stdin",
                    ));
                }
                wrapper.truncate(SEED_WRAPPER_BYTES);
                Ok((vec![(reference, wrapper)], "unprotected-test-seed"))
            }
            #[cfg(test)]
            (CapsuleKind::Sealed, KeyInput::Prepared(reference, wrapper)) => {
                Ok((vec![(reference, wrapper)], "prepared-test-key"))
            }
        }
    }

    pub(super) fn restore(args: RestoreArgs, ctx: CliContext) -> Result<()> {
        #[cfg(feature = "deterministic-test-vectors")]
        let test_seed = args.unprotected_test_seed_stdin;
        #[cfg(not(feature = "deterministic-test-vectors"))]
        let test_seed = false;
        let key = key_input(
            &args.key_backup,
            &args.key_ref,
            test_seed,
            args.resource_profile.is_some(),
        )?;
        restore_with_output(
            &args.capsules,
            &args.intent,
            &args.output,
            args.output_directory,
            args.resource_profile.is_some(),
            key,
            ctx,
        )
    }

    pub(super) fn verify(args: VerifyArgs, ctx: CliContext) -> Result<()> {
        #[cfg(feature = "deterministic-test-vectors")]
        let test_seed = args.unprotected_test_seed_stdin;
        #[cfg(not(feature = "deterministic-test-vectors"))]
        let test_seed = false;
        let key = key_input(
            &args.key_backup,
            &args.key_ref,
            test_seed,
            args.resource_profile.is_some(),
        )?;
        verify_with(
            &args.capsules,
            &args.intent,
            args.resource_profile.is_some(),
            args.scratch_directory.as_deref(),
            key,
            ctx,
        )
    }

    fn check_count(count: usize, minimum: usize) -> Result<()> {
        if !(minimum..=MAXIMUM_CAPSULES).contains(&count) {
            return Err(refuse(format!(
                "supply between {minimum} and {MAXIMUM_CAPSULES} explicit capsules"
            )));
        }
        Ok(())
    }

    /// The pin and the capsules, read and classified before any key or stage.
    /// `sources` and `inputs` hold only the capsules that can be used at all;
    /// `positions` maps each to the caller's own position, and `statuses` already
    /// names every other position.
    struct Loaded {
        admission: Option<LargeRecoveryAdmission>,
        intent: RecoveryIntent,
        sources: Vec<FileSource>,
        inputs: Vec<(File, FileIdentity)>,
        positions: Vec<usize>,
        statuses: Vec<InputStatus>,
        kind: CapsuleKind,
    }

    /// The ordinary profile records unusable carriers individually. The large profile
    /// admits public sizes and carrier framing before any recipient key is opened.
    fn load_inputs(
        capsule_paths: &[PathBuf],
        intent_path: &Path,
        minimum: usize,
        large: bool,
        ctx: CliContext,
    ) -> Result<Loaded> {
        let count = capsule_paths.len();
        let intent_bytes = read_control(intent_path, "intent")?;
        let intent =
            RecoveryIntent::from_canonical_json(&intent_bytes, process::termination_requested)
                .map_err(|_| refuse("intent: not a canonical RecoveryIntent"))?;
        if large && intent.requires_multi_entry() {
            return Err(refuse("resource-limit: large recovery supports one entry"));
        }
        let mut lengths = Vec::with_capacity(count);
        let mut statuses = vec![InputStatus::NotEvaluated; count];
        let mut sources = Vec::with_capacity(count);
        let mut inputs = Vec::with_capacity(count);
        let mut positions = Vec::with_capacity(count);
        let mut kinds = Vec::with_capacity(count);
        let mut held_inputs = Vec::with_capacity(count);
        let mut remaining = ORDINARY_BATCH_BYTES;
        for (position, path) in capsule_paths.iter().enumerate() {
            let role = format!("capsule {}", position + 1);
            // Opened unbounded only to tell an over-size file, which is never read, from an
            // unreadable one.
            let Ok((file, identity)) = open_regular(path, &role, u64::MAX) else {
                statuses[position] = InputStatus::Unreadable;
                continue;
            };
            if large {
                if !(1..=LARGE_CARRIER_BYTES).contains(&identity.length) {
                    statuses[position] = InputStatus::ResourceLimit;
                    return Err(refusal(
                        refuse("resource-limit: carrier exceeds the large profile"),
                        &statuses,
                        ctx,
                    ));
                }
                lengths.push(identity.length);
            } else if identity.length > MAXIMUM_CAPSULE_BYTES {
                statuses[position] = InputStatus::ResourceLimit;
                continue;
            }
            // Charge every admitted position before classification or deduplication.
            if !large {
                let Some(next) = remaining.checked_sub(identity.length) else {
                    statuses[position] = InputStatus::ResourceLimit;
                    return Err(refusal(
                        refuse("resource-limit: capsule batch exceeds local maximum"),
                        &statuses,
                        ctx,
                    ));
                };
                remaining = next;
            }
            held_inputs.push((position, file, identity));
        }
        for (position, file, identity) in held_inputs {
            if inputs.iter().any(|(_, seen): &(File, FileIdentity)| {
                seen.device == identity.device && seen.inode == identity.inode
            }) {
                statuses[position] = InputStatus::Duplicate;
                continue;
            }
            let held = file.try_clone().context("input cannot be held")?;
            let mut source = FileSource::new(file, identity.length);
            match classify(&mut source) {
                Err(_) => statuses[position] = InputStatus::Unreadable,
                Ok(None) => statuses[position] = InputStatus::Unsupported,
                Ok(Some(kind)) => {
                    if kind == CapsuleKind::Sealed && identity.length >= 10 {
                        let mut header = [0u8; 6];
                        if source.read_at(4, &mut header).ok() != Some(header.len()) {
                            statuses[position] = InputStatus::Unreadable;
                            continue;
                        }
                        if let Err(error) = admit_qvcs_open_selector(
                            u16::from_be_bytes([header[0], header[1]]),
                            u16::from_be_bytes([header[4], header[5]]),
                        ) {
                            statuses[position] = InputStatus::of_failure(error, &[])
                                .ok_or_else(|| recovery_failure(error))?;
                            // Without a named profile, an unsupported generation contributes
                            // no capsule to the ordinary quorum. Its suite-code namespace is foreign.
                            if !large
                                && intent.archive_state_profile_id().is_none()
                                && error.code() == CarrierErrorCode::UnsupportedGeneration
                            {
                                continue;
                            }
                            let category = error.code().as_str();
                            let diagnostic = error.detail().map_or_else(
                                || category.to_owned(),
                                |detail| format!("{category}: {detail}"),
                            );
                            return Err(refusal(
                                coded(QvCode::RestoreFailed, diagnostic).into(),
                                &statuses,
                                ctx,
                            ));
                        }
                    }
                    if large {
                        let preflight = match kind {
                            CapsuleKind::Sealed => read_qvcs_structure_source(
                                &mut source,
                                process::termination_requested,
                            )
                            .map(|_| ()),
                            CapsuleKind::Transparent => {
                                read_qvct_source(&mut source, process::termination_requested)
                                    .map(|_| ())
                            }
                        };
                        preflight.map_err(recovery_failure)?;
                    }
                    inputs.push((held, identity));
                    sources.push(source);
                    positions.push(position);
                    kinds.push(kind);
                }
            }
        }
        let Some(&kind) = kinds.first() else {
            return Err(refusal(
                coded(
                    QvCode::RestoreFailed,
                    "restore refused: locked-or-incomplete",
                )
                .into(),
                &statuses,
                ctx,
            ));
        };
        if (intent.requires_transparent_carriers()
            && kinds
                .iter()
                .any(|candidate| *candidate != CapsuleKind::Transparent))
            || ((intent.requires_transparent_carriers() || intent.requires_multi_entry())
                && statuses.iter().any(|status| {
                    *status != InputStatus::NotEvaluated
                        && (*status != InputStatus::Duplicate || intent.requires_distinct_inputs())
                }))
        {
            return Err(refusal(
                refuse("the pinned profile requires readable capsules of its declared kind"),
                &statuses,
                ctx,
            ));
        }
        if kinds.iter().any(|candidate| *candidate != kind) {
            return Err(refusal(
                refuse("capsules of different kinds cannot be restored together"),
                &statuses,
                ctx,
            ));
        }
        if large && lengths.len() < minimum {
            return Err(refuse("resource-limit: insufficient readable carriers"));
        }
        let admission = large
            .then(|| LargeRecoveryAdmission::from_lengths(&lengths))
            .transpose()
            .map_err(recovery_failure)?;
        Ok(Loaded {
            admission,
            intent,
            sources,
            inputs,
            positions,
            statuses,
            kind,
        })
    }

    /// The opening keys as the candidates of a sealed recovery; none for transparent capsules.
    fn candidates_of(materials: &KeyMaterials) -> Result<Vec<QvcsCandidate<'_>>> {
        materials
            .iter()
            .map(|(reference, wrapper)| {
                let digest: [u8; 64] = qvault_core::bytes::from_hex(&reference.digest_value)
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(|| refuse("key reference: not a canonical public-key reference"))?;
                Ok(QvcsCandidate {
                    claimed_public_key_digest: digest,
                    kem_suite_id: KEM_SUITE_ID,
                    key_object_generation: KEY_OBJECT_GENERATION,
                    private_key_der: wrapper,
                    private_key_encoding_id: KEY_ENCODING_ID,
                })
            })
            .collect()
    }

    /// The existing recovery over what opened, into any single-entry publication.
    fn recovery_limits(admission: Option<LargeRecoveryAdmission>) -> RecoveryResourceLimits {
        admission.map_or_else(|| AUTHENTICATED_QVFR_MAXIMUM_BYTES.into(), Into::into)
    }

    fn run_recovery<S: TransactionalStore, P: QvrpStagedPublication>(
        sources: &mut [&mut dyn ImmutableByteSource],
        candidates: &[QvcsCandidate<'_>],
        intent: &RecoveryIntent,
        admission: Option<LargeRecoveryAdmission>,
        create_store: impl FnMut(SpoolPurpose, usize) -> SpoolOperationResult<S>,
        publication: &mut P,
    ) -> CarrierResult<RecoveryPublicationResult> {
        let limits = Stage11Limits {
            maximum_rs_work_units: admission
                .map_or(RS_WORK_UNITS, LargeRecoveryAdmission::maximum_work_units),
        };
        let random_bytes = |_: SpoolPurpose, _: usize, output: &mut [u8]| random_into(output);
        let authorize_publication = |authorization: QvrpPublicationAuthorization| {
            (if intent.requires_multi_entry() {
                (2..=tree::FILES as u32).contains(&authorization.entry_count)
            } else {
                authorization.entry_count == 1
            }) && authorization.aggregate_entry_bytes
                <= admission.map_or(
                    MAXIMUM_ENTRY_BYTES,
                    LargeRecoveryAdmission::maximum_entry_bytes,
                )
        };
        let mut counters = RecoveryPublicationCounters::default();
        if candidates.is_empty() {
            recover_qvct_sources_to_transactional_publication(
                sources,
                recovery_limits(admission),
                intent,
                limits,
                || true,
                |_| true,
                create_store,
                random_bytes,
                publication,
                authorize_publication,
                &mut counters,
                process::termination_requested,
            )
        } else {
            recover_qvcs_sources_to_transactional_publication(
                sources,
                candidates,
                recovery_limits(admission),
                intent,
                limits,
                |_| true,
                || true,
                |_| true,
                create_store,
                random_bytes,
                publication,
                authorize_publication,
                &mut counters,
                process::termination_requested,
            )
        }
    }

    /// Only what opened is given to the recovery, in the caller's order.
    fn opened_sources<'a>(
        sources: &'a mut [FileSource],
        positions: &[usize],
        statuses: &[InputStatus],
    ) -> Vec<&'a mut dyn ImmutableByteSource> {
        sources
            .iter_mut()
            .zip(positions)
            .filter(|(_, position)| statuses[**position] == InputStatus::Opened)
            .map(|(source, _)| source as &mut dyn ImmutableByteSource)
            .collect()
    }

    #[cfg(test)]
    fn restore_with(
        capsule_paths: &[PathBuf],
        intent_path: &Path,
        output_path: &Path,
        key: KeyInput<'_>,
        ctx: CliContext,
    ) -> Result<()> {
        restore_with_output(
            capsule_paths,
            intent_path,
            output_path,
            false,
            false,
            key,
            ctx,
        )
    }
    fn restore_with_output(
        capsule_paths: &[PathBuf],
        intent_path: &Path,
        output_path: &Path,
        directory_output: bool,
        large: bool,
        key: KeyInput<'_>,
        ctx: CliContext,
    ) -> Result<()> {
        if large && directory_output {
            return Err(refuse("resource-limit: large recovery supports one entry"));
        }
        let count = capsule_paths.len();
        check_count(count, MINIMUM_CAPSULES)?;
        let output = explicit_path(output_path, "output")?;
        let parent = output
            .parent()
            .ok_or_else(|| refuse("output: a file path is required"))?
            .to_path_buf();
        match fs::symlink_metadata(&output) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(refuse(
                    "output: the destination exists and is never replaced",
                ))
            }
            Err(error) => return Err(error).context("output: destination unusable"),
        }
        if directory_output
            && output
                .file_name()
                .is_some_and(|s| s.as_encoded_bytes().starts_with(b".qv-v3-"))
        {
            return Err(refuse(
                "output: directory name is reserved for recovery staging",
            ));
        }
        let parent = OutputParent::open(&parent)?;

        let Loaded {
            admission,
            intent,
            mut sources,
            inputs,
            positions,
            mut statuses,
            kind,
        } = load_inputs(capsule_paths, intent_path, MINIMUM_CAPSULES, large, ctx)?;
        if intent.requires_multi_entry() && !directory_output {
            return Err(refuse("multi-entry recovery requires --output-directory"));
        }

        let disk_pool = admission
            .map(|a| {
                let held = qvault_directory::directory_path(&parent.requested)?;
                let named = held.metadata()?;
                let original = parent.directory.metadata()?;
                if (named.dev(), named.ino()) != (original.dev(), original.ino()) {
                    return Err(refuse("output: parent changed"));
                }
                SpoolPool::preflight(held, a, true)
            })
            .transpose()?;
        let (candidate_material, key_label) = resolve_key(kind, key)?;

        let memory = Rc::new(Cell::new(SPOOL_MEMORY_BYTES));
        let candidates = candidates_of(&candidate_material)?;
        if let Err(error) = classify_inputs(
            kind,
            &intent,
            &mut sources,
            &positions,
            &candidates,
            recovery_limits(admission),
            |_| RestoreStore::fragment(&memory, disk_pool.as_ref()),
            &mut statuses,
        ) {
            return Err(refusal(error, &statuses, ctx));
        }
        if !statuses.contains(&InputStatus::Opened) {
            return Err(refusal(
                coded(
                    QvCode::RestoreFailed,
                    "restore refused: locked-or-incomplete",
                )
                .into(),
                &statuses,
                ctx,
            ));
        }
        let staging = Rc::new(OnceCell::new());
        let output_name = output
            .file_name()
            .ok_or_else(|| refuse("output: a file name is required"))?;
        // No more relative inputs are opened after this single-command process changes cwd.
        parent.directory.try_lock_shared().map_err(|_| {
            refuse("output: cannot acquire the restore lock on the private output directory")
        })?;
        parent.enter()?;
        let owner = parent.owner;
        let mut publication = SingleFilePublication {
            directory_output,
            output: PathBuf::from(output_name),
            parent,
            staging: staging.clone(),
            memory_remaining: memory.clone(),
            disk_pool: disk_pool.clone(),
            maximum_entry_bytes: admission.map_or(
                MAXIMUM_ENTRY_BYTES,
                LargeRecoveryAdmission::maximum_entry_bytes,
            ),
            inputs,
            committed_file: None,
            cleanup_incomplete: false,
            entry_bytes: 0,
        };
        let mut source_refs = opened_sources(&mut sources, &positions, &statuses);
        let mut setup_error = None;
        let create_store = |purpose: SpoolPurpose, index: usize| {
            match purpose {
                SpoolPurpose::AuthenticatedQvfrFromQvcsPass2
                | SpoolPurpose::AuthenticatedQvfrFromQvctSource => {
                    RestoreStore::fragment(&memory, disk_pool.as_ref())
                }
                SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication
                | SpoolPurpose::ValidatedQvrpBeforeStage12Release => {
                    // The core requests its first reconstruction spool only after it has
                    // checked the independent pin, disclosure floor and threshold.
                    if staging.get().is_none() {
                        let stage =
                            Staging::create_for_restore(Path::new("."), owner, directory_output)
                                .map_err(|error| {
                                    setup_error = Some(error);
                                    SpoolOperationError
                                })?;
                        staging.set(stage).map_err(|_| SpoolOperationError)?;
                    }
                    let stage = staging.get().ok_or(SpoolOperationError)?;
                    if let Some(pool) = &disk_pool {
                        return pool.create().map(RestoreStore::Disk);
                    }
                    let path = stage
                        .path
                        .join("spools")
                        .join(format!("{}-{index}.spool", purpose.as_str()));
                    let directory = qvault_directory::directory(&stage.held, "spools".as_ref())
                        .map_err(|_| SpoolOperationError)?;
                    let file = qvault_directory::make_file(
                        &directory,
                        path.file_name().ok_or(SpoolOperationError)?,
                    )
                    .map_err(|_| SpoolOperationError)?;
                    qvault_directory::no_extended_acl(&file).map_err(|_| SpoolOperationError)?;
                    Ok(RestoreStore::Reconstruction(FileStore {
                        directory: Some(directory),
                        file: Some(file),
                        length: 0,
                        path,
                    }))
                }
            }
        };
        let result = run_recovery(
            &mut source_refs,
            &candidates,
            &intent,
            admission,
            create_store,
            &mut publication,
        );
        let stage_cleanup = staging.get().map(Staging::cleanup).transpose();
        let result = result.map_err(|error| {
            let error = setup_error.unwrap_or_else(|| recovery_failure(error));
            let error = if stage_cleanup.is_err() {
                error.context("restore stage cleanup incomplete")
            } else {
                error
            };
            refusal(error, &statuses, ctx)
        })?;
        let cleanup_complete =
            matches!(stage_cleanup, Ok(Some(()))) && !publication.cleanup_incomplete;
        if !result.publication.committed || publication.committed_file.is_none() {
            return Err(refusal(
                anyhow::anyhow!("restore refused: locked-or-incomplete"),
                &statuses,
                ctx,
            ));
        }
        let path_confirmed = publication.path_confirmed(&output);
        // Visible output with incomplete cleanup is not a success: a surviving stage may hold
        // a second link to the restored plaintext, and it is named so it can be removed.
        let surviving_stage = staging.get().and_then(|stage| {
            let path = publication.parent.requested.join(stage.path.file_name()?);
            fs::symlink_metadata(&path).is_ok().then_some(path)
        });
        let mut report = json!({
            "command": "restore",
            "ok": cleanup_complete,
            "committed": true,
            "cliSchemaVersion": 1,
            "capsuleKind": kind.as_str(),
            "capsulesSupplied": count,
            "inputs": statuses.iter().map(|status| status.as_str()).collect::<Vec<_>>(),
            "keyInput": key_label,
            "outputBytes": publication.entry_bytes,
            "pathConfirmed": path_confirmed,
            "cleanup": if cleanup_complete { "complete" } else { "incomplete" },
            "stateOrigin": result.state_origin(),
            "distributionOrigin": result.distribution_origin(),
        });
        if let Some(path) = &surviving_stage {
            report["stagePath"] = json!(path.to_string_lossy());
        }
        if ctx.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if !ctx.quiet {
            if path_confirmed {
                println!(
                    "Restored {} bytes from {count} {} capsules to {}",
                    publication.entry_bytes,
                    kind.as_str(),
                    output.display()
                );
            } else {
                println!("Output committed in the selected directory; requested path could not be confirmed.");
            }
            if !cleanup_complete {
                eprintln!("Output committed; restore stage cleanup or directory sync incomplete.");
            }
            if let Some(path) = &surviving_stage {
                eprintln!(
                    "The stage {} may hold a second link to the restored plaintext; remove it \
                     with: qvault-cli clean-orphan --stage {}",
                    path.display(),
                    path.display()
                );
            }
        }
        if !cleanup_complete {
            return Err(reported_exit(1));
        }
        Ok(())
    }

    /// The public class of a failed attempt, for the drill's report.
    fn failure_class(error: CarrierError) -> &'static str {
        match error.code() {
            CarrierErrorCode::Unanchored => "unanchored",
            CarrierErrorCode::Cancelled => "cancelled",
            _ => "locked-or-incomplete",
        }
    }

    /// The recovery drill: the complete authenticated restore into a publication
    /// that keeps nothing. Large recovery uses unlinked encrypted disk spools.
    /// Plaintext is never published. One capsule is enough to try, so a
    /// custodian can confirm their own: it reports `opened` and is not recoverable.
    fn verify_with(
        capsule_paths: &[PathBuf],
        intent_path: &Path,
        large: bool,
        scratch_directory: Option<&Path>,
        key: KeyInput<'_>,
        ctx: CliContext,
    ) -> Result<()> {
        let count = capsule_paths.len();
        check_count(count, MINIMUM_DRILL_CAPSULES)?;
        let Loaded {
            admission,
            intent,
            mut sources,
            inputs,
            positions,
            mut statuses,
            kind,
        } = load_inputs(
            capsule_paths,
            intent_path,
            MINIMUM_DRILL_CAPSULES,
            large,
            ctx,
        )?;
        let disk_pool = admission
            .map(|a| SpoolPool::for_verify(a, scratch_directory))
            .transpose()?;
        let (candidate_material, _) = resolve_key(kind, key)?;
        let candidates = candidates_of(&candidate_material)?;
        let memory = Rc::new(Cell::new(SPOOL_MEMORY_BYTES));
        if let Err(error) = classify_inputs(
            kind,
            &intent,
            &mut sources,
            &positions,
            &candidates,
            recovery_limits(admission),
            |_| RestoreStore::fragment(&memory, disk_pool.as_ref()),
            &mut statuses,
        ) {
            return Err(refusal(error, &statuses, ctx));
        }
        let mut publication = DiscardPublication {
            maximum_entry_bytes: admission.map_or(
                MAXIMUM_ENTRY_BYTES,
                LargeRecoveryAdmission::maximum_entry_bytes,
            ),
            disk_pool: disk_pool.clone(),
            directory: intent.requires_multi_entry(),
            inputs,
            committed: false,
        };
        let mut cause = None;
        if statuses.contains(&InputStatus::Opened) {
            let mut source_refs = opened_sources(&mut sources, &positions, &statuses);
            let recovered = run_recovery(
                &mut source_refs,
                &candidates,
                &intent,
                admission,
                |_, _| RestoreStore::fragment(&memory, disk_pool.as_ref()),
                &mut publication,
            );
            match recovered {
                Ok(result) if result.publication.committed && publication.committed => {}
                Ok(_) => cause = Some("locked-or-incomplete"),
                Err(error) => cause = Some(failure_class(error)),
            }
        } else {
            cause = Some("locked-or-incomplete");
        }
        if let Some(pool) = disk_pool {
            pool.check_scratch_name()?;
        }
        let recoverable = cause.is_none();
        let names: Vec<&str> = statuses.iter().map(|status| status.as_str()).collect();
        let mut report = json!({
            "command": "verify",
            "ok": recoverable,
            "cliSchemaVersion": 1,
            "recoverable": recoverable,
            "inputs": names,
        });
        if let Some(cause) = cause {
            report["error"] = json!(cause);
        }
        if ctx.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if !ctx.quiet {
            let opened = statuses
                .iter()
                .filter(|status| **status == InputStatus::Opened)
                .count();
            match cause {
                None => println!(
                    "Recoverable from {opened} of {count} {} capsules; nothing was written",
                    kind.as_str()
                ),
                Some(cause) => println!(
                    "Not recoverable ({cause}): {opened} of {count} {} capsules opened; inputs: {}",
                    kind.as_str(),
                    names.join(", ")
                ),
            }
        }
        if recoverable {
            Ok(())
        } else {
            Err(reported_exit(1))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use qvault_core::bytes::from_hex;
        use qvault_core::carrier::SpoolInfo;
        use serde_json::Value;

        const EXPECTED: &[u8] = b"authenticated recovery output\n";

        // Production restore uses its process cwd as a kernel-held directory.
        // Give tests that invoke it directly a single-test child process too.
        fn delegated_to_child() -> bool {
            let thread = std::thread::current();
            let name = thread.name().expect("test name");
            const CHILD: &str = "QV_TEST_RESTORE_CWD";
            if std::env::var(CHILD).as_deref() == Ok(name) {
                return false;
            }
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name])
                .env(CHILD, name)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
            true
        }

        #[test]
        fn ordinary_verify_disables_core_files_before_admitting_inputs() {
            use clap::Parser;
            if delegated_to_child() {
                return;
            }
            let missing = Scratch::new("missing").0.join("absent");
            let command = crate::cli::Cli::try_parse_from([
                "qvault-cli",
                "verify",
                "--intent",
                missing.to_str().unwrap(),
                "--capsule",
                missing.to_str().unwrap(),
            ])
            .unwrap()
            .command;
            assert!(crate::cli::commands::run(command, context()).is_err());
            assert_eq!(process::core_dump_limits().unwrap(), (0, 0));
        }

        struct Scratch(PathBuf);

        impl Scratch {
            fn new(name: &str) -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos();
                let base = fs::canonicalize(std::env::temp_dir()).expect("temporary directory");
                let path = base.join(format!("qv-v3-unit-{name}-{}-{nanos}", std::process::id()));
                DirBuilder::new()
                    .mode(0o700)
                    .create(&path)
                    .expect("scratch");
                Self(path)
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        #[test]
        fn secret_transport_accepts_anonymous_pipes_and_rejects_filesystem_inputs() {
            use std::os::fd::OwnedFd;

            let (reader, _writer) = std::io::pipe().expect("anonymous pipe");
            let anonymous = File::from(OwnedFd::from(reader));
            assert!(is_anonymous_secret_pipe(&anonymous).unwrap());

            let scratch = Scratch::new("transport");
            let regular = private_file(&scratch.0.join("regular")).unwrap();
            assert!(!is_anonymous_secret_pipe(&regular).unwrap());

            let path = scratch.0.join("fifo");
            assert!(std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success());
            let fifo = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            assert!(!is_anonymous_secret_pipe(&fifo).unwrap());
            fs::remove_file(path).unwrap();
            assert!(!is_anonymous_secret_pipe(&fifo).unwrap());
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn secret_transport_accepts_only_unnamed_local_socket_peers() {
            use std::os::fd::OwnedFd;
            use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

            let (local, _peer) = UnixStream::pair().unwrap();
            assert!(is_anonymous_secret_pipe(&File::from(OwnedFd::from(local))).unwrap());
            let (datagram, _other) = UnixDatagram::pair().unwrap();
            assert!(!is_anonymous_secret_pipe(&File::from(OwnedFd::from(datagram))).unwrap());
            let scratch = Scratch::new("socket");
            let path = scratch.0.join("s");
            let listener = UnixListener::bind(&path).unwrap();
            let client = UnixStream::connect(path).unwrap();
            let (server, _) = listener.accept().unwrap();
            for end in [client, server] {
                assert!(!is_anonymous_secret_pipe(&File::from(OwnedFd::from(end))).unwrap());
            }
        }

        fn corpus() -> PathBuf {
            fs::canonicalize(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../qvault-core/tests/data/corpus/v3/m2"),
            )
            .expect("corpus directory")
        }

        fn context() -> CliContext {
            CliContext {
                json: false,
                quiet: true,
            }
        }

        type KeyMaterial = Option<(TypedReference, Zeroizing<Vec<u8>>)>;

        fn sealed() -> ([PathBuf; 3], KeyMaterial) {
            let index: Value = serde_json::from_slice(
                &fs::read(corpus().join("sealed-recovery/index.json")).expect("index"),
            )
            .expect("index JSON");
            let candidate = &index["candidate"];
            let reference = TypedReference {
                digest_algorithm: candidate["claimedPublicKeyRef"]["digestAlgorithm"]
                    .as_str()
                    .expect("algorithm")
                    .to_owned(),
                digest_value: candidate["claimedPublicKeyRef"]["digestValue"]
                    .as_str()
                    .expect("digest")
                    .to_owned(),
                object_type: "public-key".to_owned(),
            };
            let wrapper = from_hex(candidate["privateKeyDerHex"].as_str().expect("key"))
                .expect("seed wrapper");
            let capsules =
                [0, 1, 2].map(|i| corpus().join(format!("sealed-recovery/capsule-{i}.qvcs")));
            (capsules, Some((reference, Zeroizing::new(wrapper))))
        }

        fn prepared(key: &KeyMaterial) -> KeyInput<'static> {
            match key {
                Some((reference, wrapper)) => {
                    KeyInput::Prepared(reference.clone(), wrapper.clone())
                }
                None => KeyInput::None,
            }
        }

        fn pin(name: &str) -> PathBuf {
            corpus().join(format!("recovery-intent/{name}.json"))
        }

        fn message(result: Result<()>) -> String {
            format!("{:#}", result.expect_err("a refusal"))
        }

        #[test]
        fn sealed_capsules_restore_with_the_candidate_key_from_every_threshold_subset() {
            if delegated_to_child() {
                return;
            }
            let scratch = Scratch::new("sealed");
            let (capsules, key) = sealed();
            for (name, picks) in [
                ("a", vec![0, 1]),
                ("b", vec![0, 2]),
                ("c", vec![2, 1]),
                ("d", vec![0, 1, 2]),
            ] {
                let output = scratch.0.join(name);
                let chosen: Vec<PathBuf> = picks.iter().map(|i| capsules[*i].clone()).collect();
                restore_with(
                    &chosen,
                    &pin("original-pin"),
                    &output,
                    prepared(&key),
                    context(),
                )
                .expect("restore");
                assert_eq!(fs::read(&output).expect("output"), EXPECTED, "{name}");
                assert_eq!(
                    fs::metadata(&output).expect("metadata").mode() & 0o777,
                    0o600
                );
            }
            let leftovers: Vec<_> = fs::read_dir(&scratch.0)
                .expect("listing")
                .flatten()
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(STAGING_PREFIX)
                })
                .collect();
            assert!(leftovers.is_empty());
        }

        #[test]
        fn sealed_refusals_name_only_non_secret_causes_and_publish_nothing() {
            if delegated_to_child() {
                return;
            }
            let scratch = Scratch::new("sealed-refusals");
            let (capsules, key) = sealed();
            let output = scratch.0.join("restored");
            let two = &capsules[..2];
            // A pin for another cohort: the public class.
            assert!(message(restore_with(
                two,
                &pin("replacement-pin"),
                &output,
                prepared(&key),
                context()
            ))
            .contains("unanchored"));
            // Another key reference, a damaged seed and a damaged capsule: one coarse class.
            let (reference, wrapper) = key.clone().expect("key");
            let mut other_reference = reference.clone();
            other_reference.digest_value = "ab".repeat(64);
            let mut other_wrapper = wrapper.clone();
            other_wrapper[40] ^= 1;
            for candidate in [
                KeyInput::Prepared(other_reference, wrapper.clone()),
                KeyInput::Prepared(reference.clone(), other_wrapper),
            ] {
                let text = message(restore_with(
                    two,
                    &pin("original-pin"),
                    &output,
                    candidate,
                    context(),
                ));
                assert!(text.contains("locked-or-incomplete"), "{text}");
                assert!(!text.contains(&reference.digest_value));
            }
            // The kind decides whether a key is required, and nothing else is guessed.
            assert!(message(restore_with(
                two,
                &pin("original-pin"),
                &output,
                KeyInput::None,
                context()
            ))
            .contains("need --key-backup and --key-ref"));
            // A transparent distribution takes no key input at all.
            let inner = corpus().join("recovery-pipeline/positive-capsule-0.qvic");
            let mut transparent = Vec::new();
            for index in 0..2 {
                let bytes = fs::read(&inner).expect("capsule");
                let mut framed = b"QVCT".to_vec();
                framed.extend_from_slice(&3_u16.to_be_bytes());
                framed.extend_from_slice(&0_u16.to_be_bytes());
                framed.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
                framed.extend_from_slice(&bytes);
                let path = scratch.0.join(format!("t{index}.qvct"));
                fs::write(&path, framed).expect("capsule");
                transparent.push(path);
            }
            assert!(message(restore_with(
                &transparent,
                &pin("original-pin"),
                &output,
                prepared(&key),
                context()
            ))
            .contains("take no key input"));
            let transparent_pin = pin("original-pin");
            let mixed = [
                capsules[0].clone(),
                corpus().join("recovery-pipeline/positive-capsule-1.qvic"),
            ];
            // A bare inner capsule is `unsupported` and excluded; the one sealed capsule
            // left is below the threshold.
            assert!(message(restore_with(
                &mixed,
                &transparent_pin,
                &output,
                prepared(&key),
                context()
            ))
            .contains("locked-or-incomplete"));
            assert!(!output.exists());
            let staging_left = fs::read_dir(&scratch.0)
                .expect("listing")
                .flatten()
                .any(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(STAGING_PREFIX)
                });
            assert!(!staging_left);
        }

        struct Fixture {
            _scratch: Scratch,
            publication: SingleFilePublication,
            input: PathBuf,
            spool: PathBuf,
            output: PathBuf,
        }

        fn fixture(name: &str) -> Fixture {
            let scratch = Scratch::new(name);
            let parent = scratch.0.clone();
            let stage_directory = parent.join(".qv-v3-restore-unit");
            DirBuilder::new()
                .mode(0o700)
                .create(&stage_directory)
                .expect("stage");
            let spool = stage_directory.join("spools");
            DirBuilder::new()
                .mode(0o700)
                .create(&spool)
                .expect("spools");
            let input = parent.join("input.bin");
            fs::write(&input, b"input").expect("input");
            let file = File::open(&input).expect("open");
            let identity = FileIdentity::of(&file.metadata().expect("metadata"));
            let output = parent.join("restored");
            Fixture {
                publication: SingleFilePublication {
                    directory_output: false,
                    output: output.clone(),
                    parent: OutputParent::open(&parent).unwrap(),
                    staging: Rc::new(OnceCell::from(Staging {
                        held: File::open(&stage_directory).unwrap(),
                        path: stage_directory,
                        cleanup_attempted: Cell::new(false),
                    })),
                    memory_remaining: Rc::new(Cell::new(SPOOL_MEMORY_BYTES)),
                    disk_pool: None,
                    maximum_entry_bytes: MAXIMUM_ENTRY_BYTES,
                    inputs: vec![(file, identity)],
                    committed_file: None,
                    cleanup_incomplete: false,
                    entry_bytes: 0,
                },
                _scratch: scratch,
                input,
                spool,
                output,
            }
        }

        #[test]
        fn explicit_stage_cleanup_removes_the_tree_and_observes_removal_failures() {
            let scratch = Scratch::new("cleanup");
            let stage = Staging::create(&scratch.0).unwrap();
            let path = stage.path.clone();
            let output = scratch.0.join("committed");
            let staged_output = stage.path.join("output.stage");
            private_file(&staged_output)
                .unwrap()
                .write_all(b"synthetic")
                .unwrap();
            fs::hard_link(&staged_output, &output).unwrap();
            stage.cleanup().unwrap();
            assert!(!path.exists());
            assert_eq!(fs::read(&output).unwrap(), b"synthetic");

            // Once cleanup returned, dropping the guard cannot touch a new entry.
            fs::create_dir(&path).unwrap();
            drop(stage);
            assert!(path.is_dir());
            let stage = Staging::create(&scratch.0).unwrap();
            fs::remove_dir(&stage.path).unwrap();
            assert!(stage.cleanup().is_err());
            assert!(output.is_file());
        }

        fn authorization(bytes: u64, entries: u32) -> QvrpPublicationAuthorization {
            QvrpPublicationAuthorization {
                aggregate_entry_bytes: bytes,
                entry_count: entries,
                representation_manifest_digest: [0; 64],
                spool_info: SpoolInfo {
                    ciphertext_only: true,
                    conforming_bytes_enabled: false,
                    operationally_enabled: false,
                    production_eligible: false,
                    record_count: 1,
                    release_eligible: false,
                    spool_purpose: SpoolPurpose::ValidatedQvrpBeforeStage12Release,
                    status: "exploratory-disabled",
                    total_plaintext_length: bytes,
                    transaction_local: true,
                },
            }
        }

        /// Stage one five-byte entry and stop right before the visibility boundary.
        fn staged(fixture: &mut Fixture) -> Transaction {
            let mut hash = qvault_core::digest::begin_representation_entry_digest(5).unwrap();
            hash.update(b"hello").unwrap();
            let digest = hash.finalize().unwrap();
            let context = QvrpEntryPublicationContext {
                expected_byte_length: 5,
                index: 0,
                logical_name: "restored/output.txt",
                media_type: None,
                representation_entry_digest: &digest,
            };
            let publication = &mut fixture.publication;
            let mut transaction = publication.begin(authorization(5, 1)).expect("begin");
            let mut entry = publication
                .begin_entry(&mut transaction, context)
                .expect("entry");
            assert!(publication
                .write_entry(&mut transaction, &mut entry, b"hello", 0, context)
                .expect("write"));
            assert!(publication
                .finish_entry(&mut transaction, &mut entry, context)
                .expect("finish entry"));
            assert!(publication
                .finish(&mut transaction, authorization(5, 1))
                .expect("finish"));
            transaction
        }

        #[test]
        fn renamed_verification_scratch_cannot_redirect_a_store() {
            let scratch = Scratch::new("bound-scratch");
            let selected = scratch.0.join("selected");
            let moved = scratch.0.join("moved");
            DirBuilder::new().mode(0o700).create(&selected).unwrap();
            let admission = LargeRecoveryAdmission::from_lengths(&[1, 10]).unwrap();
            let pool = SpoolPool::for_verify(admission, Some(&selected)).unwrap();
            let mut store = pool.create().unwrap();
            assert_eq!(store.append(b"synthetic ciphertext"), Ok(true));
            fs::rename(&selected, &moved).unwrap();
            DirBuilder::new().mode(0o700).create(&selected).unwrap();
            assert!(pool.create().is_err());
            assert!(pool.check_scratch_name().is_err());
            drop(store);
            assert!(pool.empty());
            for path in [moved, selected] {
                assert_eq!(fs::read_dir(path).unwrap().count(), 0);
            }
        }

        #[test]
        fn encrypted_disk_spools_are_unlinked_and_share_all_public_limits() {
            let scratch = Scratch::new("disk-spools");
            let admission = LargeRecoveryAdmission::from_lengths(&[1, 10]).unwrap();
            let dir = qvault_directory::directory_path(&scratch.0).unwrap();
            for restore in [false, true] {
                let minimum = admission.required_free_bytes(restore);
                assert!(SpoolPool::with_space_check(
                    dir.try_clone().unwrap(),
                    admission,
                    restore,
                    None,
                    |_| Ok(minimum - 1)
                )
                .is_err());
                assert!(SpoolPool::with_space_check(
                    dir.try_clone().unwrap(),
                    admission,
                    restore,
                    None,
                    |_| Ok(minimum)
                )
                .is_ok());
            }
            let pool = SpoolPool::preflight(dir, admission, true).unwrap();
            let mut stores: Vec<_> = (0..admission.maximum_store_count())
                .map(|_| pool.create().unwrap())
                .collect();
            assert!(pool.create().is_err());
            assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
            let part = vec![0xa9; admission.maximum_store_bytes() as usize];
            for store in &mut stores[..3] {
                assert_eq!(store.append(&part), Ok(true));
                assert!(store.append(&[1]).is_err());
            }
            let left = admission.maximum_spool_bytes() as usize - part.len() * 3;
            assert_eq!(stores[3].append(&part[..left]), Ok(true));
            assert!(stores[3].append(&[1]).is_err());
            assert_eq!(stores[0].finish(part.len() as u64), Ok(true));
            let mut from_disk = [0; 6];
            assert_eq!(stores[0].read_at(3, &mut from_disk), Ok(6));
            assert_eq!(from_disk, [0xa9; 6]);
            assert_eq!(stores[0].finish(part.len() as u64), Ok(false));
            assert_eq!(stores[0].remove(), Ok(true));
            let mut replacement = pool.create().unwrap();
            assert_eq!(replacement.append(&part), Ok(true));
            drop(replacement);
            drop(stores);
            assert!(pool.empty());
            assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
        }

        #[test]
        fn memory_spools_share_a_budget_and_support_reads_across_appends() {
            let budget = Rc::new(Cell::new(7));
            let mut first = MemoryStore::new(&budget);
            let mut second = MemoryStore::new(&budget);
            first.append(b"ab").unwrap();
            first.append(b"cde").unwrap();
            second.append(b"fg").unwrap();
            assert!(second.append(b"h").is_err());
            let mut data = [0; 5];
            assert_eq!(first.read_at(1, &mut data).unwrap(), 4);
            assert_eq!(&data[..4], b"bcde");
            assert_eq!(first.read_at(5, &mut data).unwrap(), 0);
            first.quarantine().unwrap();
            first.remove().unwrap();
            assert_eq!(budget.get(), 5);
            second.remove().unwrap();
            assert_eq!(budget.get(), 7);
        }

        #[test]
        fn moved_stage_cannot_substitute_single_file_at_commit() {
            let mut f = fixture("moved-stage");
            let mut tx = staged(&mut f);
            let stage = tx.staged.parent().unwrap().to_path_buf();
            fs::rename(&stage, stage.with_extension("held")).unwrap();
            fs::create_dir(&stage).unwrap();
            fs::write(&tx.staged, b"other").unwrap();
            assert!(!f.publication.commit(&mut tx).unwrap_or(false));
            assert!(!f.output.exists());
            assert_eq!(fs::read(&tx.staged).unwrap(), b"other");
        }

        #[test]
        fn changed_staged_content_or_inode_refuses_publication() {
            for replace in [true, false] {
                let mut fixture = fixture("staged-change");
                let mut transaction = staged(&mut fixture);
                if replace {
                    fs::remove_file(&transaction.staged).unwrap();
                }
                fs::write(
                    &transaction.staged,
                    if replace { b"hello" } else { b"other" },
                )
                .unwrap();
                assert!(!fixture
                    .publication
                    .commit(&mut transaction)
                    .unwrap_or(false));
                assert!(!fixture.output.exists());
            }
        }

        #[test]
        fn commit_publishes_one_private_file_without_replacing_anything() {
            let mut fixture = fixture("commit");
            let mut transaction = staged(&mut fixture);
            assert!(fixture
                .publication
                .commit(&mut transaction)
                .expect("commit"));
            assert_eq!(fs::read(&fixture.output).expect("output"), b"hello");
            assert_eq!(
                fs::metadata(&fixture.output).expect("metadata").mode() & 0o777,
                0o600
            );
            assert!(!transaction.staged.exists(), "the stage link is removed");
            assert_eq!(fs::metadata(&fixture.output).expect("metadata").nlink(), 1);
            assert!(fixture.publication.path_confirmed(&fixture.output));
            // A rollback after visibility never removes the committed output.
            assert!(fixture
                .publication
                .rollback(&mut transaction)
                .expect("rollback"));
            assert_eq!(fs::read(&fixture.output).expect("output"), b"hello");
            // A second commit is refused.
            assert!(!fixture
                .publication
                .commit(&mut transaction)
                .expect("commit"));
            fs::remove_file(&fixture.output).unwrap();
            fs::write(&fixture.output, b"different file").unwrap();
            assert!(!fixture.publication.path_confirmed(&fixture.output));
        }

        #[test]
        fn a_destination_that_appears_before_commit_is_never_replaced() {
            let mut fixture = fixture("appears");
            let mut transaction = staged(&mut fixture);
            fs::write(&fixture.output, b"someone else's file").expect("competing file");
            assert!(!fixture
                .publication
                .commit(&mut transaction)
                .expect("commit"));
            assert_eq!(
                fs::read(&fixture.output).expect("output"),
                b"someone else's file"
            );
            assert!(fixture
                .publication
                .rollback(&mut transaction)
                .expect("rollback"));
            assert!(!transaction.staged.exists());
            assert!(fixture
                .publication
                .rollback(&mut transaction)
                .expect("idempotent"));
        }

        #[test]
        fn private_stage_stays_with_the_selected_directory_if_its_name_changes() {
            if delegated_to_child() {
                return;
            }
            let scratch = Scratch::new("parent-binding");
            let selected = scratch.0.join("selected");
            let renamed = scratch.0.join("renamed");
            DirBuilder::new().mode(0o700).create(&selected).unwrap();
            let parent = OutputParent::open(&selected).unwrap();
            parent.enter().unwrap();
            assert!(parent.name_is_current());
            let stage = Staging::create_for_restore(Path::new("."), parent.owner, false).unwrap();
            fs::rename(&selected, &renamed).unwrap();
            DirBuilder::new().mode(0o700).create(&selected).unwrap();
            assert!(!parent.name_is_current());
            assert!(parent.matches(&fs::metadata(".").unwrap()));
            assert_eq!(fs::read_dir(&selected).unwrap().count(), 0);
            assert_eq!(fs::read_dir(&renamed).unwrap().count(), 1);
            stage.cleanup().unwrap();
            assert_eq!(fs::read_dir(&renamed).unwrap().count(), 0);
        }

        #[test]
        fn commit_refuses_changed_inputs_and_remaining_spools() {
            let mut changed = fixture("changed");
            let mut transaction = staged(&mut changed);
            fs::write(&changed.input, b"input, but changed").expect("modify input");
            assert!(!changed
                .publication
                .commit(&mut transaction)
                .expect("commit"));
            assert!(!changed.output.exists());

            let mut remaining = fixture("spools");
            let mut transaction = staged(&mut remaining);
            fs::write(remaining.spool.join("left.spool"), b"x").expect("spool");
            assert!(!remaining
                .publication
                .commit(&mut transaction)
                .expect("commit"));
            assert!(!remaining.output.exists());
            fs::remove_file(remaining.spool.join("left.spool")).expect("remove");
            let mut fragment = MemoryStore::new(&remaining.publication.memory_remaining);
            fragment.append(b"fragment").unwrap();
            assert!(!remaining.publication.commit(&mut transaction).unwrap());
            assert!(!remaining.output.exists());
            fragment.remove().unwrap();
            assert!(remaining
                .publication
                .commit(&mut transaction)
                .expect("commit"));
        }

        #[test]
        fn publication_bounds_and_geometry_are_enforced() {
            let mut fixture = fixture("bounds");
            let publication = &mut fixture.publication;
            assert!(
                publication.begin(authorization(5, 2)).is_err(),
                "one entry only"
            );
            assert!(publication.begin(authorization(0, 0)).is_err());
            assert!(publication
                .begin(authorization(MAXIMUM_ENTRY_BYTES + 1, 1))
                .is_err());
            let digest = [0_u8; 64];
            let context = QvrpEntryPublicationContext {
                expected_byte_length: 5,
                index: 0,
                logical_name: "x",
                media_type: None,
                representation_entry_digest: &digest,
            };
            let mut transaction = publication.begin(authorization(5, 1)).expect("begin");
            let second = QvrpEntryPublicationContext {
                index: 1,
                ..context
            };
            assert!(publication.begin_entry(&mut transaction, second).is_err());
            let mut entry = publication
                .begin_entry(&mut transaction, context)
                .expect("entry");
            // Writes must be contiguous and within the declared length.
            assert!(!publication
                .write_entry(&mut transaction, &mut entry, b"he", 1, context)
                .expect("gap"));
            assert!(publication
                .write_entry(&mut transaction, &mut entry, b"he", 0, context)
                .expect("write"));
            assert!(!publication
                .write_entry(&mut transaction, &mut entry, b"lloxx", 2, context)
                .expect("overrun"));
            assert!(!publication
                .finish_entry(&mut transaction, &mut entry, context)
                .expect("a short entry is not finished"));
            assert!(publication
                .rollback_entry(&mut transaction, &mut entry)
                .expect("rollback"));
            assert!(!transaction.staged.exists());
        }
    }
}
