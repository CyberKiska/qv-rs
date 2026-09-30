use std::cell::RefCell;
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

use qvault_core::v3::archive_objects::TypedReference;
use qvault_core::v3::m2::{
    recover_qvcs_sources_to_transactional_publication, ByteSourceError,
    ExploratoryImmutableByteSource, ExploratoryQvrpStagedPublication,
    ExploratoryTransactionalStore, QvcsCandidate, QvrpEntryPublicationContext,
    QvrpPublicationAuthorization, RecoveryIntent, RecoveryPublicationCounters, SpoolOperationError,
    Stage11Limits,
};
use serde::Deserialize;
use serde_json::json;
use sha3::{Digest, Sha3_512};
use zeroize::Zeroizing;

const CHUNK: usize = 1_048_576;
const EXPECTED_REPRESENTATION_BYTES: u64 = 8_388_608;
const EXPECTED_LOGICAL_NAME: &str = "restored/output.txt";
const PUBLIC_MATERIAL_CLASSIFICATION: &str = "public-deterministic-nonsecret-vector";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Corpus {
    advertised_representation_bytes: u64,
    corpus: String,
    status: String,
    test_material_classification: String,
    qvrp_byte_length: u64,
    expected_entry_length: u64,
    #[serde(rename = "expectedEntrySha3_512")]
    expected_entry_sha3_512: String,
    expected_cohort_ref: Reference,
    candidate: Candidate,
    capsules: Vec<Capsule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Reference {
    digest_algorithm: String,
    digest_value: String,
    object_type: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Candidate {
    claimed_public_key_ref: Reference,
    kem_suite_id: String,
    key_object_generation: String,
    private_key_der_hex: String,
    private_key_encoding_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Capsule {
    file: String,
    byte_length: u64,
    #[serde(rename = "sha3_512")]
    sha3_512: String,
}

#[derive(Default)]
struct IoMetrics {
    maximum_read: usize,
    maximum_write: usize,
}

impl IoMetrics {
    fn record_read(&mut self, count: usize) {
        self.maximum_read = self.maximum_read.max(count);
    }

    fn record_write(&mut self, count: usize) {
        self.maximum_write = self.maximum_write.max(count);
    }
}

struct FileSource {
    file: File,
    length: u64,
    metrics: Rc<RefCell<IoMetrics>>,
}

impl ExploratoryImmutableByteSource for FileSource {
    fn total_byte_length(&self) -> u64 {
        self.length
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        if output.len() > CHUNK || offset.checked_add(output.len() as u64).is_none() {
            return Err(ByteSourceError);
        }
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|_| ByteSourceError)?;
        let count = self.file.read(output).map_err(|_| ByteSourceError)?;
        self.metrics.borrow_mut().record_read(count);
        Ok(count)
    }
}

#[derive(Default)]
struct StoreTracker {
    paths: Vec<PathBuf>,
}

struct FileStore {
    file: Option<File>,
    length: u64,
    path: PathBuf,
    metrics: Rc<RefCell<IoMetrics>>,
}

impl ExploratoryTransactionalStore for FileStore {
    fn append(&mut self, bytes: &[u8]) -> Result<bool, SpoolOperationError> {
        if bytes.len() > CHUNK {
            return Err(SpoolOperationError);
        }
        let file = self.file.as_mut().ok_or(SpoolOperationError)?;
        file.seek(SeekFrom::End(0))
            .map_err(|_| SpoolOperationError)?;
        let actual = file.stream_position().map_err(|_| SpoolOperationError)?;
        if actual != self.length {
            return Ok(false);
        }
        file.write_all(bytes).map_err(|_| SpoolOperationError)?;
        self.length = self
            .length
            .checked_add(bytes.len() as u64)
            .ok_or(SpoolOperationError)?;
        self.metrics.borrow_mut().record_write(bytes.len());
        Ok(true)
    }

    fn finish(&mut self, expected_byte_length: u64) -> Result<bool, SpoolOperationError> {
        let file = self.file.as_mut().ok_or(SpoolOperationError)?;
        file.flush().map_err(|_| SpoolOperationError)?;
        Ok(self.length == expected_byte_length
            && file.metadata().map_err(|_| SpoolOperationError)?.len() == expected_byte_length)
    }

    fn quarantine(&mut self) -> Result<bool, SpoolOperationError> {
        self.remove()
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, SpoolOperationError> {
        if output.len() > CHUNK || offset > self.length {
            return Err(SpoolOperationError);
        }
        let file = self.file.as_mut().ok_or(SpoolOperationError)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| SpoolOperationError)?;
        let count = file.read(output).map_err(|_| SpoolOperationError)?;
        if offset
            .checked_add(count as u64)
            .ok_or(SpoolOperationError)?
            > self.length
        {
            return Err(SpoolOperationError);
        }
        self.metrics.borrow_mut().record_read(count);
        Ok(count)
    }

    fn remove(&mut self) -> Result<bool, SpoolOperationError> {
        drop(self.file.take());
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(!self.path.exists()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(_) => Err(SpoolOperationError),
        }
    }
}

struct EntryTx {
    file: Option<File>,
    partial: PathBuf,
    final_path: PathBuf,
    expected: u64,
    written: u64,
}

struct PublicationTx {
    dir: PathBuf,
    aggregate: u64,
    entries: u32,
}

struct FilePublication {
    private_root: PathBuf,
    visible_root: PathBuf,
    metrics: Rc<RefCell<IoMetrics>>,
    stores: Rc<RefCell<StoreTracker>>,
    commit_calls: u64,
    cleanup_before_commit: bool,
    qvrp_length: u64,
}

impl ExploratoryQvrpStagedPublication for FilePublication {
    type EntryTransaction = EntryTx;
    type Transaction = PublicationTx;

    fn begin(
        &mut self,
        authorization: QvrpPublicationAuthorization,
    ) -> Result<PublicationTx, SpoolOperationError> {
        fs::create_dir(&self.private_root).map_err(|_| SpoolOperationError)?;
        self.qvrp_length = authorization.spool_info.total_plaintext_length;
        Ok(PublicationTx {
            dir: self.private_root.clone(),
            aggregate: 0,
            entries: 0,
        })
    }

    fn begin_entry(
        &mut self,
        transaction: &mut PublicationTx,
        context: QvrpEntryPublicationContext<'_>,
    ) -> Result<EntryTx, SpoolOperationError> {
        // This public fixture has exactly one fixed nested entry. Keep the
        // test publisher restricted to that geometry inside its fresh root.
        if context.logical_name != EXPECTED_LOGICAL_NAME {
            return Err(SpoolOperationError);
        }
        let directory = transaction.dir.join("restored");
        fs::create_dir(&directory).map_err(|_| SpoolOperationError)?;
        let partial = directory.join(".output.txt.partial");
        let final_path = transaction.dir.join(EXPECTED_LOGICAL_NAME);
        let file = private_create_new(&partial).map_err(|_| SpoolOperationError)?;
        Ok(EntryTx {
            file: Some(file),
            partial,
            final_path,
            expected: context.expected_byte_length,
            written: 0,
        })
    }

    fn rollback_entry(
        &mut self,
        _transaction: &mut PublicationTx,
        entry: &mut EntryTx,
    ) -> Result<bool, SpoolOperationError> {
        drop(entry.file.take());
        remove_if_present(&entry.partial).map_err(|_| SpoolOperationError)?;
        remove_if_present(&entry.final_path).map_err(|_| SpoolOperationError)?;
        Ok(true)
    }

    fn commit(&mut self, transaction: &mut PublicationTx) -> Result<bool, SpoolOperationError> {
        self.commit_calls = self
            .commit_calls
            .checked_add(1)
            .ok_or(SpoolOperationError)?;
        let removed = self.stores.borrow().paths.iter().all(|path| !path.exists());
        self.cleanup_before_commit = removed;
        if !removed || self.visible_root.exists() {
            return Ok(false);
        }
        fs::rename(&transaction.dir, &self.visible_root).map_err(|_| SpoolOperationError)?;
        Ok(true)
    }

    fn finish(
        &mut self,
        transaction: &mut PublicationTx,
        authorization: QvrpPublicationAuthorization,
    ) -> Result<bool, SpoolOperationError> {
        Ok(transaction.aggregate == authorization.aggregate_entry_bytes
            && transaction.entries == authorization.entry_count)
    }

    fn finish_entry(
        &mut self,
        transaction: &mut PublicationTx,
        entry: &mut EntryTx,
        context: QvrpEntryPublicationContext<'_>,
    ) -> Result<bool, SpoolOperationError> {
        let Some(mut file) = entry.file.take() else {
            return Err(SpoolOperationError);
        };
        file.flush().map_err(|_| SpoolOperationError)?;
        file.sync_all().map_err(|_| SpoolOperationError)?;
        drop(file);
        if entry.written != entry.expected
            || entry.expected != context.expected_byte_length
            || fs::metadata(&entry.partial)
                .map_err(|_| SpoolOperationError)?
                .len()
                != entry.expected
        {
            return Ok(false);
        }
        fs::rename(&entry.partial, &entry.final_path).map_err(|_| SpoolOperationError)?;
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

    fn rollback(&mut self, transaction: &mut PublicationTx) -> Result<bool, SpoolOperationError> {
        if transaction.dir.exists() {
            fs::remove_dir_all(&transaction.dir).map_err(|_| SpoolOperationError)?;
        }
        Ok(!transaction.dir.exists())
    }

    fn write_entry(
        &mut self,
        _transaction: &mut PublicationTx,
        entry: &mut EntryTx,
        bytes: &[u8],
        offset: u64,
        _context: QvrpEntryPublicationContext<'_>,
    ) -> Result<bool, SpoolOperationError> {
        if bytes.len() > CHUNK || offset != entry.written {
            return Ok(false);
        }
        let file = entry.file.as_mut().ok_or(SpoolOperationError)?;
        file.write_all(bytes).map_err(|_| SpoolOperationError)?;
        entry.written = entry
            .written
            .checked_add(bytes.len() as u64)
            .ok_or(SpoolOperationError)?;
        self.metrics.borrow_mut().record_write(bytes.len());
        Ok(entry.written <= entry.expected)
    }
}

fn private_create_new(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn safe_basename(value: &str) -> Result<&str, ()> {
    let path = Path::new(value);
    if value.is_empty()
        || path.components().count() != 1
        || !matches!(path.components().next(), Some(Component::Normal(_)))
    {
        return Err(());
    }
    Ok(value)
}

fn confined_regular_file(root: &Path, basename: &str) -> Result<PathBuf, String> {
    let name = safe_basename(basename).map_err(|_| "unsafe capsule basename".to_owned())?;
    let path = root.join(name);
    let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
    if !metadata.file_type().is_file() {
        return Err("capsule is not a regular file".to_owned());
    }
    let canonical_root = root.canonicalize().map_err(|error| error.to_string())?;
    let canonical_path = path.canonicalize().map_err(|error| error.to_string())?;
    if canonical_path.parent() != Some(canonical_root.as_path()) {
        return Err("capsule escaped corpus root".to_owned());
    }
    Ok(path)
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn digest_file(
    path: &Path,
    expected_length: u64,
    metrics: &Rc<RefCell<IoMetrics>>,
) -> Result<[u8; 64], String> {
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let mut digest = Sha3_512::new();
    let mut buffer = Zeroizing::new(vec![0_u8; CHUNK]);
    let mut total = 0_u64;
    loop {
        let count = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if count == 0 {
            break;
        }
        metrics.borrow_mut().record_read(count);
        total = total
            .checked_add(count as u64)
            .ok_or("file length overflow")?;
        digest.update(&buffer[..count]);
    }
    if total != expected_length {
        return Err("file length mismatch".to_owned());
    }
    Ok(digest.finalize().into())
}

fn decode64(value: &str) -> Result<[u8; 64], String> {
    if value.len() != 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("expected lowercase SHA3-512 hex".to_owned());
    }
    hex::decode(value)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "expected 64-byte hex".to_owned())
}

struct RunRootGuard {
    path: Option<PathBuf>,
}

impl RunRootGuard {
    fn create_from_environment() -> Result<Self, String> {
        let path =
            PathBuf::from(env::var_os("QV_M2_MAX_RUN_ROOT").ok_or("missing QV_M2_MAX_RUN_ROOT")?);
        if !path.is_absolute()
            || path.file_name().and_then(|value| value.to_str()) != Some("rust-run")
        {
            return Err("QV_M2_MAX_RUN_ROOT must be an absolute rust-run path".to_owned());
        }
        let parent = path.parent().ok_or("maximum run root has no parent")?;
        let canonical_parent = parent.canonicalize().map_err(|error| error.to_string())?;
        if canonical_parent != parent {
            return Err("maximum run root parent contains a symbolic component".to_owned());
        }
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err("maximum run root already exists".to_owned()),
            Err(error) => return Err(error.to_string()),
        }
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|error| error.to_string())?;
        let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
        if !metadata.file_type().is_dir()
            || path.canonicalize().map_err(|error| error.to_string())? != path
        {
            let _ = fs::remove_dir_all(&path);
            return Err("maximum run root is not a private regular directory".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o777 != 0o700 {
                let _ = fs::remove_dir_all(&path);
                return Err("maximum run root permissions are not 0700".to_owned());
            }
        }
        Ok(Self { path: Some(path) })
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("live maximum run root")
    }

    fn cleanup(&mut self) -> Result<(), String> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        if path.exists() {
            fs::remove_dir_all(path).map_err(|error| error.to_string())?;
        }
        if path.exists() {
            return Err("maximum run root remained after cleanup".to_owned());
        }
        self.path = None;
        Ok(())
    }
}

impl Drop for RunRootGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

#[test]
#[ignore = "requires QV_M2_MAX_RECOVERY_CORPUS with the genuine JS-generated maximum corpus"]
fn physically_recovers_and_transactionally_publishes_the_advertised_8_mib_maximum(
) -> Result<(), String> {
    let started = Instant::now();
    let corpus_root = PathBuf::from(
        env::var_os("QV_M2_MAX_RECOVERY_CORPUS").ok_or("missing QV_M2_MAX_RECOVERY_CORPUS")?,
    );
    let index_path = confined_regular_file(&corpus_root, "index.json")?;
    let index_metadata = fs::symlink_metadata(&index_path).map_err(|error| error.to_string())?;
    if index_metadata.len() > 65_536 {
        return Err("index exceeds 64 KiB".to_owned());
    }
    let index_bytes = fs::read(&index_path).map_err(|error| error.to_string())?;
    if index_bytes.len() as u64 != index_metadata.len() {
        return Err("index changed while being read".to_owned());
    }
    let corpus_index_sha3_512 = hex::encode(Sha3_512::digest(&index_bytes));
    if index_bytes.len() > 65_536 {
        return Err("index exceeds 64 KiB".to_owned());
    }
    let corpus: Corpus = serde_json::from_slice(&index_bytes).map_err(|error| error.to_string())?;
    if corpus.corpus != "quantum-vault-v3-m2-maximum-recovery/v1"
        || corpus.status != "exploratory-disabled"
        || corpus.test_material_classification != PUBLIC_MATERIAL_CLASSIFICATION
        || corpus.advertised_representation_bytes != EXPECTED_REPRESENTATION_BYTES
        || corpus.qvrp_byte_length != EXPECTED_REPRESENTATION_BYTES
        || corpus.expected_entry_length == 0
        || corpus.qvrp_byte_length <= corpus.expected_entry_length
        || corpus.capsules.len() != 3
    {
        return Err("maximum corpus contract mismatch".to_owned());
    }
    let metrics = Rc::new(RefCell::new(IoMetrics::default()));
    let expected_entry_digest = decode64(&corpus.expected_entry_sha3_512)?;
    let mut paths = Vec::with_capacity(corpus.capsules.len());
    let mut source_lengths = Vec::with_capacity(corpus.capsules.len());
    let mut capsule_names = BTreeSet::new();
    for capsule in &corpus.capsules {
        if !capsule_names.insert(capsule.file.as_str()) {
            return Err("maximum corpus repeats a capsule filename".to_owned());
        }
        let path = confined_regular_file(&corpus_root, &capsule.file)?;
        if fs::metadata(&path)
            .map_err(|error| error.to_string())?
            .len()
            != capsule.byte_length
            || digest_file(&path, capsule.byte_length, &metrics)? != decode64(&capsule.sha3_512)?
        {
            return Err("capsule preflight identity mismatch".to_owned());
        }
        paths.push(path);
        source_lengths.push(capsule.byte_length);
    }
    let mut source_values = paths
        .iter()
        .zip(&source_lengths)
        .map(|(path, length)| {
            Ok(FileSource {
                file: File::open(path).map_err(|error| error.to_string())?,
                length: *length,
                metrics: metrics.clone(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut sources: Vec<&mut dyn ExploratoryImmutableByteSource> = source_values
        .iter_mut()
        .map(|source| source as &mut dyn ExploratoryImmutableByteSource)
        .collect();

    let private_key = Zeroizing::new(
        hex::decode(&corpus.candidate.private_key_der_hex).map_err(|error| error.to_string())?,
    );
    let candidate = QvcsCandidate {
        claimed_public_key_digest: decode64(&corpus.candidate.claimed_public_key_ref.digest_value)?,
        kem_suite_id: &corpus.candidate.kem_suite_id,
        key_object_generation: &corpus.candidate.key_object_generation,
        private_key_der: &private_key,
        private_key_encoding_id: &corpus.candidate.private_key_encoding_id,
    };
    let intent = RecoveryIntent::from_deployment_local_cohort_reference(&TypedReference {
        digest_algorithm: corpus.expected_cohort_ref.digest_algorithm.clone(),
        digest_value: corpus.expected_cohort_ref.digest_value.clone(),
        object_type: corpus.expected_cohort_ref.object_type.clone(),
    })
    .map_err(|error| error.to_string())?;

    let mut run_root_guard = RunRootGuard::create_from_environment()?;
    let run_root = run_root_guard.path().to_path_buf();
    let spool_root = run_root.join("spools");
    fs::create_dir(&spool_root).map_err(|error| error.to_string())?;
    let tracker = Rc::new(RefCell::new(StoreTracker::default()));
    let private_publication = run_root.join("publication.private");
    let visible_publication = run_root.join("publication.visible");
    let mut publication = FilePublication {
        private_root: private_publication,
        visible_root: visible_publication.clone(),
        metrics: metrics.clone(),
        stores: tracker.clone(),
        commit_calls: 0,
        cleanup_before_commit: false,
        qvrp_length: 0,
    };
    let mut counters = RecoveryPublicationCounters::default();
    let result = recover_qvcs_sources_to_transactional_publication(
        &mut sources,
        &[candidate],
        8_590_659_620,
        &intent,
        Stage11Limits {
            maximum_rs_work_units: 64 * 1024 * 1024,
        },
        |_| true,
        || true,
        |_| true,
        |purpose, index| {
            let path = spool_root.join(format!("{}-{index}.spool", purpose.as_str()));
            let file = private_create_new(&path).map_err(|_| SpoolOperationError)?;
            tracker.borrow_mut().paths.push(path.clone());
            Ok(FileStore {
                file: Some(file),
                length: 0,
                path,
                metrics: metrics.clone(),
            })
        },
        |purpose, index, output| {
            // Deterministic material is public, nonsecret, qualification-only input.
            for (offset, byte) in output.iter_mut().enumerate() {
                *byte = (purpose.as_str().len() as u8)
                    .wrapping_add(index as u8)
                    .wrapping_add(offset as u8);
            }
            Ok(())
        },
        &mut publication,
        |authorization| authorization.aggregate_entry_bytes == corpus.expected_entry_length,
        &mut counters,
        || false,
    )
    .map_err(|error| format!("{error}; recovery counters: {counters:?}"))?;

    for ((path, capsule), length) in paths.iter().zip(&corpus.capsules).zip(&source_lengths) {
        if digest_file(path, *length, &metrics)? != decode64(&capsule.sha3_512)? {
            return Err("capsule changed during recovery".to_owned());
        }
    }
    let directories = fs::read_dir(&visible_publication)
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    if directories.len() != 1 || directories[0].file_name() != "restored" {
        return Err("expected exactly the fixture publication directory".to_owned());
    }
    let entries = fs::read_dir(visible_publication.join("restored"))
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    if entries.len() != 1 || entries[0].file_name() != "output.txt" {
        return Err("expected exactly one published entry".to_owned());
    }
    let entry_path = entries[0].path();
    let published_entry_digest = digest_file(&entry_path, corpus.expected_entry_length, &metrics)?;
    if published_entry_digest != expected_entry_digest {
        return Err("published entry digest mismatch".to_owned());
    }
    let all_removed = tracker.borrow().paths.iter().all(|path| !path.exists());
    if !result.publication.committed
        || !result.publication.cleanup_completed_before_commit
        || !all_removed
        || !publication.cleanup_before_commit
        || publication.commit_calls != 1
        || publication.qvrp_length != corpus.qvrp_byte_length
    {
        return Err("transactional completion facts mismatch".to_owned());
    }
    let (maximum_read, maximum_write) = {
        let io = metrics.borrow();
        (io.maximum_read, io.maximum_write)
    };
    if maximum_read == 0 || maximum_read > CHUNK || maximum_write == 0 || maximum_write > CHUNK {
        return Err("maximum recovery exceeded its bounded I/O profile".to_owned());
    }
    run_root_guard.cleanup()?;
    let receipt = json!({
        "aggregateEntryBytes": corpus.expected_entry_length,
        "allSpoolsRemovedBeforeCommit": all_removed,
        "capsuleSourceSha3_512": corpus.capsules.iter().map(|capsule| capsule.sha3_512.as_str()).collect::<Vec<_>>(),
        "capsuleSourceLengths": source_lengths,
        "cleanupCompletedBeforeCommit": result.publication.cleanup_completed_before_commit,
        "committed": result.publication.committed,
        "commitCalls": publication.commit_calls,
        "elapsedMilliseconds": started.elapsed().as_millis(),
        "expectedEntrySha3_512": corpus.expected_entry_sha3_512,
        "expectedCohortRef": {
            "digestAlgorithm": corpus.expected_cohort_ref.digest_algorithm,
            "digestValue": corpus.expected_cohort_ref.digest_value,
            "objectType": corpus.expected_cohort_ref.object_type,
        },
        "format": "quantum-vault-v3-m2-rust-maximum-receipt/v1",
        "materialClassification": PUBLIC_MATERIAL_CLASSIFICATION,
        "maximumReadBytes": maximum_read,
        "maximumWriteBytes": maximum_write,
        "publishedEntrySha3_512": hex::encode(published_entry_digest),
        "providerPreflight": {
            "aes256GcmDecrypt": counters.provider_preflight.aes_256_gcm_decrypt,
            "aes256GcmEncrypt": counters.provider_preflight.aes_256_gcm_encrypt,
            "aes256KwUnwrap32": counters.provider_preflight.aes_256_kw_unwrap_32,
            "kmac256L256": counters.provider_preflight.kmac256_l256,
            "kmac256L64": counters.provider_preflight.kmac256_l64,
            "mlKemDecapsulate": counters.provider_preflight.ml_kem_decapsulate,
            "mlKemEncapsulate": counters.provider_preflight.ml_kem_encapsulate,
            "mlKemSeedExpand": counters.provider_preflight.ml_kem_seed_expand,
            "randomBytes": counters.provider_preflight.random_bytes,
        },
        "qvcsOpen": {
            "carrierDecapsulationCalls": counters.qvcs_open.carrier_decapsulation_calls,
            "gcmDecryptCalls": counters.qvcs_open.gcm_decrypt_calls,
            "kmac256Calls": counters.qvcs_open.kmac256_calls,
            "pairwiseDecapsulationCalls": counters.qvcs_open.pairwise_decapsulation_calls,
            "pairwiseEncapsulationCalls": counters.qvcs_open.pairwise_encapsulation_calls,
            "preflightCalls": counters.qvcs_open.preflight_calls,
            "seedExpandCalls": counters.qvcs_open.seed_expand_calls,
            "sha3256Calls": counters.qvcs_open.sha3_256_calls,
        },
        "qvfrSpool": {
            "decryptCalls": counters.source_qvfr_spool.decrypt_calls,
            "encryptCalls": counters.source_qvfr_spool.encrypt_calls,
            "maximumPlaintextRecordBytes": counters.source_qvfr_spool.maximum_plaintext_record_bytes,
        },
        "qvplSpool": {
            "decryptCalls": counters.reconstructed_qvpl_spool.decrypt_calls,
            "encryptCalls": counters.reconstructed_qvpl_spool.encrypt_calls,
            "maximumPlaintextRecordBytes": counters.reconstructed_qvpl_spool.maximum_plaintext_record_bytes,
        },
        "plaintextCallbackCount": counters.stage11.plaintext_callback_count,
        "qvrpByteLength": publication.qvrp_length,
        "runRootRemovedBeforeReceipt": true,
        "status": "passed-exploratory-disabled",
        "corpusIndexSha3_512": corpus_index_sha3_512,
        "stage10": {
            "anchorEvaluationCount": counters.stage10.anchor_evaluation_count,
            "anchoredCapsuleCount": counters.stage10.anchored_capsule_count,
            "disclosureEvaluationCount": counters.stage10.disclosure_evaluation_count,
            "disclosureRejectedCount": counters.stage10.disclosure_rejected_count,
            "eligibleCapsuleCount": counters.stage10.eligible_capsule_count,
        },
        "stage11": {
            "plaintextCallbackCount": counters.stage11.plaintext_callback_count,
            "providerWorkCount": counters.stage11.provider_work_count,
            "rsChargedWorkUnits": counters.stage11.rs_charged_work_units,
        },
        "stage12Spool": {
            "decryptCalls": counters.stage12_spool.decrypt_calls,
            "encryptCalls": counters.stage12_spool.encrypt_calls,
            "maximumPlaintextRecordBytes": counters.stage12_spool.maximum_plaintext_record_bytes,
        },
    });
    println!(
        "\nQV_M2_RUST_MAXIMUM_RECEIPT {}",
        serde_json::to_string(&receipt).map_err(|error| error.to_string())?
    );
    Ok(())
}
