use std::cell::RefCell;
use std::io::Read;

use aes_gcm::aead::{AeadCore, AeadInOut, KeyInit, Tag as AeadTag};
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::Value;
use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::timing_safe_equal;
use crate::digest::{begin_representation_entry_digest, RepresentationEntryDigest};

use super::{
    fail, read_representation_manifest, CarrierError, CarrierErrorCode, CarrierResult, STATUS,
};

pub const RECORD_MAXIMUM_BYTES: usize = 1_048_576;
pub const TRANSACTIONAL_SPOOL_STATUS: &str = STATUS;

type Aes256GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpoolOperationError;

impl std::fmt::Display for SpoolOperationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("transactional spool operation failed")
    }
}

impl std::error::Error for SpoolOperationError {}

pub type SpoolOperationResult<T> = std::result::Result<T, SpoolOperationError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpoolPurpose {
    AuthenticatedQvfrFromQvcsPass2,
    AuthenticatedQvfrFromQvctSource,
    ReconstructedQvplBeforePayloadAuthentication,
    ValidatedQvrpBeforeStage12Release,
}

impl SpoolPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthenticatedQvfrFromQvcsPass2 => "authenticated-qvfr-from-qvcs-pass2",
            Self::AuthenticatedQvfrFromQvctSource => "authenticated-qvfr-from-qvct-source",
            Self::ReconstructedQvplBeforePayloadAuthentication => {
                "reconstructed-qvpl-before-payload-authentication"
            }
            Self::ValidatedQvrpBeforeStage12Release => "validated-qvrp-before-stage12-release",
        }
    }

    const fn maximum_total_bytes(self) -> u64 {
        match self {
            Self::AuthenticatedQvfrFromQvcsPass2 | Self::AuthenticatedQvfrFromQvctSource => {
                8_590_659_620
            }
            Self::ValidatedQvrpBeforeStage12Release => 17_179_869_184,
            Self::ReconstructedQvplBeforePayloadAuthentication => 17_181_311_000,
        }
    }

    const fn maximum_record_count(self) -> u32 {
        match self {
            Self::AuthenticatedQvfrFromQvcsPass2 | Self::AuthenticatedQvfrFromQvctSource => 8_193,
            Self::ValidatedQvrpBeforeStage12Release => 16_384,
            Self::ReconstructedQvplBeforePayloadAuthentication => 16_386,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SpoolCreateRequest<'a> {
    pub maximum_total_plaintext_bytes: u64,
    pub source_binding_sha3_512: &'a [u8],
    pub spool_purpose: SpoolPurpose,
    pub total_plaintext_length: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpoolInfo {
    pub ciphertext_only: bool,
    pub conforming_bytes_enabled: bool,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub record_count: u32,
    pub release_eligible: bool,
    pub spool_purpose: SpoolPurpose,
    pub status: &'static str,
    pub total_plaintext_length: u64,
    pub transaction_local: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SpoolCounters {
    pub decrypt_calls: u64,
    pub encrypt_calls: u64,
    pub maximum_plaintext_record_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicationRecordContext {
    pub current_record_plaintext_length: usize,
    pub record_count: u32,
    pub record_index: u32,
    pub total_plaintext_length: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicationInfo {
    pub cleanup_completed_before_commit: bool,
    pub committed: bool,
    pub conforming_bytes_enabled: bool,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub status: &'static str,
    pub total_plaintext_length: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvrpPublicationAuthorization {
    pub aggregate_entry_bytes: u64,
    pub entry_count: u32,
    pub representation_manifest_digest: [u8; 64],
    pub spool_info: SpoolInfo,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvrpEntryPublicationContext<'a> {
    pub expected_byte_length: u64,
    pub index: u32,
    pub logical_name: &'a str,
    pub media_type: Option<&'a str>,
    pub representation_entry_digest: &'a [u8; 64],
}

pub trait TransactionalStore {
    /// Appends bytes to a transaction-private object. Implementations must not
    /// make staged bytes visible outside the transaction and must not panic.
    fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool>;
    fn finish(&mut self, expected_byte_length: u64) -> SpoolOperationResult<bool>;
    fn quarantine(&mut self) -> SpoolOperationResult<bool>;
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize>;
    fn remove(&mut self) -> SpoolOperationResult<bool>;
}

pub trait StagedPublication {
    type Transaction;

    /// Begins a transaction whose writes remain non-visible until `commit`.
    /// All methods are fallible and therefore must not panic.
    fn begin(&mut self, expected_byte_length: u64) -> SpoolOperationResult<Self::Transaction>;
    /// The single atomic visibility boundary. `Ok(true)` means the complete
    /// transaction became visible. `Ok(false)` or `Err(SpoolOperationError)`
    /// must mean that no staged bytes became visible and rollback remains safe
    /// and idempotent.
    fn commit(&mut self, transaction: &mut Self::Transaction) -> SpoolOperationResult<bool>;
    fn finish(
        &mut self,
        transaction: &mut Self::Transaction,
        expected_byte_length: u64,
    ) -> SpoolOperationResult<bool>;
    fn rollback(&mut self, transaction: &mut Self::Transaction) -> SpoolOperationResult<bool>;
    fn write(
        &mut self,
        transaction: &mut Self::Transaction,
        bytes: &[u8],
        context: PublicationRecordContext,
    ) -> SpoolOperationResult<bool>;
}

pub trait QvrpStagedPublication {
    type EntryTransaction;
    type Transaction;

    /// Begins one transaction whose entries remain invisible until `commit`.
    fn begin(
        &mut self,
        authorization: QvrpPublicationAuthorization,
    ) -> SpoolOperationResult<Self::Transaction>;
    fn begin_entry(
        &mut self,
        transaction: &mut Self::Transaction,
        context: QvrpEntryPublicationContext<'_>,
    ) -> SpoolOperationResult<Self::EntryTransaction>;
    /// Destroys a begun but unfinished entry. Implementations must wipe or
    /// otherwise make transaction-private partial bytes irrecoverable.
    fn rollback_entry(
        &mut self,
        transaction: &mut Self::Transaction,
        entry: &mut Self::EntryTransaction,
    ) -> SpoolOperationResult<bool>;
    /// This is the sole visibility boundary. `Ok(true)` means every entry is
    /// visible; all other results must leave the transaction rollback-safe.
    fn commit(&mut self, transaction: &mut Self::Transaction) -> SpoolOperationResult<bool>;
    fn finish(
        &mut self,
        transaction: &mut Self::Transaction,
        authorization: QvrpPublicationAuthorization,
    ) -> SpoolOperationResult<bool>;
    fn finish_entry(
        &mut self,
        transaction: &mut Self::Transaction,
        entry: &mut Self::EntryTransaction,
        context: QvrpEntryPublicationContext<'_>,
    ) -> SpoolOperationResult<bool>;
    fn rollback(&mut self, transaction: &mut Self::Transaction) -> SpoolOperationResult<bool>;
    fn write_entry(
        &mut self,
        transaction: &mut Self::Transaction,
        entry: &mut Self::EntryTransaction,
        bytes: &[u8],
        offset: u64,
        context: QvrpEntryPublicationContext<'_>,
    ) -> SpoolOperationResult<bool>;
}

#[derive(Clone, Copy)]
struct Geometry {
    ciphertext_bytes: u64,
    record_count: u32,
    total_plaintext_length: u64,
}

struct PrivateJson(Value);

impl Drop for PrivateJson {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            match value {
                Value::String(value) => value.zeroize(),
                Value::Array(values) => values.iter_mut().for_each(wipe),
                Value::Object(values) => values.values_mut().for_each(wipe),
                Value::Null | Value::Bool(_) | Value::Number(_) => {}
            }
        }
        wipe(&mut self.0);
    }
}

struct ExpectedQvrpEntry {
    digest: Zeroizing<[u8; 64]>,
    expected_byte_length: u64,
    logical_name: Zeroizing<String>,
    media_type: Option<Zeroizing<String>>,
}

impl ExpectedQvrpEntry {
    fn publication_context(&self, index: u32) -> QvrpEntryPublicationContext<'_> {
        QvrpEntryPublicationContext {
            expected_byte_length: self.expected_byte_length,
            index,
            logical_name: self.logical_name.as_str(),
            media_type: self.media_type.as_deref().map(String::as_str),
            representation_entry_digest: &self.digest,
        }
    }
}

struct ExpectedQvrp {
    aggregate_entry_bytes: u64,
    control_bytes: Zeroizing<Vec<u8>>,
    entries: Vec<ExpectedQvrpEntry>,
    representation_manifest_digest: Zeroizing<[u8; 64]>,
}

impl ExpectedQvrp {
    fn authorization(&self, spool_info: SpoolInfo) -> CarrierResult<QvrpPublicationAuthorization> {
        Ok(QvrpPublicationAuthorization {
            aggregate_entry_bytes: self.aggregate_entry_bytes,
            entry_count: u32::try_from(self.entries.len())
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            representation_manifest_digest: *self.representation_manifest_digest,
            spool_info,
        })
    }
}

fn prepare_expected_qvrp(
    manifest_bytes: &[u8],
    expected_manifest_digest: &[u8; 64],
    total_plaintext_length: u64,
) -> CarrierResult<ExpectedQvrp> {
    let representation = read_representation_manifest(manifest_bytes)?;
    let canonical_bytes = Zeroizing::new(representation.canonical_bytes);
    let manifest = PrivateJson(representation.manifest);
    let representation_manifest_digest = Zeroizing::new(representation.digest);
    if !timing_safe_equal(canonical_bytes.as_slice(), manifest_bytes)
        || !timing_safe_equal(
            representation_manifest_digest.as_slice(),
            expected_manifest_digest,
        )
    {
        return fail(CarrierErrorCode::FixityFailed);
    }
    let manifest_entries = manifest.0["entries"]
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let mut aggregate_entry_bytes = 0_u64;
    let mut entries = Vec::with_capacity(manifest_entries.len());
    for entry in manifest_entries {
        let expected_byte_length = entry["length"]
            .as_u64()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        aggregate_entry_bytes = aggregate_entry_bytes
            .checked_add(expected_byte_length)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let logical_name = entry["logicalName"]
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let media_type = match &entry["mediaType"] {
            Value::Null => None,
            Value::String(value) => Some(Zeroizing::new(value.clone())),
            _ => return fail(CarrierErrorCode::FormatInvalid),
        };
        let digest_hex = entry["digest"]["digestValue"]
            .as_str()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        let mut digest = Zeroizing::new([0_u8; 64]);
        hex::decode_to_slice(digest_hex, digest.as_mut_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        entries.push(ExpectedQvrpEntry {
            digest,
            expected_byte_length,
            logical_name: Zeroizing::new(logical_name.to_owned()),
            media_type,
        });
    }
    let manifest_length = u32::try_from(manifest_bytes.len())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let entry_count = u32::try_from(entries.len())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let declared_total = 24_u64
        .checked_add(u64::from(manifest_length))
        .and_then(|value| value.checked_add(u64::from(entry_count).checked_mul(8)?))
        .and_then(|value| value.checked_add(aggregate_entry_bytes))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if declared_total != total_plaintext_length {
        return fail(CarrierErrorCode::FixityFailed);
    }
    let mut control_bytes = Zeroizing::new(Vec::with_capacity(24 + manifest_bytes.len()));
    control_bytes.extend_from_slice(b"QVRP");
    control_bytes.extend_from_slice(&1_u16.to_be_bytes());
    control_bytes.extend_from_slice(&0_u16.to_be_bytes());
    control_bytes.extend_from_slice(&manifest_length.to_be_bytes());
    control_bytes.extend_from_slice(&entry_count.to_be_bytes());
    control_bytes.extend_from_slice(&aggregate_entry_bytes.to_be_bytes());
    control_bytes.extend_from_slice(manifest_bytes);
    Ok(ExpectedQvrp {
        aggregate_entry_bytes,
        control_bytes,
        entries,
        representation_manifest_digest,
    })
}

fn checked_geometry(
    purpose: SpoolPurpose,
    total_plaintext_length: u64,
    maximum_total_plaintext_bytes: u64,
) -> CarrierResult<Geometry> {
    if total_plaintext_length == 0
        || maximum_total_plaintext_bytes == 0
        || maximum_total_plaintext_bytes > purpose.maximum_total_bytes()
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if total_plaintext_length > purpose.maximum_total_bytes()
        || total_plaintext_length > maximum_total_plaintext_bytes
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let record_count = total_plaintext_length
        .checked_add(RECORD_MAXIMUM_BYTES as u64 - 1)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?
        / RECORD_MAXIMUM_BYTES as u64;
    let record_count = u32::try_from(record_count)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if record_count == 0 || record_count > purpose.maximum_record_count() {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let ciphertext_bytes = total_plaintext_length
        .checked_add(
            u64::from(record_count)
                .checked_mul(24)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    Ok(Geometry {
        ciphertext_bytes,
        record_count,
        total_plaintext_length,
    })
}

fn record_length(geometry: Geometry, record_index: u32) -> CarrierResult<usize> {
    if record_index >= geometry.record_count {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if record_index + 1 < geometry.record_count {
        return Ok(RECORD_MAXIMUM_BYTES);
    }
    let prefix = u64::from(record_index)
        .checked_mul(RECORD_MAXIMUM_BYTES as u64)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    usize::try_from(
        geometry
            .total_plaintext_length
            .checked_sub(prefix)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
    )
    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))
}

fn append_lp16(output: &mut Vec<u8>, value: &str) -> CarrierResult<()> {
    let length = u16::try_from(value.len())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn append_field(output: &mut Vec<u8>, id: u16, kind: u8, bytes: &[u8]) -> CarrierResult<()> {
    output.extend_from_slice(&id.to_be_bytes());
    output.push(kind);
    output.push(0);
    output.extend_from_slice(
        &u64::try_from(bytes.len())
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
            .to_be_bytes(),
    );
    output.extend_from_slice(bytes);
    if output.len() > 276 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    Ok(())
}

pub fn encode_local_spool_record_aad(
    spool_purpose: SpoolPurpose,
    source_binding_sha3_512: &[u8],
    record_index: u32,
    record_count: u32,
    current_record_plaintext_length: usize,
    total_plaintext_length: u64,
) -> CarrierResult<Vec<u8>> {
    if source_binding_sha3_512.len() != 64 || total_plaintext_length == 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if total_plaintext_length > spool_purpose.maximum_total_bytes() {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let geometry = checked_geometry(
        spool_purpose,
        total_plaintext_length,
        spool_purpose.maximum_total_bytes(),
    )?;
    if record_count != geometry.record_count
        || record_index >= record_count
        || current_record_plaintext_length == 0
        || current_record_plaintext_length > RECORD_MAXIMUM_BYTES
        || current_record_plaintext_length != record_length(geometry, record_index)?
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }

    let mut output = Vec::with_capacity(276);
    output.extend_from_slice(b"QVHF");
    output.extend_from_slice(&1_u16.to_be_bytes());
    append_lp16(&mut output, "qv-v3")?;
    append_lp16(&mut output, "qv-hash-frame-v1")?;
    append_lp16(&mut output, "local-spool-record-aad/v1")?;
    output.extend_from_slice(&6_u16.to_be_bytes());
    append_field(&mut output, 1, 0x02, spool_purpose.as_str().as_bytes())?;
    append_field(&mut output, 2, 0x01, source_binding_sha3_512)?;
    append_field(&mut output, 3, 0x03, &u64::from(record_index).to_be_bytes())?;
    append_field(&mut output, 4, 0x03, &u64::from(record_count).to_be_bytes())?;
    append_field(
        &mut output,
        5,
        0x03,
        &u64::try_from(current_record_plaintext_length)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?
            .to_be_bytes(),
    )?;
    append_field(&mut output, 6, 0x03, &total_plaintext_length.to_be_bytes())?;
    Ok(output)
}

fn check_cancelled(cancel: &mut impl FnMut() -> bool) -> CarrierResult<()> {
    if cancel() {
        return fail(CarrierErrorCode::Cancelled);
    }
    Ok(())
}

fn nonce(prefix: &[u8; 8], record_index: u32) -> [u8; 12] {
    let mut output = [0_u8; 12];
    output[..8].copy_from_slice(prefix);
    output[8..].copy_from_slice(&record_index.to_be_bytes());
    output
}

fn record_header(record_index: u32, plaintext_length: usize) -> CarrierResult<[u8; 8]> {
    let plaintext_length = u32::try_from(plaintext_length)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let mut output = [0_u8; 8];
    output[..4].copy_from_slice(&record_index.to_be_bytes());
    output[4..].copy_from_slice(&plaintext_length.to_be_bytes());
    Ok(output)
}

fn finalize_sha3_512(hasher: Sha3_512) -> [u8; 64] {
    hasher.finalize().into()
}

pub struct EncryptedTransactionalSpool<S: TransactionalStore> {
    counters: SpoolCounters,
    destroyed: bool,
    frozen_ciphertext_sha3_512: Zeroizing<[u8; 64]>,
    geometry: Geometry,
    in_use: bool,
    key: Zeroizing<[u8; 32]>,
    nonce_prefix: Zeroizing<[u8; 8]>,
    source_binding_sha3_512: Zeroizing<[u8; 64]>,
    spool_purpose: SpoolPurpose,
    store: S,
}

pub(crate) struct EncryptedSpoolStager<S: TransactionalStore> {
    ciphertext_hasher: Sha3_512,
    next_record_index: u32,
    pending_plaintext: Zeroizing<Vec<u8>>,
    received_plaintext_bytes: u64,
    spool: EncryptedTransactionalSpool<S>,
}

pub(crate) struct AuthenticatedSpoolReader<'a, S: TransactionalStore> {
    cached_plaintext: Zeroizing<Vec<u8>>,
    cached_record_index: Option<u32>,
    ciphertext_hasher: Sha3_512,
    next_ciphertext_offset: u64,
    next_record_index: u32,
    next_plaintext_offset: u64,
    spool: &'a mut EncryptedTransactionalSpool<S>,
}

fn initialize_spool<S: TransactionalStore>(
    request: SpoolCreateRequest<'_>,
    create_store: impl FnOnce() -> SpoolOperationResult<S>,
    random_bytes: impl FnOnce(&mut [u8]) -> SpoolOperationResult<()>,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<EncryptedTransactionalSpool<S>> {
    let geometry = checked_geometry(
        request.spool_purpose,
        request.total_plaintext_length,
        request.maximum_total_plaintext_bytes,
    )?;
    let source_binding: [u8; 64] = request
        .source_binding_sha3_512
        .try_into()
        .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    check_cancelled(cancel)?;
    let mut random_material = Zeroizing::new([0_u8; 40]);
    random_bytes(random_material.as_mut())
        .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
    check_cancelled(cancel)?;
    let store = create_store().map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&random_material[..32]);
    let mut nonce_prefix = Zeroizing::new([0_u8; 8]);
    nonce_prefix.copy_from_slice(&random_material[32..]);
    let mut spool = EncryptedTransactionalSpool {
        counters: SpoolCounters::default(),
        destroyed: false,
        frozen_ciphertext_sha3_512: Zeroizing::new([0_u8; 64]),
        geometry,
        in_use: false,
        key,
        nonce_prefix,
        source_binding_sha3_512: Zeroizing::new(source_binding),
        spool_purpose: request.spool_purpose,
        store,
    };
    if let Err(error) = check_cancelled(cancel) {
        if spool.cleanup().is_err() {
            return fail(CarrierErrorCode::StagingFailed);
        }
        return Err(error);
    }
    Ok(spool)
}

pub(crate) fn begin_encrypted_transactional_spool<S: TransactionalStore>(
    request: SpoolCreateRequest<'_>,
    create_store: impl FnOnce() -> SpoolOperationResult<S>,
    random_bytes: impl FnOnce(&mut [u8]) -> SpoolOperationResult<()>,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<EncryptedSpoolStager<S>> {
    Ok(EncryptedSpoolStager {
        ciphertext_hasher: Sha3_512::new(),
        next_record_index: 0,
        pending_plaintext: Zeroizing::new(Vec::with_capacity(RECORD_MAXIMUM_BYTES)),
        received_plaintext_bytes: 0,
        spool: initialize_spool(request, create_store, random_bytes, cancel)?,
    })
}

impl<S: TransactionalStore> EncryptedSpoolStager<S> {
    pub(crate) fn rollback(&mut self) -> CarrierResult<()> {
        self.pending_plaintext.zeroize();
        self.pending_plaintext.clear();
        self.spool.rollback()
    }

    pub(crate) fn push(
        &mut self,
        mut bytes: &[u8],
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        if bytes.is_empty() {
            return fail(CarrierErrorCode::StagingFailed);
        }
        let next_received = self
            .received_plaintext_bytes
            .checked_add(
                u64::try_from(bytes.len())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            )
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if next_received > self.spool.geometry.total_plaintext_length {
            return fail(CarrierErrorCode::StagingFailed);
        }
        while !bytes.is_empty() {
            check_cancelled(cancel)?;
            let expected = record_length(self.spool.geometry, self.next_record_index)?;
            let available = expected
                .checked_sub(self.pending_plaintext.len())
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
            let count = available.min(bytes.len());
            self.pending_plaintext.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
            if self.pending_plaintext.len() == expected {
                self.spool.counters.maximum_plaintext_record_bytes = self
                    .spool
                    .counters
                    .maximum_plaintext_record_bytes
                    .max(expected);
                self.spool.encrypt_record(
                    &mut self.pending_plaintext,
                    self.next_record_index,
                    &mut self.ciphertext_hasher,
                    cancel,
                )?;
                self.pending_plaintext.zeroize();
                self.pending_plaintext = Zeroizing::new(Vec::with_capacity(RECORD_MAXIMUM_BYTES));
                self.next_record_index = self
                    .next_record_index
                    .checked_add(1)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            }
        }
        self.received_plaintext_bytes = next_received;
        Ok(())
    }

    pub(crate) fn finish(
        mut self,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<EncryptedTransactionalSpool<S>> {
        let result = (|| {
            check_cancelled(cancel)?;
            if self.received_plaintext_bytes != self.spool.geometry.total_plaintext_length
                || self.next_record_index != self.spool.geometry.record_count
                || !self.pending_plaintext.is_empty()
            {
                return fail(CarrierErrorCode::StagingFailed);
            }
            if !self
                .spool
                .store
                .finish(self.spool.geometry.ciphertext_bytes)
                .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
            {
                return fail(CarrierErrorCode::StagingFailed);
            }
            check_cancelled(cancel)
        })();
        if let Err(error) = result {
            if self.rollback().is_err() {
                return fail(CarrierErrorCode::StagingFailed);
            }
            return Err(error);
        }
        self.spool.frozen_ciphertext_sha3_512 =
            Zeroizing::new(finalize_sha3_512(self.ciphertext_hasher));
        Ok(self.spool)
    }
}

impl<S: TransactionalStore> EncryptedTransactionalSpool<S> {
    pub fn info(&self) -> SpoolInfo {
        SpoolInfo {
            ciphertext_only: true,
            conforming_bytes_enabled: false,
            operationally_enabled: false,
            production_eligible: false,
            record_count: self.geometry.record_count,
            release_eligible: false,
            spool_purpose: self.spool_purpose,
            status: TRANSACTIONAL_SPOOL_STATUS,
            total_plaintext_length: self.geometry.total_plaintext_length,
            transaction_local: true,
        }
    }

    pub fn counters(&self) -> SpoolCounters {
        self.counters
    }

    pub(crate) fn authenticated_reader(
        &mut self,
        expected_source_binding_sha3_512: &[u8],
        expected_spool_purpose: SpoolPurpose,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<AuthenticatedSpoolReader<'_, S>> {
        if self.destroyed {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        if self.in_use {
            return fail(CarrierErrorCode::StagingFailed);
        }
        self.in_use = true;
        let result = (|| {
            self.verify_context(expected_source_binding_sha3_512, expected_spool_purpose)?;
            check_cancelled(cancel)
        })();
        if let Err(error) = result {
            self.in_use = false;
            return Err(error);
        }
        Ok(AuthenticatedSpoolReader {
            cached_plaintext: Zeroizing::new(Vec::new()),
            cached_record_index: None,
            ciphertext_hasher: Sha3_512::new(),
            next_ciphertext_offset: 0,
            next_record_index: 0,
            next_plaintext_offset: 0,
            spool: self,
        })
    }

    fn append(&mut self, bytes: &[u8], hasher: &mut Sha3_512) -> CarrierResult<()> {
        if !self
            .store
            .append(bytes)
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        hasher.update(bytes);
        Ok(())
    }

    fn encrypt_record(
        &mut self,
        record: &mut Zeroizing<Vec<u8>>,
        record_index: u32,
        hasher: &mut Sha3_512,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        check_cancelled(cancel)?;
        let mut nonce_bytes = nonce(&self.nonce_prefix, record_index);
        let aad = encode_local_spool_record_aad(
            self.spool_purpose,
            self.source_binding_sha3_512.as_slice(),
            record_index,
            self.geometry.record_count,
            record.len(),
            self.geometry.total_plaintext_length,
        )?;
        let cipher = Aes256Gcm::new_from_slice(self.key.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        let gcm_nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        self.counters.encrypt_calls += 1;
        let mut tag = cipher
            .encrypt_inout_detached(&gcm_nonce, &aad, record.as_mut_slice().into())
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        check_cancelled(cancel)?;
        let mut header = record_header(record_index, record.len())?;
        let result = (|| {
            self.append(&header, hasher)?;
            self.append(record.as_slice(), hasher)?;
            self.append(tag.as_slice(), hasher)
        })();
        header.zeroize();
        tag.zeroize();
        nonce_bytes.zeroize();
        result
    }

    fn stage_source(
        &mut self,
        source: &mut impl Read,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        let mut hasher = Sha3_512::new();
        for record_index in 0..self.geometry.record_count {
            let expected_length = record_length(self.geometry, record_index)?;
            let mut record = Zeroizing::new(vec![0_u8; expected_length]);
            self.counters.maximum_plaintext_record_bytes = self
                .counters
                .maximum_plaintext_record_bytes
                .max(expected_length);
            let mut offset = 0;
            while offset < expected_length {
                check_cancelled(cancel)?;
                let count = source
                    .read(&mut record[offset..])
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                check_cancelled(cancel)?;
                if count == 0 || count > expected_length - offset {
                    return fail(CarrierErrorCode::StagingFailed);
                }
                offset = offset
                    .checked_add(count)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            }
            self.encrypt_record(&mut record, record_index, &mut hasher, cancel)?;
        }
        let mut trailing = Zeroizing::new([0_u8; 1]);
        check_cancelled(cancel)?;
        let trailing_length = source
            .read(trailing.as_mut())
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        check_cancelled(cancel)?;
        if trailing_length != 0 {
            return fail(CarrierErrorCode::StagingFailed);
        }
        check_cancelled(cancel)?;
        if !self
            .store
            .finish(self.geometry.ciphertext_bytes)
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        check_cancelled(cancel)?;
        self.frozen_ciphertext_sha3_512 = Zeroizing::new(finalize_sha3_512(hasher));
        Ok(())
    }

    fn read_exact_at(
        &mut self,
        offset: u64,
        length: usize,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<Vec<u8>> {
        if length > RECORD_MAXIMUM_BYTES {
            return fail(CarrierErrorCode::StagingFailed);
        }
        let mut output = vec![0_u8; length];
        let result = (|| {
            let mut copied = 0;
            while copied < length {
                check_cancelled(cancel)?;
                let current_offset = offset
                    .checked_add(
                        u64::try_from(copied)
                            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
                    )
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                let count = self
                    .store
                    .read_at(current_offset, &mut output[copied..])
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                check_cancelled(cancel)?;
                if count == 0 || count > length - copied {
                    return fail(CarrierErrorCode::StagingFailed);
                }
                copied += count;
            }
            Ok(())
        })();
        if let Err(error) = result {
            output.zeroize();
            return Err(error);
        }
        Ok(output)
    }

    fn require_eof(&mut self, offset: u64, cancel: &mut impl FnMut() -> bool) -> CarrierResult<()> {
        let mut byte = [0_u8; 1];
        check_cancelled(cancel)?;
        let count = self
            .store
            .read_at(offset, &mut byte)
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        check_cancelled(cancel)?;
        byte.zeroize();
        if count != 0 {
            return fail(CarrierErrorCode::StagingFailed);
        }
        Ok(())
    }

    fn scan(
        &mut self,
        decrypt: bool,
        consume: &mut dyn FnMut(&[u8], PublicationRecordContext) -> CarrierResult<()>,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        let mut hasher = Sha3_512::new();
        let mut offset = 0_u64;
        for record_index in 0..self.geometry.record_count {
            let expected_length = record_length(self.geometry, record_index)?;
            let mut header = self.read_exact_at(offset, 8, cancel)?;
            offset = offset
                .checked_add(8)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            hasher.update(&header);
            let stored_index = u32::from_be_bytes(
                header[..4]
                    .try_into()
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?,
            );
            let stored_length = u32::from_be_bytes(
                header[4..]
                    .try_into()
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?,
            );
            if stored_index != record_index
                || usize::try_from(stored_length).ok() != Some(expected_length)
            {
                header.zeroize();
                return fail(CarrierErrorCode::StagingFailed);
            }
            let ciphertext = self.read_exact_at(offset, expected_length, cancel)?;
            offset = offset
                .checked_add(
                    u64::try_from(expected_length)
                        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
                )
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            hasher.update(&ciphertext);
            let mut tag = self.read_exact_at(offset, 16, cancel)?;
            offset = offset
                .checked_add(16)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            hasher.update(&tag);
            if decrypt {
                let mut plaintext = Zeroizing::new(ciphertext);
                let aad = encode_local_spool_record_aad(
                    self.spool_purpose,
                    self.source_binding_sha3_512.as_slice(),
                    record_index,
                    self.geometry.record_count,
                    expected_length,
                    self.geometry.total_plaintext_length,
                )?;
                let mut nonce_bytes = nonce(&self.nonce_prefix, record_index);
                let gcm_nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                let gcm_tag = AeadTag::<Aes256Gcm>::try_from(tag.as_slice())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                let cipher = Aes256Gcm::new_from_slice(self.key.as_slice())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                self.counters.decrypt_calls += 1;
                cipher
                    .decrypt_inout_detached(
                        &gcm_nonce,
                        &aad,
                        plaintext.as_mut_slice().into(),
                        &gcm_tag,
                    )
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                check_cancelled(cancel)?;
                consume(
                    plaintext.as_slice(),
                    PublicationRecordContext {
                        current_record_plaintext_length: expected_length,
                        record_count: self.geometry.record_count,
                        record_index,
                        total_plaintext_length: self.geometry.total_plaintext_length,
                    },
                )?;
                nonce_bytes.zeroize();
            }
            header.zeroize();
            tag.zeroize();
        }
        if offset != self.geometry.ciphertext_bytes {
            return fail(CarrierErrorCode::StagingFailed);
        }
        self.require_eof(offset, cancel)?;
        let mut identity = finalize_sha3_512(hasher);
        let matches = timing_safe_equal(
            identity.as_slice(),
            self.frozen_ciphertext_sha3_512.as_slice(),
        );
        identity.zeroize();
        if !matches {
            return fail(CarrierErrorCode::StagingFailed);
        }
        Ok(())
    }

    fn verify_context(
        &self,
        expected_source_binding_sha3_512: &[u8],
        expected_spool_purpose: SpoolPurpose,
    ) -> CarrierResult<()> {
        if expected_source_binding_sha3_512.len() != 64
            || expected_spool_purpose != self.spool_purpose
            || !timing_safe_equal(
                expected_source_binding_sha3_512,
                self.source_binding_sha3_512.as_slice(),
            )
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        Ok(())
    }

    fn cleanup(&mut self) -> CarrierResult<()> {
        if self.destroyed {
            return Ok(());
        }
        let removed = self.store.remove().unwrap_or(false);
        let cleaned = removed || self.store.quarantine().unwrap_or(false);
        self.destroyed = true;
        self.frozen_ciphertext_sha3_512.zeroize();
        self.key.zeroize();
        self.nonce_prefix.zeroize();
        self.source_binding_sha3_512.zeroize();
        if cleaned {
            Ok(())
        } else {
            fail(CarrierErrorCode::StagingFailed)
        }
    }

    pub fn rollback(&mut self) -> CarrierResult<()> {
        if self.in_use {
            return fail(CarrierErrorCode::StagingFailed);
        }
        self.cleanup()
    }

    pub fn publish_reconstructed_qvpl<P: StagedPublication>(
        &mut self,
        expected_source_binding_sha3_512: &[u8],
        publication: &mut P,
        authorize_publication: impl FnOnce(SpoolInfo) -> bool,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<PublicationInfo> {
        if self.destroyed {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        if self.in_use {
            return fail(CarrierErrorCode::StagingFailed);
        }
        self.in_use = true;
        let mut transaction: Option<P::Transaction> = None;
        let mut committed = false;
        let result = (|| {
            if self.spool_purpose != SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication {
                return fail(CarrierErrorCode::FormatInvalid);
            }
            self.verify_context(
                expected_source_binding_sha3_512,
                SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            )?;
            let mut no_consume = |_: &[u8], _: PublicationRecordContext| Ok(());
            self.scan(false, &mut no_consume, cancel)?;
            check_cancelled(cancel)?;
            if !authorize_publication(self.info()) {
                return fail(CarrierErrorCode::PolicyIneligible);
            }
            check_cancelled(cancel)?;
            transaction = Some(
                publication
                    .begin(self.geometry.total_plaintext_length)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?,
            );
            let transaction_ref = transaction
                .as_mut()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
            let mut write = |bytes: &[u8], context: PublicationRecordContext| {
                if !publication
                    .write(transaction_ref, bytes, context)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
                {
                    return fail(CarrierErrorCode::StagingFailed);
                }
                Ok(())
            };
            self.scan(true, &mut write, cancel)?;
            if !publication
                .finish(transaction_ref, self.geometry.total_plaintext_length)
                .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
            {
                return fail(CarrierErrorCode::StagingFailed);
            }
            check_cancelled(cancel)?;
            self.cleanup()?;
            check_cancelled(cancel)?;
            if !publication
                .commit(transaction_ref)
                .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
            {
                return fail(CarrierErrorCode::StagingFailed);
            }
            committed = true;
            Ok(PublicationInfo {
                cleanup_completed_before_commit: true,
                committed: true,
                conforming_bytes_enabled: false,
                operationally_enabled: false,
                production_eligible: false,
                release_eligible: false,
                status: TRANSACTIONAL_SPOOL_STATUS,
                total_plaintext_length: self.geometry.total_plaintext_length,
            })
        })();

        if result.is_err() {
            let mut cleanup_failed = false;
            let mut rollback_failed = false;
            if let Some(transaction) = transaction.as_mut() {
                if !committed {
                    rollback_failed = !publication.rollback(transaction).unwrap_or(false);
                }
            }
            if !self.destroyed {
                cleanup_failed = self.cleanup().is_err();
            }
            if cleanup_failed || rollback_failed {
                self.in_use = false;
                return fail(CarrierErrorCode::StagingFailed);
            }
        }
        self.in_use = false;
        result
    }

    pub fn publish_validated_qvrp<P: QvrpStagedPublication>(
        &mut self,
        expected_source_binding_sha3_512: &[u8],
        expected_manifest_bytes: &[u8],
        expected_manifest_digest: &[u8; 64],
        publication: &mut P,
        authorize_publication: impl FnOnce(QvrpPublicationAuthorization) -> bool,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<PublicationInfo> {
        if self.destroyed {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        if self.in_use {
            return fail(CarrierErrorCode::StagingFailed);
        }
        self.in_use = true;
        let result = (|| {
            self.verify_context(
                expected_source_binding_sha3_512,
                SpoolPurpose::ValidatedQvrpBeforeStage12Release,
            )?;
            publish_qvrp_source(
                self,
                expected_manifest_bytes,
                expected_manifest_digest,
                publication,
                authorize_publication,
                cancel,
            )
        })();
        let cleanup = if result.is_err() {
            self.cleanup()
        } else {
            Ok(())
        };
        self.in_use = false;
        cleanup?;
        result
    }
}

// The bounded-memory and encrypted-spool paths share the same reparse, digest,
// rollback and sole visibility-commit implementation.
trait QvrpPublicationSource {
    fn info(&self) -> SpoolInfo;
    fn scan(
        &mut self,
        release: bool,
        consume: &mut impl FnMut(&[u8], PublicationRecordContext) -> CarrierResult<()>,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()>;
    fn cleanup(&mut self) -> CarrierResult<()>;
}

impl<S: TransactionalStore> QvrpPublicationSource for EncryptedTransactionalSpool<S> {
    fn info(&self) -> SpoolInfo {
        self.info()
    }
    fn scan(
        &mut self,
        release: bool,
        consume: &mut impl FnMut(&[u8], PublicationRecordContext) -> CarrierResult<()>,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        self.scan(release, consume, cancel)
    }
    fn cleanup(&mut self) -> CarrierResult<()> {
        self.cleanup()
    }
}

/// Transaction-owned authenticated records; never exported or persisted.
/// Moving records here avoids an additional representation-sized allocation.
pub(crate) struct BoundedQvrpMemory {
    records: Vec<Zeroizing<Vec<u8>>>,
    total: u64,
}

impl BoundedQvrpMemory {
    pub(crate) fn new(records: Vec<Zeroizing<Vec<u8>>>, total: u64) -> CarrierResult<Self> {
        super::qvrp::enforce_advertised_recovery_total(total)?;
        let count = total.div_ceil(RECORD_MAXIMUM_BYTES as u64);
        if records.len() as u64 != count
            || records.iter().enumerate().any(|(i, record)| {
                record.len() as u64
                    != (total - i as u64 * RECORD_MAXIMUM_BYTES as u64)
                        .min(RECORD_MAXIMUM_BYTES as u64)
            })
        {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        Ok(Self { records, total })
    }

    pub(crate) fn publish<P: QvrpStagedPublication>(
        mut self,
        manifest: &[u8],
        digest: &[u8; 64],
        publication: &mut P,
        authorize: impl FnOnce(QvrpPublicationAuthorization) -> bool,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<PublicationInfo> {
        publish_qvrp_source(&mut self, manifest, digest, publication, authorize, cancel)
    }
}

impl QvrpPublicationSource for BoundedQvrpMemory {
    fn info(&self) -> SpoolInfo {
        SpoolInfo {
            ciphertext_only: false,
            conforming_bytes_enabled: false,
            operationally_enabled: false,
            production_eligible: false,
            record_count: self.total.div_ceil(RECORD_MAXIMUM_BYTES as u64) as u32,
            release_eligible: false,
            spool_purpose: SpoolPurpose::ValidatedQvrpBeforeStage12Release,
            status: TRANSACTIONAL_SPOOL_STATUS,
            total_plaintext_length: self.total,
            transaction_local: true,
        }
    }
    fn scan(
        &mut self,
        _release: bool,
        consume: &mut impl FnMut(&[u8], PublicationRecordContext) -> CarrierResult<()>,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        for (i, record) in self.records.iter().enumerate() {
            check_cancelled(cancel)?;
            consume(
                record,
                PublicationRecordContext {
                    current_record_plaintext_length: record.len(),
                    record_count: self.records.len() as u32,
                    record_index: i as u32,
                    total_plaintext_length: self.total,
                },
            )?;
            check_cancelled(cancel)?;
        }
        Ok(())
    }
    fn cleanup(&mut self) -> CarrierResult<()> {
        self.records.clear(); // Zeroizing wipes every owned record before commit.
        Ok(())
    }
}

fn publish_qvrp_source<P: QvrpStagedPublication>(
    source: &mut impl QvrpPublicationSource,
    expected_manifest_bytes: &[u8],
    expected_manifest_digest: &[u8; 64],
    publication: &mut P,
    authorize_publication: impl FnOnce(QvrpPublicationAuthorization) -> bool,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<PublicationInfo> {
    let mut transaction: Option<P::Transaction> = None;
    let mut entry_transaction: Option<P::EntryTransaction> = None;
    let mut committed = false;
    let result = (|| {
        let mut no_consume = |_: &[u8], _: PublicationRecordContext| Ok(());
        source.scan(false, &mut no_consume, cancel)?;
        let expected = prepare_expected_qvrp(
            expected_manifest_bytes,
            expected_manifest_digest,
            source.info().total_plaintext_length,
        )?;
        let authorization = expected.authorization(source.info())?;
        check_cancelled(cancel)?;
        if !authorize_publication(authorization) {
            return fail(CarrierErrorCode::PolicyIneligible);
        }
        check_cancelled(cancel)?;
        transaction = Some(
            publication
                .begin(authorization)
                .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?,
        );
        check_cancelled(cancel)?;

        let transaction_ref = transaction
            .as_mut()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        let mut control_offset = 0_usize;
        let mut entry_digest: Option<RepresentationEntryDigest> = None;
        let mut entry_index = 0_usize;
        let mut entry_offset = 0_u64;
        let mut entry_prefix = Zeroizing::new([0_u8; 8]);
        let mut entry_prefix_offset = 0_usize;
        let mut received = 0_u64;
        {
            let cancel_cell = RefCell::new(&mut *cancel);
            let mut route = |bytes: &[u8], _: PublicationRecordContext| -> CarrierResult<()> {
                let mut cursor = 0_usize;
                while cursor < bytes.len() {
                    if control_offset < expected.control_bytes.len() {
                        let count = (bytes.len() - cursor)
                            .min(expected.control_bytes.len() - control_offset);
                        if bytes[cursor..cursor + count]
                            != expected.control_bytes[control_offset..control_offset + count]
                        {
                            return fail(CarrierErrorCode::StagingFailed);
                        }
                        cursor += count;
                        control_offset += count;
                        received = received
                            .checked_add(count as u64)
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                        continue;
                    }
                    let entry = expected
                        .entries
                        .get(entry_index)
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                    if entry_prefix_offset < entry_prefix.len() {
                        let count =
                            (bytes.len() - cursor).min(entry_prefix.len() - entry_prefix_offset);
                        entry_prefix[entry_prefix_offset..entry_prefix_offset + count]
                            .copy_from_slice(&bytes[cursor..cursor + count]);
                        cursor += count;
                        entry_prefix_offset += count;
                        received = received
                            .checked_add(count as u64)
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                        if entry_prefix_offset != entry_prefix.len() {
                            continue;
                        }
                        if u64::from_be_bytes(*entry_prefix) != entry.expected_byte_length {
                            return fail(CarrierErrorCode::StagingFailed);
                        }
                        entry_prefix.zeroize();
                        entry_digest = Some(
                            begin_representation_entry_digest(entry.expected_byte_length)
                                .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?,
                        );
                        let index = u32::try_from(entry_index)
                            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                        let context = entry.publication_context(index);
                        entry_transaction = Some(
                            publication
                                .begin_entry(transaction_ref, context)
                                .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?,
                        );
                        if entry.expected_byte_length == 0 {
                            let actual = entry_digest
                                .take()
                                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
                                .finalize()
                                .map_err(|_| CarrierError::new(CarrierErrorCode::FixityFailed))?;
                            if !timing_safe_equal(&actual, entry.digest.as_slice()) {
                                return fail(CarrierErrorCode::FixityFailed);
                            }
                            if !publication
                                .finish_entry(
                                    transaction_ref,
                                    entry_transaction.as_mut().ok_or_else(|| {
                                        CarrierError::new(CarrierErrorCode::StagingFailed)
                                    })?,
                                    context,
                                )
                                .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
                            {
                                return fail(CarrierErrorCode::StagingFailed);
                            }
                            entry_transaction = None;
                            entry_index += 1;
                            entry_prefix_offset = 0;
                        }
                        continue;
                    }
                    let remaining = entry
                        .expected_byte_length
                        .checked_sub(entry_offset)
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                    let count = usize::try_from(remaining.min((bytes.len() - cursor) as u64))
                        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                    if count == 0 {
                        return fail(CarrierErrorCode::StagingFailed);
                    }
                    let chunk = &bytes[cursor..cursor + count];
                    entry_digest
                        .as_mut()
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
                        .update(chunk)
                        .map_err(|_| CarrierError::new(CarrierErrorCode::FixityFailed))?;
                    let index = u32::try_from(entry_index)
                        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                    let context = entry.publication_context(index);
                    if !publication
                        .write_entry(
                            transaction_ref,
                            entry_transaction.as_mut().ok_or_else(|| {
                                CarrierError::new(CarrierErrorCode::StagingFailed)
                            })?,
                            chunk,
                            entry_offset,
                            context,
                        )
                        .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
                    {
                        return fail(CarrierErrorCode::StagingFailed);
                    }
                    check_cancelled(&mut || {
                        let mut callback = cancel_cell.borrow_mut();
                        (**callback)()
                    })?;
                    entry_offset = entry_offset
                        .checked_add(count as u64)
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                    received = received
                        .checked_add(count as u64)
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                    cursor += count;
                    if entry_offset == entry.expected_byte_length {
                        let actual = entry_digest
                            .take()
                            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
                            .finalize()
                            .map_err(|_| CarrierError::new(CarrierErrorCode::FixityFailed))?;
                        if !timing_safe_equal(&actual, entry.digest.as_slice()) {
                            return fail(CarrierErrorCode::FixityFailed);
                        }
                        if !publication
                            .finish_entry(
                                transaction_ref,
                                entry_transaction.as_mut().ok_or_else(|| {
                                    CarrierError::new(CarrierErrorCode::StagingFailed)
                                })?,
                                context,
                            )
                            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
                        {
                            return fail(CarrierErrorCode::StagingFailed);
                        }
                        entry_transaction = None;
                        entry_index += 1;
                        entry_offset = 0;
                        entry_prefix_offset = 0;
                    }
                }
                Ok(())
            };
            let mut scan_cancel = || {
                let mut callback = cancel_cell.borrow_mut();
                (**callback)()
            };
            source.scan(true, &mut route, &mut scan_cancel)?;
        }
        if control_offset != expected.control_bytes.len()
            || entry_index != expected.entries.len()
            || entry_offset != 0
            || entry_prefix_offset != 0
            || entry_transaction.is_some()
            || entry_digest.is_some()
            || received != source.info().total_plaintext_length
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        if !publication
            .finish(transaction_ref, authorization)
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        check_cancelled(cancel)?;
        source.cleanup()?;
        check_cancelled(cancel)?;
        if !publication
            .commit(transaction_ref)
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        committed = true;
        Ok(PublicationInfo {
            cleanup_completed_before_commit: true,
            committed: true,
            conforming_bytes_enabled: false,
            operationally_enabled: false,
            production_eligible: false,
            release_eligible: false,
            status: TRANSACTIONAL_SPOOL_STATUS,
            total_plaintext_length: source.info().total_plaintext_length,
        })
    })();

    if result.is_err() {
        let mut entry_rollback_failed = false;
        let mut rollback_failed = false;
        if let Some(transaction) = transaction.as_mut() {
            if !committed {
                if let Some(entry) = entry_transaction.as_mut() {
                    entry_rollback_failed = !publication
                        .rollback_entry(transaction, entry)
                        .unwrap_or(false);
                }
                rollback_failed = !publication.rollback(transaction).unwrap_or(false);
            }
        }
        let cleanup_failed = source.cleanup().is_err();
        if cleanup_failed || entry_rollback_failed || rollback_failed {
            return fail(CarrierErrorCode::StagingFailed);
        }
    }
    result
}

impl<S: TransactionalStore> AuthenticatedSpoolReader<'_, S> {
    fn load_record(
        &mut self,
        record_index: u32,
        advance_record: bool,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        if self.cached_record_index == Some(record_index) {
            return Ok(());
        }
        let expected_length = record_length(self.spool.geometry, record_index)?;
        if record_index != self.next_record_index {
            return fail(CarrierErrorCode::StagingFailed);
        }
        let mut offset = self.next_ciphertext_offset;
        let header = Zeroizing::new(self.spool.read_exact_at(offset, 8, cancel)?);
        offset = offset
            .checked_add(8)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let stored_index = u32::from_be_bytes(
            header[..4]
                .try_into()
                .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?,
        );
        let stored_length = u32::from_be_bytes(
            header[4..]
                .try_into()
                .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?,
        );
        if stored_index != record_index
            || usize::try_from(stored_length).ok() != Some(expected_length)
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        if advance_record {
            self.ciphertext_hasher.update(header.as_slice());
        }
        let mut plaintext =
            Zeroizing::new(self.spool.read_exact_at(offset, expected_length, cancel)?);
        if advance_record {
            self.ciphertext_hasher.update(plaintext.as_slice());
        }
        offset = offset
            .checked_add(
                u64::try_from(expected_length)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            )
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let tag = Zeroizing::new(self.spool.read_exact_at(offset, 16, cancel)?);
        if advance_record {
            self.ciphertext_hasher.update(tag.as_slice());
        }
        offset = offset
            .checked_add(16)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let aad = encode_local_spool_record_aad(
            self.spool.spool_purpose,
            self.spool.source_binding_sha3_512.as_slice(),
            record_index,
            self.spool.geometry.record_count,
            expected_length,
            self.spool.geometry.total_plaintext_length,
        )?;
        let nonce_bytes = Zeroizing::new(nonce(&self.spool.nonce_prefix, record_index));
        let gcm_nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        let gcm_tag = AeadTag::<Aes256Gcm>::try_from(tag.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        let cipher = Aes256Gcm::new_from_slice(self.spool.key.as_slice())
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        self.spool.counters.decrypt_calls = self
            .spool
            .counters
            .decrypt_calls
            .checked_add(1)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        cipher
            .decrypt_inout_detached(&gcm_nonce, &aad, plaintext.as_mut_slice().into(), &gcm_tag)
            .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        check_cancelled(cancel)?;
        self.spool.counters.maximum_plaintext_record_bytes = self
            .spool
            .counters
            .maximum_plaintext_record_bytes
            .max(expected_length);
        self.cached_plaintext.zeroize();
        self.cached_plaintext = plaintext;
        self.cached_record_index = Some(record_index);
        if advance_record {
            self.next_ciphertext_offset = offset;
            self.next_record_index = self
                .next_record_index
                .checked_add(1)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        }
        Ok(())
    }

    /// Release a sequential window after authenticating its entire encrypted record.
    /// Only the final window advances the frozen ciphertext digest to the next record.
    pub(crate) fn read_record_window(
        &mut self,
        record_index: u32,
        start: usize,
        length: usize,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<Zeroizing<Vec<u8>>> {
        let record_length = record_length(self.spool.geometry, record_index)?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if length == 0
            || end > record_length
            || self.cached_record_index.is_some()
            || self.next_record_index != record_index
            || self.next_plaintext_offset
                != u64::from(record_index) * RECORD_MAXIMUM_BYTES as u64 + start as u64
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        if start == 0 && end == record_length {
            return self.read_next_record(cancel);
        }
        self.load_record(record_index, end == record_length, cancel)?;
        let record = std::mem::take(&mut self.cached_plaintext);
        self.cached_record_index = None;
        let range = Zeroizing::new(record[start..end].to_vec());
        self.next_plaintext_offset += length as u64;
        Ok(range)
    }

    pub(crate) fn read_next_record(
        &mut self,
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<Zeroizing<Vec<u8>>> {
        if self.cached_record_index.is_some()
            || !self
                .next_plaintext_offset
                .is_multiple_of(RECORD_MAXIMUM_BYTES as u64)
            || self.next_plaintext_offset >= self.spool.geometry.total_plaintext_length
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        let record_index = u32::try_from(self.next_plaintext_offset / RECORD_MAXIMUM_BYTES as u64)
            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        self.load_record(record_index, true, cancel)?;
        let plaintext = std::mem::replace(&mut self.cached_plaintext, Zeroizing::new(Vec::new()));
        self.cached_record_index = None;
        self.next_plaintext_offset = self
            .next_plaintext_offset
            .checked_add(
                u64::try_from(plaintext.len())
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
            )
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        Ok(plaintext)
    }

    pub(crate) fn read_exact(
        &mut self,
        output: &mut [u8],
        cancel: &mut impl FnMut() -> bool,
    ) -> CarrierResult<()> {
        let result = (|| {
            let requested = u64::try_from(output.len())
                .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            let end = self
                .next_plaintext_offset
                .checked_add(requested)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
            if end > self.spool.geometry.total_plaintext_length {
                return fail(CarrierErrorCode::StagingFailed);
            }
            let mut copied = 0_usize;
            while copied < output.len() {
                check_cancelled(cancel)?;
                let record_index_u64 = self.next_plaintext_offset / RECORD_MAXIMUM_BYTES as u64;
                let record_index = u32::try_from(record_index_u64)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                self.load_record(record_index, true, cancel)?;
                let record_offset =
                    usize::try_from(self.next_plaintext_offset % RECORD_MAXIMUM_BYTES as u64)
                        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                let count = (output.len() - copied).min(
                    self.cached_plaintext
                        .len()
                        .checked_sub(record_offset)
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
                );
                if count == 0 {
                    return fail(CarrierErrorCode::StagingFailed);
                }
                output[copied..copied + count]
                    .copy_from_slice(&self.cached_plaintext[record_offset..record_offset + count]);
                copied = copied
                    .checked_add(count)
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                self.next_plaintext_offset = self
                    .next_plaintext_offset
                    .checked_add(
                        u64::try_from(count)
                            .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?,
                    )
                    .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
                if record_offset + count == self.cached_plaintext.len() {
                    self.cached_plaintext.zeroize();
                    self.cached_plaintext = Zeroizing::new(Vec::new());
                    self.cached_record_index = None;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            output.zeroize();
        }
        result
    }

    pub(crate) fn finish(mut self, cancel: &mut impl FnMut() -> bool) -> CarrierResult<()> {
        check_cancelled(cancel)?;
        if self.next_plaintext_offset != self.spool.geometry.total_plaintext_length
            || self.next_record_index != self.spool.geometry.record_count
            || self.next_ciphertext_offset != self.spool.geometry.ciphertext_bytes
            || self.cached_record_index.is_some()
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        self.spool
            .require_eof(self.next_ciphertext_offset, cancel)?;
        let mut identity = finalize_sha3_512(self.ciphertext_hasher.clone());
        let identity_matches = timing_safe_equal(
            identity.as_slice(),
            self.spool.frozen_ciphertext_sha3_512.as_slice(),
        );
        identity.zeroize();
        if !identity_matches {
            return fail(CarrierErrorCode::StagingFailed);
        }
        self.cached_plaintext.zeroize();
        self.cached_record_index = None;
        self.spool.in_use = false;
        Ok(())
    }
}

impl<S: TransactionalStore> Drop for AuthenticatedSpoolReader<'_, S> {
    fn drop(&mut self) {
        self.cached_plaintext.zeroize();
        self.cached_record_index = None;
        self.spool.in_use = false;
    }
}

impl<S: TransactionalStore> Drop for EncryptedTransactionalSpool<S> {
    fn drop(&mut self) {
        if !self.destroyed {
            let _ = self.cleanup();
        }
    }
}

pub fn create_encrypted_transactional_spool<R: Read, S: TransactionalStore>(
    request: SpoolCreateRequest<'_>,
    source: &mut R,
    create_store: impl FnOnce() -> SpoolOperationResult<S>,
    random_bytes: impl FnOnce(&mut [u8]) -> SpoolOperationResult<()>,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<EncryptedTransactionalSpool<S>> {
    let mut spool = initialize_spool(request, create_store, random_bytes, cancel)?;
    if let Err(error) = spool.stage_source(source, cancel) {
        if spool.cleanup().is_err() {
            return fail(CarrierErrorCode::StagingFailed);
        }
        return Err(error);
    }
    Ok(spool)
}

#[cfg(test)]
mod reader_tests {
    use std::cell::{Cell, RefCell};
    use std::io::Cursor;
    use std::rc::Rc;

    use super::*;

    #[derive(Default)]
    struct State {
        bytes: Vec<u8>,
        removed: bool,
    }

    struct MemoryStore(Rc<RefCell<State>>);

    impl TransactionalStore for MemoryStore {
        fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool> {
            self.0.borrow_mut().bytes.extend_from_slice(bytes);
            Ok(true)
        }

        fn finish(&mut self, expected_byte_length: u64) -> SpoolOperationResult<bool> {
            Ok(self.0.borrow().bytes.len() as u64 == expected_byte_length)
        }

        fn quarantine(&mut self) -> SpoolOperationResult<bool> {
            self.remove()
        }

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize> {
            let state = self.0.borrow();
            let offset = usize::try_from(offset).map_err(|_| SpoolOperationError)?;
            let remaining = state.bytes.get(offset..).ok_or(SpoolOperationError)?;
            let count = remaining.len().min(output.len());
            output[..count].copy_from_slice(&remaining[..count]);
            Ok(count)
        }

        fn remove(&mut self) -> SpoolOperationResult<bool> {
            let mut state = self.0.borrow_mut();
            state.bytes.zeroize();
            state.bytes.clear();
            state.removed = true;
            Ok(true)
        }
    }

    #[test]
    fn spool_windows_require_sequence_and_authenticate_the_whole_record() {
        let binding = [0x42; 64];
        let purpose = SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication;
        let data: Vec<_> = (0..1024).map(|i| (i % 251) as u8).collect();
        let state = Rc::new(RefCell::new(State::default()));
        let mut spool = create_encrypted_transactional_spool(
            SpoolCreateRequest {
                maximum_total_plaintext_bytes: 1024,
                total_plaintext_length: 1024,
                source_binding_sha3_512: &binding,
                spool_purpose: purpose,
            },
            &mut Cursor::new(&data),
            || Ok(MemoryStore(state.clone())),
            |out| {
                out.fill(0x8c);
                Ok(())
            },
            &mut || false,
        )
        .unwrap();
        let mut reader = spool
            .authenticated_reader(&binding, purpose, &mut || false)
            .unwrap();
        assert!(reader
            .read_record_window(0, 256, 256, &mut || false)
            .is_err());
        for start in (0..1024).step_by(256) {
            assert_eq!(
                &*reader
                    .read_record_window(0, start, 256, &mut || false)
                    .unwrap(),
                &data[start..start + 256]
            );
        }
        reader.finish(&mut || false).unwrap();
        let mut reader = spool
            .authenticated_reader(&binding, purpose, &mut || false)
            .unwrap();
        reader.read_record_window(0, 0, 256, &mut || false).unwrap();
        *state.borrow_mut().bytes.last_mut().unwrap() ^= 1;
        assert!(reader
            .read_record_window(0, 256, 256, &mut || false)
            .is_err());
    }

    #[test]
    fn authenticated_reader_wipes_partial_cross_record_output_on_cancellation() {
        let binding = [0x11_u8; 64];
        let state = Rc::new(RefCell::new(State::default()));
        let mut plaintext = Cursor::new(vec![0x5a_u8; RECORD_MAXIMUM_BYTES + 16]);
        let mut spool = create_encrypted_transactional_spool(
            SpoolCreateRequest {
                maximum_total_plaintext_bytes: (RECORD_MAXIMUM_BYTES + 16) as u64,
                source_binding_sha3_512: &binding,
                spool_purpose: SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
                total_plaintext_length: (RECORD_MAXIMUM_BYTES + 16) as u64,
            },
            &mut plaintext,
            || Ok(MemoryStore(state.clone())),
            |bytes| {
                bytes.fill(0x33);
                Ok(())
            },
            &mut || false,
        )
        .unwrap();
        let mut reader = spool
            .authenticated_reader(
                &binding,
                SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
                &mut || false,
            )
            .unwrap();
        let mut prefix = Zeroizing::new(vec![0_u8; RECORD_MAXIMUM_BYTES - 8]);
        reader
            .read_exact(prefix.as_mut_slice(), &mut || false)
            .unwrap();
        let checks = Cell::new(0_u8);
        let mut output = [0xa5_u8; 16];
        let error = reader
            .read_exact(&mut output, &mut || {
                checks.set(checks.get() + 1);
                checks.get() == 2
            })
            .unwrap_err();
        assert_eq!(error.code(), CarrierErrorCode::Cancelled);
        assert_eq!(output, [0_u8; 16]);
        drop(reader);
        spool.rollback().unwrap();
        assert!(state.borrow().removed);
    }
}
