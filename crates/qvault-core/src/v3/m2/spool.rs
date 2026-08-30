use std::io::Read;

use aes_gcm::aead::{AeadCore, AeadInOut, KeyInit, Tag as AeadTag};
use aes_gcm::{Aes256Gcm, Nonce};
use tiny_keccak::{Hasher, Sha3};
use zeroize::{Zeroize, Zeroizing};

use crate::bytes::timing_safe_equal;

use super::{fail, M2Error, M2ErrorCode, M2Result, STATUS};

pub const RECORD_MAXIMUM_BYTES: usize = 1_048_576;
pub const TRANSACTIONAL_SPOOL_STATUS: &str = STATUS;

type Aes256GcmNonce = Nonce<<Aes256Gcm as AeadCore>::NonceSize>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpoolOperationError;

impl std::fmt::Display for SpoolOperationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("exploratory transactional spool operation failed")
    }
}

impl std::error::Error for SpoolOperationError {}

pub type SpoolOperationResult<T> = std::result::Result<T, SpoolOperationError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpoolPurpose {
    AuthenticatedQvfrFromQvcsPass2,
    ReconstructedQvplBeforePayloadAuthentication,
    ValidatedQvrpBeforeStage12Release,
}

impl SpoolPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthenticatedQvfrFromQvcsPass2 => "authenticated-qvfr-from-qvcs-pass2",
            Self::ReconstructedQvplBeforePayloadAuthentication => {
                "reconstructed-qvpl-before-payload-authentication"
            }
            Self::ValidatedQvrpBeforeStage12Release => "validated-qvrp-before-stage12-release",
        }
    }

    const fn maximum_total_bytes(self) -> u64 {
        match self {
            Self::AuthenticatedQvfrFromQvcsPass2 => 8_590_659_620,
            Self::ValidatedQvrpBeforeStage12Release => 17_179_869_184,
            Self::ReconstructedQvplBeforePayloadAuthentication => 17_181_311_000,
        }
    }

    const fn maximum_record_count(self) -> u32 {
        match self {
            Self::AuthenticatedQvfrFromQvcsPass2 => 8_193,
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

pub trait ExploratoryTransactionalStore {
    /// Appends bytes to a transaction-private object. Implementations must not
    /// make staged bytes visible outside the transaction and must not panic.
    fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool>;
    fn finish(&mut self, expected_byte_length: u64) -> SpoolOperationResult<bool>;
    fn quarantine(&mut self) -> SpoolOperationResult<bool>;
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize>;
    fn remove(&mut self) -> SpoolOperationResult<bool>;
}

pub trait ExploratoryStagedPublication {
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

#[derive(Clone, Copy)]
struct Geometry {
    ciphertext_bytes: u64,
    record_count: u32,
    total_plaintext_length: u64,
}

fn checked_geometry(
    purpose: SpoolPurpose,
    total_plaintext_length: u64,
    maximum_total_plaintext_bytes: u64,
) -> M2Result<Geometry> {
    if total_plaintext_length == 0
        || maximum_total_plaintext_bytes == 0
        || maximum_total_plaintext_bytes > purpose.maximum_total_bytes()
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    if total_plaintext_length > purpose.maximum_total_bytes()
        || total_plaintext_length > maximum_total_plaintext_bytes
    {
        return fail(M2ErrorCode::ResourceLimit);
    }
    let record_count = total_plaintext_length
        .checked_add(RECORD_MAXIMUM_BYTES as u64 - 1)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?
        / RECORD_MAXIMUM_BYTES as u64;
    let record_count =
        u32::try_from(record_count).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if record_count == 0 || record_count > purpose.maximum_record_count() {
        return fail(M2ErrorCode::ResourceLimit);
    }
    let ciphertext_bytes = total_plaintext_length
        .checked_add(
            u64::from(record_count)
                .checked_mul(24)
                .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?,
        )
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    Ok(Geometry {
        ciphertext_bytes,
        record_count,
        total_plaintext_length,
    })
}

fn record_length(geometry: Geometry, record_index: u32) -> M2Result<usize> {
    if record_index >= geometry.record_count {
        return fail(M2ErrorCode::FormatInvalid);
    }
    if record_index + 1 < geometry.record_count {
        return Ok(RECORD_MAXIMUM_BYTES);
    }
    let prefix = u64::from(record_index)
        .checked_mul(RECORD_MAXIMUM_BYTES as u64)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    usize::try_from(
        geometry
            .total_plaintext_length
            .checked_sub(prefix)
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?,
    )
    .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))
}

fn append_lp16(output: &mut Vec<u8>, value: &str) -> M2Result<()> {
    let length =
        u16::try_from(value.len()).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn append_field(output: &mut Vec<u8>, id: u16, kind: u8, bytes: &[u8]) -> M2Result<()> {
    output.extend_from_slice(&id.to_be_bytes());
    output.push(kind);
    output.push(0);
    output.extend_from_slice(
        &u64::try_from(bytes.len())
            .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
            .to_be_bytes(),
    );
    output.extend_from_slice(bytes);
    if output.len() > 276 {
        return fail(M2ErrorCode::ResourceLimit);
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
) -> M2Result<Vec<u8>> {
    if source_binding_sha3_512.len() != 64 || total_plaintext_length == 0 {
        return fail(M2ErrorCode::FormatInvalid);
    }
    if total_plaintext_length > spool_purpose.maximum_total_bytes() {
        return fail(M2ErrorCode::ResourceLimit);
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
        return fail(M2ErrorCode::FormatInvalid);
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
            .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?
            .to_be_bytes(),
    )?;
    append_field(&mut output, 6, 0x03, &total_plaintext_length.to_be_bytes())?;
    Ok(output)
}

fn check_cancelled(cancel: &mut impl FnMut() -> bool) -> M2Result<()> {
    if cancel() {
        return fail(M2ErrorCode::Cancelled);
    }
    Ok(())
}

fn nonce(prefix: &[u8; 8], record_index: u32) -> [u8; 12] {
    let mut output = [0_u8; 12];
    output[..8].copy_from_slice(prefix);
    output[8..].copy_from_slice(&record_index.to_be_bytes());
    output
}

fn record_header(record_index: u32, plaintext_length: usize) -> M2Result<[u8; 8]> {
    let plaintext_length =
        u32::try_from(plaintext_length).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?;
    let mut output = [0_u8; 8];
    output[..4].copy_from_slice(&record_index.to_be_bytes());
    output[4..].copy_from_slice(&plaintext_length.to_be_bytes());
    Ok(output)
}

fn finalize_sha3_512(hasher: Sha3) -> [u8; 64] {
    let mut output = [0_u8; 64];
    hasher.finalize(&mut output);
    output
}

pub struct EncryptedTransactionalSpool<S: ExploratoryTransactionalStore> {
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

impl<S: ExploratoryTransactionalStore> EncryptedTransactionalSpool<S> {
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

    fn append(&mut self, bytes: &[u8], hasher: &mut Sha3) -> M2Result<()> {
        if !self
            .store
            .append(bytes)
            .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?
        {
            return fail(M2ErrorCode::StagingFailed);
        }
        hasher.update(bytes);
        Ok(())
    }

    fn encrypt_record(
        &mut self,
        record: &mut Zeroizing<Vec<u8>>,
        record_index: u32,
        hasher: &mut Sha3,
        cancel: &mut impl FnMut() -> bool,
    ) -> M2Result<()> {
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
            .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
        let gcm_nonce = Aes256GcmNonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
        self.counters.encrypt_calls += 1;
        let mut tag = cipher
            .encrypt_inout_detached(&gcm_nonce, &aad, record.as_mut_slice().into())
            .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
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
    ) -> M2Result<()> {
        let mut hasher = Sha3::v512();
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
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
                check_cancelled(cancel)?;
                if count == 0 || count > expected_length - offset {
                    return fail(M2ErrorCode::StagingFailed);
                }
                offset = offset
                    .checked_add(count)
                    .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
            }
            self.encrypt_record(&mut record, record_index, &mut hasher, cancel)?;
        }
        let mut trailing = Zeroizing::new([0_u8; 1]);
        check_cancelled(cancel)?;
        let trailing_length = source
            .read(trailing.as_mut())
            .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
        check_cancelled(cancel)?;
        if trailing_length != 0 {
            return fail(M2ErrorCode::StagingFailed);
        }
        check_cancelled(cancel)?;
        if !self
            .store
            .finish(self.geometry.ciphertext_bytes)
            .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?
        {
            return fail(M2ErrorCode::StagingFailed);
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
    ) -> M2Result<Vec<u8>> {
        if length > RECORD_MAXIMUM_BYTES {
            return fail(M2ErrorCode::StagingFailed);
        }
        let mut output = vec![0_u8; length];
        let mut copied = 0;
        while copied < length {
            check_cancelled(cancel)?;
            let current_offset = offset
                .checked_add(
                    u64::try_from(copied).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?,
                )
                .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
            let count = self
                .store
                .read_at(current_offset, &mut output[copied..])
                .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
            check_cancelled(cancel)?;
            if count == 0 || count > length - copied {
                output.zeroize();
                return fail(M2ErrorCode::StagingFailed);
            }
            copied += count;
        }
        Ok(output)
    }

    fn require_eof(&mut self, offset: u64, cancel: &mut impl FnMut() -> bool) -> M2Result<()> {
        let mut byte = [0_u8; 1];
        check_cancelled(cancel)?;
        let count = self
            .store
            .read_at(offset, &mut byte)
            .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
        check_cancelled(cancel)?;
        byte.zeroize();
        if count != 0 {
            return fail(M2ErrorCode::StagingFailed);
        }
        Ok(())
    }

    fn scan(
        &mut self,
        decrypt: bool,
        consume: &mut dyn FnMut(&[u8], PublicationRecordContext) -> M2Result<()>,
        cancel: &mut impl FnMut() -> bool,
    ) -> M2Result<()> {
        let mut hasher = Sha3::v512();
        let mut offset = 0_u64;
        for record_index in 0..self.geometry.record_count {
            let expected_length = record_length(self.geometry, record_index)?;
            let mut header = self.read_exact_at(offset, 8, cancel)?;
            offset = offset
                .checked_add(8)
                .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
            hasher.update(&header);
            let stored_index = u32::from_be_bytes(
                header[..4]
                    .try_into()
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?,
            );
            let stored_length = u32::from_be_bytes(
                header[4..]
                    .try_into()
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?,
            );
            if stored_index != record_index
                || usize::try_from(stored_length).ok() != Some(expected_length)
            {
                header.zeroize();
                return fail(M2ErrorCode::StagingFailed);
            }
            let ciphertext = self.read_exact_at(offset, expected_length, cancel)?;
            offset = offset
                .checked_add(
                    u64::try_from(expected_length)
                        .map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))?,
                )
                .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
            hasher.update(&ciphertext);
            let mut tag = self.read_exact_at(offset, 16, cancel)?;
            offset = offset
                .checked_add(16)
                .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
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
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
                let gcm_tag = AeadTag::<Aes256Gcm>::try_from(tag.as_slice())
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
                let cipher = Aes256Gcm::new_from_slice(self.key.as_slice())
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
                self.counters.decrypt_calls += 1;
                cipher
                    .decrypt_inout_detached(
                        &gcm_nonce,
                        &aad,
                        plaintext.as_mut_slice().into(),
                        &gcm_tag,
                    )
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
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
            return fail(M2ErrorCode::StagingFailed);
        }
        self.require_eof(offset, cancel)?;
        let mut identity = finalize_sha3_512(hasher);
        let matches = timing_safe_equal(
            identity.as_slice(),
            self.frozen_ciphertext_sha3_512.as_slice(),
        );
        identity.zeroize();
        if !matches {
            return fail(M2ErrorCode::StagingFailed);
        }
        Ok(())
    }

    fn verify_context(
        &self,
        expected_source_binding_sha3_512: &[u8],
        expected_spool_purpose: SpoolPurpose,
    ) -> M2Result<()> {
        if expected_source_binding_sha3_512.len() != 64
            || expected_spool_purpose != self.spool_purpose
            || !timing_safe_equal(
                expected_source_binding_sha3_512,
                self.source_binding_sha3_512.as_slice(),
            )
        {
            return fail(M2ErrorCode::StagingFailed);
        }
        Ok(())
    }

    fn cleanup(&mut self) -> M2Result<()> {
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
            fail(M2ErrorCode::StagingFailed)
        }
    }

    pub fn rollback(&mut self) -> M2Result<()> {
        if self.in_use {
            return fail(M2ErrorCode::StagingFailed);
        }
        self.cleanup()
    }

    pub fn publish_reconstructed_qvpl<P: ExploratoryStagedPublication>(
        &mut self,
        expected_source_binding_sha3_512: &[u8],
        publication: &mut P,
        authorize_publication: impl FnOnce(SpoolInfo) -> bool,
        cancel: &mut impl FnMut() -> bool,
    ) -> M2Result<PublicationInfo> {
        if self.destroyed {
            return fail(M2ErrorCode::FormatInvalid);
        }
        if self.in_use {
            return fail(M2ErrorCode::StagingFailed);
        }
        self.in_use = true;
        let mut transaction: Option<P::Transaction> = None;
        let mut committed = false;
        let result = (|| {
            if self.spool_purpose != SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication {
                return fail(M2ErrorCode::FormatInvalid);
            }
            self.verify_context(
                expected_source_binding_sha3_512,
                SpoolPurpose::ReconstructedQvplBeforePayloadAuthentication,
            )?;
            let mut no_consume = |_: &[u8], _: PublicationRecordContext| Ok(());
            self.scan(false, &mut no_consume, cancel)?;
            check_cancelled(cancel)?;
            if !authorize_publication(self.info()) {
                return fail(M2ErrorCode::PolicyIneligible);
            }
            check_cancelled(cancel)?;
            transaction = Some(
                publication
                    .begin(self.geometry.total_plaintext_length)
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?,
            );
            let transaction_ref = transaction
                .as_mut()
                .ok_or_else(|| M2Error::new(M2ErrorCode::StagingFailed))?;
            let mut write = |bytes: &[u8], context: PublicationRecordContext| {
                if !publication
                    .write(transaction_ref, bytes, context)
                    .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?
                {
                    return fail(M2ErrorCode::StagingFailed);
                }
                Ok(())
            };
            self.scan(true, &mut write, cancel)?;
            if !publication
                .finish(transaction_ref, self.geometry.total_plaintext_length)
                .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?
            {
                return fail(M2ErrorCode::StagingFailed);
            }
            check_cancelled(cancel)?;
            self.cleanup()?;
            check_cancelled(cancel)?;
            if !publication
                .commit(transaction_ref)
                .map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?
            {
                return fail(M2ErrorCode::StagingFailed);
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
                return fail(M2ErrorCode::StagingFailed);
            }
        }
        self.in_use = false;
        result
    }
}

impl<S: ExploratoryTransactionalStore> Drop for EncryptedTransactionalSpool<S> {
    fn drop(&mut self) {
        if !self.destroyed {
            let _ = self.cleanup();
        }
    }
}

pub fn create_exploratory_encrypted_transactional_spool<
    R: Read,
    S: ExploratoryTransactionalStore,
>(
    request: SpoolCreateRequest<'_>,
    source: &mut R,
    create_store: impl FnOnce() -> SpoolOperationResult<S>,
    random_bytes: impl FnOnce(&mut [u8]) -> SpoolOperationResult<()>,
    cancel: &mut impl FnMut() -> bool,
) -> M2Result<EncryptedTransactionalSpool<S>> {
    let geometry = checked_geometry(
        request.spool_purpose,
        request.total_plaintext_length,
        request.maximum_total_plaintext_bytes,
    )?;
    let source_binding: [u8; 64] = request
        .source_binding_sha3_512
        .try_into()
        .map_err(|_| M2Error::new(M2ErrorCode::FormatInvalid))?;
    check_cancelled(cancel)?;
    let mut random_material = Zeroizing::new([0_u8; 40]);
    random_bytes(random_material.as_mut()).map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
    check_cancelled(cancel)?;
    let store = create_store().map_err(|_| M2Error::new(M2ErrorCode::StagingFailed))?;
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
            return fail(M2ErrorCode::StagingFailed);
        }
        return Err(error);
    }
    if let Err(error) = spool.stage_source(source, cancel) {
        if spool.cleanup().is_err() {
            return fail(M2ErrorCode::StagingFailed);
        }
        return Err(error);
    }
    Ok(spool)
}
