use std::cell::RefCell;

use super::qvcs::{
    admit_transparent_qvic_source_with_fragment_route, verify_transparent_qvic_source,
};
use super::qvic::AdmittedQvicControl;
use super::spool::{
    begin_encrypted_transactional_spool, EncryptedSpoolStager, EncryptedTransactionalSpool,
};
use super::{
    byte_source::{check_cancelled, read_exact_at, sha3_512_source},
    fail, read_qvic, usize_length, CarrierError, CarrierErrorCode, CarrierResult, Cursor,
    ImmutableByteSource, QvicResult, SpoolCreateRequest, SpoolOperationResult, SpoolPurpose,
    TransactionalStore, STATUS,
};
use sha3::{Digest, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

pub const HEADER_BYTES: usize = 16;
pub const WIRE_MAXIMUM_BYTES: u64 = 8_659_898_445;
pub const LOCAL_MAXIMUM_BYTES: usize = 17 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvctResult<'a> {
    pub conforming_bytes_enabled: bool,
    pub disclosure: &'static str,
    pub disclosure_floor_evaluated: bool,
    pub inner: QvicResult<'a>,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub standalone_framing_validated: bool,
    pub status: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QvctSourceResult {
    pub conforming_bytes_enabled: bool,
    pub inner_capsule_length: u64,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub release_eligible: bool,
    pub source_native: bool,
    pub standalone_framing_validated: bool,
    pub status: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedQvctSourceInfo {
    pub disclosure: &'static str,
    pub disclosure_floor_evaluated: bool,
    pub fragment_length: u64,
    pub ordered_join_count: usize,
    pub ordered_joins_evaluated: bool,
    pub plaintext_release_enabled: bool,
    pub recovery_count_eligible: bool,
    pub source_native: bool,
    pub stage9_eligible: bool,
    pub status: &'static str,
}

/// Opaque, non-cloneable source-native QVCT admission result. Decrypted or
/// public-but-sensitive QVIC controls are retained only in zeroizing storage
/// and cannot be extracted through the public facade.
pub struct VerifiedQvctSource {
    control: AdmittedQvicControl,
}

pub(crate) struct SourceBackedQvctCapsule<S: TransactionalStore> {
    pub(crate) control: AdmittedQvicControl,
    pub(crate) source_binding_sha3_512: Zeroizing<[u8; 64]>,
    pub(crate) spool: EncryptedTransactionalSpool<S>,
}

impl<S: TransactionalStore> Drop for SourceBackedQvctCapsule<S> {
    fn drop(&mut self) {
        self.control.zeroize();
        self.source_binding_sha3_512.zeroize();
    }
}

impl Zeroize for VerifiedQvctSource {
    fn zeroize(&mut self) {
        self.control.zeroize();
    }
}

impl VerifiedQvctSource {
    /// The authenticated membership and optional pin comparison, with no fragment reconstruction.
    pub fn audited_membership(
        &self,
        intent: Option<&super::RecoveryIntent>,
        cancel: impl FnMut() -> bool,
    ) -> CarrierResult<super::AuditedCapsule> {
        self.control.with_reverified(
            super::QvicCarrier::Transparent,
            |verified| super::recovery::audited_membership(verified, intent),
            cancel,
        )
    }

    pub fn info(&self) -> VerifiedQvctSourceInfo {
        VerifiedQvctSourceInfo {
            disclosure: "complete-inner-capsule-public",
            disclosure_floor_evaluated: false,
            fragment_length: self.control.fragment.total_length,
            ordered_join_count: self.control.ordered_join_count,
            ordered_joins_evaluated: true,
            plaintext_release_enabled: false,
            recovery_count_eligible: false,
            source_native: true,
            stage9_eligible: true,
            status: STATUS,
        }
    }

    /// The SHA3-512 of the authenticated descriptor. Its Merkle leaf commits to
    /// cohort, position, share and fragment, so two carriers of one inner
    /// capsule have one identity and two different inner capsules never do.
    pub fn counting_identity(&self) -> [u8; 64] {
        Sha3_512::digest(self.control.descriptor_bytes.as_slice()).into()
    }
}

struct QvctHashedInnerSource<'a, S: ImmutableByteSource + ?Sized> {
    expected_outer_length: u64,
    hasher: Sha3_512,
    source: &'a mut S,
    length: u64,
    next_offset: u64,
}

impl<S: ImmutableByteSource + ?Sized> ImmutableByteSource for QvctHashedInnerSource<'_, S> {
    fn total_byte_length(&self) -> u64 {
        self.length
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, super::ByteSourceError> {
        if offset != self.next_offset
            || self.source.total_byte_length() != self.expected_outer_length
        {
            return Err(super::ByteSourceError);
        }
        let output_length = u64::try_from(output.len()).map_err(|_| super::ByteSourceError)?;
        let end = offset
            .checked_add(output_length)
            .ok_or(super::ByteSourceError)?;
        if output.is_empty() || end > self.length {
            return Err(super::ByteSourceError);
        }
        let outer_offset = (HEADER_BYTES as u64)
            .checked_add(offset)
            .ok_or(super::ByteSourceError)?;
        let read = self.source.read_at(outer_offset, output)?;
        if read != output.len() || self.source.total_byte_length() != self.expected_outer_length {
            return Err(super::ByteSourceError);
        }
        self.hasher.update(output);
        self.next_offset = end;
        Ok(read)
    }
}

impl<S: ImmutableByteSource + ?Sized> QvctHashedInnerSource<'_, S> {
    fn finish(self) -> CarrierResult<[u8; 64]> {
        if self.next_offset != self.length
            || self.source.total_byte_length() != self.expected_outer_length
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        Ok(self.hasher.finalize().into())
    }
}

fn begin_hashed_inner_source<'a, S: ImmutableByteSource + ?Sized>(
    source: &'a mut S,
    structure: QvctSourceResult,
    expected_outer_length: u64,
    cancel: &mut impl FnMut() -> bool,
) -> CarrierResult<QvctHashedInnerSource<'a, S>> {
    let mut header = Zeroizing::new([0_u8; HEADER_BYTES]);
    read_exact_at(source, 0, header.as_mut(), cancel)?;
    let inner_length = parse_source_header(&header, expected_outer_length)
        .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
    if inner_length != structure.inner_capsule_length {
        return fail(CarrierErrorCode::StagingFailed);
    }
    let mut hasher = Sha3_512::new();
    hasher.update(header.as_slice());
    Ok(QvctHashedInnerSource {
        expected_outer_length,
        hasher,
        source,
        length: structure.inner_capsule_length,
        next_offset: 0,
    })
}

// Magic and flags first, as for QVCS: only a QVCT with zero flags names its generation, and an
// unknown generation is unsupported rather than damaged.
fn check_header(magic: &[u8], generation: u16, flags: u16) -> CarrierResult<()> {
    if magic != b"QVCT" || flags != 0 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if generation != 3 {
        return fail(CarrierErrorCode::UnsupportedGeneration);
    }
    Ok(())
}

fn parse_source_header(header: &[u8; HEADER_BYTES], total_bytes: u64) -> CarrierResult<u64> {
    let inner_length = u64::from_be_bytes(header[8..16].try_into().expect("exact header"));
    let total = (HEADER_BYTES as u64)
        .checked_add(inner_length)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if inner_length > 8_659_898_429 || total > WIRE_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    check_header(
        &header[..4],
        u16::from_be_bytes(header[4..6].try_into().expect("exact header")),
        u16::from_be_bytes(header[6..8].try_into().expect("exact header")),
    )?;
    if inner_length == 0 || total != total_bytes {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    Ok(inner_length)
}

pub fn read_qvct_source<S: ImmutableByteSource + ?Sized>(
    source: &mut S,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<QvctSourceResult> {
    check_cancelled(&mut cancel)?;
    let total_bytes = source.total_byte_length();
    if total_bytes < HEADER_BYTES as u64 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    if total_bytes > WIRE_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let mut header = Zeroizing::new([0_u8; HEADER_BYTES]);
    read_exact_at(source, 0, header.as_mut(), &mut cancel)?;
    let inner_capsule_length = parse_source_header(&header, total_bytes)?;
    Ok(QvctSourceResult {
        conforming_bytes_enabled: false,
        inner_capsule_length,
        operationally_enabled: false,
        production_eligible: false,
        release_eligible: false,
        source_native: true,
        standalone_framing_validated: true,
        status: STATUS,
    })
}

/// Outer QVCT framing only, as the JavaScript `readQvctStructure`: no inner parsing.
/// Wrap one QVIC in the transparent carrier after verifying it for that carrier. The capsule
/// carries its share in clear, so the output is zeroized on drop.
pub fn write_qvct(inner: &[u8]) -> CarrierResult<Zeroizing<Vec<u8>>> {
    let total = HEADER_BYTES + inner.len();
    if inner.is_empty() || total > LOCAL_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    super::verify_qvic(inner, || false)?;
    let mut output = Zeroizing::new(Vec::with_capacity(total));
    output.extend_from_slice(b"QVCT");
    output.extend_from_slice(&3_u16.to_be_bytes());
    output.extend_from_slice(&0_u16.to_be_bytes());
    output.extend_from_slice(&(inner.len() as u64).to_be_bytes());
    output.extend_from_slice(inner);
    read_qvct_structure(&output)?;
    Ok(output)
}

pub fn read_qvct_structure(bytes: &[u8]) -> CarrierResult<u64> {
    let header: &[u8; HEADER_BYTES] = bytes
        .get(..HEADER_BYTES)
        .and_then(|prefix| prefix.try_into().ok())
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if bytes.len() > LOCAL_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    parse_source_header(header, bytes.len() as u64)
}

pub(crate) fn with_revalidated_qvct_inner_source<T: Zeroize, S: ImmutableByteSource + ?Sized>(
    source: &mut S,
    maximum_carrier_bytes: u64,
    consume: impl FnOnce(&mut dyn ImmutableByteSource) -> CarrierResult<T>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<T> {
    if source.total_byte_length() > maximum_carrier_bytes {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let structure = read_qvct_source(source, &mut cancel)?;
    let expected_outer_length = source.total_byte_length();
    let first_identity = Zeroizing::new(sha3_512_source(source, &mut cancel)?);
    let mut inner =
        begin_hashed_inner_source(source, structure, expected_outer_length, &mut cancel)?;
    let mut result = consume(&mut inner);
    if let Err(error) = &result {
        if !error.is_qvic_admission_refusal() {
            return result;
        }
        // An early header refusal may exclude a spare only if the bytes that
        // caused it belong to the selected carrier. Finish the same hash pass.
        if inner.next_offset < inner.length {
            let mut buffer = Zeroizing::new(vec![0_u8; 64 * 1024]);
            while inner.next_offset < inner.length {
                let offset = inner.next_offset;
                let n = (inner.length - offset).min(buffer.len() as u64) as usize;
                read_exact_at(&mut inner, offset, &mut buffer[..n], &mut cancel)?;
            }
        }
    }
    let revalidated = inner.finish().and_then(|identity| {
        let identity = Zeroizing::new(identity);
        check_cancelled(&mut cancel)?;
        if !crate::bytes::timing_safe_equal(first_identity.as_slice(), identity.as_slice()) {
            return fail(CarrierErrorCode::StagingFailed);
        }
        Ok(())
    });
    if let Err(error) = revalidated {
        if let Ok(value) = &mut result {
            value.zeroize();
        }
        return Err(error);
    }
    result
}

pub fn verify_qvct_source<S: ImmutableByteSource + ?Sized>(
    source: &mut S,
    resources: impl Into<super::RecoveryResourceLimits>,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<VerifiedQvctSource> {
    let resources = resources.into();
    let maximum_authenticated_qvfr_bytes = resources.fragment;
    if maximum_authenticated_qvfr_bytes == 0
        || maximum_authenticated_qvfr_bytes > super::qvfr::WIRE_MAXIMUM_BYTES
        || maximum_authenticated_qvfr_bytes > usize::MAX as u64
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let maximum_fragment_bytes = usize::try_from(maximum_authenticated_qvfr_bytes)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let cancel = RefCell::new(cancel);
    with_revalidated_qvct_inner_source(
        source,
        resources.carrier(),
        |inner| {
            Ok(VerifiedQvctSource {
                control: verify_transparent_qvic_source(
                    inner,
                    maximum_fragment_bytes,
                    resources.carrier(),
                    &mut || (cancel.borrow_mut())(),
                )?,
            })
        },
        || (cancel.borrow_mut())(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn open_qvct_source_to_authenticated_qvfr_spool<
    R: ImmutableByteSource + ?Sized,
    S: TransactionalStore,
>(
    source: &mut R,
    resources: impl Into<super::RecoveryResourceLimits>,
    create_store: impl FnOnce() -> SpoolOperationResult<S>,
    random_bytes: impl FnOnce(&mut [u8]) -> SpoolOperationResult<()>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<SourceBackedQvctCapsule<S>> {
    let resources = resources.into();
    let maximum_authenticated_qvfr_bytes = resources.fragment;
    if maximum_authenticated_qvfr_bytes == 0
        || maximum_authenticated_qvfr_bytes > super::qvfr::WIRE_MAXIMUM_BYTES
        || maximum_authenticated_qvfr_bytes > usize::MAX as u64
        || source.total_byte_length() > resources.carrier()
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let maximum_fragment_bytes = usize::try_from(maximum_authenticated_qvfr_bytes)
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let structure = read_qvct_source(source, &mut cancel)?;
    let expected_outer_length = source.total_byte_length();
    let first_identity = Zeroizing::new(sha3_512_source(source, &mut cancel)?);

    let mut store_factory = Some(create_store);
    let mut random_factory = Some(random_bytes);
    let mut stager: Option<EncryptedSpoolStager<S>> = None;
    let mut finished_spool: Option<EncryptedTransactionalSpool<S>> = None;
    let mut admitted: Option<AdmittedQvicControl> = None;
    let inner_result = (|| {
        let mut inner =
            begin_hashed_inner_source(source, structure, expected_outer_length, &mut cancel)?;
        let control = {
            let mut stage_fragment =
                |fragment_length: usize, bytes: &[u8], cancel: &mut _| -> CarrierResult<()> {
                    if stager.is_none() {
                        stager = Some(begin_encrypted_transactional_spool(
                            SpoolCreateRequest {
                                maximum_total_plaintext_bytes: maximum_authenticated_qvfr_bytes,
                                source_binding_sha3_512: first_identity.as_slice(),
                                spool_purpose: SpoolPurpose::AuthenticatedQvfrFromQvctSource,
                                total_plaintext_length: fragment_length as u64,
                            },
                            store_factory.take().ok_or_else(|| {
                                CarrierError::new(CarrierErrorCode::StagingFailed)
                            })?,
                            random_factory.take().ok_or_else(|| {
                                CarrierError::new(CarrierErrorCode::StagingFailed)
                            })?,
                            cancel,
                        )?);
                    }
                    stager
                        .as_mut()
                        .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
                        .push(bytes, cancel)
                };
            admit_transparent_qvic_source_with_fragment_route(
                &mut inner,
                maximum_fragment_bytes,
                resources.carrier(),
                &mut stage_fragment,
                &mut cancel,
            )?
        };
        Ok((control, inner.finish()?))
    })();
    let result = (|| {
        let (control, second_identity) = inner_result?;
        admitted = Some(control);
        if !crate::bytes::timing_safe_equal(first_identity.as_slice(), &second_identity) {
            return fail(CarrierErrorCode::StagingFailed);
        }
        finished_spool = Some(
            stager
                .take()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
                .finish(&mut cancel)?,
        );
        let control = admitted
            .as_ref()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?;
        if finished_spool
            .as_ref()
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?
            .info()
            .total_plaintext_length
            != control.fragment.total_length
        {
            return fail(CarrierErrorCode::StagingFailed);
        }
        check_cancelled(&mut cancel)?;
        Ok(SourceBackedQvctCapsule {
            control: admitted
                .take()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
            source_binding_sha3_512: first_identity,
            spool: finished_spool
                .take()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::StagingFailed))?,
        })
    })();
    if result.is_err() {
        let mut cleanup_failed = false;
        if let Some(control) = admitted.as_mut() {
            control.zeroize();
        }
        if let Some(stager) = stager.as_mut() {
            cleanup_failed |= stager.rollback().is_err();
        }
        if let Some(spool) = finished_spool.as_mut() {
            cleanup_failed |= spool.rollback().is_err();
        }
        if cleanup_failed {
            return fail(CarrierErrorCode::StagingFailed);
        }
    }
    result
}

pub fn read_qvct(bytes: &[u8]) -> CarrierResult<QvctResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let generation = reader.u16()?;
    let flags = reader.u16()?;
    let inner_length = reader.u64()?;
    let total = (HEADER_BYTES as u64)
        .checked_add(inner_length)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if inner_length > 8_659_898_429 || total > WIRE_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    check_header(magic, generation, flags)?;
    if inner_length == 0 || total != bytes.len() as u64 {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let inner_bytes = reader.bytes(usize_length(inner_length, 8_659_898_429)?)?;
    reader.exhausted()?;
    Ok(QvctResult {
        conforming_bytes_enabled: false,
        disclosure: "complete-inner-capsule-public",
        disclosure_floor_evaluated: false,
        inner: read_qvic(inner_bytes)?,
        operationally_enabled: false,
        production_eligible: false,
        release_eligible: false,
        standalone_framing_validated: true,
        status: STATUS,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::path::Path;
    use std::rc::Rc;

    use super::*;
    use crate::carrier::{ByteSourceError, SpoolOperationError};

    struct TestSource {
        bytes: Vec<u8>,
        declared_length: Rc<Cell<u64>>,
        flip_enabled: Rc<Cell<bool>>,
        reads: Rc<Cell<u64>>,
    }

    impl TestSource {
        fn new(inner: &[u8]) -> Self {
            let mut bytes = Vec::with_capacity(HEADER_BYTES + inner.len());
            bytes.extend_from_slice(b"QVCT");
            bytes.extend_from_slice(&3_u16.to_be_bytes());
            bytes.extend_from_slice(&0_u16.to_be_bytes());
            bytes.extend_from_slice(&(inner.len() as u64).to_be_bytes());
            bytes.extend_from_slice(inner);
            Self {
                declared_length: Rc::new(Cell::new(bytes.len() as u64)),
                bytes,
                flip_enabled: Rc::new(Cell::new(false)),
                reads: Rc::new(Cell::new(0)),
            }
        }
    }

    impl ImmutableByteSource for TestSource {
        fn total_byte_length(&self) -> u64 {
            self.declared_length.get()
        }

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
            self.reads.set(self.reads.get() + 1);
            let offset = usize::try_from(offset).map_err(|_| ByteSourceError)?;
            let end = offset.checked_add(output.len()).ok_or(ByteSourceError)?;
            output.copy_from_slice(self.bytes.get(offset..end).ok_or(ByteSourceError)?);
            if self.flip_enabled.get() && end == self.bytes.len() && !output.is_empty() {
                output[output.len() - 1] ^= 1;
            }
            Ok(output.len())
        }
    }

    #[derive(Debug)]
    struct WipeProbe(Rc<Cell<bool>>);

    impl Zeroize for WipeProbe {
        fn zeroize(&mut self) {
            self.0.set(true);
        }
    }

    struct AbaSource {
        a: Vec<u8>,
        b: Vec<u8>,
        pass: u8,
    }

    impl ImmutableByteSource for AbaSource {
        fn total_byte_length(&self) -> u64 {
            self.a.len() as u64
        }

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
            if offset == 0 {
                self.pass = self.pass.checked_add(1).ok_or(ByteSourceError)?;
            }
            let bytes = if self.pass <= 2 || self.pass >= 4 {
                &self.a
            } else {
                &self.b
            };
            let offset = usize::try_from(offset).map_err(|_| ByteSourceError)?;
            let end = offset.checked_add(output.len()).ok_or(ByteSourceError)?;
            output.copy_from_slice(bytes.get(offset..end).ok_or(ByteSourceError)?);
            Ok(output.len())
        }
    }

    struct TestSpoolStore {
        bytes: Rc<RefCell<Vec<u8>>>,
        removed: Rc<Cell<bool>>,
    }

    impl TransactionalStore for TestSpoolStore {
        fn append(&mut self, bytes: &[u8]) -> SpoolOperationResult<bool> {
            self.bytes.borrow_mut().extend_from_slice(bytes);
            Ok(true)
        }

        fn finish(&mut self, expected_byte_length: u64) -> SpoolOperationResult<bool> {
            Ok(self.bytes.borrow().len() as u64 == expected_byte_length)
        }

        fn quarantine(&mut self) -> SpoolOperationResult<bool> {
            self.bytes.borrow_mut().zeroize();
            self.bytes.borrow_mut().clear();
            Ok(true)
        }

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> SpoolOperationResult<usize> {
            let offset = usize::try_from(offset).map_err(|_| SpoolOperationError)?;
            let bytes = self.bytes.borrow();
            let available = bytes.get(offset..).ok_or(SpoolOperationError)?;
            let count = available.len().min(output.len());
            output[..count].copy_from_slice(&available[..count]);
            Ok(count)
        }

        fn remove(&mut self) -> SpoolOperationResult<bool> {
            self.bytes.borrow_mut().zeroize();
            self.bytes.borrow_mut().clear();
            self.removed.set(true);
            Ok(true)
        }
    }

    fn qvct(inner: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(HEADER_BYTES + inner.len());
        output.extend_from_slice(b"QVCT");
        output.extend_from_slice(&3_u16.to_be_bytes());
        output.extend_from_slice(&0_u16.to_be_bytes());
        output.extend_from_slice(&(inner.len() as u64).to_be_bytes());
        output.extend_from_slice(inner);
        output
    }

    #[test]
    fn internal_qvct_consumer_is_revalidated_and_wiped_on_source_mutation() {
        let mut source = TestSource::new(b"QVIC");
        with_revalidated_qvct_inner_source(
            &mut source,
            LOCAL_MAXIMUM_BYTES as u64,
            |inner| {
                let mut magic = [0_u8; 4];
                inner
                    .read_at(0, &mut magic)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                assert_eq!(&magic, b"QVIC");
                Ok(())
            },
            || false,
        )
        .unwrap();

        let wiped = Rc::new(Cell::new(false));
        let flip_enabled = source.flip_enabled.clone();
        let error = with_revalidated_qvct_inner_source(
            &mut source,
            LOCAL_MAXIMUM_BYTES as u64,
            |inner| {
                flip_enabled.set(true);
                let mut bytes = [0_u8; 4];
                inner
                    .read_at(0, &mut bytes)
                    .map_err(|_| CarrierError::new(CarrierErrorCode::StagingFailed))?;
                Ok(WipeProbe(wiped.clone()))
            },
            || false,
        )
        .expect_err("mutated source must not return a value");
        assert_eq!(error.code(), CarrierErrorCode::StagingFailed);
        assert!(wiped.get());
    }

    #[test]
    fn internal_qvct_consumer_rejects_length_mutation_and_operational_excess() {
        let mut source = TestSource::new(b"QVIC");
        let declared_length = source.declared_length.clone();
        let error = with_revalidated_qvct_inner_source(
            &mut source,
            LOCAL_MAXIMUM_BYTES as u64,
            |_| {
                declared_length.set(declared_length.get() - 1);
                Ok(())
            },
            || false,
        )
        .expect_err("length mutation must not return a value");
        assert_eq!(error.code(), CarrierErrorCode::StagingFailed);

        source.declared_length.set(LOCAL_MAXIMUM_BYTES as u64 + 1);
        let reads = source.reads.get();
        let error = with_revalidated_qvct_inner_source(
            &mut source,
            LOCAL_MAXIMUM_BYTES as u64,
            |_| Ok(()),
            || false,
        )
        .unwrap_err();
        assert_eq!(error.code(), CarrierErrorCode::ResourceLimit);
        assert_eq!(source.reads.get(), reads);
    }

    #[test]
    fn a_substituted_bad_header_cannot_exclude_a_transparent_spare() {
        let mut a = qvct(&vec![0_u8; 1_100_000]);
        a[HEADER_BYTES..HEADER_BYTES + 4].copy_from_slice(b"QVIC");
        let mut b = a.clone();
        b[HEADER_BYTES] ^= 1;
        let mut source = AbaSource { a, b, pass: 0 };
        let error = verify_qvct_source(&mut source, 8 * 1024 * 1024, || false)
            .err()
            .expect("changed input");
        assert_eq!(error.code(), CarrierErrorCode::StagingFailed);
        assert!(!error.is_qvic_admission_refusal());
    }

    #[test]
    fn streaming_identity_rejects_a_b_a_source_and_rolls_back_qvfr_spool() {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus/v3/m2/recovery-pipeline");
        let a = qvct(&fs::read(root.join("positive-capsule-0.qvic")).unwrap());
        let b = qvct(&fs::read(root.join("positive-capsule-1.qvic")).unwrap());
        assert_eq!(a.len(), b.len());
        let mut source = AbaSource { a, b, pass: 0 };
        let bytes = Rc::new(RefCell::new(Vec::new()));
        let removed = Rc::new(Cell::new(false));
        let error = open_qvct_source_to_authenticated_qvfr_spool(
            &mut source,
            8 * 1024 * 1024,
            || {
                Ok(TestSpoolStore {
                    bytes: bytes.clone(),
                    removed: removed.clone(),
                })
            },
            |random| {
                random.fill(0x5a);
                Ok(())
            },
            || false,
        )
        .err()
        .expect("A/B/A source must not admit a capsule");
        assert_eq!(error.code(), CarrierErrorCode::StagingFailed);
        assert!(removed.get());
        assert!(bytes.borrow().is_empty());
    }
}
