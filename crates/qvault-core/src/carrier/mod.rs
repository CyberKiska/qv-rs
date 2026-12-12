mod byte_source;
mod gf256;
mod qvcl;
mod qvcs;
mod qvct;
mod qvfr;
mod qvic;
mod qvrp;
mod qvsh;
mod recovery;
mod recovery_preflight;
mod resources;
mod spool;

pub use qvcl::{
    read_qvcl, verify_qvcl, write_qvcl, QvclEdgeTrace, QvclResult, VerifiedQvclRecord,
    VerifiedQvclResult,
};
pub use qvcs::{
    admit_qvcs_open_selector, large_qvsp_class, large_sealed_carrier_bytes, open_qvcs_source,
    qvsp_padded_size_class_for, read_qvcs_structure, read_qvcs_structure_source,
    recipient_public_key_digest, reseal_qvcs, seal_qvcs, seal_qvcs_for_suite, write_qvsp,
    QvcsCandidate, QvcsOpenCounters, QvcsResult, QvcsSourceResult, SourceBackedQvcsCapsule,
    SourceBackedQvcsCapsuleInfo, QVSP_LOCAL_MAXIMUM_BYTES,
};
pub(crate) use qvcs::{seal_large_qvic, SliceSource};
pub use qvct::{
    read_qvct, read_qvct_source, read_qvct_structure, verify_qvct_source, write_qvct, QvctResult,
    QvctSourceResult, VerifiedQvctSource, VerifiedQvctSourceInfo,
};
pub(crate) use qvfr::write_large_audit_fragments;
pub use qvfr::{read_qvfr, write_qvfr_set, QvfrResult};
pub use qvic::{
    read_qvic, verify_qvic, verify_qvic_for_carrier, write_qvic, QvicCarrier, QvicResult,
    QvspParticipantBinding, VerifiedQvicResult,
};
pub use qvrp::{
    read_qvrp, read_representation_manifest, representation_entry_digest,
    validate_entry_media_type, validate_portable_entry_name, validate_qvrp_read_at, write_qvrp,
    QvrpReadAt, QvrpReadAtError, QvrpResult, QvrpValidationResult, RepresentationManifestResult,
    ADVERTISED_AGGREGATE_ENTRY_MAXIMUM_BYTES as QVRP_ADVERTISED_AGGREGATE_ENTRY_MAXIMUM_BYTES,
    ADVERTISED_TOTAL_MAXIMUM_BYTES as QVRP_ADVERTISED_TOTAL_MAXIMUM_BYTES,
    READ_MAXIMUM_BYTES as QVRP_READ_MAXIMUM_BYTES, WIRE_MAXIMUM_BYTES as QVRP_WIRE_MAXIMUM_BYTES,
};
pub use qvsh::{read_qvsh, write_qvsh_set, QvshResult};
pub(crate) use recovery::payload_identity_hasher;
pub use recovery::{
    audit_transparent_capsule, recover_qvcs_sources_to_transactional_publication,
    recover_qvct_sources_to_transactional_publication, AuditedCapsule, RecoveryIntent,
    RecoveryPublicationCounters, RecoveryPublicationResult, Stage10Counters, Stage11Counters,
    Stage11Limits,
};
pub(crate) use recovery::{reconstruct_qvpl, reconstruct_secret};
pub use recovery_preflight::RecoveryPreflightCounters;
pub use resources::{
    LargeRecoveryAdmission, RecoveryResourceLimits, LARGE_CARRIER_BYTES, ORDINARY_BATCH_BYTES,
};
pub use spool::{
    create_encrypted_transactional_spool, encode_local_spool_record_aad,
    EncryptedTransactionalSpool, PublicationInfo, PublicationRecordContext,
    QvrpEntryPublicationContext, QvrpPublicationAuthorization, QvrpStagedPublication,
    SpoolCounters, SpoolCreateRequest, SpoolInfo, SpoolOperationError, SpoolOperationResult,
    SpoolPurpose, StagedPublication, TransactionalStore,
    RECORD_MAXIMUM_BYTES as SPOOL_RECORD_MAXIMUM_BYTES, TRANSACTIONAL_SPOOL_STATUS,
};

use std::fmt::{Display, Formatter};

// Borrowed keys, shares, plaintext and private manifest data must stay out of diagnostics.
macro_rules! redacted_debug {
    ($($name:ident $(<$lifetime:lifetime>)?),+ $(,)?) => {$(
        impl std::fmt::Debug for $name $(<$lifetime>)? {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}

redacted_debug!(
    QvcsCandidate<'_>,
    QvshResult<'_>,
    QvrpResult<'_>,
    RepresentationManifestResult,
    QvrpValidationResult,
);

pub const STATUS: &str = "exploratory-disabled";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierErrorCode {
    Cancelled,
    ContextMismatch,
    FixityFailed,
    FormatInvalid,
    InsufficientFragmentCoverage,
    InsufficientShareCoverage,
    LockedOrCorrupt,
    PayloadAuthenticationFailed,
    PolicyIneligible,
    ProviderFailure,
    ResourceLimit,
    SlotAuthenticationFailed,
    StagingFailed,
    Unanchored,
    UnsupportedGeneration,
    UnsupportedSuite,
}

impl CarrierErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::ContextMismatch => "context-mismatch",
            Self::FixityFailed => "fixity-failed",
            Self::FormatInvalid => "format-invalid",
            Self::InsufficientFragmentCoverage => "insufficient-fragment-coverage",
            Self::InsufficientShareCoverage => "insufficient-share-coverage",
            Self::LockedOrCorrupt => "locked-or-corrupt",
            Self::PayloadAuthenticationFailed => "payload-authentication-failed",
            Self::PolicyIneligible => "policy-ineligible",
            Self::ProviderFailure => "provider-failure",
            Self::ResourceLimit => "resource-limit",
            Self::SlotAuthenticationFailed => "slot-authentication-failed",
            Self::StagingFailed => "staging-failed",
            Self::Unanchored => "unanchored",
            Self::UnsupportedGeneration => "unsupported-generation",
            Self::UnsupportedSuite => "unsupported-suite",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierError {
    code: CarrierErrorCode,
    detail: Option<&'static str>,
    qvic_refusal: bool,
}

impl CarrierError {
    pub const fn new(code: CarrierErrorCode) -> Self {
        Self {
            code,
            detail: None,
            qvic_refusal: false,
        }
    }

    pub const fn unsupported_suite(detail: &'static str) -> Self {
        Self {
            detail: Some(detail),
            ..Self::new(CarrierErrorCode::UnsupportedSuite)
        }
    }

    fn at_qvic_admission(mut self) -> Self {
        self.qvic_refusal = true;
        self
    }

    /// Only direct inner header and policy checks can mark a refusal. A QVCT
    /// probe must not infer this provenance from a nested operation's code.
    pub const fn is_qvic_admission_refusal(self) -> bool {
        self.qvic_refusal
    }

    pub const fn detail(self) -> Option<&'static str> {
        self.detail
    }

    pub const fn code(self) -> CarrierErrorCode {
        self.code
    }
}

impl Display for CarrierError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self.code {
            CarrierErrorCode::Cancelled => "work was cancelled",
            CarrierErrorCode::ContextMismatch => "authenticated context does not match",
            CarrierErrorCode::FixityFailed => "authenticated bytes are inconsistent",
            CarrierErrorCode::FormatInvalid => "format is invalid",
            CarrierErrorCode::InsufficientFragmentCoverage => "fragment coverage is insufficient",
            CarrierErrorCode::InsufficientShareCoverage => "share coverage is insufficient",
            CarrierErrorCode::LockedOrCorrupt => "carrier is locked or corrupt",
            CarrierErrorCode::PayloadAuthenticationFailed => "payload authentication failed",
            CarrierErrorCode::PolicyIneligible => "policy does not authorize this operation",
            CarrierErrorCode::ProviderFailure => "provider preflight failed",
            CarrierErrorCode::ResourceLimit => "resource limit exceeded",
            CarrierErrorCode::SlotAuthenticationFailed => "slot authentication failed",
            CarrierErrorCode::StagingFailed => "transactional staging failed",
            CarrierErrorCode::Unanchored => {
                "recovery is not anchored to the deployment-local archive state"
            }
            CarrierErrorCode::UnsupportedGeneration => "generation is unsupported",
            CarrierErrorCode::UnsupportedSuite => "suite is unsupported",
        })
    }
}

impl std::error::Error for CarrierError {}

pub type CarrierResult<T> = Result<T, CarrierError>;

fn fail<T>(code: CarrierErrorCode) -> CarrierResult<T> {
    Err(CarrierError::new(code))
}

fn map_decoder(error: crate::format::DecoderError) -> CarrierError {
    CarrierError::new(
        if error.code() == crate::format::DecoderErrorCode::ResourceLimit {
            CarrierErrorCode::ResourceLimit
        } else {
            CarrierErrorCode::FormatInvalid
        },
    )
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], maximum: usize) -> CarrierResult<Self> {
        if bytes.len() > maximum {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        Ok(Self { bytes, offset: 0 })
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn bytes(&mut self, length: usize) -> CarrierResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
        self.offset = end;
        Ok(value)
    }

    fn expect(&mut self, expected: &[u8]) -> CarrierResult<()> {
        let actual = self.bytes(expected.len())?;
        if actual
            .iter()
            .zip(expected)
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            != 0
        {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        Ok(())
    }

    fn u8(&mut self) -> CarrierResult<u8> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> CarrierResult<u16> {
        Ok(u16::from_be_bytes(
            self.bytes(2)?.try_into().expect("exact slice"),
        ))
    }

    fn u32(&mut self) -> CarrierResult<u32> {
        Ok(u32::from_be_bytes(
            self.bytes(4)?.try_into().expect("exact slice"),
        ))
    }

    fn u64(&mut self) -> CarrierResult<u64> {
        Ok(u64::from_be_bytes(
            self.bytes(8)?.try_into().expect("exact slice"),
        ))
    }

    fn exhausted(&self) -> CarrierResult<()> {
        if self.remaining() != 0 {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        Ok(())
    }
}

fn usize_length(value: u64, maximum: u64) -> CarrierResult<usize> {
    if value > maximum || value > 9_007_199_254_740_991 {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    usize::try_from(value).map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))
}

pub(crate) fn exact_fields(value: &serde_json::Value, fields: &[&str]) -> CarrierResult<()> {
    crate::format::assert_closed_object(value, fields, &[]).map_err(map_decoder)
}

fn member<'a>(value: &'a serde_json::Value, name: &str) -> CarrierResult<&'a serde_json::Value> {
    value
        .get(name)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))
}

fn exact_string(value: &serde_json::Value, name: &str, expected: &str) -> CarrierResult<()> {
    if member(value, name)?.as_str() != Some(expected) {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    Ok(())
}

pub(crate) fn typed_reference(value: &serde_json::Value, object_type: &str) -> CarrierResult<()> {
    const FIELDS: &[&str] = &["digestAlgorithm", "digestValue", "objectType"];
    exact_fields(value, FIELDS)?;
    let digest = member(value, "digestValue")?
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if member(value, "digestAlgorithm")?.as_str() != Some("QV-DIGEST-SHA3-512-v1")
        || member(value, "objectType")?.as_str() != Some(object_type)
        || digest.len() != 128
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    Ok(())
}
pub use byte_source::{
    sha3_512_source, ByteSourceError, ImmutableByteSource,
    READ_MAXIMUM_BYTES as BYTE_SOURCE_READ_MAXIMUM_BYTES,
};
