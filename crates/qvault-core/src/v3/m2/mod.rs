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
    ExploratoryQvrpReadAt, QvrpReadAtError, QvrpResult, QvrpValidationResult,
    RepresentationManifestResult,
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
pub use resources::{LargeRecoveryAdmission, RecoveryResourceLimits, LARGE_CARRIER_BYTES};
pub use spool::{
    create_exploratory_encrypted_transactional_spool, encode_local_spool_record_aad,
    EncryptedTransactionalSpool, ExploratoryQvrpStagedPublication, ExploratoryStagedPublication,
    ExploratoryTransactionalStore, PublicationInfo, PublicationRecordContext,
    QvrpEntryPublicationContext, QvrpPublicationAuthorization, SpoolCounters, SpoolCreateRequest,
    SpoolInfo, SpoolOperationError, SpoolOperationResult, SpoolPurpose,
    RECORD_MAXIMUM_BYTES as SPOOL_RECORD_MAXIMUM_BYTES, TRANSACTIONAL_SPOOL_STATUS,
};

use std::fmt::{Display, Formatter};

pub const STATUS: &str = "exploratory-disabled";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum M2ErrorCode {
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

impl M2ErrorCode {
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
pub struct M2Error(M2ErrorCode, Option<&'static str>);

impl M2Error {
    pub const fn new(code: M2ErrorCode) -> Self {
        Self(code, None)
    }

    pub const fn unsupported_suite(detail: &'static str) -> Self {
        Self(M2ErrorCode::UnsupportedSuite, Some(detail))
    }

    pub const fn detail(self) -> Option<&'static str> {
        self.1
    }

    pub const fn code(self) -> M2ErrorCode {
        self.0
    }
}

impl Display for M2Error {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self.0 {
            M2ErrorCode::Cancelled => "V3 M2 work was cancelled",
            M2ErrorCode::ContextMismatch => "V3 M2 authenticated context does not match",
            M2ErrorCode::FixityFailed => "V3 M2 authenticated bytes are inconsistent",
            M2ErrorCode::FormatInvalid => "V3 M2 format is invalid",
            M2ErrorCode::InsufficientFragmentCoverage => "V3 M2 fragment coverage is insufficient",
            M2ErrorCode::InsufficientShareCoverage => "V3 M2 share coverage is insufficient",
            M2ErrorCode::LockedOrCorrupt => "V3 M2 carrier is locked or corrupt",
            M2ErrorCode::PayloadAuthenticationFailed => "V3 M2 payload authentication failed",
            M2ErrorCode::PolicyIneligible => "V3 M2 policy does not authorize this operation",
            M2ErrorCode::ProviderFailure => "V3 M2 provider preflight failed",
            M2ErrorCode::ResourceLimit => "V3 M2 resource limit exceeded",
            M2ErrorCode::SlotAuthenticationFailed => "V3 M2 slot authentication failed",
            M2ErrorCode::StagingFailed => "V3 M2 transactional staging failed",
            M2ErrorCode::Unanchored => {
                "V3 M2 recovery is not anchored to the deployment-local archive state"
            }
            M2ErrorCode::UnsupportedGeneration => "V3 M2 generation is unsupported",
            M2ErrorCode::UnsupportedSuite => "V3 M2 suite is unsupported",
        })
    }
}

impl std::error::Error for M2Error {}

pub type M2Result<T> = Result<T, M2Error>;

fn fail<T>(code: M2ErrorCode) -> M2Result<T> {
    Err(M2Error::new(code))
}

fn map_decoder(error: crate::v3::format::DecoderError) -> M2Error {
    M2Error::new(
        if error.code() == crate::v3::format::DecoderErrorCode::ResourceLimit {
            M2ErrorCode::ResourceLimit
        } else {
            M2ErrorCode::FormatInvalid
        },
    )
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], maximum: usize) -> M2Result<Self> {
        if bytes.len() > maximum {
            return fail(M2ErrorCode::ResourceLimit);
        }
        Ok(Self { bytes, offset: 0 })
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn bytes(&mut self, length: usize) -> M2Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
        self.offset = end;
        Ok(value)
    }

    fn expect(&mut self, expected: &[u8]) -> M2Result<()> {
        let actual = self.bytes(expected.len())?;
        if actual
            .iter()
            .zip(expected)
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            != 0
        {
            return fail(M2ErrorCode::FormatInvalid);
        }
        Ok(())
    }

    fn u8(&mut self) -> M2Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> M2Result<u16> {
        Ok(u16::from_be_bytes(
            self.bytes(2)?.try_into().expect("exact slice"),
        ))
    }

    fn u32(&mut self) -> M2Result<u32> {
        Ok(u32::from_be_bytes(
            self.bytes(4)?.try_into().expect("exact slice"),
        ))
    }

    fn u64(&mut self) -> M2Result<u64> {
        Ok(u64::from_be_bytes(
            self.bytes(8)?.try_into().expect("exact slice"),
        ))
    }

    fn exhausted(&self) -> M2Result<()> {
        if self.remaining() != 0 {
            return fail(M2ErrorCode::FormatInvalid);
        }
        Ok(())
    }
}

fn usize_length(value: u64, maximum: u64) -> M2Result<usize> {
    if value > maximum || value > 9_007_199_254_740_991 {
        return fail(M2ErrorCode::ResourceLimit);
    }
    usize::try_from(value).map_err(|_| M2Error::new(M2ErrorCode::ResourceLimit))
}

pub(crate) fn exact_fields(value: &serde_json::Value, fields: &[&str]) -> M2Result<()> {
    crate::v3::format::assert_closed_object(value, fields, &[]).map_err(map_decoder)
}

fn member<'a>(value: &'a serde_json::Value, name: &str) -> M2Result<&'a serde_json::Value> {
    value
        .get(name)
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))
}

fn exact_string(value: &serde_json::Value, name: &str, expected: &str) -> M2Result<()> {
    if member(value, name)?.as_str() != Some(expected) {
        return fail(M2ErrorCode::FormatInvalid);
    }
    Ok(())
}

pub(crate) fn typed_reference(value: &serde_json::Value, object_type: &str) -> M2Result<()> {
    const FIELDS: &[&str] = &["digestAlgorithm", "digestValue", "objectType"];
    exact_fields(value, FIELDS)?;
    let digest = member(value, "digestValue")?
        .as_str()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if member(value, "digestAlgorithm")?.as_str() != Some("QV-DIGEST-SHA3-512-v1")
        || member(value, "objectType")?.as_str() != Some(object_type)
        || digest.len() != 128
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    Ok(())
}
pub use byte_source::{
    sha3_512_source, ByteSourceError, ExploratoryImmutableByteSource,
    READ_MAXIMUM_BYTES as BYTE_SOURCE_READ_MAXIMUM_BYTES,
};
