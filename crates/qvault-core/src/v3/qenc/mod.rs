mod crypto;
mod framing;

pub use crypto::{
    recover_authenticated_dek, with_authenticated_payload, AuthenticatedDek,
    AuthenticatedPayloadInfo, ExpectedQencIdentities, RecoveryError, RecoveryErrorCode,
    SlotCandidate,
};
pub(crate) use crypto::{recover_authenticated_dek_observed, with_authenticated_payload_observed};
pub use framing::{
    read_envelope_frame, read_payload_frame, EnvelopeFrame, PayloadFrame, PayloadHeader,
    PayloadRecord, QencError, QencErrorCode, TypedIdentity, ENVELOPE_FRAME_PROFILE_ID,
    PAYLOAD_FRAME_PROFILE_ID, PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES, STATUS,
};
