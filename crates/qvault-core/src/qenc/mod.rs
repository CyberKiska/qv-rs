mod crypto;
mod framing;

pub(crate) use crypto::{
    begin_payload_record_authentication, recover_authenticated_dek_observed, write_payload_records,
};
pub use crypto::{
    build_threshold_envelope, encrypt_payload, recover_authenticated_dek,
    with_authenticated_payload, AuthenticatedDek, AuthenticatedPayloadInfo, ExpectedQencIdentities,
    RecoveryError, RecoveryErrorCode, SlotCandidate,
};
pub(crate) use framing::validate_payload_header;
pub use framing::{
    read_envelope_frame, read_payload_frame, EnvelopeFrame, PayloadFrame, PayloadHeader,
    PayloadRecord, QencError, QencErrorCode, TypedIdentity, ENVELOPE_FRAME_PROFILE_ID,
    PAYLOAD_FRAME_PROFILE_ID, PAYLOAD_IN_MEMORY_DEVELOPMENT_MAXIMUM_BYTES, STATUS,
};
