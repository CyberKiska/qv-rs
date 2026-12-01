use crate::v3::archive_objects::TypedReference;
use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, DigestError, HashField, HashFieldValue,
    PUBLIC_KEY_REFERENCE,
};

pub const KEY_OBJECT_GENERATION: &str = "QV-KEY-OBJECT-GENERATION-1";
pub const SIGNATURE_SUITE_ID: &str = "SLH-DSA-SHA2-256s-FIPS205-PURE-v1";
pub const RAW_PUBLIC_KEY_ENCODING_ID: &str = "SLH-DSA-SHA2-256s-RAW-PK-v1";
pub const PUBLIC_KEY_BYTES: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlhDsaSha2_256sPublicKeyReference {
    pub digest: [u8; 64],
    pub frame: Vec<u8>,
    pub reference: TypedReference,
    pub status: &'static str,
}

pub fn validate_raw_public_key(bytes: &[u8]) -> Result<[u8; PUBLIC_KEY_BYTES], DigestError> {
    bytes
        .try_into()
        .map_err(|_| DigestError::new(crate::v3::digest::DigestErrorCode::InvalidFrame))
}

pub fn derive_public_key_reference(
    bytes: &[u8],
) -> Result<SlhDsaSha2_256sPublicKeyReference, DigestError> {
    let public_key = validate_raw_public_key(bytes)?;
    let fields = [
        HashField {
            id: 1,
            value: HashFieldValue::AsciiId(KEY_OBJECT_GENERATION),
        },
        HashField {
            id: 2,
            value: HashFieldValue::AsciiId(SIGNATURE_SUITE_ID),
        },
        HashField {
            id: 3,
            value: HashFieldValue::AsciiId(RAW_PUBLIC_KEY_ENCODING_ID),
        },
        HashField {
            id: 4,
            value: HashFieldValue::Octets(&public_key),
        },
    ];
    let frame = encode_hash_frame(PUBLIC_KEY_REFERENCE, &fields)?;
    let digest = digest_hash_frame(PUBLIC_KEY_REFERENCE, &fields)?;
    Ok(SlhDsaSha2_256sPublicKeyReference {
        digest,
        frame,
        reference: TypedReference::from_digest(PUBLIC_KEY_REFERENCE.object_type(), &digest),
        status: "exploratory-disabled",
    })
}
