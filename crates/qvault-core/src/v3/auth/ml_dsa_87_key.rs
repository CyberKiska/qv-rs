use crate::v3::archive_objects::TypedReference;
use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, DigestError, HashField, HashFieldValue,
    PUBLIC_KEY_REFERENCE,
};

pub const KEY_OBJECT_GENERATION: &str = "QV-KEY-OBJECT-GENERATION-1";
pub const SIGNATURE_SUITE_ID: &str = "ML-DSA-87-FIPS204-PURE-v1";
pub const RAW_PUBLIC_KEY_ENCODING_ID: &str = "ML-DSA-87-RAW-PK-v1";
pub const PUBLIC_KEY_BYTES: usize = 2_592;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsa87PublicKeyReference {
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

pub fn derive_public_key_reference(bytes: &[u8]) -> Result<MlDsa87PublicKeyReference, DigestError> {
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
    Ok(MlDsa87PublicKeyReference {
        digest,
        frame,
        reference: TypedReference::from_digest(PUBLIC_KEY_REFERENCE.object_type(), &digest),
        status: "exploratory-disabled",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_reference_binds_every_byte_and_rejects_wrong_geometry() {
        let first = [0x11_u8; PUBLIC_KEY_BYTES];
        let mut changed = first;
        changed[PUBLIC_KEY_BYTES - 1] ^= 1;
        let first_reference = derive_public_key_reference(&first).expect("reference");
        let changed_reference = derive_public_key_reference(&changed).expect("changed reference");
        assert_ne!(first_reference.digest, changed_reference.digest);
        assert_eq!(first_reference.reference.object_type, "public-key");
        assert_eq!(first_reference.status, "exploratory-disabled");
        assert!(validate_raw_public_key(&first[..PUBLIC_KEY_BYTES - 1]).is_err());
    }
}
