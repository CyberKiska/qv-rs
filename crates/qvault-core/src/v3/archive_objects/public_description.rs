use crate::v3::digest::{
    digest_hash_frame, encode_hash_frame, HashField, HashFieldValue, PUBLIC_DESCRIPTION_ID,
};

use super::common::{
    decode_archive_object, disabled_result, fail, member, require_exact_string, require_exact_u64,
    ArchiveObjectError, ArchiveObjectErrorCode, ArchiveObjectLimits, ArchiveObjectResult,
    ParsedArchiveObject,
};

pub const SCHEMA: &str = "quantum-vault-public-description/v3";
pub const VERSION: u64 = 3;
pub const TITLE_MAXIMUM_CHARACTERS: usize = 256;
pub const TEXT_MAXIMUM_CHARACTERS: usize = 4_096;
pub const MEDIA_TYPE_MAXIMUM_CHARACTERS: usize = 127;

const REQUIRED_FIELDS: &[&str] = &[
    "description",
    "disclosureAcknowledged",
    "mediaTypeHint",
    "schema",
    "title",
    "version",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicDescriptionResult {
    pub export_confirmed: bool,
    pub object: ParsedArchiveObject,
    pub rendering_safety_established: bool,
    pub source_metadata_inferred: bool,
}

fn bounded_text(
    value: &serde_json::Value,
    nullable: bool,
    maximum: usize,
) -> ArchiveObjectResult<Option<&str>> {
    if value.is_null() {
        if nullable {
            return Ok(None);
        }
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    let text = value
        .as_str()
        .ok_or_else(|| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let characters = text.chars().count();
    if characters == 0 {
        return fail(ArchiveObjectErrorCode::FormatInvalid);
    }
    if characters > maximum {
        return fail(ArchiveObjectErrorCode::ResourceLimit);
    }
    Ok(Some(text))
}

fn valid_media_type(value: &str) -> bool {
    fn valid_token(token: &str) -> bool {
        !token.is_empty()
            && token.as_bytes().iter().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(
                        byte,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    }
    let mut parts = value.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(left), Some(right), None) if valid_token(left) && valid_token(right)
    )
}

pub fn read_public_description(bytes: &[u8]) -> ArchiveObjectResult<PublicDescriptionResult> {
    let decoded = decode_archive_object(
        bytes,
        ArchiveObjectLimits {
            maximum_array_items: 0,
            maximum_bytes: 1_048_576,
            maximum_depth: 1,
            maximum_object_members: REQUIRED_FIELDS.len(),
            maximum_string_utf8_bytes: TEXT_MAXIMUM_CHARACTERS * 4,
        },
        REQUIRED_FIELDS,
    )?;
    let description = &decoded.value;
    require_exact_string(
        description,
        "schema",
        SCHEMA,
        ArchiveObjectErrorCode::FormatInvalid,
    )?;
    require_exact_u64(description, "version", VERSION)?;
    if member(description, "disclosureAcknowledged")?.as_bool() != Some(true) {
        return fail(ArchiveObjectErrorCode::RelationshipInvalid);
    }
    bounded_text(
        member(description, "title")?,
        false,
        TITLE_MAXIMUM_CHARACTERS,
    )?;
    bounded_text(
        member(description, "description")?,
        true,
        TEXT_MAXIMUM_CHARACTERS,
    )?;
    if let Some(media_type) = bounded_text(
        member(description, "mediaTypeHint")?,
        true,
        MEDIA_TYPE_MAXIMUM_CHARACTERS,
    )? {
        if media_type.len() < 3 || !valid_media_type(media_type) {
            return fail(ArchiveObjectErrorCode::FormatInvalid);
        }
    }

    let fields = [HashField {
        id: 1,
        value: HashFieldValue::CanonicalJcs(&decoded.canonical_bytes),
    }];
    let identity_frame = encode_hash_frame(PUBLIC_DESCRIPTION_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    let identity_digest = digest_hash_frame(PUBLIC_DESCRIPTION_ID, &fields)
        .map_err(|_| ArchiveObjectError::new(ArchiveObjectErrorCode::FormatInvalid))?;
    Ok(PublicDescriptionResult {
        export_confirmed: false,
        object: disabled_result(
            decoded,
            identity_frame,
            identity_digest,
            PUBLIC_DESCRIPTION_ID.object_type(),
        ),
        rendering_safety_established: false,
        source_metadata_inferred: false,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const SOURCE: &[u8] = br#"{"description":"Public test description","disclosureAcknowledged":true,"mediaTypeHint":null,"schema":"quantum-vault-public-description/v3","title":"Quantum Vault v3 public KAT","version":3}"#;

    fn source_value() -> Value {
        serde_json::from_slice(SOURCE).expect("source JSON")
    }

    fn canonical_bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("ASCII-keyed test object")
    }

    #[test]
    fn source_identity_matches_javascript_without_export_or_rendering_claims() {
        let result = read_public_description(SOURCE).expect("valid description");
        assert_eq!(
            hex::encode(result.object.identity_digest),
            "c92f9468893b2983e0834ffb1c655b605db6b6df6df04af0c5bb102ccb31e59874f7819135b4724d3f1c8dda5081395fce5c6f4a1cf11d69ef404e5f04a79227"
        );
        assert!(!result.export_confirmed);
        assert!(!result.rendering_safety_established);
        assert!(!result.source_metadata_inferred);
    }

    #[test]
    fn acknowledgement_unicode_bounds_and_media_type_are_exact() {
        let mut value = source_value();
        value["disclosureAcknowledged"] = json!(false);
        assert_eq!(
            read_public_description(&canonical_bytes(&value))
                .expect_err("acknowledgement")
                .code(),
            ArchiveObjectErrorCode::RelationshipInvalid
        );

        let mut value = source_value();
        value["title"] = json!("😀".repeat(TITLE_MAXIMUM_CHARACTERS));
        assert!(read_public_description(&canonical_bytes(&value)).is_ok());
        value["title"] = json!("😀".repeat(TITLE_MAXIMUM_CHARACTERS + 1));
        assert_eq!(
            read_public_description(&canonical_bytes(&value))
                .expect_err("title bound")
                .code(),
            ArchiveObjectErrorCode::ResourceLimit
        );

        for media_type in [
            "Text/Plain",
            "text",
            "text/plain;charset=utf-8",
            "text//plain",
        ] {
            let mut value = source_value();
            value["mediaTypeHint"] = json!(media_type);
            assert_eq!(
                read_public_description(&canonical_bytes(&value))
                    .expect_err("media type")
                    .code(),
                ArchiveObjectErrorCode::FormatInvalid,
                "{media_type}",
            );
        }
    }
}
