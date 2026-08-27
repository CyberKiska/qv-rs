use qvault_core::v3::format::{
    checked_add_unsigned, checked_multiply_unsigned, BoundedReader, DecoderErrorCode,
    DecoderLimits, DecoderProfile,
};

fn code<T>(result: qvault_core::v3::format::DecoderResult<T>) -> DecoderErrorCode {
    match result {
        Ok(_) => panic!("operation must fail"),
        Err(error) => error.code(),
    }
}

#[test]
fn proposed_disabled_limits_match_the_javascript_contract() {
    assert_eq!(
        DecoderProfile::PROPOSED_DISABLED.format,
        "quantum-vault-v3-resource-limit-profile/v1"
    );
    assert_eq!(
        DecoderProfile::PROPOSED_DISABLED.status,
        "proposed-disabled"
    );
    assert_eq!(
        DecoderLimits::PROPOSED_DISABLED.binary_control_region_maximum_bytes,
        1_048_576
    );
    assert_eq!(DecoderLimits::PROPOSED_DISABLED.json_maximum_depth, 24);
    assert_eq!(DecoderLimits::PROPOSED_DISABLED.object_maximum_members, 256);
    assert_eq!(DecoderLimits::PROPOSED_DISABLED.array_maximum_items, 4_096);
    assert_eq!(
        DecoderLimits::PROPOSED_DISABLED.text_maximum_utf8_bytes,
        65_536
    );
}

#[test]
fn reader_parses_exact_big_endian_widths_without_copying() {
    let bytes = [
        0x7f, 0x12, 0x34, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0xaa, 0xbb,
    ];
    let mut reader = BoundedReader::new(&bytes).expect("bounded reader");
    assert_eq!(reader.read_u8().unwrap(), 0x7f);
    assert_eq!(reader.read_u16_be().unwrap(), 0x1234);
    assert_eq!(reader.read_u32_be().unwrap(), 0x89ab_cdef);
    assert_eq!(reader.read_u64_be().unwrap(), 9_007_199_254_740_993);
    let payload = reader.read_bytes(2).unwrap();
    assert_eq!(payload, [0xaa, 0xbb]);
    assert_eq!(payload.as_ptr(), bytes[15..].as_ptr());
    reader.assert_exhausted().unwrap();
}

#[test]
fn hostile_lengths_fail_before_any_claim_sized_allocation() {
    let hostile = [0xff_u8; 8];
    let mut reader = BoundedReader::new(&hostile).expect("bounded input");
    assert_eq!(
        code(reader.read_length_prefixed_bytes_u64_be(u64::MAX)),
        DecoderErrorCode::ResourceLimit
    );
    assert_eq!(reader.offset(), 8);

    let truncated = [0, 0, 0, 0, 0, 0, 0, 2, 0xaa];
    let mut reader = BoundedReader::new(&truncated).expect("bounded input");
    assert_eq!(
        code(reader.read_bounded_length_u64_be(2)),
        DecoderErrorCode::FormatInvalid
    );
}

#[test]
fn generation_trailing_data_and_checked_arithmetic_use_closed_classes() {
    let mut generation = BoundedReader::new(&[0, 4]).unwrap();
    assert_eq!(
        code(generation.read_supported_generation_u16_be(3)),
        DecoderErrorCode::UnsupportedGeneration
    );

    let trailing = BoundedReader::new(&[0xaa]).unwrap();
    assert_eq!(
        code(trailing.assert_exhausted()),
        DecoderErrorCode::FormatInvalid
    );
    assert_eq!(
        code(checked_add_unsigned(u64::MAX, 1, u64::MAX)),
        DecoderErrorCode::ResourceLimit
    );
    assert_eq!(
        code(checked_multiply_unsigned(4_096, 1_048_576, 1_048_576)),
        DecoderErrorCode::ResourceLimit
    );
}

#[test]
fn normalized_errors_do_not_echo_attacker_bytes() {
    let mut reader = BoundedReader::new(b"secret-value").unwrap();
    let error = reader
        .read_expected_bytes(b"public-value")
        .expect_err("mismatch");
    assert_eq!(error.code(), DecoderErrorCode::FormatInvalid);
    assert_eq!(error.to_string(), "V3 input format is invalid");
    assert!(!error.to_string().contains("secret-value"));
}
