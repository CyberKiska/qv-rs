use qvault_core::v3::format::{
    assert_closed_object, assert_supported_generation, assert_supported_suite,
    decode_canonical_json, DecoderErrorCode, DecoderResult, JsonDecoderLimits,
};

fn code<T>(result: DecoderResult<T>) -> DecoderErrorCode {
    match result {
        Ok(_) => panic!("operation must fail"),
        Err(error) => error.code(),
    }
}

#[test]
fn accepts_exact_rfc8785_utf16_key_order_and_safe_integers() {
    let input = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{0080}\":\"Control\",\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"דּ\":\"Hebrew Letter Dalet With Dagesh\"}";
    let decoded = decode_canonical_json(input.as_bytes(), JsonDecoderLimits::default()).unwrap();
    assert_eq!(decoded.canonical_bytes, input.as_bytes());
    assert_eq!(decoded.value["😀"], "Emoji: Grinning Face");
    assert_eq!(decoded.metrics.maximum_depth, 1);
    assert_eq!(decoded.metrics.object_member_count, 7);
    assert_eq!(decoded.metrics.string_count, 14);

    let safe = br#"{"value":9007199254740991}"#;
    assert!(decode_canonical_json(safe, JsonDecoderLimits::default()).is_ok());
}

#[test]
fn rejects_duplicate_invalid_utf8_noncanonical_and_unsafe_numbers() {
    let inputs: &[&[u8]] = &[
        br#"{"a":1,"a":2}"#,
        br#"{"a":1,"\u0061":2}"#,
        br#"{ "a":1}"#,
        br#"{"b":2,"a":1}"#,
        br#"{"a":1.0}"#,
        br#"{"a":1e0}"#,
        br#"{"a":-0}"#,
        br#"{"a":-1}"#,
        br#"{"a":9007199254740992}"#,
        br#"{"a":"\u0061"}"#,
        br#"{"a":"\/"}"#,
        br#"{"a":1}true"#,
        &[0x7b, 0x22, 0x61, 0x22, 0x3a, 0xff, 0x7d],
        &[0xef, 0xbb, 0xbf, 0x7b, 0x7d],
    ];
    for input in inputs {
        assert_eq!(
            code(decode_canonical_json(input, JsonDecoderLimits::default())),
            DecoderErrorCode::FormatInvalid,
            "input={input:?}"
        );
    }
}

#[test]
fn enforces_all_json_resource_limits_at_the_parse_boundary() {
    let defaults = JsonDecoderLimits::default();
    let cases: &[(&[u8], JsonDecoderLimits)] = &[
        (
            br#"{}"#,
            JsonDecoderLimits {
                maximum_bytes: 1,
                ..defaults
            },
        ),
        (
            br#"[[[]]]"#,
            JsonDecoderLimits {
                maximum_depth: 2,
                ..defaults
            },
        ),
        (
            br#"{"a":1,"b":2}"#,
            JsonDecoderLimits {
                maximum_object_members: 1,
                ..defaults
            },
        ),
        (
            br#"[1,2]"#,
            JsonDecoderLimits {
                maximum_array_items: 1,
                ..defaults
            },
        ),
        (
            "{\"a\":\"é\"}".as_bytes(),
            JsonDecoderLimits {
                maximum_string_utf8_bytes: 1,
                ..defaults
            },
        ),
    ];
    for (input, limits) in cases {
        assert_eq!(
            code(decode_canonical_json(input, *limits)),
            DecoderErrorCode::ResourceLimit
        );
    }
    assert!(decode_canonical_json(
        br#"[[[]]]"#,
        JsonDecoderLimits {
            maximum_depth: 3,
            ..defaults
        }
    )
    .is_ok());
}

#[test]
fn closed_fields_generation_and_suite_preserve_normalized_classes() {
    let decoded = decode_canonical_json(
        br#"{"schema":"example/v3","suite":"suite-1","version":3}"#,
        JsonDecoderLimits::default(),
    )
    .unwrap();
    assert_closed_object(&decoded.value, &["schema", "suite", "version"], &[]).unwrap();
    assert_supported_generation(&decoded.value, "example/v3", 3).unwrap();
    assert_supported_suite(&decoded.value["suite"], "suite-1").unwrap();

    let mut unknown = decoded.value.clone();
    unknown["unknown"] = serde_json::Value::String("secret-value".to_owned());
    assert_eq!(
        code(assert_closed_object(
            &unknown,
            &["schema", "suite", "version"],
            &[]
        )),
        DecoderErrorCode::FormatInvalid
    );
    assert_eq!(
        code(assert_supported_generation(&decoded.value, "example/v4", 4)),
        DecoderErrorCode::UnsupportedGeneration
    );
    assert_eq!(
        code(assert_supported_suite(&decoded.value["suite"], "suite-2")),
        DecoderErrorCode::UnsupportedSuite
    );
}
