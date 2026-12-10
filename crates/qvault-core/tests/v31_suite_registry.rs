use qvault_core::v3::m2::{read_qvcs_structure, seal_qvcs_for_suite, M2ErrorCode};
use qvault_core::v3::suite_registry::{
    admit, admit_operation, Selector, Suite, ROWS, SEALED_1, SEALED_2,
};
use serde_json::Value;

#[test]
fn registry_copy_matches_every_dispatch_entry_and_refusal() {
    let source: Value =
        serde_json::from_str(include_str!("data/archive-agility/suite-registry-v2.json")).unwrap();
    let rows = source["rows"].as_array().unwrap();
    assert_eq!(ROWS.len(), rows.len());
    for (row, source) in ROWS.iter().zip(rows) {
        assert_eq!(row.id, source["id"]);
        assert_eq!(row.family, source["family"]);
        assert_eq!(row.code.map(u64::from), source["code"].as_u64());
        assert_eq!(row.rank as u64, source["rank"]);
        assert_eq!(row.lifecycle, source["lifecycle"]);
        assert_eq!(serde_json::json!(row.operations), source["operations"]);
        assert_eq!(
            row.header_bytes.map(|n| n as u64),
            source["geometry"]["headerBytes"].as_u64()
        );
    }
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("data/archive-agility/suite-refusals.json")).unwrap();
    for item in cases {
        let family = item["family"].as_str().unwrap();
        let op = item["operation"].as_str().unwrap();
        let error = if item["syntheticRetired"] == true {
            let fixture = Suite {
                family: "test",
                lifecycle: "retired",
                operations: &["open"],
                ..SEALED_1
            };
            assert!(admit_operation(&fixture, "open", None).is_ok());
            admit_operation(&fixture, op, None).unwrap_err()
        } else {
            let selector = match item["selector"].as_str() {
                Some(id) => Selector::Id(id),
                None => Selector::Code(item["selector"].as_u64().unwrap().try_into().unwrap()),
            };
            admit(family, selector, op, None).unwrap_err()
        };
        assert_eq!(error, item["detail"]);
    }
}

#[test]
fn suite_two_is_refused_before_geometry_and_creator_rng() {
    for header in [SEALED_1, SEALED_2] {
        let mut bytes = vec![0; header.header_bytes.unwrap() + (1 << 20) + 24];
        bytes[..4].copy_from_slice(b"QVCS");
        bytes[4..6].copy_from_slice(&3u16.to_be_bytes());
        bytes[8..10].copy_from_slice(&2u16.to_be_bytes());
        bytes[10..12].copy_from_slice(&3u16.to_be_bytes());
        bytes[12..16].copy_from_slice(&1u32.to_be_bytes());
        bytes[16..20].copy_from_slice(&(1u32 << 20).to_be_bytes());
        bytes[20..28].copy_from_slice(&(1u64 << 20).to_be_bytes());
        bytes[28..36].copy_from_slice(&((1u64 << 20) + 24).to_be_bytes());
        let err = read_qvcs_structure(&bytes).err().unwrap();
        assert_eq!(err.code(), M2ErrorCode::UnsupportedSuite);
        assert_eq!(err.detail(), Some("provider-unavailable"));
    }
    let err = seal_qvcs_for_suite(
        SEALED_2.id,
        &[],
        &[],
        None,
        |_| panic!("RNG called"),
        || false,
    )
    .unwrap_err();
    assert_eq!(err.detail(), Some("provider-unavailable"));
}
