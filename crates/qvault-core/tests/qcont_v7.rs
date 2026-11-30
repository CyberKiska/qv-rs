use anyhow::Result;
use qvault_core::qcont::{
    parse_qvqcont7_shard, LIFECYCLE_ARTIFACT_FAMILY, LIFECYCLE_QCONT_FORMAT_VERSION,
    LIFECYCLE_QCONT_MAGIC, LIFECYCLE_QCONT_MIN_HEADER_BYTES,
};

#[test]
fn qcont_v7_rejects_predecessor_qvqcont6_format_identifier() -> Result<()> {
    let meta = serde_json::json!({
        "artifactFamily": LIFECYCLE_ARTIFACT_FAMILY,
        "alg": { "fmt": "QVqcont-6" }
    });
    let meta_bytes = serde_json::to_vec(&meta)?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(LIFECYCLE_QCONT_MAGIC);
    bytes.extend_from_slice(&(meta_bytes.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&meta_bytes);
    bytes.resize(LIFECYCLE_QCONT_MIN_HEADER_BYTES, 0);

    let error = parse_qvqcont7_shard(&bytes).unwrap_err();
    assert!(
        error.to_string().contains(&format!(
            "Unsupported shard format: expected {LIFECYCLE_QCONT_FORMAT_VERSION}"
        )),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn qcont_v7_rejects_unknown_artifact_family() -> Result<()> {
    let meta = serde_json::json!({
        "artifactFamily": "legacy-manifest-v2",
        "alg": { "fmt": LIFECYCLE_QCONT_FORMAT_VERSION }
    });
    let meta_bytes = serde_json::to_vec(&meta)?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(LIFECYCLE_QCONT_MAGIC);
    bytes.extend_from_slice(&(meta_bytes.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&meta_bytes);
    bytes.resize(LIFECYCLE_QCONT_MIN_HEADER_BYTES, 0);

    let error = parse_qvqcont7_shard(&bytes).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Unsupported shard artifactFamily"),
        "unexpected error: {error}"
    );
    Ok(())
}
