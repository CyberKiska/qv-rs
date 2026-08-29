use crate::v3::archive_objects::{
    package_snapshot::{read_package_snapshot, PackageSnapshotResult},
    recovery_closure::{read_recovery_closure, RecoveryClosureResult},
    ArchiveObjectError, ArchiveObjectErrorCode,
};

use super::{fail, usize_length, Cursor, M2Error, M2ErrorCode, M2Result, STATUS};

pub const HEADER_BYTES: usize = 28;
pub const WIRE_MAXIMUM_BYTES: u64 = 68_190_192;
pub const LOCAL_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvclRecord<'a> {
    pub bytes: &'a [u8],
    pub reference: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvclResult<'a> {
    pub aggregate_object_bytes: u64,
    pub closure: RecoveryClosureResult,
    pub conforming_bytes_enabled: bool,
    pub graph_closure_evaluated: bool,
    pub inventory_identity_evaluated: bool,
    pub inventory_records_semantically_validated: bool,
    pub operationally_enabled: bool,
    pub production_eligible: bool,
    pub records: Vec<QvclRecord<'a>>,
    pub release_eligible: bool,
    pub snapshot: PackageSnapshotResult,
    pub standalone_framing_validated: bool,
    pub status: &'static str,
}

fn map_archive(error: ArchiveObjectError) -> M2Error {
    M2Error::new(if error.code() == ArchiveObjectErrorCode::ResourceLimit {
        M2ErrorCode::ResourceLimit
    } else {
        M2ErrorCode::FormatInvalid
    })
}

pub fn read_qvcl(bytes: &[u8]) -> M2Result<QvclResult<'_>> {
    let mut reader = Cursor::new(bytes, LOCAL_MAXIMUM_BYTES)?;
    let magic = reader.bytes(4)?;
    let generation = reader.u16()?;
    let flags = reader.u16()?;
    let closure_length = reader.u32()? as usize;
    let snapshot_length = reader.u32()? as usize;
    let record_count = reader.u32()? as usize;
    let record_area_length = reader.u64()?;
    let control_end = (HEADER_BYTES as u64)
        .checked_add(closure_length as u64)
        .and_then(|value| value.checked_add(snapshot_length as u64))
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    let total = control_end
        .checked_add(record_area_length)
        .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
    if record_count > 4_094
        || record_area_length > 67_141_616
        || control_end > 1_048_576
        || total > WIRE_MAXIMUM_BYTES
    {
        return fail(M2ErrorCode::ResourceLimit);
    }
    if magic != b"QVCL"
        || generation != 3
        || flags != 0
        || closure_length == 0
        || snapshot_length == 0
        || total != bytes.len() as u64
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let closure_bytes = reader.bytes(closure_length)?;
    let snapshot_bytes = reader.bytes(snapshot_length)?;
    let closure = read_recovery_closure(closure_bytes).map_err(map_archive)?;
    let snapshot = read_package_snapshot(snapshot_bytes).map_err(map_archive)?;
    let closure_value = &closure.object.value;
    let snapshot_value = &snapshot.object.value;
    if snapshot_value["snapshotStage"] != "pre-acceptance"
        || snapshot_value["snapshotProfileId"] != "QV-PACKAGE-SNAPSHOT-PRE-ACCEPTANCE-v1"
        || !snapshot_value["predecessorSnapshotRef"].is_null()
        || closure_value["dependencies"] != snapshot_value["inventory"]
        || closure_value["requiredRoots"] != snapshot_value["criticalRoots"]
    {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let inventory = snapshot_value["inventory"]
        .as_array()
        .ok_or_else(|| M2Error::new(M2ErrorCode::FormatInvalid))?;
    if inventory.len() != record_count {
        return fail(M2ErrorCode::FormatInvalid);
    }
    let area_start = reader.offset;
    let mut records = Vec::with_capacity(record_count);
    let mut aggregate = 0_u64;
    for reference in inventory {
        let length = reader.u64()?;
        aggregate = aggregate
            .checked_add(length)
            .ok_or_else(|| M2Error::new(M2ErrorCode::ResourceLimit))?;
        if length > 1_048_588 || aggregate > 67_108_864 {
            return fail(M2ErrorCode::ResourceLimit);
        }
        if length == 0 {
            return fail(M2ErrorCode::FormatInvalid);
        }
        records.push(QvclRecord {
            bytes: reader.bytes(usize_length(length, 1_048_588)?)?,
            reference: reference.clone(),
        });
    }
    if (reader.offset - area_start) as u64 != record_area_length {
        return fail(M2ErrorCode::FormatInvalid);
    }
    reader.exhausted()?;
    Ok(QvclResult {
        aggregate_object_bytes: aggregate,
        closure,
        conforming_bytes_enabled: false,
        graph_closure_evaluated: false,
        inventory_identity_evaluated: false,
        inventory_records_semantically_validated: false,
        operationally_enabled: false,
        production_eligible: false,
        records,
        release_eligible: false,
        snapshot,
        standalone_framing_validated: true,
        status: STATUS,
    })
}
