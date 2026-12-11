use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use serde_json::Value;

use crate::archive_objects::{
    archive_state::read_archive_state,
    ceremony_result::read_ceremony_result,
    custody_cohort::read_custody_cohort,
    package_snapshot::{read_package_snapshot, PackageSnapshotResult},
    participant_set::read_participant_set,
    public_description::read_public_description,
    recovery_closure::{read_recovery_closure, RecoveryClosureResult},
    recovery_route::read_recovery_route,
    ArchiveObjectError, ArchiveObjectErrorCode,
};
use crate::qenc::{read_envelope_frame, QencError, QencErrorCode};

use super::{fail, usize_length, CarrierError, CarrierErrorCode, CarrierResult, Cursor, STATUS};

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QvclEdgeTrace {
    pub path: String,
    pub source: String,
    pub target: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedQvclResult<'a> {
    pub breadth_first_trace: Vec<String>,
    pub conforming_bytes_enabled: bool,
    pub extraction_trace: Vec<QvclEdgeTrace>,
    pub graph_closure_evaluated: bool,
    pub inventory_identity_evaluated: bool,
    pub inventory_records_semantically_validated: bool,
    pub operationally_enabled: bool,
    pub plaintext_release_enabled: bool,
    pub production_eligible: bool,
    pub qvcl: QvclResult<'a>,
    pub records: Vec<VerifiedQvclRecord>,
    pub release_eligible: bool,
    pub status: &'static str,
    pub topological_trace: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedQvclRecord {
    pub reference: Value,
    pub value: Value,
}

#[derive(Clone, Debug)]
struct ParsedRecord {
    expected: Value,
    computed_key: String,
    value: Value,
}

fn map_archive(error: ArchiveObjectError) -> CarrierError {
    CarrierError::new(if error.code() == ArchiveObjectErrorCode::ResourceLimit {
        CarrierErrorCode::ResourceLimit
    } else {
        CarrierErrorCode::FormatInvalid
    })
}

/// Write one in-memory QVCL: the canonical closure and snapshot, then each record after its
/// length. The carrier is verified, every record parsed and every root and dependency joined,
/// before it is returned.
pub fn write_qvcl(closure: &[u8], snapshot: &[u8], records: &[&[u8]]) -> CarrierResult<Vec<u8>> {
    if closure.is_empty() || snapshot.is_empty() || records.iter().any(|record| record.is_empty()) {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let area = records
        .iter()
        .try_fold(0_usize, |sum, record| sum.checked_add(8 + record.len()))
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let total = HEADER_BYTES + closure.len() + snapshot.len() + area;
    if total > LOCAL_MAXIMUM_BYTES {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    let narrow = |value: usize| {
        u32::try_from(value).map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))
    };
    let mut output = Vec::with_capacity(total);
    output.extend_from_slice(b"QVCL");
    output.extend_from_slice(&3_u16.to_be_bytes());
    output.extend_from_slice(&0_u16.to_be_bytes());
    output.extend_from_slice(&narrow(closure.len())?.to_be_bytes());
    output.extend_from_slice(&narrow(snapshot.len())?.to_be_bytes());
    output.extend_from_slice(&narrow(records.len())?.to_be_bytes());
    output.extend_from_slice(&(area as u64).to_be_bytes());
    output.extend_from_slice(closure);
    output.extend_from_slice(snapshot);
    for record in records {
        output.extend_from_slice(&(record.len() as u64).to_be_bytes());
        output.extend_from_slice(record);
    }
    verify_qvcl(&output, || false)?;
    Ok(output)
}

pub fn read_qvcl(bytes: &[u8]) -> CarrierResult<QvclResult<'_>> {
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
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    let total = control_end
        .checked_add(record_area_length)
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if record_count > 4_094
        || record_area_length > 67_141_616
        || control_end > 1_048_576
        || total > WIRE_MAXIMUM_BYTES
    {
        return fail(CarrierErrorCode::ResourceLimit);
    }
    if magic != b"QVCL"
        || generation != 3
        || flags != 0
        || closure_length == 0
        || snapshot_length == 0
        || total != bytes.len() as u64
    {
        return fail(CarrierErrorCode::FormatInvalid);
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
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let inventory = snapshot_value["inventory"]
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if inventory.len() != record_count {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let area_start = reader.offset;
    let mut records = Vec::with_capacity(record_count);
    let mut aggregate = 0_u64;
    for reference in inventory {
        let length = reader.u64()?;
        aggregate = aggregate
            .checked_add(length)
            .ok_or_else(|| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
        if length > 1_048_588 || aggregate > 67_108_864 {
            return fail(CarrierErrorCode::ResourceLimit);
        }
        if length == 0 {
            return fail(CarrierErrorCode::FormatInvalid);
        }
        records.push(QvclRecord {
            bytes: reader.bytes(usize_length(length, 1_048_588)?)?,
            reference: reference.clone(),
        });
    }
    if (reader.offset - area_start) as u64 != record_area_length {
        return fail(CarrierErrorCode::FormatInvalid);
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

fn map_qenc(error: QencError) -> CarrierError {
    CarrierError::new(match error.code() {
        QencErrorCode::Cancelled => CarrierErrorCode::Cancelled,
        QencErrorCode::ResourceLimit => CarrierErrorCode::ResourceLimit,
        QencErrorCode::FormatInvalid | QencErrorCode::UnsupportedSuite => {
            CarrierErrorCode::FormatInvalid
        }
    })
}

fn check_cancelled(cancelled: &mut impl FnMut() -> bool) -> CarrierResult<()> {
    if cancelled() {
        return fail(CarrierErrorCode::Cancelled);
    }
    Ok(())
}

fn reference_key(reference: &Value) -> CarrierResult<String> {
    let object = reference
        .as_object()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if object.len() != 3
        || !object.contains_key("digestAlgorithm")
        || !object.contains_key("digestValue")
        || !object.contains_key("objectType")
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    let algorithm = reference["digestAlgorithm"]
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let digest = reference["digestValue"]
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let object_type = reference["objectType"]
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    if algorithm != "QV-DIGEST-SHA3-512-v1"
        || digest.len() != 128
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        || object_type.is_empty()
        || !object_type.is_ascii()
    {
        return fail(CarrierErrorCode::FormatInvalid);
    }
    Ok(format!("{object_type}\0{algorithm}\0{digest}"))
}

fn identity_key(object_type: &str, digest: &[u8; 64]) -> String {
    format!(
        "{object_type}\0QV-DIGEST-SHA3-512-v1\0{}",
        hex::encode(digest)
    )
}

fn parse_record(record: &QvclRecord<'_>) -> CarrierResult<Option<ParsedRecord>> {
    let object_type = record.reference["objectType"]
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let (computed_key, value) = match object_type {
        "archive-state" => {
            let parsed = read_archive_state(record.bytes).map_err(map_archive)?;
            if parsed.value["operatingProfileId"] != "QV-OPERATING-PERSONAL-BACKUP-v1"
                || !parsed.value["archiveApprovalPolicyRef"].is_null()
                || !parsed.value["governanceRootRef"].is_null()
            {
                return fail(CarrierErrorCode::FormatInvalid);
            }
            (
                identity_key(&parsed.reference.object_type, &parsed.identity_digest),
                parsed.value,
            )
        }
        "custody-ceremony-result" => {
            let parsed = read_ceremony_result(record.bytes)
                .map_err(map_archive)?
                .object;
            (
                identity_key(&parsed.reference.object_type, &parsed.identity_digest),
                parsed.value,
            )
        }
        "custody-cohort" => {
            let parsed = read_custody_cohort(record.bytes)
                .map_err(map_archive)?
                .object;
            (
                identity_key(&parsed.reference.object_type, &parsed.identity_digest),
                parsed.value,
            )
        }
        "envelope" => {
            let parsed = read_envelope_frame(record.bytes, || false).map_err(map_qenc)?;
            (
                identity_key(parsed.identity.object_type, &parsed.identity.digest),
                parsed.document,
            )
        }
        "participant-set" => {
            let parsed = read_participant_set(record.bytes)
                .map_err(map_archive)?
                .object;
            (
                identity_key(&parsed.reference.object_type, &parsed.identity_digest),
                parsed.value,
            )
        }
        "public-description" => {
            let parsed = read_public_description(record.bytes)
                .map_err(map_archive)?
                .object;
            (
                identity_key(&parsed.reference.object_type, &parsed.identity_digest),
                parsed.value,
            )
        }
        "recovery-route" => {
            let parsed = read_recovery_route(record.bytes)
                .map_err(map_archive)?
                .object;
            (
                identity_key(&parsed.reference.object_type, &parsed.identity_digest),
                parsed.value,
            )
        }
        _ => return Ok(None),
    };
    Ok(Some(ParsedRecord {
        expected: record.reference.clone(),
        computed_key,
        value,
    }))
}

fn is_typed_reference_shape(value: &Value) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == 3
            && object.contains_key("digestAlgorithm")
            && object.contains_key("digestValue")
            && object.contains_key("objectType")
    })
}

fn collect_typed_reference_paths(value: &Value, path: &str, output: &mut Vec<String>) {
    if is_typed_reference_shape(value) {
        output.push(path.to_owned());
    } else if let Some(array) = value.as_array() {
        for (index, child) in array.iter().enumerate() {
            collect_typed_reference_paths(child, &format!("{path}/{index}"), output);
        }
    } else if let Some(object) = value.as_object() {
        for (key, child) in object {
            collect_typed_reference_paths(child, &format!("{path}/{key}"), output);
        }
    }
}

fn push_edge(edges: &mut Vec<(String, Value)>, path: String, reference: &Value) {
    if !reference.is_null() {
        edges.push((path, reference.clone()));
    }
}

fn record_edges(record: &ParsedRecord) -> CarrierResult<Vec<(String, Value)>> {
    let object_type = record.expected["objectType"]
        .as_str()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let value = &record.value;
    let mut edges = Vec::new();
    match object_type {
        "archive-state" => {
            for field in [
                "envelopeRef",
                "payloadRef",
                "publicDescriptionRef",
                "representationManifestRef",
            ] {
                push_edge(&mut edges, format!("/{field}"), &value[field]);
            }
        }
        "custody-ceremony-result" => {
            for field in [
                "actorAuthenticationKeyRef",
                "participantSetRef",
                "predecessorCohortRef",
                "recoveryRouteRef",
                "stateRef",
            ] {
                push_edge(&mut edges, format!("/{field}"), &value[field]);
            }
        }
        "custody-cohort" => {
            for field in [
                "ceremonyResultRef",
                "participantSetRef",
                "recoveryRouteRef",
                "stateRef",
            ] {
                push_edge(&mut edges, format!("/{field}"), &value[field]);
            }
        }
        "envelope" => {
            push_edge(
                &mut edges,
                "/manifest/payloadRef".to_owned(),
                &value["manifest"]["payloadRef"],
            );
            let slots = value["manifest"]["slots"]
                .as_array()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            for (index, slot) in slots.iter().enumerate() {
                if slot["slotKind"] == "ml-kem-recipient" {
                    for field in ["recipientAcceptanceKeyRef", "recipientKeyRef"] {
                        push_edge(
                            &mut edges,
                            format!("/manifest/slots/{index}/{field}"),
                            &slot[field],
                        );
                    }
                } else {
                    push_edge(
                        &mut edges,
                        format!("/manifest/slots/{index}/recoveryRouteRef"),
                        &slot["recoveryRouteRef"],
                    );
                }
            }
        }
        "participant-set" => {
            let participants = value["participants"]
                .as_array()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            for (index, participant) in participants.iter().enumerate() {
                push_edge(
                    &mut edges,
                    format!("/participants/{index}/authenticationKeyRef"),
                    &participant["authenticationKeyRef"],
                );
            }
        }
        "public-description" | "recovery-route" => {}
        _ => return fail(CarrierErrorCode::ContextMismatch),
    }
    let allowed: HashSet<_> = edges.iter().map(|(path, _)| path.as_str()).collect();
    let mut actual = Vec::new();
    collect_typed_reference_paths(value, "", &mut actual);
    if actual.iter().any(|path| !allowed.contains(path.as_str())) {
        return fail(CarrierErrorCode::ContextMismatch);
    }
    let mut seen = HashSet::new();
    let mut unique = Vec::with_capacity(edges.len());
    for edge in edges {
        if seen.insert(reference_key(&edge.1)?) {
            unique.push(edge);
        }
    }
    Ok(unique)
}

pub fn verify_qvcl(
    bytes: &[u8],
    mut cancelled: impl FnMut() -> bool,
) -> CarrierResult<VerifiedQvclResult<'_>> {
    check_cancelled(&mut cancelled)?;
    let qvcl = read_qvcl(bytes)?;
    let mut records = Vec::with_capacity(qvcl.records.len());
    let mut unknown = false;
    for record in &qvcl.records {
        check_cancelled(&mut cancelled)?;
        if let Some(parsed) = parse_record(record)? {
            records.push(parsed);
        } else {
            unknown = true;
        }
    }
    for record in &records {
        check_cancelled(&mut cancelled)?;
        if reference_key(&record.expected)? != record.computed_key {
            return fail(CarrierErrorCode::FixityFailed);
        }
    }
    if unknown {
        return fail(CarrierErrorCode::ContextMismatch);
    }

    let inventory: BTreeMap<_, _> = records
        .iter()
        .map(|record| Ok((reference_key(&record.expected)?, record)))
        .collect::<CarrierResult<_>>()?;
    let registered: HashSet<_> = [
        "archive-state",
        "custody-ceremony-result",
        "custody-cohort",
        "envelope",
        "participant-set",
        "public-description",
        "recovery-route",
    ]
    .into_iter()
    .collect();
    let terminals: HashSet<_> = ["immutable-payload", "public-key"].into_iter().collect();
    let forbidden: HashSet<_> = [
        "archive-package-snapshot",
        "recovery-closure",
        "representation-entry",
    ]
    .into_iter()
    .collect();
    let mut complete_edges = BTreeMap::<String, Vec<String>>::new();
    let mut extraction_trace = Vec::new();
    for record in &records {
        check_cancelled(&mut cancelled)?;
        let source = reference_key(&record.expected)?;
        let mut inventory_edges = Vec::new();
        for (path, target) in record_edges(record)? {
            check_cancelled(&mut cancelled)?;
            let target_key = reference_key(&target)?;
            // This is the sole deferred private terminal. The state schema and
            // identity were checked before any edge was followed.
            let deferred_manifest = target["objectType"] == "representation-manifest"
                && record.expected["objectType"] == "archive-state"
                && path == "/representationManifestRef";
            extraction_trace.push(QvclEdgeTrace {
                path,
                source: source.clone(),
                target: target_key.clone(),
            });
            let object_type = target["objectType"]
                .as_str()
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
            if forbidden.contains(object_type) {
                return fail(CarrierErrorCode::ContextMismatch);
            }
            if inventory.contains_key(&target_key) {
                inventory_edges.push(target_key);
            } else if deferred_manifest || terminals.contains(object_type) {
                // Registered reader and path establish exact terminal location eligibility.
            } else if registered.contains(object_type) {
                return fail(CarrierErrorCode::FixityFailed);
            } else {
                return fail(CarrierErrorCode::ContextMismatch);
            }
        }
        inventory_edges.sort();
        complete_edges.insert(source, inventory_edges);
    }

    let roots = qvcl.closure.object.value["requiredRoots"]
        .as_array()
        .ok_or_else(|| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    let mut queue: VecDeque<String> = roots
        .iter()
        .map(|root| reference_key(&root["reference"]))
        .collect::<CarrierResult<_>>()?;
    let mut visited = BTreeSet::new();
    let mut breadth_first_trace = Vec::new();
    while let Some(current) = queue.pop_front() {
        check_cancelled(&mut cancelled)?;
        if !inventory.contains_key(&current) {
            return fail(CarrierErrorCode::FixityFailed);
        }
        if !visited.insert(current.clone()) {
            continue;
        }
        breadth_first_trace.push(current.clone());
        for dependency in &complete_edges[&current] {
            if !visited.contains(dependency) {
                queue.push_back(dependency.clone());
            }
        }
    }
    if visited.len() != inventory.len() {
        return fail(CarrierErrorCode::FixityFailed);
    }

    let mut indegree: BTreeMap<_, usize> = inventory.keys().map(|key| (key.clone(), 0)).collect();
    for dependencies in complete_edges.values() {
        for dependency in dependencies {
            *indegree
                .get_mut(dependency)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FixityFailed))? += 1;
        }
    }
    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(key, _)| key.clone())
        .collect();
    let mut topological_trace = Vec::new();
    while let Some(current) = ready.pop_first() {
        check_cancelled(&mut cancelled)?;
        topological_trace.push(current.clone());
        for dependency in &complete_edges[&current] {
            let count = indegree
                .get_mut(dependency)
                .ok_or_else(|| CarrierError::new(CarrierErrorCode::FixityFailed))?;
            *count -= 1;
            if *count == 0 {
                ready.insert(dependency.clone());
            }
        }
    }
    if topological_trace.len() != inventory.len() {
        return fail(CarrierErrorCode::ContextMismatch);
    }
    Ok(VerifiedQvclResult {
        breadth_first_trace,
        conforming_bytes_enabled: false,
        extraction_trace,
        graph_closure_evaluated: true,
        inventory_identity_evaluated: true,
        inventory_records_semantically_validated: true,
        operationally_enabled: false,
        plaintext_release_enabled: false,
        production_eligible: false,
        qvcl,
        records: records
            .iter()
            .map(|record| VerifiedQvclRecord {
                reference: record.expected.clone(),
                value: record.value.clone(),
            })
            .collect(),
        release_eligible: false,
        status: STATUS,
        topological_trace,
    })
}
