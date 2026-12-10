//! Physical single-entry transaction. Scratch never holds raw source bytes.
use super::super::v3_fs::publish_stream;
use super::super::v3_restore::unix::large::{anonymous_file, SpoolPool};
use super::*;
use qvault_core::v3::create::{
    create_streamed_sealed_cohort, create_streamed_transparent_cohort, MAXIMUM_STREAMED_ENTRY,
};
use qvault_core::v3::kit_check::check_streamed_kit;
use qvault_core::v3::m2::{
    large_sealed_carrier_bytes, read_qvcs_structure_source, sha3_512_source, verify_qvct_source,
    ByteSourceError, ExploratoryImmutableByteSource, LargeRecoveryAdmission, LARGE_CARRIER_BYTES,
};
use std::io::{self, BufWriter, Write};

#[derive(Clone, Copy)]
struct Capsule<'a> {
    prefix: &'a [u8],
    file: &'a File,
    bytes: u64,
}

impl ExploratoryImmutableByteSource for Capsule<'_> {
    fn total_byte_length(&self) -> u64 {
        self.prefix.len() as u64 + self.bytes
    }
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        let start = self.prefix.len() as u64;
        if offset > self.total_byte_length() {
            return Err(ByteSourceError);
        }
        let total = (self.total_byte_length() - offset).min(output.len() as u64) as usize;
        let prefix_bytes = (start.saturating_sub(offset)).min(total as u64) as usize;
        if prefix_bytes != 0 {
            output[..prefix_bytes]
                .copy_from_slice(&self.prefix[offset as usize..offset as usize + prefix_bytes]);
        }
        if prefix_bytes < total {
            self.file
                .read_exact_at(
                    &mut output[prefix_bytes..total],
                    offset + prefix_bytes as u64 - start,
                )
                .map_err(|_| ByteSourceError)?;
        }
        Ok(total)
    }
}

fn copy(mut capsule: Capsule<'_>, mut output: &File) -> io::Result<()> {
    let mut buffer = Zeroizing::new(vec![0; 1_048_576]);
    let mut offset = 0;
    while offset < capsule.total_byte_length() {
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = capsule
            .read_at(offset, &mut buffer)
            .map_err(io::Error::other)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        output.write_all(&buffer[..n])?;
        offset += n as u64;
    }
    Ok(())
}

fn check_selection(
    capsules: &[Capsule<'_>],
    selected: &[usize],
    expected: &EntryFingerprint,
    intent: &RecoveryIntent,
    directory: &File,
    key: Option<&SeedKey>,
) -> Result<bool> {
    let mut sources: Vec<_> = selected.iter().map(|i| capsules[*i]).collect();
    let admission = LargeRecoveryAdmission::from_lengths(
        &sources
            .iter()
            .map(|s| s.total_byte_length())
            .collect::<Vec<_>>(),
    )?;
    let pool = SpoolPool::preflight(directory.try_clone()?, admission, false)?;
    let mut refs: Vec<_> = sources
        .iter_mut()
        .map(|s| s as &mut dyn ExploratoryImmutableByteSource)
        .collect();
    Ok(check_streamed_kit(
        &mut refs,
        intent,
        expected,
        admission,
        key,
        || pool.create(),
        cancelled,
    )? && pool.empty())
}

pub(super) struct Admitted {
    source: File,
    identity: FileIdentity,
    directory: File,
    geometry: (u8, u8),
}

pub(super) fn preflight(
    source_path: &Path,
    parents: &[&OutputParent],
    pins: &[(&OutputParent, OsString)],
    key_output: Option<(&OutputParent, &OsString)>,
    floor: u16,
    geometry: (u8, u8),
) -> Result<Admitted> {
    let (source, identity) = open_regular(source_path, "source", u64::MAX)?;
    let length = identity.length;
    if length > MAXIMUM_STREAMED_ENTRY {
        return Err(refuse("resource-limit: source exceeds 1,000,000,000 bytes"));
    }
    let held_parent = |parent: &OutputParent| -> Result<File> {
        let dir = qvault_directory::directory_path(&parent.requested)?;
        if !parent.matches(&dir.metadata()?)
            || dir.metadata()?.uid() != qvault_directory::effective_user_id()
            || dir.metadata()?.mode() & 0o777 != 0o700
        {
            return Err(refuse("output: private directory changed"));
        }
        Ok(dir)
    };
    // Two MiB of overhead covers the canonical manifest/header and all per-MiB tags.
    // Each capsule additionally reserves two MiB for its bounded cohort controls.
    let payload_bound = length + 2 * 1_048_576;
    let n = u64::from(geometry.1);
    let fragment_bound = 36 + 4096 * payload_bound.div_ceil(4096 * u64::from(geometry.0));
    let inner_bound = fragment_bound + 2 * 1_048_576;
    let carrier_bound = match key_output {
        Some(_) => large_sealed_carrier_bytes(inner_bound, floor)?,
        None => inner_bound,
    };
    let sealed_scratch = if key_output.is_some() {
        n * carrier_bound
    } else {
        0
    };
    let full = LargeRecoveryAdmission::from_lengths(&vec![carrier_bound; usize::from(geometry.1)])?;
    let required = sealed_scratch
        + payload_bound
        + n * fragment_bound
        + n * carrier_bound
        + full.required_free_bytes(false);
    for parent in parents {
        if qvault_directory::available_bytes(&held_parent(parent)?)? < required {
            return Err(refuse("resource-limit: insufficient creator disk space"));
        }
    }
    let mut destinations = pins.to_vec();
    if let Some((parent, name)) = key_output {
        let mut reference = name.clone();
        reference.push(".public-ref.json");
        destinations.push((parent, name.clone()));
        destinations.push((parent, reference));
    }
    for (parent, pin) in destinations {
        let dir = held_parent(parent)?;
        if qvault_directory::available_bytes(&dir)? < 4096 {
            return Err(refuse("resource-limit: insufficient control output space"));
        }
        match fs::symlink_metadata(parent.requested.join(&pin)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(refuse(
                    "output: control destination already exists or is unusable",
                ))
            }
        }
    }
    let directory = held_parent(parents[0])?;
    Ok(Admitted {
        source,
        identity,
        directory,
        geometry,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn create(
    admitted: Admitted,
    profile: &str,
    mode: Mode,
    entry: &(&str, Option<&str>, PathBuf),
    parents: &[&OutputParent],
    pins: &[(&OutputParent, OsString)],
    checks: &mut Checks<'_>,
    outputs: &mut Outputs,
    readback: &mut [u64; 2],
    key: Option<(&OwnerKey<'_>, u16)>,
) -> Result<()> {
    let Admitted {
        mut source,
        identity: id,
        directory,
        geometry: (threshold, count),
    } = admitted;
    let (name, media, source_path) = entry;
    let length = id.length;
    let mut payload = anonymous_file(&directory)?;
    let count = usize::from(count);
    let stores = || -> Result<Vec<File>> {
        (0..count)
            .map(|_| Ok(anonymous_file(&directory)?))
            .collect()
    };
    let mut fragments = stores()?;
    let owner = key.map(|(k, _)| k.unlock()).transpose()?;
    let random = |out: &mut [u8]| {
        getrandom::fill(out).map_err(|_| M2Error::new(M2ErrorCode::ProviderFailure))
    };
    let (prefixes, files, recovery_intent, entry_digest) =
        if let (Some(owner), Some((_, floor))) = (&owner, key) {
            let mut carriers = stores()?;
            let kit = create_streamed_sealed_cohort(
                threshold,
                name,
                *media,
                length,
                &mut source,
                &mut payload,
                &mut fragments,
                &mut carriers,
                &vec![owner.public_key(); count],
                floor,
                random,
                cancelled,
            )?;
            drop(fragments);
            (
                vec![Zeroizing::new(Vec::new()); count],
                carriers,
                kit.recovery_intent,
                kit.entry_digest,
            )
        } else {
            let mut writers: Vec<_> = fragments
                .iter()
                .map(|f| BufWriter::with_capacity(1_048_576, f))
                .collect();
            let kit = create_streamed_transparent_cohort(
                profile,
                threshold,
                name,
                *media,
                length,
                &mut source,
                &mut payload,
                &mut writers,
                random,
                cancelled,
            )?;
            for writer in &mut writers {
                writer.flush()?;
            }
            drop(writers);
            for fragment in &fragments {
                if fragment.metadata()?.len() != kit.fragment_length {
                    return Err(refuse("fragment readback mismatch"));
                }
            }
            (
                kit.prefixes,
                fragments,
                kit.recovery_intent,
                kit.entry_digest,
            )
        };
    drop(payload);
    let expected = EntryFingerprint::from_digest(name, *media, length, entry_digest);
    let intent = RecoveryIntent::from_canonical_json(&recovery_intent, cancelled)?;
    let revalidate = |held: Option<&File>| -> Result<()> {
        let (_, named) = open_regular(source_path, "source", MAXIMUM_STREAMED_ENTRY)?;
        if named != id
            || held
                .map(File::metadata)
                .transpose()?
                .is_some_and(|m| FileIdentity::of(&m) != id)
        {
            return Err(refuse("source changed"));
        }
        Ok(())
    };
    let mut capsules = Vec::with_capacity(count);
    for (prefix, file) in prefixes.iter().zip(&files) {
        capsules.push(Capsule {
            prefix,
            file,
            bytes: file.metadata()?.len(),
        });
    }
    if mode == Mode::Threshold {
        for subset in &checks.plan.subsets {
            if !check_selection(
                &capsules,
                subset,
                &expected,
                &intent,
                &directory,
                owner.as_ref(),
            )? {
                return Err(refuse("creator subset check failed"));
            }
        }
    }
    if !check_selection(
        &capsules,
        &(0..count).collect::<Vec<_>>(),
        &expected,
        &intent,
        &directory,
        owner.as_ref(),
    )? {
        return Err(refuse("creator self-check failed"));
    }
    revalidate(Some(&source))?;
    let protected = match (&owner, key) {
        (Some(owner), Some((key, _))) => Some(Zeroizing::new(seal_ml_kem_1024_seed_backup(
            owner.seed(),
            key.secret,
        )?)),
        _ => None,
    };
    drop(owner);
    let held = if key.is_some() {
        drop(source);
        None
    } else {
        Some(source)
    };
    let verify = |source: &mut Capsule<'_>, admission| -> M2Result<()> {
        if key.is_some() {
            read_qvcs_structure_source(source, cancelled)?;
        } else {
            verify_qvct_source(source, admission, cancelled)?;
        }
        Ok(())
    };
    let admission = LargeRecoveryAdmission::from_lengths(
        &capsules
            .iter()
            .map(|s| s.total_byte_length())
            .collect::<Vec<_>>(),
    )?;
    let mut delivered_files = Vec::with_capacity(count);
    let mut identities = Vec::with_capacity(count);
    for (i, mut capsule) in capsules.into_iter().enumerate() {
        revalidate(held.as_ref())?;
        let hash = sha3_512_source(&mut capsule, &mut cancelled)?;
        let name = OsString::from(format!(
            "{}.{}",
            uuid_v4()?,
            if key.is_some() { "qvcs" } else { "qvct" }
        ));
        let parent = parents[i.min(parents.len() - 1)];
        let published = publish_stream(parent, &name, |file| {
            copy(capsule, file)?;
            let mut staged = Capsule {
                prefix: &[],
                file,
                bytes: file.metadata()?.len(),
            };
            if sha3_512_source(&mut staged, &mut cancelled).map_err(io::Error::other)? != hash {
                return Err(io::ErrorKind::InvalidData.into());
            }
            verify(&mut staged, admission).map_err(io::Error::other)?;
            Ok(())
        });
        outputs.0.push(published.report("capsule"));
        if !published.complete() {
            return Err(refuse("capsule output incomplete"));
        }
        let (file, id) = open_regular(
            &published.output_path,
            "delivered capsule",
            LARGE_CARRIER_BYTES,
        )?;
        let mut delivered = Capsule {
            prefix: &[],
            file: &file,
            bytes: id.length,
        };
        if sha3_512_source(&mut delivered, &mut cancelled)? != hash {
            return Err(refuse("capsule readback mismatch"));
        }
        verify(&mut delivered, admission)?;
        *readback = [readback[0] + 1, readback[1] + 1];
        identities.push((published.output_path, id));
        delivered_files.push(file);
    }
    drop(files);
    drop(prefixes);
    revalidate(held.as_ref())?;
    let delivered_key = match (key, protected) {
        (Some((key, _)), Some(protected)) => {
            let path = key.publish(outputs, &protected)?;
            outputs.pins(pins, &recovery_intent)?;
            Some(key.reopen(&path, &protected)?)
        }
        _ => {
            outputs.pins(pins, &recovery_intent)?;
            None
        }
    };
    let delivered: Vec<_> = delivered_files
        .iter()
        .zip(&identities)
        .map(|(file, (_, id))| Capsule {
            prefix: &[],
            file,
            bytes: id.length,
        })
        .collect();
    if !checks.run(|subset| {
        check_selection(
            &delivered,
            subset,
            &expected,
            &intent,
            &directory,
            delivered_key.as_ref(),
        )
    })? {
        return Err(refuse("delivery check failed"));
    }
    for (path, id) in &identities {
        if open_regular(path, "delivered capsule", LARGE_CARRIER_BYTES)?.1 != *id {
            return Err(refuse("delivered capsule changed"));
        }
    }
    revalidate(held.as_ref())
}
