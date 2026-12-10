//! Physical single-entry transaction. Scratch never holds raw source bytes.
use super::super::v3_fs::publish_stream;
use super::super::v3_restore::unix::large::{anonymous_file, SpoolPool};
use super::*;
use qvault_core::v3::create::{create_streamed_transparent_kit, MAXIMUM_STREAMED_ENTRY};
use qvault_core::v3::kit_check::check_streamed_transparent_kit;
use qvault_core::v3::m2::{
    sha3_512_source, verify_qvct_source, ByteSourceError, ExploratoryImmutableByteSource,
    LargeRecoveryAdmission, LARGE_CARRIER_BYTES,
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
    Ok(check_streamed_transparent_kit(
        &mut refs,
        intent,
        expected,
        admission,
        || pool.create(),
        cancelled,
    )? && pool.empty())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn create(
    profile: &str,
    mode: Mode,
    entry: &(&str, Option<&str>, PathBuf),
    parents: &[&OutputParent],
    pins: &[(&OutputParent, OsString)],
    checks: &mut Checks<'_>,
    outputs: &mut Outputs,
    readback: &mut [u64; 2],
) -> Result<()> {
    let (name, media, source_path) = entry;
    let (mut source, id) = open_regular(source_path, "source", u64::MAX)?;
    if id.length > MAXIMUM_STREAMED_ENTRY {
        return Err(refuse("resource-limit: source exceeds 1,000,000,000 bytes"));
    }
    let length = id.length;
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
    let fragment_bound = 36 + 4096 * payload_bound.div_ceil(8192);
    let carrier_bound = fragment_bound + 2 * 1_048_576;
    let full = LargeRecoveryAdmission::from_lengths(&[carrier_bound; 3])?;
    let required =
        payload_bound + 3 * fragment_bound + 3 * carrier_bound + full.required_free_bytes(false);
    for parent in parents {
        if qvault_directory::available_bytes(&held_parent(parent)?)? < required {
            return Err(refuse("resource-limit: insufficient creator disk space"));
        }
    }
    for (parent, pin) in pins {
        let dir = held_parent(parent)?;
        if qvault_directory::available_bytes(&dir)? < 4096 {
            return Err(refuse("resource-limit: insufficient pin space"));
        }
        match fs::symlink_metadata(parent.requested.join(pin)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(refuse(
                    "output: pin destination already exists or is unusable",
                ))
            }
        }
    }
    let directory = held_parent(parents[0])?;
    let mut payload = anonymous_file(&directory)?;
    let fragments = [
        anonymous_file(&directory)?,
        anonymous_file(&directory)?,
        anonymous_file(&directory)?,
    ];
    let mut writers = fragments
        .each_ref()
        .map(|f| BufWriter::with_capacity(1_048_576, f));
    let kit = create_streamed_transparent_kit(
        profile,
        name,
        *media,
        length,
        &mut source,
        &mut payload,
        &mut writers,
        |out| getrandom::fill(out).map_err(|_| M2Error::new(M2ErrorCode::ProviderFailure)),
        cancelled,
    )?;
    for writer in &mut writers {
        writer.flush()?;
    }
    drop(writers);
    drop(payload);
    let expected = EntryFingerprint::from_digest(name, *media, length, kit.entry_digest);
    let intent = RecoveryIntent::from_canonical_json(&kit.recovery_intent, cancelled)?;
    let revalidate = || -> Result<()> {
        let (_, named) = open_regular(source_path, "source", MAXIMUM_STREAMED_ENTRY)?;
        if named != id || FileIdentity::of(&source.metadata()?) != id {
            return Err(refuse("source changed"));
        }
        Ok(())
    };
    let mut capsules = Vec::with_capacity(3);
    for (prefix, file) in kit.prefixes.iter().zip(&fragments) {
        if file.metadata()?.len() != kit.fragment_length {
            return Err(refuse("fragment readback mismatch"));
        }
        capsules.push(Capsule {
            prefix,
            file,
            bytes: kit.fragment_length,
        });
    }
    if mode == Mode::Threshold {
        for subset in &checks.plan.subsets {
            if !check_selection(&capsules, subset, &expected, &intent, &directory)? {
                return Err(refuse("creator subset check failed"));
            }
        }
    }
    if !check_selection(&capsules, &[0, 1, 2], &expected, &intent, &directory)? {
        return Err(refuse("creator self-check failed"));
    }
    let admission = LargeRecoveryAdmission::from_lengths(
        &capsules
            .iter()
            .map(|s| s.total_byte_length())
            .collect::<Vec<_>>(),
    )?;
    let mut delivered_files = Vec::with_capacity(3);
    let mut identities = Vec::with_capacity(3);
    for (i, mut capsule) in capsules.into_iter().enumerate() {
        revalidate()?;
        let hash = sha3_512_source(&mut capsule, &mut cancelled)?;
        let name = OsString::from(format!("{}.qvct", uuid_v4()?));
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
            verify_qvct_source(&mut staged, admission, cancelled).map_err(io::Error::other)?;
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
        verify_qvct_source(&mut delivered, admission, cancelled)?;
        *readback = [readback[0] + 1, readback[1] + 1];
        identities.push((published.output_path, id));
        delivered_files.push(file);
    }
    drop(fragments);
    drop(kit.prefixes);
    revalidate()?;
    outputs.pins(pins, &kit.recovery_intent)?;
    let delivered: Vec<_> = delivered_files
        .iter()
        .zip(&identities)
        .map(|(file, (_, id))| Capsule {
            prefix: &[],
            file,
            bytes: id.length,
        })
        .collect();
    if !checks.run(|subset| check_selection(&delivered, subset, &expected, &intent, &directory))? {
        return Err(refuse("delivery check failed"));
    }
    for (path, id) in &identities {
        if open_regular(path, "delivered capsule", LARGE_CARRIER_BYTES)?.1 != *id {
            return Err(refuse("delivered capsule changed"));
        }
    }
    revalidate()
}
