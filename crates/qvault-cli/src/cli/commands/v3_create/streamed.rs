//! Physical single-entry transaction. Scratch never holds raw source bytes.
use super::super::v3_fs::publish_stream;
use super::super::v3_restore::unix::large::{anonymous_file, SpoolPool};
use super::*;
use qvault_core::v3::create::{
    create_streamed_sealed_with_checks, create_streamed_transparent_cohort, MAXIMUM_STREAMED_ENTRY,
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

#[derive(Clone, Copy)]
pub(super) enum Keys<'a> {
    Transparent,
    Owner(&'a OwnerKey<'a>, u16),
    Custodians(&'a [(Vec<u8>, TypedReference)], u16),
}

pub(super) struct Admitted {
    source: File,
    identity: FileIdentity,
    directory: File,
    geometry: (u8, u8),
    #[cfg(test)]
    before_delivery_check: Option<fn() -> Result<()>>,
}

#[derive(Default)]
struct VolumeBudgets(std::collections::BTreeMap<u64, (u64, u64)>);

impl VolumeBudgets {
    fn charge(&mut self, device: u64, available: u64, bytes: u64) -> Result<()> {
        let (free, needed) = self.0.entry(device).or_insert((available, 0));
        *free = (*free).min(available);
        *needed = needed
            .checked_add(bytes)
            .ok_or_else(|| refuse("resource-limit: creator disk budget overflow"))?;
        if *needed > *free {
            return Err(refuse("resource-limit: insufficient creator disk space"));
        }
        Ok(())
    }
    fn charge_directory(&mut self, dir: &File, bytes: u64) -> Result<()> {
        self.charge(
            dir.metadata()?.dev(),
            qvault_directory::available_bytes(dir)?,
            bytes,
        )
    }
}

pub(super) fn preflight(
    source_path: &Path,
    mode: Mode,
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
    let sealed = matches!(mode, Mode::OwnerKey | Mode::Custodian);
    let carrier_bound = if sealed {
        large_sealed_carrier_bytes(inner_bound, floor)?
    } else {
        inner_bound
    };
    let full = LargeRecoveryAdmission::from_lengths(&vec![carrier_bound; usize::from(geometry.1)])?;
    let directory = held_parent(parents[0])?;
    let mut volumes = VolumeBudgets::default();
    volumes.charge_directory(&directory, payload_bound)?;
    volumes.charge_directory(&directory, full.required_free_bytes(false))?;
    for i in 0..n as usize {
        volumes.charge_directory(&directory, fragment_bound)?;
        if sealed {
            volumes.charge_directory(&directory, carrier_bound)?;
        }
        if mode == Mode::Custodian {
            volumes.charge_directory(&directory, carrier_bound)?;
        }
        let destination = held_parent(parents[i.min(parents.len() - 1)])?;
        volumes.charge_directory(&destination, carrier_bound)?;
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
        volumes.charge_directory(&dir, 4096)?;
        match fs::symlink_metadata(parent.requested.join(&pin)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(refuse(
                    "output: control destination already exists or is unusable",
                ))
            }
        }
    }
    Ok(Admitted {
        source,
        identity,
        directory,
        geometry,
        #[cfg(test)]
        before_delivery_check: None,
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
    keys: Keys<'_>,
) -> Result<()> {
    let Admitted {
        mut source,
        identity: id,
        directory,
        geometry: (threshold, count),
        #[cfg(test)]
        before_delivery_check,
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
    let key = match keys {
        Keys::Owner(key, _) => Some(key),
        _ => None,
    };
    let owner = match keys {
        Keys::Owner(key, _) => Some(key.unlock()?),
        Keys::Custodians(_, _) => Some(SeedKey::from_seed(&*random_seed()?)?),
        Keys::Transparent => None,
    };
    let sealed = owner.is_some();
    let mut shadow = match keys {
        Keys::Custodians(_, _) => Some(stores()?),
        _ => None,
    };
    let random = |out: &mut [u8]| {
        getrandom::fill(out).map_err(|_| M2Error::new(M2ErrorCode::ProviderFailure))
    };
    let (prefixes, files, recovery_intent, entry_digest) = if let Some(owner) = &owner {
        let (recipients, floor) = match keys {
            Keys::Owner(_, floor) => (vec![owner.public_key(); count], floor),
            Keys::Custodians(keys, floor) => {
                (keys.iter().map(|(key, _)| key.as_slice()).collect(), floor)
            }
            Keys::Transparent => return Err(refuse("missing sealed recipients")),
        };
        let mut carriers = stores()?;
        let kit = create_streamed_sealed_with_checks(
            threshold,
            name,
            *media,
            length,
            &mut source,
            &mut payload,
            &mut fragments,
            &mut carriers,
            &recipients,
            shadow
                .as_mut()
                .map(|s| (owner.public_key(), s.as_mut_slice())),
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
    let revalidate = |held: &File| -> Result<()> {
        let (_, named) = open_regular(source_path, "source", MAXIMUM_STREAMED_ENTRY)?;
        if named != id || FileIdentity::of(&held.metadata()?) != id {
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
    if let Some(shadow_files) = shadow {
        let shadows: Vec<_> = shadow_files
            .iter()
            .map(|f| {
                Ok(Capsule {
                    prefix: &[],
                    file: f,
                    bytes: f.metadata()?.len(),
                })
            })
            .collect::<Result<_>>()?;
        if !checks.run(|subset| {
            check_selection(
                &shadows,
                subset,
                &expected,
                &intent,
                &directory,
                owner.as_ref(),
            )
        })? {
            return Err(refuse("creator subset check failed"));
        }
    } else if !Checks::new(checks.plan, count).run(|subset| {
        check_selection(
            &capsules,
            subset,
            &expected,
            &intent,
            &directory,
            owner.as_ref(),
        )
    })? {
        return Err(refuse("creator subset check failed"));
    }
    let protected = match (&owner, key) {
        (Some(owner), Some(key)) => Some(Zeroizing::new(seal_ml_kem_1024_seed_backup(
            owner.seed(),
            key.secret,
        )?)),
        _ => None,
    };
    drop(owner);
    // Release sealed sources after one final name + descriptor check. Later checks
    // compare recovery to the fingerprint computed from the original held stream.
    let mut held = Some(source);
    let verify = |source: &mut Capsule<'_>, admission| -> M2Result<()> {
        if sealed {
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
        let hash = sha3_512_source(&mut capsule, &mut cancelled)?;
        let name = OsString::from(format!(
            "{}.{}",
            uuid_v4()?,
            if sealed { "qvcs" } else { "qvct" }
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
            if let Some(input) = &held {
                revalidate(input).map_err(io::Error::other)?;
            }
            if sealed {
                drop(held.take());
            }
            Ok(())
        });
        let mut report = published.report("capsule");
        if let Keys::Custodians(keys, _) = keys {
            report["custodianKeyRef"] = json!(keys[i].1.digest_value);
            report["custodianKeyFingerprint"] = json!(fingerprint(&keys[i].1));
        }
        outputs.0.push(report);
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
    let delivered_key = match (key, protected) {
        (Some(key), Some(protected)) => {
            let path = key.publish(outputs, &protected)?;
            Some(key.reopen(&path, &protected)?)
        }
        _ => None,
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
    #[cfg(test)]
    if let Some(inject) = before_delivery_check {
        inject()?;
    }
    if mode != Mode::Custodian
        && !checks.run(|subset| {
            check_selection(
                &delivered,
                subset,
                &expected,
                &intent,
                &directory,
                delivered_key.as_ref(),
            )
        })?
    {
        return Err(refuse("delivery check failed"));
    }
    for (path, id) in &identities {
        if open_regular(path, "delivered capsule", LARGE_CARRIER_BYTES)?.1 != *id {
            return Err(refuse("delivered capsule changed"));
        }
    }
    if let Some(file) = &held {
        revalidate(file)?;
    }
    outputs.pins(pins, &recovery_intent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn failed_delivery_verification_leaves_both_pin_targets_absent() {
        use std::os::unix::fs::DirBuilderExt;
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(uuid_v4().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let capsule_dir = root.join("capsules");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&capsule_dir)
            .unwrap();
        let pin_dir = |name| {
            let path = root.join(name);
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            OutputParent::open(&path).unwrap()
        };
        let parent = OutputParent::open(&capsule_dir).unwrap();
        let (a, b) = (pin_dir("pin-a"), pin_dir("pin-b"));
        let pins = [
            (&a, OsString::from("pin.json")),
            (&b, OsString::from("pin.json")),
        ];
        let entry = ("entry.txt", None, root.join("source.txt"));
        fs::write(&entry.2, b"synthetic fixture").unwrap();
        let mut admitted = preflight(
            &entry.2,
            Mode::Transparent,
            &[&parent],
            &pins,
            None,
            1,
            (2, 3),
        )
        .unwrap();
        admitted.before_delivery_check = Some(|| Err(anyhow!("synthetic interrupted delivery")));
        let plan = self_check_subsets(3, 2).unwrap();
        let mut checks = Checks::new(&plan, 3);
        let mut outputs = Outputs::default();
        let error = create(
            admitted,
            DEFAULT_PROFILE_ID,
            Mode::Transparent,
            &entry,
            &[&parent],
            &pins,
            &mut checks,
            &mut outputs,
            &mut [0; 2],
            Keys::Transparent,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "synthetic interrupted delivery");
        assert_eq!(outputs.capsule_paths().len(), 3);
        assert!(checks.subsets.is_empty());
        assert!(!a.requested.join("pin.json").exists());
        assert!(!b.requested.join("pin.json").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn disk_budgets_charge_each_device_for_its_own_placements() {
        let mut budgets = VolumeBudgets::default();
        budgets.charge(1, 100, 80).unwrap();
        budgets.charge(2, 20, 20).unwrap();
        budgets.charge(1, 100, 20).unwrap();
        assert!(budgets.charge(2, 20, 1).is_err());
        assert!(budgets.charge(1, 99, 0).is_err());
        let mut overflow = VolumeBudgets::default();
        overflow.charge(7, u64::MAX, u64::MAX).unwrap();
        assert!(overflow.charge(7, u64::MAX, 1).is_err());
    }
}
