//! Single-entry transparent creation through bounded source and scratch streams.
use super::*;
use crate::carrier::{
    payload_identity_hasher, read_representation_manifest, validate_entry_media_type,
    write_large_audit_fragments,
};
use crate::digest::{begin_representation_entry_digest, RepresentationEntryDigest};
use crate::qenc::write_payload_records;
use sha3::Digest;
use std::io::{self, Read, Seek, Write};

pub const MAXIMUM_STREAMED_ENTRY: u64 = 1_000_000_000;

pub struct StreamedTransparentKit {
    /// A prefix includes the clear threshold share. Append its complete corresponding QVFR.
    pub prefixes: Vec<Zeroizing<Vec<u8>>>,
    pub fragment_length: u64,
    pub recovery_intent: Vec<u8>,
    pub entry_digest: Zeroizing<[u8; 64]>,
}

struct HashedEntry<'a, R> {
    source: &'a mut R,
    hash: RepresentationEntryDigest,
}

impl<R: Read> Read for HashedEntry<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let n = self.source.read(output)?;
        self.hash
            .update(&output[..n])
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(n)
    }
}

fn io_failure(_: io::Error) -> CarrierError {
    CarrierError::new(CarrierErrorCode::StagingFailed)
}
fn fixity() -> CarrierError {
    CarrierError::new(CarrierErrorCode::FixityFailed)
}

/// Read and bind a held source, re-reading it for record encryption. The caller owns four
/// fresh, private, empty stores and all publication decisions. Only ciphertext is written to scratch.
#[allow(clippy::too_many_arguments)]
pub fn create_streamed_transparent_kit(
    profile: &str,
    name: &str,
    media: Option<&str>,
    length: u64,
    source: &mut (impl Read + Seek),
    payload: &mut (impl Read + Write + Seek),
    fragments: &mut [impl Write; 3],
    random: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<StreamedTransparentKit> {
    create_streamed_transparent_cohort(
        profile, 2, name, media, length, source, payload, fragments, random, cancel,
    )
}

/// Create a transparent cohort using the same bounded whole-set recovery geometry.
#[allow(clippy::too_many_arguments)]
pub fn create_streamed_transparent_cohort(
    profile: &str,
    threshold: u8,
    name: &str,
    media: Option<&str>,
    length: u64,
    source: &mut (impl Read + Seek),
    payload: &mut (impl Read + Write + Seek),
    fragments: &mut [impl Write],
    random: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<StreamedTransparentKit> {
    prepare_controls(
        profile, threshold, false, name, media, length, source, payload, fragments, random, cancel,
    )
}

pub struct StreamedSealedKit {
    pub recovery_intent: Vec<u8>,
    pub entry_digest: Zeroizing<[u8; 64]>,
    pub padded_size_class: u16,
}

/// Generate private inner shares and immediately seal them. Only ciphertext and the independent
/// intent leave the function. Carrier stores must be fresh and independently writable.
#[allow(clippy::too_many_arguments)]
pub fn create_streamed_sealed_kit(
    name: &str,
    media: Option<&str>,
    length: u64,
    source: &mut (impl Read + Seek),
    payload: &mut (impl Read + Write + Seek),
    fragments: &mut [impl Read + Write + Seek; 3],
    carriers: &mut [impl Read + Write + Seek; 3],
    recipient_keys: [&[u8]; 3],
    floor: u16,
    random: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<StreamedSealedKit> {
    create_streamed_sealed_cohort(
        2,
        name,
        media,
        length,
        source,
        payload,
        fragments,
        carriers,
        &recipient_keys,
        floor,
        random,
        cancel,
    )
}

/// Seal each member of an explicitly sized cohort to its supplied recipient.
#[allow(clippy::too_many_arguments)]
pub fn create_streamed_sealed_cohort(
    threshold: u8,
    name: &str,
    media: Option<&str>,
    length: u64,
    source: &mut (impl Read + Seek),
    payload: &mut (impl Read + Write + Seek),
    fragments: &mut [impl Read + Write + Seek],
    carriers: &mut [impl Read + Write + Seek],
    recipient_keys: &[&[u8]],
    floor: u16,
    random: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    cancel: impl FnMut() -> bool,
) -> CarrierResult<StreamedSealedKit> {
    create_streamed_sealed_with_checks(
        threshold,
        name,
        media,
        length,
        source,
        payload,
        fragments,
        carriers,
        recipient_keys,
        None,
        floor,
        random,
        cancel,
    )
}

/// Optional check stores receive independently sealed copies of the same inner byte streams.
#[allow(clippy::too_many_arguments)]
pub fn create_streamed_sealed_with_checks<W: Read + Write + Seek>(
    threshold: u8,
    name: &str,
    media: Option<&str>,
    length: u64,
    source: &mut (impl Read + Seek),
    payload: &mut (impl Read + Write + Seek),
    fragments: &mut [impl Read + Write + Seek],
    carriers: &mut [W],
    recipient_keys: &[&[u8]],
    mut check_copies: Option<(&[u8], &mut [W])>,
    floor: u16,
    mut random: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<StreamedSealedKit> {
    if check_copies
        .as_ref()
        .is_some_and(|(_, stores)| stores.len() != carriers.len())
    {
        return Err(CarrierError::new(CarrierErrorCode::PolicyIneligible));
    }
    if fragments.len() != carriers.len() || fragments.len() != recipient_keys.len() {
        return Err(CarrierError::new(CarrierErrorCode::PolicyIneligible));
    }
    if !(1..=PADDING_FLOOR_MAXIMUM_CLASS).contains(&floor)
        || recipient_keys
            .iter()
            .any(|k| k.len() != RECIPIENT_PUBLIC_KEY_BYTES)
    {
        return Err(CarrierError::new(CarrierErrorCode::FormatInvalid));
    }
    // Validate all recipient and self-check keys before drawing any secret material.
    use fips203::ml_kem_1024;
    use fips203::traits::SerDes;
    for key in recipient_keys
        .iter()
        .copied()
        .chain(check_copies.as_ref().map(|(key, _)| *key))
    {
        ml_kem_1024::EncapsKey::try_from_bytes(key.try_into().map_err(|_| fixity())?)
            .map_err(|_| CarrierError::new(CarrierErrorCode::FormatInvalid))?;
    }
    let mut writers: Vec<_> = fragments
        .iter_mut()
        .map(|s| std::io::BufWriter::with_capacity(1_048_576, s))
        .collect();
    let kit = prepare_controls(
        DEFAULT_PROFILE_ID,
        threshold,
        true,
        name,
        media,
        length,
        source,
        payload,
        &mut writers,
        &mut random,
        &mut cancel,
    )?;
    for writer in &mut writers {
        writer.flush().map_err(io_failure)?;
    }
    drop(writers);
    let mut class = floor;
    for p in &kit.prefixes {
        class = class.max(crate::carrier::large_qvsp_class(
            p.len() as u64 + kit.fragment_length,
            floor,
        )?);
    }
    let mut salts = BTreeSet::new();
    for (index, p) in kit.prefixes.into_iter().enumerate() {
        check(&mut cancel)?;
        let f = &mut fragments[index];
        if f.seek(io::SeekFrom::End(0)).map_err(io_failure)? != kit.fragment_length {
            return Err(fixity());
        }
        let mut seal = |recipient: &[u8], out: &mut W| -> CarrierResult<()> {
            let mut salt = [0; 32];
            random(&mut salt)?;
            if !salts.insert(salt) {
                return Err(CarrierError::new(CarrierErrorCode::ProviderFailure));
            }
            f.rewind().map_err(io_failure)?;
            let mut inner = p.as_slice().chain(&mut *f);
            crate::carrier::seal_large_qvic(
                p.len() as u64 + kit.fragment_length,
                &mut inner,
                out,
                recipient,
                class,
                &salt,
                &mut cancel,
            )
        };
        seal(recipient_keys[index], &mut carriers[index])?;
        if let Some((check_key, stores)) = &mut check_copies {
            seal(check_key, &mut stores[index])?;
        }
    }
    Ok(StreamedSealedKit {
        padded_size_class: class,
        recovery_intent: kit.recovery_intent,
        entry_digest: kit.entry_digest,
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_controls(
    profile: &str,
    threshold: u8,
    sealed: bool,
    name: &str,
    media: Option<&str>,
    length: u64,
    source: &mut (impl Read + Seek),
    payload: &mut (impl Read + Write + Seek),
    fragments: &mut [impl Write],
    mut random: impl FnMut(&mut [u8]) -> CarrierResult<()>,
    mut cancel: impl FnMut() -> bool,
) -> CarrierResult<StreamedTransparentKit> {
    let count = u8::try_from(fragments.len())
        .map_err(|_| CarrierError::new(CarrierErrorCode::ResourceLimit))?;
    if !(2..16).contains(&threshold) || !(threshold + 1..=16).contains(&count) {
        return Err(CarrierError::new(CarrierErrorCode::ResourceLimit));
    }
    if ![
        DEFAULT_PROFILE_ID,
        PERSONAL_THRESHOLD_PROFILE_ID,
        INVENTORY_PROFILE_ID,
    ]
    .contains(&profile)
    {
        return Err(CarrierError::new(CarrierErrorCode::PolicyIneligible));
    }
    if length > MAXIMUM_STREAMED_ENTRY {
        return Err(CarrierError::new(CarrierErrorCode::ResourceLimit));
    }
    validate_portable_entry_name(name)?;
    validate_entry_media_type(&json!(media))?;
    check(&mut cancel)?;
    let begin_entry = || begin_representation_entry_digest(length).map_err(|_| fixity());
    let mut buffer = Zeroizing::new(vec![0_u8; 1_048_576]);
    source.rewind().map_err(io_failure)?;
    let mut entry = HashedEntry {
        source,
        hash: begin_entry()?,
    };
    loop {
        check(&mut cancel)?;
        if entry.read(&mut buffer).map_err(io_failure)? == 0 {
            break;
        }
    }
    let entry_digest = Zeroizing::new(entry.hash.finalize().map_err(|_| fixity())?);
    let archive_id = draw(&mut random)?;
    let distribution_nonce = hex::encode(draw(&mut random)?);
    let secret = draw(&mut random)?;
    let dek = draw(&mut random)?;
    let domain = draw(&mut random)?;
    let manifest = Zeroizing::new(canonical(&json!({
        "entries":[{"digest":typed("representation-entry",&entry_digest),"length":length,"logicalName":name,"mediaType":media}],
        "profile":REPRESENTATION_PROFILE_ID,"salt":hex::encode(draw(&mut random)?),
        "schema":"quantum-vault-private-representation-manifest/v3","version":3
    }))?);
    let root = read_representation_manifest(&manifest)?.digest;
    let mut prefix = Zeroizing::new(Vec::with_capacity(32 + manifest.len()));
    prefix.extend_from_slice(b"QVRP\x00\x01\x00\x00");
    prefix.extend_from_slice(&(manifest.len() as u32).to_be_bytes());
    prefix.extend_from_slice(&1_u32.to_be_bytes());
    prefix.extend_from_slice(&length.to_be_bytes());
    prefix.extend_from_slice(&manifest);
    prefix.extend_from_slice(&length.to_be_bytes());
    let qvrp_length = prefix.len() as u64 + length;
    source.rewind().map_err(io_failure)?;
    let mut entry = HashedEntry {
        source,
        hash: begin_entry()?,
    };
    let mut qvrp = prefix.as_slice().chain(&mut entry);
    let payload_length = write_payload_records(
        &dek,
        &archive_id,
        &domain,
        &root,
        qvrp_length,
        &mut qvrp,
        payload,
        1_100_000_000,
        &mut cancel,
    )
    .map_err(qenc_error)?;
    if entry.hash.finalize().map_err(|_| fixity())? != *entry_digest {
        return Err(fixity());
    }
    payload.flush().map_err(io_failure)?;
    if payload.seek(io::SeekFrom::End(0)).map_err(io_failure)? != payload_length {
        return Err(fixity());
    }
    payload.rewind().map_err(io_failure)?;
    let mut hash = payload_identity_hasher(payload_length)?;
    let mut left = payload_length;
    while left != 0 {
        check(&mut cancel)?;
        let n = left.min(buffer.len() as u64) as usize;
        payload.read_exact(&mut buffer[..n]).map_err(io_failure)?;
        hash.update(&buffer[..n]);
        left -= n as u64;
    }
    let payload_digest = hash.finalize().into();
    let meta = prepare_archive(
        profile,
        sealed,
        &archive_id,
        &dek,
        &secret,
        &root,
        &payload_digest,
        &mut random,
    )?;
    drop(dek);
    let shares = write_qvsh_set(&secret, threshold, count, &mut random)?;
    drop(secret);
    payload.rewind().map_err(io_failure)?;
    let commitments =
        write_large_audit_fragments(payload, payload_length, threshold, fragments, &mut cancel)?;
    let controls = cohort_controls(
        &meta.borrow(profile),
        threshold,
        count,
        0,
        &distribution_nonce,
        &shares,
        &commitments,
    )?;
    let fragment_length = commitments[0].1;
    let mut prefixes = Vec::with_capacity(usize::from(count));
    for (descriptor, share) in controls.descriptors.iter().zip(shares) {
        let inner_prefix = 32 + descriptor.len() + 41 + controls.qvcl.len();
        let inner = inner_prefix as u64 + fragment_length;
        if inner + 16 > crate::carrier::LARGE_CARRIER_BYTES {
            return Err(CarrierError::new(CarrierErrorCode::ResourceLimit));
        }
        // Appending the closure after the share must never reallocate the clear share.
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            inner_prefix + if sealed { 0 } else { 16 },
        ));
        if !sealed {
            bytes.extend_from_slice(b"QVCT\x00\x03\x00\x00");
            bytes.extend_from_slice(&inner.to_be_bytes());
        }
        bytes.extend_from_slice(b"QVIC\x00\x03\x00\x00");
        bytes.extend_from_slice(&(descriptor.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&41u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&(controls.qvcl.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&fragment_length.to_be_bytes());
        bytes.extend_from_slice(descriptor);
        bytes.extend_from_slice(share.as_slice());
        bytes.extend_from_slice(&controls.qvcl);
        prefixes.push(bytes);
    }
    Ok(StreamedTransparentKit {
        prefixes,
        fragment_length,
        recovery_intent: controls.recovery_intent,
        entry_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn entropy() -> impl FnMut(&mut [u8]) -> CarrierResult<()> {
        let mut draw = 0_u8;
        move |out| {
            draw += 1;
            out.fill(draw);
            Ok(())
        }
    }

    #[test]
    fn staged_sealed_kit_reopens_with_its_owner_in_one_uniform_class() {
        use crate::carrier::read_qvcs_structure;
        use crate::kit_check::{recovers_entries, SeedKey};
        let source: Vec<_> = (0..1_050_001).map(|n| (n % 233) as u8).collect();
        let owner = SeedKey::from_seed(&[0x32; 64]).unwrap();
        let mut fragments: [Cursor<Vec<u8>>; 3] = std::array::from_fn(|_| Cursor::default());
        let mut carriers: [Cursor<Vec<u8>>; 3] = std::array::from_fn(|_| Cursor::default());
        let kit = create_streamed_sealed_kit(
            "example.data",
            None,
            source.len() as u64,
            &mut Cursor::new(&source),
            &mut Cursor::new(Vec::new()),
            &mut fragments,
            &mut carriers,
            [owner.public_key(); 3],
            3,
            entropy(),
            || false,
        )
        .unwrap();
        let intent = RecoveryIntent::from_canonical_json(&kit.recovery_intent, || false).unwrap();
        for carrier in &carriers {
            assert_eq!(
                read_qvcs_structure(carrier.get_ref())
                    .unwrap()
                    .padded_size_class_id,
                kit.padded_size_class
            );
        }
        assert!(recovers_entries(
            &[carriers[0].get_ref(), carriers[2].get_ref()],
            &intent,
            Some(&owner),
            &[CreationEntry {
                bytes: &source,
                logical_name: "example.data",
                media_type: None
            }],
            || false
        )
        .unwrap());
    }

    #[test]
    fn streamed_creation_is_byte_identical_to_the_reviewed_ordinary_writer() {
        for (len, profile, k, n) in [
            (0, DEFAULT_PROFILE_ID, 2, 3),
            (8193, PERSONAL_THRESHOLD_PROFILE_ID, 3, 4),
            (30001, PERSONAL_THRESHOLD_PROFILE_ID, 2, 4),
            (68_001, INVENTORY_PROFILE_ID, 5, 16),
            (68_001, INVENTORY_PROFILE_ID, 15, 16),
            (1_050_001, INVENTORY_PROFILE_ID, 2, 3),
        ] {
            let bytes: Vec<u8> = (0..len).map(|x| (x % 251) as u8).collect();
            let mut fragments = vec![Vec::new(); usize::from(n)];
            let kit = create_streamed_transparent_cohort(
                profile,
                k,
                "file.dat",
                None,
                len as u64,
                &mut Cursor::new(&bytes),
                &mut Cursor::new(Vec::new()),
                &mut fragments,
                entropy(),
                || false,
            )
            .unwrap();
            let ordinary = create_personal_kit(
                profile,
                k,
                n,
                &[CreationEntry {
                    bytes: &bytes,
                    logical_name: "file.dat",
                    media_type: None,
                }],
                &Disclosure::Transparent,
                entropy(),
                || false,
            )
            .unwrap();
            assert_eq!(kit.recovery_intent, ordinary.recovery_intent);
            assert_eq!(
                *kit.entry_digest,
                representation_entry_digest(&bytes).unwrap()
            );
            for ((mut prefix, fragment), expected) in kit
                .prefixes
                .into_iter()
                .zip(fragments)
                .zip(ordinary.capsules)
            {
                assert_eq!(fragment.len() as u64, kit.fragment_length);
                prefix.extend_from_slice(&fragment);
                assert!(
                    prefix == expected,
                    "different carrier bytes for {len}-byte source"
                );
            }
        }
    }
}
