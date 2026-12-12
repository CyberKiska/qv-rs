//! Filesystem and secret-input helpers shared by the commands that read explicit
//! inputs and publish new private outputs. Unix only.
//!
//! Durability: `File::sync_all` issues `fcntl(F_FULLFSYNC)` on Apple targets and
//! `fsync` elsewhere (Rust std), for files and directories alike.
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use qvault_core::archive_objects::TypedReference;
use qvault_core::bytes::to_hex;
use qvault_core::carrier::{ByteSourceError, ImmutableByteSource, BYTE_SOURCE_READ_MAXIMUM_BYTES};
use qvault_core::error::{coded, QvCode};
use qvault_core::format::{decode_canonical_json, JsonDecoderLimits};
use qvault_openssl_provider::PKCS8_BACKUP_SECRET_BYTES;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const SECRET_LINE_BYTES: usize = PKCS8_BACKUP_SECRET_BYTES + 1;
const SECRET_TIMEOUT_SECONDS: u64 = 30;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct FileIdentity {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileIdentity {
    pub(super) fn of(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

pub(super) fn refuse(message: impl Into<String>) -> anyhow::Error {
    coded(QvCode::InvalidSelection, message.into()).into()
}

/// An explicit absolute path with no dot segment and no symbolic-link
/// component. The final component is checked by the caller's role.
pub(super) fn explicit_path(path: &Path, role: &str) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)
        .with_context(|| format!("{role}: path cannot be made absolute"))?;
    let mut cursor = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::RootDir => cursor.push(Component::RootDir),
            Component::Normal(part) => {
                cursor.push(part);
                match fs::symlink_metadata(&cursor) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        return Err(refuse(format!(
                            "{role}: refusing a symbolic-link path component"
                        )));
                    }
                    Ok(_) => {}
                    // The final component of an output may not exist yet.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error).with_context(|| format!("{role}: path unusable"));
                    }
                }
            }
            _ => {
                return Err(refuse(format!(
                    "{role}: parent-directory segments are not accepted"
                )))
            }
        }
    }
    Ok(absolute)
}

pub(super) fn open_regular(path: &Path, role: &str, maximum: u64) -> Result<(File, FileIdentity)> {
    let path = explicit_path(path, role)?;
    let before =
        fs::symlink_metadata(&path).with_context(|| format!("{role}: input is unreadable"))?;
    if !before.file_type().is_file() {
        return Err(refuse(format!("{role}: input must be a regular file")));
    }
    let file = qvault_directory::regular_path(&path)
        .with_context(|| format!("{role}: input is unreadable"))?;
    let opened = file
        .metadata()
        .with_context(|| format!("{role}: input is unreadable"))?;
    if !opened.is_file()
        || opened.dev() != before.dev()
        || opened.ino() != before.ino()
        || opened.len() > maximum
    {
        return Err(refuse(format!(
            "{role}: input changed, is not a regular file or exceeds its bound"
        )));
    }
    Ok((file, FileIdentity::of(&opened)))
}

pub(super) struct FileSource {
    file: File,
    length: u64,
    read_failed: bool,
}

impl FileSource {
    pub(super) fn new(file: File, length: u64) -> Self {
        Self {
            file,
            length,
            read_failed: false,
        }
    }

    pub(super) fn read_failed(&self) -> bool {
        self.read_failed
    }

    pub(super) fn identity(&self) -> io::Result<FileIdentity> {
        self.file.metadata().map(|value| FileIdentity::of(&value))
    }
}

impl ImmutableByteSource for FileSource {
    fn total_byte_length(&self) -> u64 {
        self.length
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, ByteSourceError> {
        if output.len() > BYTE_SOURCE_READ_MAXIMUM_BYTES
            || offset.checked_add(output.len() as u64).is_none()
        {
            return Err(ByteSourceError);
        }
        let wanted = output
            .len()
            .min(self.length.saturating_sub(offset) as usize);
        if wanted == 0 {
            return Ok(0);
        }
        self.file
            .read_exact_at(&mut output[..wanted], offset)
            .map_err(|_| {
                self.read_failed = true;
                ByteSourceError
            })?;
        Ok(wanted)
    }
}

pub(super) fn read_bounded_control(
    path: &Path,
    role: &str,
    maximum: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let (file, identity) = open_regular(path, role, maximum)?;
    let mut bytes = Zeroizing::new(vec![0_u8; identity.length as usize]);
    file.read_exact_at(&mut bytes, 0)
        .with_context(|| format!("{role}: input is unreadable"))?;
    let mut extra = [0_u8; 1];
    let after = file.metadata()?;
    if file.read_at(&mut extra, identity.length)? != 0 || FileIdentity::of(&after) != identity {
        return Err(refuse(format!("{role}: input changed while being read")));
    }
    Ok(bytes)
}

pub(super) struct OutputParent {
    pub(super) requested: PathBuf,
    pub(super) directory: File,
    pub(super) owner: u32,
}

impl OutputParent {
    pub(super) fn open(requested: &Path) -> Result<Self> {
        let observed = fs::symlink_metadata(requested)
            .context("output: the parent directory must already exist")?;
        // The trailing dot requires a directory during open.
        let parent = Self {
            requested: requested.to_owned(),
            directory: File::open(requested.join("."))?,
            owner: observed.uid(),
        };
        if !parent.matches(&observed) {
            return Err(refuse(
                "output: the parent must be a directory private to its owner (mode 0700)",
            ));
        }
        Ok(parent)
    }

    pub(super) fn matches(&self, observed: &fs::Metadata) -> bool {
        self.directory.metadata().is_ok_and(|held| {
            qvault_directory::no_extended_acl(&self.directory).is_ok()
                && observed.is_dir()
                && observed.mode() & 0o077 == 0
                && observed.uid() == self.owner
                && held.mode() & 0o077 == 0
                && held.uid() == self.owner
                && held.dev() == observed.dev()
                && held.ino() == observed.ino()
        })
    }

    pub(super) fn enter(&self) -> Result<()> {
        std::env::set_current_dir(&self.requested)?;
        if !self.matches(&fs::metadata(".")?) {
            return Err(refuse("output: parent changed before staging"));
        }
        Ok(())
    }

    pub(super) fn name_is_current(&self) -> bool {
        explicit_path(&self.requested, "output").is_ok()
            && fs::symlink_metadata(&self.requested).is_ok_and(|m| self.matches(&m))
    }
}

pub(super) fn inputs_unchanged(inputs: &[(File, FileIdentity)]) -> bool {
    inputs.iter().all(|(file, identity)| {
        file.metadata()
            .map(|metadata| FileIdentity::of(&metadata) == *identity)
            .unwrap_or(false)
    })
}

#[cfg(target_os = "macos")]
pub(super) fn is_anonymous_secret_pipe(file: &File) -> std::io::Result<bool> {
    use std::os::fd::OwnedFd;
    use std::os::unix::{fs::FileTypeExt, net::UnixStream};

    let metadata = file.metadata()?;
    if metadata.file_type().is_socket() && qvault_directory::process::is_stream_socket(file)? {
        let stream = UnixStream::from(OwnedFd::from(file.try_clone()?));
        return Ok(stream.local_addr()?.is_unnamed() && stream.peer_addr()?.is_unnamed());
    }
    Ok(metadata.file_type().is_fifo() && metadata.dev() == 0 && metadata.nlink() == 0)
}

#[cfg(target_os = "linux")]
pub(super) fn is_anonymous_secret_pipe(file: &File) -> std::io::Result<bool> {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::FileTypeExt;

    let metadata = file.metadata()?;
    if !metadata.file_type().is_fifo() {
        return Ok(false);
    }
    // Anonymous Linux pipes belong to pipefs, even when the caller's named
    // FIFO was unlinked. Compare against the kernel's own pipefs device.
    let (reader, _writer) = std::io::pipe()?;
    let reference = File::from(OwnedFd::from(reader)).metadata()?;
    Ok(metadata.dev() == reference.dev())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn is_anonymous_secret_pipe(_file: &File) -> std::io::Result<bool> {
    Ok(false)
}

/// At most `maximum` bytes from fd 3, read to its end. fd 3 must be the anonymous pipe or
/// socket pair a calling supervisor or password manager opens, and the read is bounded in time.
/// `None` when it is not, when it times out, or when more than `maximum` bytes arrive.
pub(super) fn read_secret_pipe(maximum: usize) -> Option<Zeroizing<Vec<u8>>> {
    use qvault_directory::process;
    use std::time::Duration;

    let mut file = process::duplicate_secret_input().ok()?;
    if !is_anonymous_secret_pipe(&file).ok()? {
        return None;
    }
    let mut bytes = Zeroizing::new(vec![0_u8; maximum.checked_add(1)?]);
    let count = process::read_pipe(
        &mut file,
        &mut bytes,
        Duration::from_secs(SECRET_TIMEOUT_SECONDS),
    )
    .ok()?;
    if count > maximum {
        return None;
    }
    bytes.truncate(count);
    Some(bytes)
}

/// One line per key, in the order of the keys, on fd 3, the anonymous descriptor
/// a calling supervisor or password manager opens: exactly 64 lowercase
/// hexadecimal characters and one line feed each, so `65 x count` bytes and
/// nothing else. Never an argument, an environment variable or a file path. The
/// read is bounded in size and time, and nothing is decrypted before it is valid.
pub(super) fn read_backup_secrets(
    count: usize,
) -> Result<Vec<Zeroizing<[u8; PKCS8_BACKUP_SECRET_BYTES]>>> {
    let unusable = || {
        refuse(format!(
            "secret: secret-input-invalid; {count} line(s), one per key in order, of 64 \
             lowercase hexadecimal characters and a newline are required on fd 3"
        ))
    };
    let expected = SECRET_LINE_BYTES * count;
    let bytes = read_secret_pipe(expected)
        .filter(|bytes| bytes.len() == expected)
        .ok_or_else(unusable)?;
    let mut secrets = Vec::with_capacity(count);
    let (lines, _) = bytes.as_chunks::<SECRET_LINE_BYTES>();
    for line in lines {
        if line[PKCS8_BACKUP_SECRET_BYTES] != b'\n'
            || !line[..PKCS8_BACKUP_SECRET_BYTES]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(unusable());
        }
        let mut secret = Zeroizing::new([0_u8; PKCS8_BACKUP_SECRET_BYTES]);
        secret.copy_from_slice(&line[..PKCS8_BACKUP_SECRET_BYTES]);
        secrets.push(secret);
    }
    Ok(secrets)
}

pub(super) fn public_key_reference(bytes: &[u8]) -> Result<TypedReference> {
    let invalid = || refuse("key reference: not a canonical public-key reference");
    let decoded = decode_canonical_json(
        bytes,
        JsonDecoderLimits {
            maximum_bytes: 4_096,
            maximum_depth: 2,
            maximum_object_members: 3,
            maximum_array_items: 0,
            maximum_string_utf8_bytes: 128,
        },
    )
    .map_err(|_| invalid())?;
    let object = decoded.value.as_object().ok_or_else(invalid)?;
    let field = |name: &str| object.get(name).and_then(Value::as_str).map(str::to_owned);
    let reference = TypedReference {
        digest_algorithm: field("digestAlgorithm").ok_or_else(invalid)?,
        digest_value: field("digestValue").ok_or_else(invalid)?,
        object_type: field("objectType").ok_or_else(invalid)?,
    };
    if object.len() != 3
        || reference.object_type != "public-key"
        || reference.digest_algorithm != "QV-DIGEST-SHA3-512-v1"
        || reference.digest_value.len() != 128
        || !reference
            .digest_value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid());
    }
    Ok(reference)
}

/// The private working directory of one creator publication: `output.stage` only.
pub(super) const CREATE_STAGE_PREFIX: &str = ".qv-v3-create-v1-";

/// What became of one new output file, in the JavaScript creator's report vocabulary.
pub(super) struct Published {
    pub(super) output_path: PathBuf,
    pub(super) visibility: &'static str,
    pub(super) path_confirmed: bool,
    pub(super) durability: &'static str,
    pub(super) cleanup: &'static str,
    pub(super) stage_path: Option<PathBuf>,
}

impl Published {
    fn new(parent: &OutputParent, name: &OsStr) -> Self {
        Self {
            output_path: parent.requested.join(name),
            visibility: "not-committed",
            path_confirmed: false,
            durability: "not-requested",
            cleanup: "not-needed",
            stage_path: None,
        }
    }

    pub(super) fn complete(&self) -> bool {
        self.visibility == "committed"
            && self.path_confirmed
            && self.durability == "full-sync-confirmed"
            && self.cleanup == "complete"
    }

    pub(super) fn report(&self, kind: &str) -> Value {
        let mut report = json!({
            "kind": kind,
            "outputPath": self.output_path.to_string_lossy(),
            "visibility": self.visibility,
            "pathConfirmed": self.path_confirmed,
            "durability": self.durability,
            "cleanup": self.cleanup,
        });
        if let Some(stage) = &self.stage_path {
            report["stagePath"] = json!(stage.to_string_lossy());
        }
        report
    }
}

fn make_stage(parent: &OutputParent) -> io::Result<(String, File)> {
    for _ in 0..4 {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|_| io::Error::from(io::ErrorKind::Other))?;
        let name = format!("{CREATE_STAGE_PREFIX}{}", to_hex(&random));
        match qvault_directory::make_directory(&parent.directory, name.as_ref()) {
            Ok(stage) => return Ok((name, stage)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

/// Publish `bytes` as the new file `name` in `parent`: written and fully synced in a private
/// stage directory, then linked under its name without ever replacing an existing file. The
/// stage is then removed and the directory synced. Each step's outcome is reported, never
/// rolled back: once linked, the file is committed.
pub(super) fn publish_new_file(parent: &OutputParent, name: &OsStr, bytes: &[u8]) -> Published {
    publish_file(
        parent,
        name,
        |file| file.write_all_at(bytes, 0),
        #[cfg(test)]
        None,
    )
}

pub(super) fn publish_stream(
    parent: &OutputParent,
    name: &OsStr,
    stage: impl FnOnce(&File) -> io::Result<()>,
) -> Published {
    let mut outcome = Published::new(parent, name);
    if !parent.name_is_current() {
        return outcome;
    }
    let Ok(file) = super::restore::unix::large::anonymous_file(&parent.directory) else {
        // Setup may have created its empty directory before failing to remove it.
        outcome.cleanup = "incomplete";
        return outcome;
    };
    // Setup unlinks the empty file and removes its working directory before returning.
    outcome.cleanup = "complete";
    let commit = || -> io::Result<()> {
        stage(&file)?;
        file.sync_all()?;
        if qvault_directory::process::termination_requested() || !parent.name_is_current() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        qvault_directory::clone_unlinked_at(&file, &parent.directory, name)?;
        outcome.visibility = "committed";
        outcome.durability = "sync-incomplete";
        let delivered = qvault_directory::regular(&parent.directory, name)?;
        let meta = delivered.metadata()?;
        if meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
            || meta.uid() != parent.owner
            || meta.len() != file.metadata()?.len()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        qvault_directory::no_extended_acl(&delivered)?;
        delivered.sync_all()?;
        parent.directory.sync_all()?;
        outcome.path_confirmed = parent.name_is_current()
            && qvault_directory::regular(&parent.directory, name)
                .and_then(|current| current.metadata())
                .is_ok_and(|current| FileIdentity::of(&current) == FileIdentity::of(&meta));
        if outcome.path_confirmed {
            outcome.durability = "full-sync-confirmed";
        }
        Ok(())
    };
    let _ = commit();
    outcome
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PublicationFault {
    Write,
    StageSync,
    Cleanup,
    ParentSync,
}

fn publish_file(
    parent: &OutputParent,
    name: &OsStr,
    stage_content: impl FnOnce(&File) -> io::Result<()>,
    #[cfg(test)] fault: Option<PublicationFault>,
) -> Published {
    #[cfg(test)]
    let check = |step| {
        if fault == Some(step) {
            Err(io::Error::other("injected publication failure"))
        } else {
            Ok(())
        }
    };
    let mut outcome = Published::new(parent, name);
    if !parent.name_is_current() {
        return outcome;
    }
    let Ok((stage_name, stage)) = make_stage(parent) else {
        return outcome;
    };
    let staged = (|| -> io::Result<File> {
        qvault_directory::no_extended_acl(&stage)?;
        let file = qvault_directory::make_file(&stage, "output.stage".as_ref())?;
        qvault_directory::no_extended_acl(&file)?;
        #[cfg(test)]
        check(PublicationFault::Write)?;
        stage_content(&file)?;
        #[cfg(test)]
        check(PublicationFault::StageSync)?;
        file.sync_all()?;
        stage.sync_all()?;
        Ok(file)
    })();
    let mut committed = None;
    if let Ok(file) = staged {
        if parent.name_is_current()
            && qvault_directory::link_file(&stage, "output.stage".as_ref(), &parent.directory, name)
                .is_ok()
        {
            outcome.visibility = "committed";
            committed = Some(file);
        }
    }
    let cleaned = (|| -> io::Result<()> {
        #[cfg(test)]
        check(PublicationFault::Cleanup)?;
        match qvault_directory::remove(&stage, "output.stage".as_ref(), false) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        stage.sync_all()?;
        qvault_directory::remove(&parent.directory, stage_name.as_ref(), true)
    })();
    let sync = parent.directory.sync_all();
    #[cfg(test)]
    let sync = check(PublicationFault::ParentSync).and(sync);
    let synced = sync.is_ok();
    if cleaned.is_ok() {
        outcome.cleanup = "complete";
    } else {
        outcome.cleanup = "incomplete";
        outcome.stage_path = Some(parent.requested.join(&stage_name));
    }
    if let Some(file) = committed {
        outcome.durability = if synced {
            "full-sync-confirmed"
        } else {
            "sync-incomplete"
        };
        outcome.path_confirmed = parent.name_is_current()
            && file.metadata().is_ok_and(|held| {
                fs::symlink_metadata(&outcome.output_path)
                    .is_ok_and(|named| (named.dev(), named.ino()) == (held.dev(), held.ino()))
            });
    }
    outcome
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn pin_limit_is_enforced_before_canonicality() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("qv-control-{}", to_hex(&nonce)));
        let limit = qvault_core::carrier::RecoveryIntent::MAXIMUM_ENCODED_BYTES;
        for size in [4095, 4096, 4097] {
            fs::write(&path, vec![0; size]).unwrap();
            let bytes = read_bounded_control(&path, "intent", limit as u64);
            assert_eq!(bytes.is_ok(), size <= 4096);
            if let Ok(bytes) = bytes {
                assert!(
                    qvault_core::carrier::RecoveryIntent::from_canonical_json(&bytes, || false)
                        .is_err()
                );
            }
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn failed_anonymous_setup_does_not_claim_cleanup_was_unnecessary() {
        use std::os::unix::fs::PermissionsExt;
        if qvault_directory::effective_user_id() == 0 {
            return; // Root bypasses the directory's write permission.
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("qv-readonly-{}", to_hex(&nonce)));
        fs::DirBuilder::new().mode(0o500).create(&root).unwrap();
        let parent = OutputParent::open(&root).unwrap();
        let outcome = publish_stream(&parent, "capsule.qvct".as_ref(), |_| {
            panic!("setup returned an fd")
        });
        assert_eq!(outcome.cleanup, "incomplete");
        assert_eq!(outcome.visibility, "not-committed");
        assert!(!outcome.output_path.exists());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn interrupted_anonymous_carrier_has_no_recoverable_staging_name() {
        const CHILD_DIR: &str = "QV_TEST_ANONYMOUS_CARRIER_DIRECTORY";
        if let Some(path) = std::env::var_os(CHILD_DIR) {
            let parent = OutputParent::open(Path::new(&path)).unwrap();
            publish_stream(&parent, "carrier.qvct".as_ref(), |file| {
                file.write_all_at(b"synthetic transparent share", 0)?;
                assert_eq!(file.metadata()?.nlink(), 0);
                assert_eq!(fs::read_dir(&parent.requested)?.count(), 0);
                // End the helper process without running Rust destructors.
                std::process::exit(79);
            });
            panic!("child returned from publication");
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("qv-carrier-{}", to_hex(&nonce)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("interrupted_anonymous_carrier_has_no_recoverable_staging_name")
            .env(CHILD_DIR, &root)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(79));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let parent = OutputParent::open(&root).unwrap();
        let name = OsStr::new("carrier.qvct");
        let failed = publish_stream(&parent, name, |file| {
            file.write_all_at(b"synthetic partial input", 0)?;
            Err(io::ErrorKind::Interrupted.into())
        });
        assert_eq!(failed.visibility, "not-committed");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let first = publish_stream(&parent, name, |f| f.write_all_at(b"complete", 0));
        assert!(first.complete());
        let second = publish_stream(&parent, name, |f| f.write_all_at(b"another value", 0));
        assert_eq!(second.visibility, "not-committed");
        assert_eq!(fs::read(root.join(name)).unwrap(), b"complete");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn creator_reports_filesystem_failures_on_both_sides_of_the_link() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("qv-create-fault-{}", to_hex(&nonce)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let parent = OutputParent::open(&root).unwrap();
        for fault in [
            Some(PublicationFault::Write),
            Some(PublicationFault::StageSync),
            Some(PublicationFault::Cleanup),
            Some(PublicationFault::ParentSync),
            None,
        ] {
            let name = format!("case-{fault:?}");
            let result = publish_file(
                &parent,
                name.as_ref(),
                |file| file.write_all_at(b"verified output", 0),
                fault,
            );
            let linked = !matches!(
                fault,
                Some(PublicationFault::Write | PublicationFault::StageSync)
            );
            assert_eq!(result.complete(), fault.is_none());
            assert_eq!(result.path_confirmed, linked);
            assert_eq!(
                result.visibility,
                if linked { "committed" } else { "not-committed" }
            );
            assert_eq!(result.output_path.exists(), linked);
            if linked {
                assert_eq!(fs::read(&result.output_path).unwrap(), b"verified output");
            }
            let residue = fault == Some(PublicationFault::Cleanup);
            assert_eq!(
                result.cleanup,
                if residue { "incomplete" } else { "complete" }
            );
            assert_eq!(result.stage_path.is_some(), residue);
            if let Some(stage) = result.stage_path {
                assert_eq!(
                    fs::read(stage.join("output.stage")).unwrap(),
                    b"verified output"
                );
            }
            let durability = if !linked {
                "not-requested"
            } else if fault == Some(PublicationFault::ParentSync) {
                "sync-incomplete"
            } else {
                "full-sync-confirmed"
            };
            assert_eq!(result.durability, durability);
        }
        fs::remove_dir_all(root).unwrap();
    }
}
