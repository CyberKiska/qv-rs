//! Filesystem and secret-input helpers shared by the V3 commands that read explicit
//! inputs and publish new private outputs. Unix only.
//!
//! Durability: `File::sync_all` issues `fcntl(F_FULLFSYNC)` on Apple targets and
//! `fsync` elsewhere (Rust std), for files and directories alike.
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use qvault_core::error::{coded, QvCode};
use qvault_openssl_provider::PKCS8_BACKUP_SECRET_BYTES;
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
    if metadata.file_type().is_socket() {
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
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let read = (|| -> std::io::Result<Zeroizing<Vec<u8>>> {
            let mut file = File::open("/dev/fd/3")?;
            if !is_anonymous_secret_pipe(&file)? {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            let mut bytes = Zeroizing::new(vec![0_u8; expected + 1]);
            let mut total = 0;
            while total < bytes.len() {
                let count = file.read(&mut bytes[total..])?;
                if count == 0 {
                    break;
                }
                total += count;
            }
            bytes.truncate(total);
            Ok(bytes)
        })();
        let _ = sender.send(read);
    });
    let bytes = receiver
        .recv_timeout(std::time::Duration::from_secs(SECRET_TIMEOUT_SECONDS))
        .map_err(|_| unusable())?
        .map_err(|_| unusable())?;
    if bytes.len() != expected {
        return Err(unusable());
    }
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
