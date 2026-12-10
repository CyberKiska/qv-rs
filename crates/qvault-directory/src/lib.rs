//! Descriptor-relative operations for publishing a complete private tree. All
//! names supplied by callers are single normal components and never followed.
#![cfg(unix)]
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

pub mod process;

fn component(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    CString::new(bytes).map_err(Into::into)
}

fn status(value: libc::c_int) -> io::Result<()> {
    if value == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open(parent: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // Both descriptors/names are live for the call. The returned descriptor is new and exclusively owned.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn directory(parent: &File, name: &OsStr) -> io::Result<File> {
    open(
        parent,
        &component(name)?,
        libc::O_RDONLY | libc::O_DIRECTORY,
    )
}
pub fn make_directory(parent: &File, name: &OsStr) -> io::Result<File> {
    let name = component(name)?;
    // mkdirat fails on any preexisting name.
    status(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) })?;
    open(parent, &name, libc::O_RDONLY | libc::O_DIRECTORY)
}
pub fn make_file(parent: &File, name: &OsStr) -> io::Result<File> {
    open(
        parent,
        &component(name)?,
        libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
    )
}
/// Open a regular file through held descriptors, refusing symbolic links at every component.
pub fn regular_path(path: &std::path::Path) -> io::Result<File> {
    open_path(path, regular)
}

pub fn directory_path(path: &std::path::Path) -> io::Result<File> {
    open_path(path, directory)
}

fn open_path(
    path: &std::path::Path,
    last: fn(&File, &OsStr) -> io::Result<File>,
) -> io::Result<File> {
    use std::path::Component;
    let absolute = std::path::absolute(path)?;
    let mut parts = absolute.components().peekable();
    if parts.next() != Some(Component::RootDir) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut parent = File::open("/")?;
    while let Some(Component::Normal(name)) = parts.next() {
        if parts.peek().is_none() {
            return last(&parent, name);
        }
        #[cfg(target_os = "macos")]
        let flags = libc::O_SEARCH;
        #[cfg(target_os = "linux")]
        let flags = libc::O_PATH | libc::O_DIRECTORY;
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        parent = open(&parent, &component(name)?, flags)?;
    }
    Err(io::ErrorKind::InvalidInput.into())
}

pub fn regular(parent: &File, name: &OsStr) -> io::Result<File> {
    let name = component(name)?;
    // Refuse special files before open. Compare identity again on the held fd.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    status(unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let file = open(parent, &name, libc::O_RDONLY)?;
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    #[allow(clippy::unnecessary_cast)] // dev_t is signed on Darwin and unsigned on Linux.
    let device = stat.st_dev as u64;
    if !metadata.is_file() || metadata.dev() != device || metadata.ino() != stat.st_ino {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}
pub fn remove(parent: &File, name: &OsStr, is_directory: bool) -> io::Result<()> {
    let name = component(name)?;
    status(unsafe {
        libc::unlinkat(
            parent.as_raw_fd(),
            name.as_ptr(),
            if is_directory { libc::AT_REMOVEDIR } else { 0 },
        )
    })
}
/// Publish a regular file without following the source or replacing a target.
pub fn link_file(source: &File, old: &OsStr, target: &File, new: &OsStr) -> io::Result<()> {
    let old = component(old)?;
    let new = component(new)?;
    status(unsafe {
        libc::linkat(
            source.as_raw_fd(),
            old.as_ptr(),
            target.as_raw_fd(),
            new.as_ptr(),
            0,
        )
    })
}

pub fn rename_exclusive(source: &File, old: &OsStr, target: &File, new: &OsStr) -> io::Result<()> {
    let old = component(old)?;
    let new = component(new)?;
    #[cfg(target_os = "macos")]
    return status(unsafe {
        libc::renameatx_np(
            source.as_raw_fd(),
            old.as_ptr(),
            target.as_raw_fd(),
            new.as_ptr(),
            libc::RENAME_EXCL,
        )
    });
    #[cfg(target_os = "linux")]
    return status(unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            source.as_raw_fd(),
            old.as_ptr(),
            target.as_raw_fd(),
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        ) as libc::c_int
    });
    #[allow(unreachable_code)]
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn names(directory: &File, maximum: usize) -> io::Result<Vec<OsString>> {
    use std::os::fd::IntoRawFd;
    let handle = open(directory, c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
    // fdopendir takes ownership only on success. A separate open resets the iteration offset.
    let stream = unsafe { libc::fdopendir(handle.as_raw_fd()) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = handle.into_raw_fd();
    struct DirectoryStream(*mut libc::DIR);
    impl Drop for DirectoryStream {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let stream = DirectoryStream(stream);
    let mut result = Vec::new();
    loop {
        // readdir signals EOF with a null result and errno unchanged.
        #[cfg(target_os = "macos")]
        let errno = unsafe { libc::__error() };
        #[cfg(target_os = "linux")]
        let errno = unsafe { libc::__errno_location() };
        unsafe {
            *errno = 0;
        }
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            return if unsafe { *errno } == 0 {
                Ok(result)
            } else {
                Err(io::Error::last_os_error())
            };
        }
        // d_name is NUL-terminated by readdir and remains valid until its next call.
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if result.len() >= maximum {
            return Err(io::ErrorKind::InvalidData.into());
        }
        result.push(OsString::from_vec(bytes.to_vec()));
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn names(_: &File, _: usize) -> io::Result<Vec<OsString>> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Refuse an unexpected inherited access list before staging private names or bytes.
pub fn no_extended_acl(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
            fn acl_free(ptr: *mut libc::c_void) -> libc::c_int;
        }
        // ACL_TYPE_EXTENDED = 0x100 in Darwin's sys/acl.h. A missing ACL reports ENOENT.
        let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), 0x100) };
        if !acl.is_null() {
            unsafe {
                acl_free(acl);
            }
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOENT) {
            return Err(error);
        }
    }
    #[cfg(target_os = "linux")]
    for name in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        let size =
            unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if size >= 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let error = io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP)) {
            return Err(error);
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    return Err(io::ErrorKind::Unsupported.into());
    #[allow(unreachable_code)]
    Ok(())
}

/// Free bytes available to this user on the held directory's filesystem.
pub fn available_bytes(directory: &File) -> io::Result<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut mount = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // fstatfs initializes the mount record on success. Check its fixed-size name array.
        status(unsafe { libc::fstatfs(directory.as_raw_fd(), mount.as_mut_ptr()) })?;
        let mount = unsafe { mount.assume_init() };
        if mount.f_flags & libc::MNT_LOCAL as u32 == 0
            || !mount
                .f_fstypename
                .iter()
                .take(5)
                .map(|c| *c as u8)
                .eq(*b"apfs\0")
        {
            return Err(io::ErrorKind::Unsupported.into());
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut mount = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // Require a known disk filesystem. Reject network mounts and memory-backed scratch.
        status(unsafe { libc::fstatfs(directory.as_raw_fd(), mount.as_mut_ptr()) })?;
        let fs_type = unsafe { mount.assume_init() }.f_type;
        if !matches!(
            fs_type,
            libc::EXT4_SUPER_MAGIC | libc::XFS_SUPER_MAGIC | libc::BTRFS_SUPER_MAGIC
        ) {
            return Err(io::ErrorKind::Unsupported.into());
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    return Err(io::ErrorKind::Unsupported.into());
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // The descriptor is live. On success fstatvfs initializes the complete structure.
    status(unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) })?;
    let stat = unsafe { stat.assume_init() };
    #[allow(clippy::unnecessary_cast)] // The ABI differs on 32-bit platforms.
    (stat.f_bavail as u64)
        .checked_mul(stat.f_frsize as u64)
        .ok_or(io::ErrorKind::InvalidData.into())
}

/// Open the user's OS-designated scratch directory, ignoring ambient TMPDIR.
pub fn user_scratch_directory() -> io::Result<File> {
    #[cfg(target_os = "macos")]
    let path = {
        let mut buffer = [0; libc::PATH_MAX as usize];
        // confstr writes a NUL-terminated string if the returned size fits this buffer.
        let size = unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_TEMP_DIR,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if size < 2 || size > buffer.len() || buffer[size - 1] != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        std::fs::canonicalize(OsStr::from_bytes(&buffer[..size - 1]))?
    };
    #[cfg(not(target_os = "macos"))]
    let path = std::path::PathBuf::from("/run/user").join(effective_user_id().to_string());
    directory_path(&path)
}

pub fn effective_user_id() -> u32 {
    // geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Install a complete private anonymous file under a fresh directory entry on APFS.
/// No copy-then-rename fallback creates a visible intermediate carrier.
#[cfg(target_os = "macos")]
pub fn clone_unlinked_at(source: &File, directory: &File, name: &OsStr) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = source.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 0
        || meta.uid() != effective_user_id()
        || meta.mode() & 0o7777 != 0o600
        || meta.dev() != directory.metadata()?.dev()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    no_extended_acl(source)?;
    let name = component(name)?;
    // Darwin <sys/clonefile.h>. fclonefileat fails with EEXIST if the destination exists.
    const CLONE_NOOWNERCOPY: u32 = 0x0002;
    status(unsafe {
        libc::fclonefileat(
            source.as_raw_fd(),
            directory.as_raw_fd(),
            name.as_ptr(),
            CLONE_NOOWNERCOPY,
        )
    })
}

#[cfg(not(target_os = "macos"))]
pub fn clone_unlinked_at(_: &File, _: &File, _: &OsStr) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
