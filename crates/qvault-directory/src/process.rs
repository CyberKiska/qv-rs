//! Process-wide hardening for commands that hold keys, recovery secrets or plaintext: no core
//! file, a flag that termination signals set so a command stops at its next cancellation point
//! and still runs its cleanup, and the OS build that names the platform tuple.
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use super::status;

static TERMINATION: AtomicBool = AtomicBool::new(false);

// Only an atomic store: async-signal-safe.
extern "C" fn record_termination(_: libc::c_int) {
    TERMINATION.store(true, Ordering::SeqCst);
}

/// Set the core-file limit to zero, soft and hard, and on Linux mark the process not dumpable,
/// so a crash or a signal cannot write process memory to disk.
pub fn disable_core_dumps() -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // The limit is a live, initialized value for the call.
    status(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) })?;
    #[cfg(target_os = "linux")]
    status(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })?;
    Ok(())
}

/// The current core-file limits, soft and hard.
pub fn core_dump_limits() -> io::Result<(libc::rlim_t, libc::rlim_t)> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // The output is a live value for the call.
    status(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) })?;
    Ok((limit.rlim_cur, limit.rlim_max))
}

/// From here on SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP only set the termination flag.
pub fn record_termination_signals() -> io::Result<()> {
    for signal in [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGTSTP,
    ] {
        // A zeroed sigaction is a valid starting value; the handler, mask and flags are set below.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction =
            record_termination as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        // The mask and action are live for both calls.
        status(unsafe { libc::sigemptyset(&mut action.sa_mask) })?;
        status(unsafe { libc::sigaction(signal, &action, ptr::null_mut()) })?;
    }
    Ok(())
}

pub fn termination_requested() -> bool {
    TERMINATION.load(Ordering::SeqCst)
}

/// The running OS build (`kern.osversion`, for example 26B131).
#[cfg(target_os = "macos")]
pub fn os_build() -> io::Result<String> {
    let mut buffer = [0_u8; 64];
    let mut length = buffer.len();
    // The name is NUL-terminated; the buffer and its length are live and match.
    status(unsafe {
        libc::sysctlbyname(
            c"kern.osversion".as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut length,
            ptr::null_mut(),
            0,
        )
    })?;
    let text = std::ffi::CStr::from_bytes_until_nul(buffer.get(..length).unwrap_or_default())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?
        .to_str()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok(text.to_owned())
}

#[cfg(not(target_os = "macos"))]
pub fn os_build() -> io::Result<String> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Duplicate fd 3 without reopening a path or waiting for a FIFO writer.
/// The caller must validate the descriptor before either reading or changing its flags.
pub fn duplicate_secret_input() -> io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    // No pointers. Missing fd 3 fails with EBADF.
    let fd = unsafe { libc::fcntl(3, libc::F_DUPFD_CLOEXEC, 4) };
    status(fd)?;
    // A successful fcntl returned a newly owned descriptor.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Read an exclusively supplied anonymous pipe or socket up to EOF or a full buffer.
/// Duplicates share file status flags. Restore the original flags on ordinary exit.
/// The caller owns and wipes the buffer even on refusal.
pub fn read_pipe(
    file: &mut std::fs::File,
    output: &mut [u8],
    timeout: std::time::Duration,
) -> io::Result<usize> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    let started = Instant::now();
    let fd = file.as_raw_fd();
    // The file remains live throughout both flag changes. All arguments are integers.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    status(flags)?;
    status(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    let result = (|| {
        let mut used = 0;
        loop {
            if termination_requested() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if used == output.len() {
                return Ok(used);
            }
            match file.read(&mut output[used..]) {
                Ok(0) => return Ok(used),
                Ok(count) => used += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // A restarted sleep cannot extend the deadline by a full read timeout.
                    std::thread::sleep(remaining.min(Duration::from_millis(10)));
                }
                Err(error) => return Err(error),
            }
        }
    })();
    status(unsafe { libc::fcntl(fd, libc::F_SETFL, flags) })?;
    result
}

/// A zero-length datagram is not end of file. Only a byte stream has the
/// required framing semantics for a socket used as a secret pipe.
#[cfg(target_os = "macos")]
pub fn is_stream_socket(file: &std::fs::File) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut kind: libc::c_int = 0;
    let size = std::mem::size_of_val(&kind) as libc::socklen_t;
    let mut length = size;
    // Both outputs are live and nonoverlapping. SO_TYPE returns one int.
    status(unsafe {
        libc::getsockopt(
            file.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            std::ptr::addr_of_mut!(kind).cast(),
            &mut length,
        )
    })?;
    Ok(length == size && kind == libc::SOCK_STREAM)
}
