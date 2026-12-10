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
