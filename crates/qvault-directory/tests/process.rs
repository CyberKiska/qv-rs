#![cfg(unix)]
use qvault_directory::process;

#[test]
fn hardening_takes_effect_in_this_process() {
    process::disable_core_dumps().unwrap();
    assert_eq!(process::core_dump_limits().unwrap(), (0, 0));
    assert!(!process::termination_requested());
    process::record_termination_signals().unwrap();
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // The handler only sets the flag, so the process keeps running.
        assert_eq!(unsafe { libc::raise(signal) }, 0);
    }
    assert!(process::termination_requested());
    #[cfg(target_os = "macos")]
    {
        let build = process::os_build().unwrap();
        assert!(
            (1..=16).contains(&build.len()) && build.bytes().all(|b| b.is_ascii_alphanumeric()),
            "{build}"
        );
    }
}
