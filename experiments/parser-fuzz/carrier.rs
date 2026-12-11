#![no_main]
use libfuzzer_sys::fuzz_target;
use qvault_core::carrier::{read_qvcs_structure, read_qvct_structure, read_qvsh};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > 65536 {
        return;
    }
    if read_qvct_structure(bytes).is_ok() {
        assert!(bytes.starts_with(b"QVCT"));
    }
    if read_qvcs_structure(bytes).is_ok() {
        assert!(bytes.starts_with(b"QVCS"));
    }
    if let Ok(share) = read_qvsh(bytes) {
        assert_eq!(bytes.len(), 41);
        assert!(bytes.starts_with(b"QVSH"));
        assert_ne!(share.coordinate, 0);
        assert_eq!(share.evaluations.len(), 32);
        assert!(!share.release_eligible);
    }
});
