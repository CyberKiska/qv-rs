#![cfg(unix)]
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use qvault_directory::process;

#[test]
fn partial_input_times_out_without_a_reader_or_changed_flags() {
    let (reader, mut writer) = io::pipe().unwrap();
    let mut file = File::from(OwnedFd::from(reader));
    let flags = |file: &File| unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let before = flags(&file);
    assert_ne!(before, -1);
    writer.write_all(b"partial").unwrap();
    let mut buffer = [0; 16];
    let start = Instant::now();
    let error = process::read_pipe(&mut file, &mut buffer, Duration::from_millis(50)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(&buffer[..7], b"partial");
    assert_eq!(flags(&file), before);

    writer.write_all(b"later").unwrap();
    drop(writer);
    let mut rest = Vec::new();
    file.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"later");
}
