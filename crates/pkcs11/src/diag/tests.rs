// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{SinkChoice, choose_sink};

const LOG_PATH: &str = "operator.log";

#[test]
fn sink_choice_table() {
    for privileged in [false, true] {
        // Nothing set, an empty path, or a debug value other than
        // "1": logging stays off.
        assert_eq!(choose_sink(None, None, privileged), None);
        assert_eq!(choose_sink(Some(""), None, privileged), None);
        assert_eq!(choose_sink(None, Some("0"), privileged), None);
        assert_eq!(choose_sink(None, Some(""), privileged), None);
        // REFINEID_DEBUG=1 alone selects stderr, privileged or not.
        assert_eq!(
            choose_sink(None, Some("1"), privileged),
            Some(SinkChoice::Stderr)
        );
        assert_eq!(
            choose_sink(Some(""), Some("1"), privileged),
            Some(SinkChoice::Stderr)
        );
    }
    // An unprivileged process gets the named file, which wins over
    // stderr.
    assert_eq!(
        choose_sink(Some(LOG_PATH), None, false),
        Some(SinkChoice::File(LOG_PATH))
    );
    assert_eq!(
        choose_sink(Some(LOG_PATH), Some("1"), false),
        Some(SinkChoice::File(LOG_PATH))
    );
    // A privileged process ignores the path: off, or stderr when
    // REFINEID_DEBUG=1.
    assert_eq!(choose_sink(Some(LOG_PATH), None, true), None);
    assert_eq!(
        choose_sink(Some(LOG_PATH), Some("1"), true),
        Some(SinkChoice::Stderr)
    );
}

#[cfg(unix)]
#[test]
fn log_file_is_created_owner_only() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    // The permission bits of `st_mode`: owner, group and other rwx.
    const PERMISSION_BITS: u32 = 0o777;

    let unique_name = format!("refineid-test-diag-log-mode-{}", std::process::id());
    let temp_dir = std::env::temp_dir().join(unique_name);
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create test base dir");

    let log_path = temp_dir.join(LOG_PATH);
    let mut file = super::open_log_file(&log_path).expect("open new log file");
    file.write_all(b"line\n").expect("write log line");
    drop(file);

    let mode = std::fs::metadata(&log_path)
        .expect("log file metadata")
        .permissions()
        .mode()
        & PERMISSION_BITS;
    assert_eq!(mode, super::LOG_FILE_MODE);

    // Reopening appends to the existing file.
    let mut file = super::open_log_file(&log_path).expect("reopen log file");
    file.write_all(b"line\n").expect("append log line");
    drop(file);
    let contents = std::fs::read_to_string(&log_path).expect("read log file");
    assert_eq!(contents, "line\nline\n");

    let _ = std::fs::remove_dir_all(&temp_dir);
}
