// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{AnnouncementCandidate, HINT_SIZE, decode_list, most_recently_used, values};

const OLDER_MS: u64 = 1;
const NEWER_MS: u64 = 2;
const LOW_HINT: u8 = 0x01;
const HIGH_HINT: u8 = 0x02;
const NEWEST_HINT: u8 = 0x03;
const LIMIT: usize = 2;
const ENTRY: &str = "0123456789abcdef";

#[test]
fn the_most_recently_used_are_announced_with_ties_by_hint() {
    let candidate = |byte, last_used_ms| AnnouncementCandidate {
        hint: [byte; HINT_SIZE],
        last_used_ms,
    };
    let chosen = most_recently_used(
        &[
            candidate(HIGH_HINT, OLDER_MS),
            candidate(NEWEST_HINT, NEWER_MS),
            candidate(LOW_HINT, OLDER_MS),
        ],
        LIMIT,
    );
    assert_eq!(chosen, [[NEWEST_HINT; HINT_SIZE], [LOW_HINT; HINT_SIZE]]);
}

#[test]
fn keys_match_without_regard_to_case_but_only_once() {
    assert_eq!(
        values(&[("V", "1"), ("Mode", "session")], ["v", "mode"]),
        Some([Some("1"), Some("session")])
    );
    assert_eq!(values(&[("v", "1"), ("V", "1")], ["v"]), None);
    assert_eq!(values(&[("x", "1")], ["v"]), None);
}

#[test]
fn hint_lists_take_lowercase_entries_only() {
    assert!(decode_list(ENTRY, LIMIT).is_some());
    assert!(decode_list(&ENTRY.to_uppercase(), LIMIT).is_none());
    assert!(decode_list("", LIMIT).is_none());
    assert!(decode_list(&[ENTRY; LIMIT + 1].join(","), LIMIT).is_none());
}
