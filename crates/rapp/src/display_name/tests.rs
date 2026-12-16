// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DISPLAY_NAME_MAX_BYTES, DisplayName, DisplayNameError};

const TWO_BYTE_UTF8_CHARACTER: &str = "\u{f6}";
const BLANK_DISPLAY_NAMES: &[&str] = &["", " ", " \t ", "\u{a0}"];

#[test]
fn the_bound_counts_bytes() {
    let at_bound = "a".repeat(DISPLAY_NAME_MAX_BYTES);
    assert!(DisplayName::parse(at_bound.clone()).is_ok());
    assert_eq!(
        DisplayName::parse(at_bound + "a"),
        Err(DisplayNameError::TooLong)
    );
    let half = DISPLAY_NAME_MAX_BYTES / TWO_BYTE_UTF8_CHARACTER.len();
    assert!(DisplayName::parse(TWO_BYTE_UTF8_CHARACTER.repeat(half)).is_ok());
    assert_eq!(
        DisplayName::parse(TWO_BYTE_UTF8_CHARACTER.repeat(half) + "a"),
        Err(DisplayNameError::TooLong)
    );
}

#[test]
fn a_blank_name_is_refused() {
    for blank in BLANK_DISPLAY_NAMES {
        assert_eq!(
            DisplayName::parse((*blank).to_owned()),
            Err(DisplayNameError::Blank),
            "{blank:?}"
        );
    }
    assert!(DisplayName::parse(" x ".to_owned()).is_ok());
}
