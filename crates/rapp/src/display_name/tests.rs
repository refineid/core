// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DISPLAY_NAME_MAX_BYTES, DisplayName, DisplayNameError};

#[test]
fn the_bound_counts_bytes() {
    let at_bound = "a".repeat(DISPLAY_NAME_MAX_BYTES);
    assert!(DisplayName::parse(at_bound.clone()).is_ok());
    assert_eq!(
        DisplayName::parse(at_bound + "a"),
        Err(DisplayNameError::TooLong)
    );
    let two_byte_character = "\u{f6}";
    let half = DISPLAY_NAME_MAX_BYTES / two_byte_character.len();
    assert!(DisplayName::parse(two_byte_character.repeat(half)).is_ok());
    assert_eq!(
        DisplayName::parse(two_byte_character.repeat(half) + "a"),
        Err(DisplayNameError::TooLong)
    );
}

#[test]
fn a_blank_name_is_refused() {
    for blank in ["", " ", " \t ", "\u{a0}"] {
        assert_eq!(
            DisplayName::parse(blank.to_owned()),
            Err(DisplayNameError::Blank),
            "{blank:?}"
        );
    }
    assert!(DisplayName::parse(" x ".to_owned()).is_ok());
}
