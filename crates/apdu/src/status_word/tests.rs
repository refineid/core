// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PinRetries, StatusWord};

/// A status word outside the modeled set, for fall-through tests. ISO/IEC 7816-4 response status bytes SW1 and SW2.
const UNMODELED_SW: u16 = 0x6F00;
/// Counter-family value with three retries remaining. ISO/IEC 7816-4 response status bytes SW1 and SW2.
const THREE_RETRIES_SW: u16 = 0x63C3;
/// Retries carried by [`THREE_RETRIES_SW`].
const THREE: u8 = 3;

#[test]
fn success_round_trips() {
    let sw = StatusWord::from_u16(StatusWord::SW_SUCCESS);
    assert!(matches!(sw, StatusWord::Success));
    assert!(sw.is_success());
    assert_eq!(sw.as_u16(), StatusWord::SW_SUCCESS);
}

#[test]
fn pin_incorrect_carries_retries() {
    let sw = StatusWord::from_u16(THREE_RETRIES_SW);
    let three = PinRetries::from_nibble(THREE).expect("fixture fits the nibble");
    assert_eq!(sw, StatusWord::PinIncorrect { retries: three });
    assert_eq!(sw.pin_retries(), Some(three));
    assert_eq!(sw.as_u16(), THREE_RETRIES_SW);
    assert_eq!(three.get(), THREE);
    assert!(!three.is_exhausted());
}

#[test]
fn zero_counter_is_distinct_from_authentication_blocked() {
    let sw = StatusWord::from_u16(StatusWord::SW_PIN_COUNTER_PREFIX);
    let zero = PinRetries::from_nibble(0).expect("zero fits the nibble");
    assert_eq!(sw, StatusWord::PinIncorrect { retries: zero });
    assert!(zero.is_exhausted());
    assert_eq!(
        StatusWord::from_u16(StatusWord::SW_AUTHENTICATION_BLOCKED),
        StatusWord::AuthenticationBlocked
    );
}

#[test]
fn pin_retries_rejects_out_of_nibble_range() {
    assert!(PinRetries::from_nibble(PinRetries::MAX + 1).is_none());
    assert!(PinRetries::from_nibble(u8::MAX).is_none());
    assert_eq!(
        PinRetries::from_nibble(PinRetries::MAX).map(PinRetries::get),
        Some(PinRetries::MAX)
    );
}

#[test]
fn from_bytes_matches_from_u16() {
    let [sw1, sw2] = StatusWord::SW_FILE_NOT_FOUND.to_be_bytes();
    assert_eq!(
        StatusWord::from_bytes(sw1, sw2),
        StatusWord::from_u16(StatusWord::SW_FILE_NOT_FOUND)
    );
    assert_eq!(StatusWord::from_bytes(sw1, sw2), StatusWord::FileNotFound);
}

#[test]
fn unknown_sw_falls_through_to_other() {
    let sw = StatusWord::from_u16(UNMODELED_SW);
    assert_eq!(sw, StatusWord::Other(UNMODELED_SW));
    assert_eq!(sw.as_u16(), UNMODELED_SW);
    assert!(!sw.is_success());
    assert!(sw.pin_retries().is_none());
}

#[test]
fn every_status_word_value_round_trips_through_u16() {
    for sw in 0..=u16::MAX {
        assert_eq!(StatusWord::from_u16(sw).as_u16(), sw);
    }
}

#[test]
fn display_includes_raw_value_and_human_label() {
    let sw = StatusWord::Success;
    let rendered = format!("{sw}");
    let raw = format!("{:#06X}", sw.as_u16());
    assert!(rendered.contains(&raw));
    assert!(rendered.contains("(Success)"));

    let five = PinRetries::from_nibble(THREE).expect("fixture fits the nibble");
    let rendered = format!("{}", StatusWord::PinIncorrect { retries: five });
    assert!(rendered.contains("retries left"));
}
