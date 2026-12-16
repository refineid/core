// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CAN_DIGITS, Can, CanCardType, CanError, Personal, UnvalidatedCan};

/// Number of decimal digits (`0` through `9`).
const DECIMAL_RADIX: u8 = 10;
/// Largest length probed by the exhaustive length-boundary test.
const MAX_PROBED_LENGTH: usize = CAN_DIGITS + CAN_DIGITS;
/// Non-ASCII character probed to prove non-ASCII input is rejected as `NonDigit`.
const NON_ASCII_CHAR: char = 'ä';

fn unvalidated(text: String) -> UnvalidatedCan {
    UnvalidatedCan::from_owned_text(text)
}

/// Build a canonical valid CAN of exact length [`CAN_DIGITS`] with distinct ascending digits.
fn ascending_can_bytes() -> [u8; CAN_DIGITS] {
    core::array::from_fn(|index| {
        b'0' + (u8::try_from(index).expect("index fits u8") % DECIMAL_RADIX)
    })
}

fn ascending_can_input() -> UnvalidatedCan {
    let bytes = ascending_can_bytes();
    let text = core::str::from_utf8(&bytes)
        .expect("ASCII digits are valid UTF-8")
        .to_owned();
    unvalidated(text)
}

fn repeated_digit_input(digit: char, len: usize) -> UnvalidatedCan {
    unvalidated(core::iter::repeat_n(digit, len).collect())
}

#[test]
fn valid_input_is_reconstructed_once() {
    let expected = ascending_can_bytes();
    let can = Can::reconstruct(ascending_can_input()).expect("valid CAN reconstructs");
    assert_eq!(can.digit_count(), CAN_DIGITS);
    assert_eq!(can.secret().0, expected);
}

#[test]
fn length_boundaries_are_enforced_across_all_sizes() {
    for len in 0..=MAX_PROBED_LENGTH {
        let outcome = Can::reconstruct(repeated_digit_input('0', len));
        if len == 0 {
            assert!(matches!(outcome, Err(CanError::Empty)));
        } else if len == CAN_DIGITS {
            assert!(outcome.is_ok());
        } else {
            assert!(matches!(outcome, Err(CanError::WrongLength)));
        }
    }
}

#[test]
fn every_ascii_byte_at_every_position_is_accepted_iff_ascii_digit() {
    for position in 0..CAN_DIGITS {
        for byte in 0..=i8::MAX as u8 {
            let mut candidate = ascending_can_bytes();
            candidate[position] = byte;
            let text = core::str::from_utf8(&candidate)
                .expect("ASCII bytes are valid UTF-8")
                .to_owned();
            let outcome = Can::reconstruct(unvalidated(text));
            if byte.is_ascii_digit() {
                assert!(outcome.is_ok());
            } else {
                assert!(matches!(outcome, Err(CanError::NonDigit)));
            }
        }
    }

    let mut non_ascii: String = core::iter::repeat_n('0', CAN_DIGITS - 1).collect();
    non_ascii.push(NON_ASCII_CHAR);
    assert!(matches!(
        Can::reconstruct(unvalidated(non_ascii)),
        Err(CanError::WrongLength | CanError::NonDigit)
    ));
}

#[test]
fn leading_zeros_and_every_uniform_digit_can_are_valid() {
    for digit in '0'..='9' {
        let can = Can::reconstruct(repeated_digit_input(digit, CAN_DIGITS))
            .expect("uniform ASCII digit CAN is valid");
        assert_eq!(can.digit_count(), CAN_DIGITS);
    }

    let mut leading_zero_bytes = [b'0'; CAN_DIGITS];
    leading_zero_bytes[CAN_DIGITS - 1] = b'1';
    let leading_zero_text = core::str::from_utf8(&leading_zero_bytes)
        .expect("ASCII digits are valid UTF-8")
        .to_owned();
    assert!(Can::reconstruct(unvalidated(leading_zero_text)).is_ok());
}

#[test]
fn can_error_format_does_not_leak_candidate_length_or_offset() {
    let empty = CanError::Empty;
    assert_eq!(format!("{empty}"), "CAN cannot be empty");
    assert_eq!(format!("{empty:?}"), "Empty");

    let wrong_len = CanError::WrongLength;
    assert_eq!(
        format!("{wrong_len}"),
        format!("CAN must contain exactly {CAN_DIGITS} digits")
    );
    assert_eq!(format!("{wrong_len:?}"), "WrongLength");

    let non_digit = CanError::NonDigit;
    assert_eq!(format!("{non_digit}"), "CAN must contain ASCII digits only");
    assert_eq!(format!("{non_digit:?}"), "NonDigit");
}

#[test]
fn debug_is_always_redacted() {
    let raw = ascending_can_input();
    assert_eq!(format!("{raw:?}"), "UnvalidatedCan([redacted])");

    let can = Can::reconstruct(ascending_can_input()).expect("valid CAN reconstructs");
    assert_eq!(format!("{can:?}"), "Can([redacted])");
    assert_eq!(format!("{:?}", can.secret()), "CanSecret([redacted])");
}

#[test]
fn organisation_can_cannot_be_classified_for_storage() {
    let org = Can::reconstruct(ascending_can_input()).expect("valid CAN reconstructs");
    assert!(
        org.classify_for_storage(CanCardType::Organisation)
            .is_none()
    );

    let personal = Can::reconstruct(ascending_can_input()).expect("valid CAN reconstructs");
    let storable: Can<Personal> = personal
        .classify_for_storage(CanCardType::Personal)
        .expect("personal card CAN is storable");
    assert_eq!(storable.digit_count(), CAN_DIGITS);
    assert_eq!(format!("{storable:?}"), "Can([redacted])");
}
