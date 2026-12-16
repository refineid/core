// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CAN_DIGITS, Can, CanError, UnvalidatedCan};

fn input(text: &str) -> UnvalidatedCan {
    UnvalidatedCan::from_owned_text(text.to_owned())
}

#[test]
fn valid_input_is_reconstructed_once() {
    let can = Can::reconstruct(input("123456")).expect("fixture is a valid CAN");
    assert_eq!(can.digit_count(), CAN_DIGITS);
    assert_eq!(can.0, *b"123456");
}

#[test]
fn structural_failures_are_typed() {
    assert!(matches!(Can::reconstruct(input("")), Err(CanError::Empty)));
    assert!(matches!(
        Can::reconstruct(input("12345")),
        Err(CanError::WrongLength)
    ));
    assert!(matches!(
        Can::reconstruct(input("1234567")),
        Err(CanError::WrongLength)
    ));
    assert!(matches!(
        Can::reconstruct(input("12a456")),
        Err(CanError::NonDigit)
    ));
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
fn every_six_digit_value_is_structurally_valid() {
    for text in ["000000", "000001", "100000", "012300", "010101"] {
        assert!(
            Can::reconstruct(input(text)).is_ok(),
            "valid six-digit candidate should be accepted"
        );
    }
}

#[test]
fn debug_is_always_redacted() {
    let raw = input("123456");
    assert_eq!(format!("{raw:?}"), "UnvalidatedCan([redacted])");

    let can = Can::reconstruct(input("123456")).expect("fixture is a valid CAN");
    assert_eq!(format!("{can:?}"), "Can([redacted])");
}

#[test]
fn organisation_can_cannot_be_classified_for_storage() {
    use super::{CanCardType, Personal};

    let org = Can::reconstruct(input("123456")).expect("valid");
    assert!(
        org.classify_for_storage(CanCardType::Organisation)
            .is_none()
    );

    let personal = Can::reconstruct(input("123456")).expect("valid");
    let storable: Can<Personal> = personal
        .classify_for_storage(CanCardType::Personal)
        .expect("personal card CAN is storable");
    assert_eq!(storable.digit_count(), CAN_DIGITS);
    assert_eq!(format!("{storable:?}"), "Can([redacted])");
}
