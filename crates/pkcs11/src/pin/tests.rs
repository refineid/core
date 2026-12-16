// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PinBytes, validate_digits};

/// Synthetic PIN candidate shorter than [`PinBytes::MIN_LENGTH`].
const TOO_SHORT_PIN_CANDIDATE: &[u8] = b"12";

#[test]
fn pin_role_error_debug_does_not_leak_candidate_length_or_offset() {
    let err = validate_digits(
        TOO_SHORT_PIN_CANDIDATE,
        PinBytes::MIN_LENGTH,
        PinBytes::MAX_LENGTH,
    )
    .expect_err("fixture is below minimum length");
    let expected_debug = format!(
        "WrongLength {{ expected_min: {}, expected_max: {} }}",
        PinBytes::MIN_LENGTH,
        PinBytes::MAX_LENGTH
    );
    assert_eq!(format!("{err:?}"), expected_debug);

    let err_non_digit = validate_digits(b"12a4", PinBytes::MIN_LENGTH, PinBytes::MAX_LENGTH)
        .expect_err("fixture contains a non-digit byte");
    assert_eq!(format!("{err_non_digit:?}"), "NonDigit");
}

#[test]
fn pin_role_error_display_is_always_shape_only() {
    let err_empty = validate_digits(b"", PinBytes::MIN_LENGTH, PinBytes::MAX_LENGTH)
        .expect_err("fixture is empty");
    assert_eq!(err_empty.to_string(), "PIN input is empty");

    let err_wrong_len = validate_digits(
        TOO_SHORT_PIN_CANDIDATE,
        PinBytes::MIN_LENGTH,
        PinBytes::MAX_LENGTH,
    )
    .expect_err("fixture is below minimum length");
    let expected_wrong_len = format!(
        "PIN length outside expected range [{}, {}]",
        PinBytes::MIN_LENGTH,
        PinBytes::MAX_LENGTH
    );
    assert_eq!(err_wrong_len.to_string(), expected_wrong_len);

    let err_non_digit = validate_digits(b"12a4", PinBytes::MIN_LENGTH, PinBytes::MAX_LENGTH)
        .expect_err("fixture contains a non-digit byte");
    assert_eq!(
        err_non_digit.to_string(),
        "PIN must contain only ASCII digits"
    );
}
