// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CredentialInputError, CredentialRole, FINEID_PIN2_MIN_LENGTH, PIN_MAX_LENGTH, PIN_MIN_LENGTH,
    PUK_MAX_LENGTH, PUK_MIN_LENGTH, Pin1, Pin2, Puk, UnvalidatedSecret,
};
use zeroize::Zeroize;
const PIN1_TOO_SHORT_LENGTH: usize = PIN_MIN_LENGTH - 1;
const PIN2_TOO_SHORT_LENGTH: usize = PIN_MIN_LENGTH - 1;
const TOO_LONG_LENGTH: usize = PIN_MAX_LENGTH + 1;
const PUK_TOO_SHORT_LENGTH: usize = PUK_MIN_LENGTH - 1;
const PUK_TOO_LONG_LENGTH: usize = PUK_MAX_LENGTH + 1;
/// Valid minimum-length PIN 1 digit fixture.
const VALID_PIN1_DIGITS: &[u8] = b"1234";
/// Valid FINEID-length PIN 2 digit fixture.
const VALID_PIN2_DIGITS: &[u8] = b"123456";
/// PIN digit fixture shorter than the minimum accepted length.
const SHORT_PIN_DIGITS: &[u8] = b"12";

fn input(bytes: &[u8]) -> UnvalidatedSecret {
    UnvalidatedSecret::from_owned_bytes(bytes.to_vec())
}

fn digits(length: usize) -> UnvalidatedSecret {
    UnvalidatedSecret::from_owned_bytes(vec![b'7'; length])
}

fn non_ascii_digits(length: usize) -> UnvalidatedSecret {
    let mut bytes = vec![b'7'; length];
    let last = bytes.last_mut().expect("fixture length is non-zero");
    *last = u8::MAX;
    UnvalidatedSecret::from_owned_bytes(bytes)
}

#[test]
fn role_types_reconstruct_valid_input() {
    let pin1 = Pin1::reconstruct(input(VALID_PIN1_DIGITS)).expect("valid PIN1 fixture");
    let pin2 = Pin2::reconstruct(input(VALID_PIN2_DIGITS)).expect("valid PIN2 fixture");

    assert_eq!(pin1.digit_count(), PIN_MIN_LENGTH);
    assert_eq!(pin1.0.secret_bytes(), VALID_PIN1_DIGITS);
    assert_eq!(pin2.digit_count(), FINEID_PIN2_MIN_LENGTH);
    assert_eq!(pin2.0.secret_bytes(), VALID_PIN2_DIGITS);
}

#[test]
fn pin2_accepts_lengths_below_the_fineid_minimum() {
    // The card is the authority on PIN 2's length; the role type
    // accepts every length from the PIN minimum.
    for length in PIN_MIN_LENGTH..FINEID_PIN2_MIN_LENGTH {
        let pin2 = Pin2::reconstruct(digits(length)).expect("valid PIN2 fixture");
        assert_eq!(pin2.digit_count(), length);
    }
}

#[test]
fn pin1_boundary_lengths_are_enforced() {
    assert!(matches!(
        Pin1::reconstruct(input(b"")),
        Err(CredentialInputError::Empty {
            role: CredentialRole::Pin1,
        })
    ));
    assert!(matches!(
        Pin1::reconstruct(digits(PIN1_TOO_SHORT_LENGTH)),
        Err(CredentialInputError::WrongLength {
            role: CredentialRole::Pin1,
            expected_min: PIN_MIN_LENGTH,
            expected_max: PIN_MAX_LENGTH,
        })
    ));
    assert!(Pin1::reconstruct(digits(PIN_MIN_LENGTH)).is_ok());
    assert!(Pin1::reconstruct(digits(PIN_MAX_LENGTH)).is_ok());
    assert!(matches!(
        Pin1::reconstruct(digits(TOO_LONG_LENGTH)),
        Err(CredentialInputError::WrongLength {
            role: CredentialRole::Pin1,
            expected_min: PIN_MIN_LENGTH,
            expected_max: PIN_MAX_LENGTH,
        })
    ));
    assert!(matches!(
        Pin1::reconstruct(non_ascii_digits(PIN_MIN_LENGTH)),
        Err(CredentialInputError::NonDigit {
            role: CredentialRole::Pin1,
        })
    ));
}

#[test]
fn pin2_boundary_lengths_are_enforced() {
    assert!(matches!(
        Pin2::reconstruct(input(b"")),
        Err(CredentialInputError::Empty {
            role: CredentialRole::Pin2,
        })
    ));
    assert!(matches!(
        Pin2::reconstruct(digits(PIN2_TOO_SHORT_LENGTH)),
        Err(CredentialInputError::WrongLength {
            role: CredentialRole::Pin2,
            expected_min: PIN_MIN_LENGTH,
            expected_max: PIN_MAX_LENGTH,
        })
    ));
    assert!(Pin2::reconstruct(digits(PIN_MIN_LENGTH)).is_ok());
    assert!(Pin2::reconstruct(digits(PIN_MAX_LENGTH)).is_ok());
    assert!(matches!(
        Pin2::reconstruct(digits(TOO_LONG_LENGTH)),
        Err(CredentialInputError::WrongLength {
            role: CredentialRole::Pin2,
            expected_min: PIN_MIN_LENGTH,
            expected_max: PIN_MAX_LENGTH,
        })
    ));
    assert!(matches!(
        Pin2::reconstruct(non_ascii_digits(PIN_MIN_LENGTH)),
        Err(CredentialInputError::NonDigit {
            role: CredentialRole::Pin2,
        })
    ));
}

#[test]
fn puk_boundary_lengths_are_enforced() {
    assert!(matches!(
        Puk::reconstruct(input(b"")),
        Err(CredentialInputError::Empty {
            role: CredentialRole::Puk,
        })
    ));
    assert!(matches!(
        Puk::reconstruct(digits(PUK_TOO_SHORT_LENGTH)),
        Err(CredentialInputError::WrongLength {
            role: CredentialRole::Puk,
            expected_min: PUK_MIN_LENGTH,
            expected_max: PUK_MAX_LENGTH,
        })
    ));
    assert!(Puk::reconstruct(digits(PUK_MIN_LENGTH)).is_ok());
    assert!(Puk::reconstruct(digits(PUK_MAX_LENGTH)).is_ok());
    assert!(matches!(
        Puk::reconstruct(digits(PUK_TOO_LONG_LENGTH)),
        Err(CredentialInputError::WrongLength {
            role: CredentialRole::Puk,
            expected_min: PUK_MIN_LENGTH,
            expected_max: PUK_MAX_LENGTH,
        })
    ));
    assert!(matches!(
        Puk::reconstruct(non_ascii_digits(PUK_MIN_LENGTH)),
        Err(CredentialInputError::NonDigit {
            role: CredentialRole::Puk,
        })
    ));
    let puk = Puk::reconstruct(digits(PUK_MAX_LENGTH)).expect("valid PUK fixture");
    assert_eq!(puk.digit_count(), PUK_MAX_LENGTH);
    assert_eq!(format!("{puk:?}"), "Puk([redacted])");
}

#[test]
fn errors_never_retain_the_rejected_byte() {
    let error = Pin1::reconstruct(input(b"12a4")).expect_err("fixture contains a non-digit byte");
    assert_eq!(
        error,
        CredentialInputError::NonDigit {
            role: CredentialRole::Pin1,
        }
    );
}

#[test]
fn debug_is_always_redacted() {
    let raw = input(VALID_PIN1_DIGITS);
    assert_eq!(format!("{raw:?}"), "UnvalidatedSecret([redacted])");

    let pin1 = Pin1::reconstruct(input(VALID_PIN1_DIGITS)).expect("valid PIN1 fixture");
    assert_eq!(format!("{pin1:?}"), "Pin1([redacted])");

    let pin2 = Pin2::reconstruct(input(VALID_PIN2_DIGITS)).expect("valid PIN2 fixture");
    assert_eq!(format!("{pin2:?}"), "Pin2([redacted])");

    let wrong_len =
        Pin1::reconstruct(input(SHORT_PIN_DIGITS)).expect_err("fixture is below minimum length");
    let expected_wrong_len = format!(
        "WrongLength {{ role: Pin1, expected_min: {PIN_MIN_LENGTH}, expected_max: {PIN_MAX_LENGTH} }}"
    );
    assert_eq!(format!("{wrong_len:?}"), expected_wrong_len);

    let non_digit =
        Pin1::reconstruct(input(b"12a4")).expect_err("fixture contains a non-digit byte");
    assert_eq!(format!("{non_digit:?}"), "NonDigit { role: Pin1 }");
}

#[test]
fn display_is_always_shape_only() {
    let empty = Pin1::reconstruct(input(b"")).expect_err("fixture is empty");
    assert_eq!(empty.to_string(), "PIN1 cannot be empty");

    let wrong_len =
        Pin1::reconstruct(input(SHORT_PIN_DIGITS)).expect_err("fixture is below minimum length");
    let expected_wrong_len = format!("PIN1 must contain {PIN_MIN_LENGTH}-{PIN_MAX_LENGTH} digits");
    assert_eq!(wrong_len.to_string(), expected_wrong_len);

    let non_digit =
        Pin1::reconstruct(input(b"12a4")).expect_err("fixture contains a non-digit byte");
    assert_eq!(non_digit.to_string(), "PIN1 must contain only ASCII digits");
}

#[test]
fn unvalidated_storage_is_zeroizable() {
    let mut raw = input(VALID_PIN1_DIGITS);
    raw.zeroize();
    assert!(raw.bytes.iter().all(|byte| *byte == 0));
}
