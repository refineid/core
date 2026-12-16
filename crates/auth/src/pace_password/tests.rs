// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest as _, Sha256};

use super::{KDF_COUNTER_PASSWORD, PacePasswordKey};
use crate::credentials::{Pin1, Pin2, Puk, UnvalidatedSecret};

/// A synthetic PIN.
const PIN_TEXT: &[u8] = b"123456";
/// A second synthetic PIN.
const OTHER_PIN_TEXT: &[u8] = b"654321";
/// A synthetic PUK, eight digits.
const PUK_TEXT: &[u8] = b"12345678";

fn pin1(text: &[u8]) -> Pin1 {
    Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(text.to_vec())).expect("valid PIN 1")
}

fn pin2(text: &[u8]) -> Pin2 {
    Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(text.to_vec())).expect("valid PIN 2")
}

#[test]
fn the_key_is_sha256_of_the_digits_and_the_password_counter() {
    let mut preimage = PIN_TEXT.to_vec();
    preimage.extend_from_slice(&KDF_COUNTER_PASSWORD.to_be_bytes());
    let expected: [u8; super::PACE_PASSWORD_KEY_LEN] = Sha256::digest(&preimage).into();
    assert_eq!(pin1(PIN_TEXT).pace_password_key().as_bytes(), &expected);
}

#[test]
fn both_roles_derive_the_same_key_from_the_same_digits() {
    assert_eq!(
        pin1(PIN_TEXT).pace_password_key().as_bytes(),
        pin2(PIN_TEXT).pace_password_key().as_bytes()
    );
    assert!(
        pin1(PIN_TEXT).pace_password_key().as_bytes()
            != pin1(OTHER_PIN_TEXT).pace_password_key().as_bytes()
    );
}

#[test]
fn the_puk_key_is_the_same_derivation_over_its_digits() {
    let puk = Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(PUK_TEXT.to_vec()))
        .expect("valid PUK");
    let mut preimage = PUK_TEXT.to_vec();
    preimage.extend_from_slice(&KDF_COUNTER_PASSWORD.to_be_bytes());
    let expected: [u8; super::PACE_PASSWORD_KEY_LEN] = Sha256::digest(&preimage).into();
    assert_eq!(puk.pace_password_key().as_bytes(), &expected);
}

#[test]
fn debug_is_redacted() {
    let key = pin1(PIN_TEXT).pace_password_key();
    assert_eq!(format!("{key:?}"), "PacePasswordKey([redacted])");
}

#[test]
fn the_key_zeroizes_on_drop() {
    fn require_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    require_zeroize_on_drop::<PacePasswordKey>();
}
