// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{decrypt, encrypt};
use crate::values;

/// A fixed transaction key for the round-trip.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test JWE key fixture.
const KEY: [u8; values::TRANSACTION_KEY_LENGTH] = *b"0123456789abcdef0123456789abcdef";

/// Flips the key's first octet for the wrong-key refusal.
const KEY_FLIP_MASK: u8 = 0x01;

/// Encrypt then decrypt returns the plaintext.
#[test]
fn round_trip() {
    let sealed = encrypt(b"execute me", &KEY).expect("encrypts");
    assert_eq!(
        decrypt(sealed.as_bytes(), &KEY).as_deref(),
        Ok(b"execute me".as_slice())
    );
}

/// A tampered envelope is refused, and the wrong key with it.
#[test]
fn tampered_envelope_is_refused() {
    let sealed = encrypt(b"execute me", &KEY).expect("encrypts");
    let mut tampered = sealed.clone();
    tampered.push('A');
    assert!(decrypt(tampered.as_bytes(), &KEY).is_err());
    let mut wrong = KEY;
    wrong[0] ^= KEY_FLIP_MASK;
    assert!(decrypt(sealed.as_bytes(), &wrong).is_err());
}

/// Malformed envelopes, duplicate JOSE header keys, and unsupported
/// `crit`/`zip` parameters are refused.
#[test]
fn malformed_envelopes_are_refused() {
    assert!(decrypt(b"a.b.c", &KEY).is_err());
    assert!(decrypt(b"e30.e30.e30.e30.e30", &KEY).is_err());
    let iv = crate::base64::encode_url(&[0_u8; values::JWE_INITIALIZATION_VECTOR_LENGTH]);
    let tag = crate::base64::encode_url(&[0_u8; values::JWE_TAG_LENGTH]);
    for bad_header in [
        r#"{"alg":"none","alg":"dir","enc":"A256GCM"}"#,
        r#"{"alg":"dir","enc":"A256GCM","crit":["exp"]}"#,
        r#"{"alg":"dir","enc":"A256GCM","zip":"DEF"}"#,
    ] {
        let encoded = crate::base64::encode_url(bad_header.as_bytes());
        let token = format!("{encoded}..{iv}..{tag}");
        assert!(decrypt(token.as_bytes(), &KEY).is_err(), "{bad_header}");
    }
}
