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

/// Malformed envelopes, duplicate JOSE header keys, unexpected header
/// parameters, and unsupported `crit`/`zip` parameters are refused.
#[test]
fn malformed_envelopes_are_refused() {
    use aes_gcm::aead::{Aead as _, KeyInit as _};

    /// A256GCM 96-bit initialization vector length (RFC 7518 sec.5.3).
    const IV_LEN: usize = 12;
    /// A256GCM 128-bit authentication tag length (RFC 7518 sec.5.3).
    const TAG_LEN: usize = 16;
    const IV: [u8; IV_LEN] = *b"twelvebytes!";
    const HEADER_REFUSAL: &str = "JWE must use alg=dir and enc=A256GCM";

    assert!(decrypt(b"a.b.c", &KEY).is_err());
    assert!(decrypt(b"e30.e30.e30.e30.e30", &KEY).is_err());
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&KEY).expect("cipher");
    let nonce = aes_gcm::Nonce::from(IV);
    let iv = crate::base64::encode_url(&IV);
    for bad_header in [
        r#"{"alg":"none","alg":"dir","enc":"A256GCM"}"#,
        r#"{"alg":"dir","enc":"A256GCM","crit":["exp"]}"#,
        r#"{"alg":"dir","enc":"A256GCM","zip":"DEF"}"#,
        r#"{"alg":"dir","enc":"A256GCM","kid":"unexpected"}"#,
    ] {
        let encoded = crate::base64::encode_url(bad_header.as_bytes());
        let sealed = cipher
            .encrypt(
                &nonce,
                aes_gcm::aead::Payload {
                    msg: b"{}",
                    aad: encoded.as_bytes(),
                },
            )
            .expect("encrypts");
        let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
        let token = format!(
            "{encoded}..{iv}.{}.{}",
            crate::base64::encode_url(ct),
            crate::base64::encode_url(tag)
        );
        let error = decrypt(token.as_bytes(), &KEY).expect_err(bad_header);
        assert!(
            error.to_string().contains(HEADER_REFUSAL),
            "expected header refusal for {bad_header}, got {error}"
        );
    }
}

/// Verify compact A256GCM wire format independently via `aes_gcm` and
/// ensure modifying any segment fails authentication.
#[test]
fn independent_aes_gcm_wire_check_and_segment_tampering() {
    use aes_gcm::aead::{Aead as _, KeyInit as _};

    const INDEPENDENT_HEADER: &str = r#"{"alg":"dir","enc":"A256GCM"}"#;
    /// A256GCM 96-bit initialization vector length (RFC 7518 sec.5.3).
    const IV_LEN: usize = 12;
    const INDEPENDENT_IV: [u8; IV_LEN] = *b"twelvebytes!";
    const PLAINTEXT: &[u8] = b"independent-check";
    /// A256GCM 128-bit authentication tag length (RFC 7518 sec.5.3).
    const TAG_LEN: usize = 16;

    let aad = crate::base64::encode_url(INDEPENDENT_HEADER.as_bytes());
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&KEY).expect("cipher");
    let nonce = aes_gcm::Nonce::from(INDEPENDENT_IV);
    let sealed = cipher
        .encrypt(
            &nonce,
            aes_gcm::aead::Payload {
                msg: PLAINTEXT,
                aad: aad.as_bytes(),
            },
        )
        .expect("encrypts");
    let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let compact = format!(
        "{aad}..{}.{}.{}",
        crate::base64::encode_url(&INDEPENDENT_IV),
        crate::base64::encode_url(ct),
        crate::base64::encode_url(tag)
    );
    assert_eq!(decrypt(compact.as_bytes(), &KEY).as_deref(), Ok(PLAINTEXT));

    let mut flipped_iv = INDEPENDENT_IV;
    flipped_iv[0] ^= KEY_FLIP_MASK;
    let bad_iv = format!(
        "{aad}..{}.{}.{}",
        crate::base64::encode_url(&flipped_iv),
        crate::base64::encode_url(ct),
        crate::base64::encode_url(tag)
    );
    assert!(decrypt(bad_iv.as_bytes(), &KEY).is_err());

    let mut flipped_ct = ct.to_vec();
    flipped_ct[0] ^= KEY_FLIP_MASK;
    let bad_ct = format!(
        "{aad}..{}.{}.{}",
        crate::base64::encode_url(&INDEPENDENT_IV),
        crate::base64::encode_url(&flipped_ct),
        crate::base64::encode_url(tag)
    );
    assert!(decrypt(bad_ct.as_bytes(), &KEY).is_err());

    let mut flipped_tag = tag.to_vec();
    flipped_tag[0] ^= KEY_FLIP_MASK;
    let bad_tag = format!(
        "{aad}..{}.{}.{}",
        crate::base64::encode_url(&INDEPENDENT_IV),
        crate::base64::encode_url(ct),
        crate::base64::encode_url(&flipped_tag)
    );
    assert!(decrypt(bad_tag.as_bytes(), &KEY).is_err());
}
