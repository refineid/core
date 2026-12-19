// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    EcdsaP384, RSA_3072_MODULUS_BYTES, RecoveredPlaintext, RsaCryptogram, RsaPkcs1Sha256,
    RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256, RsaPssSha384, RsaPssSha512, Signature,
    SignatureLength as _,
};
use crate::ECDSA_P384_SIG_BYTES;

/// Arbitrary fill byte for synthetic card bytes.
const SAMPLE_BYTE: u8 = 0xAB;

#[test]
fn a_signature_of_the_fixed_length_constructs() {
    let bytes = vec![SAMPLE_BYTE; ECDSA_P384_SIG_BYTES];
    let signature = Signature::<EcdsaP384>::from_card_bytes(bytes.clone()).expect("exact length");
    assert_eq!(signature.len(), EcdsaP384::SIG_BYTES);
    assert!(!signature.is_empty());
    assert_eq!(signature.as_bytes(), bytes.as_slice());
    assert_eq!(signature.into_bytes(), bytes);
}

#[test]
fn a_signature_of_the_wrong_length_is_rejected() {
    // An RSA-wide buffer offered as a P-384 signature.
    let error = Signature::<EcdsaP384>::from_card_bytes(vec![SAMPLE_BYTE; RSA_3072_MODULUS_BYTES])
        .expect_err("wrong length");
    assert_eq!(error.got, RSA_3072_MODULUS_BYTES);
    assert_eq!(error.expected, ECDSA_P384_SIG_BYTES);
}

#[test]
fn an_empty_signature_is_rejected() {
    let error = Signature::<RsaPssSha256>::from_card_bytes(Vec::new()).expect_err("empty");
    assert_eq!(error.got, 0);
    assert_eq!(error.expected, RSA_3072_MODULUS_BYTES);
}

#[test]
fn every_rsa_signature_scheme_is_modulus_wide() {
    assert_eq!(RsaPkcs1Sha256::SIG_BYTES, RSA_3072_MODULUS_BYTES);
    assert_eq!(RsaPkcs1Sha384::SIG_BYTES, RSA_3072_MODULUS_BYTES);
    assert_eq!(RsaPkcs1Sha512::SIG_BYTES, RSA_3072_MODULUS_BYTES);
    assert_eq!(RsaPssSha256::SIG_BYTES, RSA_3072_MODULUS_BYTES);
    assert_eq!(RsaPssSha384::SIG_BYTES, RSA_3072_MODULUS_BYTES);
    assert_eq!(RsaPssSha512::SIG_BYTES, RSA_3072_MODULUS_BYTES);
}

#[test]
fn a_modulus_wide_cryptogram_constructs() {
    let bytes = vec![SAMPLE_BYTE; RSA_3072_MODULUS_BYTES];
    let cryptogram = RsaCryptogram::from_bytes(bytes.clone()).expect("modulus-wide");
    assert_eq!(cryptogram.as_bytes(), bytes.as_slice());
}

#[test]
fn a_short_cryptogram_is_rejected() {
    let error =
        RsaCryptogram::from_bytes(vec![SAMPLE_BYTE; ECDSA_P384_SIG_BYTES]).expect_err("short");
    assert_eq!(error.got, ECDSA_P384_SIG_BYTES);
    assert_eq!(error.expected, RSA_3072_MODULUS_BYTES);
}

#[test]
fn degenerate_signatures_are_detected() {
    let all_zero_rsa =
        Signature::<RsaPkcs1Sha256>::from_card_bytes(vec![0_u8; RSA_3072_MODULUS_BYTES])
            .expect("exact RSA width");
    assert!(all_zero_rsa.is_degenerate());

    let nonzero_rsa =
        Signature::<RsaPkcs1Sha256>::from_card_bytes(vec![SAMPLE_BYTE; RSA_3072_MODULUS_BYTES])
            .expect("exact RSA width");
    assert!(!nonzero_rsa.is_degenerate());

    let half_p384 = ECDSA_P384_SIG_BYTES / super::ECDSA_COMPONENT_COUNT;
    let mut zero_r = vec![0_u8; half_p384];
    zero_r.extend(core::iter::repeat_n(SAMPLE_BYTE, half_p384));
    assert!(
        Signature::<EcdsaP384>::from_card_bytes(zero_r)
            .expect("exact ECDSA width")
            .is_degenerate()
    );

    let mut zero_s = vec![SAMPLE_BYTE; half_p384];
    zero_s.extend(core::iter::repeat_n(0_u8, half_p384));
    assert!(
        Signature::<EcdsaP384>::from_card_bytes(zero_s)
            .expect("exact ECDSA width")
            .is_degenerate()
    );

    assert!(
        !Signature::<EcdsaP384>::from_card_bytes(vec![SAMPLE_BYTE; ECDSA_P384_SIG_BYTES])
            .expect("exact ECDSA width")
            .is_degenerate()
    );

    // Short slices passed directly to SignatureLength::is_degenerate must not panic.
    assert!(EcdsaP384::is_degenerate(&[]));
    assert!(crate::container::EcdsaP256::is_degenerate(&[SAMPLE_BYTE]));
}

#[test]
fn recovered_plaintext_debug_shows_only_the_length() {
    let plaintext = RecoveredPlaintext::new(vec![SAMPLE_BYTE; ECDSA_P384_SIG_BYTES]);
    let rendered = format!("{plaintext:?}");
    assert!(rendered.contains("len"));
    let fill = format!("{SAMPLE_BYTE}");
    assert!(!rendered.contains(&fill), "no byte values in Debug");
}
