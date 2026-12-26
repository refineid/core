// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    EcdsaP256, EcdsaP384, RSA_3072_MODULUS_BYTES, RecoveredPlaintext, RsaCryptogram,
    RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256, RsaPssSha384, RsaPssSha512,
    Signature, SignatureError, SignatureLength as _,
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
    assert_eq!(
        error,
        SignatureError::Width {
            got: RSA_3072_MODULUS_BYTES,
            expected: ECDSA_P384_SIG_BYTES
        }
    );
}

#[test]
fn an_empty_signature_is_rejected() {
    let error = Signature::<RsaPssSha256>::from_card_bytes(Vec::new()).expect_err("empty");
    assert_eq!(
        error,
        SignatureError::Width {
            got: 0,
            expected: RSA_3072_MODULUS_BYTES
        }
    );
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
fn refuse_zero_representatives_and_each_zero_component_at_admission() {
    assert_eq!(
        Signature::<RsaPkcs1Sha256>::from_card_bytes(vec![0; RSA_3072_MODULUS_BYTES]),
        Err(SignatureError::Degenerate)
    );
    let bytes = vec![SAMPLE_BYTE; RSA_3072_MODULUS_BYTES];
    assert_eq!(
        Signature::<RsaPkcs1Sha256>::from_card_bytes(bytes.clone())
            .expect("RSA")
            .into_bytes(),
        bytes
    );
    fn check_curve<A: super::SignatureLength>() {
        const COMPONENTS: usize = 2;
        const SECOND: u8 = 0x31;
        let half = A::SIG_BYTES / COMPONENTS;
        for (r, s) in [(0, SAMPLE_BYTE), (SAMPLE_BYTE, 0)] {
            let bytes = [vec![r; half], vec![s; half]].concat();
            assert!(matches!(
                Signature::<A>::from_card_bytes(bytes),
                Err(SignatureError::Degenerate)
            ));
        }
        let bytes = [vec![SAMPLE_BYTE; half], vec![SECOND; half]].concat();
        assert_eq!(
            Signature::<A>::from_card_bytes(bytes.clone())
                .expect("r and s")
                .into_bytes(),
            bytes
        );
        for size in [0, 1, A::SIG_BYTES - 1, A::SIG_BYTES + 1] {
            assert!(matches!(
                Signature::<A>::from_card_bytes(vec![0; size]),
                Err(SignatureError::Width { .. })
            ));
        }
    }
    check_curve::<EcdsaP256>();
    check_curve::<EcdsaP384>();
}

#[test]
fn recovered_plaintext_debug_shows_only_the_length() {
    let plaintext = RecoveredPlaintext::new(vec![SAMPLE_BYTE; ECDSA_P384_SIG_BYTES]);
    let rendered = format!("{plaintext:?}");
    assert!(rendered.contains("len"));
    let fill = format!("{SAMPLE_BYTE}");
    assert!(!rendered.contains(&fill), "no byte values in Debug");
}
