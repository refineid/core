// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{CardKeyProfile, CardOperation, SignatureAlgorithm};
use refineid_remote::{
    DisplayText, RemoteKeyProfile, Sha2Digest, Sha256, Sha384, Sha512, SignatureRequest,
    UnnamedDigest, UnvalidatedDigest,
};

use super::browser_authenticate_operation;

/// Independent SHA-256 / P-256 order width in bytes (FIPS 180-4 / NIST SP 800-186).
const SHA256_LEN: usize = 32;
/// Independent SHA-384 / P-384 order width in bytes (FIPS 180-4 / NIST SP 800-186).
const SHA384_LEN: usize = 48;
/// Independent SHA-512 width in bytes (FIPS 180-4).
const SHA512_LEN: usize = 64;
const FILL: u8 = 0x42;
/// Big-endian or little-endian sentinel one octet.
const SENTINEL_ONE_BYTE: u8 = 1;

#[test]
fn raw_ecdsa_48_byte_digest_maps_for_both_p256_and_p384() {
    let raw = [FILL; SHA384_LEN];
    let unnamed =
        UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&raw)).expect("raw 48-byte");
    let request = SignatureRequest::ecdsa_raw(unnamed).expect("non-degenerate raw 48-byte");
    let context = DisplayText::new("Firefox on laptop".to_owned()).expect("context");

    for (profile, expected_profile) in [
        (RemoteKeyProfile::EcdsaP256, CardKeyProfile::EcdsaP256),
        (RemoteKeyProfile::EcdsaP384, CardKeyProfile::EcdsaP384),
    ] {
        let op = browser_authenticate_operation(&request, profile, &context)
            .expect("compatible ECDSA profile");
        let expected = CardOperation::BrowserAuthenticate {
            origin: refineid_rapp::DisplayText::reconstruct("Firefox on laptop".to_owned())
                .expect("valid origin"),
            key_profile: expected_profile,
            algorithm: SignatureAlgorithm::EcdsaSha384,
            digest: vec![FILL; SHA384_LEN],
        };
        assert_eq!(op, expected);
    }

    assert_eq!(
        browser_authenticate_operation(&request, RemoteKeyProfile::Rsa3072, &context),
        None
    );
}

#[test]
fn rsa_pkcs1_request_rejects_ecdsa_profile() {
    let request = SignatureRequest::rsa_pkcs1_sha256(Sha256::from_bytes([FILL; SHA256_LEN]))
        .expect("non-degenerate rsa");
    let context = DisplayText::new("Firefox on laptop".to_owned()).expect("context");
    assert!(
        browser_authenticate_operation(&request, RemoteKeyProfile::Rsa3072, &context).is_some()
    );
    assert_eq!(
        browser_authenticate_operation(&request, RemoteKeyProfile::EcdsaP384, &context),
        None
    );
}

#[test]
fn wide_ecdsa_requests_with_degenerate_curve_prefixes_are_refused_for_both_curves() {
    let context = DisplayText::new("Firefox on laptop".to_owned()).expect("context");

    // 48-byte digest whose leftmost 32 bytes are zero (degenerate for P-256, valid for P-384).
    let mut p256_zero_prefix_48 = [FILL; SHA384_LEN];
    p256_zero_prefix_48[..SHA256_LEN].fill(0_u8);
    let mut p256_be_one_prefix_48 = p256_zero_prefix_48;
    p256_be_one_prefix_48[SHA256_LEN - 1] = SENTINEL_ONE_BYTE;

    for bytes in [p256_zero_prefix_48, p256_be_one_prefix_48] {
        let hashed = SignatureRequest::ecdsa_hashed(Sha2Digest::Sha384(Sha384::from_bytes(bytes)))
            .expect("full 48-byte digest is non-degenerate");
        let raw = SignatureRequest::ecdsa_raw(
            UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&bytes))
                .expect("48 bytes is registered"),
        )
        .expect("full 48-byte unnamed digest is non-degenerate");
        for request in [hashed, raw] {
            assert_eq!(
                browser_authenticate_operation(&request, RemoteKeyProfile::EcdsaP256, &context),
                None,
                "P-256 must refuse 48-byte digest whose leftmost 32 bytes are degenerate"
            );
            assert!(
                browser_authenticate_operation(&request, RemoteKeyProfile::EcdsaP384, &context)
                    .is_some(),
                "P-384 uses all 48 bytes and must still admit a non-degenerate 48-byte digest"
            );
        }
    }

    // 64-byte digest whose leftmost 48 bytes are zero (degenerate for both P-256 and P-384).
    let mut p384_zero_prefix_64 = [FILL; SHA512_LEN];
    p384_zero_prefix_64[..SHA384_LEN].fill(0_u8);
    let mut p384_ones_prefix_64 = [FILL; SHA512_LEN];
    p384_ones_prefix_64[..SHA384_LEN].fill(u8::MAX);
    let mut p384_le_one_prefix_64 = p384_zero_prefix_64;
    p384_le_one_prefix_64[0] = SENTINEL_ONE_BYTE;

    for bytes in [
        p384_zero_prefix_64,
        p384_ones_prefix_64,
        p384_le_one_prefix_64,
    ] {
        let hashed = SignatureRequest::ecdsa_hashed(Sha2Digest::Sha512(Sha512::from_bytes(bytes)))
            .expect("full 64-byte digest is non-degenerate");
        let raw = SignatureRequest::ecdsa_raw(
            UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&bytes))
                .expect("64 bytes is registered"),
        )
        .expect("full 64-byte unnamed digest is non-degenerate");
        for request in [hashed, raw] {
            assert_eq!(
                browser_authenticate_operation(&request, RemoteKeyProfile::EcdsaP384, &context),
                None,
                "P-384 must refuse 64-byte digest whose leftmost 48 bytes are degenerate"
            );
            assert_eq!(
                browser_authenticate_operation(&request, RemoteKeyProfile::EcdsaP256, &context),
                None,
                "P-256 must also refuse 64-byte digest whose leftmost 32 bytes are degenerate"
            );
        }
    }

    // Non-degenerate 64-byte digest passes both curves and retains all 64 wire bytes.
    let valid_64 = [FILL; SHA512_LEN];
    let hashed_64 =
        SignatureRequest::ecdsa_hashed(Sha2Digest::Sha512(Sha512::from_bytes(valid_64)))
            .expect("valid 64-byte hashed digest");
    let raw_64 = SignatureRequest::ecdsa_raw(
        UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&valid_64))
            .expect("64 bytes is registered"),
    )
    .expect("valid 64-byte raw digest");
    for request in [hashed_64, raw_64] {
        for profile in [RemoteKeyProfile::EcdsaP256, RemoteKeyProfile::EcdsaP384] {
            let op = browser_authenticate_operation(&request, profile, &context)
                .expect("non-degenerate 64-byte digest must be admitted");
            match op {
                CardOperation::BrowserAuthenticate {
                    algorithm, digest, ..
                } => {
                    assert_eq!(algorithm, SignatureAlgorithm::EcdsaSha512);
                    assert_eq!(digest.as_slice(), valid_64.as_slice());
                }
                other => assert_eq!(
                    other,
                    CardOperation::BrowserAuthenticate {
                        origin: refineid_rapp::DisplayText::reconstruct(
                            "Firefox on laptop".to_owned(),
                        )
                        .expect("origin"),
                        key_profile: CardKeyProfile::EcdsaP384,
                        algorithm: SignatureAlgorithm::EcdsaSha512,
                        digest: valid_64.to_vec(),
                    }
                ),
            }
        }
    }
}
