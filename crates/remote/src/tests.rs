// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha256};

use super::{
    DigestHash, DigestLength, DisplayText, RemoteKeyProfile, RemoteOperationError,
    RemoteSignatureAlgorithm, SHA224_LEN, SignatureRequest, SignatureScheme,
};

/// Deterministic non-secret test digest input.
const DIGEST_INPUT: &[u8] = b"refineid-remote vocabulary test input";

/// A non-registered digest length used to verify rejection.
const ODD_DIGEST_LEN: usize = 20;

/// Deterministic non-zero filler byte for synthetic digest fixtures.
const SYNTHETIC_DIGEST_BYTE: u8 = 0x5a;

/// Right-to-left override control character used to verify bidi rejection.
const BIDI_RLO: char = '\u{202E}';

fn valid_request() -> SignatureRequest {
    SignatureRequest::rsa_pkcs1(
        DigestHash::Sha256,
        Sha256::of(DIGEST_INPUT).into_bytes().to_vec(),
    )
    .expect("registered combination")
}

#[test]
fn registry_names_round_trip() {
    for profile in [
        RemoteKeyProfile::EcdsaP256,
        RemoteKeyProfile::EcdsaP384,
        RemoteKeyProfile::Rsa2048,
        RemoteKeyProfile::Rsa3072,
    ] {
        assert_eq!(RemoteKeyProfile::parse(profile.name()), Ok(profile));
    }
    assert_eq!(
        RemoteKeyProfile::parse("ed25519"),
        Err(RemoteOperationError::UnknownName)
    );
    for algorithm in [
        RemoteSignatureAlgorithm::EcdsaSha224,
        RemoteSignatureAlgorithm::EcdsaSha256,
        RemoteSignatureAlgorithm::EcdsaSha384,
        RemoteSignatureAlgorithm::EcdsaSha512,
        RemoteSignatureAlgorithm::RsaPkcs1Sha256,
        RemoteSignatureAlgorithm::RsaPkcs1Sha384,
        RemoteSignatureAlgorithm::RsaPkcs1Sha512,
        RemoteSignatureAlgorithm::RsaPssSha256,
    ] {
        assert_eq!(
            RemoteSignatureAlgorithm::parse(algorithm.name()),
            Ok(algorithm)
        );
    }
    assert_eq!(
        RemoteSignatureAlgorithm::parse("rsa_pkcs1_sha1"),
        Err(RemoteOperationError::UnknownName)
    );
}

#[test]
fn signature_requests_hold_their_invariants_by_construction() {
    let request = valid_request();
    assert_eq!(
        request.scheme(),
        SignatureScheme::RsaPkcs1(DigestHash::Sha256)
    );
    assert_eq!(request.hash(), Some(DigestHash::Sha256));
    assert_eq!(request.digest_length(), DigestLength::Bytes32);
    assert_eq!(request.digest().len(), request.scheme().digest_len());
    assert_eq!(
        request.scheme().named_algorithm(),
        Some(RemoteSignatureAlgorithm::RsaPkcs1Sha256)
    );

    let unregistered = SignatureRequest::rsa_pss(DigestHash::Sha384, vec![1_u8; SHA384_LEN]);
    assert_eq!(unregistered, Err(RemoteOperationError::UnsupportedScheme));

    let unregistered_rsa_224 =
        SignatureRequest::rsa_pkcs1(DigestHash::Sha224, vec![1_u8; SHA224_LEN]);
    assert_eq!(
        unregistered_rsa_224,
        Err(RemoteOperationError::UnsupportedScheme)
    );

    let truncated = {
        let mut digest = Sha256::of(DIGEST_INPUT).into_bytes().to_vec();
        digest.pop();
        SignatureRequest::rsa_pkcs1(DigestHash::Sha256, digest)
    };
    assert!(matches!(
        truncated,
        Err(RemoteOperationError::DigestLength { .. })
    ));
}

#[test]
fn raw_ecdsa_request_carries_length_without_naming_hash_or_curve() {
    for (len, expected_length) in [
        (SHA224_LEN, DigestLength::Bytes28),
        (SHA256_LEN, DigestLength::Bytes32),
        (SHA384_LEN, DigestLength::Bytes48),
        (SHA512_LEN, DigestLength::Bytes64),
    ] {
        let request = SignatureRequest::ecdsa_raw(vec![SYNTHETIC_DIGEST_BYTE; len])
            .expect("registered raw length");
        assert_eq!(request.scheme(), SignatureScheme::EcdsaRaw(expected_length));
        assert_eq!(request.hash(), None);
        assert_eq!(request.digest_length(), expected_length);
        assert_eq!(request.scheme().named_algorithm(), None);
        assert!(
            request
                .scheme()
                .supports_key_profile(RemoteKeyProfile::EcdsaP256)
        );
        assert!(
            request
                .scheme()
                .supports_key_profile(RemoteKeyProfile::EcdsaP384)
        );
        assert!(
            !request
                .scheme()
                .supports_key_profile(RemoteKeyProfile::Rsa2048)
        );
        assert!(
            !request
                .scheme()
                .supports_key_profile(RemoteKeyProfile::Rsa3072)
        );
    }

    assert_eq!(
        SignatureRequest::ecdsa_raw(vec![SYNTHETIC_DIGEST_BYTE; ODD_DIGEST_LEN]),
        Err(RemoteOperationError::UnsupportedDigestLength {
            got: ODD_DIGEST_LEN,
        })
    );
}

#[test]
fn hashed_ecdsa_scheme_is_independent_of_curve() {
    let request =
        SignatureRequest::ecdsa_hashed(DigestHash::Sha384, vec![SYNTHETIC_DIGEST_BYTE; SHA384_LEN])
            .expect("registered hashed ECDSA");
    assert_eq!(request.hash(), Some(DigestHash::Sha384));
    assert_eq!(request.digest_length(), DigestLength::Bytes48);
    assert_eq!(
        request.scheme().named_algorithm(),
        Some(RemoteSignatureAlgorithm::EcdsaSha384)
    );
    // A SHA-384 digest can be signed by P-256 (e.g. TLS 1.2) as well as P-384.
    assert!(
        request
            .scheme()
            .supports_key_profile(RemoteKeyProfile::EcdsaP256)
    );
    assert!(
        request
            .scheme()
            .supports_key_profile(RemoteKeyProfile::EcdsaP384)
    );
    assert!(
        !request
            .scheme()
            .supports_key_profile(RemoteKeyProfile::Rsa3072)
    );
}

#[test]
fn display_text_is_bounded_single_line_and_non_blank() {
    assert_eq!(
        DisplayText::new(String::new()),
        Err(RemoteOperationError::EmptyDisplayText)
    );
    assert_eq!(
        DisplayText::new("   ".to_owned()),
        Err(RemoteOperationError::EmptyDisplayText)
    );
    let oversized = "a".repeat(super::DISPLAY_TEXT_MAX + 1);
    assert_eq!(
        DisplayText::new(oversized),
        Err(RemoteOperationError::DisplayTextTooLong)
    );
    assert_eq!(
        DisplayText::new("line1\nline2".to_owned()),
        Err(RemoteOperationError::InvalidDisplayText)
    );
    assert_eq!(
        DisplayText::new(format!("doc{BIDI_RLO}fdp.exe")),
        Err(RemoteOperationError::InvalidDisplayText)
    );
    let origin = DisplayText::new("Firefox on work-laptop".to_owned()).expect("bounded text");
    assert_eq!(origin.as_str(), "Firefox on work-laptop");
}
