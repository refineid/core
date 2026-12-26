// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_digest::{Sha256, Sha384, Sha512, UnvalidatedDigest};

use super::{
    DigestLength, DisplayText, RemoteKeyProfile, RemoteOperationError, RemoteSignatureAlgorithm,
    RsaPkcs1Digest, RsaPkcs1Hash, Sha2Alg, Sha2Digest, SignaturePayload, SignatureRequest,
    SignatureScheme, UnnamedDigest,
};

/// Independent expected SHA-224 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA224_LEN: usize = 28;
/// Independent expected SHA-256 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA256_LEN: usize = 32;
/// Independent expected SHA-384 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA384_LEN: usize = 48;
/// Independent expected SHA-512 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA512_LEN: usize = 64;
/// Sentinel least-significant byte value `1` for big-endian 1 fixture.
const SENTINEL_ONE_BYTE: u8 = 1;

/// Deterministic non-secret test digest input.
const DIGEST_INPUT: &[u8] = b"refineid-remote vocabulary test input";

/// A non-registered digest length used to verify rejection.
const ODD_DIGEST_LEN: usize = 20;

/// Deterministic non-zero filler byte for synthetic digest fixtures.
const SYNTHETIC_DIGEST_BYTE: u8 = 0x5a;

/// Right-to-left override control character used to verify bidi rejection.
const BIDI_RLO: char = '\u{202E}';

fn valid_request() -> SignatureRequest {
    SignatureRequest::rsa_pkcs1_sha256(Sha256::of(DIGEST_INPUT)).expect("non-degenerate digest")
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
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha256)
    );
    assert_eq!(request.hash(), Some(Sha2Alg::Sha256));
    assert_eq!(request.digest_length(), DigestLength::Bytes32);
    assert_eq!(request.digest().len(), EXPECTED_SHA256_LEN);
    assert_eq!(
        request.scheme().named_algorithm(),
        Some(RemoteSignatureAlgorithm::RsaPkcs1Sha256)
    );

    let rsa384 = SignatureRequest::rsa_pkcs1_sha384(Sha384::of(DIGEST_INPUT)).expect("sha384");
    assert_eq!(
        rsa384.scheme(),
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha384)
    );
    assert_eq!(rsa384.digest().len(), EXPECTED_SHA384_LEN);

    let rsa512 = SignatureRequest::rsa_pkcs1_sha512(Sha512::of(DIGEST_INPUT)).expect("sha512");
    assert_eq!(
        rsa512.scheme(),
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha512)
    );
    assert_eq!(rsa512.digest().len(), EXPECTED_SHA512_LEN);

    let pss = SignatureRequest::rsa_pss_sha256(Sha256::of(DIGEST_INPUT)).expect("pss");
    assert_eq!(pss.scheme(), SignatureScheme::RsaPssSha256);
    assert_eq!(pss.hash(), Some(Sha2Alg::Sha256));
    assert_eq!(
        pss.scheme().named_algorithm(),
        Some(RemoteSignatureAlgorithm::RsaPssSha256)
    );
    assert!(matches!(pss.payload(), SignaturePayload::RsaPssSha256(_)));
}

#[test]
fn signature_requests_reject_degenerate_digests_on_every_constructor() {
    let zero_32 = Sha256::from_bytes([0_u8; EXPECTED_SHA256_LEN]);
    let ones_48 = Sha384::from_bytes([u8::MAX; EXPECTED_SHA384_LEN]);
    let mut be_one_64 = [0_u8; EXPECTED_SHA512_LEN];
    be_one_64[EXPECTED_SHA512_LEN - 1] = SENTINEL_ONE_BYTE;
    let be_one_512 = Sha512::from_bytes(be_one_64);
    let zero_unnamed =
        UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&[0_u8; EXPECTED_SHA384_LEN]))
            .expect("48 bytes is a registered width");

    assert_eq!(
        SignatureRequest::rsa_pkcs1_sha256(zero_32),
        Err(RemoteOperationError::DegenerateDigest)
    );
    assert_eq!(
        SignatureRequest::rsa_pkcs1_sha384(ones_48),
        Err(RemoteOperationError::DegenerateDigest)
    );
    assert_eq!(
        SignatureRequest::rsa_pkcs1_sha512(be_one_512),
        Err(RemoteOperationError::DegenerateDigest)
    );
    assert_eq!(
        SignatureRequest::rsa_pss_sha256(zero_32),
        Err(RemoteOperationError::DegenerateDigest)
    );
    assert_eq!(
        SignatureRequest::ecdsa_hashed(Sha2Digest::Sha384(ones_48)),
        Err(RemoteOperationError::DegenerateDigest)
    );
    assert_eq!(
        SignatureRequest::ecdsa_raw(zero_unnamed),
        Err(RemoteOperationError::DegenerateDigest)
    );
    assert_eq!(
        SignatureRequest::from_payload(SignaturePayload::EcdsaRaw(zero_unnamed)),
        Err(RemoteOperationError::DegenerateDigest)
    );
}

#[test]
fn raw_ecdsa_request_carries_length_without_naming_hash_or_curve() {
    for (len, expected_length) in [
        (EXPECTED_SHA224_LEN, DigestLength::Bytes28),
        (EXPECTED_SHA256_LEN, DigestLength::Bytes32),
        (EXPECTED_SHA384_LEN, DigestLength::Bytes48),
        (EXPECTED_SHA512_LEN, DigestLength::Bytes64),
    ] {
        let raw = vec![SYNTHETIC_DIGEST_BYTE; len];
        let unnamed = UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&raw))
            .expect("registered raw length");
        let request = SignatureRequest::ecdsa_raw(unnamed).expect("non-degenerate raw digest");
        assert_eq!(request.scheme(), SignatureScheme::EcdsaRaw(expected_length));
        assert_eq!(request.hash(), None);
        assert_eq!(request.digest_length(), expected_length);
        assert_eq!(request.digest(), raw.as_slice());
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

    assert!(
        UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(
            &[SYNTHETIC_DIGEST_BYTE; ODD_DIGEST_LEN]
        ))
        .is_err()
    );
}

#[test]
fn hashed_ecdsa_scheme_is_independent_of_curve() {
    let request = SignatureRequest::ecdsa_hashed(Sha2Digest::Sha384(Sha384::from_bytes(
        [SYNTHETIC_DIGEST_BYTE; EXPECTED_SHA384_LEN],
    )))
    .expect("non-degenerate hashed ECDSA");
    assert_eq!(request.hash(), Some(Sha2Alg::Sha384));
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

/// Exhaustive compile-time guard pinning the closed remote RSA and ECDSA
/// signing registries (excluding SHA-224 for RSA-PKCS#1 and SHA-384/512 for
/// RSA-PSS).
#[test]
fn remote_signing_registries_are_closed() {
    fn rsa_hash_tag(hash: RsaPkcs1Hash) -> &'static str {
        match hash {
            RsaPkcs1Hash::Sha256 => "sha256",
            RsaPkcs1Hash::Sha384 => "sha384",
            RsaPkcs1Hash::Sha512 => "sha512",
        }
    }

    fn rsa_digest_tag(digest: RsaPkcs1Digest) -> &'static str {
        match digest {
            RsaPkcs1Digest::Sha256(_) => "sha256",
            RsaPkcs1Digest::Sha384(_) => "sha384",
            RsaPkcs1Digest::Sha512(_) => "sha512",
        }
    }

    fn scheme_tag(scheme: SignatureScheme) -> &'static str {
        match scheme {
            SignatureScheme::RsaPkcs1(_) => "rsa_pkcs1",
            SignatureScheme::RsaPssSha256 => "rsa_pss_sha256",
            SignatureScheme::EcdsaHashed(_) => "ecdsa_hashed",
            SignatureScheme::EcdsaRaw(_) => "ecdsa_raw",
        }
    }

    fn payload_tag(payload: SignaturePayload) -> &'static str {
        match payload {
            SignaturePayload::RsaPkcs1(_) => "rsa_pkcs1",
            SignaturePayload::RsaPssSha256(_) => "rsa_pss_sha256",
            SignaturePayload::EcdsaHashed(_) => "ecdsa_hashed",
            SignaturePayload::EcdsaRaw(_) => "ecdsa_raw",
        }
    }

    let request = valid_request();
    assert_eq!(rsa_hash_tag(RsaPkcs1Hash::Sha256), "sha256");
    assert_eq!(
        rsa_digest_tag(RsaPkcs1Digest::Sha256(Sha256::of(DIGEST_INPUT))),
        "sha256"
    );
    assert_eq!(scheme_tag(request.scheme()), "rsa_pkcs1");
    assert_eq!(payload_tag(request.payload()), "rsa_pkcs1");
}

mod reader;
