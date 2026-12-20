// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::{
    DigestLength, EcdsaPrehash, EcdsaPrehashError, EcdsaVerifyPrehash, EmptyPrehash, Sha2Alg,
    Sha2Digest, Sha224, Sha256, Sha384, Sha512, UnnamedDigest, UnvalidatedDigest,
};

/// Expected SHA-224 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA224_LEN: usize = 28;
/// Expected SHA-256 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA256_LEN: usize = 32;
/// Expected SHA-384 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA384_LEN: usize = 48;
/// Expected SHA-512 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA512_LEN: usize = 64;
/// Unregistered non-empty length used for rejection tests (SHA-1 width, FIPS 180-4 section 1).
const UNREGISTERED_LEN_20: usize = 20;
/// Unregistered non-empty length just below SHA-256 width.
const UNREGISTERED_LEN_31: usize = 31;
/// Index of the final byte in a 48-byte digest.
const LAST_INDEX_48: usize = EXPECTED_SHA384_LEN - 1;
/// High-order non-sentinel byte that distinguishes a value from big-endian 1.
const NON_SENTINEL_MARKER: u8 = 2;
/// Sentinel byte value `1` used to build big-endian and little-endian 1 fixtures.
const SENTINEL_ONE_BYTE: u8 = 1;

/// SHA-224 of "abc" (NIST CAVP examples for FIPS 180-4).
const SHA224_ABC: [u8; EXPECTED_SHA224_LEN] = [
    0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2, 0x55, 0xb3,
    0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7,
];

/// SHA-256 of "abc" (NIST CAVP examples for FIPS 180-4).
const SHA256_ABC: [u8; EXPECTED_SHA256_LEN] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

/// SHA-384 of "abc" (NIST CAVP examples for FIPS 180-4).
const SHA384_ABC: [u8; EXPECTED_SHA384_LEN] = [
    0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
    0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
    0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
];

/// SHA-512 of "abc" (NIST CAVP examples for FIPS 180-4).
const SHA512_ABC: [u8; EXPECTED_SHA512_LEN] = [
    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
    0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
    0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
    0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
];

#[test]
fn digest_length_accepts_only_registered_sha2_widths() {
    assert_eq!(
        DigestLength::from_len(EXPECTED_SHA224_LEN),
        Ok(DigestLength::Bytes28)
    );
    assert_eq!(
        DigestLength::from_len(EXPECTED_SHA256_LEN),
        Ok(DigestLength::Bytes32)
    );
    assert_eq!(
        DigestLength::from_len(EXPECTED_SHA384_LEN),
        Ok(DigestLength::Bytes48)
    );
    assert_eq!(
        DigestLength::from_len(EXPECTED_SHA512_LEN),
        Ok(DigestLength::Bytes64)
    );
    assert_eq!(DigestLength::Bytes28.as_bytes(), EXPECTED_SHA224_LEN);
    assert_eq!(DigestLength::Bytes32.as_bytes(), EXPECTED_SHA256_LEN);
    assert_eq!(DigestLength::Bytes48.as_bytes(), EXPECTED_SHA384_LEN);
    assert_eq!(DigestLength::Bytes64.as_bytes(), EXPECTED_SHA512_LEN);

    for bad in [0, UNREGISTERED_LEN_20, UNREGISTERED_LEN_31] {
        let err = DigestLength::from_len(bad).expect_err("unregistered length must fail");
        assert_eq!(err.got(), bad);
    }
}

#[test]
fn sha2_alg_computes_and_validates_known_answers() {
    for (alg, expected) in [
        (Sha2Alg::Sha224, SHA224_ABC.as_slice()),
        (Sha2Alg::Sha256, SHA256_ABC.as_slice()),
        (Sha2Alg::Sha384, SHA384_ABC.as_slice()),
        (Sha2Alg::Sha512, SHA512_ABC.as_slice()),
    ] {
        let computed = alg.digest(b"abc");
        assert_eq!(computed.alg(), alg);
        assert_eq!(computed.digest_length(), alg.digest_length());
        assert_eq!(computed.as_bytes(), expected);
        assert!(!computed.is_degenerate());

        let parsed = Sha2Digest::from_unvalidated(alg, UnvalidatedDigest::new(expected))
            .expect("exact-length SHA-2 digest must parse");
        assert_eq!(parsed, computed);
    }

    assert_eq!(
        Sha2Digest::from(Sha224::from_bytes(SHA224_ABC)).alg(),
        Sha2Alg::Sha224
    );
    assert_eq!(
        Sha2Digest::from(Sha256::from_bytes(SHA256_ABC)).alg(),
        Sha2Alg::Sha256
    );
    assert_eq!(
        Sha2Digest::from(Sha384::from_bytes(SHA384_ABC)).alg(),
        Sha2Alg::Sha384
    );
    assert_eq!(
        Sha2Digest::from(Sha512::from_bytes(SHA512_ABC)).alg(),
        Sha2Alg::Sha512
    );
}

#[test]
fn sha2_digest_from_unvalidated_rejects_mismatched_length() {
    let err = Sha2Digest::from_unvalidated(Sha2Alg::Sha384, UnvalidatedDigest::new(&SHA256_ABC))
        .expect_err("SHA-256 bytes must not validate as SHA-384");
    assert_eq!(err.expected(), EXPECTED_SHA384_LEN);
    assert_eq!(err.got(), EXPECTED_SHA256_LEN);
}

#[test]
fn unnamed_digest_accepts_registered_widths_and_rejects_others() {
    for (bytes, expected_len) in [
        (SHA224_ABC.as_slice(), DigestLength::Bytes28),
        (SHA256_ABC.as_slice(), DigestLength::Bytes32),
        (SHA384_ABC.as_slice(), DigestLength::Bytes48),
        (SHA512_ABC.as_slice(), DigestLength::Bytes64),
    ] {
        let unnamed = UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(bytes))
            .expect("registered length must validate as UnnamedDigest");
        assert_eq!(unnamed.length(), expected_len);
        assert_eq!(unnamed.as_bytes(), bytes);
        assert!(!unnamed.is_degenerate());
    }

    assert_eq!(
        UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&[]))
            .expect_err("empty digest must fail")
            .got(),
        0
    );
    assert_eq!(
        UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(
            &[NON_SENTINEL_MARKER; UNREGISTERED_LEN_20]
        ))
        .expect_err("20-byte digest is outside registered SHA-2 lengths")
        .got(),
        UNREGISTERED_LEN_20
    );
}

#[test]
fn ecdsa_prehash_accepts_non_empty_non_degenerate_inputs_of_any_length() {
    let sha1_shaped = [NON_SENTINEL_MARKER; UNREGISTERED_LEN_20];
    for input in [
        sha1_shaped.as_slice(),
        SHA224_ABC.as_slice(),
        SHA256_ABC.as_slice(),
        SHA384_ABC.as_slice(),
        SHA512_ABC.as_slice(),
    ] {
        let prehash = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(input))
            .expect("non-empty non-degenerate prehash must validate");
        assert_eq!(prehash.as_bytes(), input);
        assert_eq!(prehash.len(), input.len());
        assert!(!prehash.is_empty());
    }

    let unnamed = UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&SHA256_ABC))
        .expect("32-byte digest must validate");
    let from_unnamed = EcdsaPrehash::from_unnamed(&unnamed).expect("non-degenerate unnamed digest");
    assert_eq!(from_unnamed.as_bytes(), &SHA256_ABC);
}

#[test]
fn ecdsa_prehash_rejects_empty_and_degenerate_sentinels() {
    assert_eq!(
        EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&[])),
        Err(EcdsaPrehashError::Empty)
    );
    assert_eq!(
        EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&[0_u8; EXPECTED_SHA384_LEN])),
        Err(EcdsaPrehashError::Degenerate)
    );
    assert_eq!(
        EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&[u8::MAX; EXPECTED_SHA256_LEN])),
        Err(EcdsaPrehashError::Degenerate)
    );

    let mut one_be = [0_u8; EXPECTED_SHA384_LEN];
    one_be[LAST_INDEX_48] = SENTINEL_ONE_BYTE;
    assert_eq!(
        EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&one_be)),
        Err(EcdsaPrehashError::Degenerate)
    );

    let mut one_le = [0_u8; EXPECTED_SHA384_LEN];
    one_le[0] = SENTINEL_ONE_BYTE;
    assert_eq!(
        EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&one_le)),
        Err(EcdsaPrehashError::Degenerate)
    );

    let mut non_sentinel = one_be;
    non_sentinel[0] = NON_SENTINEL_MARKER;
    assert!(EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&non_sentinel)).is_ok());

    let degenerate_unnamed =
        UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&[0_u8; EXPECTED_SHA256_LEN]))
            .expect("32-byte zero slice is length-valid for UnnamedDigest");
    assert!(degenerate_unnamed.is_degenerate());
    assert_eq!(
        EcdsaPrehash::from_unnamed(&degenerate_unnamed),
        Err(EcdsaPrehashError::Degenerate)
    );
}

#[test]
fn ecdsa_verify_prehash_rejects_empty_and_admits_sentinel_values_for_verification() {
    assert_eq!(
        EcdsaVerifyPrehash::from_unvalidated(UnvalidatedDigest::new(&[])),
        Err(EmptyPrehash)
    );

    let all_zero = [0_u8; EXPECTED_SHA384_LEN];
    let verified_zero = EcdsaVerifyPrehash::from_unvalidated(UnvalidatedDigest::new(&all_zero))
        .expect("non-empty sentinel digest remains admissible for verification");
    assert_eq!(verified_zero.as_bytes(), &all_zero);
    assert_eq!(verified_zero.len(), EXPECTED_SHA384_LEN);
    assert!(!verified_zero.is_empty());

    let signing_prehash = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&SHA256_ABC))
        .expect("non-degenerate signing prehash");
    let widened = EcdsaVerifyPrehash::from(signing_prehash);
    assert_eq!(widened.as_bytes(), &SHA256_ABC);
}
