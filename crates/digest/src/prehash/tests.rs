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
/// Hexadecimal radix for decoding NIST FIPS 180-4 known-answer strings.
const HEX_RADIX: u32 = 16;
/// Two ASCII hex characters per encoded octet.
const HEX_CHARS_PER_BYTE: usize = 2;

/// Published NIST FIPS 180-4 / CAVP SHA-224 digest of `"abc"` (lowercase hex).
const SHA224_ABC_HEX: &str = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";
/// Published NIST FIPS 180-4 / CAVP SHA-256 digest of `"abc"` (lowercase hex).
const SHA256_ABC_HEX: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// Published NIST FIPS 180-4 / CAVP SHA-384 digest of `"abc"` (lowercase hex).
const SHA384_ABC_HEX: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
/// Published NIST FIPS 180-4 / CAVP SHA-512 digest of `"abc"` (lowercase hex).
const SHA512_ABC_HEX: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

fn decode_hex_vector<const N: usize>(hex_str: &str) -> [u8; N] {
    let mut out = [0_u8; N];
    assert_eq!(hex_str.len(), N * HEX_CHARS_PER_BYTE);
    for (index, slot) in out.iter_mut().enumerate() {
        let start = index * HEX_CHARS_PER_BYTE;
        let pair = &hex_str[start..start + HEX_CHARS_PER_BYTE];
        *slot = u8::from_str_radix(pair, HEX_RADIX).expect("valid hex byte");
    }
    out
}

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
    let sha224_abc = decode_hex_vector::<EXPECTED_SHA224_LEN>(SHA224_ABC_HEX);
    let sha256_abc = decode_hex_vector::<EXPECTED_SHA256_LEN>(SHA256_ABC_HEX);
    let sha384_abc = decode_hex_vector::<EXPECTED_SHA384_LEN>(SHA384_ABC_HEX);
    let sha512_abc = decode_hex_vector::<EXPECTED_SHA512_LEN>(SHA512_ABC_HEX);

    for (alg, expected) in [
        (Sha2Alg::Sha224, sha224_abc.as_slice()),
        (Sha2Alg::Sha256, sha256_abc.as_slice()),
        (Sha2Alg::Sha384, sha384_abc.as_slice()),
        (Sha2Alg::Sha512, sha512_abc.as_slice()),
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
        Sha2Digest::from(Sha224::from_bytes(sha224_abc)).alg(),
        Sha2Alg::Sha224
    );
    assert_eq!(
        Sha2Digest::from(Sha256::from_bytes(sha256_abc)).alg(),
        Sha2Alg::Sha256
    );
    assert_eq!(
        Sha2Digest::from(Sha384::from_bytes(sha384_abc)).alg(),
        Sha2Alg::Sha384
    );
    assert_eq!(
        Sha2Digest::from(Sha512::from_bytes(sha512_abc)).alg(),
        Sha2Alg::Sha512
    );
}

#[test]
fn sha2_digest_from_unvalidated_rejects_mismatched_length() {
    let sha256_abc = decode_hex_vector::<EXPECTED_SHA256_LEN>(SHA256_ABC_HEX);
    let err = Sha2Digest::from_unvalidated(Sha2Alg::Sha384, UnvalidatedDigest::new(&sha256_abc))
        .expect_err("SHA-256 bytes must not validate as SHA-384");
    assert_eq!(err.expected(), EXPECTED_SHA384_LEN);
    assert_eq!(err.got(), EXPECTED_SHA256_LEN);
}

#[test]
fn unnamed_digest_accepts_registered_widths_and_rejects_others() {
    let sha224_abc = decode_hex_vector::<EXPECTED_SHA224_LEN>(SHA224_ABC_HEX);
    let sha256_abc = decode_hex_vector::<EXPECTED_SHA256_LEN>(SHA256_ABC_HEX);
    let sha384_abc = decode_hex_vector::<EXPECTED_SHA384_LEN>(SHA384_ABC_HEX);
    let sha512_abc = decode_hex_vector::<EXPECTED_SHA512_LEN>(SHA512_ABC_HEX);

    for (bytes, expected_len) in [
        (sha224_abc.as_slice(), DigestLength::Bytes28),
        (sha256_abc.as_slice(), DigestLength::Bytes32),
        (sha384_abc.as_slice(), DigestLength::Bytes48),
        (sha512_abc.as_slice(), DigestLength::Bytes64),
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
    let sha224_abc = decode_hex_vector::<EXPECTED_SHA224_LEN>(SHA224_ABC_HEX);
    let sha256_abc = decode_hex_vector::<EXPECTED_SHA256_LEN>(SHA256_ABC_HEX);
    let sha384_abc = decode_hex_vector::<EXPECTED_SHA384_LEN>(SHA384_ABC_HEX);
    let sha512_abc = decode_hex_vector::<EXPECTED_SHA512_LEN>(SHA512_ABC_HEX);
    let sha1_shaped = [NON_SENTINEL_MARKER; UNREGISTERED_LEN_20];
    for input in [
        sha1_shaped.as_slice(),
        sha224_abc.as_slice(),
        sha256_abc.as_slice(),
        sha384_abc.as_slice(),
        sha512_abc.as_slice(),
    ] {
        let prehash = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(input))
            .expect("non-empty non-degenerate prehash must validate");
        assert_eq!(prehash.as_bytes(), input);
        assert_eq!(prehash.len(), input.len());
        assert!(!prehash.is_empty());
    }

    let unnamed = UnnamedDigest::from_unvalidated(UnvalidatedDigest::new(&sha256_abc))
        .expect("32-byte digest must validate");
    let from_unnamed = EcdsaPrehash::from_unnamed(&unnamed).expect("non-degenerate unnamed digest");
    assert_eq!(from_unnamed.as_bytes(), &sha256_abc);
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

    let mut non_sentinel_be = one_be;
    non_sentinel_be[0] = NON_SENTINEL_MARKER;
    assert!(EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&non_sentinel_be)).is_ok());

    let mut non_sentinel_le = one_le;
    non_sentinel_le[LAST_INDEX_48] = NON_SENTINEL_MARKER;
    assert!(EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&non_sentinel_le)).is_ok());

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

    let sha256_abc = decode_hex_vector::<EXPECTED_SHA256_LEN>(SHA256_ABC_HEX);
    let signing_prehash = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&sha256_abc))
        .expect("non-degenerate signing prehash");
    let widened = EcdsaVerifyPrehash::from(signing_prehash);
    assert_eq!(widened.as_bytes(), &sha256_abc);
}
