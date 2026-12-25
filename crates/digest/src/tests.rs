// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Digest, HashAlg, Md5, Sha1, Sha224, Sha256, Sha384, Sha512, UnknownHashAlg};

/// Expected MD5 digest length in octets (RFC 1321 section 3.5).
const EXPECTED_MD5_LEN: usize = 16;
/// Expected SHA-1 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA1_LEN: usize = 20;
/// Expected SHA-224 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA224_LEN: usize = 28;
/// Expected SHA-256 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA256_LEN: usize = 32;
/// Expected SHA-384 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA384_LEN: usize = 48;
/// Expected SHA-512 digest length in octets (FIPS 180-4 section 1).
const EXPECTED_SHA512_LEN: usize = 64;

/// MD5 of the empty message (RFC 1321 appendix A.5 test suite).
const MD5_EMPTY: [u8; EXPECTED_MD5_LEN] = [
    0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42, 0x7e,
];

/// MD5 of the ASCII message "abc" (RFC 1321 appendix A.5 test suite).
const MD5_ABC: [u8; EXPECTED_MD5_LEN] = [
    0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72,
];

/// SHA-256 of the ASCII message "abc" (NIST Cryptographic Algorithm Validation Program examples for FIPS 180-4).
const SHA256_ABC: [u8; EXPECTED_SHA256_LEN] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

/// SHA-256 of the empty message (NIST Cryptographic Algorithm Validation Program examples for FIPS 180-4).
const SHA256_EMPTY: [u8; EXPECTED_SHA256_LEN] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// SHA-384 of the ASCII message "abc" (NIST Cryptographic Algorithm Validation Program examples for FIPS 180-4).
const SHA384_ABC: [u8; EXPECTED_SHA384_LEN] = [
    0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
    0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
    0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
];

/// SHA-512 of the ASCII message "abc" (NIST Cryptographic Algorithm Validation Program examples for FIPS 180-4).
const SHA512_ABC: [u8; EXPECTED_SHA512_LEN] = [
    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
    0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
    0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
    0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
];

/// SHA-1 of the ASCII message "abc" (NIST Cryptographic Algorithm Validation Program examples for FIPS 180-4).
const SHA1_ABC: [u8; EXPECTED_SHA1_LEN] = [
    0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
    0x9c, 0xd0, 0xd8, 0x9d,
];

/// SHA-224 of the ASCII message "abc" (NIST Cryptographic Algorithm Validation Program examples for FIPS 180-4).
const SHA224_ABC: [u8; EXPECTED_SHA224_LEN] = [
    0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2, 0x55, 0xb3,
    0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7,
];

/// Lowercase hexadecimal representation of [`MD5_ABC`] (RFC 1321 appendix A.5).
const MD5_ABC_HEX: &str = "900150983cd24fb0d6963f7d28e17f72";
/// Lowercase hexadecimal representation of [`SHA1_ABC`].
const SHA1_ABC_HEX: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
/// Lowercase hexadecimal representation of [`SHA224_ABC`].
const SHA224_ABC_HEX: &str = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";
/// Lowercase hexadecimal representation of [`SHA256_ABC`].
const SHA256_ABC_HEX: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// Lowercase hexadecimal representation of [`SHA384_ABC`].
const SHA384_ABC_HEX: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
/// Lowercase hexadecimal representation of [`SHA512_ABC`].
const SHA512_ABC_HEX: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

#[test]
fn md5_matches_rfc1321_known_answers() {
    assert_eq!(Md5::of(b"").as_bytes(), &MD5_EMPTY);
    assert_eq!(Md5::of(b"abc").as_bytes(), &MD5_ABC);
    let value = Md5::from_bytes(MD5_ABC);
    assert_eq!(value.as_bytes(), &MD5_ABC);
    assert_eq!(value.into_bytes(), MD5_ABC);
    assert_eq!(format!("{value}"), MD5_ABC_HEX);
}

#[test]
fn sha1_of_abc_matches_fips_known_answer() {
    assert_eq!(Sha1::of(b"abc").as_bytes(), &SHA1_ABC);
    assert_eq!(format!("{}", Sha1::of(b"abc")), SHA1_ABC_HEX);
}

#[test]
fn sha224_of_abc_matches_fips_known_answer() {
    assert_eq!(Sha224::of(b"abc").as_bytes(), &SHA224_ABC);
    assert_eq!(format!("{}", Sha224::of(b"abc")), SHA224_ABC_HEX);
}

#[test]
fn sha1_from_bytes_round_trips_through_accessors() {
    let value = Sha1::from_bytes(SHA1_ABC);
    assert_eq!(value.as_bytes(), &SHA1_ABC);
    assert_eq!(value.into_bytes(), SHA1_ABC);
}

#[test]
fn sha224_from_bytes_round_trips_through_accessors() {
    let value = Sha224::from_bytes(SHA224_ABC);
    assert_eq!(value.as_bytes(), &SHA224_ABC);
    assert_eq!(value.into_bytes(), SHA224_ABC);
}

#[test]
fn sha256_of_abc_matches_fips_known_answer() {
    assert_eq!(Sha256::of(b"abc").as_bytes(), &SHA256_ABC);
}

#[test]
fn sha256_of_empty_matches_fips_known_answer() {
    assert_eq!(Sha256::of(b"").as_bytes(), &SHA256_EMPTY);
}

#[test]
fn sha384_of_abc_matches_fips_known_answer() {
    assert_eq!(Sha384::of(b"abc").as_bytes(), &SHA384_ABC);
    assert_eq!(format!("{}", Sha384::of(b"abc")), SHA384_ABC_HEX);
}

#[test]
fn sha512_of_abc_matches_fips_known_answer() {
    assert_eq!(Sha512::of(b"abc").as_bytes(), &SHA512_ABC);
    assert_eq!(format!("{}", Sha512::of(b"abc")), SHA512_ABC_HEX);
}

#[test]
fn sha256_from_bytes_round_trips_through_accessors() {
    let value = Sha256::from_bytes(SHA256_ABC);
    assert_eq!(value.as_bytes(), &SHA256_ABC);
    assert_eq!(value.into_bytes(), SHA256_ABC);
}

#[test]
fn sha384_from_bytes_round_trips_through_accessors() {
    let value = Sha384::from_bytes(SHA384_ABC);
    assert_eq!(value.as_bytes(), &SHA384_ABC);
    assert_eq!(value.into_bytes(), SHA384_ABC);
}

#[test]
fn sha512_from_bytes_round_trips_through_accessors() {
    let value = Sha512::from_bytes(SHA512_ABC);
    assert_eq!(value.as_bytes(), &SHA512_ABC);
    assert_eq!(value.into_bytes(), SHA512_ABC);
}

#[test]
fn digest_equality_is_by_value() {
    assert_eq!(Sha256::of(b"abc"), Sha256::of(b"abc"));
    let different_inputs_differ = Sha256::of(b"abc") != Sha256::of(b"abcd");
    assert!(different_inputs_differ);
}

#[test]
fn hash_alg_parses_names_case_insensitively() {
    assert_eq!("SHA1".parse::<HashAlg>(), Ok(HashAlg::Sha1));
    assert_eq!("sha256".parse::<HashAlg>(), Ok(HashAlg::Sha256));
    assert_eq!("Sha384".parse::<HashAlg>(), Ok(HashAlg::Sha384));
    assert_eq!("SHA512".parse::<HashAlg>(), Ok(HashAlg::Sha512));
}

#[test]
fn hash_alg_rejects_unknown_names() {
    assert_eq!("MD5".parse::<HashAlg>(), Err(UnknownHashAlg));
    assert_eq!("SHA-256".parse::<HashAlg>(), Err(UnknownHashAlg));
}

#[test]
fn hash_alg_digest_len_matches_spec_lengths() {
    assert_eq!(HashAlg::Sha1.digest_len(), EXPECTED_SHA1_LEN);
    assert_eq!(HashAlg::Sha256.digest_len(), EXPECTED_SHA256_LEN);
    assert_eq!(HashAlg::Sha384.digest_len(), EXPECTED_SHA384_LEN);
    assert_eq!(HashAlg::Sha512.digest_len(), EXPECTED_SHA512_LEN);
}

#[test]
fn hash_alg_computes_matching_typed_digest() {
    let sha1 = HashAlg::Sha1.digest(b"abc");
    assert!(matches!(sha1, Digest::Sha1(_)));
    assert_eq!(sha1.alg(), HashAlg::Sha1);
    assert_eq!(sha1.as_bytes(), &SHA1_ABC);
    assert_eq!(format!("{sha1}"), SHA1_ABC_HEX);

    let sha256 = HashAlg::Sha256.digest(b"abc");
    assert!(matches!(sha256, Digest::Sha256(_)));
    assert_eq!(sha256.alg(), HashAlg::Sha256);
    assert_eq!(sha256.as_bytes(), &SHA256_ABC);
    assert_eq!(format!("{sha256}"), SHA256_ABC_HEX);

    let sha384 = HashAlg::Sha384.digest(b"abc");
    assert!(matches!(sha384, Digest::Sha384(_)));
    assert_eq!(sha384.alg(), HashAlg::Sha384);
    assert_eq!(sha384.as_bytes(), &SHA384_ABC);
    assert_eq!(format!("{sha384}"), SHA384_ABC_HEX);

    let sha512 = HashAlg::Sha512.digest(b"abc");
    assert!(matches!(sha512, Digest::Sha512(_)));
    assert_eq!(sha512.alg(), HashAlg::Sha512);
    assert_eq!(sha512.as_bytes(), &SHA512_ABC);
    assert_eq!(format!("{sha512}"), SHA512_ABC_HEX);
}

#[test]
fn sha256_display_is_lowercase_hex() {
    let s = Sha256::of(b"abc");
    assert_eq!(format!("{s}"), SHA256_ABC_HEX);
    assert_eq!(s.as_bytes(), &SHA256_ABC);
}
