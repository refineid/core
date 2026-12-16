// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    HashAlg, SHA1_LEN, SHA224_LEN, SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha1, Sha224, Sha256,
    Sha384, Sha512, UnknownHashAlg,
};

/// SHA-256 of the ASCII message "abc" (FIPS 180-4 known-answer test).
const SHA256_ABC: [u8; SHA256_LEN] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

/// SHA-256 of the empty message (FIPS 180-4 known-answer test).
const SHA256_EMPTY: [u8; SHA256_LEN] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// SHA-384 of the ASCII message "abc" (FIPS 180-4 known-answer test).
const SHA384_ABC: [u8; SHA384_LEN] = [
    0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
    0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
    0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
];

/// SHA-512 of the ASCII message "abc" (FIPS 180-4 known-answer test).
const SHA512_ABC: [u8; SHA512_LEN] = [
    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
    0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
    0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
    0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
];

/// SHA-1 of the ASCII message "abc" (FIPS 180-4 known-answer test).
const SHA1_ABC: [u8; SHA1_LEN] = [
    0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
    0x9c, 0xd0, 0xd8, 0x9d,
];

/// SHA-224 of the ASCII message "abc" (FIPS 180-4 known-answer test).
const SHA224_ABC: [u8; SHA224_LEN] = [
    0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2, 0x55, 0xb3,
    0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7,
];

#[test]
fn sha1_of_abc_matches_fips_known_answer() {
    assert_eq!(Sha1::of(b"abc").as_bytes(), &SHA1_ABC);
}

#[test]
fn sha224_of_abc_matches_fips_known_answer() {
    assert_eq!(Sha224::of(b"abc").as_bytes(), &SHA224_ABC);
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
}

#[test]
fn sha512_of_abc_matches_fips_known_answer() {
    assert_eq!(Sha512::of(b"abc").as_bytes(), &SHA512_ABC);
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
    assert_eq!(HashAlg::try_from("SHA1"), Ok(HashAlg::Sha1));
    assert_eq!(HashAlg::try_from("sha256"), Ok(HashAlg::Sha256));
    assert_eq!(HashAlg::try_from("Sha384"), Ok(HashAlg::Sha384));
    assert_eq!(HashAlg::try_from("SHA512"), Ok(HashAlg::Sha512));
}

#[test]
fn hash_alg_rejects_unknown_names() {
    assert_eq!(HashAlg::try_from("MD5"), Err(UnknownHashAlg));
}

#[test]
fn hash_alg_digest_len_matches_named_constants() {
    assert_eq!(HashAlg::Sha1.digest_len(), SHA1_LEN);
    assert_eq!(HashAlg::Sha256.digest_len(), SHA256_LEN);
    assert_eq!(HashAlg::Sha384.digest_len(), SHA384_LEN);
    assert_eq!(HashAlg::Sha512.digest_len(), SHA512_LEN);
}

#[test]
fn hash_alg_computes_matching_digest() {
    assert_eq!(HashAlg::Sha1.digest(b"abc"), Sha1::of(b"abc").as_bytes());
    assert_eq!(
        HashAlg::Sha256.digest(b"abc"),
        Sha256::of(b"abc").as_bytes()
    );
    assert_eq!(
        HashAlg::Sha384.digest(b"abc"),
        Sha384::of(b"abc").as_bytes()
    );
    assert_eq!(
        HashAlg::Sha512.digest(b"abc"),
        Sha512::of(b"abc").as_bytes()
    );
}

#[test]
fn sha256_display_is_lowercase_hex() {
    let s = Sha256::of(b"abc");
    assert_eq!(
        format!("{s}"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(s.as_bytes(), &SHA256_ABC);
}
