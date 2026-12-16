// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CKR_DATA_INVALID, CkEcdsaDigest, DigestInfoHash, ECDSA_P384_SIGNATURE_BYTES, Mechanism,
    RSA3072_SIGNATURE_BYTES, parse_digest_info, parse_sha256_digest_info,
};

#[test]
fn ecdsa_digest_sha384_passes_through() {
    let input: Vec<u8> = (0_u8..48_u8).collect();
    let digest = CkEcdsaDigest::fit_p384(&input).unwrap();
    assert_eq!(digest.0.as_slice(), input.as_slice());
}

#[test]
fn ecdsa_digest_sha256_left_pads_to_the_same_integer() {
    let input: Vec<u8> = (1_u8..=32_u8).collect();
    let digest = CkEcdsaDigest::fit_p384(&input).unwrap();
    assert!(digest.0[..16].iter().all(|&byte| byte == 0));
    assert_eq!(&digest.0[16..], input.as_slice());
}

#[test]
fn ecdsa_digest_sha512_keeps_the_leftmost_384_bits() {
    let input: Vec<u8> = (0_u8..64_u8).collect();
    let digest = CkEcdsaDigest::fit_p384(&input).unwrap();
    assert_eq!(digest.0.as_slice(), &input[..48]);
}

#[test]
fn ecdsa_digest_rejects_empty_input() {
    assert!(CkEcdsaDigest::fit_p384(&[]).is_err());
}

/// The degenerate sentinels -- 0, -1 (`memset` / erased-flash
/// fills) and 1 in either byte order -- are never the SHA-2
/// output of anything; they are the signature of an
/// uninitialised buffer upstream. Fail closed instead of
/// signing them.
#[test]
fn ecdsa_digest_rejects_degenerate_values() {
    assert!(
        matches!(CkEcdsaDigest::fit_p384(&[0_u8; 48]), Err(CKR_DATA_INVALID)),
        "all-zero digest (integer 0)"
    );
    assert!(
        matches!(
            CkEcdsaDigest::fit_p384(&[u8::MAX; 32]),
            Err(CKR_DATA_INVALID)
        ),
        "all-ones digest (integer -1)"
    );
    let mut one_big_endian = [0_u8; 48];
    one_big_endian[47] = 1;
    assert!(
        matches!(
            CkEcdsaDigest::fit_p384(&one_big_endian),
            Err(CKR_DATA_INVALID)
        ),
        "big-endian integer 1"
    );
    let mut one_little_endian = [0_u8; 48];
    one_little_endian[0] = 1;
    assert!(
        matches!(
            CkEcdsaDigest::fit_p384(&one_little_endian),
            Err(CKR_DATA_INVALID)
        ),
        "little-endian integer 1"
    );
    // A single extra bit clears the sentinel test: the rule is
    // "not an uninitialised fill", not "high entropy".
    let mut nearly_one = [0_u8; 48];
    nearly_one[47] = 1;
    nearly_one[0] = 2;
    CkEcdsaDigest::fit_p384(&nearly_one).unwrap();
}

/// Same guard on the RSA `DigestInfo` leg.
#[test]
fn rsa_digest_info_rejects_all_zero_digest() {
    let mut info = digest_info_sha256_with_null();
    let digest_start = info.len() - 32;
    for byte in &mut info[digest_start..] {
        *byte = 0;
    }
    assert_eq!(parse_sha256_digest_info(&info), Err(CKR_DATA_INVALID));
}

/// A well-formed SHA-256 `DigestInfo` with explicit NULL
/// parameters (RFC 8017 A.2.4), digest bytes 0x00..0x1F.
pub(crate) fn digest_info_sha256_with_null() -> Vec<u8> {
    let mut out = vec![
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    out.extend(0_u8..32_u8);
    out
}

/// The same digest with the `AlgorithmIdentifier` parameters
/// absent instead of an explicit NULL.
fn digest_info_sha256_absent_params() -> Vec<u8> {
    let mut out = vec![
        0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x04, 0x20,
    ];
    out.extend(0_u8..32_u8);
    out
}

#[test]
fn accepts_sha256_with_null_params() {
    let info = digest_info_sha256_with_null();
    let digest = parse_sha256_digest_info(&info).unwrap();
    let expected: Vec<u8> = (0_u8..32_u8).collect();
    assert_eq!(digest.as_slice(), expected.as_slice());
}

#[test]
fn accepts_sha256_with_absent_params() {
    let info = digest_info_sha256_absent_params();
    let digest = parse_sha256_digest_info(&info).unwrap();
    let expected: Vec<u8> = (0_u8..32_u8).collect();
    assert_eq!(digest.as_slice(), expected.as_slice());
}

#[test]
fn rejects_sha1_digest_info() {
    // SHA-1 DigestInfo (RFC 8017 A.2.4): OID 1.3.14.3.2.26,
    // 20-byte digest.
    let mut info = vec![
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    info.extend(core::iter::repeat_n(0_u8, 20));
    assert_eq!(parse_sha256_digest_info(&info), Err(CKR_DATA_INVALID));
}

/// A well-formed SHA-384 `DigestInfo` with explicit NULL
/// parameters, digest bytes 1..=48.
pub(crate) fn digest_info_sha384_with_null() -> Vec<u8> {
    let mut out = vec![
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        0x05, 0x00, 0x04, 0x30,
    ];
    out.extend(1_u8..=48_u8);
    out
}

/// A well-formed SHA-512 `DigestInfo` with explicit NULL
/// parameters, digest bytes 1..=64.
pub(crate) fn digest_info_sha512_with_null() -> Vec<u8> {
    let mut out = vec![
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        0x05, 0x00, 0x04, 0x40,
    ];
    out.extend(1_u8..=64_u8);
    out
}

/// The local card leg signs SHA-256 alone, so the SHA-256-only
/// parser refuses the other two hashes the general parser names.
#[test]
fn the_sha256_parser_rejects_sha384_and_sha512_digest_info() {
    assert_eq!(
        parse_sha256_digest_info(&digest_info_sha384_with_null()),
        Err(CKR_DATA_INVALID)
    );
    assert_eq!(
        parse_sha256_digest_info(&digest_info_sha512_with_null()),
        Err(CKR_DATA_INVALID)
    );
}

#[test]
fn digest_info_names_each_sha2_hash_with_its_own_length() {
    for (info, expected_hash, expected_len) in [
        (digest_info_sha256_with_null(), DigestInfoHash::Sha256, 32),
        (digest_info_sha384_with_null(), DigestInfoHash::Sha384, 48),
        (digest_info_sha512_with_null(), DigestInfoHash::Sha512, 64),
    ] {
        let (hash, digest) = parse_digest_info(&info).unwrap();
        assert_eq!(hash, expected_hash);
        assert_eq!(digest.len(), expected_len);
    }
}

/// A `DigestInfo` whose OCTET STRING is shorter than the named
/// hash produces is not that hash's output.
#[test]
fn digest_info_with_a_short_digest_is_rejected() {
    let mut info = digest_info_sha384_with_null();
    info.truncate(info.len() - 1);
    // Keep the lengths consistent with a 47-byte OCTET STRING.
    info[1] -= 1;
    info[18] -= 1;
    assert_eq!(parse_digest_info(&info), Err(CKR_DATA_INVALID));
}

#[test]
fn rejects_truncated_and_trailing_garbage() {
    const STRAY_TRAILING_BYTE: u8 = 0;
    let info = digest_info_sha256_with_null();
    // Drop the last digest byte.
    let truncated = &info[..info.len().saturating_sub(1)];
    assert_eq!(parse_sha256_digest_info(truncated), Err(CKR_DATA_INVALID));
    // Append a stray byte after a complete structure.
    let mut trailing = info.clone();
    trailing.push(STRAY_TRAILING_BYTE);
    assert_eq!(parse_sha256_digest_info(&trailing), Err(CKR_DATA_INVALID));
}

#[test]
fn mechanism_signature_lengths_match_card_profiles() {
    assert_eq!(Mechanism::RsaPkcs.signature_len(), RSA3072_SIGNATURE_BYTES);
    assert_eq!(Mechanism::Ecdsa.signature_len(), ECDSA_P384_SIGNATURE_BYTES);
}
