// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_digest::UnvalidatedDigest;
use refineid_remote::RsaPkcs1Digest;

use super::{
    CKR_DATA_INVALID, CKR_DATA_LEN_RANGE, CardSignInput, CardSignInputKind,
    ECDSA_P384_SIGNATURE_BYTES, Mechanism, RSA3072_SIGNATURE_BYTES, UnvalidatedDigestInfo,
    UnvalidatedPkcs11Input, parse_digest_info, parse_sha256_digest_info,
    parse_sha256_digest_info_strict_null,
};

const SHA1_DIGEST_LEN: usize = 20;
const SHA256_DIGEST_LEN: usize = 32;
const SHA256_DIGEST_LEN_U8: u8 = 32;
const SHA384_DIGEST_LEN: usize = 48;
const SHA384_DIGEST_LEN_U8: u8 = 48;
const SHA512_DIGEST_LEN: usize = 64;
const SHA512_DIGEST_LEN_U8: u8 = 64;
const P384_SHA256_PAD_LEN: usize = SHA384_DIGEST_LEN - SHA256_DIGEST_LEN;
const P384_LAST_BYTE_INDEX: usize = SHA384_DIGEST_LEN - 1;
const NON_SENTINEL_HIGH_BYTE: u8 = 2;
/// Sentinel byte value `1` for big-endian and little-endian integer 1 fixtures.
const SENTINEL_ONE_BYTE: u8 = 1;
const DIGEST_INFO_OCTET_STRING_LEN_INDEX: usize = 18;

pub(crate) const SHA256_DIGEST_INFO_PREFIX_WITH_NULL: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const SHA256_DIGEST_INFO_PREFIX_ABSENT_PARAMS: &[u8] = &[
    0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04,
    0x20,
];
const SHA1_DIGEST_INFO_PREFIX_WITH_NULL: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];
const SHA384_DIGEST_INFO_PREFIX_WITH_NULL: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const SHA512_DIGEST_INFO_PREFIX_WITH_NULL: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

#[test]
fn ecdsa_card_input_fits_shorter_equal_and_longer_unnamed_digests_once() {
    let short: Vec<u8> = (1_u8..=SHA256_DIGEST_LEN_U8).collect();
    let mut expected_short = vec![0_u8; P384_SHA256_PAD_LEN];
    expected_short.extend_from_slice(&short);

    let equal: Vec<u8> = (0_u8..SHA384_DIGEST_LEN_U8).collect();
    let long: Vec<u8> = (0_u8..SHA512_DIGEST_LEN_U8).collect();

    for (input, expected_fitted) in [
        (short.as_slice(), expected_short.as_slice()),
        (equal.as_slice(), equal.as_slice()),
        (long.as_slice(), &long[..SHA384_DIGEST_LEN]),
    ] {
        let parsed =
            CardSignInput::parse(UnvalidatedPkcs11Input::Ecdsa(UnvalidatedDigest::new(input)))
                .unwrap();
        assert!(matches!(
            parsed.0,
            CardSignInputKind::EcdsaP384(prehash) if prehash.as_bytes().as_slice() == expected_fitted
        ));
    }
}

#[test]
fn ecdsa_card_input_rejects_empty_input() {
    assert!(matches!(
        CardSignInput::parse(UnvalidatedPkcs11Input::Ecdsa(UnvalidatedDigest::new(&[]))),
        Err(CKR_DATA_LEN_RANGE)
    ));
}

/// The degenerate sentinels -- 0, -1 (`memset` / erased-flash
/// fills) and 1 in either byte order -- are rejected by policy,
/// including when a longer digest's leftmost 48 bytes truncate to a sentinel.
#[test]
fn ecdsa_card_input_rejects_degenerate_and_truncated_degenerate_values() {
    assert!(
        matches!(
            CardSignInput::parse(UnvalidatedPkcs11Input::Ecdsa(UnvalidatedDigest::new(
                &[0_u8; SHA384_DIGEST_LEN]
            ))),
            Err(CKR_DATA_INVALID)
        ),
        "all-zero digest (integer 0)"
    );
    assert!(
        matches!(
            CardSignInput::parse(UnvalidatedPkcs11Input::Ecdsa(UnvalidatedDigest::new(
                &[u8::MAX; SHA256_DIGEST_LEN]
            ))),
            Err(CKR_DATA_INVALID)
        ),
        "all-ones digest (integer -1)"
    );
    let mut one_big_endian = [0_u8; SHA384_DIGEST_LEN];
    one_big_endian[P384_LAST_BYTE_INDEX] = SENTINEL_ONE_BYTE;
    assert!(
        matches!(
            CardSignInput::parse(UnvalidatedPkcs11Input::Ecdsa(UnvalidatedDigest::new(
                &one_big_endian
            ))),
            Err(CKR_DATA_INVALID)
        ),
        "big-endian integer 1"
    );
    let mut one_little_endian = [0_u8; SHA384_DIGEST_LEN];
    one_little_endian[0] = SENTINEL_ONE_BYTE;
    assert!(
        matches!(
            CardSignInput::parse(UnvalidatedPkcs11Input::Ecdsa(UnvalidatedDigest::new(
                &one_little_endian
            ))),
            Err(CKR_DATA_INVALID)
        ),
        "little-endian integer 1"
    );
    // 64-byte input whose leftmost 48 bytes truncate to 0 must be refused
    // before touching the card or PIN 1.
    let mut truncated_zero = [0_u8; SHA512_DIGEST_LEN];
    truncated_zero[SHA384_DIGEST_LEN] = NON_SENTINEL_HIGH_BYTE;
    assert!(
        matches!(
            CardSignInput::parse(UnvalidatedPkcs11Input::Ecdsa(UnvalidatedDigest::new(
                &truncated_zero
            ))),
            Err(CKR_DATA_INVALID)
        ),
        "64-byte input truncating to P-384 integer 0"
    );
    // A single extra bit clears the sentinel test: the rule is
    // "not an uninitialised fill", not "high entropy".
    let mut nearly_one = [0_u8; SHA384_DIGEST_LEN];
    nearly_one[P384_LAST_BYTE_INDEX] = SENTINEL_ONE_BYTE;
    nearly_one[0] = NON_SENTINEL_HIGH_BYTE;
    CardSignInput::parse(UnvalidatedPkcs11Input::Ecdsa(UnvalidatedDigest::new(
        &nearly_one,
    )))
    .unwrap();
}

/// Same guard on the RSA `DigestInfo` leg.
#[test]
fn rsa_digest_info_rejects_all_zero_digest() {
    let mut info = digest_info_sha256_with_null();
    let digest_start = info.len() - SHA256_DIGEST_LEN;
    for byte in &mut info[digest_start..] {
        *byte = 0;
    }
    assert_eq!(
        parse_sha256_digest_info(UnvalidatedDigestInfo::new(&info)),
        Err(CKR_DATA_INVALID)
    );
}

/// A well-formed SHA-256 `DigestInfo` with explicit NULL
/// parameters (RFC 8017 A.2.4), carrying sequential digest bytes starting at zero.
pub(crate) fn digest_info_sha256_with_null() -> Vec<u8> {
    let mut out = SHA256_DIGEST_INFO_PREFIX_WITH_NULL.to_vec();
    out.extend(0_u8..SHA256_DIGEST_LEN_U8);
    out
}

/// The same digest with the `AlgorithmIdentifier` parameters
/// absent instead of an explicit NULL.
fn digest_info_sha256_absent_params() -> Vec<u8> {
    let mut out = SHA256_DIGEST_INFO_PREFIX_ABSENT_PARAMS.to_vec();
    out.extend(0_u8..SHA256_DIGEST_LEN_U8);
    out
}

#[test]
fn accepts_sha256_with_null_params() {
    let info = digest_info_sha256_with_null();
    let digest = parse_sha256_digest_info(UnvalidatedDigestInfo::new(&info)).unwrap();
    let expected: Vec<u8> = (0_u8..SHA256_DIGEST_LEN_U8).collect();
    assert_eq!(digest.as_bytes().as_slice(), expected.as_slice());
}

#[test]
fn accepts_sha256_with_absent_params() {
    let info = digest_info_sha256_absent_params();
    let digest = parse_sha256_digest_info(UnvalidatedDigestInfo::new(&info)).unwrap();
    let expected: Vec<u8> = (0_u8..SHA256_DIGEST_LEN_U8).collect();
    assert_eq!(digest.as_bytes().as_slice(), expected.as_slice());
}

#[test]
fn rejects_sha1_digest_info() {
    // SHA-1 DigestInfo (RFC 8017 A.2.4): OID 1.3.14.3.2.26,
    // 20-byte digest.
    let mut info = SHA1_DIGEST_INFO_PREFIX_WITH_NULL.to_vec();
    info.extend(core::iter::repeat_n(0_u8, SHA1_DIGEST_LEN));
    assert_eq!(
        parse_sha256_digest_info(UnvalidatedDigestInfo::new(&info)),
        Err(CKR_DATA_INVALID)
    );
}

/// A well-formed SHA-384 `DigestInfo` with explicit NULL
/// parameters, digest bytes 1..=48.
pub(crate) fn digest_info_sha384_with_null() -> Vec<u8> {
    let mut out = SHA384_DIGEST_INFO_PREFIX_WITH_NULL.to_vec();
    out.extend(1_u8..=SHA384_DIGEST_LEN_U8);
    out
}

/// A well-formed SHA-512 `DigestInfo` with explicit NULL
/// parameters, digest bytes 1..=64.
pub(crate) fn digest_info_sha512_with_null() -> Vec<u8> {
    let mut out = SHA512_DIGEST_INFO_PREFIX_WITH_NULL.to_vec();
    out.extend(1_u8..=SHA512_DIGEST_LEN_U8);
    out
}

/// The local card leg signs SHA-256 alone, so the SHA-256-only
/// parser refuses the other two hashes the general parser names.
#[test]
fn the_sha256_parser_rejects_sha384_and_sha512_digest_info() {
    assert_eq!(
        parse_sha256_digest_info(UnvalidatedDigestInfo::new(&digest_info_sha384_with_null())),
        Err(CKR_DATA_INVALID)
    );
    assert_eq!(
        parse_sha256_digest_info(UnvalidatedDigestInfo::new(&digest_info_sha512_with_null())),
        Err(CKR_DATA_INVALID)
    );
}

#[test]
fn digest_info_names_each_sha2_hash_with_its_own_length() {
    assert!(matches!(
        parse_digest_info(UnvalidatedDigestInfo::new(&digest_info_sha256_with_null()))
            .unwrap()
            .into_rsa_pkcs1_digest(),
        RsaPkcs1Digest::Sha256(digest) if digest.as_bytes().len() == SHA256_DIGEST_LEN
    ));
    assert!(matches!(
        parse_digest_info(UnvalidatedDigestInfo::new(&digest_info_sha384_with_null()))
            .unwrap()
            .into_rsa_pkcs1_digest(),
        RsaPkcs1Digest::Sha384(digest) if digest.as_bytes().len() == SHA384_DIGEST_LEN
    ));
    assert!(matches!(
        parse_digest_info(UnvalidatedDigestInfo::new(&digest_info_sha512_with_null()))
            .unwrap()
            .into_rsa_pkcs1_digest(),
        RsaPkcs1Digest::Sha512(digest) if digest.as_bytes().len() == SHA512_DIGEST_LEN
    ));
}

/// A `DigestInfo` whose OCTET STRING is shorter than the named
/// hash produces is not that hash's output.
#[test]
fn digest_info_with_a_short_digest_is_rejected() {
    let mut info = digest_info_sha384_with_null();
    info.truncate(info.len() - 1);
    // Keep the lengths consistent with a 47-byte OCTET STRING.
    info[1] -= 1;
    info[DIGEST_INFO_OCTET_STRING_LEN_INDEX] -= 1;
    assert_eq!(
        parse_digest_info(UnvalidatedDigestInfo::new(&info)),
        Err(CKR_DATA_INVALID)
    );
}

#[test]
fn rejects_truncated_and_trailing_garbage() {
    const STRAY_TRAILING_BYTE: u8 = 0;
    let info = digest_info_sha256_with_null();
    // Drop the last digest byte.
    let truncated = &info[..info.len().saturating_sub(1)];
    assert_eq!(
        parse_sha256_digest_info(UnvalidatedDigestInfo::new(truncated)),
        Err(CKR_DATA_INVALID)
    );
    // Append a stray byte after a complete structure.
    let mut trailing = info.clone();
    trailing.push(STRAY_TRAILING_BYTE);
    assert_eq!(
        parse_sha256_digest_info(UnvalidatedDigestInfo::new(&trailing)),
        Err(CKR_DATA_INVALID)
    );
}

#[test]
fn mechanism_signature_lengths_match_card_profiles() {
    assert_eq!(Mechanism::RsaPkcs.signature_len(), RSA3072_SIGNATURE_BYTES);
    assert_eq!(Mechanism::Ecdsa.signature_len(), ECDSA_P384_SIGNATURE_BYTES);
}

#[test]
fn digest_info_parser_enforces_strict_null_and_rejects_malformed_encodings() {
    /// DER long-form length marker (X.690 section 8.1.3.5).
    const LONG_FORM_LEN: u8 = 0x81;
    /// ASN.1 INTEGER tag (X.690 section 8.3) used as an invalid parameter tag.
    const DER_INTEGER_TAG: u8 = 0x02;
    /// Index of the NULL parameter tag in the canonical SHA-256 DigestInfo prefix.
    const NULL_TAG_INDEX: usize = 15;
    /// Index of the outer length octet in DigestInfo.
    const OUTER_LEN_INDEX: usize = 1;
    /// Index of the inner AlgorithmIdentifier SEQUENCE tag.
    const ALG_SEQ_TAG_INDEX: usize = 2;

    // Strict-NULL verification rejects absent parameters while accepting canonical NULL.
    let canonical = digest_info_sha256_with_null();
    let absent = digest_info_sha256_absent_params();
    assert!(parse_sha256_digest_info_strict_null(UnvalidatedDigestInfo::new(&canonical)).is_ok());
    assert_eq!(
        parse_sha256_digest_info_strict_null(UnvalidatedDigestInfo::new(&absent)),
        Err(CKR_DATA_INVALID)
    );

    // Verification parser admits a canonical all-zero DigestInfo without applying
    // signing-only sentinel refusal, whereas signing (`CardSignInput::parse`) refuses it.
    let mut all_zero_canonical = canonical.clone();
    let digest_start = all_zero_canonical.len() - SHA256_DIGEST_LEN;
    all_zero_canonical[digest_start..].fill(0_u8);
    assert!(
        parse_sha256_digest_info_strict_null(UnvalidatedDigestInfo::new(&all_zero_canonical))
            .is_ok()
    );
    assert!(matches!(
        CardSignInput::parse(UnvalidatedPkcs11Input::RsaPkcs(UnvalidatedDigestInfo::new(
            &all_zero_canonical
        ))),
        Err(CKR_DATA_INVALID)
    ));

    // Malformed outer tag, long-form length, non-NULL parameter, and wrong inner tag.
    let mut bad_outer = canonical.clone();
    bad_outer[0] = DER_INTEGER_TAG;
    let mut bad_long_len = canonical.clone();
    bad_long_len.insert(OUTER_LEN_INDEX, LONG_FORM_LEN);
    let mut bad_alg_tag = canonical.clone();
    bad_alg_tag[ALG_SEQ_TAG_INDEX] = DER_INTEGER_TAG;
    let mut bad_param_tag = canonical;
    bad_param_tag[NULL_TAG_INDEX] = DER_INTEGER_TAG;

    for malformed in [bad_outer, bad_long_len, bad_alg_tag, bad_param_tag] {
        assert_eq!(
            parse_digest_info(UnvalidatedDigestInfo::new(&malformed)),
            Err(CKR_DATA_INVALID)
        );
    }
}
