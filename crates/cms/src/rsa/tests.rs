// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BITS_PER_BYTE_USIZE, HashAlg, ISO9796_DS1_EXPLICIT_TRAILER_LEN,
    ISO9796_DS1_IMPLICIT_TRAILER_LEN, ISO9796_DS1_LEADING_BYTE, ISO9796_DS1_LEADING_LEN,
    ISO9796_DS1_TRAILER_EXPLICIT_END, LEADING_ZERO_BYTE, RsaModulus, RsaModulusError,
    RsaPublicExponent, RsaPublicExponentError, RsaPublicKey, RsaVerifyError, emsa_pss_encode,
    verify_pss_encoded,
};
use crate::container::{RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256, Signature};
use crate::signed_data::HashAlgorithm;
use crate::testkit::TestKey;
use crate::x509::extract_rsa_public_key;

/// FIPS 180-4 SHA-256 output width in octets.
const SHA256_OUTPUT_BYTES: usize = 32;

/// Bytes-per-modulus for RSA-2048 (modulus byte length k =
/// `modulus_bits` / 8). Reused across fixture builders below.
const RSA_2048_MODULUS_BYTE_LEN: usize = 256;
/// Bytes-per-modulus for a 256-bit modulus -- well under
/// the [`RsaModulus::MIN_BITS`] floor, used by the "too
/// small" rejection test.
const TOO_SMALL_MODULUS_BYTE_LEN: usize = 32;
/// Bytes-per-modulus one byte under the 2048-bit floor, so the
/// boundary itself is exercised rather than a value far below it.
const BELOW_FLOOR_MODULUS_BYTE_LEN: usize = RSA_2048_MODULUS_BYTE_LEN - 1;
/// Arbitrary odd test bitpattern: every byte is 193 decimal,
/// low bit set so the modulus is odd. The high nibble is
/// non-zero so the bit length matches `byte_len * 8`.
const ODD_FILL_BYTE: u8 = 0xC1;
/// Same pattern but with low bit cleared -- used to drive
/// the even-modulus rejection path.
const EVEN_FILL_BYTE: u8 = 0xC0;
/// Signature size that doesn't match `modulus byte_len` --
/// half-size triggers `SignatureOutOfRange`.
const HALF_K_SIGNATURE_BYTE_LEN: usize = 128;
/// Filler byte for the synthetic signature input. Any value
/// works for the mismatch test.
const SIGNATURE_FILL_BYTE: u8 = 0xAB;
/// ASN.1 INTEGER sign byte (X.690 §8.3.2): a leading zero octet
/// prepended to a positive integer whose high bit would
/// otherwise make it parse as negative. The parser strips
/// it; `try_from_pkcs1` rejects non-stripped bytes that
/// retain it.
const ASN1_INTEGER_SIGN_BYTE: u8 = 0x00;

/// Build the standard RSA-2048 fixture modulus. Always `Some`
/// for the well-formed odd fill; callers assert on it so a
/// broken fixture fails the test instead of panicking here.
fn fixture_2048_modulus() -> Option<RsaModulus> {
    RsaModulus::try_from_pkcs1(&vec![ODD_FILL_BYTE; RSA_2048_MODULUS_BYTE_LEN]).ok()
}

/// Assert that `result` is `Err(expected)`. Avoids `.unwrap_err()`
/// (`clippy::unwrap_used`) while still giving a clear failure
/// message on the wrong branch.
fn assert_err_eq<T: core::fmt::Debug, E: PartialEq + core::fmt::Debug>(
    result: Result<T, E>,
    expected: &E,
) {
    assert!(
        result.is_err(),
        "expected Err({expected:?}), got {result:?}"
    );
    if let Err(error) = result {
        assert_eq!(&error, expected);
    }
}

#[test]
fn rejects_signature_size_mismatch() {
    use crate::container::{RsaPkcs1Sha256, Signature};
    let modulus = fixture_2048_modulus();
    assert!(
        modulus.is_some(),
        "well-formed odd fill at 2048 bits must construct"
    );
    let Some(modulus) = modulus else { return };
    let key = RsaPublicKey {
        modulus,
        exponent: RsaPublicExponent::e_65537(),
    };
    let sig =
        Signature::<RsaPkcs1Sha256>::new(vec![SIGNATURE_FILL_BYTE; HALF_K_SIGNATURE_BYTE_LEN]);
    assert_err_eq(
        key.verify_pkcs1v15_sha256(b"x", &sig),
        &RsaVerifyError::SignatureOutOfRange,
    );
}

#[test]
fn rejects_even_modulus_at_construction() {
    // Even modulus (low bit = 0) is rejected at the type
    // boundary -- the verifier never sees it because
    // RsaPublicKey can't hold one.
    assert_err_eq(
        RsaModulus::try_from_pkcs1(&vec![EVEN_FILL_BYTE; RSA_2048_MODULUS_BYTE_LEN]),
        &RsaModulusError::Even,
    );
}

#[test]
fn rejects_too_small_modulus_at_construction() {
    /// Bit length of the too-small fixture: the fill byte has
    /// its high bit set, so the modulus spans the full byte
    /// width.
    const TOO_SMALL_MODULUS_BITS: usize = TOO_SMALL_MODULUS_BYTE_LEN * BITS_PER_BYTE_USIZE;
    let r = RsaModulus::try_from_pkcs1(&[ODD_FILL_BYTE; TOO_SMALL_MODULUS_BYTE_LEN]);
    assert!(matches!(
        r,
        Err(RsaModulusError::BitsTooFew {
            bits: TOO_SMALL_MODULUS_BITS,
            min: RsaModulus::MIN_BITS
        })
    ));
}

#[test]
fn rejects_modulus_one_byte_below_floor() {
    /// Bit length of the just-under fixture: full-width bytes,
    /// one byte short of the floor.
    const BELOW_FLOOR_MODULUS_BITS: usize = BELOW_FLOOR_MODULUS_BYTE_LEN * BITS_PER_BYTE_USIZE;
    let r = RsaModulus::try_from_pkcs1(&[ODD_FILL_BYTE; BELOW_FLOOR_MODULUS_BYTE_LEN]);
    assert!(matches!(
        r,
        Err(RsaModulusError::BitsTooFew {
            bits: BELOW_FLOOR_MODULUS_BITS,
            min: RsaModulus::MIN_BITS
        })
    ));
}

#[test]
fn rejects_leading_zero_modulus() {
    // ASN.1 INTEGER sign byte must be stripped before
    // calling try_from_pkcs1 -- otherwise we'd accept the
    // non-canonical form. Build a fixed-size `[u8; N+1]`
    // with the sign byte slotted at index 0.
    let mut bytes = [ODD_FILL_BYTE; RSA_2048_MODULUS_BYTE_LEN + 1];
    if let Some(slot) = bytes.first_mut() {
        *slot = ASN1_INTEGER_SIGN_BYTE;
    }
    assert_err_eq(
        RsaModulus::try_from_pkcs1(&bytes),
        &RsaModulusError::LeadingZero,
    );
}

#[test]
fn rejects_even_exponent_at_construction() {
    /// Smallest even candidate value -- drives the parity
    /// rejection (public exponents must be odd to stay
    /// coprime with phi(n)).
    const EVEN_EXPONENT_VALUE: u64 = 2;
    assert_err_eq(
        RsaPublicExponent::try_from_value(EVEN_EXPONENT_VALUE),
        &RsaPublicExponentError::Even,
    );
}

#[test]
fn rejects_exponent_below_three_at_construction() {
    assert_err_eq(
        RsaPublicExponent::try_from_value(1),
        &RsaPublicExponentError::TooSmall,
    );
}

#[test]
fn rejects_oversized_exponent_at_construction() {
    const OVER_LIMIT_BYTES: usize = 33;
    /// Bit length of the 33-byte fixture exponent: every byte
    /// is one, so only the lowest bit of the first byte
    /// counts -- one past [`RsaPublicExponent::MAX_BITS`].
    const OVER_LIMIT_BITS: usize = 257;
    assert_err_eq(
        RsaPublicExponent::try_from_pkcs1(&[1; OVER_LIMIT_BYTES]),
        &RsaPublicExponentError::TooLarge {
            bits: OVER_LIMIT_BITS,
            max: RsaPublicExponent::MAX_BITS,
        },
    );
}

#[test]
fn e_65537_canonical_form() {
    // F_4 = 2^16 + 1. Asserts the canonical PKCS#1 wire form
    // (no leading zero, big-endian magnitude) by *deriving*
    // the expected bytes from the integer value rather than
    // hand-coding them. The expression form makes the
    // mathematics self-documenting (no magic literal).
    const F_4: u64 = (1_u64 << 16) + 1;
    let be = F_4.to_be_bytes();
    let leading_zeros = be.iter().take_while(|&&b| b == LEADING_ZERO_BYTE).count();
    let e = RsaPublicExponent::e_65537();
    assert_eq!(e.as_bytes(), be.get(leading_zeros..).unwrap_or(&[]));
}

#[test]
fn fixed_sha256_pss_encoding_verifies_and_detects_tampering() {
    const ENCODED_BITS: usize = 1023;
    let mut salt = [0_u8; SHA256_OUTPUT_BYTES];
    getrandom::fill(&mut salt).expect("random salt for PSS test");
    let message = b"trusted-list signed info";
    let digest = refineid_digest::Sha256::of(message);
    let encoded = emsa_pss_encode::<sha2::Sha256>(message, &salt, ENCODED_BITS);
    assert_eq!(
        verify_pss_encoded::<sha2::Sha256>(&encoded, ENCODED_BITS, digest.as_bytes().into()),
        Ok(())
    );

    let mut tampered = encoded;
    if let Some(trailer) = tampered.last_mut() {
        *trailer ^= 1;
    }
    assert_eq!(
        verify_pss_encoded::<sha2::Sha256>(&tampered, ENCODED_BITS, digest.as_bytes().into()),
        Err(RsaVerifyError::BadPadding)
    );
}

#[test]
fn fixed_sha256_pss_rejects_other_salt_widths() {
    const ENCODED_BITS: usize = 1023;
    const WRONG_SALT_BYTES: usize = 31;
    /// Arbitrary salt fill byte for the wrong-width encoding.
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test wrong-width RSA-PSS salt fixture.
    const WRONG_SALT_FILL_BYTE: u8 = 7;
    let message = b"trusted-list signed info";
    let digest = refineid_digest::Sha256::of(message);
    let encoded = emsa_pss_encode::<sha2::Sha256>(
        message,
        &[WRONG_SALT_FILL_BYTE; WRONG_SALT_BYTES],
        ENCODED_BITS,
    );
    assert!(
        verify_pss_encoded::<sha2::Sha256>(&encoded, ENCODED_BITS, digest.as_bytes().into())
            .is_err()
    );
}

#[test]
fn card_pss_prehashes_require_digest_sized_salt() {
    use crate::container::{RsaPssSha384, RsaPssSha512};

    let key = TestKey::rsa_2048();
    let public = extract_rsa_public_key(&key.spki()).expect("test key");
    let signer = key.rsa_signing_key().expect("RSA");
    let bits = public.modulus.bit_length() - 1;
    let message = b"card authentication";
    let sha384 = refineid_digest::Sha384::of(message);
    let sha512 = refineid_digest::Sha512::of(message);
    let mut salt = vec![0_u8; sha512.as_bytes().len()];
    getrandom::fill(&mut salt).expect("salt");
    for length in [sha384.as_bytes().len(), sha512.as_bytes().len()] {
        let salt = &salt[..length];
        let encoded = emsa_pss_encode::<sha2::Sha384>(message, salt, bits);
        let signature = Signature::<RsaPssSha384>::new(signer.sign_raw_encoded(&encoded));
        assert_eq!(
            public.verify_pss_sha384_digest(sha384, &signature).is_ok(),
            length == sha384.as_bytes().len()
        );
        let encoded = emsa_pss_encode::<sha2::Sha512>(message, salt, bits);
        let signature = Signature::<RsaPssSha512>::new(signer.sign_raw_encoded(&encoded));
        assert_eq!(
            public.verify_pss_sha512_digest(sha512, &signature).is_ok(),
            length == sha512.as_bytes().len()
        );
    }
}

#[test]
fn pkcs1v15_and_pss_round_trip_and_reject_tampering() {
    const MESSAGE: &[u8] = b"refineid rsa verification round-trip";
    const TAMPERED_MESSAGE: &[u8] = b"refineid rsa verification tampered";
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test RSA-PSS salt fixture.
    const SALT_FILL_BYTE: u8 = 0x5A;

    let signing_key = TestKey::rsa_2048();
    let public_key = extract_rsa_public_key(&signing_key.spki()).expect("RFC 9500 RSA SPKI parses");

    let sig_256 =
        Signature::<RsaPkcs1Sha256>::new(signing_key.sign_with(HashAlgorithm::Sha256, MESSAGE));
    assert_eq!(public_key.verify_pkcs1v15_sha256(MESSAGE, &sig_256), Ok(()));
    assert_err_eq(
        public_key.verify_pkcs1v15_sha256(TAMPERED_MESSAGE, &sig_256),
        &RsaVerifyError::BadDigest,
    );

    let sig_384 =
        Signature::<RsaPkcs1Sha384>::new(signing_key.sign_with(HashAlgorithm::Sha384, MESSAGE));
    assert_eq!(public_key.verify_pkcs1v15_sha384(MESSAGE, &sig_384), Ok(()));

    let sig_512 =
        Signature::<RsaPkcs1Sha512>::new(signing_key.sign_with(HashAlgorithm::Sha512, MESSAGE));
    assert_eq!(public_key.verify_pkcs1v15_sha512(MESSAGE, &sig_512), Ok(()));

    let salt = [SALT_FILL_BYTE; SHA256_OUTPUT_BYTES];
    let sig_pss = Signature::<RsaPssSha256>::new(
        signing_key
            .sign_pss_sha256(MESSAGE, &salt)
            .expect("RSA signing key produces PSS signature"),
    );
    assert_eq!(public_key.verify_pss_sha256(MESSAGE, &sig_pss), Ok(()));
    assert_err_eq(
        public_key.verify_pss_sha256(TAMPERED_MESSAGE, &sig_pss),
        &RsaVerifyError::BadDigest,
    );

    let modulus_sig = Signature::<RsaPkcs1Sha256>::new(public_key.modulus.as_bytes().to_vec());
    assert_err_eq(
        public_key.verify_pkcs1v15_sha256(MESSAGE, &modulus_sig),
        &RsaVerifyError::SignatureOutOfRange,
    );
}

#[test]
fn pkcs1v15_digest_variants_verify_and_reject_tampering() {
    const MESSAGE: &[u8] = b"refineid prehashed pkcs1v15 digest test";
    /// Single-bit XOR mask used to tamper with a digest byte.
    const BIT_FLIP_MASK: u8 = 0x01;

    let signing_key = TestKey::rsa_2048();
    let public_key = extract_rsa_public_key(&signing_key.spki()).expect("RFC 9500 RSA SPKI parses");

    let digest_384 = refineid_digest::Sha384::of(MESSAGE);
    let sig_384 =
        Signature::<RsaPkcs1Sha384>::new(signing_key.sign_with(HashAlgorithm::Sha384, MESSAGE));
    assert_eq!(
        public_key.verify_pkcs1v15_sha384_digest(digest_384, &sig_384),
        Ok(())
    );
    let mut bad_384_bytes = digest_384.into_bytes();
    if let Some(first) = bad_384_bytes.first_mut() {
        *first ^= BIT_FLIP_MASK;
    }
    assert_err_eq(
        public_key.verify_pkcs1v15_sha384_digest(
            refineid_digest::Sha384::from_bytes(bad_384_bytes),
            &sig_384,
        ),
        &RsaVerifyError::BadDigest,
    );

    let digest_512 = refineid_digest::Sha512::of(MESSAGE);
    let sig_512 =
        Signature::<RsaPkcs1Sha512>::new(signing_key.sign_with(HashAlgorithm::Sha512, MESSAGE));
    assert_eq!(
        public_key.verify_pkcs1v15_sha512_digest(digest_512, &sig_512),
        Ok(())
    );
    let mut bad_512_bytes = digest_512.into_bytes();
    if let Some(first) = bad_512_bytes.first_mut() {
        *first ^= BIT_FLIP_MASK;
    }
    assert_err_eq(
        public_key.verify_pkcs1v15_sha512_digest(
            refineid_digest::Sha512::from_bytes(bad_512_bytes),
            &sig_512,
        ),
        &RsaVerifyError::BadDigest,
    );
}

#[test]
fn iso9796_2_ds1_verifies_all_hashes_and_rejects_malformed_inputs() {
    const CHALLENGE: &[u8] = b"AA-RND8!";
    const WRONG_CHALLENGE: &[u8] = b"AA-RND8?";
    /// Unknown single-byte trailer that matches neither implicit nor explicit endings.
    const BAD_TRAILER_BYTE: u8 = 0xDD;
    /// Unknown ISO/IEC 10118 hash-function identifier paired with the explicit end byte.
    const UNKNOWN_HFI_BYTE: u8 = 0x39;
    /// Arbitrary fill byte for synthetic negative encoded blocks.
    const NEGATIVE_BLOCK_FILL: u8 = 0x11;
    /// Number of supported ISO/IEC 9796-2 DS1 hash algorithms.
    const HASH_COUNT: usize = 4;
    const ALL_HASHES: [HashAlg; HASH_COUNT] = [
        HashAlg::Sha1,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ];

    let signing_key = TestKey::rsa_2048();
    let public_key = extract_rsa_public_key(&signing_key.spki()).expect("RFC 9500 RSA SPKI parses");
    let rsa_signer = signing_key
        .rsa_signing_key()
        .expect("RFC 9500 test key is RSA");

    for hash in ALL_HASHES {
        let signature = signing_key
            .sign_iso9796_2_ds1(hash, CHALLENGE)
            .expect("RSA test key produces ISO 9796-2 DS1 signature");
        let recovered = public_key
            .verify_iso9796_2_ds1(CHALLENGE, &signature)
            .expect("valid ISO 9796-2 DS1 signature must verify");
        assert_eq!(recovered.hash, hash);
        let trailer_len = match hash {
            HashAlg::Sha1 => ISO9796_DS1_IMPLICIT_TRAILER_LEN,
            HashAlg::Sha256 | HashAlg::Sha384 | HashAlg::Sha512 => ISO9796_DS1_EXPLICIT_TRAILER_LEN,
        };
        let expected_m1_len =
            RSA_2048_MODULUS_BYTE_LEN - ISO9796_DS1_LEADING_LEN - hash.digest_len() - trailer_len;
        assert_eq!(recovered.m1.len(), expected_m1_len);

        assert_err_eq(
            public_key.verify_iso9796_2_ds1(WRONG_CHALLENGE, &signature),
            &RsaVerifyError::BadDigest,
        );
    }

    // Wrong leading byte: a PKCS#1 v1.5 signature recovers starting with the
    // EMSA leading zero rather than ISO9796_DS1_LEADING_BYTE.
    let pkcs1_sig = signing_key.sign_with(HashAlgorithm::Sha256, CHALLENGE);
    assert_err_eq(
        public_key.verify_iso9796_2_ds1(CHALLENGE, &pkcs1_sig),
        &RsaVerifyError::BadPadding,
    );

    // Unknown trailer terminator byte.
    let mut bad_trailer_block = vec![NEGATIVE_BLOCK_FILL; RSA_2048_MODULUS_BYTE_LEN];
    if let Some(first) = bad_trailer_block.first_mut() {
        *first = ISO9796_DS1_LEADING_BYTE;
    }
    if let Some(last) = bad_trailer_block.last_mut() {
        *last = BAD_TRAILER_BYTE;
    }
    let bad_trailer_sig = rsa_signer.sign_raw_encoded(&bad_trailer_block);
    assert_err_eq(
        public_key.verify_iso9796_2_ds1(CHALLENGE, &bad_trailer_sig),
        &RsaVerifyError::BadPadding,
    );

    // Unknown hash-function identifier before explicit trailer end byte.
    let mut bad_hfi_block = vec![NEGATIVE_BLOCK_FILL; RSA_2048_MODULUS_BYTE_LEN];
    if let Some(first) = bad_hfi_block.first_mut() {
        *first = ISO9796_DS1_LEADING_BYTE;
    }
    let hfi_index = RSA_2048_MODULUS_BYTE_LEN - ISO9796_DS1_EXPLICIT_TRAILER_LEN;
    if let Some(slot) = bad_hfi_block.get_mut(hfi_index) {
        *slot = UNKNOWN_HFI_BYTE;
    }
    if let Some(last) = bad_hfi_block.last_mut() {
        *last = ISO9796_DS1_TRAILER_EXPLICIT_END;
    }
    let bad_hfi_sig = rsa_signer.sign_raw_encoded(&bad_hfi_block);
    assert_err_eq(
        public_key.verify_iso9796_2_ds1(CHALLENGE, &bad_hfi_sig),
        &RsaVerifyError::BadPadding,
    );

    // Signature length mismatch.
    let short_sig = vec![SIGNATURE_FILL_BYTE; HALF_K_SIGNATURE_BYTE_LEN];
    assert_err_eq(
        public_key.verify_iso9796_2_ds1(CHALLENGE, &short_sig),
        &RsaVerifyError::SignatureOutOfRange,
    );
}
