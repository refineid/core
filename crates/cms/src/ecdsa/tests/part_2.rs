// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use p256::elliptic_curve::Curve;

use super::{
    ASN1_INTEGER_TAG, ASN1_SEQUENCE_TAG, BoxedUint, CAVP_MESSAGE, EcdsaDer, EcdsaDigest,
    EcdsaError, EcdsaP256, EcdsaP384, Hex, NamedCurve, P256_CAVP_QX, P256_CAVP_QY, P256_CAVP_R,
    P256_CAVP_S, P256_FIELD_LEN, P384_CAVP_QX, P384_CAVP_QY, P384_CAVP_R, P384_CAVP_S,
    P384_FIELD_LEN, P384_RAW_SIGNATURE_LEN, RFC6979_P256_X, RFC6979_P384_X, Sec1UncompressedPoint,
    Signature, components, sec1, verify_prehashed,
};

#[test]
fn both_high_s_and_low_s_signatures_verify() {
    /// Bits per byte for `BoxedUint` precision calculation.
    const BITS_PER_BYTE: u32 = 8;

    // Both RFC 6979 `b"sample"` vectors have `s > n / 2` (high-S). Verify that both the
    // original high-S signature and its low-S negation `(r, n - s)` are accepted across
    // both raw and DER verification paths.
    let p256_bits = u32::try_from(P256_FIELD_LEN)
        .expect("fits u32")
        .saturating_mul(BITS_PER_BYTE);
    let p256_n =
        BoxedUint::from_be_slice(&p256::NistP256::ORDER.to_be_bytes(), p256_bits).expect("order");
    let p256_s = BoxedUint::from_be_slice(&P256_CAVP_S, p256_bits).expect("s");
    let p256_low_s = p256_n.wrapping_sub(&p256_s).to_be_bytes();
    let p256_pubkey =
        Sec1UncompressedPoint::from_bytes(sec1(&P256_CAVP_QX, &P256_CAVP_QY)).expect("pubkey");
    let p256_digest = refineid_digest::Sha256::of(CAVP_MESSAGE);

    for s_bytes in [P256_CAVP_S.as_slice(), p256_low_s.as_ref()] {
        let raw = [P256_CAVP_R.as_slice(), s_bytes].concat();
        let raw_sig: Signature<EcdsaP256> = Signature::new(raw.clone());
        assert_eq!(
            p256_pubkey.verify_p256_sha256_raw(raw_sig, p256_digest),
            Ok(())
        );
        let der_sig = Signature::<EcdsaDer>::from_raw_concatenation(&raw).expect("der");
        assert_eq!(
            verify_prehashed(
                NamedCurve::P256,
                &p256_pubkey,
                &der_sig,
                EcdsaDigest::Sha256(p256_digest),
            ),
            Ok(())
        );
    }

    let p384_bits = u32::try_from(P384_FIELD_LEN)
        .expect("fits u32")
        .saturating_mul(BITS_PER_BYTE);
    let p384_n =
        BoxedUint::from_be_slice(&p384::NistP384::ORDER.to_be_bytes(), p384_bits).expect("order");
    let p384_s = BoxedUint::from_be_slice(&P384_CAVP_S, p384_bits).expect("s");
    let p384_low_s = p384_n.wrapping_sub(&p384_s).to_be_bytes();
    let p384_pubkey =
        Sec1UncompressedPoint::from_bytes(sec1(&P384_CAVP_QX, &P384_CAVP_QY)).expect("pubkey");
    let p384_digest = refineid_digest::Sha384::of(CAVP_MESSAGE);

    for s_bytes in [P384_CAVP_S.as_slice(), p384_low_s.as_ref()] {
        let raw = [P384_CAVP_R.as_slice(), s_bytes].concat();
        let raw_sig: Signature<EcdsaP384> = Signature::new(raw.clone());
        assert_eq!(
            p384_pubkey.verify_p384_sha384_raw(raw_sig, p384_digest),
            Ok(())
        );
        let der_sig = Signature::<EcdsaDer>::from_raw_concatenation(&raw).expect("der");
        assert_eq!(
            verify_prehashed(
                NamedCurve::P384,
                &p384_pubkey,
                &der_sig,
                EcdsaDigest::Sha384(p384_digest),
            ),
            Ok(())
        );
    }
}

#[test]
fn cross_hash_and_error_classifications_hold() {
    /// RFC 6979 sec. A.2.5 P-256 + SHA-512 `b"sample"` expected `r`
    /// (split to avoid a binary-radix lookalike inside hex digits).
    const RFC6979_P256_SHA512_R: [u8; P256_FIELD_LEN] = Hex::decode_const(concat!(
        "8496a60",
        "b5e9b47c825488827e0495b0e",
        "3fa109ec4568fd3f8d1097678eb97f00",
    ));
    /// RFC 6979 sec. A.2.5 P-256 + SHA-512 `b"sample"` expected `s`.
    const RFC6979_P256_SHA512_S: [u8; P256_FIELD_LEN] = Hex::decode_const(concat!(
        "2362ab1adbe2b8adf9cb9edab740ea60",
        "49c0281",
        "14f2460f96554f61fae3302fe",
    ));
    /// RFC 6979 sec. A.2.6 P-384 + SHA-512 `b"sample"` expected `r`.
    const RFC6979_P384_SHA512_R: [u8; P384_FIELD_LEN] = Hex::decode_const(concat!(
        "ed0959d5880ab2d869ae7f6c2915c6d6",
        "0f96507f9cb3e047c004",
        "6861da4a799c",
        "fe30f35cc900056d7c99cd7882433709",
    ));
    /// RFC 6979 sec. A.2.6 P-384 + SHA-512 `b"sample"` expected `s`.
    const RFC6979_P384_SHA512_S: [u8; P384_FIELD_LEN] = Hex::decode_const(concat!(
        "512c8cceee3890a84058ce1e22dbc219",
        "8f42323ce8aca91",
        "35329f03c068e5112",
        "dc7cc3ef3446defceb01a45c2667fdd5",
    ));
    /// Raw width of the zero-half DER canonicalization fixture.
    const ZERO_FIXTURE_LEN: usize = 8;
    /// Canonical DER body length for `INTEGER 0, INTEGER 0`.
    const ZERO_PAIR_SEQ_LEN: u8 = 6;
    /// Oversized scalar width (`P256_FIELD_LEN + 1`).
    const OVERSIZED_P256_SCALAR_LEN: usize = P256_FIELD_LEN + 1;

    let p256_key = super::super::signing::SigningKey::from_scalar(
        crate::oid::known::SECP256R1,
        &RFC6979_P256_X,
    )
    .expect("P-256 key");
    let p384_key = super::super::signing::SigningKey::from_scalar(
        crate::oid::known::SECP384R1,
        &RFC6979_P384_X,
    )
    .expect("P-384 key");

    // Published RFC 6979 A.2.5 (P-256 + SHA-512) and A.2.6 (P-384 + SHA-512) wide-digest
    // vectors pin leftmost-`bits(n)` truncation on both signing and verification.
    let sha512_digest = refineid_digest::Sha512::of(CAVP_MESSAGE);
    let p256_sha512_sig = p256_key.sign(crate::signed_data::HashAlgorithm::Sha512, CAVP_MESSAGE);
    assert_eq!(
        components(&p256_sha512_sig, P256_FIELD_LEN),
        [
            RFC6979_P256_SHA512_R.as_slice(),
            RFC6979_P256_SHA512_S.as_slice()
        ]
        .concat()
    );
    assert_eq!(
        verify_prehashed(
            NamedCurve::P256,
            p256_key.public_point(),
            &p256_sha512_sig,
            EcdsaDigest::Sha512(sha512_digest),
        ),
        Ok(())
    );

    // P-384 across all five raw digest entry points (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512).
    let sha1_digest = refineid_digest::Sha1::of(CAVP_MESSAGE);
    let sig_sha1 = Signature::<EcdsaP384>::new(p384_key.sign_raw_digest(
        crate::signed_data::HashAlgorithm::Sha384,
        sha1_digest.as_bytes(),
    ));
    assert_eq!(
        p384_key
            .public_point()
            .verify_p384_sha1_raw(sig_sha1, sha1_digest),
        Ok(())
    );

    let sha224_digest = refineid_digest::Sha224::of(CAVP_MESSAGE);
    let sig_sha224 = Signature::<EcdsaP384>::new(p384_key.sign_raw_digest(
        crate::signed_data::HashAlgorithm::Sha384,
        sha224_digest.as_bytes(),
    ));
    assert_eq!(
        p384_key
            .public_point()
            .verify_p384_sha224_raw(sig_sha224, sha224_digest),
        Ok(())
    );

    let sha256_digest = refineid_digest::Sha256::of(CAVP_MESSAGE);
    let sig_sha256 = Signature::<EcdsaP384>::new(
        p384_key.sign_raw(crate::signed_data::HashAlgorithm::Sha256, CAVP_MESSAGE),
    );
    assert_eq!(
        p384_key
            .public_point()
            .verify_p384_sha256_raw(sig_sha256, sha256_digest),
        Ok(())
    );

    let raw_p384_sha512 =
        p384_key.sign_raw(crate::signed_data::HashAlgorithm::Sha512, CAVP_MESSAGE);
    assert_eq!(
        raw_p384_sha512,
        [
            RFC6979_P384_SHA512_R.as_slice(),
            RFC6979_P384_SHA512_S.as_slice()
        ]
        .concat()
    );
    let sig_sha512 = Signature::<EcdsaP384>::new(raw_p384_sha512.clone());
    assert_eq!(
        p384_key
            .public_point()
            .verify_p384_sha512_raw(sig_sha512, sha512_digest),
        Ok(())
    );

    // Unnamed prehash verification covers all five widths without inferring a hash algorithm.
    let sha384_digest = refineid_digest::Sha384::of(CAVP_MESSAGE);
    let raw_p384_sha384 =
        p384_key.sign_raw(crate::signed_data::HashAlgorithm::Sha384, CAVP_MESSAGE);
    for (digest_bytes, raw_sig) in [
        (
            sha1_digest.as_bytes().as_slice(),
            p384_key.sign_raw_digest(
                crate::signed_data::HashAlgorithm::Sha384,
                sha1_digest.as_bytes(),
            ),
        ),
        (
            sha224_digest.as_bytes().as_slice(),
            p384_key.sign_raw_digest(
                crate::signed_data::HashAlgorithm::Sha384,
                sha224_digest.as_bytes(),
            ),
        ),
        (
            sha256_digest.as_bytes().as_slice(),
            p384_key.sign_raw(crate::signed_data::HashAlgorithm::Sha256, CAVP_MESSAGE),
        ),
        (sha384_digest.as_bytes().as_slice(), raw_p384_sha384),
        (sha512_digest.as_bytes().as_slice(), raw_p384_sha512),
    ] {
        let prehash = refineid_digest::EcdsaVerifyPrehash::from_unvalidated(
            refineid_digest::UnvalidatedDigest::new(digest_bytes),
        )
        .expect("RFC 6979 digest is non-empty");
        assert_eq!(
            p384_key
                .public_point()
                .verify_p384_prehash_raw(Signature::<EcdsaP384>::new(raw_sig), prehash),
            Ok(())
        );
    }

    // Empty-digest guard in `sign_raw_digest` signs integer 0, matching a zero-filled 32-byte digest.
    let empty_digest_raw = p256_key.sign_raw_digest(crate::signed_data::HashAlgorithm::Sha256, &[]);
    let empty_digest_der =
        Signature::<EcdsaDer>::from_raw_concatenation(&empty_digest_raw).expect("der");
    assert_eq!(
        verify_prehashed(
            NamedCurve::P256,
            p256_key.public_point(),
            &empty_digest_der,
            EcdsaDigest::Sha256(refineid_digest::Sha256::from_bytes([0_u8; P256_FIELD_LEN])),
        ),
        Ok(())
    );

    // Zero-half raw input encodes as canonical DER `INTEGER 0` (`02 01 00`) and is rejected
    // by `parse_ecdsa_signature` and `verify_prehashed` with `BadSignature`.
    let zero_der = Signature::<EcdsaDer>::from_raw_concatenation(&[0; ZERO_FIXTURE_LEN])
        .expect("zero halves still encode as canonical DER INTEGER 0");
    assert_eq!(
        zero_der.as_bytes(),
        [
            ASN1_SEQUENCE_TAG,
            ZERO_PAIR_SEQ_LEN,
            ASN1_INTEGER_TAG,
            1,
            0,
            ASN1_INTEGER_TAG,
            1,
            0
        ]
    );
    assert_eq!(
        zero_der.parse_ecdsa_signature(),
        Err(EcdsaError::BadSignature)
    );
    assert_eq!(
        verify_prehashed(
            NamedCurve::P256,
            p256_key.public_point(),
            &zero_der,
            EcdsaDigest::Sha256(sha256_digest),
        ),
        Err(EcdsaError::BadSignature)
    );

    // DER-path `SigOutOfRange` classification for `r == n`, `s == n`, and `r` wider than field.
    let p256_order_bytes = p256::NistP256::ORDER.to_be_bytes();
    let der_r_eq_n = Signature::<EcdsaDer>::from_raw_concatenation(
        &[p256_order_bytes.as_slice(), P256_CAVP_S.as_slice()].concat(),
    )
    .expect("der");
    let der_s_eq_n = Signature::<EcdsaDer>::from_raw_concatenation(
        &[P256_CAVP_R.as_slice(), p256_order_bytes.as_slice()].concat(),
    )
    .expect("der");
    let der_oversized_r = Signature::<EcdsaDer>::from_raw_concatenation(
        &[
            vec![1; OVERSIZED_P256_SCALAR_LEN].as_slice(),
            vec![1; OVERSIZED_P256_SCALAR_LEN].as_slice(),
        ]
        .concat(),
    )
    .expect("der");
    for out_of_range_der in [der_r_eq_n, der_s_eq_n, der_oversized_r] {
        assert_eq!(
            verify_prehashed(
                NamedCurve::P256,
                p256_key.public_point(),
                &out_of_range_der,
                EcdsaDigest::Sha256(sha256_digest),
            ),
            Err(EcdsaError::SigOutOfRange)
        );
    }

    // Error classification on raw verification: wrong width -> BadSignature, zero half ->
    // BadSignature, scalar == n -> SigOutOfRange, flipped digest -> VerifyFailed.
    assert_eq!(
        p256_key.public_point().verify_p256_sha256_raw(
            Signature::<EcdsaP256>::new(vec![1; P384_RAW_SIGNATURE_LEN]),
            sha256_digest
        ),
        Err(EcdsaError::BadSignature)
    );
    let mut zero_r = vec![0; P256_FIELD_LEN];
    zero_r.extend_from_slice(&P256_CAVP_S);
    assert_eq!(
        p256_key
            .public_point()
            .verify_p256_sha256_raw(Signature::<EcdsaP256>::new(zero_r), sha256_digest),
        Err(EcdsaError::BadSignature)
    );
    let mut order_r = p256::NistP256::ORDER.to_be_bytes().to_vec();
    order_r.extend_from_slice(&P256_CAVP_S);
    assert_eq!(
        p256_key
            .public_point()
            .verify_p256_sha256_raw(Signature::<EcdsaP256>::new(order_r), sha256_digest),
        Err(EcdsaError::SigOutOfRange)
    );
    let wrong_digest = refineid_digest::Sha256::of(b"tampered");
    let valid_p256_sig =
        Signature::<EcdsaP256>::new([P256_CAVP_R.as_slice(), P256_CAVP_S.as_slice()].concat());
    assert_eq!(
        p256_key
            .public_point()
            .verify_p256_sha256_raw(valid_p256_sig, wrong_digest),
        Err(EcdsaError::VerifyFailed)
    );
}
