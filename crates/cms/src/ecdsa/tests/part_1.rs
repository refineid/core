// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use p256::elliptic_curve::Curve;

use super::{
    ASN1_INTEGER_TAG, ASN1_SEQUENCE_TAG, BIT_STRING_TAG, BoxedUint, CAVP_MESSAGE, CurveParameters,
    DER_LONG_FORM_1B, DER_SIGN_PAD, EC_PARAMETERS_VERSION, EcdsaDer, EcdsaError, EcdsaP256,
    EcdsaP384, HIGH_BIT_SET, NULL_TAG, NamedCurve, OCTET_STRING_TAG, ODD_RAW, OID_TAG,
    P256_CAVP_QX, P256_CAVP_QY, P256_CAVP_R, P256_CAVP_S, P256_FIELD_LEN, P256_RAW_SIGNATURE_LEN,
    P256_SEC1_POINT_LEN, P384_CAVP_QX, P384_CAVP_QY, P384_CAVP_R, P384_CAVP_S, P384_FIELD_LEN,
    P384_RAW_SIGNATURE_LEN, P384_SEC1_POINT_LEN, PRIME_FIELD, RFC6979_P256_X, RFC6979_P384_X,
    SEC1_UNCOMPRESSED_TAG, Sec1UncompressedPoint, Signature, VerifiedPublicKey, components,
    curve_parameters, point_with_short_coordinates, raw_rs_p384_high_bit_clear,
    raw_rs_p384_high_bit_set, raw_rs_p384_leading_zeros, sec1, without_leading_zeros,
};

#[test]
fn into_der_round_trips_through_parser() {
    for raw in [
        raw_rs_p384_high_bit_set(),
        raw_rs_p384_high_bit_clear(),
        raw_rs_p384_leading_zeros(),
    ] {
        let (r_slice, s_slice) = raw.split_at(raw.len() >> 1);
        let r_expected = r_slice.to_vec();
        let s_expected = s_slice.to_vec();
        let sig: Signature<EcdsaP384> = Signature::new(raw);
        let der = sig
            .into_der()
            .expect("into_der must succeed for valid raw signature");
        let (r_parsed, s_parsed) = der
            .parse_ecdsa_signature()
            .expect("DER from into_der parses back");
        assert_eq!(r_parsed, without_leading_zeros(r_expected.as_slice()));
        assert_eq!(s_parsed, without_leading_zeros(s_expected.as_slice()));
    }
}

#[test]
fn xml_raw_signature_converts_to_der_components() {
    /// Bytes per signature component in this fixture.
    const COMPONENT_BYTES: usize = 4;
    /// Leading zero bytes opening the fixture's `r` half.
    const R_LEADING_ZEROS: usize = 2;
    /// Total fixture width: two [`COMPONENT_BYTES`] halves.
    const RAW_LEN: usize = 8;
    /// Raw `r || s`: `r` opens with two zeros, `s` opens with [`HIGH_BIT_SET`].
    const RAW_RS: [u8; RAW_LEN] = [0, 0, 1, 2, HIGH_BIT_SET, 3, 4, 5];
    let converted = Signature::<EcdsaDer>::from_raw_concatenation(&RAW_RS);
    let signature = converted.expect("valid equal-width XML signature components must convert");
    let (r, s) = signature
        .parse_ecdsa_signature()
        .expect("converted signature must be valid DER");
    assert_eq!(Some(r), RAW_RS.get(R_LEADING_ZEROS..COMPONENT_BYTES));
    assert_eq!(Some(s), RAW_RS.get(COMPONENT_BYTES..));
}

#[test]
fn xml_raw_signature_rejects_missing_or_unequal_components() {
    assert!(matches!(
        Signature::<EcdsaDer>::from_raw_concatenation(&[]),
        Err(EcdsaError::BadSignature)
    ));
    assert!(matches!(
        Signature::<EcdsaDer>::from_raw_concatenation(&ODD_RAW),
        Err(EcdsaError::BadSignature)
    ));
}

#[test]
fn cavp_p256_sha256_signature_verifies() {
    let mut sec1_bytes = Vec::with_capacity(P256_SEC1_POINT_LEN);
    sec1_bytes.push(SEC1_UNCOMPRESSED_TAG);
    sec1_bytes.extend_from_slice(&P256_CAVP_QX);
    sec1_bytes.extend_from_slice(&P256_CAVP_QY);
    let pubkey = Sec1UncompressedPoint::from_bytes(sec1_bytes).expect("valid P-256 public key");

    let mut raw_sig = Vec::with_capacity(P256_RAW_SIGNATURE_LEN);
    raw_sig.extend_from_slice(&P256_CAVP_R);
    raw_sig.extend_from_slice(&P256_CAVP_S);
    let sig: Signature<EcdsaP256> = Signature::new(raw_sig);

    let digest = refineid_digest::Sha256::of(CAVP_MESSAGE);
    assert_eq!(pubkey.verify_p256_sha256_raw(sig, digest), Ok(()));
}

#[test]
fn cavp_p384_sha384_signature_verifies() {
    let mut sec1_bytes = Vec::with_capacity(P384_SEC1_POINT_LEN);
    sec1_bytes.push(SEC1_UNCOMPRESSED_TAG);
    sec1_bytes.extend_from_slice(&P384_CAVP_QX);
    sec1_bytes.extend_from_slice(&P384_CAVP_QY);
    let pubkey = Sec1UncompressedPoint::from_bytes(sec1_bytes).expect("valid P-384 public key");

    let mut raw_sig = Vec::with_capacity(P384_RAW_SIGNATURE_LEN);
    raw_sig.extend_from_slice(&P384_CAVP_R);
    raw_sig.extend_from_slice(&P384_CAVP_S);
    let sig: Signature<EcdsaP384> = Signature::new(raw_sig);

    let digest = refineid_digest::Sha384::of(CAVP_MESSAGE);
    assert_eq!(pubkey.verify_p384_sha384_raw(sig, digest), Ok(()));
}

#[test]
fn into_der_rejects_empty_and_odd_lengths() {
    let empty_p384: Signature<EcdsaP384> = Signature::new(Vec::new());
    assert!(empty_p384.into_der().is_none());

    let odd_p384: Signature<EcdsaP384> = Signature::new(ODD_RAW.to_vec());
    assert!(odd_p384.into_der().is_none());

    let empty_p256: Signature<EcdsaP256> = Signature::new(Vec::new());
    assert!(empty_p256.into_der().is_none());

    let odd_p256: Signature<EcdsaP256> = Signature::new(ODD_RAW.to_vec());
    assert!(odd_p256.into_der().is_none());
}

#[test]
fn rfc6979_p256_sha256_sample_is_reproduced() {
    let key = super::super::signing::SigningKey::from_scalar(
        crate::oid::known::SECP256R1,
        &RFC6979_P256_X,
    )
    .expect("RFC 6979 key is in range");
    assert_eq!(
        key.public_point().as_bytes(),
        sec1(&P256_CAVP_QX, &P256_CAVP_QY).as_slice()
    );
    let signature = key.sign(crate::signed_data::HashAlgorithm::Sha256, CAVP_MESSAGE);
    let mut expected = P256_CAVP_R.to_vec();
    expected.extend_from_slice(&P256_CAVP_S);
    assert_eq!(components(&signature, P256_FIELD_LEN), expected);
}

#[test]
fn rfc6979_p384_sha384_sample_is_reproduced() {
    let key = super::super::signing::SigningKey::from_scalar(
        crate::oid::known::SECP384R1,
        &RFC6979_P384_X,
    )
    .expect("RFC 6979 key is in range");
    assert_eq!(
        key.public_point().as_bytes(),
        sec1(&P384_CAVP_QX, &P384_CAVP_QY).as_slice()
    );
    let signature = key.sign(crate::signed_data::HashAlgorithm::Sha384, CAVP_MESSAGE);
    let mut expected = P384_CAVP_R.to_vec();
    expected.extend_from_slice(&P384_CAVP_S);
    assert_eq!(components(&signature, P384_FIELD_LEN), expected);
}

#[test]
fn signing_refuses_a_scalar_outside_the_order() {
    let p256_order = p256::NistP256::ORDER.to_be_bytes();
    let p384_order = p384::NistP384::ORDER.to_be_bytes();
    assert!(
        super::super::signing::SigningKey::from_scalar(crate::oid::known::SECP256R1, &[0])
            .is_none()
    );
    assert!(
        super::super::signing::SigningKey::from_scalar(crate::oid::known::SECP256R1, &p256_order)
            .is_none()
    );
    assert!(
        super::super::signing::SigningKey::from_scalar(crate::oid::known::SECP384R1, &p384_order)
            .is_none()
    );
    assert!(
        super::super::signing::SigningKey::from_scalar(crate::oid::known::BRAINPOOL_P256R1, &[1])
            .is_none()
    );
    // Short positive scalar slices remain accepted via left-padding.
    assert!(
        super::super::signing::SigningKey::from_scalar(crate::oid::known::SECP256R1, &[1])
            .is_some()
    );
}

#[test]
fn ecdsa_value_must_be_one_canonical_pair() {
    /// Canonical body byte length of two single-octet DER INTEGERs (`02 01 01 02 01 01`).
    const CANONICAL_PAIR_BODY_LEN: u8 = 6;
    let tlv = |tag: u8, value: &[u8]| refineid_ber::tlv(tag, value).expect("fixture TLV");
    let integer = |value: &[u8]| tlv(ASN1_INTEGER_TAG, value);
    let pair = |body: Vec<u8>| Signature::<EcdsaDer>::new(tlv(ASN1_SEQUENCE_TAG, &body));
    let one = integer(&[1]);

    let canonical_body = [one.clone(), one.clone()].concat();
    let canonical = pair(canonical_body.clone());
    assert_eq!(
        canonical.parse_ecdsa_signature(),
        Ok((&[1_u8][..], &[1_u8][..]))
    );

    let mut non_minimal_seq_len =
        vec![ASN1_SEQUENCE_TAG, DER_LONG_FORM_1B, CANONICAL_PAIR_BODY_LEN];
    non_minimal_seq_len.extend_from_slice(&canonical_body);

    for malformed in [
        pair([one.clone(), one.clone(), one.clone()].concat()),
        pair(one.clone()),
        pair([integer(&[DER_SIGN_PAD, 1]), one.clone()].concat()),
        pair([integer(&[HIGH_BIT_SET]), one.clone()].concat()),
        pair([integer(&[]), one.clone()].concat()),
        pair([integer(&[DER_SIGN_PAD]), one.clone()].concat()),
        pair([one.clone(), integer(&[DER_SIGN_PAD])].concat()),
        Signature::<EcdsaDer>::new(non_minimal_seq_len),
    ] {
        assert_eq!(
            malformed.parse_ecdsa_signature(),
            Err(EcdsaError::BadSignature)
        );
    }
    let mut trailing = canonical.into_bytes();
    trailing.push(DER_SIGN_PAD);
    assert_eq!(
        Signature::<EcdsaDer>::new(trailing).parse_ecdsa_signature(),
        Err(EcdsaError::BadSignature)
    );
}

#[test]
fn explicit_curve_parameters_are_refused() {
    let tlv = |tag: u8, value: &[u8]| refineid_ber::tlv(tag, value).expect("fixture TLV");
    let integer = |magnitude: &[u8]| {
        let mut body = Vec::new();
        if magnitude
            .first()
            .is_some_and(|byte| byte & HIGH_BIT_SET != 0)
        {
            body.push(DER_SIGN_PAD);
        }
        body.extend_from_slice(magnitude);
        tlv(ASN1_INTEGER_TAG, &body)
    };
    let oid = |oid: crate::oid::Oid<'_>| tlv(OID_TAG, oid.as_bytes());
    let sequence = |parts: &[Vec<u8>]| tlv(ASN1_SEQUENCE_TAG, &parts.concat());

    let CurveParameters { p, a, b, gx, gy, n } = curve_parameters(NamedCurve::P256);
    let field = sequence(&[oid(PRIME_FIELD), integer(&p)]);
    let coefficients = sequence(&[tlv(OCTET_STRING_TAG, &a), tlv(OCTET_STRING_TAG, &b)]);
    let explicit = sequence(&[
        integer(&[EC_PARAMETERS_VERSION]),
        field,
        coefficients,
        tlv(OCTET_STRING_TAG, &sec1(&gx, &gy)),
        integer(&n),
    ]);
    let mut point = vec![0];
    point.extend_from_slice(&sec1(&P256_CAVP_QX, &P256_CAVP_QY));
    let key_bits = tlv(BIT_STRING_TAG, &point);
    let spki = |parameters: Vec<u8>| {
        sequence(&[
            sequence(&[oid(crate::oid::known::EC_PUBLIC_KEY), parameters]),
            key_bits.clone(),
        ])
    };

    let named = spki(oid(crate::oid::known::SECP256R1));
    assert!(super::super::extract_ec_pubkey(&named).is_some());
    crate::x509::SpkiDer::try_from(named.as_slice()).expect("named curve is accepted");

    for refused in [explicit, tlv(NULL_TAG, &[])] {
        let der = spki(refused);
        assert!(super::super::extract_ec_pubkey(&der).is_none());
        assert!(crate::x509::SpkiDer::try_from(der.as_slice()).is_err());
    }

    // Reject unsupported named curves (Brainpool), hybrid (`06`), compressed (`02`),
    // infinity (`00`), unused BIT STRING bits, and trailing bytes after the SPKI SEQUENCE.
    /// SEC 1 hybrid even-Y tag (`06`), refused despite matching uncompressed byte length.
    const SEC1_HYBRID_EVEN_TAG: u8 = 0x06;
    /// SEC 1 compressed even-Y tag (`02`), refused at the SPKI boundary.
    const SEC1_COMPRESSED_EVEN_TAG: u8 = 0x02;
    let spki_with_bits = |bit_string_body: Vec<u8>| {
        sequence(&[
            sequence(&[
                oid(crate::oid::known::EC_PUBLIC_KEY),
                oid(crate::oid::known::SECP256R1),
            ]),
            tlv(BIT_STRING_TAG, &bit_string_body),
        ])
    };
    let mut hybrid_bits = vec![0, SEC1_HYBRID_EVEN_TAG];
    hybrid_bits.extend_from_slice(&P256_CAVP_QX);
    hybrid_bits.extend_from_slice(&P256_CAVP_QY);
    let mut compressed_bits = vec![0, SEC1_COMPRESSED_EVEN_TAG];
    compressed_bits.extend_from_slice(&P256_CAVP_QX);
    let infinity_bits = vec![0, 0];
    let mut unused_bits_point = vec![1];
    unused_bits_point.extend_from_slice(&sec1(&P256_CAVP_QX, &P256_CAVP_QY));
    let mut trailing_spki = named;
    trailing_spki.push(0);

    for malformed_spki in [
        spki(oid(crate::oid::known::BRAINPOOL_P256R1)),
        spki_with_bits(hybrid_bits),
        spki_with_bits(compressed_bits),
        spki_with_bits(infinity_bits),
        spki_with_bits(unused_bits_point),
        trailing_spki,
    ] {
        assert!(super::super::extract_ec_pubkey(&malformed_spki).is_none());
    }
}

#[test]
fn public_key_coordinates_are_field_elements_of_the_field_width() {
    /// Compressed SEC 1 even-Y tag (`02`), refused by `Sec1UncompressedPoint`.
    const SEC1_COMPRESSED_EVEN_TAG: u8 = 0x02;

    for curve in [NamedCurve::P256, NamedCurve::P384] {
        let width = curve.field_len();
        let CurveParameters { p, gx, gy, .. } = curve_parameters(curve);
        let public_key = |bytes: Vec<u8>| {
            Sec1UncompressedPoint::from_bytes(bytes)
                .map_err(|_e| EcdsaError::BadPublicKey)
                .and_then(|point| VerifiedPublicKey::from_sec1(curve, &point))
                .map(|_vk| ())
        };

        // Canonical generator succeeds; x = p, y = p, identity / zero coordinates,
        // off-curve, compressed, and wrong-width fail.
        assert_eq!(public_key(sec1(&gx, &gy)), Ok(()));
        assert_eq!(public_key(sec1(&p, &gy)), Err(EcdsaError::BadPublicKey));
        assert_eq!(public_key(sec1(&gx, &p)), Err(EcdsaError::BadPublicKey));
        assert_eq!(public_key(vec![0]), Err(EcdsaError::BadPublicKey));
        assert_eq!(
            public_key(sec1(&vec![0; width], &vec![0; width])),
            Err(EcdsaError::BadPublicKey)
        );

        let mut off_curve_y = gy.clone();
        if let Some(last) = off_curve_y.last_mut() {
            *last ^= 1;
        }
        assert_eq!(
            public_key(sec1(&gx, &off_curve_y)),
            Err(EcdsaError::BadPublicKey)
        );

        let mut compressed = vec![SEC1_COMPRESSED_EVEN_TAG];
        compressed.extend_from_slice(&gx);
        assert_eq!(public_key(compressed), Err(EcdsaError::BadPublicKey));

        let wide = |coordinate: &[u8]| [&[0][..], coordinate].concat();
        assert_eq!(
            public_key(sec1(&wide(&gx), &wide(&gy))),
            Err(EcdsaError::BadPublicKey)
        );

        let (_p_bytes, x, y) = point_with_short_coordinates(curve);
        let full = |value: &BoxedUint| {
            let bytes = value.to_be_bytes();
            bytes
                .get(bytes.len().saturating_sub(width)..)
                .expect("field-width tail")
                .to_vec()
        };
        assert_eq!(public_key(sec1(&full(&x), &full(&y))), Ok(()));

        let p_uint = BoxedUint::from_be_slice(&p, x.bits_precision()).expect("prime");
        let x_alias = p_uint.wrapping_add(&x);
        assert!(
            x_alias > p_uint,
            "alias stays in (p, 2^bits) without wrapping"
        );
        assert_eq!(
            public_key(sec1(&full(&x_alias), &full(&y))),
            Err(EcdsaError::BadPublicKey)
        );

        let short_width = width.saturating_sub(1);
        let shorten = |value: &BoxedUint| {
            let bytes = value.to_be_bytes();
            bytes
                .get(bytes.len().saturating_sub(short_width)..)
                .expect("shortened coordinate")
                .to_vec()
        };
        assert_eq!(
            public_key(sec1(&shorten(&x), &shorten(&y))),
            Err(EcdsaError::BadPublicKey)
        );
    }
}
