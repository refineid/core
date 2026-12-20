// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    EcdsaDigest, EcdsaError, NamedCurve, P256_FIELD_LEN, P384_FIELD_LEN, SEC1_UNCOMPRESSED_TAG,
    Sec1UncompressedPoint, VerifiedPublicKey, verify_prehashed,
};

pub(super) use crate::container::{EcdsaDer, EcdsaP256, EcdsaP384, Signature};

pub(super) use crate::hex::Hex;

pub(super) use crypto_bigint::{
    BoxedUint, Odd, Resize as _, modular::BoxedMontyForm, modular::BoxedMontyParams,
};

pub(super) use p256::elliptic_curve::{Curve as _, sec1::ToSec1Point as _};

mod part_1;

mod part_2;

/// ASN.1 SEQUENCE tag, constructed form.
const ASN1_SEQUENCE_TAG: u8 = 0x30;

/// ASN.1 INTEGER tag.
const ASN1_INTEGER_TAG: u8 = 0x02;

/// DER INTEGER sign-padding byte.
const DER_SIGN_PAD: u8 = 0;

/// Smallest byte value with the DER sign bit set.
const HIGH_BIT_SET: u8 = 0x80;

/// DER 1-octet long-form length marker.
const DER_LONG_FORM_1B: u8 = 0x81;

/// Universal OBJECT IDENTIFIER tag.
const OID_TAG: u8 = 0x06;

/// Universal OCTET STRING tag.
const OCTET_STRING_TAG: u8 = 0x04;

/// Universal BIT STRING tag.
const BIT_STRING_TAG: u8 = 0x03;

/// Universal NULL tag.
const NULL_TAG: u8 = 0x05;

/// Odd-width raw fixture -- cannot split into two equal halves.
const ODD_RAW: [u8; ODD_RAW_LEN] = [1, 2, 3];

/// Its width, named for the array type position.
const ODD_RAW_LEN: usize = 3;

/// Fill byte for an `r` magnitude whose top bit is set.
const R_FILL_TOP_BIT_SET: u8 = 0xFE;

/// Trailing fill for the `s` half behind its [`HIGH_BIT_SET`] lead byte.
const S_FILL_TAIL: u8 = 0x11;

/// Largest byte with the top bit clear.
const TOP_BIT_CLEAR_MAX: u8 = 0x7F;

/// Count of leading zero bytes in the leading-zeros fixture's `r` half.
const LEADING_ZERO_COUNT: usize = 5;

/// `r` fill following the fixture's leading zeros.
const R_FILL_AFTER_ZEROS: u8 = 0xAB;

/// `s` fill for the leading-zeros fixture.
const S_FILL: u8 = 0x33;

/// P-256 CAVP / RFC 6979 test vector public key X.
const P256_CAVP_QX: [u8; P256_FIELD_LEN] = Hex::decode_const(concat!(
    "60fed4ba255a9d31c961eb74c6356d68",
    "c049b8923b61fa6ce669622e60f29fb6",
));

/// P-256 CAVP / RFC 6979 test vector public key Y.
const P256_CAVP_QY: [u8; P256_FIELD_LEN] = Hex::decode_const(concat!(
    "7903fe1008b8bc99a41ae9e95628bc64",
    "f2f1b20c2d7e9f5177a3c294d4462299",
));

/// P-256 CAVP / RFC 6979 test vector signature R.
const P256_CAVP_R: [u8; P256_FIELD_LEN] = Hex::decode_const(concat!(
    "efd48b2aacb6a8fd1140dd9cd45e81d6",
    "9d2c877b56aaf991c34d0ea84eaf3716",
));

/// P-256 CAVP / RFC 6979 test vector signature S.
const P256_CAVP_S: [u8; P256_FIELD_LEN] = Hex::decode_const(concat!(
    "f7cb1c942d657c41d436c7a1b6e29f65",
    "f3e900dbb9aff4064dc4ab2f843acda8",
));

/// P-384 CAVP / RFC 6979 test vector public key X.
const P384_CAVP_QX: [u8; P384_FIELD_LEN] = Hex::decode_const(concat!(
    "ec3a4e415b4e19a4568618029f427fa5",
    "da9a8bc4ae92e02e06aae5286b300c64",
    "def8f0ea9055866064a254515480bc13",
));

/// P-384 CAVP / RFC 6979 test vector public key Y.
const P384_CAVP_QY: [u8; P384_FIELD_LEN] = Hex::decode_const(concat!(
    "8015d9b72d7d57244ea8ef9ac0c62189",
    "6708a59367f9dfb9f54ca84b3f1c9db1",
    "288b231c3ae0d4fe7344fd2533264720",
));

/// P-384 CAVP / RFC 6979 test vector signature R.
const P384_CAVP_R: [u8; P384_FIELD_LEN] = Hex::decode_const(concat!(
    "94edbb92a5ecb8aad4736e56c691916b",
    "3f88140666ce9fa73d64c4ea95ad133c",
    "81a648152e44acf96e36dd1e80fabe46",
));

/// P-384 CAVP / RFC 6979 test vector signature S.
const P384_CAVP_S: [u8; P384_FIELD_LEN] = Hex::decode_const(concat!(
    "99ef4aeb15f178cea1fe40db2603138f",
    "130e740a19624526203b6351d0a3a94f",
    "a329c145786e679e7b82c71a38628ac8",
));

/// RFC 6979 sec. A.2.5 P-256 private key `x`.
const RFC6979_P256_X: [u8; P256_FIELD_LEN] = Hex::decode_const(concat!(
    "C9AFA9D845BA75166B5C215767B1D693",
    "4E50C3DB36E89B127B8A622B120F6721",
));

/// RFC 6979 sec. A.2.6 P-384 private key `x`.
const RFC6979_P384_X: [u8; P384_FIELD_LEN] = Hex::decode_const(concat!(
    "6B9D3DAD2E1B8C1C05B19875B6659F4D",
    "E23C3B667BF297BA9AA47740787137D8",
    "96D5724E4C70A825F872C9EA60D2EDF5",
));

/// Fixed test message string for the CAVP / RFC 6979 vectors.
const CAVP_MESSAGE: &[u8] = b"sample";

/// SEC 1 uncompressed point byte width for P-256.
const P256_SEC1_POINT_LEN: usize = 1 + P256_FIELD_LEN + P256_FIELD_LEN;

/// Raw concatenated r||s signature byte width for P-256.
const P256_RAW_SIGNATURE_LEN: usize = P256_FIELD_LEN + P256_FIELD_LEN;

/// SEC 1 uncompressed point byte width for P-384.
const P384_SEC1_POINT_LEN: usize = 1 + P384_FIELD_LEN + P384_FIELD_LEN;

/// Raw concatenated r||s signature byte width for P-384.
const P384_RAW_SIGNATURE_LEN: usize = P384_FIELD_LEN + P384_FIELD_LEN;

/// ANSI X9.62 `prime-field`, the `fieldType` of explicit `ECParameters`.
const PRIME_FIELD: crate::oid::Oid<'static> = crate::oid::Oid::const_new(
    ::const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.1.1").as_bytes(),
);

/// `ECParameters.version` `ecpVer1` (SEC 1 sec. C.2).
const EC_PARAMETERS_VERSION: u8 = 1;

fn raw_rs_p384_high_bit_set() -> Vec<u8> {
    let mut v = vec![R_FILL_TOP_BIT_SET; P384_FIELD_LEN];
    v.extend(core::iter::once(HIGH_BIT_SET).chain(core::iter::repeat_n(
        S_FILL_TAIL,
        P384_FIELD_LEN.saturating_sub(1),
    )));
    v
}

fn raw_rs_p384_high_bit_clear() -> Vec<u8> {
    let mut v = vec![1; P384_FIELD_LEN];
    v.extend(core::iter::repeat_n(TOP_BIT_CLEAR_MAX, P384_FIELD_LEN));
    v
}

fn raw_rs_p384_leading_zeros() -> Vec<u8> {
    let mut v = vec![0; LEADING_ZERO_COUNT];
    v.extend(core::iter::repeat_n(
        R_FILL_AFTER_ZEROS,
        P384_FIELD_LEN.saturating_sub(LEADING_ZERO_COUNT),
    ));
    v.extend(core::iter::repeat_n(S_FILL, P384_FIELD_LEN));
    v
}

fn without_leading_zeros(magnitude: &[u8]) -> &[u8] {
    let mut i: usize = 0;
    while i.saturating_add(1) < magnitude.len() && magnitude.get(i).copied() == Some(0) {
        i = i.saturating_add(1);
    }
    magnitude.get(i..).unwrap_or(&[])
}

fn sec1(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut point = vec![SEC1_UNCOMPRESSED_TAG];
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    point
}

fn components(signature: &Signature<EcdsaDer>, width: usize) -> Vec<u8> {
    let (r, s) = signature.parse_ecdsa_signature().expect("signature parses");
    let mut raw = Vec::new();
    for component in [r, s] {
        raw.extend(core::iter::repeat_n(
            0,
            width.saturating_sub(component.len()),
        ));
        raw.extend_from_slice(component);
    }
    raw
}

/// Big-endian domain parameters derived for test fixtures.
struct CurveParameters {
    p: Vec<u8>,
    a: Vec<u8>,
    b: Vec<u8>,
    gx: Vec<u8>,
    gy: Vec<u8>,
    n: Vec<u8>,
}

/// Derive `(p, a, b, gx, gy, n)` in big-endian bytes from the FIPS 186-4
/// Solinas prime exponents and upstream generator / order so test fixtures
/// carry no hand-copied hex parameter tables.
fn curve_parameters(curve: NamedCurve) -> CurveParameters {
    /// NIST curves use `a = p - 3`.
    const MINUS_A: u64 = 3;
    /// Bits per byte for `BoxedUint` precision calculation.
    const BITS_PER_BYTE: u32 = 8;
    /// P-256 Solinas exponent 224 (`p = 2^256 - 2^224 + 2^192 + 2^96 - 1`).
    const P256_EXP_224: u32 = 224;
    /// P-256 Solinas exponent 192.
    const P256_EXP_192: u32 = 192;
    /// Shared Solinas exponent 96.
    const SOLINAS_EXP_96: u32 = 96;
    /// P-384 Solinas exponent 128 (`p = 2^384 - 2^128 - 2^96 + 2^32 - 1`).
    const P384_EXP_128: u32 = 128;
    /// P-384 Solinas exponent 32.
    const P384_EXP_32: u32 = 32;

    let width = curve.field_len();
    let bits = u32::try_from(width)
        .expect("fits u32")
        .saturating_mul(BITS_PER_BYTE);
    let one = BoxedUint::one_with_precision(bits);
    let bit = |exp: u32| one.shl_vartime(exp).expect("exponent < bits");
    // Modulo `2^bits`, `0 - 1` is `2^bits - 1`.
    let two_pow_bits_minus_one = BoxedUint::zero_with_precision(bits).wrapping_sub(&one);

    let (p_uint, gx, gy, n) = match curve {
        NamedCurve::P256 => {
            let p = two_pow_bits_minus_one
                .wrapping_sub(bit(P256_EXP_224))
                .wrapping_add(bit(P256_EXP_192))
                .wrapping_add(bit(SOLINAS_EXP_96));
            let generator = p256::AffinePoint::GENERATOR.to_sec1_point(false);
            (
                p,
                generator.x().expect("generator x").as_slice().to_vec(),
                generator.y().expect("generator y").as_slice().to_vec(),
                p256::NistP256::ORDER.to_be_bytes().to_vec(),
            )
        }
        NamedCurve::P384 => {
            let p = two_pow_bits_minus_one
                .wrapping_sub(bit(P384_EXP_128))
                .wrapping_sub(bit(SOLINAS_EXP_96))
                .wrapping_add(bit(P384_EXP_32));
            let generator = p384::AffinePoint::GENERATOR.to_sec1_point(false);
            (
                p,
                generator.x().expect("generator x").as_slice().to_vec(),
                generator.y().expect("generator y").as_slice().to_vec(),
                p384::NistP384::ORDER.to_be_bytes().to_vec(),
            )
        }
    };

    let a_uint = p_uint.wrapping_sub(BoxedUint::from(MINUS_A).resize(bits));
    let p_odd: Odd<BoxedUint> = Option::from(Odd::new(p_uint.clone())).expect("odd prime");
    let params = BoxedMontyParams::new(p_odd);
    let gx_m = BoxedMontyForm::new(BoxedUint::from_be_slice(&gx, bits).expect("gx"), &params);
    let gy_m = BoxedMontyForm::new(BoxedUint::from_be_slice(&gy, bits).expect("gy"), &params);
    let a_m = BoxedMontyForm::new(a_uint.clone(), &params);
    let b_uint = (&(&gy_m * &gy_m) - &(&(&(&gx_m * &gx_m) * &gx_m) + &(&a_m * &gx_m))).retrieve();
    let fixed = |v: &BoxedUint| {
        let bytes = v.to_be_bytes();
        bytes
            .get(bytes.len().saturating_sub(width)..)
            .expect("field-width tail")
            .to_vec()
    };
    CurveParameters {
        p: fixed(&p_uint),
        a: fixed(&a_uint),
        b: fixed(&b_uint),
        gx,
        gy,
        n,
    }
}

fn point_with_short_coordinates(curve: NamedCurve) -> (Vec<u8>, BoxedUint, BoxedUint) {
    /// `(p + 1) / 4` is `p + 1` shifted right by two bits (`p == 3 mod 4`).
    const QUARTER_SHIFT: u32 = 2;
    /// Candidate `x` values tried before giving up.
    const CANDIDATES: u64 = 4096;
    /// Bits per byte.
    const BITS_PER_BYTE: u32 = 8;

    let CurveParameters { p, a, b, .. } = curve_parameters(curve);
    let bits = u32::try_from(curve.field_len())
        .expect("fits u32")
        .saturating_mul(BITS_PER_BYTE);
    let p_uint = BoxedUint::from_be_slice(&p, bits).expect("field prime");
    let a_uint = BoxedUint::from_be_slice(&a, bits).expect("a coeff");
    let b_uint = BoxedUint::from_be_slice(&b, bits).expect("b coeff");
    let p_odd: Odd<BoxedUint> = Option::from(Odd::new(p_uint.clone())).expect("odd prime");
    let params = BoxedMontyParams::new(p_odd);
    let a_m = BoxedMontyForm::new(a_uint, &params);
    let b_m = BoxedMontyForm::new(b_uint, &params);
    let one = BoxedUint::one_with_precision(bits);
    let root_exponent = p_uint.wrapping_add(&one).shr(QUARTER_SHIFT);

    let (x, y) = (1..CANDIDATES)
        .find_map(|candidate| {
            let x = BoxedUint::from(candidate).resize(bits);
            let x_m = BoxedMontyForm::new(x.clone(), &params);
            let rhs = &(&(&(&x_m * &x_m) * &x_m) + &(&a_m * &x_m)) + &b_m;
            let root = rhs.pow(&root_exponent).retrieve();
            let negated = p_uint.wrapping_sub(&root);
            [root, negated].into_iter().find_map(|y| {
                let y_m = BoxedMontyForm::new(y.clone(), &params);
                let on_curve = (&y_m * &y_m) == rhs;
                let leading = y.to_be_bytes().first().copied();
                (on_curve && leading == Some(0)).then_some((x.clone(), y))
            })
        })
        .expect("a non-zero small point exists among the candidates");
    (p, x, y)
}
