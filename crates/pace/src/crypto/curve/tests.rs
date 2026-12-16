// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PaceCurve, Point, Scalar, coordinate_len};
use elliptic_curve::ff::Field as _;
use elliptic_curve::sec1::Tag;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize as _;

/// A small scalar for the multiplication checks.
const SCALAR_A: u64 = 0x1234_5678;

fn generator_encoding<C: PaceCurve>() -> Vec<u8> {
    Point::<C>::generator()
        .encode_uncompressed()
        .expect("generator encodes")
        .as_bytes()
        .to_vec()
}

fn generator_round_trips_through_sec1<C: PaceCurve>() {
    let encoded = generator_encoding::<C>();
    let coordinate = coordinate_len::<C>();
    assert_eq!(encoded.len(), 1 + coordinate + coordinate);
    assert_eq!(encoded[0], u8::from(Tag::Uncompressed));
    let decoded = Point::<C>::decode_uncompressed(&encoded).expect("encoded generator decodes");
    assert_eq!(decoded, Point::generator());
}

fn an_off_curve_encoding_is_rejected<C: PaceCurve>() {
    let mut encoding = generator_encoding::<C>();
    let last = encoding.len() - 1;
    encoding[last] ^= 1;
    assert!(Point::<C>::decode_uncompressed(&encoding).is_none());
}

fn coordinates_above_the_prime_are_rejected<C: PaceCurve>() {
    // Every prime here is below the all-ones value of its width, so
    // an all-ones coordinate is not a canonical field element.
    let mut encoding = vec![u8::MAX; generator_encoding::<C>().len()];
    encoding[0] = u8::from(Tag::Uncompressed);
    assert!(Point::<C>::decode_uncompressed(&encoding).is_none());
}

fn a_wrongly_tagged_or_sized_encoding_is_rejected<C: PaceCurve>() {
    let mut compressed_tag = generator_encoding::<C>();
    compressed_tag[0] = u8::from(Tag::CompressedEvenY);
    assert!(Point::<C>::decode_uncompressed(&compressed_tag).is_none());

    let encoding = generator_encoding::<C>();
    assert!(Point::<C>::decode_uncompressed(&encoding[..encoding.len() - 1]).is_none());
    assert!(Point::<C>::decode_uncompressed(&[u8::from(Tag::Identity)]).is_none());
}

fn order_minus_one_plus_generator_is_the_identity<C: PaceCurve>() {
    // `n` itself is zero in the scalar field, so the subgroup order is
    // pinned through `(n - 1) * G + G`: a finite point that the
    // generator completes to the identity.
    let order_minus_one =
        Point::<C>::generator().scalar_mul(&(Scalar::<C>::ZERO - Scalar::<C>::ONE));
    assert!(order_minus_one.encode_uncompressed().is_some());
    let identity = order_minus_one.add(&Point::generator());
    assert!(identity.encode_uncompressed().is_none());
    assert!(identity.x_coordinate().is_none());
}

fn scalar_multiples_compare_in_constant_time<C: PaceCurve>() {
    let g = Point::<C>::generator();
    let a = Scalar::<C>::from(SCALAR_A);
    let a_g = g.scalar_mul(&a);
    assert!(bool::from(a_g.ct_eq(&g.scalar_mul(&a))));
    assert!(!bool::from(a_g.ct_eq(&g)));
    assert!(bool::from(g.scalar_mul(&a.double()).ct_eq(&a_g.add(&a_g))));
}

fn point_zeroize_leaves_the_identity<C: PaceCurve>() {
    let mut point = Point::<C>::generator();
    point.zeroize();
    assert!(point.encode_uncompressed().is_none());
}

fn every_check<C: PaceCurve>() {
    generator_round_trips_through_sec1::<C>();
    an_off_curve_encoding_is_rejected::<C>();
    coordinates_above_the_prime_are_rejected::<C>();
    a_wrongly_tagged_or_sized_encoding_is_rejected::<C>();
    order_minus_one_plus_generator_is_the_identity::<C>();
    scalar_multiples_compare_in_constant_time::<C>();
    point_zeroize_leaves_the_identity::<C>();
}

#[test]
fn nist_p256_point_surface() {
    every_check::<p256::NistP256>();
}

#[test]
fn nist_p384_point_surface() {
    every_check::<p384::NistP384>();
}

#[test]
fn brainpool_p384_r1_point_surface() {
    every_check::<bp384::BrainpoolP384r1>();
}
