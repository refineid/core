// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AlgorithmIdentifierDer, CertificateVersion, DerIntegerValue, Sec1Point,
    SubjectPublicKeyInfoDer, build_certificate,
};
use crate::der::{DerElement, UnusedBits};
use crate::key::OID_SECP384R1;
use crate::{EcCurve, OID_RSA_ENCRYPTION, PublicKey, UnvalidatedCertificate, X509Error};

/// A byte appended past a well-formed certificate, to exercise the
/// trailing-bytes rejection.
const TRAILING_BYTE: u8 = 0xFF;
/// Divisor used to slice a certificate in half for truncation testing.
const HALF_DIVISOR: usize = 2;

fn truncate_half(certificate: &UnvalidatedCertificate) -> UnvalidatedCertificate {
    let bytes = certificate.as_bytes();
    UnvalidatedCertificate::new(bytes[..bytes.len() / HALF_DIVISOR].to_vec())
}

fn append_trailing_byte(certificate: &UnvalidatedCertificate) -> UnvalidatedCertificate {
    let mut bytes = certificate.as_bytes().to_vec();
    bytes.push(TRAILING_BYTE);
    UnvalidatedCertificate::new(bytes)
}

#[test]
fn rejects_truncated_der() {
    let cert = build_certificate(
        &SubjectPublicKeyInfoDer::rsa_3072(),
        CertificateVersion::ExplicitV3,
    );
    assert!(PublicKey::from_certificate(truncate_half(&cert)).is_err());
}

#[test]
fn rejects_even_rsa_modulus() {
    let modulus = DerIntegerValue::even_rsa_3072_modulus();
    let exponent = DerIntegerValue::exponent_65537();
    let spki = SubjectPublicKeyInfoDer::rsa_from_integers(
        &AlgorithmIdentifierDer::rsa_encryption(),
        &[&modulus, &exponent],
    );
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert!(matches!(
        PublicKey::from_certificate(cert),
        Err(X509Error::InvalidKey(_))
    ));
}

#[test]
fn rejects_an_unknown_curve() {
    let spki =
        SubjectPublicKeyInfoDer::ec(&OID_RSA_ENCRYPTION, &Sec1Point::uncompressed(EcCurve::P256));
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert_eq!(
        PublicKey::from_certificate(cert),
        Err(X509Error::UnsupportedCurve)
    );
}

#[test]
fn rejects_an_unknown_algorithm() {
    let point = Sec1Point::uncompressed(EcCurve::P384);
    let spki = SubjectPublicKeyInfoDer::from_parts(
        &AlgorithmIdentifierDer::unknown(&OID_SECP384R1),
        UnusedBits::ZERO,
        point.as_bytes(),
    );
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert_eq!(
        PublicKey::from_certificate(cert),
        Err(X509Error::UnsupportedAlgorithm)
    );
}

#[test]
fn rejects_an_even_public_exponent() {
    let spki = SubjectPublicKeyInfoDer::rsa_3072_with_exponent(&DerIntegerValue::exponent_even());
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert_eq!(
        PublicKey::from_certificate(cert),
        Err(X509Error::InvalidKey("even RSA public exponent"))
    );
}

#[test]
fn rejects_trailing_bytes_after_the_certificate() {
    let cert = build_certificate(
        &SubjectPublicKeyInfoDer::rsa_3072(),
        CertificateVersion::ExplicitV3,
    );
    assert_eq!(
        PublicKey::from_certificate(append_trailing_byte(&cert)),
        Err(X509Error::Malformed("trailing bytes after value"))
    );
}

#[test]
fn rejects_extra_integers_in_the_rsa_public_key() {
    let modulus = DerIntegerValue::canonical_rsa_3072_modulus();
    let exponent = DerIntegerValue::exponent_65537();
    let extra = DerIntegerValue::serial();
    let spki = SubjectPublicKeyInfoDer::rsa_from_integers(
        &AlgorithmIdentifierDer::rsa_encryption(),
        &[&modulus, &exponent, &extra],
    );
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert_eq!(
        PublicKey::from_certificate(cert),
        Err(X509Error::Malformed("extra children after the structure"))
    );
}

#[test]
fn rejects_a_non_canonical_rsa_modulus() {
    let negative_modulus = DerIntegerValue::unpadded_negative_rsa_modulus();
    let exponent = DerIntegerValue::exponent_65537();
    let spki = SubjectPublicKeyInfoDer::rsa_from_integers(
        &AlgorithmIdentifierDer::rsa_encryption(),
        &[&negative_modulus, &exponent],
    );
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert_eq!(
        PublicKey::from_certificate(cert),
        Err(X509Error::InvalidKey("negative RSA integer"))
    );
}

#[test]
fn rejects_a_compressed_ec_point() {
    let spki =
        SubjectPublicKeyInfoDer::ec(&OID_SECP384R1, &Sec1Point::compressed_even(EcCurve::P384));
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert_eq!(
        PublicKey::from_certificate(cert),
        Err(X509Error::InvalidKey("EC point is not uncompressed"))
    );
}

#[test]
fn rejects_a_point_off_its_curve_width() {
    let spki = SubjectPublicKeyInfoDer::ec(&OID_SECP384R1, &Sec1Point::uncompressed(EcCurve::P256));
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert!(matches!(
        PublicKey::from_certificate(cert),
        Err(X509Error::InvalidKey(_))
    ));
}

#[test]
fn rejects_unused_bits_in_the_key_bit_string() {
    let modulus = DerIntegerValue::canonical_rsa_3072_modulus().encode();
    let exponent = DerIntegerValue::exponent_65537().encode();
    let rsa_public_key = DerElement::sequence(&[&modulus, &exponent]).expect("RSAPublicKey");
    let spki = SubjectPublicKeyInfoDer::from_parts(
        &AlgorithmIdentifierDer::rsa_encryption(),
        UnusedBits::new(1),
        rsa_public_key.as_bytes(),
    );
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    assert_eq!(
        PublicKey::from_certificate(cert),
        Err(X509Error::Malformed("subjectPublicKey with unused bits"))
    );
}

#[test]
fn rejects_certificate_missing_signature_fields() {
    let spki = SubjectPublicKeyInfoDer::rsa_3072();
    let empty = DerElement::sequence(&[]).expect("empty SEQUENCE encodes");
    let serial = DerIntegerValue::serial().encode();
    let tbs = DerElement::sequence(&[&serial, &empty, &empty, &empty, &empty, spki.as_element()])
        .expect("TBSCertificate encodes");
    let one_child_cert = DerElement::sequence(&[&tbs]).expect("one-child cert encodes");
    assert!(
        PublicKey::from_certificate(UnvalidatedCertificate::new(one_child_cert.into_bytes()))
            .is_err()
    );
}

#[test]
fn rejects_trivial_rsa_modulus_and_exponent_and_exponent_not_less_than_modulus() {
    const ZERO_INT: &[u8] = &[0x00];
    const ONE_INT: &[u8] = &[0x01];
    const SMALL_MODULUS: &[u8] = &[0x05];
    const THREE_EXPONENT: &[u8] = &[0x03];
    const SEVEN_EXPONENT: &[u8] = &[0x07];

    let zero_mod = DerIntegerValue(ZERO_INT.to_vec());
    let one_mod = DerIntegerValue(ONE_INT.to_vec());
    let small_mod = DerIntegerValue(SMALL_MODULUS.to_vec());
    let exp_one = DerIntegerValue(ONE_INT.to_vec());
    let exp_three = DerIntegerValue(THREE_EXPONENT.to_vec());
    let exp_seven = DerIntegerValue(SEVEN_EXPONENT.to_vec());
    let alg = AlgorithmIdentifierDer::rsa_encryption();

    for (n, e) in [
        (&zero_mod, &exp_three),
        (&one_mod, &exp_three),
        (&small_mod, &exp_one),
        (&small_mod, &exp_seven),
        (&small_mod, &small_mod),
    ] {
        let spki = SubjectPublicKeyInfoDer::rsa_from_integers(&alg, &[n, e]);
        let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
        assert!(matches!(
            PublicKey::from_certificate(cert),
            Err(X509Error::InvalidKey(_))
        ));
    }
}
