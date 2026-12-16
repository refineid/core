// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use const_oid::ObjectIdentifier;
use refineid_ber::Integer;

use super::der::{DerElement, ExplicitVersionTag, UnusedBits};
use super::{
    EcCurve, EcPublicKey, OID_EC_PUBLIC_KEY, OID_PRIME256V1, OID_RSA_ENCRYPTION, OID_RSASSA_PSS,
    OID_SECP384R1, PublicKey, RsaPublicKey, SEC1_UNCOMPRESSED, UnvalidatedCertificate, X509Error,
};

/// RSA-3072 modulus width in bytes.
const RSA_3072_BYTES: usize = 384;
/// Expected RSA-3072 modulus bit length.
const RSA_3072_BITS: usize = 3072;
/// A leading byte with the high bit set, so the modulus magnitude is
/// the full width.
const MODULUS_TOP_BYTE: u8 = 0x80;
/// DER INTEGER positive-sign leading byte.
const SIGN_BYTE: u8 = 0x00;
/// Modulus filler byte.
const FILL: u8 = 0xAB;
/// X-coordinate filler byte.
const X_FILL: u8 = 0xC1;
/// Y-coordinate filler byte.
const Y_FILL: u8 = 0xD2;
/// The public exponent 65537, DER INTEGER value.
const EXPONENT_65537_BYTES: &[u8] = &[0x01, 0x00, 0x01];
/// An even, and so invalid, public exponent value.
const EXPONENT_EVEN_BYTES: &[u8] = &[0x02];
/// The SEC1 compressed-point form indicator for an even Y (SEC1
/// section 2.3.3), which the key walk must refuse.
const SEC1_COMPRESSED_EVEN: u8 = 0x02;
/// A synthetic serial number, DER INTEGER value.
const SERIAL_BYTES: &[u8] = &[0x2A];
/// The TBS version value for a v3 certificate.
const VERSION_V3_BYTES: &[u8] = &[0x02];
/// A byte appended past a well-formed certificate, to exercise the
/// trailing-bytes rejection.
const TRAILING_BYTE: u8 = 0xFF;
/// Divisor used to slice a certificate in half for truncation testing.
const HALF_DIVISOR: usize = 2;

/// Typed DER `INTEGER` content octets for fixture construction, allowing
/// both canonical positive values and deliberate malformed encodings
/// (even exponent, unpadded negative modulus).
struct DerIntegerValue(Vec<u8>);

impl DerIntegerValue {
    fn canonical_rsa_3072_modulus() -> Self {
        let mut bytes = vec![SIGN_BYTE, MODULUS_TOP_BYTE];
        bytes.resize(1 + RSA_3072_BYTES, FILL);
        Self(bytes)
    }

    fn unpadded_negative_rsa_modulus() -> Self {
        let mut bytes = vec![MODULUS_TOP_BYTE];
        bytes.resize(RSA_3072_BYTES, FILL);
        Self(bytes)
    }

    fn exponent_65537() -> Self {
        Self(EXPONENT_65537_BYTES.to_vec())
    }

    fn exponent_even() -> Self {
        Self(EXPONENT_EVEN_BYTES.to_vec())
    }

    fn serial() -> Self {
        Self(SERIAL_BYTES.to_vec())
    }

    fn version_v3() -> Self {
        Self(VERSION_V3_BYTES.to_vec())
    }

    fn encode(&self) -> DerElement {
        DerElement::encode::<Integer>(&self.0).expect("integer encodes")
    }
}

/// A DER-encoded `AlgorithmIdentifier` SEQUENCE.
struct AlgorithmIdentifierDer(DerElement);

impl AlgorithmIdentifierDer {
    /// Canonical `rsaEncryption` AlgorithmIdentifier (OID + NULL, RFC 3279 s2.3.1).
    fn rsa_encryption() -> Self {
        let oid = DerElement::oid(&OID_RSA_ENCRYPTION).expect("OID encodes");
        let null = DerElement::null().expect("NULL encodes");
        Self(DerElement::sequence(&[&oid, &null]).expect("AlgorithmIdentifier encodes"))
    }

    /// `id-RSASSA-PSS` AlgorithmIdentifier with optional DER parameters SEQUENCE.
    fn rsassa_pss(params: Option<&DerElement>) -> Self {
        let oid = DerElement::oid(&OID_RSASSA_PSS).expect("OID encodes");
        let element = match params {
            Some(p) => DerElement::sequence(&[&oid, p]),
            None => DerElement::sequence(&[&oid]),
        }
        .expect("RSASSA-PSS AlgorithmIdentifier encodes");
        Self(element)
    }

    /// `id-ecPublicKey` AlgorithmIdentifier naming `curve_oid`.
    fn ec_public_key(curve_oid: &ObjectIdentifier) -> Self {
        let alg = DerElement::oid(&OID_EC_PUBLIC_KEY).expect("OID encodes");
        let curve = DerElement::oid(curve_oid).expect("curve OID encodes");
        Self(DerElement::sequence(&[&alg, &curve]).expect("EC AlgorithmIdentifier encodes"))
    }

    /// An unrecognized AlgorithmIdentifier carrying only `oid`.
    fn unknown(oid: &ObjectIdentifier) -> Self {
        let encoded = DerElement::oid(oid).expect("OID encodes");
        Self(DerElement::sequence(&[&encoded]).expect("AlgorithmIdentifier encodes"))
    }

    const fn as_element(&self) -> &DerElement {
        &self.0
    }
}

/// Typed SEC1 elliptic-curve point encoding.
struct Sec1Point(Vec<u8>);

impl Sec1Point {
    /// Uncompressed SEC1 point sized to `curve`, with distinct X and Y filler.
    fn uncompressed(curve: EcCurve) -> Self {
        let width = curve.coordinate_bytes();
        let mut point = vec![SEC1_UNCOMPRESSED];
        point.resize(1 + width, X_FILL);
        point.resize(1 + width + width, Y_FILL);
        Self(point)
    }

    /// Compressed SEC1 point indicator where uncompressed is required.
    fn compressed_even(curve: EcCurve) -> Self {
        let mut point = Self::uncompressed(curve);
        point.0[0] = SEC1_COMPRESSED_EVEN;
        point
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A DER-encoded `SubjectPublicKeyInfo` SEQUENCE.
struct SubjectPublicKeyInfoDer(DerElement);

impl SubjectPublicKeyInfoDer {
    fn from_parts(
        algorithm: &AlgorithmIdentifierDer,
        unused_bits: UnusedBits,
        subject_public_key: &[u8],
    ) -> Self {
        let bits =
            DerElement::bit_string(unused_bits, subject_public_key).expect("BIT STRING encodes");
        Self(DerElement::sequence(&[algorithm.as_element(), &bits]).expect("SPKI encodes"))
    }

    fn rsa_from_integers(algorithm: &AlgorithmIdentifierDer, fields: &[&DerIntegerValue]) -> Self {
        let encoded: Vec<DerElement> = fields.iter().map(|field| field.encode()).collect();
        let refs: Vec<&DerElement> = encoded.iter().collect();
        let rsa_public_key = DerElement::sequence(&refs).expect("RSAPublicKey encodes");
        Self::from_parts(algorithm, UnusedBits::ZERO, rsa_public_key.as_bytes())
    }

    fn rsa_3072_with_exponent(exponent: &DerIntegerValue) -> Self {
        let modulus = DerIntegerValue::canonical_rsa_3072_modulus();
        Self::rsa_from_integers(
            &AlgorithmIdentifierDer::rsa_encryption(),
            &[&modulus, exponent],
        )
    }

    fn rsa_3072() -> Self {
        Self::rsa_3072_with_exponent(&DerIntegerValue::exponent_65537())
    }

    fn ec(curve_oid: &ObjectIdentifier, point: &Sec1Point) -> Self {
        let algorithm = AlgorithmIdentifierDer::ec_public_key(curve_oid);
        Self::from_parts(&algorithm, UnusedBits::ZERO, point.as_bytes())
    }

    const fn as_element(&self) -> &DerElement {
        &self.0
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Whether a synthetic `TBSCertificate` includes the explicit `[0]` v3 version.
#[derive(Clone, Copy)]
enum CertificateVersion {
    ExplicitV3,
    Omitted,
}

/// Wrap a typed [`SubjectPublicKeyInfoDer`] into a minimal [`UnvalidatedCertificate`].
fn build_certificate(
    spki: &SubjectPublicKeyInfoDer,
    version: CertificateVersion,
) -> UnvalidatedCertificate {
    let empty_name = DerElement::sequence(&[]).expect("empty Name encodes");
    let signature_algorithm = AlgorithmIdentifierDer::rsa_encryption();
    let validity = DerElement::sequence(&[]).expect("empty Validity encodes");
    let serial = DerIntegerValue::serial().encode();

    let version_field = match version {
        CertificateVersion::ExplicitV3 => {
            let v3 = DerIntegerValue::version_v3().encode();
            Some(DerElement::encode::<ExplicitVersionTag>(v3.as_bytes()).expect("version encodes"))
        }
        CertificateVersion::Omitted => None,
    };

    let mut tbs_children: Vec<&DerElement> = Vec::new();
    if let Some(ref field) = version_field {
        tbs_children.push(field);
    }
    tbs_children.push(&serial);
    tbs_children.push(signature_algorithm.as_element());
    tbs_children.push(&empty_name);
    tbs_children.push(&validity);
    tbs_children.push(&empty_name);
    tbs_children.push(spki.as_element());

    let tbs = DerElement::sequence(&tbs_children).expect("TBSCertificate encodes");
    let signature = DerElement::bit_string(UnusedBits::ZERO, &[]).expect("signature encodes");
    let cert = DerElement::sequence(&[&tbs, signature_algorithm.as_element(), &signature])
        .expect("Certificate encodes");
    UnvalidatedCertificate::new(cert.into_bytes())
}

fn truncate_half(certificate: &UnvalidatedCertificate) -> UnvalidatedCertificate {
    let bytes = certificate.as_bytes();
    UnvalidatedCertificate::new(bytes[..bytes.len() / HALF_DIVISOR].to_vec())
}

fn append_trailing_byte(certificate: &UnvalidatedCertificate) -> UnvalidatedCertificate {
    let mut bytes = certificate.as_bytes().to_vec();
    bytes.push(TRAILING_BYTE);
    UnvalidatedCertificate::new(bytes)
}

fn expect_rsa(parsed: PublicKey) -> RsaPublicKey {
    match parsed {
        PublicKey::Rsa(rsa) => Some(rsa),
        PublicKey::Ecdsa(_) => None,
    }
    .expect("expected an RSA public key")
}

fn expect_ec(parsed: PublicKey) -> EcPublicKey {
    match parsed {
        PublicKey::Ecdsa(ec) => Some(ec),
        PublicKey::Rsa(_) => None,
    }
    .expect("expected an EC public key")
}

#[test]
fn reconstructs_an_rsa_3072_key() {
    let cert = build_certificate(
        &SubjectPublicKeyInfoDer::rsa_3072(),
        CertificateVersion::ExplicitV3,
    );
    let rsa = expect_rsa(PublicKey::from_certificate(cert).expect("parses"));
    assert_eq!(rsa.modulus().bit_length(), RSA_3072_BITS);
    assert_eq!(rsa.modulus().as_bytes().len(), RSA_3072_BYTES);
    assert_eq!(rsa.modulus().as_bytes().first(), Some(&MODULUS_TOP_BYTE));
    assert_eq!(rsa.exponent().as_bytes(), EXPONENT_65537_BYTES);
}

#[test]
fn reconstructs_a_p384_key_with_its_coordinates() {
    let spki = SubjectPublicKeyInfoDer::ec(&OID_SECP384R1, &Sec1Point::uncompressed(EcCurve::P384));
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    let ec = expect_ec(PublicKey::from_certificate(cert).expect("parses"));
    let width = EcCurve::P384.coordinate_bytes();
    assert_eq!(ec.curve(), EcCurve::P384);
    assert_eq!(ec.x(), vec![X_FILL; width].as_slice());
    assert_eq!(ec.y(), vec![Y_FILL; width].as_slice());
}

#[test]
fn reconstructs_a_p256_key() {
    let spki =
        SubjectPublicKeyInfoDer::ec(&OID_PRIME256V1, &Sec1Point::uncompressed(EcCurve::P256));
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    let ec = expect_ec(PublicKey::from_certificate(cert).expect("parses"));
    assert_eq!(ec.curve(), EcCurve::P256);
}

#[test]
fn finds_the_key_when_the_version_field_is_absent() {
    let cert = build_certificate(
        &SubjectPublicKeyInfoDer::rsa_3072(),
        CertificateVersion::Omitted,
    );
    let rsa = expect_rsa(PublicKey::from_certificate(cert).expect("parses"));
    assert_eq!(rsa.modulus().bit_length(), RSA_3072_BITS);
}

#[test]
fn reserializes_the_rsa_spki_from_the_typed_meaning() {
    let spki = SubjectPublicKeyInfoDer::rsa_3072();
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    let parsed = PublicKey::from_certificate(cert).expect("parses");
    assert_eq!(parsed.to_spki_der().expect("encodes"), spki.as_bytes());
}

#[test]
fn reserializes_the_ec_spki_from_the_typed_meaning() {
    let spki = SubjectPublicKeyInfoDer::ec(&OID_SECP384R1, &Sec1Point::uncompressed(EcCurve::P384));
    let cert = build_certificate(&spki, CertificateVersion::ExplicitV3);
    let parsed = PublicKey::from_certificate(cert).expect("parses");
    assert_eq!(parsed.to_spki_der().expect("encodes"), spki.as_bytes());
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
fn rsassa_pss_spki_preserves_oid_and_parameters() {
    let modulus = DerIntegerValue::canonical_rsa_3072_modulus();
    let exponent = DerIntegerValue::exponent_65537();

    let pss_no_params = SubjectPublicKeyInfoDer::rsa_from_integers(
        &AlgorithmIdentifierDer::rsassa_pss(None),
        &[&modulus, &exponent],
    );
    let parsed = PublicKey::from_certificate(build_certificate(
        &pss_no_params,
        CertificateVersion::ExplicitV3,
    ))
    .expect("PSS parses");
    assert_eq!(
        parsed.to_spki_der().expect("encodes"),
        pss_no_params.as_bytes()
    );

    let pss_params = DerElement::sequence(&[]).expect("empty RSASSA-PSS-params");
    let pss_with_params = SubjectPublicKeyInfoDer::rsa_from_integers(
        &AlgorithmIdentifierDer::rsassa_pss(Some(&pss_params)),
        &[&modulus, &exponent],
    );
    let parsed_params = PublicKey::from_certificate(build_certificate(
        &pss_with_params,
        CertificateVersion::ExplicitV3,
    ))
    .expect("PSS with params parses");
    assert_eq!(
        parsed_params.to_spki_der().expect("encodes"),
        pss_with_params.as_bytes()
    );
}
