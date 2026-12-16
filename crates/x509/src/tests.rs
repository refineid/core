// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    EcCurve, OID_EC_PUBLIC_KEY, OID_PRIME256V1, OID_RSA_ENCRYPTION, OID_SECP384R1, PublicKey,
    SEC1_UNCOMPRESSED, TAG_BIT_STRING, TAG_INTEGER, TAG_NULL, TAG_OID, TAG_SEQUENCE, TAG_VERSION,
    UnvalidatedCertificate, X509Error,
};
use refineid_ber::tlv;

/// RSA-3072 modulus width in bytes.
const RSA_3072_BYTES: usize = 384;
/// Expected RSA-3072 modulus bit length.
const RSA_3072_BITS: usize = 3072;
/// A leading byte with the high bit set, so the modulus magnitude is
/// the full width.
const MODULUS_TOP_BYTE: u8 = 0x80;
/// DER INTEGER positive-sign leading byte.
const SIGN_BYTE: u8 = 0x00;
/// The unused-bits count opening a key BIT STRING: none.
const NO_UNUSED_BITS: u8 = 0x00;
/// Modulus filler byte.
const FILL: u8 = 0xAB;
/// X-coordinate filler byte.
const X_FILL: u8 = 0xC1;
/// Y-coordinate filler byte.
const Y_FILL: u8 = 0xD2;
/// The public exponent 65537, DER INTEGER value.
const EXPONENT_65537: &[u8] = &[0x01, 0x00, 0x01];
/// An even, and so invalid, public exponent value.
const EXPONENT_EVEN: &[u8] = &[0x02];
/// The SEC1 compressed-point form indicator for an even Y (SEC1
/// section 2.3.3), which the key walk must refuse.
const SEC1_COMPRESSED_EVEN: u8 = 0x02;
/// A synthetic serial number, DER INTEGER value.
const SERIAL: &[u8] = &[0x2A];
/// The TBS version value for a v3 certificate.
const VERSION_V3: &[u8] = &[0x02];
/// A byte appended past a well-formed certificate, to exercise the
/// trailing-bytes rejection.
const TRAILING_BYTE: u8 = 0xFF;

fn der(tag: u16, value: &[u8]) -> Vec<u8> {
    tlv(u8::try_from(tag).expect("test tag fits a byte"), value).expect("value fits")
}

fn seq(children: &[&[u8]]) -> Vec<u8> {
    der(TAG_SEQUENCE, &children.concat())
}

fn parse(certificate: Vec<u8>) -> Result<PublicKey, X509Error> {
    PublicKey::from_certificate(UnvalidatedCertificate::new(certificate))
}

fn as_rsa(parsed: PublicKey) -> Option<super::RsaPublicKey> {
    match parsed {
        PublicKey::Rsa(rsa) => Some(rsa),
        PublicKey::Ecdsa(_) => None,
    }
}

fn as_ec(parsed: PublicKey) -> Option<super::EcPublicKey> {
    match parsed {
        PublicKey::Ecdsa(ec) => Some(ec),
        PublicKey::Rsa(_) => None,
    }
}

/// The canonical rsaEncryption AlgorithmIdentifier: OID plus NULL
/// parameters (RFC 3279 section 2.3.1).
fn rsa_algorithm() -> Vec<u8> {
    seq(&[&der(TAG_OID, OID_RSA_ENCRYPTION), &der(TAG_NULL, &[])])
}

/// An RSA-3072 SubjectPublicKeyInfo with `exponent` as the DER INTEGER
/// value of the public exponent.
fn rsa_spki_with_exponent(exponent: &[u8]) -> Vec<u8> {
    let mut modulus = vec![SIGN_BYTE, MODULUS_TOP_BYTE];
    modulus.resize(1 + RSA_3072_BYTES, FILL);
    let rsa_public_key = seq(&[&der(TAG_INTEGER, &modulus), &der(TAG_INTEGER, exponent)]);
    let mut bit_string = vec![NO_UNUSED_BITS];
    bit_string.extend_from_slice(&rsa_public_key);
    seq(&[&rsa_algorithm(), &der(TAG_BIT_STRING, &bit_string)])
}

/// An RSA-3072 SubjectPublicKeyInfo.
fn rsa_spki() -> Vec<u8> {
    rsa_spki_with_exponent(EXPONENT_65537)
}

/// A SEC1 uncompressed point sized to `curve`, with distinct X and Y
/// filler.
fn ec_point(curve: EcCurve) -> Vec<u8> {
    let width = curve.coordinate_bytes();
    let mut point = vec![SEC1_UNCOMPRESSED];
    point.resize(1 + width, X_FILL);
    point.resize(1 + width + width, Y_FILL);
    point
}

/// An EC SubjectPublicKeyInfo over `curve_oid` carrying `point`.
fn ec_spki(curve_oid: &[u8], point: &[u8]) -> Vec<u8> {
    let algorithm = seq(&[&der(TAG_OID, OID_EC_PUBLIC_KEY), &der(TAG_OID, curve_oid)]);
    let mut bit_string = vec![NO_UNUSED_BITS];
    bit_string.extend_from_slice(point);
    seq(&[&algorithm, &der(TAG_BIT_STRING, &bit_string)])
}

/// Wrap a SubjectPublicKeyInfo in a minimal certificate, with or
/// without the explicit version field.
fn certificate(spki: &[u8], with_version: bool) -> Vec<u8> {
    let empty_name = seq(&[]);
    let signature_algorithm = rsa_algorithm();
    let validity = seq(&[]);
    let mut tbs_fields: Vec<Vec<u8>> = Vec::new();
    if with_version {
        tbs_fields.push(der(TAG_VERSION, &der(TAG_INTEGER, VERSION_V3)));
    }
    tbs_fields.push(der(TAG_INTEGER, SERIAL));
    tbs_fields.push(signature_algorithm.clone());
    tbs_fields.push(empty_name.clone());
    tbs_fields.push(validity);
    tbs_fields.push(empty_name);
    tbs_fields.push(spki.to_vec());
    let tbs_refs: Vec<&[u8]> = tbs_fields.iter().map(Vec::as_slice).collect();
    let tbs = seq(&tbs_refs);
    seq(&[
        &tbs,
        &signature_algorithm,
        &der(TAG_BIT_STRING, &[NO_UNUSED_BITS]),
    ])
}

#[test]
fn reconstructs_an_rsa_3072_key() {
    let parsed = parse(certificate(&rsa_spki(), true)).expect("parses");
    let rsa = as_rsa(parsed).expect("an RSA certificate reconstructs an RSA key");
    // The DER modulus is the sign byte, MODULUS_TOP_BYTE, then filler;
    // the magnitude drops the sign byte, keeping the RSA-3072 width and
    // the high-bit-set top byte.
    assert_eq!(rsa.modulus().bit_length(), RSA_3072_BITS);
    assert_eq!(rsa.modulus().as_bytes().len(), RSA_3072_BYTES);
    assert_eq!(rsa.modulus().as_bytes().first(), Some(&MODULUS_TOP_BYTE));
    // The exponent has no sign byte, so it is carried unchanged.
    assert_eq!(rsa.exponent().as_bytes(), EXPONENT_65537);
}

#[test]
fn reconstructs_a_p384_key_with_its_coordinates() {
    let point = ec_point(EcCurve::P384);
    let parsed = parse(certificate(&ec_spki(OID_SECP384R1, &point), true)).expect("parses");
    let ec = as_ec(parsed).expect("an EC certificate reconstructs an EC key");
    let width = EcCurve::P384.coordinate_bytes();
    assert_eq!(ec.curve(), EcCurve::P384);
    assert_eq!(ec.x(), vec![X_FILL; width].as_slice());
    assert_eq!(ec.y(), vec![Y_FILL; width].as_slice());
}

#[test]
fn reconstructs_a_p256_key() {
    let point = ec_point(EcCurve::P256);
    let parsed = parse(certificate(&ec_spki(OID_PRIME256V1, &point), true)).expect("parses");
    let ec = as_ec(parsed).expect("an EC certificate reconstructs an EC key");
    assert_eq!(ec.curve(), EcCurve::P256);
}

#[test]
fn finds_the_key_when_the_version_field_is_absent() {
    let parsed = parse(certificate(&rsa_spki(), false)).expect("parses");
    let rsa = as_rsa(parsed).expect("an RSA certificate reconstructs an RSA key");
    assert_eq!(rsa.modulus().bit_length(), RSA_3072_BITS);
}

#[test]
fn reserializes_the_rsa_spki_from_the_typed_meaning() {
    let spki = rsa_spki();
    let parsed = parse(certificate(&spki, true)).expect("parses");
    // DER is canonical, so the typed meaning re-encodes to the exact
    // SubjectPublicKeyInfo the certificate carried.
    assert_eq!(parsed.to_spki_der().expect("encodes"), spki);
}

#[test]
fn reserializes_the_ec_spki_from_the_typed_meaning() {
    let spki = ec_spki(OID_SECP384R1, &ec_point(EcCurve::P384));
    let parsed = parse(certificate(&spki, true)).expect("parses");
    assert_eq!(parsed.to_spki_der().expect("encodes"), spki);
}

#[test]
fn rejects_truncated_der() {
    // Cut the certificate in half, into the TBS, so the declared
    // length runs past the buffer.
    const HALVED: usize = 2;
    let certificate = certificate(&rsa_spki(), true);
    let truncated = certificate[..certificate.len() / HALVED].to_vec();
    assert!(parse(truncated).is_err());
}

#[test]
fn rejects_an_unknown_curve() {
    // A syntactically valid EC key over an unnamed curve identifier.
    let spki = ec_spki(OID_RSA_ENCRYPTION, &ec_point(EcCurve::P256));
    assert_eq!(
        parse(certificate(&spki, true)),
        Err(X509Error::UnsupportedCurve)
    );
}

#[test]
fn rejects_an_unknown_algorithm() {
    // An algorithm identifier that is neither an RSA nor an EC key OID.
    let algorithm = seq(&[&der(TAG_OID, OID_SECP384R1)]);
    let mut bit_string = vec![NO_UNUSED_BITS];
    bit_string.extend_from_slice(&ec_point(EcCurve::P384));
    let spki = seq(&[&algorithm, &der(TAG_BIT_STRING, &bit_string)]);
    assert_eq!(
        parse(certificate(&spki, true)),
        Err(X509Error::UnsupportedAlgorithm)
    );
}

#[test]
fn rejects_an_even_public_exponent() {
    let spki = rsa_spki_with_exponent(EXPONENT_EVEN);
    assert_eq!(
        parse(certificate(&spki, true)),
        Err(X509Error::InvalidKey("even RSA public exponent"))
    );
}

#[test]
fn rejects_trailing_bytes_after_the_certificate() {
    // A well-formed certificate with one spurious byte appended: the
    // outer SEQUENCE no longer spans the whole input.
    let mut certificate = certificate(&rsa_spki(), true);
    certificate.push(TRAILING_BYTE);
    assert_eq!(
        parse(certificate),
        Err(X509Error::Malformed("trailing bytes after value"))
    );
}

#[test]
fn rejects_extra_integers_in_the_rsa_public_key() {
    // A modulus and exponent followed by a spurious third INTEGER.
    let mut modulus = vec![SIGN_BYTE, MODULUS_TOP_BYTE];
    modulus.resize(1 + RSA_3072_BYTES, FILL);
    let rsa_public_key = seq(&[
        &der(TAG_INTEGER, &modulus),
        &der(TAG_INTEGER, EXPONENT_65537),
        &der(TAG_INTEGER, SERIAL),
    ]);
    let mut bit_string = vec![NO_UNUSED_BITS];
    bit_string.extend_from_slice(&rsa_public_key);
    let spki = seq(&[&rsa_algorithm(), &der(TAG_BIT_STRING, &bit_string)]);
    assert_eq!(
        parse(certificate(&spki, true)),
        Err(X509Error::Malformed("extra children after the structure"))
    );
}

#[test]
fn rejects_a_non_canonical_rsa_modulus() {
    // A modulus whose leading byte has the high bit set but carries no
    // DER sign pad: a negative two's-complement integer, which a lax
    // parser would reinterpret as a positive modulus.
    let mut modulus = vec![MODULUS_TOP_BYTE];
    modulus.resize(RSA_3072_BYTES, FILL);
    let rsa_public_key = seq(&[
        &der(TAG_INTEGER, &modulus),
        &der(TAG_INTEGER, EXPONENT_65537),
    ]);
    let mut bit_string = vec![NO_UNUSED_BITS];
    bit_string.extend_from_slice(&rsa_public_key);
    let spki = seq(&[&rsa_algorithm(), &der(TAG_BIT_STRING, &bit_string)]);
    assert_eq!(
        parse(certificate(&spki, true)),
        Err(X509Error::InvalidKey("negative RSA integer"))
    );
}

#[test]
fn rejects_a_compressed_ec_point() {
    // A compressed form indicator where the uncompressed one belongs.
    let mut point = ec_point(EcCurve::P384);
    point[0] = SEC1_COMPRESSED_EVEN;
    let spki = ec_spki(OID_SECP384R1, &point);
    assert_eq!(
        parse(certificate(&spki, true)),
        Err(X509Error::InvalidKey("EC point is not uncompressed"))
    );
}

#[test]
fn rejects_a_point_off_its_curve_width() {
    // A P-256-sized point under the P-384 curve identifier.
    let spki = ec_spki(OID_SECP384R1, &ec_point(EcCurve::P256));
    assert!(matches!(
        parse(certificate(&spki, true)),
        Err(X509Error::InvalidKey(_))
    ));
}

#[test]
fn rejects_unused_bits_in_the_key_bit_string() {
    // A subjectPublicKey BIT STRING must carry zero unused bits.
    let mut bit_string = vec![1];
    let mut modulus = vec![SIGN_BYTE, MODULUS_TOP_BYTE];
    modulus.resize(1 + RSA_3072_BYTES, FILL);
    bit_string.extend_from_slice(&seq(&[
        &der(TAG_INTEGER, &modulus),
        &der(TAG_INTEGER, EXPONENT_65537),
    ]));
    let spki = seq(&[&rsa_algorithm(), &der(TAG_BIT_STRING, &bit_string)]);
    assert_eq!(
        parse(certificate(&spki, true)),
        Err(X509Error::Malformed("subjectPublicKey with unused bits"))
    );
}

#[test]
fn rsassa_pss_spki_preserves_oid_and_parameters() {
    let mut modulus = vec![SIGN_BYTE, MODULUS_TOP_BYTE];
    modulus.resize(1 + RSA_3072_BYTES, FILL);
    let rsa_public_key = seq(&[
        &der(TAG_INTEGER, &modulus),
        &der(TAG_INTEGER, EXPONENT_65537),
    ]);
    let mut bit_string = vec![NO_UNUSED_BITS];
    bit_string.extend_from_slice(&rsa_public_key);

    // RSASSA-PSS without parameters.
    let pss_no_params_alg = seq(&[&der(TAG_OID, super::OID_RSASSA_PSS)]);
    let pss_no_params_spki = seq(&[&pss_no_params_alg, &der(TAG_BIT_STRING, &bit_string)]);
    let parsed = parse(certificate(&pss_no_params_spki, true)).expect("PSS parses");
    assert_eq!(parsed.to_spki_der().expect("encodes"), pss_no_params_spki);

    // RSASSA-PSS with empty RSASSA-PSS-params SEQUENCE.
    let pss_params = seq(&[]);
    let pss_with_params_alg = seq(&[&der(TAG_OID, super::OID_RSASSA_PSS), &pss_params]);
    let pss_with_params_spki = seq(&[&pss_with_params_alg, &der(TAG_BIT_STRING, &bit_string)]);
    let parsed_params =
        parse(certificate(&pss_with_params_spki, true)).expect("PSS with params parses");
    assert_eq!(
        parsed_params.to_spki_der().expect("encodes"),
        pss_with_params_spki
    );
}
