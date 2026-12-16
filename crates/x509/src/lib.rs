// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The public key of an X.509 certificate, reconstructed from unvalidated
//! boundary bytes into deconstructed, owned key types.
//!
//! A certificate the read path returns is boundary data: raw DER from
//! outside the trust domain. It enters as an [`UnvalidatedCertificate`],
//! whose only purpose is to be consumed by
//! [`PublicKey::from_certificate`]. That constructor deconstructs the DER,
//! checks every structural invariant once, and reconstructs the key as
//! typed values with private fields -- an RSA key as its
//! [`RsaModulus`] and [`RsaPublicExponent`] magnitudes, an elliptic-curve
//! key as its named curve and validated point coordinates. No raw
//! certificate or SubjectPublicKeyInfo buffer survives the reconstruction;
//! a host verifier that needs SPKI bytes re-serializes them from the typed
//! meaning with [`PublicKey::to_spki_der`], which DER's canonical encoding
//! makes exact.
//!
//! The walk parses only enough of the certificate to reach and
//! deconstruct the SubjectPublicKeyInfo. Full X.509 -- validity windows,
//! extensions, chain building, name constraints, key usage, and
//! revocation -- stays out of the core, and the DER walk is built on
//! [`refineid_ber`] rather than a general X.509 parser, so no dependency
//! is added.

use refineid_ber::{BerError, BerTlvAny};

/// ASN.1 universal tag for SEQUENCE (constructed).
const TAG_SEQUENCE: u16 = 0x30;
/// ASN.1 universal tag for INTEGER.
const TAG_INTEGER: u16 = 0x02;
/// ASN.1 universal tag for BIT STRING.
const TAG_BIT_STRING: u16 = 0x03;
/// ASN.1 universal tag for OBJECT IDENTIFIER.
const TAG_OID: u16 = 0x06;
/// ASN.1 universal tag for NULL: the rsaEncryption parameters.
const TAG_NULL: u16 = 0x05;
/// ASN.1 context-specific `[0]` constructed tag: the explicit TBS version.
const TAG_VERSION: u16 = 0xA0;

/// Object identifier `rsaEncryption` (1.2.840.113549.1.1.1), DER value.
const OID_RSA_ENCRYPTION_ID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSA_ENCRYPTION: &[u8] = OID_RSA_ENCRYPTION_ID.as_bytes();
/// Object identifier `id-RSASSA-PSS` (1.2.840.113549.1.1.10), DER value.
const OID_RSASSA_PSS_ID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_RSASSA_PSS: &[u8] = OID_RSASSA_PSS_ID.as_bytes();
/// Object identifier `id-ecPublicKey` (1.2.840.10045.2.1), DER value.
const OID_EC_PUBLIC_KEY_ID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_EC_PUBLIC_KEY: &[u8] = OID_EC_PUBLIC_KEY_ID.as_bytes();
/// Object identifier `secp384r1` (1.3.132.0.34), DER value.
const OID_SECP384R1_ID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP384R1: &[u8] = OID_SECP384R1_ID.as_bytes();
/// Object identifier `prime256v1` / `secp256r1` (1.2.840.10045.3.1.7),
/// DER value.
const OID_PRIME256V1_ID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_PRIME256V1: &[u8] = OID_PRIME256V1_ID.as_bytes();

/// SubjectPublicKeyInfo index among the TBSCertificate fields when the
/// explicit version is present: version, serial, signature, issuer,
/// validity, subject, then the key.
const SPKI_INDEX_WITH_VERSION: usize = 6;
/// The same index when the optional version field is absent.
const SPKI_INDEX_NO_VERSION: usize = 5;

/// A SubjectPublicKeyInfo is exactly two fields (RFC 5280): the algorithm
/// identifier and the subjectPublicKey bit string.
const SPKI_FIELDS: usize = 2;
/// A PKCS#1 RSAPublicKey is exactly two INTEGERs: modulus and exponent.
const RSA_PUBLIC_KEY_FIELDS: usize = 2;

/// The high bit of a DER INTEGER's leading byte: set, it would read as a
/// sign, so the canonical encoding pads a positive integer with one zero
/// byte (X.690 section 8.3).
const INTEGER_HIGH_BIT: u8 = 0x80;
/// The SEC1 uncompressed-point form indicator opening an EC subjectPublicKey
/// (SEC1 section 2.3.3; RFC 5480 section 2.2).
const SEC1_UNCOMPRESSED: u8 = 0x04;
/// P-256 field-element width in bytes (RFC 5480 section 2.1.1.1).
const P256_COORDINATE_BYTES: usize = 32;
/// P-384 field-element width in bytes (RFC 5480 section 2.1.1.1).
const P384_COORDINATE_BYTES: usize = 48;

/// A NIST elliptic curve a FINEID key may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
}

impl EcCurve {
    /// The width of one affine coordinate on this curve, in bytes.
    #[must_use]
    pub const fn coordinate_bytes(self) -> usize {
        match self {
            Self::P256 => P256_COORDINATE_BYTES,
            Self::P384 => P384_COORDINATE_BYTES,
        }
    }

    /// The named-curve object identifier, DER value.
    const fn oid(self) -> &'static [u8] {
        match self {
            Self::P256 => OID_PRIME256V1,
            Self::P384 => OID_SECP384R1,
        }
    }
}

/// A certificate as raw, unvalidated DER from outside the trust domain.
///
/// This is the boundary type. Validation is [`PublicKey::from_certificate`],
/// which deconstructs it and reconstructs typed key values; the raw bytes
/// do not survive that reconstruction. The bytes may also be borrowed via
/// [`as_bytes`](Self::as_bytes) while still unvalidated -- a certificate is
/// public data, and a caller may forward the DER to a display or an
/// independent parser -- but nothing here treats those bytes as trusted.
#[derive(Debug, Clone)]
pub struct UnvalidatedCertificate(Vec<u8>);

impl UnvalidatedCertificate {
    /// Wrap raw certificate DER as an unvalidated boundary value.
    #[must_use]
    pub const fn new(der: Vec<u8>) -> Self {
        Self(der)
    }

    /// Borrow the raw, still-unvalidated DER bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// An RSA modulus as its validated big-endian magnitude.
///
/// Reconstructed only by the certificate walk: the DER INTEGER sign byte
/// is removed, and the magnitude is checked non-empty and minimal (no
/// leading zero byte), so a zero or non-canonical modulus never becomes a
/// value of this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaModulus(Vec<u8>);

impl RsaModulus {
    /// The magnitude, big-endian and minimal.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The modulus bit length: 3072 for an RSA-3072 key.
    #[must_use]
    pub fn bit_length(&self) -> usize {
        match self.0.first() {
            None => 0,
            Some(&top) => {
                let full = self.0.len().saturating_mul(u8::BITS as usize);
                full - top.leading_zeros() as usize
            }
        }
    }

    fn reconstruct(integer_value: &[u8]) -> Result<Self, X509Error> {
        Ok(Self(positive_integer_magnitude(integer_value)?.to_vec()))
    }
}

/// An RSA public exponent as its validated big-endian magnitude.
///
/// Checked non-empty, minimal, and odd -- an RSA public exponent is
/// coprime to the even totient, so an even value is never a valid key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicExponent(Vec<u8>);

impl RsaPublicExponent {
    /// The magnitude, big-endian and minimal.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn reconstruct(integer_value: &[u8]) -> Result<Self, X509Error> {
        let magnitude = positive_integer_magnitude(integer_value)?;
        if magnitude.last().is_some_and(|&last| last & 1 == 0) {
            return Err(X509Error::InvalidKey("even RSA public exponent"));
        }
        Ok(Self(magnitude.to_vec()))
    }
}

/// Algorithm identifier carried by an RSA `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RsaKeyAlgorithm {
    /// Standard `rsaEncryption` (RFC 3279 section 2.3.1).
    RsaEncryption,
    /// `id-RSASSA-PSS` (RFC 4055 section 3.1), retaining any DER-encoded
    /// `RSASSA-PSS-params` SEQUENCE verbatim so PSS restrictions are never
    /// downgraded to `rsaEncryption` on re-serialization.
    RsassaPss { parameters_der: Option<Vec<u8>> },
}

/// A validated RSA public key: its modulus, public exponent, and SPKI
/// algorithm declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    modulus: RsaModulus,
    exponent: RsaPublicExponent,
    algorithm: RsaKeyAlgorithm,
}

impl RsaPublicKey {
    /// The modulus.
    #[must_use]
    pub const fn modulus(&self) -> &RsaModulus {
        &self.modulus
    }

    /// The public exponent.
    #[must_use]
    pub const fn exponent(&self) -> &RsaPublicExponent {
        &self.exponent
    }

    /// Deconstruct the PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER,
    /// publicExponent INTEGER }` a subjectPublicKey BIT STRING carries.
    fn reconstruct(
        rsa_public_key_der: &[u8],
        algorithm: RsaKeyAlgorithm,
    ) -> Result<Self, X509Error> {
        let rsa_public_key = sequence(rsa_public_key_der)?;
        expect_children(rsa_public_key.value(), RSA_PUBLIC_KEY_FIELDS)?;
        let modulus = child(rsa_public_key.value(), 0)?;
        expect_tag(modulus, TAG_INTEGER)?;
        let exponent = child(rsa_public_key.value(), 1)?;
        expect_tag(exponent, TAG_INTEGER)?;
        Ok(Self {
            modulus: RsaModulus::reconstruct(modulus.value())?,
            exponent: RsaPublicExponent::reconstruct(exponent.value())?,
            algorithm,
        })
    }
}

/// A validated elliptic-curve public key: the named curve and the affine
/// coordinates of its point.
///
/// The SEC1 encoding is deconstructed on reconstruction: only the
/// uncompressed form is accepted, and each coordinate is checked to the
/// curve's exact field width.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcPublicKey {
    curve: EcCurve,
    x: Vec<u8>,
    y: Vec<u8>,
}

impl EcPublicKey {
    /// The named curve.
    #[must_use]
    pub const fn curve(&self) -> EcCurve {
        self.curve
    }

    /// The affine X coordinate, big-endian, exactly
    /// [`EcCurve::coordinate_bytes`] wide.
    #[must_use]
    pub fn x(&self) -> &[u8] {
        &self.x
    }

    /// The affine Y coordinate, big-endian, exactly
    /// [`EcCurve::coordinate_bytes`] wide.
    #[must_use]
    pub fn y(&self) -> &[u8] {
        &self.y
    }

    /// Deconstruct a SEC1 point for `curve` into its validated coordinates.
    fn reconstruct(curve: EcCurve, point: &[u8]) -> Result<Self, X509Error> {
        let (&form, coordinates) = point
            .split_first()
            .ok_or(X509Error::InvalidKey("empty EC point"))?;
        if form != SEC1_UNCOMPRESSED {
            return Err(X509Error::InvalidKey("EC point is not uncompressed"));
        }
        let width = curve.coordinate_bytes();
        let (x, y) = coordinates
            .split_at_checked(width)
            .ok_or(X509Error::InvalidKey("EC point shorter than its curve"))?;
        if y.len() != width {
            return Err(X509Error::InvalidKey("EC point width off its curve"));
        }
        Ok(Self {
            curve,
            x: x.to_vec(),
            y: y.to_vec(),
        })
    }
}

/// The deconstructed, validated public key of a certificate.
///
/// Reconstructed once from an [`UnvalidatedCertificate`]; every field of
/// every variant is a typed, owned value with its invariants checked, and
/// no raw certificate or SubjectPublicKeyInfo buffer is retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// An RSA key (rsaEncryption or RSASSA-PSS).
    Rsa(RsaPublicKey),
    /// An elliptic-curve key.
    Ecdsa(EcPublicKey),
}

impl PublicKey {
    /// Reconstruct the public key from an unvalidated certificate.
    ///
    /// The boundary bytes are deconstructed down to the
    /// SubjectPublicKeyInfo, every structural invariant is checked once,
    /// and the typed key is reconstructed; the raw certificate is consumed
    /// and dropped.
    ///
    /// # Errors
    ///
    /// [`X509Error`] when the DER is malformed, the structure is not a
    /// certificate reaching a SubjectPublicKeyInfo, the algorithm or curve
    /// is not one this crate recognizes, or a key value fails its
    /// invariants.
    pub fn from_certificate(certificate: UnvalidatedCertificate) -> Result<Self, X509Error> {
        Self::reconstruct(&certificate.0)
    }

    /// Serialize this key as a SubjectPublicKeyInfo, for a host verifier
    /// that consumes SPKI DER.
    ///
    /// The bytes are produced from the typed meaning, preserving each key's
    /// declared algorithm: an `rsaEncryption` key is emitted under
    /// `rsaEncryption` with NULL parameters, an `id-RSASSA-PSS` key under
    /// `id-RSASSA-PSS` with its declared parameters intact, and an
    /// elliptic-curve key under `id-ecPublicKey` with its named curve.
    ///
    /// # Errors
    ///
    /// [`X509Error::Ber`] when a length exceeds the encoder's range.
    pub fn to_spki_der(&self) -> Result<Vec<u8>, X509Error> {
        match self {
            Self::Rsa(rsa) => {
                let modulus = der_integer(rsa.modulus().as_bytes())?;
                let exponent = der_integer(rsa.exponent().as_bytes())?;
                let mut rsa_public_key_value = modulus;
                rsa_public_key_value.extend_from_slice(&exponent);
                let rsa_public_key = encode(TAG_SEQUENCE, &rsa_public_key_value)?;

                let mut bit_string = vec![0];
                bit_string.extend_from_slice(&rsa_public_key);

                let algorithm_value = match &rsa.algorithm {
                    RsaKeyAlgorithm::RsaEncryption => {
                        let mut value = encode(TAG_OID, OID_RSA_ENCRYPTION)?;
                        value.extend_from_slice(&encode(TAG_NULL, &[])?);
                        value
                    }
                    RsaKeyAlgorithm::RsassaPss { parameters_der } => {
                        let mut value = encode(TAG_OID, OID_RSASSA_PSS)?;
                        if let Some(params) = parameters_der {
                            value.extend_from_slice(params);
                        }
                        value
                    }
                };
                let algorithm = encode(TAG_SEQUENCE, &algorithm_value)?;

                let mut spki_value = algorithm;
                spki_value.extend_from_slice(&encode(TAG_BIT_STRING, &bit_string)?);
                encode(TAG_SEQUENCE, &spki_value)
            }
            Self::Ecdsa(ec) => {
                let mut algorithm_value = encode(TAG_OID, OID_EC_PUBLIC_KEY)?;
                algorithm_value.extend_from_slice(&encode(TAG_OID, ec.curve().oid())?);
                let algorithm = encode(TAG_SEQUENCE, &algorithm_value)?;

                let mut bit_string = vec![0, SEC1_UNCOMPRESSED];
                bit_string.extend_from_slice(ec.x());
                bit_string.extend_from_slice(ec.y());

                let mut spki_value = algorithm;
                spki_value.extend_from_slice(&encode(TAG_BIT_STRING, &bit_string)?);
                encode(TAG_SEQUENCE, &spki_value)
            }
        }
    }

    /// Deconstruct one certificate DER to its SubjectPublicKeyInfo and
    /// reconstruct the typed key.
    fn reconstruct(certificate_der: &[u8]) -> Result<Self, X509Error> {
        let certificate = sequence(certificate_der)?;
        let tbs = sequence(first_child_bytes(certificate.value())?)?;

        let (first, _) = child_with_bytes(tbs.value(), 0)?;
        let spki_index = if first.tag() == TAG_VERSION {
            SPKI_INDEX_WITH_VERSION
        } else {
            SPKI_INDEX_NO_VERSION
        };
        let spki = child(tbs.value(), spki_index)?;
        expect_tag(spki, TAG_SEQUENCE)?;
        expect_children(spki.value(), SPKI_FIELDS)?;

        let algorithm = child(spki.value(), 0)?;
        expect_tag(algorithm, TAG_SEQUENCE)?;
        let subject_public_key = child(spki.value(), 1)?;
        expect_tag(subject_public_key, TAG_BIT_STRING)?;
        let algorithm_oid = child(algorithm.value(), 0)?;
        expect_tag(algorithm_oid, TAG_OID)?;
        let oid = algorithm_oid.value();

        // The BIT STRING opens with its unused-bits count; a key's is zero.
        let (&unused_bits, key_bytes) = subject_public_key
            .value()
            .split_first()
            .ok_or(X509Error::Malformed("empty subjectPublicKey bit string"))?;
        if unused_bits != 0 {
            return Err(X509Error::Malformed("subjectPublicKey with unused bits"));
        }

        /// `AlgorithmIdentifier` with OID only (parameters absent).
        const ALG_ID_OID_ONLY: usize = 1;
        /// `AlgorithmIdentifier` with OID and one parameters field.
        const ALG_ID_WITH_PARAMS: usize = 2;

        if oid == OID_RSA_ENCRYPTION {
            // RFC 3279 sec.2.3.1: rsaEncryption parameters MUST be NULL
            // (or absent in legacy encodings), with no trailing fields.
            if let Ok(parameters) = child(algorithm.value(), 1) {
                expect_children(algorithm.value(), ALG_ID_WITH_PARAMS)?;
                expect_tag(parameters, TAG_NULL)?;
                if !parameters.value().is_empty() {
                    return Err(X509Error::Malformed(
                        "non-empty rsaEncryption NULL parameter",
                    ));
                }
            } else {
                expect_children(algorithm.value(), ALG_ID_OID_ONLY)?;
            }
            return Ok(Self::Rsa(RsaPublicKey::reconstruct(
                key_bytes,
                RsaKeyAlgorithm::RsaEncryption,
            )?));
        }
        if oid == OID_RSASSA_PSS {
            // RFC 4055 sec.3.1: RSASSA-PSS parameters are optional; when
            // present they are a single RSASSA-PSS-params SEQUENCE.
            let parameters_der =
                if let Ok((parameters, raw)) = child_with_bytes(algorithm.value(), 1) {
                    expect_children(algorithm.value(), ALG_ID_WITH_PARAMS)?;
                    expect_tag(parameters, TAG_SEQUENCE)?;
                    Some(raw.to_vec())
                } else {
                    expect_children(algorithm.value(), ALG_ID_OID_ONLY)?;
                    None
                };
            return Ok(Self::Rsa(RsaPublicKey::reconstruct(
                key_bytes,
                RsaKeyAlgorithm::RsassaPss { parameters_der },
            )?));
        }
        if oid == OID_EC_PUBLIC_KEY {
            expect_children(algorithm.value(), ALG_ID_WITH_PARAMS)?;
            let parameters = child(algorithm.value(), 1)?;
            expect_tag(parameters, TAG_OID)?;
            let curve = match parameters.value() {
                value if value == OID_SECP384R1 => EcCurve::P384,
                value if value == OID_PRIME256V1 => EcCurve::P256,
                _ => return Err(X509Error::UnsupportedCurve),
            };
            return Ok(Self::Ecdsa(EcPublicKey::reconstruct(curve, key_bytes)?));
        }
        Err(X509Error::UnsupportedAlgorithm)
    }
}

/// The big-endian magnitude of a DER INTEGER that must be a positive,
/// canonically encoded value -- as every RSA key component is.
///
/// X.690 section 8.3 admits a leading zero byte only as a sign pad before a
/// byte whose high bit is set; a redundant pad is non-minimal, and a high
/// bit without the pad is a negative two's-complement value, not an RSA
/// key component. Any of those is rejected rather than reinterpreted, so
/// the returned magnitude is minimal and its leading byte is non-zero.
fn positive_integer_magnitude(integer_value: &[u8]) -> Result<&[u8], X509Error> {
    match integer_value {
        [] => Err(X509Error::InvalidKey("empty RSA integer")),
        [0, rest @ ..]
            if rest
                .first()
                .is_some_and(|&byte| byte & INTEGER_HIGH_BIT != 0) =>
        {
            Ok(rest)
        }
        [0, ..] => Err(X509Error::InvalidKey("non-minimal RSA integer")),
        [first, ..] if first & INTEGER_HIGH_BIT != 0 => {
            Err(X509Error::InvalidKey("negative RSA integer"))
        }
        _ => Ok(integer_value),
    }
}

/// Encode a magnitude as a DER INTEGER, re-inserting the sign-pad byte
/// when the leading byte's high bit is set (X.690 section 8.3).
fn der_integer(magnitude: &[u8]) -> Result<Vec<u8>, X509Error> {
    let mut value = Vec::with_capacity(magnitude.len() + 1);
    if magnitude
        .first()
        .is_some_and(|&top| top & INTEGER_HIGH_BIT != 0)
    {
        value.push(0);
    }
    value.extend_from_slice(magnitude);
    encode(TAG_INTEGER, &value)
}

/// Encode one TLV with the crate's BER encoder.
fn encode(tag: u16, value: &[u8]) -> Result<Vec<u8>, X509Error> {
    let tag = u8::try_from(tag).map_err(|_error| X509Error::Malformed("tag exceeds one byte"))?;
    refineid_ber::tlv(tag, value)
        .map_err(|_too_large| X509Error::Malformed("value exceeds the encoder length"))
}

/// Parse `bytes` as exactly one definite-length TLV that consumes all of
/// `bytes`, so a value followed by trailing bytes is rejected rather than
/// silently truncated to its first element.
fn single_tlv(bytes: &[u8]) -> Result<BerTlvAny<'_>, X509Error> {
    let tlv = BerTlvAny::parse(bytes).map_err(X509Error::Ber)?;
    if tlv.size() != bytes.len() {
        return Err(X509Error::Malformed("trailing bytes after value"));
    }
    Ok(tlv)
}

/// Parse `bytes` as a single SEQUENCE that consumes all of `bytes`.
fn sequence(bytes: &[u8]) -> Result<BerTlvAny<'_>, X509Error> {
    let tlv = single_tlv(bytes)?;
    expect_tag(tlv, TAG_SEQUENCE)?;
    Ok(tlv)
}

/// Require a constructed value to hold exactly `count` children and nothing
/// else -- no missing child, no extra child, no trailing bytes. A
/// fixed-arity structure (a SubjectPublicKeyInfo, an RSAPublicKey) is that
/// many fields and no more.
fn expect_children(value: &[u8], count: usize) -> Result<(), X509Error> {
    let mut cursor = 0;
    for _ in 0..count {
        let rest = value.get(cursor..).ok_or(X509Error::Malformed(
            "fewer children than the structure requires",
        ))?;
        let field = BerTlvAny::parse(rest).map_err(X509Error::Ber)?;
        cursor = cursor
            .checked_add(field.size())
            .ok_or(X509Error::Malformed("length overflow"))?;
    }
    if cursor != value.len() {
        return Err(X509Error::Malformed("extra children after the structure"));
    }
    Ok(())
}

/// The full byte span of the first child of a constructed value.
fn first_child_bytes(value: &[u8]) -> Result<&[u8], X509Error> {
    let (_, bytes) = child_with_bytes(value, 0)?;
    Ok(bytes)
}

/// The `index`-th child TLV of a constructed value.
fn child(value: &[u8], index: usize) -> Result<BerTlvAny<'_>, X509Error> {
    let (tlv, _) = child_with_bytes(value, index)?;
    Ok(tlv)
}

/// The `index`-th child TLV of a constructed value, together with the
/// exact bytes it occupies, walking the definite-length encodings.
fn child_with_bytes(value: &[u8], index: usize) -> Result<(BerTlvAny<'_>, &[u8]), X509Error> {
    let mut cursor = 0;
    for _ in 0..index {
        let rest = value
            .get(cursor..)
            .ok_or(X509Error::Malformed("child index past end"))?;
        let field = BerTlvAny::parse(rest).map_err(X509Error::Ber)?;
        cursor = cursor
            .checked_add(field.size())
            .ok_or(X509Error::Malformed("length overflow"))?;
    }
    let rest = value
        .get(cursor..)
        .ok_or(X509Error::Malformed("child index past end"))?;
    let field = BerTlvAny::parse(rest).map_err(X509Error::Ber)?;
    let bytes = rest
        .get(..field.size())
        .ok_or(X509Error::Malformed("child length past end"))?;
    Ok((field, bytes))
}

/// Require a parsed TLV to carry `tag`.
fn expect_tag(tlv: BerTlvAny<'_>, tag: u16) -> Result<(), X509Error> {
    if tlv.tag() == tag {
        Ok(())
    } else {
        Err(X509Error::Malformed("unexpected tag"))
    }
}

/// A certificate-parsing failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X509Error {
    /// The underlying DER parse failed.
    Ber(BerError),
    /// The DER parsed but its structure was not a certificate reaching a
    /// SubjectPublicKeyInfo; the note says where.
    Malformed(&'static str),
    /// The key algorithm is not one this crate recognizes.
    UnsupportedAlgorithm,
    /// The key is elliptic-curve, but over a curve this crate does not
    /// recognize.
    UnsupportedCurve,
    /// The structure parsed but a key value failed its invariants; the
    /// note says which.
    InvalidKey(&'static str),
}

impl core::fmt::Display for X509Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ber(error) => write!(f, "x509 DER: {error}"),
            Self::Malformed(note) => write!(f, "x509: malformed certificate: {note}"),
            Self::UnsupportedAlgorithm => f.write_str("x509: unsupported key algorithm"),
            Self::UnsupportedCurve => f.write_str("x509: unsupported elliptic curve"),
            Self::InvalidKey(note) => write!(f, "x509: invalid key: {note}"),
        }
    }
}

impl core::error::Error for X509Error {}

#[cfg(test)]
mod tests;
