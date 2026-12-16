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

mod der;

use const_oid::ObjectIdentifier;
use refineid_ber::{BerError, BerTag, BitString, Integer, Oid, Sequence};

use der::{
    DerElement, ExplicitVersionTag, NullTag, UnusedBits, child_any_with_bytes, child_typed,
    expect_children, first_child_bytes, parse_exact_typed, positive_integer_magnitude,
};

/// Object identifier `rsaEncryption` (1.2.840.113549.1.1.1).
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// Object identifier `id-RSASSA-PSS` (1.2.840.113549.1.1.10).
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
/// Object identifier `id-ecPublicKey` (1.2.840.10045.2.1).
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// Object identifier `secp384r1` (1.3.132.0.34).
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// Object identifier `prime256v1` / `secp256r1` (1.2.840.10045.3.1.7).
const OID_PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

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
/// `AlgorithmIdentifier` with OID only (parameters absent).
const ALG_ID_OID_ONLY: usize = 1;
/// `AlgorithmIdentifier` with OID and one parameters field.
const ALG_ID_WITH_PARAMS: usize = 2;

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

    /// The named-curve object identifier.
    const fn oid(self) -> &'static ObjectIdentifier {
        match self {
            Self::P256 => &OID_PRIME256V1,
            Self::P384 => &OID_SECP384R1,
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
    RsassaPss { parameters: Option<DerElement> },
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
        let rsa_public_key = parse_exact_typed::<Sequence>(rsa_public_key_der)?;
        expect_children(rsa_public_key.value(), RSA_PUBLIC_KEY_FIELDS)?;
        let modulus = child_typed::<Integer>(rsa_public_key.value(), 0)?;
        let exponent = child_typed::<Integer>(rsa_public_key.value(), 1)?;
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
        let spki = match self {
            Self::Rsa(rsa) => {
                let modulus = DerElement::positive_integer(rsa.modulus().as_bytes())?;
                let exponent = DerElement::positive_integer(rsa.exponent().as_bytes())?;
                let rsa_public_key = DerElement::sequence(&[&modulus, &exponent])?;
                let key_bits = DerElement::bit_string(UnusedBits::ZERO, rsa_public_key.as_bytes())?;

                let algorithm = match &rsa.algorithm {
                    RsaKeyAlgorithm::RsaEncryption => {
                        let oid = DerElement::oid(&OID_RSA_ENCRYPTION)?;
                        let null = DerElement::null()?;
                        DerElement::sequence(&[&oid, &null])?
                    }
                    RsaKeyAlgorithm::RsassaPss { parameters } => {
                        let oid = DerElement::oid(&OID_RSASSA_PSS)?;
                        match parameters {
                            Some(params) => DerElement::sequence(&[&oid, params])?,
                            None => DerElement::sequence(&[&oid])?,
                        }
                    }
                };
                DerElement::sequence(&[&algorithm, &key_bits])?
            }
            Self::Ecdsa(ec) => {
                let alg_oid = DerElement::oid(&OID_EC_PUBLIC_KEY)?;
                let curve_oid = DerElement::oid(ec.curve().oid())?;
                let algorithm = DerElement::sequence(&[&alg_oid, &curve_oid])?;

                let mut point = Vec::with_capacity(1 + ec.x().len() + ec.y().len());
                point.push(SEC1_UNCOMPRESSED);
                point.extend_from_slice(ec.x());
                point.extend_from_slice(ec.y());
                let key_bits = DerElement::bit_string(UnusedBits::ZERO, &point)?;

                DerElement::sequence(&[&algorithm, &key_bits])?
            }
        };
        Ok(spki.into_bytes())
    }

    /// Deconstruct one certificate DER to its SubjectPublicKeyInfo and
    /// reconstruct the typed key.
    fn reconstruct(certificate_der: &[u8]) -> Result<Self, X509Error> {
        let certificate = parse_exact_typed::<Sequence>(certificate_der)?;
        let tbs = parse_exact_typed::<Sequence>(first_child_bytes(certificate.value())?)?;

        let (first, _) = child_any_with_bytes(tbs.value(), 0)?;
        let spki_index = if first.tag() == ExplicitVersionTag::TAG {
            SPKI_INDEX_WITH_VERSION
        } else {
            SPKI_INDEX_NO_VERSION
        };
        let spki = child_typed::<Sequence>(tbs.value(), spki_index)?;
        expect_children(spki.value(), SPKI_FIELDS)?;

        let algorithm = child_typed::<Sequence>(spki.value(), 0)?;
        let subject_public_key = child_typed::<BitString>(spki.value(), 1)?;
        let algorithm_oid = child_typed::<Oid>(algorithm.value(), 0)?;
        let oid = algorithm_oid.value();

        // The BIT STRING opens with its unused-bits count; a key's is zero.
        let (&unused_bits, key_bytes) = subject_public_key
            .value()
            .split_first()
            .ok_or(X509Error::Malformed("empty subjectPublicKey bit string"))?;
        if unused_bits != UnusedBits::ZERO.as_u8() {
            return Err(X509Error::Malformed("subjectPublicKey with unused bits"));
        }

        if oid == OID_RSA_ENCRYPTION.as_bytes() {
            // RFC 3279 sec.2.3.1: rsaEncryption parameters MUST be NULL
            // (or absent in legacy encodings), with no trailing fields.
            if child_any_with_bytes(algorithm.value(), 1).is_ok() {
                expect_children(algorithm.value(), ALG_ID_WITH_PARAMS)?;
                let parameters = child_typed::<NullTag>(algorithm.value(), 1)?;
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
        if oid == OID_RSASSA_PSS.as_bytes() {
            // RFC 4055 sec.3.1: RSASSA-PSS parameters are optional; when
            // present they are a single RSASSA-PSS-params SEQUENCE.
            let parameters = if let Ok((params, raw)) = child_any_with_bytes(algorithm.value(), 1) {
                expect_children(algorithm.value(), ALG_ID_WITH_PARAMS)?;
                let _ = params
                    .expect::<Sequence>()
                    .map_err(|_mismatch| X509Error::Malformed("unexpected tag"))?;
                Some(DerElement::from_validated_der(raw.to_vec()))
            } else {
                expect_children(algorithm.value(), ALG_ID_OID_ONLY)?;
                None
            };
            return Ok(Self::Rsa(RsaPublicKey::reconstruct(
                key_bytes,
                RsaKeyAlgorithm::RsassaPss { parameters },
            )?));
        }
        if oid == OID_EC_PUBLIC_KEY.as_bytes() {
            expect_children(algorithm.value(), ALG_ID_WITH_PARAMS)?;
            let parameters = child_typed::<Oid>(algorithm.value(), 1)?;
            let curve = match parameters.value() {
                value if value == OID_SECP384R1.as_bytes() => EcCurve::P384,
                value if value == OID_PRIME256V1.as_bytes() => EcCurve::P256,
                _ => return Err(X509Error::UnsupportedCurve),
            };
            return Ok(Self::Ecdsa(EcPublicKey::reconstruct(curve, key_bytes)?));
        }
        Err(X509Error::UnsupportedAlgorithm)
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
