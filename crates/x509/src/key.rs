// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed RSA and elliptic-curve public key types reconstructed from X.509
//! `SubjectPublicKeyInfo` fields.

use const_oid::ObjectIdentifier;
use refineid_ber::{Integer, Sequence};

use crate::X509Error;
use crate::der::{
    DerElement, child_typed, expect_children, parse_exact_typed, positive_integer_magnitude,
};

/// Object identifier `secp384r1` (1.3.132.0.34; RFC 5480 section 2.1.1.1).
pub(crate) const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// Object identifier `prime256v1` / `secp256r1` (1.2.840.10045.3.1.7;
/// RFC 5480 section 2.1.1.1).
pub(crate) const OID_PRIME256V1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

/// A PKCS#1 RSAPublicKey is exactly two INTEGERs: modulus and exponent
/// (RFC 8017 appendix A.1.1).
const RSA_PUBLIC_KEY_FIELDS: usize = 2;
/// Number of bits in an octet.
const BITS_PER_OCTET: usize = 8;
/// Smallest valid RSA modulus magnitude (`n >= 2`; RFC 8017 section 3.1).
const RSA_MIN_MODULUS: u8 = 2;
/// Smallest valid odd RSA public exponent (`e >= 3`; RFC 8017 section 3.1).
const RSA_MIN_EXPONENT: u8 = 3;

/// The SEC1 uncompressed-point form indicator opening an EC subjectPublicKey
/// (SEC1 section 2.3.3; RFC 5480 section 2.2).
pub(crate) const SEC1_UNCOMPRESSED: u8 = 0x04;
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
    pub(crate) const fn oid(self) -> &'static ObjectIdentifier {
        match self {
            Self::P256 => &OID_PRIME256V1,
            Self::P384 => &OID_SECP384R1,
        }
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
                let full = self.0.len().saturating_mul(BITS_PER_OCTET);
                full.saturating_sub(usize::try_from(top.leading_zeros()).unwrap_or(BITS_PER_OCTET))
            }
        }
    }

    fn reconstruct(integer_value: &[u8]) -> Result<Self, X509Error> {
        let magnitude = positive_integer_magnitude(integer_value)?;
        if magnitude.len() == 1 && magnitude[0] < RSA_MIN_MODULUS {
            return Err(X509Error::InvalidKey("RSA modulus smaller than 2"));
        }
        if magnitude.last().is_some_and(|&last| last & 1 == 0) {
            return Err(X509Error::InvalidKey("even RSA modulus"));
        }
        Ok(Self(magnitude.to_vec()))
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
        if magnitude.len() == 1 && magnitude[0] < RSA_MIN_EXPONENT {
            return Err(X509Error::InvalidKey("RSA public exponent smaller than 3"));
        }
        Ok(Self(magnitude.to_vec()))
    }
}

/// Algorithm identifier carried by an RSA `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RsaKeyAlgorithm {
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

    /// The SPKI algorithm declaration.
    pub(crate) const fn algorithm(&self) -> &RsaKeyAlgorithm {
        &self.algorithm
    }

    /// Deconstruct the PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER,
    /// publicExponent INTEGER }` a subjectPublicKey BIT STRING carries.
    pub(crate) fn reconstruct(
        rsa_public_key_der: &[u8],
        algorithm: RsaKeyAlgorithm,
    ) -> Result<Self, X509Error> {
        let rsa_public_key = parse_exact_typed::<Sequence>(rsa_public_key_der)?;
        expect_children(rsa_public_key.value(), RSA_PUBLIC_KEY_FIELDS)?;
        let modulus = child_typed::<Integer>(rsa_public_key.value(), 0)?;
        let exponent = child_typed::<Integer>(rsa_public_key.value(), 1)?;
        let modulus = RsaModulus::reconstruct(modulus.value())?;
        let exponent = RsaPublicExponent::reconstruct(exponent.value())?;
        if exponent.as_bytes().len() > modulus.as_bytes().len()
            || (exponent.as_bytes().len() == modulus.as_bytes().len()
                && exponent.as_bytes() >= modulus.as_bytes())
        {
            return Err(X509Error::InvalidKey(
                "RSA public exponent must be less than modulus",
            ));
        }
        Ok(Self {
            modulus,
            exponent,
            algorithm,
        })
    }

    /// Whether the SPKI declared `id-RSASSA-PSS` rather than
    /// `rsaEncryption`.
    #[must_use]
    pub const fn is_rsassa_pss(&self) -> bool {
        matches!(self.algorithm, RsaKeyAlgorithm::RsassaPss { .. })
    }
}

/// A validated elliptic-curve public key: the named curve and the affine
/// coordinates of its point.
///
/// The SEC1 encoding is deconstructed on reconstruction: only the
/// uncompressed form is accepted, and each coordinate is checked to the
/// curve's exact field width. Full on-curve validation is performed by
/// downstream cryptographic consumers (`refineid-cms`, `p256`, `p384`)
/// because this crate carries no elliptic-curve arithmetic dependency.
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
    pub(crate) fn reconstruct(curve: EcCurve, point: &[u8]) -> Result<Self, X509Error> {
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
