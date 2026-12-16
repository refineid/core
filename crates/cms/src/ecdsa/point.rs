// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Named curves, ECDSA error types, and uncompressed SEC 1 public points.

use crate::oid::{Oid as KnownOid, known};
use spki::SubjectPublicKeyInfoRef;
use spki::der::Decode as _;
use spki::der::asn1::ObjectIdentifier;

/// SEC 1 uncompressed-point leading format octet (`04`).
pub(super) const SEC1_UNCOMPRESSED_TAG: u8 = 0x04;
/// Coordinates in an affine EC point -- X and Y (SEC 1 sec. 2.3.3: an
/// uncompressed point body is two equal-width coordinates).
pub(super) const POINT_COORDINATE_COUNT: usize = 2;
/// Components in an ECDSA signature -- `r` and `s` (RFC 3279 sec. 2.2.3:
/// `Ecdsa-Sig-Value` is a `SEQUENCE` of two `INTEGER`s).
pub(super) const SIG_COMPONENT_COUNT: usize = 2;
/// Byte length of a P-256 field element or scalar -- a 256-bit prime
/// field (FIPS 186-4 D.1.2.3 / SEC 2 sec. 2.4.2).
pub(super) const P256_FIELD_LEN: usize = 32;
/// Byte length of a P-384 field element or scalar -- a 384-bit prime
/// field (FIPS 186-4 D.1.2.4 / SEC 2 sec. 2.5.1).
pub(super) const P384_FIELD_LEN: usize = 48;

/// Supported NIST named curves for ECDSA verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NamedCurve {
    /// NIST P-256 (`secp256r1` / `prime256v1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
}

impl NamedCurve {
    /// Resolve a `namedCurve` OID to a supported [`NamedCurve`].
    pub(super) fn from_oid(oid: KnownOid<'_>) -> Option<Self> {
        if oid == known::SECP256R1 {
            Some(Self::P256)
        } else if oid == known::SECP384R1 {
            Some(Self::P384)
        } else {
            None
        }
    }

    /// Coordinate and scalar width in octets for this curve.
    pub(super) const fn field_len(self) -> usize {
        match self {
            Self::P256 => P256_FIELD_LEN,
            Self::P384 => P384_FIELD_LEN,
        }
    }

    /// Encoded uncompressed SEC 1 point width (`1 + 2 * field_len`).
    pub(super) const fn uncompressed_point_len(self) -> usize {
        self.field_len()
            .saturating_mul(POINT_COORDINATE_COUNT)
            .saturating_add(1)
    }

    /// Fixed-width raw `r || s` signature length (`2 * field_len`).
    pub(crate) const fn raw_signature_len(self) -> usize {
        self.field_len().saturating_mul(SIG_COMPONENT_COUNT)
    }
}

/// Error returned from the ECDSA verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaError {
    /// Curve modulus `p` is malformed (retained for API compatibility).
    BadModulus,
    /// Public key `(Q.x, Q.y)` was not on the curve or had the
    /// wrong encoding (only the uncompressed `04 || X || Y` SEC 1
    /// form of exact field width is accepted).
    BadPublicKey,
    /// Signature parse failed -- ECDSA DER signatures must be one
    /// canonical `SEQUENCE { r INTEGER, s INTEGER }` of positive
    /// minimal integers, and raw signatures must match the curve's
    /// `2 * field_len` width with non-zero halves.
    BadSignature,
    /// `r` or `s` not in `[1, n-1]`.
    SigOutOfRange,
    /// `s` had no inverse mod `n` (retained for API compatibility).
    NotInvertible,
    /// Final compare: `r' != r mod n` -- the signature does not
    /// verify against the supplied public key and message digest.
    VerifyFailed,
}

impl core::fmt::Display for EcdsaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadModulus => write!(f, "ECDSA: curve modulus malformed"),
            Self::BadPublicKey => write!(f, "ECDSA: public key off-curve or bad encoding"),
            Self::BadSignature => write!(f, "ECDSA: signature SEQUENCE malformed"),
            Self::SigOutOfRange => write!(f, "ECDSA: r or s out of [1, n-1]"),
            Self::NotInvertible => write!(f, "ECDSA: s has no inverse mod n"),
            Self::VerifyFailed => write!(f, "ECDSA: verification rejected"),
        }
    }
}

impl core::error::Error for EcdsaError {}

/// Uncompressed SEC 1 elliptic-curve point: `04 || X || Y`.
///
/// The constructor `Sec1UncompressedPoint::from_bytes` is the trust
/// boundary: it asserts the leading `04` marker byte
/// (`SEC1_UNCOMPRESSED_TAG`), the even body length, and a non-empty
/// body. Compressed (tag `02` / `03`) and hybrid (tag `06` / `07`)
/// SEC 1 forms are *not* a `Sec1UncompressedPoint` -- this codebase
/// only verifies uncompressed-form keys (FINEID S2 sec. 5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sec1UncompressedPoint {
    /// SEC 1 uncompressed-form payload: `04 || X || Y`, X and Y equal-length.
    bytes: Vec<u8>,
}

/// Parse error for `Sec1UncompressedPoint::from_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sec1ParseError {
    /// Buffer empty or doesn't start with the uncompressed-form
    /// magic byte `SEC1_UNCOMPRESSED_TAG` (`04`).
    BadFormatByte,
    /// `04 || X || Y` requires `X` and `Y` of equal length;
    /// odd-length body or empty body are both rejected here.
    BadBodyLength,
}

impl core::fmt::Display for Sec1ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadFormatByte => {
                write!(f, "SEC1 point: expected the uncompressed-form leading tag")
            }
            Self::BadBodyLength => write!(f, "SEC1 point: body must be 2*coord-len, > 0"),
        }
    }
}

impl core::error::Error for Sec1ParseError {}

impl Sec1UncompressedPoint {
    /// Wrap raw SEC 1 bytes. Validates the leading
    /// [`SEC1_UNCOMPRESSED_TAG`] byte and the even-length body
    /// invariant.
    ///
    /// # Errors
    /// [`Sec1ParseError`] if the buffer is empty, doesn't start
    /// with the uncompressed tag, or has an odd-length body.
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Result<Self, Sec1ParseError> {
        if bytes.first().copied() != Some(SEC1_UNCOMPRESSED_TAG) {
            return Err(Sec1ParseError::BadFormatByte);
        }
        let body_len = bytes
            .len()
            .checked_sub(1)
            .ok_or(Sec1ParseError::BadFormatByte)?;
        if body_len == 0 || !body_len.is_multiple_of(POINT_COORDINATE_COUNT) {
            return Err(Sec1ParseError::BadBodyLength);
        }
        Ok(Self { bytes })
    }

    /// Borrow the underlying SEC 1 bytes (`04 || X || Y`).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Consume the wrapper and return the owned SEC 1 bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Length of the encoded point in bytes (`1 + 2 * coord_len`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` when the underlying buffer is empty (constructor
    /// rejects this; method retained for API symmetry).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Pull the [`NamedCurve`] and uncompressed public point out of an EC
/// `SubjectPublicKeyInfo`.
///
/// RFC 5480 sec. 2.1.1: the parameters must be a supported `namedCurve`
/// OID (`secp256r1` or `secp384r1`). Explicit `ECParameters`,
/// `implicitCurve`, an unknown curve OID, unused BIT STRING bits, or a
/// point that is not uncompressed SEC 1 of the curve's width all return
/// `None`.
#[must_use]
pub(crate) fn extract_ec_pubkey(spki_der: &[u8]) -> Option<(NamedCurve, Sec1UncompressedPoint)> {
    let info = SubjectPublicKeyInfoRef::from_der(spki_der).ok()?;
    if info.algorithm.oid.as_bytes() != known::EC_PUBLIC_KEY.as_bytes() {
        return None;
    }
    let curve_oid = info
        .algorithm
        .parameters?
        .decode_as::<ObjectIdentifier>()
        .ok()?;
    let curve = NamedCurve::from_oid(KnownOid::new(curve_oid.as_bytes()).ok()?)?;
    // An EC point is octet-aligned. `as_bytes`, unlike `raw_bytes`,
    // refuses a BIT STRING that declares unused trailing bits.
    let pubkey =
        Sec1UncompressedPoint::from_bytes(info.subject_public_key.as_bytes()?.to_vec()).ok()?;
    if pubkey.len() != curve.uncompressed_point_len() {
        return None;
    }
    Some((curve, pubkey))
}
