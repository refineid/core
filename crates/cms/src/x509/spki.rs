// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `SubjectPublicKeyInfo` ([`SpkiDer`]) parsing and algorithm classification.

use super::algorithm::{OID_RSA_ENCRYPTION, is_null_or_absent_param, rsa_public_key_parts};
use super::error::X509Error;
use crate::ecdsa::Sec1UncompressedPoint;
use crate::oid::{Oid, known};
#[cfg(doc)]
use crate::rsa::RsaModulus;

/// `OID_EC_PUBLIC_KEY` constant.
const OID_EC_PUBLIC_KEY: Oid<'static> = known::EC_PUBLIC_KEY;
/// `OID_SECP384R1` constant.
const OID_SECP384R1: Oid<'static> = known::SECP384R1;
/// `OID_SECP256R1` constant.
const OID_SECP256R1: Oid<'static> = known::SECP256R1;
/// `OID_BRAINPOOL_P384R1` constant.
const OID_BRAINPOOL_P384R1: Oid<'static> = known::BRAINPOOL_P384R1;
/// `OID_BRAINPOOL_P256R1` constant.
const OID_BRAINPOOL_P256R1: Oid<'static> = known::BRAINPOOL_P256R1;

/// `SubjectPublicKeyInfo` DER bytes, parse-validated at the
/// trust boundary.
///
/// Constructor `SpkiDer::try_from_der` runs
/// [`parse_subject_public_key_info`] to confirm the SEQUENCE-of-
/// AlgorithmIdentifier-plus-BIT-STRING shape per RFC 5280 §4.1
/// and pins the parsed algorithm summary into the value. The
/// borrowed bytes stored inside are guaranteed to be a valid
/// SPKI DER blob; downstream code reads the algorithm without
/// re-checking, and re-emits the DER bytes via
/// [`SpkiDer::to_der`].
///
/// `Copy` because the value is a borrow + a tiny algorithm
/// summary; passing it by value is no more expensive than
/// passing a reference.
#[derive(Debug, Clone, Copy)]
pub struct SpkiDer<'a> {
    /// Validated SPKI DER bytes (SEQUENCE { `AlgorithmIdentifier`,
    /// BIT STRING }, including the outer SEQUENCE tag + length).
    source: SpkiSource<'a>,
    /// Parsed algorithm summary -- the result of
    /// [`parse_subject_public_key_info`], pinned at construction
    /// so callers don't pay the parse cost twice.
    algorithm: PublicKeyAlgorithm,
    /// `subjectPublicKey` BIT STRING value (unused-bits octet
    /// stripped), captured at construction so key-material
    /// operations are total -- no re-parse, no `Option`.
    subject_public_key: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
enum SpkiSource<'a> {
    Input(&'a [u8]),
    Fields(&'a ::spki::SubjectPublicKeyInfoOwned),
}

impl<'a> SpkiDer<'a> {
    pub(super) fn from_fields(
        info: &'a ::spki::SubjectPublicKeyInfoOwned,
        algorithm: PublicKeyAlgorithm,
    ) -> Self {
        Self {
            source: SpkiSource::Fields(info),
            algorithm,
            subject_public_key: info.subject_public_key.raw_bytes(),
        }
    }

    /// Validated DER bytes for wire re-emission (OCSP request,
    /// PEM body, ...).
    #[must_use]
    pub fn to_der(&self) -> std::borrow::Cow<'a, [u8]> {
        match self.source {
            SpkiSource::Input(der) => std::borrow::Cow::Borrowed(der),
            SpkiSource::Fields(info) => std::borrow::Cow::Owned(super::owned::encode(info)),
        }
    }

    /// Raw `subjectPublicKey` BIT STRING value (unused-bits octet stripped).
    /// Used e.g. for OCSP IssuerKeyHash calculation.
    #[must_use]
    pub const fn subject_public_key_bits(&self) -> &'a [u8] {
        self.subject_public_key
    }

    /// Parsed algorithm summary from the `AlgorithmIdentifier`
    /// section.
    #[must_use]
    pub const fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }

    /// Extract the EC public point as a typed
    /// [`Sec1UncompressedPoint`].
    ///
    /// Returns `None` when the SPKI is RSA, holds a compressed
    /// / hybrid SEC1 point (refineid only accepts uncompressed),
    /// or the BIT STRING is malformed. SEC1 §2.3.3 uncompressed
    /// form is the point-format octet with value 4, followed by
    /// `X || Y`.
    #[must_use]
    pub fn ec_public_key_point(&self) -> Option<Sec1UncompressedPoint> {
        Sec1UncompressedPoint::from_bytes(self.subject_public_key.to_vec()).ok()
    }
}

/// Boundary parser: build [`SpkiDer`] from raw
/// `SubjectPublicKeyInfo` DER bytes. The conversion fails
/// when the bytes don't parse as
/// `SEQUENCE { AlgorithmIdentifier, BIT STRING }`.
impl<'a> TryFrom<&'a [u8]> for SpkiDer<'a> {
    type Error = X509Error;
    fn try_from(der: &'a [u8]) -> Result<Self, X509Error> {
        use ::spki::SubjectPublicKeyInfoRef;
        use ::spki::der::Decode as _;
        // Decode the envelope once here (the sole fallible boundary);
        // pin both the algorithm summary and the key bits so every
        // later operation on this value is total.
        let info = SubjectPublicKeyInfoRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("malformed SubjectPublicKeyInfo"))?;
        let subject_public_key =
            info.subject_public_key
                .as_bytes()
                .ok_or(X509Error::UnexpectedStructure(
                    "non-octet-aligned SubjectPublicKeyInfo",
                ))?;
        let algorithm = PublicKeyAlgorithm::from_spki(&info).ok_or(
            X509Error::UnexpectedStructure("malformed SubjectPublicKeyInfo"),
        )?;
        Ok(Self {
            source: SpkiSource::Input(der),
            algorithm,
            subject_public_key,
        })
    }
}

/// Owned counterpart of [`SpkiDer<'_>`]: DER-encoded `SubjectPublicKeyInfo`
/// validated once at construction through [`SpkiDer::try_from`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedSpki {
    info: ::spki::SubjectPublicKeyInfoOwned,
    algorithm: PublicKeyAlgorithm,
}

impl OwnedSpki {
    /// Validate `der` as a `SubjectPublicKeyInfo` and take an owned copy.
    ///
    /// # Errors
    /// [`X509Error`] when `der` does not decode as a `SubjectPublicKeyInfo`.
    pub fn new(der: &[u8]) -> Result<Self, X509Error> {
        let spki = SpkiDer::try_from(der)?;
        use ::spki::der::{Decode as _, Encode as _};
        let info = ::spki::SubjectPublicKeyInfoOwned::from_der(der)
            .map_err(|_| X509Error::UnexpectedStructure("SPKI schema"))?;
        if info.to_der().as_deref().ok() != Some(der) {
            return Err(X509Error::UnexpectedStructure("lossy SPKI encoding"));
        }
        Ok(Self {
            info,
            algorithm: spki.algorithm(),
        })
    }

    /// Borrow the decoded key.
    #[must_use]
    pub fn view(&self) -> SpkiDer<'_> {
        SpkiDer::from_fields(&self.info, self.algorithm)
    }

    /// Reconstruct DER for wire consumers.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        super::owned::encode(&self.info)
    }
}

/// Public-key algorithm + identifying details surfaced by
/// [`parse_subject_public_key_info`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyAlgorithm {
    /// RSA key, identified by the `rsaEncryption` OID
    /// (`1.2.840.113549.1.1.1`) in the SPKI `AlgorithmIdentifier`.
    Rsa {
        /// Bit length of the public modulus -- 2048 / 3072 /
        /// 4096 in practice. Computed from the parsed
        /// [`RsaModulus`] at parse time;
        /// `usize` is the natural fit.
        modulus_bits: usize,
    },
    /// EC key on a known named curve, identified by the
    /// `id-ecPublicKey` OID + a named-curve OID. The wrapped
    /// [`EcCurve`] carries the specific curve.
    Ec(EcCurve),
    /// Unrecognised algorithm OID. The caller still gets the
    /// raw OID bytes for diagnostics.
    Other,
}

/// Subset of EC curves the FINEID stack is expected to see.
///
/// Constructed at the SPKI parse boundary from the
/// `AlgorithmIdentifier`'s named-curve OID; unrecognised curves
/// collapse to [`EcCurve::Other`] so downstream code can
/// surface a meaningful error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    /// NIST P-256 / secp256r1 (`1.2.840.10045.3.1.7`).
    Secp256r1,
    /// NIST P-384 / secp384r1 (`1.3.132.0.34`). FINEID G4E
    /// chains use this.
    Secp384r1,
    /// Brainpool P-256r1 (`1.3.36.3.3.2.8.1.1.7`).
    BrainpoolP256r1,
    /// Brainpool P-384r1 (`1.3.36.3.3.2.8.1.1.11`). FINEID
    /// PACE uses this.
    BrainpoolP384r1,
    /// Unrecognised curve OID.
    Other,
}

impl EcCurve {
    /// Short human-readable label for the curve (e.g.
    /// `"secp256r1 (P-256)"`). Used by diagnostic output in
    /// `card check` / `cert show`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Secp256r1 => "secp256r1 (P-256)",
            Self::Secp384r1 => "secp384r1 (P-384)",
            Self::BrainpoolP256r1 => "brainpoolP256r1",
            Self::BrainpoolP384r1 => "brainpoolP384r1",
            Self::Other => "unrecognised curve",
        }
    }

    /// Bit length of the field prime for the curve (256 for
    /// secp256r1 / brainpoolP256r1, 384 for secp384r1 /
    /// brainpoolP384r1). [`EcCurve::Other`] returns 0 so the
    /// caller can pattern-match on "unknown size".
    #[must_use]
    pub const fn bits(self) -> usize {
        /// Field-prime bit width shared by the 256-bit curve
        /// family: secp256r1 (SEC 2 / RFC 5480) and
        /// brainpoolP256r1 (RFC 5639).
        const P256_FIELD_BITS: usize = 256;
        /// Field-prime bit width shared by the 384-bit curve
        /// family: secp384r1 (SEC 2 / RFC 5480) and
        /// brainpoolP384r1 (RFC 5639).
        const P384_FIELD_BITS: usize = 384;
        match self {
            Self::Secp256r1 | Self::BrainpoolP256r1 => P256_FIELD_BITS,
            Self::Secp384r1 | Self::BrainpoolP384r1 => P384_FIELD_BITS,
            Self::Other => 0,
        }
    }
}

impl PublicKeyAlgorithm {
    /// Short human-readable label for the algorithm
    /// (e.g. `"RSA, 2048-bit modulus"`). Used by diagnostic
    /// output in `card check` / `cert show`.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Rsa { modulus_bits } => format!("RSA, {modulus_bits}-bit modulus"),
            Self::Ec(curve) => format!("EC on {}", curve.label()),
            Self::Other => "unrecognised algorithm".to_owned(),
        }
    }
}

/// Bits in one octet. DER value fields are octet-aligned
/// (X.690 sec. 8.1), so a magnitude's bit width derives as its
/// octet count times this constant, minus the leading zero bits.
const BITS_PER_OCTET: usize = 8;

impl PublicKeyAlgorithm {
    /// Classify an already-decoded `SubjectPublicKeyInfoRef` into its
    /// [`PublicKeyAlgorithm`] summary -- a smart constructor on the
    /// type it yields. Shared by the byte-entry
    /// [`parse_subject_public_key_info`] and `SpkiDer::try_from`, so a
    /// constructed `SpkiDer` decodes the envelope exactly once.
    fn from_spki(info: &::spki::SubjectPublicKeyInfoRef<'_>) -> Option<Self> {
        use ::spki::der::asn1::ObjectIdentifier;

        let alg_oid = info.algorithm.oid;
        if alg_oid.as_bytes() == OID_RSA_ENCRYPTION {
            if !is_null_or_absent_param(info.algorithm.parameters) {
                return None;
            }
            // The subjectPublicKey BIT STRING wraps
            // `RSAPublicKey ::= SEQUENCE { modulus, publicExponent }`.
            let (magnitude, _exponent) = rsa_public_key_parts(info.subject_public_key.raw_bytes())?;
            let first = *magnitude.first()?;
            // `u8::leading_zeros` is in 0..=8; widens to usize losslessly.
            let leading_zeros = usize::try_from(first.leading_zeros()).ok()?;
            let total_bits = magnitude.len().checked_mul(BITS_PER_OCTET)?;
            let modulus_bits = total_bits.checked_sub(leading_zeros)?;
            Some(Self::Rsa { modulus_bits })
        } else if alg_oid.as_bytes() == OID_EC_PUBLIC_KEY {
            // EC: AlgorithmIdentifier.parameters is the namedCurve OID
            // (RFC 5480 sec.2.1.1). Explicit `ECParameters` and
            // `implicitCurve` are not used in PKIX and are refused.
            let curve_oid = info
                .algorithm
                .parameters?
                .decode_as::<ObjectIdentifier>()
                .ok()?;
            let curve = match curve_oid.as_bytes() {
                v if v == OID_SECP256R1 => EcCurve::Secp256r1,
                v if v == OID_SECP384R1 => EcCurve::Secp384r1,
                v if v == OID_BRAINPOOL_P256R1 => EcCurve::BrainpoolP256r1,
                v if v == OID_BRAINPOOL_P384R1 => EcCurve::BrainpoolP384r1,
                _ => EcCurve::Other,
            };
            Some(Self::Ec(curve))
        } else {
            Some(Self::Other)
        }
    }
}

/// Decode an SPKI's `AlgorithmIdentifier` and surface the
/// [`PublicKeyAlgorithm`] summary.
///
/// Returns `None` if the SPKI envelope is malformed (caller is
/// expected to pass the `spki_der` field of a [`super::Certificate`]).
#[must_use]
pub fn parse_subject_public_key_info(spki_der: &[u8]) -> Option<PublicKeyAlgorithm> {
    use ::spki::SubjectPublicKeyInfoRef;
    use ::spki::der::Decode as _;
    let info = SubjectPublicKeyInfoRef::from_der(spki_der).ok()?;
    PublicKeyAlgorithm::from_spki(&info)
}
