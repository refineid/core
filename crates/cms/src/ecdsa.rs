// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ECDSA signature verification over NIST P-256 and P-384.
//!
//! A key is accepted only on a named curve this module supports, P-256
//! (`secp256r1`) or P-384 (`secp384r1`), referenced by its OID (RFC 5480
//! sec. 2.1.1: PKIX keys use `namedCurve`, and explicit `ECParameters`
//! are refused).
//!
//! Curve arithmetic, SEC 1 point validation, and prehash ECDSA
//! verification delegate to [`p256::ecdsa`] and [`p384::ecdsa`] (both
//! configured with `NORMALIZE_S = false`, accepting standard X.509 / CMS
//! / PKCS#11 signatures across the full `[1, n-1]` scalar range).
//! Deterministic RFC 6979 test signing behind `testkit` delegates to
//! `ecdsa::hazmat::sign_prehashed_rfc6979`.

use crate::container::{EcdsaDer, EcdsaP256, EcdsaP384, Signature};
use crate::oid::{Oid as KnownOid, known};
use refineid_digest::{Sha1, Sha224, Sha256, Sha384, Sha512};

/// SEC 1 uncompressed-point leading format octet (`04`).
const SEC1_UNCOMPRESSED_TAG: u8 = 0x04;
/// Coordinates in an affine EC point -- X and Y (SEC 1 sec. 2.3.3: an
/// uncompressed point body is two equal-width coordinates).
const POINT_COORDINATE_COUNT: usize = 2;
/// Components in an ECDSA signature -- `r` and `s` (RFC 3279 sec. 2.2.3:
/// `Ecdsa-Sig-Value` is a `SEQUENCE` of two `INTEGER`s).
const SIG_COMPONENT_COUNT: usize = 2;
/// Byte length of a P-256 field element or scalar -- a 256-bit prime
/// field (FIPS 186-4 D.1.2.3 / SEC 2 sec. 2.4.2).
const P256_FIELD_LEN: usize = 32;
/// Byte length of a P-384 field element or scalar -- a 384-bit prime
/// field (FIPS 186-4 D.1.2.4 / SEC 2 sec. 2.5.1).
const P384_FIELD_LEN: usize = 48;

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
    fn from_oid(oid: KnownOid<'_>) -> Option<Self> {
        if oid == known::SECP256R1 {
            Some(Self::P256)
        } else if oid == known::SECP384R1 {
            Some(Self::P384)
        } else {
            None
        }
    }

    /// Coordinate and scalar width in octets for this curve.
    const fn field_len(self) -> usize {
        match self {
            Self::P256 => P256_FIELD_LEN,
            Self::P384 => P384_FIELD_LEN,
        }
    }

    /// Encoded uncompressed SEC 1 point width (`1 + 2 * field_len`).
    const fn uncompressed_point_len(self) -> usize {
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

/// On-curve public key decoded from an uncompressed SEC 1 point.
enum VerifiedPublicKey {
    /// Validated NIST P-256 verifying key.
    P256(p256::ecdsa::VerifyingKey),
    /// Validated NIST P-384 verifying key.
    P384(p384::ecdsa::VerifyingKey),
}

impl VerifiedPublicKey {
    /// Validate `pubkey_sec1` as an uncompressed on-curve public key on `curve`
    /// (SEC 1 sec. 2.3.4, sec. 2.3.6, and sec. 3.2.2.1).
    fn from_sec1(
        curve: NamedCurve,
        pubkey_sec1: &Sec1UncompressedPoint,
    ) -> Result<Self, EcdsaError> {
        let bytes = pubkey_sec1.as_bytes();
        if bytes.first().copied() != Some(SEC1_UNCOMPRESSED_TAG)
            || bytes.len() != curve.uncompressed_point_len()
        {
            return Err(EcdsaError::BadPublicKey);
        }
        match curve {
            NamedCurve::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map(Self::P256)
                .map_err(|_e| EcdsaError::BadPublicKey),
            NamedCurve::P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map(Self::P384)
                .map_err(|_e| EcdsaError::BadPublicKey),
        }
    }

    /// Verify non-zero big-endian scalar magnitudes `(r_bytes, s_bytes)` over
    /// `message_digest`.
    fn verify_scalars(
        &self,
        r_bytes: &[u8],
        s_bytes: &[u8],
        message_digest: &[u8],
    ) -> Result<(), EcdsaError> {
        match self {
            Self::P256(vk) => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
                let r = pad_scalar::<P256_FIELD_LEN>(r_bytes)?;
                let s = pad_scalar::<P256_FIELD_LEN>(s_bytes)?;
                let sig = p256::ecdsa::Signature::from_scalars(r, s)
                    .map_err(|_e| EcdsaError::SigOutOfRange)?;
                vk.verify_prehash(message_digest, &sig)
                    .map_err(|_e| EcdsaError::VerifyFailed)
            }
            Self::P384(vk) => {
                use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
                let r = pad_scalar::<P384_FIELD_LEN>(r_bytes)?;
                let s = pad_scalar::<P384_FIELD_LEN>(s_bytes)?;
                let sig = p384::ecdsa::Signature::from_scalars(r, s)
                    .map_err(|_e| EcdsaError::SigOutOfRange)?;
                vk.verify_prehash(message_digest, &sig)
                    .map_err(|_e| EcdsaError::VerifyFailed)
            }
        }
    }
}

/// Left-pad a big-endian scalar magnitude into a fixed-width field array.
fn pad_scalar<const N: usize>(magnitude: &[u8]) -> Result<[u8; N], EcdsaError> {
    let lead_zeros = N
        .checked_sub(magnitude.len())
        .ok_or(EcdsaError::SigOutOfRange)?;
    let mut out = [0_u8; N];
    if let Some(tail) = out.get_mut(lead_zeros..) {
        tail.copy_from_slice(magnitude);
    }
    Ok(out)
}

/// Verify a DER-encoded ECDSA signature over an already-computed digest.
///
/// - `curve` -- [`NamedCurve::P256`] or [`NamedCurve::P384`].
/// - `pubkey_sec1` -- uncompressed SEC 1 point (`04 || X || Y`).
/// - `signature_der` -- strict DER `SEQUENCE { r INTEGER, s INTEGER }`.
/// - `message_digest` -- prehashed message digest of any supported hash width.
///
/// # Errors
/// [`EcdsaError`] on malformed public key, non-canonical DER signature,
/// out-of-range scalar, or cryptographic verification mismatch.
pub(crate) fn verify_prehashed(
    curve: NamedCurve,
    pubkey_sec1: &Sec1UncompressedPoint,
    signature_der: &Signature<EcdsaDer>,
    message_digest: &[u8],
) -> Result<(), EcdsaError> {
    let vk = VerifiedPublicKey::from_sec1(curve, pubkey_sec1)?;
    let (r_bytes, s_bytes) = signature_der.parse_ecdsa_signature()?;
    vk.verify_scalars(r_bytes, s_bytes, message_digest)
}

impl Signature<EcdsaDer> {
    /// Convert fixed-width `r || s` concatenation (XMLDSig / PKCS#11 / JWS)
    /// into canonical ASN.1 DER `Ecdsa-Sig-Value`.
    ///
    /// # Errors
    /// [`EcdsaError::BadSignature`] when the input is empty, has an odd
    /// length, or exceeds DER length limits.
    pub fn from_raw_concatenation(raw: &[u8]) -> Result<Self, EcdsaError> {
        use spki::der::{Encode as _, SliceWriter, asn1::UintRef};

        if raw.is_empty() || !raw.len().is_multiple_of(SIG_COMPONENT_COUNT) {
            return Err(EcdsaError::BadSignature);
        }
        let half = raw.len() >> 1_u32;
        let (r, s) = raw.split_at(half);
        let pair = [
            UintRef::new(r).map_err(|_e| EcdsaError::BadSignature)?,
            UintRef::new(s).map_err(|_e| EcdsaError::BadSignature)?,
        ];
        let encoded_len = pair
            .encoded_len()
            .and_then(usize::try_from)
            .map_err(|_e| EcdsaError::BadSignature)?;
        let mut out = vec![0_u8; encoded_len];
        let mut writer = SliceWriter::new(&mut out);
        pair.encode(&mut writer)
            .map_err(|_e| EcdsaError::BadSignature)?;
        let written_len = writer
            .finish()
            .map_err(|_e| EcdsaError::BadSignature)?
            .len();
        if written_len != encoded_len {
            return Err(EcdsaError::BadSignature);
        }
        Ok(Self::new(out))
    }

    /// Decode a strict DER `Ecdsa-Sig-Value` into the positive minimal
    /// big-endian magnitudes of `r` and `s` (RFC 3279 sec. 2.2.3,
    /// ITU-T X.690 sec. 8.3).
    fn parse_ecdsa_signature(&self) -> Result<(&[u8], &[u8]), EcdsaError> {
        use spki::der::{Decode as _, Reader as _, SliceReader, asn1::UintRef};

        let mut reader =
            SliceReader::new(self.as_bytes()).map_err(|_e| EcdsaError::BadSignature)?;
        let (r, s) = reader
            .sequence(|seq| {
                let r = UintRef::decode(seq)?;
                let s = UintRef::decode(seq)?;
                Ok((r.as_bytes(), s.as_bytes()))
            })
            .map_err(|_e: spki::der::Error| EcdsaError::BadSignature)?;
        reader.finish().map_err(|_e| EcdsaError::BadSignature)?;
        if r.is_empty() || r.iter().all(|&b| b == 0) || s.is_empty() || s.iter().all(|&b| b == 0) {
            return Err(EcdsaError::BadSignature);
        }
        Ok((r, s))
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
    use spki::SubjectPublicKeyInfoRef;
    use spki::der::Decode as _;
    use spki::der::asn1::ObjectIdentifier;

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

impl Signature<EcdsaP384> {
    /// Convert this raw `r || s` ECDSA signature into ASN.1 DER
    /// `SEQUENCE { INTEGER r, INTEGER s }` form (FINEID S1 v4.2
    /// sec. 3.8.3).
    #[must_use]
    pub fn into_der(self) -> Option<Signature<EcdsaDer>> {
        Signature::<EcdsaDer>::from_raw_concatenation(self.as_bytes()).ok()
    }
}

impl Signature<EcdsaP256> {
    /// Convert this raw `r || s` ECDSA signature into ASN.1 DER
    /// `SEQUENCE { INTEGER r, INTEGER s }` form.
    #[must_use]
    pub fn into_der(self) -> Option<Signature<EcdsaDer>> {
        Signature::<EcdsaDer>::from_raw_concatenation(self.as_bytes()).ok()
    }
}

impl Sec1UncompressedPoint {
    /// Verify a fixed-width `r || s` signature directly against `self`
    /// on `curve` without intermediate DER re-encoding.
    fn verify_raw(
        &self,
        curve: NamedCurve,
        signature_raw: &[u8],
        message_digest: &[u8],
    ) -> Result<(), EcdsaError> {
        if signature_raw.len() != curve.raw_signature_len() {
            return Err(EcdsaError::BadSignature);
        }
        let vk = VerifiedPublicKey::from_sec1(curve, self)?;
        let (r_half, s_half) = signature_raw.split_at(curve.field_len());
        if r_half.iter().all(|&b| b == 0) || s_half.iter().all(|&b| b == 0) {
            return Err(EcdsaError::BadSignature);
        }
        vk.verify_scalars(r_half, s_half, message_digest)
    }

    /// Verify an ECDSA P-256 + SHA-256 raw `r || s` signature against
    /// this public key.
    ///
    /// # Errors
    /// [`EcdsaError`] on bad key, bad raw signature shape, out-of-range
    /// scalar, or verification mismatch.
    pub fn verify_p256_sha256_raw(
        &self,
        signature_raw: Signature<EcdsaP256>,
        message_digest: Sha256,
    ) -> Result<(), EcdsaError> {
        self.verify_raw(
            NamedCurve::P256,
            signature_raw.as_bytes(),
            message_digest.as_bytes(),
        )
    }

    /// Verify an ECDSA P-384 + SHA-384 raw `r || s` signature against
    /// this public key (FINEID S1 v4.2 sec. 3.8.3).
    ///
    /// # Errors
    /// [`EcdsaError`] on bad key, bad raw signature shape, out-of-range
    /// scalar, or verification mismatch.
    pub fn verify_p384_sha384_raw(
        &self,
        signature_raw: Signature<EcdsaP384>,
        message_digest: Sha384,
    ) -> Result<(), EcdsaError> {
        self.verify_raw(
            NamedCurve::P384,
            signature_raw.as_bytes(),
            message_digest.as_bytes(),
        )
    }

    /// Verify a P-384 ECDSA raw `r || s` signature over a SHA-1 digest.
    ///
    /// # Errors
    /// [`EcdsaError`] on any reject branch, as [`Self::verify_p384_sha384_raw`].
    pub fn verify_p384_sha1_raw(
        &self,
        signature_raw: Signature<EcdsaP384>,
        message_digest: Sha1,
    ) -> Result<(), EcdsaError> {
        self.verify_raw(
            NamedCurve::P384,
            signature_raw.as_bytes(),
            message_digest.as_bytes(),
        )
    }

    /// Verify a P-384 ECDSA raw `r || s` signature over a SHA-224 digest.
    ///
    /// # Errors
    /// [`EcdsaError`] on any reject branch, as [`Self::verify_p384_sha384_raw`].
    pub fn verify_p384_sha224_raw(
        &self,
        signature_raw: Signature<EcdsaP384>,
        message_digest: Sha224,
    ) -> Result<(), EcdsaError> {
        self.verify_raw(
            NamedCurve::P384,
            signature_raw.as_bytes(),
            message_digest.as_bytes(),
        )
    }

    /// Verify a P-384 ECDSA raw `r || s` signature over a SHA-256 digest.
    ///
    /// # Errors
    /// [`EcdsaError`] on any reject branch, as [`Self::verify_p384_sha384_raw`].
    pub fn verify_p384_sha256_raw(
        &self,
        signature_raw: Signature<EcdsaP384>,
        message_digest: Sha256,
    ) -> Result<(), EcdsaError> {
        self.verify_raw(
            NamedCurve::P384,
            signature_raw.as_bytes(),
            message_digest.as_bytes(),
        )
    }

    /// Verify a P-384 ECDSA raw `r || s` signature over a SHA-512 digest.
    ///
    /// # Errors
    /// [`EcdsaError`] on any reject branch, as [`Self::verify_p384_sha384_raw`].
    pub fn verify_p384_sha512_raw(
        &self,
        signature_raw: Signature<EcdsaP384>,
        message_digest: Sha512,
    ) -> Result<(), EcdsaError> {
        self.verify_raw(
            NamedCurve::P384,
            signature_raw.as_bytes(),
            message_digest.as_bytes(),
        )
    }
}

/// Test-only deterministic RFC 6979 ECDSA signing backed by [`ecdsa`],
/// [`p256`], and [`p384`].
///
/// Compiled only for unit tests and the `testkit` feature; never linked
/// into production builds.
#[cfg(any(test, feature = "testkit"))]
#[allow(
    clippy::expect_used,
    reason = "testkit-only fixture signer; panics on invalid synthetic fixture"
)]
pub(crate) mod signing;

#[cfg(test)]
mod tests;
