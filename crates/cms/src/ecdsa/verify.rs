// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ECDSA prehash verification and DER/raw signature conversions.

use super::point::{
    EcdsaError, NamedCurve, P256_FIELD_LEN, P384_FIELD_LEN, SEC1_UNCOMPRESSED_TAG,
    SIG_COMPONENT_COUNT, Sec1UncompressedPoint,
};
use crate::container::{EcdsaDer, EcdsaP256, EcdsaP384, Signature};
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use refineid_digest::{
    EcdsaVerifyPrehash, Sha1, Sha2Digest, Sha224, Sha256, Sha384, Sha512, UnnamedDigest,
};
use spki::der::asn1::UintRef;
use spki::der::{Decode as _, Encode as _, Reader as _, SliceReader, SliceWriter};

/// Validated precomputed digest carried through internal ECDSA verification
/// cores until the external `p256`/`p384` `PrehashVerifier` call.
#[derive(Debug, Clone, Copy)]
pub(crate) enum EcdsaDigest<'a> {
    /// Explicitly named SHA-1 digest.
    Sha1(Sha1),
    /// Explicitly named SHA-224 digest.
    Sha224(Sha224),
    /// Explicitly named SHA-256 digest.
    Sha256(Sha256),
    /// Explicitly named SHA-384 digest.
    Sha384(Sha384),
    /// Explicitly named SHA-512 digest.
    Sha512(Sha512),
    /// Validated non-empty unnamed ECDSA verification prehash (for example PKCS#11 `CKM_ECDSA`).
    VerifyPrehash(EcdsaVerifyPrehash<'a>),
    /// Validated unnamed digest of registered SHA-2 width.
    Unnamed(UnnamedDigest),
}

impl EcdsaDigest<'_> {
    /// Borrow the digest octets exclusively for the upstream `PrehashVerifier` call.
    const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(digest) => digest.as_bytes(),
            Self::Sha224(digest) => digest.as_bytes(),
            Self::Sha256(digest) => digest.as_bytes(),
            Self::Sha384(digest) => digest.as_bytes(),
            Self::Sha512(digest) => digest.as_bytes(),
            Self::VerifyPrehash(prehash) => prehash.as_bytes(),
            Self::Unnamed(digest) => digest.as_bytes(),
        }
    }
}

impl From<Sha2Digest> for EcdsaDigest<'_> {
    fn from(digest: Sha2Digest) -> Self {
        match digest {
            Sha2Digest::Sha224(digest) => Self::Sha224(digest),
            Sha2Digest::Sha256(digest) => Self::Sha256(digest),
            Sha2Digest::Sha384(digest) => Self::Sha384(digest),
            Sha2Digest::Sha512(digest) => Self::Sha512(digest),
        }
    }
}

/// On-curve public key decoded from an uncompressed SEC 1 point.
pub(super) enum VerifiedPublicKey {
    /// Validated NIST P-256 verifying key.
    P256(p256::ecdsa::VerifyingKey),
    /// Validated NIST P-384 verifying key.
    P384(p384::ecdsa::VerifyingKey),
}

impl VerifiedPublicKey {
    /// Validate `pubkey_sec1` as an uncompressed on-curve public key on `curve`
    /// (SEC 1 sec. 2.3.4, sec. 2.3.6, and sec. 3.2.2.1).
    pub(super) fn from_sec1(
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
    pub(super) fn verify_scalars(
        &self,
        r_bytes: &[u8],
        s_bytes: &[u8],
        message_digest: EcdsaDigest<'_>,
    ) -> Result<(), EcdsaError> {
        match self {
            Self::P256(vk) => {
                let r = pad_scalar::<P256_FIELD_LEN>(r_bytes)?;
                let s = pad_scalar::<P256_FIELD_LEN>(s_bytes)?;
                let sig = p256::ecdsa::Signature::from_scalars(r, s)
                    .map_err(|_e| EcdsaError::SigOutOfRange)?;
                vk.verify_prehash(message_digest.as_bytes(), &sig)
                    .map_err(|_e| EcdsaError::VerifyFailed)
            }
            Self::P384(vk) => {
                let r = pad_scalar::<P384_FIELD_LEN>(r_bytes)?;
                let s = pad_scalar::<P384_FIELD_LEN>(s_bytes)?;
                let sig = p384::ecdsa::Signature::from_scalars(r, s)
                    .map_err(|_e| EcdsaError::SigOutOfRange)?;
                vk.verify_prehash(message_digest.as_bytes(), &sig)
                    .map_err(|_e| EcdsaError::VerifyFailed)
            }
        }
    }
}

/// Left-pad a big-endian scalar magnitude into a fixed-width field array.
pub(super) fn pad_scalar<const N: usize>(magnitude: &[u8]) -> Result<[u8; N], EcdsaError> {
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
    message_digest: EcdsaDigest<'_>,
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
    pub(super) fn parse_ecdsa_signature(&self) -> Result<(&[u8], &[u8]), EcdsaError> {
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
        message_digest: EcdsaDigest<'_>,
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
            EcdsaDigest::Sha256(message_digest),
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
            EcdsaDigest::Sha384(message_digest),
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
            EcdsaDigest::Sha1(message_digest),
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
            EcdsaDigest::Sha224(message_digest),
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
            EcdsaDigest::Sha256(message_digest),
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
            EcdsaDigest::Sha512(message_digest),
        )
    }

    /// Verify a P-384 ECDSA raw `r || s` signature over a validated non-empty
    /// unnamed precomputed digest ([`EcdsaVerifyPrehash`]), without inferring
    /// a hash algorithm from byte length and without imposing signing-only
    /// sentinel restrictions on existing signatures.
    ///
    /// # Errors
    /// [`EcdsaError`] on any reject branch, as [`Self::verify_p384_sha384_raw`].
    pub fn verify_p384_prehash_raw(
        &self,
        signature_raw: Signature<EcdsaP384>,
        prehash: EcdsaVerifyPrehash<'_>,
    ) -> Result<(), EcdsaError> {
        self.verify_raw(
            NamedCurve::P384,
            signature_raw.as_bytes(),
            EcdsaDigest::VerifyPrehash(prehash),
        )
    }
}
