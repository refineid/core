// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{NamedCurve, P256_FIELD_LEN, P384_FIELD_LEN, Sec1UncompressedPoint, pad_scalar};
use crate::container::{EcdsaDer, Signature};
use crate::oid::Oid as KnownOid;
use crate::signed_data::HashAlgorithm;

/// Curve-typed inner signing key.
#[derive(Clone)]
enum CurveSigningKey {
    /// NIST P-256 signing key.
    P256(p256::ecdsa::SigningKey),
    /// NIST P-384 signing key.
    P384(p384::ecdsa::SigningKey),
}

/// An ECDSA private key on a supported curve, paired with its
/// uncompressed SEC 1 public point.
#[derive(Clone)]
pub(crate) struct SigningKey {
    /// Secret scalar key (`ZeroizeOnDrop` upstream).
    key: CurveSigningKey,
    /// Uncompressed public point `d * G`.
    public: Sec1UncompressedPoint,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Construct the key whose private scalar is big-endian `scalar`
    /// on `curve_oid`. Returns `None` for an unsupported curve or a
    /// scalar outside `[1, n-1]`.
    pub(crate) fn from_scalar(curve_oid: KnownOid<'_>, scalar: &[u8]) -> Option<Self> {
        if scalar.is_empty() || scalar.iter().all(|&b| b == 0) {
            return None;
        }
        match NamedCurve::from_oid(curve_oid)? {
            NamedCurve::P256 => {
                let bytes = pad_scalar::<P256_FIELD_LEN>(scalar).ok()?;
                let key = p256::ecdsa::SigningKey::from_slice(&bytes).ok()?;
                let sec1 = key.verifying_key().to_sec1_point(false);
                let public = Sec1UncompressedPoint::from_bytes(sec1.as_bytes().to_vec()).ok()?;
                Some(Self {
                    key: CurveSigningKey::P256(key),
                    public,
                })
            }
            NamedCurve::P384 => {
                let bytes = pad_scalar::<P384_FIELD_LEN>(scalar).ok()?;
                let key = p384::ecdsa::SigningKey::from_slice(&bytes).ok()?;
                let sec1 = key.verifying_key().to_sec1_point(false);
                let public = Sec1UncompressedPoint::from_bytes(sec1.as_bytes().to_vec()).ok()?;
                Some(Self {
                    key: CurveSigningKey::P384(key),
                    public,
                })
            }
        }
    }

    /// Deterministic fixture key derived from `seed` and a counter
    /// octet under `hash`.
    pub(crate) fn derive(curve_oid: KnownOid<'_>, hash: HashAlgorithm, seed: &[u8]) -> Self {
        let curve =
            NamedCurve::from_oid(curve_oid).expect("test keys are derived on a table curve");
        let width = curve.field_len();
        (0..=u8::MAX)
            .find_map(|counter| {
                let mut input = seed.to_vec();
                input.push(counter);
                let digest = hash.digest(&input);
                let candidate = digest.get(..width).unwrap_or(&digest);
                Self::from_scalar(curve_oid, candidate)
            })
            .expect("a run of digests yields a scalar in range")
    }

    /// Borrow the uncompressed SEC 1 public point.
    pub(crate) const fn public_point(&self) -> &Sec1UncompressedPoint {
        &self.public
    }

    /// Deterministic RFC 6979 DER ECDSA signature over `message`
    /// hashed with `hash`.
    pub(crate) fn sign(&self, hash: HashAlgorithm, message: &[u8]) -> Signature<EcdsaDer> {
        Signature::<EcdsaDer>::from_raw_concatenation(&self.sign_raw(hash, message))
            .expect("two equal-width components encode")
    }

    /// Deterministic RFC 6979 fixed-width `r || s` signature over
    /// `message` hashed with `hash`.
    pub(crate) fn sign_raw(&self, hash: HashAlgorithm, message: &[u8]) -> Vec<u8> {
        self.sign_raw_digest(hash, &hash.digest(message))
    }

    /// Deterministic RFC 6979 fixed-width `r || s` signature over
    /// precomputed `digest` under `hash`.
    pub(crate) fn sign_raw_digest(&self, hash: HashAlgorithm, digest: &[u8]) -> Vec<u8> {
        match (&self.key, hash) {
            (CurveSigningKey::P256(key), HashAlgorithm::Sha256) => {
                sign_rfc6979::<p256::NistP256, sha2::Sha256>(key, digest)
            }
            (CurveSigningKey::P256(key), HashAlgorithm::Sha384) => {
                sign_rfc6979::<p256::NistP256, sha2::Sha384>(key, digest)
            }
            (CurveSigningKey::P256(key), HashAlgorithm::Sha512) => {
                sign_rfc6979::<p256::NistP256, sha2::Sha512>(key, digest)
            }
            (CurveSigningKey::P384(key), HashAlgorithm::Sha256) => {
                sign_rfc6979::<p384::NistP384, sha2::Sha256>(key, digest)
            }
            (CurveSigningKey::P384(key), HashAlgorithm::Sha384) => {
                sign_rfc6979::<p384::NistP384, sha2::Sha384>(key, digest)
            }
            (CurveSigningKey::P384(key), HashAlgorithm::Sha512) => {
                sign_rfc6979::<p384::NistP384, sha2::Sha512>(key, digest)
            }
        }
    }
}

/// Sign `digest` deterministically under curve `C` and RFC 6979 HMAC digest `D`.
fn sign_rfc6979<C, D>(key: &ecdsa::SigningKey<C>, digest: &[u8]) -> Vec<u8>
where
    C: ecdsa::EcdsaCurve + p256::elliptic_curve::CurveArithmetic,
    D: sha2::Digest + sha2::digest::block_api::BlockSizeUser,
{
    let non_empty_digest = if digest.is_empty() {
        &[0_u8][..]
    } else {
        digest
    };
    ecdsa::hazmat::sign_prehashed_rfc6979::<C, D>(key.as_nonzero_scalar(), non_empty_digest, &[])
        .0
        .to_bytes()
        .to_vec()
}
