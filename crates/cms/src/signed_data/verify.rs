// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signature and content-binding verification for CMS `SignedData`.

use super::algorithm::{HashAlgorithm, SignatureScheme};
use super::error::CmsError;
use super::types::{SignedData, SignedOver, SignerInfo};
use crate::container::{EcdsaDer, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, Signature};
use crate::ecdsa::{self, EcdsaError};
use crate::rsa::{RsaPublicKey, verify_pkcs1v15_sha384, verify_pkcs1v15_sha512};
use crate::x509::{EcCurve, PublicKeyAlgorithm, SpkiDer, extract_rsa_public_key};

/// The independent facts [`SignedData::judge`] establishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerJudgement {
    /// The content digests to the `messageDigest` the signature covers.
    pub content_intact: bool,
    /// Whether the signature verifies, and why not.
    pub signature: Result<(), CmsError>,
}

impl SignedData<'_> {
    /// Verify the signerInfo against `signer_spki`, the signer
    /// certificate's key, over the attached `eContent`: with signed
    /// attributes, `messageDigest` must equal the digest of the
    /// content and the signature must cover the attributes (RFC 5652
    /// sec.5.4); without them, the signature covers the content.
    ///
    /// # Errors
    /// [`CmsError::DetachedContent`] when no `eContent` is attached;
    /// [`CmsError::SignerHashMismatch`] when `messageDigest` binds
    /// other content; [`CmsError::BadSignerKey`],
    /// [`CmsError::SignatureKeyMismatch`] or [`CmsError::SignatureShape`]
    /// when the key or the value does not fit the scheme;
    /// [`CmsError::Rsa`] / [`CmsError::Ecdsa`] when the signature does
    /// not verify.
    pub fn verify(&self, signer_spki: SpkiDer<'_>) -> Result<(), CmsError> {
        let econtent = self.econtent_der.ok_or(CmsError::DetachedContent)?;
        self.verify_content(signer_spki, econtent)
    }

    /// Verify a detached `SignedData` against `content`, the data the
    /// caller holds outside the structure (RFC 5652 sec.5.2). The
    /// checks are those of [`Self::verify`].
    ///
    /// # Errors
    /// [`CmsError::AttachedContent`] when the structure carries its
    /// own `eContent`; otherwise as for [`Self::verify`].
    pub fn verify_detached(
        &self,
        signer_spki: SpkiDer<'_>,
        content: &[u8],
    ) -> Result<(), CmsError> {
        if self.econtent_der.is_some() {
            return Err(CmsError::AttachedContent);
        }
        self.verify_content(signer_spki, content)
    }

    /// The two independent facts of the signerInfo against `content`,
    /// the detached content, or the attached `eContent` when `None`:
    /// whether the content is the one signed, and whether the
    /// signature verifies under `signer_spki`.
    ///
    /// The content is the one signed when `messageDigest` equals its
    /// digest under the digest algorithm (RFC 5652 sec.11.2); without
    /// signed attributes the signature covers the content itself, so
    /// the two facts coincide. Content supplied for a structure that
    /// carries its own, or none for one that does not, is not the one
    /// signed.
    #[must_use]
    pub fn judge(&self, signer_spki: SpkiDer<'_>, content: Option<&[u8]>) -> SignerJudgement {
        let content = match (content, self.econtent_der) {
            (Some(detached), None) => Some(detached),
            (None, Some(attached)) => Some(attached),
            (Some(_), Some(_)) | (None, None) => None,
        };
        match &self.signer.signed {
            SignedOver::Attributes {
                der,
                message_digest,
                ..
            } => SignerJudgement {
                content_intact: content.is_some_and(|content| {
                    self.signer.digest_algorithm.digest(content).as_slice() == *message_digest
                }),
                signature: self.signer.verify_over(signer_spki, der),
            },
            SignedOver::Content => {
                let signature = content.map_or(Err(CmsError::DetachedContent), |content| {
                    self.signer.verify_over(signer_spki, content)
                });
                SignerJudgement {
                    content_intact: signature.is_ok(),
                    signature,
                }
            }
        }
    }

    /// The `messageDigest` binding of `content`, then the signature
    /// over the attributes or, without them, over `content`.
    fn verify_content(&self, signer_spki: SpkiDer<'_>, content: &[u8]) -> Result<(), CmsError> {
        match &self.signer.signed {
            SignedOver::Attributes {
                der,
                message_digest,
                ..
            } => {
                if self.signer.digest_algorithm.digest(content).as_slice() != *message_digest {
                    return Err(CmsError::SignerHashMismatch);
                }
                self.signer.verify_over(signer_spki, der)
            }
            SignedOver::Content => self.signer.verify_over(signer_spki, content),
        }
    }
}

impl SignerInfo<'_> {
    /// Verify the signature value over `payload` under the signer's
    /// scheme, after checking that the key fits the scheme and the
    /// value fits the key.
    fn verify_over(&self, signer_spki: SpkiDer<'_>, payload: &[u8]) -> Result<(), CmsError> {
        match (self.signature_scheme, signer_spki.algorithm()) {
            (SignatureScheme::RsaPkcs1, PublicKeyAlgorithm::Rsa { .. }) => {
                let key =
                    extract_rsa_public_key(signer_spki.as_der()).ok_or(CmsError::BadSignerKey)?;
                // RFC 8017 sec.8.2.2 step 1: the signature is exactly
                // the modulus length.
                if self.signature.len() != key.modulus.byte_len() {
                    return Err(CmsError::SignatureShape);
                }
                rsa_verify_with_hash(&RsaVerifyInput {
                    key: &key,
                    hash: self.digest_algorithm,
                    payload,
                    signature: self.signature,
                })
            }
            (
                SignatureScheme::Ecdsa,
                PublicKeyAlgorithm::Ec(EcCurve::Secp256r1 | EcCurve::Secp384r1),
            ) => {
                let (curve, pubkey) =
                    ecdsa::extract_ec_pubkey(signer_spki.as_der()).ok_or(CmsError::BadSignerKey)?;
                let digest = self.digest_algorithm.digest(payload);
                let sig = Signature::<EcdsaDer>::new(self.signature.to_vec());
                ecdsa::verify_prehashed(curve, &pubkey, &sig, &digest).map_err(
                    |error| match error {
                        EcdsaError::BadSignature | EcdsaError::SigOutOfRange => {
                            CmsError::SignatureShape
                        }
                        EcdsaError::BadModulus
                        | EcdsaError::BadPublicKey
                        | EcdsaError::NotInvertible
                        | EcdsaError::VerifyFailed => CmsError::Ecdsa(error),
                    },
                )
            }
            (SignatureScheme::RsaPkcs1, PublicKeyAlgorithm::Ec(_))
            | (SignatureScheme::Ecdsa, PublicKeyAlgorithm::Rsa { .. }) => {
                Err(CmsError::SignatureKeyMismatch)
            }
            (_, PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other) => {
                Err(CmsError::BadSignerKey)
            }
        }
    }
}

/// RSA signature verification input.
struct RsaVerifyInput<'a> {
    /// RSA public key.
    key: &'a RsaPublicKey,
    /// Hash algorithm selected by CMS.
    hash: HashAlgorithm,
    /// Payload covered by the signature.
    payload: &'a [u8],
    /// Signature bytes.
    signature: &'a [u8],
}

/// Verify an RSASSA-PKCS1-v1_5 signature with a runtime-chosen
/// hash algorithm.
///
/// RFC 8017 §8.2.2 (RSASSA-PKCS1-V1_5-VERIFY). The
/// hash-algorithm-id step uses `HashAlgorithm` as a typed proxy
/// so the verify path cannot mismatch SHA-256 emsa with SHA-384
/// modulus padding etc.
fn rsa_verify_with_hash(input: &RsaVerifyInput<'_>) -> Result<(), CmsError> {
    // The hash-algorithm marker comes from the BER
    // `signatureAlgorithm` OID -- known only at runtime, so the
    // typed wrapper is built here. One allocation per signature
    // is well-amortised against a CMS verify's other cost
    // (modular exponentiation).
    let res = match input.hash {
        HashAlgorithm::Sha256 => {
            let sig = Signature::<RsaPkcs1Sha256>::new(input.signature.to_vec());
            input.key.verify_pkcs1v15_sha256(input.payload, &sig)
        }
        HashAlgorithm::Sha384 => {
            let sig = Signature::<RsaPkcs1Sha384>::new(input.signature.to_vec());
            verify_pkcs1v15_sha384(input.key, input.payload, &sig)
        }
        HashAlgorithm::Sha512 => {
            let sig = Signature::<RsaPkcs1Sha512>::new(input.signature.to_vec());
            verify_pkcs1v15_sha512(input.key, input.payload, &sig)
        }
    };
    res.map_err(CmsError::Rsa)
}
