// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! X.509 TBS, message, and prehashed-digest signature verification.

use super::algorithm::{
    MessageSignatureAlgorithm, SignatureAlgorithm,
    extract_rsa_pss_public_key_with_absent_parameters, extract_rsa_public_key,
};
use super::error::SignatureOctets;
use super::spki::SpkiDer;
use crate::container::{
    EcdsaDer, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256, Signature,
};
use crate::ecdsa::{EcdsaError, extract_ec_pubkey, verify_prehashed};
use crate::oid::Oid;
use crate::rsa::{RsaVerifyError, verify_pkcs1v15_sha384, verify_pkcs1v15_sha512};

/// Outcome of a signature verification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Algorithm OID isn't one this codec implements.
    /// Supported: RSA-PKCS1v15 SHA-256/384/512 and ECDSA over the
    /// named curves P-256 and P-384 with SHA-256 / SHA-384 /
    /// SHA-512.
    Unsupported(SignatureAlgorithm),
    /// Issuer's SPKI didn't parse as the expected key type for
    /// the chosen signature algorithm (RSA SPKI when the sig
    /// alg is RSA-*, EC SPKI when the sig alg is ECDSA-*).
    BadIssuerKey,
    /// Underlying RSA verifier rejected the signature.
    Rsa(RsaVerifyError),
    /// Underlying ECDSA verifier rejected the signature.
    Ecdsa(EcdsaError),
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported(a) => write!(f, "unsupported signature algorithm: {}", a.label()),
            Self::BadIssuerKey => write!(f, "issuer SPKI shape doesn't match the signature alg"),
            Self::Rsa(e) => write!(f, "RSA verify: {e}"),
            Self::Ecdsa(e) => write!(f, "ECDSA verify: {e}"),
        }
    }
}

impl core::error::Error for VerifyError {}

/// Why [`SpkiDer::verify_digest_signature`] accepted no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestCheckError {
    /// The check cannot run: the key is not of the algorithm's kind or
    /// does not decode, or the digest is not the hash's length.
    Refused,
    /// The signature is not one the key made over the digest.
    DoesNotVerify,
}

impl core::fmt::Display for DigestCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused => write!(f, "digest signature check refused"),
            Self::DoesNotVerify => write!(f, "digest signature does not verify"),
        }
    }
}

impl core::error::Error for DigestCheckError {}

/// Inputs needed to verify one TBS signature.
pub struct TbsSignature<'a> {
    /// DER bytes covered by the signature.
    pub tbs_der: &'a [u8],
    /// Signature algorithm OID.
    pub signature_alg_oid: Oid<'a>,
    /// The signature octets.
    pub signature_bits: SignatureOctets<'a>,
    /// Issuer `SubjectPublicKeyInfo`.
    pub issuer_spki: SpkiDer<'a>,
}

/// Verify a signature against a TBS body.
///
/// `signature_bits` is the raw signature, `signature_alg_oid`
/// picks the verifier, and the issuer's `issuer_spki` gives the
/// public key. Used for cert chain, CRL,
/// and basic-OCSP-response verification.
///
/// # Errors
/// [`VerifyError`] variants as listed; implements RSASSA-PKCS1-v1_5 and
/// ECDSA over SHA-256, SHA-384, and SHA-512.
pub fn verify_tbs_signature(
    TbsSignature {
        tbs_der,
        signature_alg_oid,
        signature_bits,
        issuer_spki,
    }: TbsSignature<'_>,
) -> Result<(), VerifyError> {
    use sha2::{Digest as _, Sha256, Sha384, Sha512};
    let alg = SignatureAlgorithm::from_oid(signature_alg_oid);
    match alg {
        SignatureAlgorithm::Sha256WithRsa => {
            let k =
                extract_rsa_public_key(issuer_spki.as_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = Signature::<RsaPkcs1Sha256>::new(signature_bits.as_bytes().to_vec());
            k.verify_pkcs1v15_sha256(tbs_der, &sig)
                .map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::Sha384WithRsa => {
            let k =
                extract_rsa_public_key(issuer_spki.as_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = Signature::<RsaPkcs1Sha384>::new(signature_bits.as_bytes().to_vec());
            verify_pkcs1v15_sha384(&k, tbs_der, &sig).map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::Sha512WithRsa => {
            let k =
                extract_rsa_public_key(issuer_spki.as_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = Signature::<RsaPkcs1Sha512>::new(signature_bits.as_bytes().to_vec());
            verify_pkcs1v15_sha512(&k, tbs_der, &sig).map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::EcdsaWithSha256
        | SignatureAlgorithm::EcdsaWithSha384
        | SignatureAlgorithm::EcdsaWithSha512 => {
            let (curve, pubkey) =
                extract_ec_pubkey(issuer_spki.as_der()).ok_or(VerifyError::BadIssuerKey)?;
            // Caller picks the hash via the signature-alg OID;
            // we feed `verify_prehashed` the digest of the TBS
            // bytes under that hash. Only the three ECDSA
            // variants reach this arm, so the hash choice needs
            // no RSA cases.
            let digest: Vec<u8> = if alg == SignatureAlgorithm::EcdsaWithSha256 {
                Sha256::digest(tbs_der).to_vec()
            } else if alg == SignatureAlgorithm::EcdsaWithSha384 {
                Sha384::digest(tbs_der).to_vec()
            } else {
                Sha512::digest(tbs_der).to_vec()
            };
            let sig = Signature::<EcdsaDer>::new(signature_bits.as_bytes().to_vec());
            verify_prehashed(curve, &pubkey, &sig, &digest).map_err(VerifyError::Ecdsa)
        }
        SignatureAlgorithm::Other => Err(VerifyError::Unsupported(alg)),
    }
}

impl SpkiDer<'_> {
    /// Verify a signature made over an already-computed `digest` under a
    /// strictly selected external signature profile.
    ///
    /// Used when a remote signer (such as a card or phone) signs a
    /// precomputed digest on behalf of the host and the host checks the
    /// returned signature against the signer's cached certificate before
    /// handing it on.
    ///
    /// # Errors
    /// [`DigestCheckError::Refused`] when the check cannot run (key kind
    /// mismatch, undecodable key, or digest width mismatch).
    /// [`DigestCheckError::DoesNotVerify`] when the signature was not made
    /// by this key over `digest`.
    pub fn verify_digest_signature(
        self,
        algorithm: MessageSignatureAlgorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), DigestCheckError> {
        use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};

        let digest_len = match algorithm {
            MessageSignatureAlgorithm::RsaPkcs1Sha256
            | MessageSignatureAlgorithm::RsaPssSha256
            | MessageSignatureAlgorithm::EcdsaSha256Raw => SHA256_LEN,
            MessageSignatureAlgorithm::RsaPkcs1Sha384
            | MessageSignatureAlgorithm::EcdsaSha384Raw => SHA384_LEN,
            MessageSignatureAlgorithm::RsaPkcs1Sha512
            | MessageSignatureAlgorithm::EcdsaSha512Raw => SHA512_LEN,
        };
        if digest.len() != digest_len {
            return Err(DigestCheckError::Refused);
        }
        let rsa_key = || extract_rsa_public_key(self.der).ok_or(DigestCheckError::Refused);
        let rsa_outcome = |result: Result<(), RsaVerifyError>| {
            result.map_err(|error| match error {
                RsaVerifyError::BadModulus => DigestCheckError::Refused,
                RsaVerifyError::BadDigest
                | RsaVerifyError::BadDigestInfo
                | RsaVerifyError::BadPadding
                | RsaVerifyError::SignatureOutOfRange => DigestCheckError::DoesNotVerify,
            })
        };
        match algorithm {
            MessageSignatureAlgorithm::RsaPkcs1Sha256 => {
                let digest: &[u8; SHA256_LEN] =
                    digest.try_into().map_err(|_| DigestCheckError::Refused)?;
                rsa_outcome(rsa_key()?.verify_pkcs1v15_sha256_digest(
                    digest,
                    &Signature::<RsaPkcs1Sha256>::new(signature.to_vec()),
                ))
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha384 => {
                let digest: &[u8; SHA384_LEN] =
                    digest.try_into().map_err(|_| DigestCheckError::Refused)?;
                rsa_outcome(rsa_key()?.verify_pkcs1v15_sha384_digest(
                    digest,
                    &Signature::<RsaPkcs1Sha384>::new(signature.to_vec()),
                ))
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha512 => {
                let digest: &[u8; SHA512_LEN] =
                    digest.try_into().map_err(|_| DigestCheckError::Refused)?;
                rsa_outcome(rsa_key()?.verify_pkcs1v15_sha512_digest(
                    digest,
                    &Signature::<RsaPkcs1Sha512>::new(signature.to_vec()),
                ))
            }
            MessageSignatureAlgorithm::RsaPssSha256 => {
                let key = extract_rsa_public_key(self.der)
                    .or_else(|| extract_rsa_pss_public_key_with_absent_parameters(self.der))
                    .ok_or(DigestCheckError::Refused)?;
                rsa_outcome(key.verify_pss_sha256_digest(
                    digest,
                    &Signature::<RsaPssSha256>::new(signature.to_vec()),
                ))
            }
            MessageSignatureAlgorithm::EcdsaSha256Raw
            | MessageSignatureAlgorithm::EcdsaSha384Raw
            | MessageSignatureAlgorithm::EcdsaSha512Raw => {
                self.verify_ecdsa_digest_signature(digest, signature)
            }
        }
    }

    /// Verify a raw-concatenation (`r || s`) ECDSA signature over an
    /// already-computed digest against this SPKI's elliptic-curve public key.
    ///
    /// Takes no hash algorithm and names no curve: the curve comes solely
    /// from the SPKI itself, and `digest` is verified at its byte length
    /// (any registered SHA-2 digest length: 28, 32, 48, or 64 bytes — for
    /// example a 48-byte digest signed by a P-256 key, or a 32-byte digest
    /// signed by a P-384 key).
    ///
    /// # Errors
    /// [`DigestCheckError::Refused`] when the SPKI is not a supported EC
    /// public key or `digest` does not have a supported digest length.
    /// [`DigestCheckError::DoesNotVerify`] when `signature` does not verify
    /// under this key over `digest`.
    pub fn verify_ecdsa_digest_signature(
        self,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), DigestCheckError> {
        use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};
        const SHA224_LEN: usize = 28;

        if !matches!(
            digest.len(),
            SHA224_LEN | SHA256_LEN | SHA384_LEN | SHA512_LEN
        ) {
            return Err(DigestCheckError::Refused);
        }
        let (curve, public_key) = extract_ec_pubkey(self.der).ok_or(DigestCheckError::Refused)?;
        if signature.len() != curve.raw_signature_len() {
            return Err(DigestCheckError::DoesNotVerify);
        }
        let signature = Signature::<EcdsaDer>::from_raw_concatenation(signature)
            .map_err(|_| DigestCheckError::DoesNotVerify)?;
        verify_prehashed(curve, &public_key, &signature, digest).map_err(|error| match error {
            EcdsaError::BadModulus | EcdsaError::BadPublicKey => DigestCheckError::Refused,
            EcdsaError::BadSignature
            | EcdsaError::NotInvertible
            | EcdsaError::SigOutOfRange
            | EcdsaError::VerifyFailed => DigestCheckError::DoesNotVerify,
        })
    }

    /// Verify a message signature under a strictly selected external
    /// signature profile.
    ///
    /// RSA signatures use their native byte representation. ECDSA
    /// signatures use `XMLDSig`'s fixed-width `r || s` form and are
    /// converted to DER internally before verification.
    ///
    /// # Errors
    /// [`VerifyError`] when the key does not match the selected profile,
    /// the signature encoding is malformed, or verification fails.
    pub fn verify_message_signature(
        self,
        algorithm: MessageSignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        use sha2::{Digest as _, Sha256, Sha384, Sha512};

        match algorithm {
            MessageSignatureAlgorithm::RsaPkcs1Sha256 => {
                let key = extract_rsa_public_key(self.der).ok_or(VerifyError::BadIssuerKey)?;
                key.verify_pkcs1v15_sha256(
                    message,
                    &Signature::<RsaPkcs1Sha256>::new(signature.to_vec()),
                )
                .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha384 => {
                let key = extract_rsa_public_key(self.der).ok_or(VerifyError::BadIssuerKey)?;
                key.verify_pkcs1v15_sha384(
                    message,
                    &Signature::<RsaPkcs1Sha384>::new(signature.to_vec()),
                )
                .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha512 => {
                let key = extract_rsa_public_key(self.der).ok_or(VerifyError::BadIssuerKey)?;
                key.verify_pkcs1v15_sha512(
                    message,
                    &Signature::<RsaPkcs1Sha512>::new(signature.to_vec()),
                )
                .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPssSha256 => {
                let key = extract_rsa_public_key(self.der)
                    .or_else(|| extract_rsa_pss_public_key_with_absent_parameters(self.der))
                    .ok_or(VerifyError::BadIssuerKey)?;
                key.verify_pss_sha256(message, &Signature::<RsaPssSha256>::new(signature.to_vec()))
                    .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::EcdsaSha256Raw
            | MessageSignatureAlgorithm::EcdsaSha384Raw
            | MessageSignatureAlgorithm::EcdsaSha512Raw => {
                let (curve, public_key) =
                    extract_ec_pubkey(self.der).ok_or(VerifyError::BadIssuerKey)?;
                let expected_raw_len = public_key
                    .len()
                    .checked_sub(1)
                    .ok_or(VerifyError::BadIssuerKey)?;
                if signature.len() != expected_raw_len {
                    return Err(VerifyError::Ecdsa(EcdsaError::BadSignature));
                }
                // Only the three raw-ECDSA profiles reach this
                // arm, so the hash choice needs no RSA cases.
                let digest = if algorithm == MessageSignatureAlgorithm::EcdsaSha256Raw {
                    Sha256::digest(message).to_vec()
                } else if algorithm == MessageSignatureAlgorithm::EcdsaSha384Raw {
                    Sha384::digest(message).to_vec()
                } else {
                    Sha512::digest(message).to_vec()
                };
                let signature = Signature::<EcdsaDer>::from_raw_concatenation(signature)
                    .map_err(VerifyError::Ecdsa)?;
                verify_prehashed(curve, &public_key, &signature, &digest)
                    .map_err(VerifyError::Ecdsa)
            }
        }
    }
}
