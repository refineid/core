// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! X.509 TBS, message, and prehashed-digest signature verification.

use refineid_digest::{Sha2Digest, Sha256, Sha384, Sha512, UnnamedDigest};

use super::algorithm::{
    MessageSignatureAlgorithm, SignatureAlgorithm,
    extract_rsa_pss_public_key_with_absent_parameters, extract_rsa_public_key,
};
use super::error::{SignatureOctets, SignedMessage, UnvalidatedSignature};
use super::spki::SpkiDer;
use crate::container::{
    EcdsaDer, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256, Signature,
};
use crate::ecdsa::{EcdsaDigest, EcdsaError, extract_ec_pubkey, verify_prehashed};
use crate::oid::Oid;
use crate::rsa::{RsaPublicKey, RsaVerifyError, verify_pkcs1v15_sha384, verify_pkcs1v15_sha512};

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
    /// does not decode.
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

/// A precomputed digest paired with the external signature profile under
/// which [`SpkiDer::verify_digest_signature`] verifies it.
///
/// Every variant binds the signature profile directly to its exact nominal
/// digest type, making mismatched algorithm-and-digest-length pairs
/// unrepresentable at compile time. The named ECDSA variants match the
/// closed browser/document SHA-256/384/512 verification set (SHA-224 is
/// excluded from the named profile and admitted only via
/// [`Self::EcdsaRaw`] / [`SpkiDer::verify_ecdsa_digest_signature`]).
/// ECDSA variants carry the hash or registered length alone -- never an
/// elliptic curve, which is determined solely by the verifying [`SpkiDer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiableDigest {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256(Sha256),
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RsaPkcs1Sha384(Sha384),
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RsaPkcs1Sha512(Sha512),
    /// Fixed RSASSA-PSS with SHA-256, MGF1-SHA-256, and 32-byte salt.
    RsaPssSha256(Sha256),
    /// ECDSA raw `r || s` over an explicitly named SHA-256 digest.
    EcdsaSha256(Sha256),
    /// ECDSA raw `r || s` over an explicitly named SHA-384 digest.
    EcdsaSha384(Sha384),
    /// ECDSA raw `r || s` over an explicitly named SHA-512 digest.
    EcdsaSha512(Sha512),
    /// ECDSA raw `r || s` over an unnamed digest of registered length
    /// (28, 32, 48, or 64 bytes).
    EcdsaRaw(UnnamedDigest),
}

/// Check that an unvalidated RSA signature has the exact modulus width of
/// `key` before copying it into a typed [`Signature`], avoiding unbounded
/// heap allocation on oversized malformed signatures (RFC 8017 section 8.2.2
/// step 1).
fn checked_rsa_signature<Alg>(
    key: &RsaPublicKey,
    signature: &[u8],
) -> Result<Signature<Alg>, RsaVerifyError> {
    if signature.len() != key.modulus.byte_len() {
        return Err(RsaVerifyError::SignatureOutOfRange);
    }
    Ok(Signature::<Alg>::new(signature.to_vec()))
}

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
    let alg = SignatureAlgorithm::from_oid(signature_alg_oid);
    match alg {
        SignatureAlgorithm::Sha256WithRsa => {
            let k =
                extract_rsa_public_key(&issuer_spki.to_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = checked_rsa_signature::<RsaPkcs1Sha256>(&k, signature_bits.as_bytes())
                .map_err(VerifyError::Rsa)?;
            k.verify_pkcs1v15_sha256(tbs_der, &sig)
                .map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::Sha384WithRsa => {
            let k =
                extract_rsa_public_key(&issuer_spki.to_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = checked_rsa_signature::<RsaPkcs1Sha384>(&k, signature_bits.as_bytes())
                .map_err(VerifyError::Rsa)?;
            verify_pkcs1v15_sha384(&k, tbs_der, &sig).map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::Sha512WithRsa => {
            let k =
                extract_rsa_public_key(&issuer_spki.to_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = checked_rsa_signature::<RsaPkcs1Sha512>(&k, signature_bits.as_bytes())
                .map_err(VerifyError::Rsa)?;
            verify_pkcs1v15_sha512(&k, tbs_der, &sig).map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::EcdsaWithSha256
        | SignatureAlgorithm::EcdsaWithSha384
        | SignatureAlgorithm::EcdsaWithSha512 => {
            let (curve, pubkey) =
                extract_ec_pubkey(&issuer_spki.to_der()).ok_or(VerifyError::BadIssuerKey)?;
            let digest = if alg == SignatureAlgorithm::EcdsaWithSha256 {
                Sha2Digest::Sha256(Sha256::of(tbs_der))
            } else if alg == SignatureAlgorithm::EcdsaWithSha384 {
                Sha2Digest::Sha384(Sha384::of(tbs_der))
            } else {
                Sha2Digest::Sha512(Sha512::of(tbs_der))
            };
            let sig = Signature::<EcdsaDer>::new(signature_bits.as_bytes().to_vec());
            verify_prehashed(curve, &pubkey, &sig, EcdsaDigest::from(digest))
                .map_err(VerifyError::Ecdsa)
        }
        SignatureAlgorithm::Other => Err(VerifyError::Unsupported(alg)),
    }
}

/// Shared ECDSA raw `r || s` prehash verification core for validated
/// ECDSA digests against a typed [`SpkiDer`].
fn verify_ecdsa_digest(
    spki: SpkiDer<'_>,
    digest: EcdsaDigest<'_>,
    signature: UnvalidatedSignature<'_>,
) -> Result<(), DigestCheckError> {
    let (curve, public_key) = extract_ec_pubkey(&spki.to_der()).ok_or(DigestCheckError::Refused)?;
    if signature.len() != curve.raw_signature_len() {
        return Err(DigestCheckError::DoesNotVerify);
    }
    let signature = Signature::<EcdsaDer>::from_raw_concatenation(signature.as_bytes())
        .map_err(|_| DigestCheckError::DoesNotVerify)?;
    verify_prehashed(curve, &public_key, &signature, digest).map_err(|error| match error {
        EcdsaError::BadPublicKey => DigestCheckError::Refused,
        EcdsaError::BadSignature | EcdsaError::SigOutOfRange | EcdsaError::VerifyFailed => {
            DigestCheckError::DoesNotVerify
        }
    })
}

impl SpkiDer<'_> {
    /// Verify a signature made over a typed precomputed [`VerifiableDigest`].
    ///
    /// Used when a remote signer (such as a card or phone) signs a
    /// precomputed digest on behalf of the host and the host checks the
    /// returned signature against the signer's cached certificate before
    /// handing it on.
    ///
    /// # Errors
    /// [`DigestCheckError::Refused`] when the check cannot run (key kind
    /// mismatch or undecodable key).
    /// [`DigestCheckError::DoesNotVerify`] when `signature` was not made by
    /// this key over `digest`.
    pub fn verify_digest_signature(
        self,
        digest: VerifiableDigest,
        signature: UnvalidatedSignature<'_>,
    ) -> Result<(), DigestCheckError> {
        let rsa_key = || extract_rsa_public_key(&self.to_der()).ok_or(DigestCheckError::Refused);
        let rsa_outcome = |result: Result<(), RsaVerifyError>| {
            result.map_err(|error| match error {
                RsaVerifyError::BadModulus => DigestCheckError::Refused,
                RsaVerifyError::BadDigest
                | RsaVerifyError::BadDigestInfo
                | RsaVerifyError::BadPadding
                | RsaVerifyError::SignatureOutOfRange => DigestCheckError::DoesNotVerify,
            })
        };
        match digest {
            VerifiableDigest::RsaPkcs1Sha256(digest) => {
                let key = rsa_key()?;
                rsa_outcome(
                    checked_rsa_signature::<RsaPkcs1Sha256>(&key, signature.as_bytes())
                        .and_then(|sig| key.verify_pkcs1v15_sha256_digest(digest, &sig)),
                )
            }
            VerifiableDigest::RsaPkcs1Sha384(digest) => {
                let key = rsa_key()?;
                rsa_outcome(
                    checked_rsa_signature::<RsaPkcs1Sha384>(&key, signature.as_bytes())
                        .and_then(|sig| key.verify_pkcs1v15_sha384_digest(digest, &sig)),
                )
            }
            VerifiableDigest::RsaPkcs1Sha512(digest) => {
                let key = rsa_key()?;
                rsa_outcome(
                    checked_rsa_signature::<RsaPkcs1Sha512>(&key, signature.as_bytes())
                        .and_then(|sig| key.verify_pkcs1v15_sha512_digest(digest, &sig)),
                )
            }
            VerifiableDigest::RsaPssSha256(digest) => {
                let key = extract_rsa_public_key(&self.to_der())
                    .or_else(|| extract_rsa_pss_public_key_with_absent_parameters(&self.to_der()))
                    .ok_or(DigestCheckError::Refused)?;
                rsa_outcome(
                    checked_rsa_signature::<RsaPssSha256>(&key, signature.as_bytes())
                        .and_then(|sig| key.verify_pss_sha256_digest(digest, &sig)),
                )
            }
            VerifiableDigest::EcdsaSha256(digest) => {
                verify_ecdsa_digest(self, EcdsaDigest::Sha256(digest), signature)
            }
            VerifiableDigest::EcdsaSha384(digest) => {
                verify_ecdsa_digest(self, EcdsaDigest::Sha384(digest), signature)
            }
            VerifiableDigest::EcdsaSha512(digest) => {
                verify_ecdsa_digest(self, EcdsaDigest::Sha512(digest), signature)
            }
            VerifiableDigest::EcdsaRaw(digest) => {
                self.verify_ecdsa_digest_signature(digest, signature)
            }
        }
    }

    /// Verify a raw-concatenation (`r || s`) ECDSA signature over a validated
    /// unnamed precomputed digest ([`UnnamedDigest`]) against this SPKI's
    /// elliptic-curve public key.
    ///
    /// Takes no hash algorithm and names no curve: the curve comes solely
    /// from the SPKI itself, and `digest` is verified at its registered byte
    /// length (28, 32, 48, or 64 bytes -- for example a 48-byte digest signed
    /// by a P-256 key, or a 32-byte digest signed by a P-384 key).
    ///
    /// # Errors
    /// [`DigestCheckError::Refused`] when the SPKI is not a supported EC
    /// public key.
    /// [`DigestCheckError::DoesNotVerify`] when `signature` does not verify
    /// under this key over `digest`.
    pub fn verify_ecdsa_digest_signature(
        self,
        digest: UnnamedDigest,
        signature: UnvalidatedSignature<'_>,
    ) -> Result<(), DigestCheckError> {
        verify_ecdsa_digest(self, EcdsaDigest::Unnamed(digest), signature)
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
        message: SignedMessage<'_>,
        signature: UnvalidatedSignature<'_>,
    ) -> Result<(), VerifyError> {
        let message_bytes = message.as_bytes();
        match algorithm {
            MessageSignatureAlgorithm::RsaPkcs1Sha256 => {
                let key =
                    extract_rsa_public_key(&self.to_der()).ok_or(VerifyError::BadIssuerKey)?;
                let sig = checked_rsa_signature::<RsaPkcs1Sha256>(&key, signature.as_bytes())
                    .map_err(VerifyError::Rsa)?;
                key.verify_pkcs1v15_sha256(message_bytes, &sig)
                    .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha384 => {
                let key =
                    extract_rsa_public_key(&self.to_der()).ok_or(VerifyError::BadIssuerKey)?;
                let sig = checked_rsa_signature::<RsaPkcs1Sha384>(&key, signature.as_bytes())
                    .map_err(VerifyError::Rsa)?;
                key.verify_pkcs1v15_sha384(message_bytes, &sig)
                    .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha512 => {
                let key =
                    extract_rsa_public_key(&self.to_der()).ok_or(VerifyError::BadIssuerKey)?;
                let sig = checked_rsa_signature::<RsaPkcs1Sha512>(&key, signature.as_bytes())
                    .map_err(VerifyError::Rsa)?;
                key.verify_pkcs1v15_sha512(message_bytes, &sig)
                    .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPssSha256 => {
                let key = extract_rsa_public_key(&self.to_der())
                    .or_else(|| extract_rsa_pss_public_key_with_absent_parameters(&self.to_der()))
                    .ok_or(VerifyError::BadIssuerKey)?;
                let sig = checked_rsa_signature::<RsaPssSha256>(&key, signature.as_bytes())
                    .map_err(VerifyError::Rsa)?;
                key.verify_pss_sha256(message_bytes, &sig)
                    .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::EcdsaSha256Raw
            | MessageSignatureAlgorithm::EcdsaSha384Raw
            | MessageSignatureAlgorithm::EcdsaSha512Raw => {
                let (curve, public_key) =
                    extract_ec_pubkey(&self.to_der()).ok_or(VerifyError::BadIssuerKey)?;
                let expected_raw_len = public_key
                    .len()
                    .checked_sub(1)
                    .ok_or(VerifyError::BadIssuerKey)?;
                if signature.len() != expected_raw_len {
                    return Err(VerifyError::Ecdsa(EcdsaError::BadSignature));
                }
                let digest = if algorithm == MessageSignatureAlgorithm::EcdsaSha256Raw {
                    Sha2Digest::Sha256(Sha256::of(message_bytes))
                } else if algorithm == MessageSignatureAlgorithm::EcdsaSha384Raw {
                    Sha2Digest::Sha384(Sha384::of(message_bytes))
                } else {
                    Sha2Digest::Sha512(Sha512::of(message_bytes))
                };
                let signature = Signature::<EcdsaDer>::from_raw_concatenation(signature.as_bytes())
                    .map_err(VerifyError::Ecdsa)?;
                verify_prehashed(curve, &public_key, &signature, EcdsaDigest::from(digest))
                    .map_err(VerifyError::Ecdsa)
            }
        }
    }
}
