// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Select a supported card operation from a refined digest and key profile.

use crate::{SignError, Signature, SigningKey};
use refineid_apdu::CardTransport;
use refineid_digest::{Sha2Digest, Sha256, Sha384, Sha512};

/// Key profile relevant to local card-side signing dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKeyProfile {
    /// RSA-3072 key (`allow_pss` mirrors the container capability).
    Rsa {
        /// Whether the selected container accepts PSS.
        allow_pss: bool,
    },
    /// NIST P-256 ECDSA key.
    EcP256,
    /// NIST P-384 ECDSA key.
    EcP384,
    /// Any other elliptic curve not served by local FINEID card signing.
    UnsupportedEc,
}

/// Padding requested by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    /// RSA PKCS#1 v1.5 or unpadded ECDSA.
    Default,
    /// RSA-PSS with a salt as long as the hash.
    Pss,
}

/// One legal combination of digest and card operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrehashedRequest {
    /// RsaPssSha256 operation.
    RsaPssSha256(Sha256),
    /// RsaPssSha384 operation.
    RsaPssSha384(Sha384),
    /// RsaPssSha512 operation.
    RsaPssSha512(Sha512),
    /// RsaPkcs1Sha256 operation.
    RsaPkcs1Sha256(Sha256),
    /// RsaPkcs1Sha384 operation.
    RsaPkcs1Sha384(Sha384),
    /// RsaPkcs1Sha512 operation.
    RsaPkcs1Sha512(Sha512),
    /// EcdsaP256Sha256 operation.
    EcdsaP256Sha256(Sha256),
    /// EcdsaP384Sha256 operation.
    EcdsaP384Sha256(Sha256),
    /// EcdsaP384Sha384 operation.
    EcdsaP384Sha384(Sha384),
}

/// Keep algorithm-specific signature checks intact up to the consumer's ABI.
pub enum CardSignature {
    /// RsaPssSha256 signature.
    RsaPssSha256(Signature<crate::RsaPssSha256>),
    /// RsaPssSha384 signature.
    RsaPssSha384(Signature<crate::RsaPssSha384>),
    /// RsaPssSha512 signature.
    RsaPssSha512(Signature<crate::RsaPssSha512>),
    /// RsaPkcs1Sha256 signature.
    RsaPkcs1Sha256(Signature<crate::RsaPkcs1Sha256>),
    /// RsaPkcs1Sha384 signature.
    RsaPkcs1Sha384(Signature<crate::RsaPkcs1Sha384>),
    /// RsaPkcs1Sha512 signature.
    RsaPkcs1Sha512(Signature<crate::RsaPkcs1Sha512>),
    /// EcdsaP256 signature.
    EcdsaP256(Signature<crate::EcdsaP256>),
    /// EcdsaP384 signature.
    EcdsaP384(Signature<crate::EcdsaP384>),
}
impl CardSignature {
    /// Encode once for an owning platform output buffer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::RsaPssSha256(value) => value.into_bytes(),
            Self::RsaPssSha384(value) => value.into_bytes(),
            Self::RsaPssSha512(value) => value.into_bytes(),
            Self::RsaPkcs1Sha256(value) => value.into_bytes(),
            Self::RsaPkcs1Sha384(value) => value.into_bytes(),
            Self::RsaPkcs1Sha512(value) => value.into_bytes(),
            Self::EcdsaP256(value) => value.into_bytes(),
            Self::EcdsaP384(value) => value.into_bytes(),
        }
    }
}
impl PrehashedRequest {
    /// Reject mismatched algorithms before opening or consuming a key session.
    #[must_use]
    pub const fn select(
        key: SigningKeyProfile,
        padding: Padding,
        digest: Sha2Digest,
    ) -> Option<Self> {
        use SigningKeyProfile::{EcP256, EcP384, Rsa, UnsupportedEc};
        Some(match (key, padding, digest) {
            (Rsa { allow_pss: true }, Padding::Pss, Sha2Digest::Sha256(d)) => Self::RsaPssSha256(d),
            (Rsa { allow_pss: true }, Padding::Pss, Sha2Digest::Sha384(d)) => Self::RsaPssSha384(d),
            (Rsa { allow_pss: true }, Padding::Pss, Sha2Digest::Sha512(d)) => Self::RsaPssSha512(d),
            (Rsa { .. }, Padding::Default, Sha2Digest::Sha256(d)) => Self::RsaPkcs1Sha256(d),
            (Rsa { .. }, Padding::Default, Sha2Digest::Sha384(d)) => Self::RsaPkcs1Sha384(d),
            (Rsa { .. }, Padding::Default, Sha2Digest::Sha512(d)) => Self::RsaPkcs1Sha512(d),
            (EcP256, Padding::Default, Sha2Digest::Sha256(d)) => Self::EcdsaP256Sha256(d),
            (EcP384, Padding::Default, Sha2Digest::Sha256(d)) => Self::EcdsaP384Sha256(d),
            (EcP384, Padding::Default, Sha2Digest::Sha384(d)) => Self::EcdsaP384Sha384(d),
            (_, _, Sha2Digest::Sha224(_))
            | (UnsupportedEc, _, _)
            | (_, Padding::Pss, _)
            | (EcP256 | EcP384, Padding::Default, _) => return None,
        })
    }

    /// Does this request select an RSA operation?
    #[must_use]
    pub const fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::RsaPssSha256(_)
                | Self::RsaPssSha384(_)
                | Self::RsaPssSha512(_)
                | Self::RsaPkcs1Sha256(_)
                | Self::RsaPkcs1Sha384(_)
                | Self::RsaPkcs1Sha512(_)
        )
    }

    /// Dispatch through the selected key, preserving the typed response.
    ///
    /// # Errors
    /// Return the original card or signature validation failure.
    pub fn execute<T: CardTransport>(
        self,
        key: SigningKey<'_, T>,
    ) -> Result<CardSignature, SignError<T::Error>> {
        match self {
            Self::RsaPssSha256(digest) => key
                .sign_prehashed_sha256_rsa_pss(digest)
                .map(CardSignature::RsaPssSha256),
            Self::RsaPssSha384(digest) => key
                .sign_prehashed_sha384_rsa_pss(digest)
                .map(CardSignature::RsaPssSha384),
            Self::RsaPssSha512(digest) => key
                .sign_prehashed_sha512_rsa_pss(digest)
                .map(CardSignature::RsaPssSha512),
            Self::RsaPkcs1Sha256(digest) => key
                .sign_prehashed_sha256_rsa(digest)
                .map(CardSignature::RsaPkcs1Sha256),
            Self::RsaPkcs1Sha384(digest) => key
                .sign_prehashed_sha384_rsa(digest)
                .map(CardSignature::RsaPkcs1Sha384),
            Self::RsaPkcs1Sha512(digest) => key
                .sign_prehashed_sha512_rsa(digest)
                .map(CardSignature::RsaPkcs1Sha512),
            Self::EcdsaP256Sha256(digest) => key
                .sign_prehashed_sha256_ecdsa_p256(digest)
                .map(CardSignature::EcdsaP256),
            Self::EcdsaP384Sha256(digest) => key
                .sign_prehashed_sha256_ecdsa(digest)
                .map(CardSignature::EcdsaP384),
            Self::EcdsaP384Sha384(digest) => key
                .sign_prehashed_sha384_ecdsa(digest)
                .map(CardSignature::EcdsaP384),
        }
    }
}

#[cfg(test)]
mod tests;
