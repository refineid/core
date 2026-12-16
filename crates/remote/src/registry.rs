// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};

use crate::error::RemoteOperationError;
use crate::signing::SHA224_LEN;

/// The closed public-key profile registry (RAPP v26.11.8 section 9.2).
///
/// The requester asserts the profile it expects; the phone independently
/// resolves the card certificate and refuses a mismatch before any PIN or
/// private-key command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteKeyProfile {
    /// ECDSA P-256.
    EcdsaP256,
    /// ECDSA P-384.
    EcdsaP384,
    /// RSA 2048-bit.
    Rsa2048,
    /// RSA 3072-bit.
    Rsa3072,
}

impl RemoteKeyProfile {
    /// The registered wire text of the profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ecdsa_p256",
            Self::EcdsaP384 => "ecdsa_p384",
            Self::Rsa2048 => "rsa_2048",
            Self::Rsa3072 => "rsa_3072",
        }
    }

    /// Parses a registered key profile.
    ///
    /// # Errors
    ///
    /// Fails on any name outside the closed registry.
    pub fn parse(name: &str) -> Result<Self, RemoteOperationError> {
        match name {
            "ecdsa_p256" => Ok(Self::EcdsaP256),
            "ecdsa_p384" => Ok(Self::EcdsaP384),
            "rsa_2048" => Ok(Self::Rsa2048),
            "rsa_3072" => Ok(Self::Rsa3072),
            _ => Err(RemoteOperationError::UnknownName),
        }
    }
}

/// The closed signature-algorithm registry (RAPP section 13.2.1). A digest
/// family alone is insufficient: PKCS #1, PSS, and ECDSA are distinct card
/// commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteSignatureAlgorithm {
    /// ECDSA over a SHA-224 digest.
    EcdsaSha224,
    /// ECDSA over a SHA-256 digest.
    EcdsaSha256,
    /// ECDSA over a SHA-384 digest.
    EcdsaSha384,
    /// ECDSA over a SHA-512 digest.
    EcdsaSha512,
    /// RSASSA-PKCS1-v1_5 over a SHA-256 digest.
    RsaPkcs1Sha256,
    /// RSASSA-PKCS1-v1_5 over a SHA-384 digest.
    RsaPkcs1Sha384,
    /// RSASSA-PKCS1-v1_5 over a SHA-512 digest.
    RsaPkcs1Sha512,
    /// RSASSA-PSS over a SHA-256 digest.
    RsaPssSha256,
}

impl RemoteSignatureAlgorithm {
    /// The registered wire text of the algorithm.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EcdsaSha224 => "ecdsa_sha224",
            Self::EcdsaSha256 => "ecdsa_sha256",
            Self::EcdsaSha384 => "ecdsa_sha384",
            Self::EcdsaSha512 => "ecdsa_sha512",
            Self::RsaPkcs1Sha256 => "rsa_pkcs1_sha256",
            Self::RsaPkcs1Sha384 => "rsa_pkcs1_sha384",
            Self::RsaPkcs1Sha512 => "rsa_pkcs1_sha512",
            Self::RsaPssSha256 => "rsa_pss_sha256",
        }
    }

    /// Parses a registered algorithm.
    ///
    /// # Errors
    ///
    /// Fails on any name outside the closed registry.
    pub fn parse(name: &str) -> Result<Self, RemoteOperationError> {
        match name {
            "ecdsa_sha224" => Ok(Self::EcdsaSha224),
            "ecdsa_sha256" => Ok(Self::EcdsaSha256),
            "ecdsa_sha384" => Ok(Self::EcdsaSha384),
            "ecdsa_sha512" => Ok(Self::EcdsaSha512),
            "rsa_pkcs1_sha256" => Ok(Self::RsaPkcs1Sha256),
            "rsa_pkcs1_sha384" => Ok(Self::RsaPkcs1Sha384),
            "rsa_pkcs1_sha512" => Ok(Self::RsaPkcs1Sha512),
            "rsa_pss_sha256" => Ok(Self::RsaPssSha256),
            _ => Err(RemoteOperationError::UnknownName),
        }
    }

    /// The exact digest length the algorithm requires.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::EcdsaSha224 => SHA224_LEN,
            Self::EcdsaSha256 | Self::RsaPkcs1Sha256 | Self::RsaPssSha256 => SHA256_LEN,
            Self::EcdsaSha384 | Self::RsaPkcs1Sha384 => SHA384_LEN,
            Self::EcdsaSha512 | Self::RsaPkcs1Sha512 => SHA512_LEN,
        }
    }

    /// Whether the algorithm is registered for the key profile.
    #[must_use]
    pub const fn supports(self, profile: RemoteKeyProfile) -> bool {
        matches!(
            (self, profile),
            (
                Self::EcdsaSha224 | Self::EcdsaSha256 | Self::EcdsaSha384 | Self::EcdsaSha512,
                RemoteKeyProfile::EcdsaP256 | RemoteKeyProfile::EcdsaP384
            ) | (
                Self::RsaPkcs1Sha256
                    | Self::RsaPkcs1Sha384
                    | Self::RsaPkcs1Sha512
                    | Self::RsaPssSha256,
                RemoteKeyProfile::Rsa2048 | RemoteKeyProfile::Rsa3072
            )
        )
    }
}
