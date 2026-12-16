// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};

use crate::error::RemoteOperationError;
use crate::registry::{RemoteKeyProfile, RemoteSignatureAlgorithm};

/// SHA-224 digest length in bytes (FIPS 180-4 section 1: a 224-bit digest).
pub const SHA224_LEN: usize = 28;

/// Hash algorithm explicitly named by a signature request.
///
/// Names a hash function alone, never a key profile, modulus size, or
/// elliptic curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestHash {
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl DigestHash {
    /// The exact digest length this hash produces, in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha224 => SHA224_LEN,
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
            Self::Sha512 => SHA512_LEN,
        }
    }

    /// The digest length as a typed [`DigestLength`].
    #[must_use]
    pub const fn digest_length(self) -> DigestLength {
        match self {
            Self::Sha224 => DigestLength::Bytes28,
            Self::Sha256 => DigestLength::Bytes32,
            Self::Sha384 => DigestLength::Bytes48,
            Self::Sha512 => DigestLength::Bytes64,
        }
    }
}

/// Registered byte length of a pre-hashed digest whose hash algorithm was
/// not named by the caller (for example PKCS#11 `CKM_ECDSA`).
///
/// Carries a byte length only, never an inferred hash function and never
/// an elliptic curve: a 48-byte digest may be signed by a P-256 key as
/// well as a P-384 key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestLength {
    /// 28 bytes.
    Bytes28,
    /// 32 bytes.
    Bytes32,
    /// 48 bytes.
    Bytes48,
    /// 64 bytes.
    Bytes64,
}

impl DigestLength {
    /// Classifies a raw digest length in bytes.
    ///
    /// # Errors
    ///
    /// Fails with [`RemoteOperationError::UnsupportedDigestLength`] when
    /// `len` is not one of the registered digest lengths.
    pub const fn from_bytes(len: usize) -> Result<Self, RemoteOperationError> {
        match len {
            SHA224_LEN => Ok(Self::Bytes28),
            SHA256_LEN => Ok(Self::Bytes32),
            SHA384_LEN => Ok(Self::Bytes48),
            SHA512_LEN => Ok(Self::Bytes64),
            got => Err(RemoteOperationError::UnsupportedDigestLength { got }),
        }
    }

    /// The length in bytes.
    #[must_use]
    pub const fn as_bytes(self) -> usize {
        match self {
            Self::Bytes28 => SHA224_LEN,
            Self::Bytes32 => SHA256_LEN,
            Self::Bytes48 => SHA384_LEN,
            Self::Bytes64 => SHA512_LEN,
        }
    }
}

/// What a signature request knows about how a digest is to be signed,
/// carrying nothing about the key profile, modulus size, or curve.
///
/// Where the caller explicitly named a hash algorithm (PKCS#11
/// `CKM_RSA_PKCS` `DigestInfo`, RSA-PSS, or a document signing format),
/// the variant carries that [`DigestHash`]. Where the caller named no
/// hash (PKCS#11 `CKM_ECDSA`), the variant carries only the digest's
/// [`DigestLength`] as a length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureScheme {
    /// RSASSA-PKCS1-v1_5 over a digest whose hash algorithm was named.
    RsaPkcs1(DigestHash),
    /// RSASSA-PSS over a digest whose hash algorithm was named.
    RsaPss(DigestHash),
    /// ECDSA over a digest whose hash algorithm was explicitly named.
    /// Carries the hash alone, never a curve.
    EcdsaHashed(DigestHash),
    /// ECDSA over a raw digest whose hash algorithm was not named
    /// (for example PKCS#11 `CKM_ECDSA`). Carries only the digest's byte
    /// length, never an inferred hash and never a curve.
    EcdsaRaw(DigestLength),
}

impl SignatureScheme {
    /// Whether this scheme and hash combination is in the closed registry.
    #[must_use]
    pub const fn is_registered(self) -> bool {
        matches!(
            self,
            Self::RsaPkcs1(DigestHash::Sha256 | DigestHash::Sha384 | DigestHash::Sha512)
                | Self::RsaPss(DigestHash::Sha256)
                | Self::EcdsaHashed(_)
                | Self::EcdsaRaw(_)
        )
    }

    /// The exact digest length this scheme requires, in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        self.digest_length().as_bytes()
    }

    /// The exact digest length this scheme requires, as a [`DigestLength`].
    #[must_use]
    pub const fn digest_length(self) -> DigestLength {
        match self {
            Self::RsaPkcs1(hash) | Self::RsaPss(hash) | Self::EcdsaHashed(hash) => {
                hash.digest_length()
            }
            Self::EcdsaRaw(length) => length,
        }
    }

    /// The hash algorithm explicitly named by the caller, or `None` when
    /// the caller provided a raw digest with no hash name.
    #[must_use]
    pub const fn hash(self) -> Option<DigestHash> {
        match self {
            Self::RsaPkcs1(hash) | Self::RsaPss(hash) | Self::EcdsaHashed(hash) => Some(hash),
            Self::EcdsaRaw(_) => None,
        }
    }

    /// Whether this scheme is compatible with a card key profile.
    ///
    /// ECDSA schemes work with every ECDSA curve profile regardless of
    /// hash or digest length; RSA schemes work with every RSA key profile.
    #[must_use]
    pub const fn supports_key_profile(self, profile: RemoteKeyProfile) -> bool {
        matches!(
            (self, profile),
            (
                Self::EcdsaHashed(_) | Self::EcdsaRaw(_),
                RemoteKeyProfile::EcdsaP256 | RemoteKeyProfile::EcdsaP384
            ) | (
                Self::RsaPkcs1(_) | Self::RsaPss(_),
                RemoteKeyProfile::Rsa2048 | RemoteKeyProfile::Rsa3072
            )
        )
    }

    /// The registered RAPP wire algorithm when the caller explicitly named
    /// the hash, or `None` for raw-length ECDSA or unregistered RSA hashes.
    #[must_use]
    pub const fn named_algorithm(self) -> Option<RemoteSignatureAlgorithm> {
        match self {
            Self::EcdsaHashed(DigestHash::Sha224) => Some(RemoteSignatureAlgorithm::EcdsaSha224),
            Self::EcdsaHashed(DigestHash::Sha256) => Some(RemoteSignatureAlgorithm::EcdsaSha256),
            Self::EcdsaHashed(DigestHash::Sha384) => Some(RemoteSignatureAlgorithm::EcdsaSha384),
            Self::EcdsaHashed(DigestHash::Sha512) => Some(RemoteSignatureAlgorithm::EcdsaSha512),
            Self::RsaPkcs1(DigestHash::Sha256) => Some(RemoteSignatureAlgorithm::RsaPkcs1Sha256),
            Self::RsaPkcs1(DigestHash::Sha384) => Some(RemoteSignatureAlgorithm::RsaPkcs1Sha384),
            Self::RsaPkcs1(DigestHash::Sha512) => Some(RemoteSignatureAlgorithm::RsaPkcs1Sha512),
            Self::RsaPss(DigestHash::Sha256) => Some(RemoteSignatureAlgorithm::RsaPssSha256),
            Self::EcdsaRaw(_)
            | Self::RsaPkcs1(DigestHash::Sha224)
            | Self::RsaPss(DigestHash::Sha224 | DigestHash::Sha384 | DigestHash::Sha512) => None,
        }
    }
}

/// One digest-signing request whose invariants held at construction: the
/// scheme is registered and the digest has the scheme's exact byte length.
///
/// Carries the digest and, where the caller named a hash, that hash; where
/// no hash was named, only the digest's length as a [`DigestLength`].
/// Carries nothing about the key profile, modulus size, or curve.
/// Documents and unhashed input never enter RAPP; this type cannot carry
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureRequest {
    scheme: SignatureScheme,
    digest: Vec<u8>,
}

impl SignatureRequest {
    /// Validates the scheme and digest length once at the boundary.
    ///
    /// # Errors
    ///
    /// Fails with [`RemoteOperationError::UnsupportedScheme`] when the
    /// scheme is outside the closed registry, or
    /// [`RemoteOperationError::DigestLength`] when the digest length does
    /// not match the scheme.
    pub fn new(scheme: SignatureScheme, digest: Vec<u8>) -> Result<Self, RemoteOperationError> {
        if !scheme.is_registered() {
            return Err(RemoteOperationError::UnsupportedScheme);
        }
        if digest.len() != scheme.digest_len() {
            return Err(RemoteOperationError::DigestLength {
                expected: scheme.digest_len(),
                got: digest.len(),
            });
        }
        Ok(Self { scheme, digest })
    }

    /// Builds an RSASSA-PKCS1-v1_5 request with an explicitly named hash.
    ///
    /// # Errors
    ///
    /// Fails on an unregistered hash or a digest of the wrong length.
    pub fn rsa_pkcs1(hash: DigestHash, digest: Vec<u8>) -> Result<Self, RemoteOperationError> {
        Self::new(SignatureScheme::RsaPkcs1(hash), digest)
    }

    /// Builds an RSASSA-PSS request with an explicitly named hash.
    ///
    /// # Errors
    ///
    /// Fails on an unregistered hash or a digest of the wrong length.
    pub fn rsa_pss(hash: DigestHash, digest: Vec<u8>) -> Result<Self, RemoteOperationError> {
        Self::new(SignatureScheme::RsaPss(hash), digest)
    }

    /// Builds an ECDSA request where the caller explicitly named the hash.
    ///
    /// # Errors
    ///
    /// Fails when the digest length does not match `hash`.
    pub fn ecdsa_hashed(hash: DigestHash, digest: Vec<u8>) -> Result<Self, RemoteOperationError> {
        Self::new(SignatureScheme::EcdsaHashed(hash), digest)
    }

    /// Builds an ECDSA request for a raw pre-hashed digest whose hash
    /// algorithm was not named by the caller (such as PKCS#11 `CKM_ECDSA`).
    ///
    /// Records only the digest's [`DigestLength`] as a length, without
    /// inferring a hash name or a curve.
    ///
    /// # Errors
    ///
    /// Fails with [`RemoteOperationError::UnsupportedDigestLength`] when
    /// `digest.len()` is not one of the registered digest lengths.
    pub fn ecdsa_raw(digest: Vec<u8>) -> Result<Self, RemoteOperationError> {
        let length = DigestLength::from_bytes(digest.len())?;
        Ok(Self {
            scheme: SignatureScheme::EcdsaRaw(length),
            digest,
        })
    }

    /// The validated signature scheme, carrying either the explicitly named
    /// hash or the raw digest length, and nothing about the key.
    #[must_use]
    pub const fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// The hash algorithm explicitly named by the caller, or `None` when
    /// the request carries a raw digest length only.
    #[must_use]
    pub const fn hash(&self) -> Option<DigestHash> {
        self.scheme.hash()
    }

    /// The digest's length as a registered [`DigestLength`].
    #[must_use]
    pub const fn digest_length(&self) -> DigestLength {
        self.scheme.digest_length()
    }

    /// The already-hashed input of the registered length.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }
}
