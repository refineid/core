// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub use refineid_digest::{
    DigestLength, SHA224_LEN, Sha2Alg, Sha2Digest, Sha256, Sha384, Sha512, UnnamedDigest,
    UnvalidatedDigest,
};

use crate::error::RemoteOperationError;
use crate::registry::{RemoteKeyProfile, RemoteSignatureAlgorithm};

/// Hash algorithm explicitly named for RSASSA-PKCS1-v1_5 in the closed
/// remote signing registry (SHA-256, SHA-384, or SHA-512; SHA-224 is
/// excluded by construction).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaPkcs1Hash {
    /// SHA-256 (32-byte digest).
    Sha256,
    /// SHA-384 (48-byte digest).
    Sha384,
    /// SHA-512 (64-byte digest).
    Sha512,
}

impl RsaPkcs1Hash {
    /// Convert to the general [`Sha2Alg`].
    #[must_use]
    pub const fn sha2_alg(self) -> Sha2Alg {
        match self {
            Self::Sha256 => Sha2Alg::Sha256,
            Self::Sha384 => Sha2Alg::Sha384,
            Self::Sha512 => Sha2Alg::Sha512,
        }
    }

    /// The exact digest length this hash produces, in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        self.sha2_alg().digest_len()
    }

    /// The exact digest length as a typed [`DigestLength`].
    #[must_use]
    pub const fn digest_length(self) -> DigestLength {
        self.sha2_alg().digest_length()
    }
}

/// A validated SHA-2 digest admissible under RSASSA-PKCS1-v1_5 in the closed
/// remote signing registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaPkcs1Digest {
    /// SHA-256 (32 bytes).
    Sha256(Sha256),
    /// SHA-384 (48 bytes).
    Sha384(Sha384),
    /// SHA-512 (64 bytes).
    Sha512(Sha512),
}

impl RsaPkcs1Digest {
    /// The explicitly named RSASSA-PKCS1-v1_5 hash algorithm.
    #[must_use]
    pub const fn hash(self) -> RsaPkcs1Hash {
        match self {
            Self::Sha256(_) => RsaPkcs1Hash::Sha256,
            Self::Sha384(_) => RsaPkcs1Hash::Sha384,
            Self::Sha512(_) => RsaPkcs1Hash::Sha512,
        }
    }

    /// Borrow the digest octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(digest) => digest.as_bytes(),
            Self::Sha384(digest) => digest.as_bytes(),
            Self::Sha512(digest) => digest.as_bytes(),
        }
    }
}

impl From<Sha256> for RsaPkcs1Digest {
    fn from(digest: Sha256) -> Self {
        Self::Sha256(digest)
    }
}

impl From<Sha384> for RsaPkcs1Digest {
    fn from(digest: Sha384) -> Self {
        Self::Sha384(digest)
    }
}

impl From<Sha512> for RsaPkcs1Digest {
    fn from(digest: Sha512) -> Self {
        Self::Sha512(digest)
    }
}

/// What a signature request knows about how a digest is to be signed,
/// carrying nothing about the key profile, modulus size, or curve.
///
/// Every variant belongs to the closed remote signing registry: unregistered
/// RSA combinations (such as RSA-PKCS1-SHA-224 or RSA-PSS-SHA-384) are
/// unrepresentable by construction. Where the caller named a hash algorithm
/// (PKCS#11 `CKM_RSA_PKCS` `DigestInfo`, RSA-PSS, or a document signing
/// format), the variant carries that hash; where the caller named no hash
/// (PKCS#11 `CKM_ECDSA`), the variant carries only the digest's
/// [`DigestLength`] as a length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureScheme {
    /// RSASSA-PKCS1-v1_5 over a digest whose registered SHA-2 hash was named.
    RsaPkcs1(RsaPkcs1Hash),
    /// RSASSA-PSS over a SHA-256 digest (the sole registered PSS profile).
    RsaPssSha256,
    /// ECDSA over a digest whose hash algorithm was explicitly named.
    /// Carries the hash alone, never a curve.
    EcdsaHashed(Sha2Alg),
    /// ECDSA over a raw digest whose hash algorithm was not named
    /// (for example PKCS#11 `CKM_ECDSA`). Carries only the digest's byte
    /// length, never an inferred hash and never a curve.
    EcdsaRaw(DigestLength),
}

impl SignatureScheme {
    /// The exact digest length this scheme requires, in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        self.digest_length().as_bytes()
    }

    /// The exact digest length this scheme requires, as a [`DigestLength`].
    #[must_use]
    pub const fn digest_length(self) -> DigestLength {
        match self {
            Self::RsaPkcs1(hash) => hash.digest_length(),
            Self::RsaPssSha256 => DigestLength::Bytes32,
            Self::EcdsaHashed(hash) => hash.digest_length(),
            Self::EcdsaRaw(length) => length,
        }
    }

    /// The hash algorithm explicitly named by the caller, or `None` when
    /// the caller provided a raw digest with no hash name.
    #[must_use]
    pub const fn hash(self) -> Option<Sha2Alg> {
        match self {
            Self::RsaPkcs1(hash) => Some(hash.sha2_alg()),
            Self::RsaPssSha256 => Some(Sha2Alg::Sha256),
            Self::EcdsaHashed(hash) => Some(hash),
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
                Self::RsaPkcs1(_) | Self::RsaPssSha256,
                RemoteKeyProfile::Rsa2048 | RemoteKeyProfile::Rsa3072
            )
        )
    }

    /// The registered RAPP wire algorithm when the caller explicitly named
    /// the hash, or `None` for raw-length ECDSA.
    #[must_use]
    pub const fn named_algorithm(self) -> Option<RemoteSignatureAlgorithm> {
        match self {
            Self::EcdsaHashed(Sha2Alg::Sha224) => Some(RemoteSignatureAlgorithm::EcdsaSha224),
            Self::EcdsaHashed(Sha2Alg::Sha256) => Some(RemoteSignatureAlgorithm::EcdsaSha256),
            Self::EcdsaHashed(Sha2Alg::Sha384) => Some(RemoteSignatureAlgorithm::EcdsaSha384),
            Self::EcdsaHashed(Sha2Alg::Sha512) => Some(RemoteSignatureAlgorithm::EcdsaSha512),
            Self::RsaPkcs1(RsaPkcs1Hash::Sha256) => Some(RemoteSignatureAlgorithm::RsaPkcs1Sha256),
            Self::RsaPkcs1(RsaPkcs1Hash::Sha384) => Some(RemoteSignatureAlgorithm::RsaPkcs1Sha384),
            Self::RsaPkcs1(RsaPkcs1Hash::Sha512) => Some(RemoteSignatureAlgorithm::RsaPkcs1Sha512),
            Self::RsaPssSha256 => Some(RemoteSignatureAlgorithm::RsaPssSha256),
            Self::EcdsaRaw(_) => None,
        }
    }
}

/// The validated signing payload carried inside a [`SignatureRequest`].
///
/// Each variant pairs a registered scheme directly with its nominal digest
/// type, making unregistered hashes and digest-length mismatches
/// unrepresentable without storing raw bytes alongside a separate scheme tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignaturePayload {
    /// RSASSA-PKCS1-v1_5 over an explicitly named SHA-256, SHA-384, or SHA-512
    /// digest.
    RsaPkcs1(RsaPkcs1Digest),
    /// RSASSA-PSS over an explicitly named SHA-256 digest.
    RsaPssSha256(Sha256),
    /// ECDSA over an explicitly named SHA-2 digest, independent of curve.
    EcdsaHashed(Sha2Digest),
    /// ECDSA over a precomputed digest of registered length whose hash
    /// algorithm was not named by the caller (for example PKCS#11
    /// `CKM_ECDSA`), independent of curve.
    EcdsaRaw(UnnamedDigest),
}

impl SignaturePayload {
    /// The [`SignatureScheme`] derived from this payload.
    #[must_use]
    pub const fn scheme(self) -> SignatureScheme {
        match self {
            Self::RsaPkcs1(digest) => SignatureScheme::RsaPkcs1(digest.hash()),
            Self::RsaPssSha256(_) => SignatureScheme::RsaPssSha256,
            Self::EcdsaHashed(digest) => SignatureScheme::EcdsaHashed(digest.alg()),
            Self::EcdsaRaw(digest) => SignatureScheme::EcdsaRaw(digest.length()),
        }
    }

    /// Borrow the digest octets for wire serialization.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::RsaPkcs1(digest) => digest.as_bytes(),
            Self::RsaPssSha256(digest) => digest.as_bytes(),
            Self::EcdsaHashed(digest) => digest.as_bytes(),
            Self::EcdsaRaw(digest) => digest.as_bytes(),
        }
    }

    /// Whether the digest octets equal a degenerate sentinel (all-zero,
    /// all-ones, big-endian 1, or little-endian 1).
    #[must_use]
    pub fn is_degenerate(&self) -> bool {
        UnvalidatedDigest::new(self.as_bytes()).is_degenerate()
    }
}

/// One digest-signing request whose invariants hold by construction: the
/// scheme belongs to the closed remote registry, the payload carries its
/// nominal digest type and exact registered byte width directly, and the
/// digest is not a degenerate sentinel.
///
/// Carries the digest and, where the caller named a hash, that hash; where
/// no hash was named, only the digest's length as a [`DigestLength`].
/// Carries nothing about the key profile, modulus size, or curve.
///
/// Constructors that accept a precomputed digest enforce scheme, width, and
/// sentinel invariants only -- they cannot verify that externally supplied
/// octets were actually computed by hashing a message. Callers that need
/// message-digest provenance (such as document signing flows) must compute
/// the digest themselves before constructing this request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureRequest {
    payload: SignaturePayload,
}

impl SignatureRequest {
    /// Validate a typed [`SignaturePayload`] and wrap it into a
    /// [`SignatureRequest`].
    ///
    /// # Errors
    ///
    /// Returns [`RemoteOperationError::DegenerateDigest`] if the digest
    /// equals a degenerate sentinel (all-zero, all-ones, big-endian 1, or
    /// little-endian 1).
    pub fn from_payload(payload: SignaturePayload) -> Result<Self, RemoteOperationError> {
        if payload.is_degenerate() {
            return Err(RemoteOperationError::DegenerateDigest);
        }
        Ok(Self { payload })
    }

    /// Build an RSASSA-PKCS1-v1_5 request from a registered [`RsaPkcs1Digest`].
    ///
    /// # Errors
    ///
    /// Returns [`RemoteOperationError::DegenerateDigest`] on a degenerate
    /// sentinel digest.
    pub fn rsa_pkcs1(digest: RsaPkcs1Digest) -> Result<Self, RemoteOperationError> {
        Self::from_payload(SignaturePayload::RsaPkcs1(digest))
    }

    /// Build an RSASSA-PKCS1-v1_5 SHA-256 request.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteOperationError::DegenerateDigest`] on a degenerate
    /// sentinel digest.
    pub fn rsa_pkcs1_sha256(digest: Sha256) -> Result<Self, RemoteOperationError> {
        Self::rsa_pkcs1(RsaPkcs1Digest::Sha256(digest))
    }

    /// Build an RSASSA-PKCS1-v1_5 SHA-384 request.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteOperationError::DegenerateDigest`] on a degenerate
    /// sentinel digest.
    pub fn rsa_pkcs1_sha384(digest: Sha384) -> Result<Self, RemoteOperationError> {
        Self::rsa_pkcs1(RsaPkcs1Digest::Sha384(digest))
    }

    /// Build an RSASSA-PKCS1-v1_5 SHA-512 request.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteOperationError::DegenerateDigest`] on a degenerate
    /// sentinel digest.
    pub fn rsa_pkcs1_sha512(digest: Sha512) -> Result<Self, RemoteOperationError> {
        Self::rsa_pkcs1(RsaPkcs1Digest::Sha512(digest))
    }

    /// Build an RSASSA-PSS SHA-256 request.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteOperationError::DegenerateDigest`] on a degenerate
    /// sentinel digest.
    pub fn rsa_pss_sha256(digest: Sha256) -> Result<Self, RemoteOperationError> {
        Self::from_payload(SignaturePayload::RsaPssSha256(digest))
    }

    /// Build an ECDSA request where the caller explicitly named the SHA-2 hash.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteOperationError::DegenerateDigest`] on a degenerate
    /// sentinel digest.
    pub fn ecdsa_hashed(digest: Sha2Digest) -> Result<Self, RemoteOperationError> {
        Self::from_payload(SignaturePayload::EcdsaHashed(digest))
    }

    /// Build an ECDSA request for a precomputed digest whose hash algorithm
    /// was not named by the caller (such as PKCS#11 `CKM_ECDSA`).
    ///
    /// Records only the digest's [`DigestLength`] as a length, without
    /// inferring a hash name or a curve.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteOperationError::DegenerateDigest`] on a degenerate
    /// sentinel digest.
    pub fn ecdsa_raw(digest: UnnamedDigest) -> Result<Self, RemoteOperationError> {
        Self::from_payload(SignaturePayload::EcdsaRaw(digest))
    }

    /// The typed signing payload carried by this request.
    #[must_use]
    pub const fn payload(&self) -> SignaturePayload {
        self.payload
    }

    /// The validated signature scheme, carrying either the explicitly named
    /// hash or the raw digest length, and nothing about the key.
    #[must_use]
    pub const fn scheme(&self) -> SignatureScheme {
        self.payload.scheme()
    }

    /// The hash algorithm explicitly named by the caller, or `None` when
    /// the request carries a raw digest length only.
    #[must_use]
    pub const fn hash(&self) -> Option<Sha2Alg> {
        self.scheme().hash()
    }

    /// The digest's length as a registered [`DigestLength`].
    #[must_use]
    pub const fn digest_length(&self) -> DigestLength {
        self.scheme().digest_length()
    }

    /// The already-hashed input of the registered length.
    #[must_use]
    pub const fn digest(&self) -> &[u8] {
        self.payload.as_bytes()
    }
}
