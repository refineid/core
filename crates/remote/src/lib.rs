// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed remote-operation vocabulary for the Remote Authorization Proxy
//! Protocol (RAPP).
//!
//! RAPP lets a machine without a card reader ask the holder's phone for a
//! typed credential operation; the phone talks to the card and returns
//! only the profile-defined result. This crate is the closed vocabulary of
//! those operations -- the credential-profile, action, key-profile, and
//! signature-algorithm registries of RAPP, with their invariants carried by
//! construction: a [`SignatureRequest`] carries the digest and, where the
//! caller named a hash, that hash; where no hash was named (such as
//! PKCS#11 `CKM_ECDSA`), it carries the digest's length as a length and
//! nothing about the key profile or curve. Consent display text cannot be
//! empty or unbounded.
//!
//! The crate deliberately holds names and invariants only. Wire encoding,
//! cryptographic channels, transports, engines, and stores live outside
//! this core; a local card session and a remote requester share this
//! vocabulary so an operation means the same thing on both paths. No CAN,
//! PIN, or PUK value has any representation here: RAPP never transports
//! them.

use core::fmt;

use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};

/// SHA-224 digest length in bytes (FIPS 180-4 section 1: a 224-bit digest).
pub const SHA224_LEN: usize = 28;

/// Maximum UTF-8 bytes of one consent display text (RAPP 26.8.17.135
/// section 7.4, `MAX_TEXT_SIZE`).
pub const DISPLAY_TEXT_MAX: usize = 4_096;

/// The closed credential-profile registry (RAPP section 13.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteProfile {
    /// Inspect supported card and retry state.
    CardStatus,
    /// Browser or application authentication.
    Authentication,
    /// Qualified document signing.
    DocumentSigning,
}

impl RemoteProfile {
    /// The registered profile name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CardStatus => "fi.refineid.card-status.v1",
            Self::Authentication => "fi.refineid.authentication.v1",
            Self::DocumentSigning => "fi.refineid.document-signing.v1",
        }
    }

    /// Parses a registered profile name.
    ///
    /// # Errors
    ///
    /// Fails on any name outside the closed registry.
    pub fn parse(name: &str) -> Result<Self, RemoteOperationError> {
        match name {
            "fi.refineid.card-status.v1" => Ok(Self::CardStatus),
            "fi.refineid.authentication.v1" => Ok(Self::Authentication),
            "fi.refineid.document-signing.v1" => Ok(Self::DocumentSigning),
            _ => Err(RemoteOperationError::UnknownName),
        }
    }
}

/// Certificate selected for a public-data read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateKind {
    /// The authentication certificate, associated with PIN 1.
    Authentication,
    /// The qualified-signature certificate, associated with PIN 2.
    Signature,
}

impl CertificateKind {
    /// The registered wire text of the kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::Signature => "signature",
        }
    }

    /// Parses a registered certificate kind.
    ///
    /// # Errors
    ///
    /// Fails on any name outside the closed registry.
    pub fn parse(name: &str) -> Result<Self, RemoteOperationError> {
        match name {
            "authentication" => Ok(Self::Authentication),
            "signature" => Ok(Self::Signature),
            _ => Err(RemoteOperationError::UnknownName),
        }
    }
}

/// The closed public-key profile registry (RAPP section 13.2.1).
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

/// Bounded, non-empty consent display text: a relying-party origin or a
/// document name. The phone shows this text to the holder; nothing else
/// about the request is human-readable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayText(String);

impl DisplayText {
    /// Validates consent display text once at the boundary.
    ///
    /// # Errors
    ///
    /// Fails when the text is empty or exceeds [`DISPLAY_TEXT_MAX`] UTF-8
    /// bytes.
    pub fn new(text: String) -> Result<Self, RemoteOperationError> {
        if text.is_empty() {
            return Err(RemoteOperationError::EmptyDisplayText);
        }
        if text.len() > DISPLAY_TEXT_MAX {
            return Err(RemoteOperationError::DisplayTextTooLong);
        }
        Ok(Self(text))
    }

    /// The validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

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

/// One typed remote card operation of the closed action registry
/// (RAPP section 13.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteOperation {
    /// Read activation and retry state without touching a credential.
    InspectCard,
    /// Read the public identity fields.
    ReadIdentity,
    /// Read one public certificate; owned by the profile whose key the
    /// certificate serves, so a requester never learns a certificate whose
    /// key it could not ask to use.
    ReadCertificate(CertificateKind),
    /// Authenticate a browser challenge after holder consent on the phone.
    BrowserAuthenticate {
        /// The requester's own label for what is asking; it names no site
        /// and is not shown to the holder (RAPP section 11 item 1).
        origin: DisplayText,
        /// The validated digest-signing request.
        request: SignatureRequest,
    },
    /// Sign a document digest after holder consent on the phone.
    SignDocument {
        /// Document name shown to the holder.
        document_name: DisplayText,
        /// The validated digest-signing request.
        request: SignatureRequest,
    },
}

impl RemoteOperation {
    /// The credential profile that owns this action.
    #[must_use]
    pub const fn profile(&self) -> RemoteProfile {
        match self {
            Self::InspectCard | Self::ReadIdentity => RemoteProfile::CardStatus,
            Self::ReadCertificate(CertificateKind::Authentication)
            | Self::BrowserAuthenticate { .. } => RemoteProfile::Authentication,
            Self::ReadCertificate(CertificateKind::Signature) | Self::SignDocument { .. } => {
                RemoteProfile::DocumentSigning
            }
        }
    }

    /// The registered action name.
    #[must_use]
    pub const fn action(&self) -> &'static str {
        match self {
            Self::InspectCard => "inspect_card",
            Self::ReadIdentity => "read_identity",
            Self::ReadCertificate(_) => "read_certificate",
            Self::BrowserAuthenticate { .. } => "browser_authenticate",
            Self::SignDocument { .. } => "sign_document",
        }
    }

    /// Whether the action carries a consequential credential command: a
    /// PIN verification and a private-key operation on the card.
    #[must_use]
    pub const fn is_consequential(&self) -> bool {
        matches!(
            self,
            Self::BrowserAuthenticate { .. } | Self::SignDocument { .. }
        )
    }
}

/// Why a vocabulary value could not be constructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteOperationError {
    /// The name is outside its closed registry.
    UnknownName,
    /// Consent display text was empty.
    EmptyDisplayText,
    /// Consent display text exceeded [`DISPLAY_TEXT_MAX`] UTF-8 bytes.
    DisplayTextTooLong,
    /// The signature scheme and hash combination is outside the closed registry.
    UnsupportedScheme,
    /// The digest length is not the scheme's registered length.
    DigestLength {
        /// The scheme's registered digest length.
        expected: usize,
        /// The rejected input length.
        got: usize,
    },
    /// A raw digest's byte length is not one of the registered lengths.
    UnsupportedDigestLength {
        /// The rejected input length.
        got: usize,
    },
}

impl fmt::Display for RemoteOperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownName => formatter.write_str("name outside the closed registry"),
            Self::EmptyDisplayText => formatter.write_str("consent display text is empty"),
            Self::DisplayTextTooLong => {
                formatter.write_str("consent display text exceeds the bound")
            }
            Self::UnsupportedScheme => {
                formatter.write_str("signature scheme is outside the closed registry")
            }
            Self::DigestLength { expected, got } => {
                write!(
                    formatter,
                    "digest length {got} where {expected} is registered"
                )
            }
            Self::UnsupportedDigestLength { got } => {
                write!(formatter, "raw digest length {got} is not registered")
            }
        }
    }
}

impl core::error::Error for RemoteOperationError {}

#[cfg(test)]
mod tests {
    use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha256};

    use super::{
        CertificateKind, DigestHash, DigestLength, DisplayText, RemoteKeyProfile, RemoteOperation,
        RemoteOperationError, RemoteProfile, RemoteSignatureAlgorithm, SHA224_LEN,
        SignatureRequest, SignatureScheme,
    };

    /// Deterministic non-secret test digest input.
    const DIGEST_INPUT: &[u8] = b"refineid-remote vocabulary test input";

    /// A non-registered digest length used to verify rejection.
    const ODD_DIGEST_LEN: usize = 20;

    /// Deterministic non-zero filler byte for synthetic digest fixtures.
    const SYNTHETIC_DIGEST_BYTE: u8 = 0x5a;

    fn valid_request() -> SignatureRequest {
        SignatureRequest::rsa_pkcs1(
            DigestHash::Sha256,
            Sha256::of(DIGEST_INPUT).into_bytes().to_vec(),
        )
        .expect("registered combination")
    }

    #[test]
    fn registry_names_round_trip() {
        for profile in [
            RemoteProfile::CardStatus,
            RemoteProfile::Authentication,
            RemoteProfile::DocumentSigning,
        ] {
            assert_eq!(RemoteProfile::parse(profile.name()), Ok(profile));
        }
        for algorithm in [
            RemoteSignatureAlgorithm::EcdsaSha224,
            RemoteSignatureAlgorithm::EcdsaSha256,
            RemoteSignatureAlgorithm::EcdsaSha384,
            RemoteSignatureAlgorithm::EcdsaSha512,
            RemoteSignatureAlgorithm::RsaPkcs1Sha256,
            RemoteSignatureAlgorithm::RsaPkcs1Sha384,
            RemoteSignatureAlgorithm::RsaPkcs1Sha512,
            RemoteSignatureAlgorithm::RsaPssSha256,
        ] {
            assert_eq!(
                RemoteSignatureAlgorithm::parse(algorithm.name()),
                Ok(algorithm)
            );
        }
        assert_eq!(
            RemoteProfile::parse("fi.refineid.apdu-tunnel.v1"),
            Err(RemoteOperationError::UnknownName)
        );
    }

    #[test]
    fn certificate_reads_are_owned_by_the_key_matching_profile() {
        assert_eq!(
            RemoteOperation::ReadCertificate(CertificateKind::Authentication).profile(),
            RemoteProfile::Authentication
        );
        assert_eq!(
            RemoteOperation::ReadCertificate(CertificateKind::Signature).profile(),
            RemoteProfile::DocumentSigning
        );
        assert!(!RemoteOperation::InspectCard.is_consequential());
    }

    #[test]
    fn signature_requests_hold_their_invariants_by_construction() {
        let request = valid_request();
        assert_eq!(
            request.scheme(),
            SignatureScheme::RsaPkcs1(DigestHash::Sha256)
        );
        assert_eq!(request.hash(), Some(DigestHash::Sha256));
        assert_eq!(request.digest_length(), DigestLength::Bytes32);
        assert_eq!(request.digest().len(), request.scheme().digest_len());
        assert_eq!(
            request.scheme().named_algorithm(),
            Some(RemoteSignatureAlgorithm::RsaPkcs1Sha256)
        );

        let unregistered = SignatureRequest::rsa_pss(DigestHash::Sha384, vec![1_u8; SHA384_LEN]);
        assert_eq!(unregistered, Err(RemoteOperationError::UnsupportedScheme));

        let unregistered_rsa_224 =
            SignatureRequest::rsa_pkcs1(DigestHash::Sha224, vec![1_u8; SHA224_LEN]);
        assert_eq!(
            unregistered_rsa_224,
            Err(RemoteOperationError::UnsupportedScheme)
        );

        let truncated = {
            let mut digest = Sha256::of(DIGEST_INPUT).into_bytes().to_vec();
            digest.pop();
            SignatureRequest::rsa_pkcs1(DigestHash::Sha256, digest)
        };
        assert!(matches!(
            truncated,
            Err(RemoteOperationError::DigestLength { .. })
        ));
    }

    #[test]
    fn raw_ecdsa_request_carries_length_without_naming_hash_or_curve() {
        for (len, expected_length) in [
            (SHA224_LEN, DigestLength::Bytes28),
            (SHA256_LEN, DigestLength::Bytes32),
            (SHA384_LEN, DigestLength::Bytes48),
            (SHA512_LEN, DigestLength::Bytes64),
        ] {
            let request = SignatureRequest::ecdsa_raw(vec![SYNTHETIC_DIGEST_BYTE; len])
                .expect("registered raw length");
            assert_eq!(request.scheme(), SignatureScheme::EcdsaRaw(expected_length));
            assert_eq!(request.hash(), None);
            assert_eq!(request.digest_length(), expected_length);
            assert_eq!(request.scheme().named_algorithm(), None);
            assert!(
                request
                    .scheme()
                    .supports_key_profile(RemoteKeyProfile::EcdsaP256)
            );
            assert!(
                request
                    .scheme()
                    .supports_key_profile(RemoteKeyProfile::EcdsaP384)
            );
            assert!(
                !request
                    .scheme()
                    .supports_key_profile(RemoteKeyProfile::Rsa2048)
            );
            assert!(
                !request
                    .scheme()
                    .supports_key_profile(RemoteKeyProfile::Rsa3072)
            );
        }

        assert_eq!(
            SignatureRequest::ecdsa_raw(vec![SYNTHETIC_DIGEST_BYTE; ODD_DIGEST_LEN]),
            Err(RemoteOperationError::UnsupportedDigestLength {
                got: ODD_DIGEST_LEN,
            })
        );
    }

    #[test]
    fn hashed_ecdsa_scheme_is_independent_of_curve() {
        let request = SignatureRequest::ecdsa_hashed(
            DigestHash::Sha384,
            vec![SYNTHETIC_DIGEST_BYTE; SHA384_LEN],
        )
        .expect("registered hashed ECDSA");
        assert_eq!(request.hash(), Some(DigestHash::Sha384));
        assert_eq!(request.digest_length(), DigestLength::Bytes48);
        assert_eq!(
            request.scheme().named_algorithm(),
            Some(RemoteSignatureAlgorithm::EcdsaSha384)
        );
        // A SHA-384 digest can be signed by P-256 (e.g. TLS 1.2) as well as P-384.
        assert!(
            request
                .scheme()
                .supports_key_profile(RemoteKeyProfile::EcdsaP256)
        );
        assert!(
            request
                .scheme()
                .supports_key_profile(RemoteKeyProfile::EcdsaP384)
        );
        assert!(
            !request
                .scheme()
                .supports_key_profile(RemoteKeyProfile::Rsa3072)
        );
    }

    #[test]
    fn display_text_is_bounded_and_non_empty() {
        assert_eq!(
            DisplayText::new(String::new()),
            Err(RemoteOperationError::EmptyDisplayText)
        );
        let oversized = "a".repeat(super::DISPLAY_TEXT_MAX + 1);
        assert_eq!(
            DisplayText::new(oversized),
            Err(RemoteOperationError::DisplayTextTooLong)
        );
        let origin =
            DisplayText::new("kortti.tunnistautuminen.suomi.fi".to_owned()).expect("bounded text");
        let operation = RemoteOperation::BrowserAuthenticate {
            origin,
            request: valid_request(),
        };
        assert_eq!(operation.action(), "browser_authenticate");
        assert_eq!(operation.profile(), RemoteProfile::Authentication);
        assert!(operation.is_consequential());
    }
}
