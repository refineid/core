// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

use super::super::{WireError, display_text::is_forbidden_display_code_point};

/// Card credential selected by an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialKind {
    /// Basic authentication credential shown as PIN 1.
    Pin1,
    /// Qualified-signature credential shown as PIN 2.
    Pin2,
}

/// Certificate selected for a public-data read or SCS signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateKind {
    /// Authentication certificate associated with PIN 1.
    Authentication,
    /// Signing certificate associated with PIN 2.
    Signature,
}

impl CertificateKind {
    pub(super) const fn wire_name(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::Signature => "signature",
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self, CardOperationError> {
        match value {
            "authentication" => Ok(Self::Authentication),
            "signature" => Ok(Self::Signature),
            _ => Err(CardOperationError::InvalidField("kind")),
        }
    }
}

/// Public-key profile expected from the certificate already published by the
/// requester and independently checked by the card-authorizer endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CardKeyProfile {
    /// ECDSA P-256 key.
    EcdsaP256,
    /// ECDSA P-384 key.
    EcdsaP384,
    /// RSA 2048-bit key.
    Rsa2048,
    /// RSA 3072-bit key.
    Rsa3072,
}

/// ECDSA P-256 signature on the wire: 32-byte r || 32-byte s (section 9.2).
const ECDSA_P256_SIGNATURE_SIZE: usize = 64;
/// ECDSA P-384 signature on the wire: 48-byte r || 48-byte s (section 9.2).
const ECDSA_P384_SIGNATURE_SIZE: usize = 96;
/// RSA-2048 signature on the wire: the modulus length (section 9.2).
const RSA_2048_SIGNATURE_SIZE: usize = 256;
/// RSA-3072 signature on the wire: the modulus length (section 9.2).
const RSA_3072_SIGNATURE_SIZE: usize = 384;

impl CardKeyProfile {
    /// Byte length of one signature of this key on the wire (section 9.2).
    #[must_use]
    pub const fn signature_size(self) -> usize {
        match self {
            Self::EcdsaP256 => ECDSA_P256_SIGNATURE_SIZE,
            Self::EcdsaP384 => ECDSA_P384_SIGNATURE_SIZE,
            Self::Rsa2048 => RSA_2048_SIGNATURE_SIZE,
            Self::Rsa3072 => RSA_3072_SIGNATURE_SIZE,
        }
    }

    pub(super) const fn wire_name(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ecdsa_p256",
            Self::EcdsaP384 => "ecdsa_p384",
            Self::Rsa2048 => "rsa_2048",
            Self::Rsa3072 => "rsa_3072",
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self, CardOperationError> {
        match value {
            "ecdsa_p256" => Ok(Self::EcdsaP256),
            "ecdsa_p384" => Ok(Self::EcdsaP384),
            "rsa_2048" => Ok(Self::Rsa2048),
            "rsa_3072" => Ok(Self::Rsa3072),
            _ => Err(CardOperationError::InvalidField("key_profile")),
        }
    }
}

/// Exact closed signature operation. A digest family alone is insufficient:
/// PKCS#1, PSS, and ECDSA are not interchangeable card commands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    /// ECDSA over a 28-byte SHA-224 digest.
    EcdsaSha224,
    /// ECDSA over a 32-byte SHA-256 digest.
    EcdsaSha256,
    /// ECDSA over a 48-byte SHA-384 digest.
    EcdsaSha384,
    /// ECDSA over a 64-byte SHA-512 digest.
    EcdsaSha512,
    /// RSA PKCS#1 v1.5 over a 32-byte SHA-256 digest.
    RsaPkcs1Sha256,
    /// RSA PKCS#1 v1.5 over a 48-byte SHA-384 digest.
    RsaPkcs1Sha384,
    /// RSA PKCS#1 v1.5 over a 64-byte SHA-512 digest.
    RsaPkcs1Sha512,
    /// RSA PSS over a 32-byte SHA-256 digest.
    RsaPssSha256,
}

impl SignatureAlgorithm {
    pub(super) const fn wire_name(self) -> &'static str {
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

    /// Required digest length in bytes for this wire algorithm.
    #[must_use]
    pub const fn digest_size(self) -> usize {
        match self {
            Self::EcdsaSha224 => size_of::<sha2::digest::Output<sha2::Sha224>>(),
            Self::EcdsaSha256 | Self::RsaPkcs1Sha256 | Self::RsaPssSha256 => {
                size_of::<sha2::digest::Output<sha2::Sha256>>()
            }
            Self::EcdsaSha384 | Self::RsaPkcs1Sha384 => {
                size_of::<sha2::digest::Output<sha2::Sha384>>()
            }
            Self::EcdsaSha512 | Self::RsaPkcs1Sha512 => {
                size_of::<sha2::digest::Output<sha2::Sha512>>()
            }
        }
    }

    pub(super) fn validate_digest(
        self,
        profile: CardKeyProfile,
        digest: &[u8],
    ) -> Result<(), CardOperationError> {
        if digest.len() != self.digest_size() {
            return Err(CardOperationError::WrongDigestLength);
        }
        if !self.supports(profile) {
            return Err(CardOperationError::KeyAlgorithmMismatch);
        }
        Ok(())
    }

    const fn supports(self, profile: CardKeyProfile) -> bool {
        matches!(
            (self, profile),
            (
                Self::EcdsaSha224 | Self::EcdsaSha256 | Self::EcdsaSha384 | Self::EcdsaSha512,
                CardKeyProfile::EcdsaP256 | CardKeyProfile::EcdsaP384
            ) | (
                Self::RsaPkcs1Sha256
                    | Self::RsaPkcs1Sha384
                    | Self::RsaPkcs1Sha512
                    | Self::RsaPssSha256,
                CardKeyProfile::Rsa2048 | CardKeyProfile::Rsa3072
            )
        )
    }

    pub(super) fn parse(value: &str) -> Result<Self, CardOperationError> {
        match value {
            "ecdsa_sha224" => Ok(Self::EcdsaSha224),
            "ecdsa_sha256" => Ok(Self::EcdsaSha256),
            "ecdsa_sha384" => Ok(Self::EcdsaSha384),
            "ecdsa_sha512" => Ok(Self::EcdsaSha512),
            "rsa_pkcs1_sha256" => Ok(Self::RsaPkcs1Sha256),
            "rsa_pkcs1_sha384" => Ok(Self::RsaPkcs1Sha384),
            "rsa_pkcs1_sha512" => Ok(Self::RsaPkcs1Sha512),
            "rsa_pss_sha256" => Ok(Self::RsaPssSha256),
            _ => Err(CardOperationError::InvalidField("algorithm")),
        }
    }
}

/// The `inspect_card` answer (section 9.1). PIN state stays on the
/// custodian.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CardInspection {
    /// The answer to reset, or its historical bytes where the platform hides
    /// the rest; empty when the platform exposes neither.
    pub answer_to_reset: Vec<u8>,
}

/// Successful typed operation output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CardOperationResult {
    /// Card status read.
    Inspection(CardInspection),
    /// The `read_identity` answer (section 9.1).
    Identity(CardIdentity),
    /// All approved fields of a completed travel read.
    TravelDocument(crate::TravelDocument),
    /// DER certificate bytes.
    Certificate(Vec<u8>),
    /// Card-produced signature bytes.
    Signature(Vec<u8>),
    /// The ordered signatures of a batch, one per document.
    Signatures(Vec<Vec<u8>>),
}

/// The `read_identity` answer (section 9.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CardIdentity {
    /// Cardholder name, 1 to 128 bytes.
    pub holder_name: String,
    /// Card identifier, 1 to 64 bytes.
    pub card_id: String,
    /// `YYYY-MM-DD`.
    pub issuance_date: String,
    /// `YYYY-MM-DD`.
    pub expiration_date: String,
    /// DER-encoded X.509 certificates, at least one.
    pub certificates: Vec<Vec<u8>>,
    /// Optional token label, 1 to 64 bytes.
    pub token_display_name: Option<String>,
}

/// Byte bounds of the `read_identity` response schema (section 9.1).
const HOLDER_NAME_BYTES: core::ops::RangeInclusive<usize> = 1..=128;
const CARD_ID_BYTES: core::ops::RangeInclusive<usize> = 1..=64;
const DATE_BYTES: usize = 10;
const TOKEN_DISPLAY_NAME_BYTES: core::ops::RangeInclusive<usize> = 1..=64;

impl CardIdentity {
    /// Constructs an identity answer within the section 9.1 bounds.
    ///
    /// # Errors
    /// [`CardOperationError::InvalidField`] naming the first field outside
    /// its bounds.
    pub fn reconstruct(
        holder_name: String,
        card_id: String,
        issuance_date: String,
        expiration_date: String,
        certificates: Vec<Vec<u8>>,
        token_display_name: Option<String>,
    ) -> Result<Self, CardOperationError> {
        if !HOLDER_NAME_BYTES.contains(&holder_name.len()) {
            return Err(CardOperationError::InvalidField("card_holder_name"));
        }
        if !CARD_ID_BYTES.contains(&card_id.len()) {
            return Err(CardOperationError::InvalidField("card_id"));
        }
        if issuance_date.len() != DATE_BYTES {
            return Err(CardOperationError::InvalidField("issuance_date"));
        }
        if expiration_date.len() != DATE_BYTES {
            return Err(CardOperationError::InvalidField("expiration_date"));
        }
        if certificates.is_empty() || certificates.iter().any(Vec::is_empty) {
            return Err(CardOperationError::InvalidField("certificates"));
        }
        if token_display_name.as_ref().is_some_and(|name| {
            !TOKEN_DISPLAY_NAME_BYTES.contains(&name.len())
                || name.chars().any(is_forbidden_display_code_point)
        }) {
            return Err(CardOperationError::InvalidField("token_display_name"));
        }
        Ok(Self {
            holder_name,
            card_id,
            issuance_date,
            expiration_date,
            certificates,
            token_display_name,
        })
    }
}

/// Rejected operation construction or hashing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CardOperationError {
    /// Expiry did not follow creation.
    InvalidLifetime,
    /// Human-readable context was absent or unbounded.
    InvalidDisplayContext,
    /// Digest bytes did not match the named algorithm.
    WrongDigestLength,
    /// The requested signature scheme cannot use the expected card key.
    KeyAlgorithmMismatch,
    /// The signatures of the batch do not fit one result frame.
    BatchTooLarge,
    /// The request of a package, with every file it holds, does not fit one
    /// frame.
    PackageTooLarge,
    /// A fixed-size identifier could not be reconstructed.
    InvalidIdentifier,
    /// Action is not registered under the named credential profile.
    ProfileActionMismatch,
    /// The request names no registered action.
    UnknownAction,
    /// The request names no registered profile.
    UnknownProfile,
    /// A required typed field was absent or had the wrong value type.
    InvalidField(&'static str),
    /// A typed request contained an additional unregistered field.
    UnexpectedField,
    /// A result names another operation than the one it answers.
    OperationMismatch,
    /// Deterministic wire encoding failed.
    Wire(WireError),
}

impl From<WireError> for CardOperationError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl fmt::Display for CardOperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for CardOperationError {}
