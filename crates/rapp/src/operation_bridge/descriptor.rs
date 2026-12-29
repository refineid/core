// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Closed operation descriptor and cryptographic parameter types for the
//! generated binding boundary.

use crate::{CardKeyProfile, CardOperation, CertificateKind, SignatureAlgorithm};

/// Closed operation names exposed to platform card adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappOperationKind {
    /// Read the card's answer to reset and supported profiles.
    InspectCard,
    /// Read the cardholder identity; no consequential command.
    ReadIdentity,
    /// Authorized travel disclosure without PIN (§9.4).
    ReadTravelDocument,
    /// Read the authentication certificate; a safe read.
    ReadAuthenticationCertificate,
    /// Read the signature certificate; a safe read.
    ReadSignatureCertificate,
    /// PIN 1 verify and private-key operation over a hashed challenge.
    BrowserAuthenticate,
    /// Per-request PIN 1, isolated from the TLS cache.
    WebEidAuthenticate,
    /// PIN 2 verify and private-key operation over a document digest.
    SignDocument,
    /// One PIN 2 verify and one private-key operation per document digest,
    /// in order (section 9.3).
    BatchSignDocuments,
}

/// Registered public-key profiles; arbitrary key descriptions cannot cross the binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappCardKeyProfile {
    /// ECDSA P-256 key.
    EcdsaP256,
    /// ECDSA P-384 key.
    EcdsaP384,
    /// RSA 2048-bit key.
    Rsa2048,
    /// RSA 3072-bit key.
    Rsa3072,
}

impl From<RappCardKeyProfile> for CardKeyProfile {
    fn from(value: RappCardKeyProfile) -> Self {
        match value {
            RappCardKeyProfile::EcdsaP256 => Self::EcdsaP256,
            RappCardKeyProfile::EcdsaP384 => Self::EcdsaP384,
            RappCardKeyProfile::Rsa2048 => Self::Rsa2048,
            RappCardKeyProfile::Rsa3072 => Self::Rsa3072,
        }
    }
}

const fn exported_key_profile(value: CardKeyProfile) -> RappCardKeyProfile {
    match value {
        CardKeyProfile::EcdsaP256 => RappCardKeyProfile::EcdsaP256,
        CardKeyProfile::EcdsaP384 => RappCardKeyProfile::EcdsaP384,
        CardKeyProfile::Rsa2048 => RappCardKeyProfile::Rsa2048,
        CardKeyProfile::Rsa3072 => RappCardKeyProfile::Rsa3072,
    }
}

/// Exact closed signature algorithms supported by card adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappSignatureAlgorithm {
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

impl From<RappSignatureAlgorithm> for SignatureAlgorithm {
    fn from(value: RappSignatureAlgorithm) -> Self {
        match value {
            RappSignatureAlgorithm::EcdsaSha224 => Self::EcdsaSha224,
            RappSignatureAlgorithm::EcdsaSha256 => Self::EcdsaSha256,
            RappSignatureAlgorithm::EcdsaSha384 => Self::EcdsaSha384,
            RappSignatureAlgorithm::EcdsaSha512 => Self::EcdsaSha512,
            RappSignatureAlgorithm::RsaPkcs1Sha256 => Self::RsaPkcs1Sha256,
            RappSignatureAlgorithm::RsaPkcs1Sha384 => Self::RsaPkcs1Sha384,
            RappSignatureAlgorithm::RsaPkcs1Sha512 => Self::RsaPkcs1Sha512,
            RappSignatureAlgorithm::RsaPssSha256 => Self::RsaPssSha256,
        }
    }
}

const fn exported_algorithm(value: SignatureAlgorithm) -> RappSignatureAlgorithm {
    match value {
        SignatureAlgorithm::EcdsaSha224 => RappSignatureAlgorithm::EcdsaSha224,
        SignatureAlgorithm::EcdsaSha256 => RappSignatureAlgorithm::EcdsaSha256,
        SignatureAlgorithm::EcdsaSha384 => RappSignatureAlgorithm::EcdsaSha384,
        SignatureAlgorithm::EcdsaSha512 => RappSignatureAlgorithm::EcdsaSha512,
        SignatureAlgorithm::RsaPkcs1Sha256 => RappSignatureAlgorithm::RsaPkcs1Sha256,
        SignatureAlgorithm::RsaPkcs1Sha384 => RappSignatureAlgorithm::RsaPkcs1Sha384,
        SignatureAlgorithm::RsaPkcs1Sha512 => RappSignatureAlgorithm::RsaPkcs1Sha512,
        SignatureAlgorithm::RsaPssSha256 => RappSignatureAlgorithm::RsaPssSha256,
    }
}

/// Exact user-visible or card-adapter operation, without local credentials.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappOperationDescriptor {
    /// Registered operation name.
    pub kind: RappOperationKind,
    /// Exact fields to show on the consent screen (§9.4).
    pub travel_fields: Option<u16>,
    /// Requester-asserted text: the document name shown to the authorizer,
    /// for a package the package's own name; or a browser authentication's
    /// `origin`, which the authorizer does not show (section 11 item 1).
    pub display_context: Option<String>,
    /// For Web eID, bind the selected leaf to the live card before PIN use (RAPP §9.2).
    pub certificate_fingerprint: Option<Vec<u8>>,
    /// The files a package holds, shown under its name in container order;
    /// present exactly when a `sign_document` signs a package (section 9.3).
    pub contained_files: Option<Vec<String>>,
    /// Expected key profile of the selected certificate.
    pub key_profile: Option<RappCardKeyProfile>,
    /// Exact signature algorithm.
    pub algorithm: Option<RappSignatureAlgorithm>,
    /// Already-hashed input of the registered length.
    pub digest: Vec<u8>,
    /// A batch's document names, in signing order; empty otherwise.
    pub document_names: Vec<String>,
    /// A batch's digests, paired with `document_names`; empty otherwise.
    pub digests: Vec<Vec<u8>>,
}

impl TryFrom<&CardOperation> for RappOperationDescriptor {
    type Error = crate::ProxyFailure;

    fn try_from(operation: &CardOperation) -> Result<Self, Self::Error> {
        Ok(match operation {
            CardOperation::ScsSign(_) => {
                return Err(crate::ProxyFailure::RequestInvalidOrUnsupported);
            }
            CardOperation::InspectCard => Self {
                travel_fields: None,
                kind: RappOperationKind::InspectCard,
                certificate_fingerprint: None,
                display_context: None,
                contained_files: None,
                key_profile: None,
                algorithm: None,
                digest: Vec::new(),
                document_names: Vec::new(),
                digests: Vec::new(),
            },
            CardOperation::ReadTravelDocument(scan) => Self {
                kind: RappOperationKind::ReadTravelDocument,
                travel_fields: Some(scan.fields()),
                certificate_fingerprint: scan.fingerprint().map(|id| id.as_bytes().to_vec()),
                ..Self::try_from(&CardOperation::ReadIdentity)?
            },
            CardOperation::ReadIdentity => Self {
                travel_fields: None,
                kind: RappOperationKind::ReadIdentity,
                certificate_fingerprint: None,
                display_context: None,
                contained_files: None,
                key_profile: None,
                algorithm: None,
                digest: Vec::new(),
                document_names: Vec::new(),
                digests: Vec::new(),
            },
            CardOperation::ReadCertificate {
                kind: CertificateKind::Authentication,
            } => Self {
                travel_fields: None,
                kind: RappOperationKind::ReadAuthenticationCertificate,
                certificate_fingerprint: None,
                display_context: None,
                contained_files: None,
                key_profile: None,
                algorithm: None,
                digest: Vec::new(),
                document_names: Vec::new(),
                digests: Vec::new(),
            },
            CardOperation::ReadCertificate {
                kind: CertificateKind::Signature,
            } => Self {
                travel_fields: None,
                kind: RappOperationKind::ReadSignatureCertificate,
                certificate_fingerprint: None,
                display_context: None,
                contained_files: None,
                key_profile: None,
                algorithm: None,
                digest: Vec::new(),
                document_names: Vec::new(),
                digests: Vec::new(),
            },
            CardOperation::BrowserAuthenticate {
                origin,
                key_profile,
                algorithm,
                digest,
            } => Self {
                travel_fields: None,
                kind: RappOperationKind::BrowserAuthenticate,
                certificate_fingerprint: None,
                display_context: Some(origin.as_str().to_owned()),
                contained_files: None,
                key_profile: Some(exported_key_profile(*key_profile)),
                algorithm: Some(exported_algorithm(*algorithm)),
                digest: digest.clone(),
                document_names: Vec::new(),
                digests: Vec::new(),
            },
            CardOperation::WebEidAuthenticate {
                origin,
                certificate_fingerprint,
                nonce_hash: _,
                key_profile,
                algorithm,
                digest,
            } => Self {
                travel_fields: None,
                kind: RappOperationKind::WebEidAuthenticate,
                certificate_fingerprint: Some(certificate_fingerprint.as_bytes().to_vec()),
                display_context: Some(origin.as_str().to_owned()),
                contained_files: None,
                key_profile: Some(exported_key_profile(*key_profile)),
                algorithm: Some(exported_algorithm(*algorithm)),
                digest: digest.clone(),
                document_names: Vec::new(),
                digests: Vec::new(),
            },
            CardOperation::SignDocument {
                document_name,
                contained_files,
                key_profile,
                algorithm,
                digest,
            } => Self {
                travel_fields: None,
                kind: RappOperationKind::SignDocument,
                certificate_fingerprint: None,
                display_context: Some(document_name.as_str().to_owned()),
                contained_files: contained_files.as_ref().map(|files| files.names().to_vec()),
                key_profile: Some(exported_key_profile(*key_profile)),
                algorithm: Some(exported_algorithm(*algorithm)),
                digest: digest.clone(),
                document_names: Vec::new(),
                digests: Vec::new(),
            },
            CardOperation::BatchSignDocuments {
                document_names,
                key_profile,
                algorithm,
                digests,
            } => Self {
                travel_fields: None,
                kind: RappOperationKind::BatchSignDocuments,
                certificate_fingerprint: None,
                display_context: None,
                contained_files: None,
                key_profile: Some(exported_key_profile(*key_profile)),
                algorithm: Some(exported_algorithm(*algorithm)),
                digest: Vec::new(),
                document_names: document_names
                    .iter()
                    .map(|name| name.as_str().to_owned())
                    .collect(),
                digests: digests.clone(),
            },
        })
    }
}
