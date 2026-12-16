// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Paired PKCS#15 credentials and discovered authentication /
//! qualified-signature profiles.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use refineid_apdu::{Aid, FileId};

use crate::aod::PasswordObject;

use super::attributes::{
    AuthenticationKeyReference, KeyReference, ObjectIdentifier, QualifiedKeyReference,
};
use super::directories::{
    CertificateDirectory, CertificateDirectoryEntry, PrivateKeyDirectory, PrivateKeyDirectoryEntry,
};
use super::file::Pkcs15Path;

/// One certificate paired with the private key sharing its PKCS#15
/// `Identifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    certificate: CertificateDirectoryEntry,
    key: PrivateKeyDirectoryEntry,
}

impl Credential {
    /// The certificate directory entry.
    #[must_use]
    pub const fn certificate(&self) -> &CertificateDirectoryEntry {
        &self.certificate
    }

    /// The private-key directory entry.
    #[must_use]
    pub const fn key(&self) -> &PrivateKeyDirectoryEntry {
        &self.key
    }

    /// The identifier shared by certificate and private key.
    #[must_use]
    pub const fn identifier(&self) -> &ObjectIdentifier {
        self.certificate.identifier()
    }

    /// The certificate's readable PKCS#15 path, if published.
    #[must_use]
    pub const fn path(&self) -> Option<&Pkcs15Path> {
        self.certificate.path()
    }

    /// The certificate's trailing elementary file, if published.
    #[must_use]
    pub fn file(&self) -> Option<FileId> {
        self.certificate.file()
    }

    /// The MSE:SET key reference, if published.
    #[must_use]
    pub const fn key_reference(&self) -> Option<KeyReference> {
        self.key.key_reference()
    }
}

/// Why EF.CDF and EF.PrKDF could not be paired into unambiguous
/// credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialPairingError {
    /// Two certificates share an identifier.
    DuplicateCertificate,
    /// Two private keys share an identifier.
    DuplicateKey,
    /// Two paired credentials claim the same MSE:SET key reference.
    DuplicateKeyReference,
}

impl fmt::Display for CredentialPairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DuplicateCertificate => "two certificates share an identifier",
            Self::DuplicateKey => "two private keys share an identifier",
            Self::DuplicateKeyReference => "two credentials share a key reference",
        })
    }
}

impl core::error::Error for CredentialPairingError {}

/// Result of selecting the authentication credential from a paired
/// [`CredentialDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticationCredentialLookup<'a> {
    /// No paired credential declares authentication key usage.
    Absent,
    /// More than one paired credential declares authentication key
    /// usage, so no unique authentication credential can be chosen.
    Ambiguous,
    /// Exactly one paired credential declares authentication key usage.
    Unique(&'a Credential),
}

/// Result of selecting the qualified-signature credential from a paired
/// [`CredentialDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QualifiedSignatureCredentialLookup<'a> {
    /// No paired credential declares non-repudiation key usage.
    Absent,
    /// More than one paired credential declares non-repudiation key
    /// usage, so no unique qualified-signature credential can be chosen.
    Ambiguous,
    /// Exactly one paired credential declares non-repudiation key usage.
    Unique(&'a Credential),
}

/// Credentials formed by pairing EF.CDF and EF.PrKDF by `Identifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialDirectory {
    entries: Vec<Credential>,
}

impl CredentialDirectory {
    /// Pair every certificate with the private key sharing its
    /// identifier, ignoring unpaired certificates (such as CA
    /// certificates in EF.CDF) and unpaired keys while rejecting
    /// duplicate identifiers or colliding key references.
    ///
    /// # Errors
    /// [`CredentialPairingError`] when either directory repeats an
    /// identifier or two paired credentials claim the same key
    /// reference.
    pub fn of(
        certificates: &CertificateDirectory,
        keys: &PrivateKeyDirectory,
    ) -> Result<Self, CredentialPairingError> {
        let mut key_by_id = BTreeMap::new();
        for key in keys.entries() {
            if key_by_id.insert(key.identifier().as_bytes(), key).is_some() {
                return Err(CredentialPairingError::DuplicateKey);
            }
        }
        let mut seen_certs = BTreeSet::new();
        let mut seen_refs = BTreeSet::new();
        let mut entries = Vec::with_capacity(certificates.entries().len());
        for certificate in certificates.entries() {
            if !seen_certs.insert(certificate.identifier().as_bytes()) {
                return Err(CredentialPairingError::DuplicateCertificate);
            }
            if let Some(&key) = key_by_id.get(certificate.identifier().as_bytes()) {
                if let Some(reference) = key.key_reference()
                    && !seen_refs.insert(reference.as_u8())
                {
                    return Err(CredentialPairingError::DuplicateKeyReference);
                }
                entries.push(Credential {
                    certificate: certificate.clone(),
                    key: key.clone(),
                });
            }
        }
        Ok(Self { entries })
    }

    /// Every paired credential, in CDF order.
    #[must_use]
    pub fn entries(&self) -> &[Credential] {
        &self.entries
    }

    /// Find the single credential whose private key declares
    /// authentication usage (`sign` set, `nonRepudiation` clear).
    #[must_use]
    pub fn unique_authentication_credential(&self) -> AuthenticationCredentialLookup<'_> {
        let mut matching = self
            .entries
            .iter()
            .filter(|credential| credential.key().usage().is_authentication());
        let Some(first) = matching.next() else {
            return AuthenticationCredentialLookup::Absent;
        };
        if matching.next().is_some() {
            return AuthenticationCredentialLookup::Ambiguous;
        }
        AuthenticationCredentialLookup::Unique(first)
    }

    /// Find the single credential whose private key declares qualified
    /// signature usage (`nonRepudiation` set).
    #[must_use]
    pub fn unique_qualified_signature_credential(&self) -> QualifiedSignatureCredentialLookup<'_> {
        let mut matching = self
            .entries
            .iter()
            .filter(|credential| credential.key().usage().is_qualified_signature());
        let Some(first) = matching.next() else {
            return QualifiedSignatureCredentialLookup::Absent;
        };
        if matching.next().is_some() {
            return QualifiedSignatureCredentialLookup::Ambiguous;
        }
        QualifiedSignatureCredentialLookup::Unique(first)
    }
}

/// Complete ISO/IEC 7816-15 qualified-signature profile discovered
/// purely from a card's EF.ODF, EF.CDF, EF.PrKDF, and EF.AOD under a
/// given application AID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredQualifiedSignatureProfile {
    application_aid: Aid,
    sign_cert_path: Pkcs15Path,
    sign_key_reference: QualifiedKeyReference,
    aod_path: Pkcs15Path,
    pin2_auth_id: ObjectIdentifier,
    pin2: PasswordObject,
    puk: Option<PasswordObject>,
}

impl DiscoveredQualifiedSignatureProfile {
    pub(crate) const fn new(
        application_aid: Aid,
        sign_cert_path: Pkcs15Path,
        sign_key_reference: QualifiedKeyReference,
        aod_path: Pkcs15Path,
        pin2_auth_id: ObjectIdentifier,
        pin2: PasswordObject,
        puk: Option<PasswordObject>,
    ) -> Self {
        Self {
            application_aid,
            sign_cert_path,
            sign_key_reference,
            aod_path,
            pin2_auth_id,
            pin2,
            puk,
        }
    }

    /// Application identifier selected for this PKCS#15 profile.
    #[must_use]
    pub const fn application_aid(&self) -> &Aid {
        &self.application_aid
    }

    /// Full PKCS#15 path of the X.509 qualified-signature certificate.
    #[must_use]
    pub const fn sign_cert_path(&self) -> &Pkcs15Path {
        &self.sign_cert_path
    }

    /// MSE:SET key reference of the qualified-signature private key.
    #[must_use]
    pub const fn sign_key_reference(&self) -> QualifiedKeyReference {
        self.sign_key_reference
    }

    /// Full PKCS#15 path of the EF.AOD file that lists [`Self::pin2`].
    #[must_use]
    pub const fn aod_path(&self) -> &Pkcs15Path {
        &self.aod_path
    }

    /// PKCS#15 `authId` linking the qualified-signature key to
    /// [`Self::pin2`].
    #[must_use]
    pub const fn pin2_auth_id(&self) -> &ObjectIdentifier {
        &self.pin2_auth_id
    }

    /// Qualified-signature PIN 2 object parsed from EF.AOD.
    #[must_use]
    pub const fn pin2(&self) -> &PasswordObject {
        &self.pin2
    }

    /// Protecting PUK object parsed from EF.AOD, when linked by
    /// `CommonObjectAttributes.authId`.
    #[must_use]
    pub const fn puk(&self) -> Option<&PasswordObject> {
        self.puk.as_ref()
    }
}

/// Complete ISO/IEC 7816-15 authentication profile discovered purely
/// from a card's EF.ODF, EF.CDF, EF.PrKDF, and EF.AOD under a given
/// application AID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredAuthenticationProfile {
    application_aid: Aid,
    auth_cert_path: Pkcs15Path,
    auth_key_reference: AuthenticationKeyReference,
    aod_path: Pkcs15Path,
    pin1_auth_id: ObjectIdentifier,
    pin1: PasswordObject,
    puk: Option<PasswordObject>,
}

impl DiscoveredAuthenticationProfile {
    pub(crate) const fn new(
        application_aid: Aid,
        auth_cert_path: Pkcs15Path,
        auth_key_reference: AuthenticationKeyReference,
        aod_path: Pkcs15Path,
        pin1_auth_id: ObjectIdentifier,
        pin1: PasswordObject,
        puk: Option<PasswordObject>,
    ) -> Self {
        Self {
            application_aid,
            auth_cert_path,
            auth_key_reference,
            aod_path,
            pin1_auth_id,
            pin1,
            puk,
        }
    }

    /// Application identifier selected for this PKCS#15 profile.
    #[must_use]
    pub const fn application_aid(&self) -> &Aid {
        &self.application_aid
    }

    /// Full PKCS#15 path of the X.509 authentication certificate.
    #[must_use]
    pub const fn auth_cert_path(&self) -> &Pkcs15Path {
        &self.auth_cert_path
    }

    /// MSE:SET key reference of the authentication private key.
    #[must_use]
    pub const fn auth_key_reference(&self) -> AuthenticationKeyReference {
        self.auth_key_reference
    }

    /// Full PKCS#15 path of the EF.AOD file that lists [`Self::pin1`].
    #[must_use]
    pub const fn aod_path(&self) -> &Pkcs15Path {
        &self.aod_path
    }

    /// PKCS#15 `authId` linking the authentication key to [`Self::pin1`].
    #[must_use]
    pub const fn pin1_auth_id(&self) -> &ObjectIdentifier {
        &self.pin1_auth_id
    }

    /// Authentication PIN object parsed from EF.AOD.
    #[must_use]
    pub const fn pin1(&self) -> &PasswordObject {
        &self.pin1
    }

    /// Protecting PUK object parsed from EF.AOD, when linked by
    /// `CommonObjectAttributes.authId`.
    #[must_use]
    pub const fn puk(&self) -> Option<&PasswordObject> {
        self.puk.as_ref()
    }
}
