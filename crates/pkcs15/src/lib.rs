// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#15 file-system reads for FINEID and Estonian eID cards.
//!
//! The operations layer on any `refineid-apdu` transport as default
//! trait methods and issue only replay-safe typed commands; certificate
//! files on FINEID cards are public and nothing here touches a
//! credential path. Consumers receive DER bytes and typed serials;
//! X.509 interpretation and reader discovery stay outside this crate.

pub mod aod;
pub mod chip_serial;
pub mod directory;
pub mod document_number;
pub mod fs;
pub mod token_info;

pub use aod::{
    AuthenticationObjects, AuthenticationObjectsError, AuthenticationObjectsRead, EF_AOD_FID,
    PasswordFlags, PasswordLengthRange, PasswordObject,
};
pub use chip_serial::{ChipSerial, PrintedSerial, derive_printed_serial, render_chip_serial};
pub use directory::{
    ApplicationDirectory, ApplicationDirectoryEntry, ApplicationDirectoryRead, ApplicationLabel,
    AuthenticationCredentialLookup, AuthenticationKeyReference, CertificateDirectory,
    CertificateDirectoryEntry, CertificateDirectoryRead, CertificateRead, Credential,
    CredentialDirectory, CredentialPairingError, DerCertificate, DirectoryLookup,
    DiscoveredAuthenticationProfile, DiscoveredQualifiedSignatureProfile, EF_DIR_FID, EF_ODF_FID,
    ESTONIAN_EID_APPLICATION_LABEL, EmptyApplicationLabel, FileContent, FileEnd, KeyReference,
    KeyUsageFlags, ObjectClass, ObjectDirectory, ObjectDirectoryEntry, ObjectDirectoryLocation,
    ObjectDirectoryRead, ObjectIdentifier, ObjectLabel, PathSlice, Pkcs15Path, PrivateKeyDirectory,
    PrivateKeyDirectoryEntry, PrivateKeyDirectoryRead, QualifiedKeyReference,
    QualifiedSignatureCredentialLookup,
};
pub use document_number::{DOCUMENT_NUMBER_CHARS, DocumentNumber, DocumentNumberError};
pub use fs::{
    CertSlot, CertificateProgress, DF_ESIGN_FID, DF_ESTONIAN_AWP_FID,
    DF_ESTONIAN_PERSONAL_DATA_FID, DF_ESTONIAN_QSCD_FID, EF_AUTH_CERT_ALT_FID, EF_AUTH_CERT_FID,
    EF_ESTONIAN_2025_AUTH_CERT_FID, EF_ESTONIAN_2025_SIGN_CERT_FID,
    EF_ESTONIAN_DOCUMENT_NUMBER_FID, EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID, EF_ISSUING_CA_ECC_FID,
    EF_ROOT_CA_FID, EF_SIGN_CERT_ALT_FID, EF_SIGN_CERT_FID, EF_TOKEN_INFO_FID, ESIGN_AID,
    PKCS15_AID, Pkcs15Error, Pkcs15Ops, read_certificate_with_progress,
};
pub use refineid_x509::UnvalidatedCertificate;
pub use token_info::{TokenInfo, TokenSerial};

#[cfg(kani)]
mod proofs;
