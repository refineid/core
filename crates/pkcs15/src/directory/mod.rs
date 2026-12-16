// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO/IEC 7816-4 and ISO/IEC 7816-15 / PKCS#15 v1.1 directory parsers.
//!
//! A standards-compliant smart card publishes its application inventory
//! in EF.DIR (ISO/IEC 7816-4 section 8.2.1.2), its PKCS#15 object
//! directory files in EF.ODF (PKCS#15 v1.1 section 6.2), its
//! certificates in EF.CDF (section 6.6), its private keys in EF.PrKDF
//! (section 6.3), and its authentication objects in EF.AOD (section
//! 6.8). Parsing these structures at the card boundary lets higher
//! layers discover application AIDs, certificate paths, key references,
//! and PIN parameters directly from the card rather than hardcoding
//! card-generation layouts.
//!
//! Nothing in this module transmits APDUs; every type here sits at the
//! pure parsing border between a confirmed file read and card-profile
//! decisions.

mod application;
mod attributes;
mod ber;
mod credentials;
mod directories;
mod file;
mod odf;

pub use application::{
    ApplicationDirectory, ApplicationDirectoryEntry, ApplicationDirectoryRead, ApplicationLabel,
    DirectoryLookup, EF_DIR_FID, ESTONIAN_EID_APPLICATION_LABEL, EmptyApplicationLabel,
};
pub(crate) use attributes::parse_common_object_attributes;
pub use attributes::{
    AuthenticationKeyReference, KeyReference, KeyUsageFlags, ObjectIdentifier, ObjectLabel,
    QualifiedKeyReference,
};
#[allow(unused_imports)]
pub(crate) use attributes::{CommonObjectAttributes, MAXIMUM_IDENTIFIER_OCTETS};
pub(crate) use ber::{bit_string_flag, validate_bit_string};
pub use credentials::{
    AuthenticationCredentialLookup, Credential, CredentialDirectory, CredentialPairingError,
    DiscoveredAuthenticationProfile, DiscoveredQualifiedSignatureProfile,
    QualifiedSignatureCredentialLookup,
};
pub use directories::{
    CertificateDirectory, CertificateDirectoryEntry, CertificateDirectoryRead, PrivateKeyDirectory,
    PrivateKeyDirectoryEntry, PrivateKeyDirectoryRead,
};
pub use file::{CertificateRead, DerCertificate, FileContent, FileEnd, PathSlice, Pkcs15Path};
pub use odf::{
    EF_ODF_FID, ObjectClass, ObjectDirectory, ObjectDirectoryEntry, ObjectDirectoryLocation,
    ObjectDirectoryRead,
};

#[cfg(test)]
use ber::{
    DER_SEQUENCE_TAG_OCTET, END_OF_CONTENTS_OCTET, INDEFINITE_LENGTH, PADDING_FF_OCTET,
    TAG_APPLICATION_IDENTIFIER, TAG_APPLICATION_LABEL, TAG_APPLICATION_PATH,
    TAG_APPLICATION_TEMPLATE, TAG_AUTH_OBJECTS, TAG_BIT_STRING, TAG_CERTIFICATES,
    TAG_DIRECT_OBJECT_VALUE, TAG_INTEGER, TAG_OBJECTS, TAG_OCTET_STRING, TAG_PATH_LENGTH,
    TAG_PRINTABLE_STRING, TAG_PRIVATE_EC_KEY, TAG_PRIVATE_KEYS, TAG_SEQUENCE, TAG_TYPE_ATTRIBUTES,
    TAG_UTF8_STRING, TAG_X509_ATTRIBUTE_CERTIFICATE,
};

#[cfg(test)]
mod tests;
