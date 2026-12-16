// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.ODF Object Directory File parser (PKCS#15 v1.1 sections 5.5,
//! 6.1.7, and 6.2).

use refineid_apdu::FileId;
use refineid_ber::BerTlvAny;

use super::ber::{
    CONTEXT_CONSTRUCTED_MASK, CONTEXT_CONSTRUCTED_VALUE, END_OF_CONTENTS_OCTET, PADDING_FF_OCTET,
    TAG_AUTH_OBJECTS, TAG_CERTIFICATES, TAG_DATA_OBJECTS, TAG_DIRECT_PROTECTED,
    TAG_INDIRECT_PROTECTED, TAG_OBJECTS, TAG_PRIVATE_KEYS, TAG_PUBLIC_KEYS, TAG_SECRET_KEYS,
    TAG_SEQUENCE, TAG_TRUSTED_CERTIFICATES, TAG_TRUSTED_PUBLIC_KEYS, TAG_USEFUL_CERTIFICATES,
};
use super::file::{FileContent, Pkcs15Path, parse_path};

/// EF.ODF, the ISO/IEC 7816-15 / PKCS#15 v1.1 section 5.5 Object
/// Directory File under a PKCS#15 application.
pub const EF_ODF_FID: FileId = FileId::from_u16(0x5031);

/// One object class EF.ODF can name (PKCS#15 v1.1 section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectClass {
    /// Private keys (EF.PrKDF).
    PrivateKeys,
    /// Public keys (EF.PuKDF).
    PublicKeys,
    /// Trusted public keys (EF.PuKDF-trusted).
    TrustedPublicKeys,
    /// Secret keys (EF.SKDF).
    SecretKeys,
    /// End-entity certificates (EF.CDF).
    Certificates,
    /// Trusted CA certificates (EF.CDF-trusted).
    TrustedCertificates,
    /// Useful CA / intermediate certificates (EF.CDF-useful).
    UsefulCertificates,
    /// Data objects (EF.DODF).
    DataObjects,
    /// Authentication objects (EF.AOD).
    AuthObjects,
}

impl ObjectClass {
    const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            TAG_PRIVATE_KEYS => Some(Self::PrivateKeys),
            TAG_PUBLIC_KEYS => Some(Self::PublicKeys),
            TAG_TRUSTED_PUBLIC_KEYS => Some(Self::TrustedPublicKeys),
            TAG_SECRET_KEYS => Some(Self::SecretKeys),
            TAG_CERTIFICATES => Some(Self::Certificates),
            TAG_TRUSTED_CERTIFICATES => Some(Self::TrustedCertificates),
            TAG_USEFUL_CERTIFICATES => Some(Self::UsefulCertificates),
            TAG_DATA_OBJECTS => Some(Self::DataObjects),
            TAG_AUTH_OBJECTS => Some(Self::AuthObjects),
            _ => None,
        }
    }

    /// Human-readable label for diagnostics and errors.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PrivateKeys => "private keys",
            Self::PublicKeys => "public keys",
            Self::TrustedPublicKeys => "trusted public keys",
            Self::SecretKeys => "secret keys",
            Self::Certificates => "certificates",
            Self::TrustedCertificates => "trusted certificates",
            Self::UsefulCertificates => "useful certificates",
            Self::DataObjects => "data objects",
            Self::AuthObjects => "authentication objects",
        }
    }
}

/// Where one EF.ODF record says its objects live (PKCS#15 v1.1 section
/// 6.1.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectDirectoryLocation {
    /// Plain directory file named by its full PKCS#15 path.
    File(Pkcs15Path),
    /// Objects encoded inline in the EF.ODF record itself.
    Inline,
    /// Objects enveloped / protected rather than stored in a plain
    /// directory file.
    Protected,
}

/// One EF.ODF record pairing an [`ObjectClass`] with its location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectDirectoryEntry {
    class: ObjectClass,
    location: ObjectDirectoryLocation,
}

impl ObjectDirectoryEntry {
    /// The object class this record names.
    #[must_use]
    pub const fn class(&self) -> ObjectClass {
        self.class
    }

    /// Where this record places the class's objects.
    #[must_use]
    pub const fn location(&self) -> &ObjectDirectoryLocation {
        &self.location
    }
}

/// Outcome of parsing an EF.ODF file read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectDirectoryRead {
    /// Confirmed EOF and every record framed.
    Parsed(ObjectDirectory),
    /// The read stopped before the card confirmed end of file.
    Incomplete,
    /// The octets were not a valid record-oriented `PKCS15Objects`
    /// sequence.
    Malformed,
}

/// EF.ODF: the PKCS#15 Object Directory File, in card order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectDirectory {
    entries: Vec<ObjectDirectoryEntry>,
}

impl ObjectDirectory {
    /// Validate a confirmed EF.ODF read.
    #[must_use]
    pub fn of(content: FileContent) -> ObjectDirectoryRead {
        if !content.is_confirmed() {
            return ObjectDirectoryRead::Incomplete;
        }
        parse_object_directory(content.as_bytes())
            .map_or(ObjectDirectoryRead::Malformed, |entries| {
                ObjectDirectoryRead::Parsed(Self { entries })
            })
    }

    /// Every recognized record published in EF.ODF, in file order.
    #[must_use]
    pub fn entries(&self) -> &[ObjectDirectoryEntry] {
        &self.entries
    }

    /// Every plain file path published for `class`, in file order.
    ///
    /// Returns `None` if `class` has no entries or if any entry for
    /// `class` uses an inline or protected location that cannot be read
    /// as a plain directory file (so callers never silently miss
    /// records stored in an unreadable location).
    #[must_use]
    pub fn plain_file_paths(&self, class: ObjectClass) -> Option<Vec<&Pkcs15Path>> {
        let mut paths = Vec::new();
        for entry in &self.entries {
            if entry.class != class {
                continue;
            }
            match &entry.location {
                ObjectDirectoryLocation::File(path) => paths.push(path),
                ObjectDirectoryLocation::Inline | ObjectDirectoryLocation::Protected => {
                    return None;
                }
            }
        }
        (!paths.is_empty()).then_some(paths)
    }
}

fn parse_object_directory(bytes: &[u8]) -> Option<Vec<ObjectDirectoryEntry>> {
    let mut entries = Vec::new();
    let mut rest = bytes;
    while let Some(&first) = rest.first() {
        if first == END_OF_CONTENTS_OCTET || first == PADDING_FF_OCTET {
            if rest.iter().all(|&octet| octet == first) {
                break;
            }
            return None;
        }
        let record = BerTlvAny::parse(rest).ok()?;
        let tag = u8::try_from(record.tag()).ok()?;
        if tag & CONTEXT_CONSTRUCTED_MASK != CONTEXT_CONSTRUCTED_VALUE {
            return None;
        }
        if let Some(class) = ObjectClass::from_tag(tag) {
            entries.push(ObjectDirectoryEntry {
                class,
                location: parse_directory_location(record.value())?,
            });
        }
        rest = rest.get(record.size()..)?;
    }
    Some(entries)
}

fn parse_directory_location(value: &[u8]) -> Option<ObjectDirectoryLocation> {
    let choice = BerTlvAny::parse(value).ok()?;
    if choice.size() != value.len() {
        return None;
    }
    if choice.tag() == TAG_SEQUENCE {
        return parse_path(choice.value()).map(ObjectDirectoryLocation::File);
    }
    match u8::try_from(choice.tag()).ok()? {
        TAG_OBJECTS => Some(ObjectDirectoryLocation::Inline),
        TAG_INDIRECT_PROTECTED | TAG_DIRECT_PROTECTED => Some(ObjectDirectoryLocation::Protected),
        _ => None,
    }
}
