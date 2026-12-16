// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.CDF (certificate directory) and EF.PrKDF (private-key directory)
//! types and parsers (PKCS#15 v1.1 sections 6.3 and 6.6).

use refineid_apdu::FileId;

use super::attributes::{
    AuthenticationKeyReference, KeyReference, KeyUsageFlags, ObjectIdentifier, ObjectLabel,
    ObjectValueLocation, parse_common_object_attributes, parse_object_value_field,
    parse_pkcs15_object,
};
use super::ber::{
    DER_SEQUENCE_TAG_OCTET, INTEGER_SIGN_MASK, OCTET_BITS, TAG_BIT_STRING, TAG_BOOLEAN,
    TAG_CV_CERTIFICATE, TAG_INTEGER, TAG_OCTET_STRING, TAG_PRIVATE_EC_KEY, TAG_PRIVATE_KEA_KEY,
    TAG_SEQUENCE, TAG_X509_ATTRIBUTE_CERTIFICATE, parse_record_list, tlvs, validate_bit_string,
};
use super::file::{FileContent, Pkcs15Path};

/// PKCS#15 v1.1 section 6.1.9: a key reference is an INTEGER in 0..=255
/// (at most two octets in minimal DER, including a leading zero octet).
const MAXIMUM_REFERENCE_OCTETS: usize = 2;

/// One certificate record from EF.CDF (PKCS#15 v1.1 section 6.6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateDirectoryEntry {
    is_x509: bool,
    label: Option<ObjectLabel>,
    identifier: ObjectIdentifier,
    path: Option<Pkcs15Path>,
}

impl CertificateDirectoryEntry {
    /// Whether this record is an `x509Certificate` choice (universal
    /// SEQUENCE) rather than an attribute, PGP, WTLS, or CV
    /// certificate.
    #[must_use]
    pub const fn is_x509(&self) -> bool {
        self.is_x509
    }

    /// Display label from `CommonObjectAttributes`, when present.
    #[must_use]
    pub const fn label(&self) -> Option<&ObjectLabel> {
        self.label.as_ref()
    }

    /// Identifier shared with the certificate's private key.
    #[must_use]
    pub const fn identifier(&self) -> &ObjectIdentifier {
        &self.identifier
    }

    /// Full PKCS#15 path to the certificate file, when the value is a
    /// readable path.
    #[must_use]
    pub const fn path(&self) -> Option<&Pkcs15Path> {
        self.path.as_ref()
    }

    /// Trailing elementary file identifier, when the value is a
    /// readable path.
    #[must_use]
    pub fn file(&self) -> Option<FileId> {
        self.path.as_ref().map(Pkcs15Path::file)
    }
}

/// One private-key record from EF.PrKDF (PKCS#15 v1.1 section 6.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateKeyDirectoryEntry {
    label: Option<ObjectLabel>,
    auth_id: Option<ObjectIdentifier>,
    identifier: ObjectIdentifier,
    usage: KeyUsageFlags,
    key_reference: Option<KeyReference>,
}

impl PrivateKeyDirectoryEntry {
    /// Display label from `CommonObjectAttributes`, when present.
    #[must_use]
    pub const fn label(&self) -> Option<&ObjectLabel> {
        self.label.as_ref()
    }

    /// MSE:SET key reference when present and proven to be an
    /// authentication key (`sign` set, `nonRepudiation` clear).
    #[must_use]
    pub const fn authentication_key_reference(&self) -> Option<AuthenticationKeyReference> {
        if self.usage.is_authentication() {
            match self.key_reference {
                Some(reference) => Some(AuthenticationKeyReference::of(reference)),
                None => None,
            }
        } else {
            None
        }
    }

    /// `CommonObjectAttributes.authId`, linking this private key to the
    /// authentication object (PIN) in EF.AOD that protects it.
    #[must_use]
    pub const fn auth_id(&self) -> Option<&ObjectIdentifier> {
        self.auth_id.as_ref()
    }

    /// Identifier shared with the private key's certificate.
    #[must_use]
    pub const fn identifier(&self) -> &ObjectIdentifier {
        &self.identifier
    }

    /// Declared `KeyUsageFlags` from `CommonKeyAttributes`.
    #[must_use]
    pub const fn usage(&self) -> KeyUsageFlags {
        self.usage
    }

    /// MSE:SET key reference, when published.
    #[must_use]
    pub const fn key_reference(&self) -> Option<KeyReference> {
        self.key_reference
    }
}

/// Outcome of parsing an EF.CDF file read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateDirectoryRead {
    /// Confirmed EOF and every record framed.
    Parsed(CertificateDirectory),
    /// The read stopped before the card confirmed end of file.
    Incomplete,
    /// The octets were not a valid `CertificateType` record list.
    Malformed,
}

/// Outcome of parsing an EF.PrKDF file read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateKeyDirectoryRead {
    /// Confirmed EOF and every record framed.
    Parsed(PrivateKeyDirectory),
    /// The read stopped before the card confirmed end of file.
    Incomplete,
    /// The octets were not a valid `PrivateKeyType` record list.
    Malformed,
}

/// EF.CDF: the card's certificate directory, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateDirectory {
    entries: Vec<CertificateDirectoryEntry>,
}

impl CertificateDirectory {
    /// Validate a confirmed EF.CDF read.
    #[must_use]
    pub fn of(content: FileContent) -> CertificateDirectoryRead {
        if !content.is_confirmed() {
            return CertificateDirectoryRead::Incomplete;
        }
        parse_certificate_directory(content.as_bytes())
            .map_or(CertificateDirectoryRead::Malformed, |entries| {
                CertificateDirectoryRead::Parsed(Self { entries })
            })
    }

    /// Combine entries from multiple EF.CDF files listed by EF.ODF.
    pub(crate) fn merge(directories: Vec<Self>) -> Self {
        let mut entries = Vec::new();
        for directory in directories {
            entries.extend(directory.entries);
        }
        Self { entries }
    }

    /// Every certificate entry published by the card, in file order.
    #[must_use]
    pub fn entries(&self) -> &[CertificateDirectoryEntry] {
        &self.entries
    }
}

/// EF.PrKDF: the card's private-key directory, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateKeyDirectory {
    entries: Vec<PrivateKeyDirectoryEntry>,
}

impl PrivateKeyDirectory {
    /// Validate a confirmed EF.PrKDF read.
    #[must_use]
    pub fn of(content: FileContent) -> PrivateKeyDirectoryRead {
        if !content.is_confirmed() {
            return PrivateKeyDirectoryRead::Incomplete;
        }
        parse_private_key_directory(content.as_bytes())
            .map_or(PrivateKeyDirectoryRead::Malformed, |entries| {
                PrivateKeyDirectoryRead::Parsed(Self { entries })
            })
    }

    /// Combine entries from multiple EF.PrKDF files listed by EF.ODF.
    pub(crate) fn merge(directories: Vec<Self>) -> Self {
        let mut entries = Vec::new();
        for directory in directories {
            entries.extend(directory.entries);
        }
        Self { entries }
    }

    /// Every private-key entry published by the card, in file order.
    #[must_use]
    pub fn entries(&self) -> &[PrivateKeyDirectoryEntry] {
        &self.entries
    }
}

fn parse_certificate_directory(bytes: &[u8]) -> Option<Vec<CertificateDirectoryEntry>> {
    parse_record_list(bytes, is_certificate_type)?
        .into_iter()
        .map(|record| parse_certificate_entry(record.tag() == TAG_SEQUENCE, record.value()))
        .collect()
}

fn parse_private_key_directory(bytes: &[u8]) -> Option<Vec<PrivateKeyDirectoryEntry>> {
    parse_record_list(bytes, is_private_key_type)?
        .into_iter()
        .map(|record| parse_private_key_entry(record.value()))
        .collect()
}

fn is_certificate_type(tag: u8) -> bool {
    tag == DER_SEQUENCE_TAG_OCTET
        || (TAG_X509_ATTRIBUTE_CERTIFICATE..=TAG_CV_CERTIFICATE).contains(&tag)
}

fn is_private_key_type(tag: u8) -> bool {
    tag == DER_SEQUENCE_TAG_OCTET || (TAG_PRIVATE_EC_KEY..=TAG_PRIVATE_KEA_KEY).contains(&tag)
}

fn parse_certificate_entry(is_x509: bool, body: &[u8]) -> Option<CertificateDirectoryEntry> {
    let fields = parse_pkcs15_object(body)?;
    let common = parse_common_object_attributes(fields.common)?;
    let identifier = parse_certificate_attributes(fields.class)?;
    let location = parse_object_value_field(fields.type_attributes)?;
    let path = match location {
        ObjectValueLocation::Path(path) => Some(path),
        ObjectValueLocation::Empty | ObjectValueLocation::Other => None,
    };
    Some(CertificateDirectoryEntry {
        is_x509,
        label: common.label,
        identifier,
        path,
    })
}

fn parse_private_key_entry(body: &[u8]) -> Option<PrivateKeyDirectoryEntry> {
    let fields = parse_pkcs15_object(body)?;
    let common = parse_common_object_attributes(fields.common)?;
    let (identifier, usage, key_reference) = parse_key_attributes(fields.class)?;
    parse_object_value_field(fields.type_attributes)?;
    Some(PrivateKeyDirectoryEntry {
        label: common.label,
        auth_id: common.auth_id,
        identifier,
        usage,
        key_reference,
    })
}

fn parse_certificate_attributes(value: &[u8]) -> Option<ObjectIdentifier> {
    let fields = tlvs(value)?;
    let identifier = fields.first()?;
    if identifier.tag() != TAG_OCTET_STRING {
        return None;
    }
    ObjectIdentifier::of(identifier.value().to_vec())
}

fn parse_key_attributes(
    value: &[u8],
) -> Option<(ObjectIdentifier, KeyUsageFlags, Option<KeyReference>)> {
    let mut fields = tlvs(value)?.into_iter().peekable();
    let identifier = fields.next()?;
    if identifier.tag() != TAG_OCTET_STRING {
        return None;
    }
    let usage_tlv = fields.next()?;
    if usage_tlv.tag() != TAG_BIT_STRING {
        return None;
    }
    let usage = KeyUsageFlags::parse_bit_string(usage_tlv.value())?;
    let _native = fields.next_if(|field| field.tag() == TAG_BOOLEAN);
    if let Some(access_flags) = fields.next_if(|field| field.tag() == TAG_BIT_STRING) {
        validate_bit_string(access_flags.value())?;
    }
    let key_reference = match fields.next_if(|field| field.tag() == TAG_INTEGER) {
        Some(field) => Some(parse_reference(field.value())?),
        None => None,
    };
    Some((
        ObjectIdentifier::of(identifier.value().to_vec())?,
        usage,
        key_reference,
    ))
}

fn parse_reference(bytes: &[u8]) -> Option<KeyReference> {
    if bytes.is_empty() || bytes.len() > MAXIMUM_REFERENCE_OCTETS {
        return None;
    }
    if bytes.first()? & INTEGER_SIGN_MASK != 0 {
        return None;
    }
    let mut value = 0_u16;
    for octet in bytes {
        value = value
            .checked_shl(OCTET_BITS)?
            .checked_add(u16::from(*octet))?;
    }
    u8::try_from(value).ok().map(KeyReference::of)
}
