// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PKCS#15 common object, identifier, key-reference, and key-usage
//! attributes (v1.1 sections 6.1.2, 6.1.5, 6.1.8, 6.1.9, and 6.1.13).

use refineid_ber::BerTlvAny;

use super::ber::{
    TAG_BIT_STRING, TAG_DIRECT_OBJECT_VALUE, TAG_DIRECT_PROTECTED_OBJECT_VALUE,
    TAG_INDIRECT_PROTECTED_OBJECT_VALUE, TAG_OCTET_STRING, TAG_PRINTABLE_STRING, TAG_SEQUENCE,
    TAG_SUB_CLASS_ATTRIBUTES, TAG_TYPE_ATTRIBUTES, TAG_UTF8_STRING, bit_string_flag, tlvs,
    validate_bit_string,
};
use super::file::{Pkcs15Path, parse_path_fields, pkcs15_path_from_octets};

/// PKCS#15 v1.1 sections 6.1.2, 6.3.1 and 6.6.1: maximum identifier and
/// label lengths.
pub(crate) const MAXIMUM_IDENTIFIER_OCTETS: usize = 255;
const MAXIMUM_LABEL_OCTETS: usize = 255;

/// Bit positions in PKCS#15 v1.1 section 6.1.9 `KeyUsageFlags`.
const KEY_USAGE_DECRYPT_BIT: usize = 1;
const KEY_USAGE_SIGN_BIT: usize = 2;
const KEY_USAGE_DERIVE_BIT: usize = 8;
const KEY_USAGE_NON_REPUDIATION_BIT: usize = 9;

/// One PKCS#15 `Identifier` OCTET STRING linking certificates, private
/// keys, and authentication objects (v1.1 section 6.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectIdentifier(Vec<u8>);

impl ObjectIdentifier {
    /// Construct from octets within the PKCS#15 identifier length cap.
    pub(crate) fn of(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAXIMUM_IDENTIFIER_OCTETS {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// The identifier octets published by the card.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A UTF-8 object label published in `CommonObjectAttributes` (PKCS#15
/// v1.1 section 6.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectLabel(String);

impl ObjectLabel {
    fn of(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAXIMUM_LABEL_OCTETS {
            return None;
        }
        core::str::from_utf8(bytes)
            .ok()
            .map(|text| Self(text.to_owned()))
    }

    /// The label text published by the card.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The card-specific `keyReference` published in EF.PrKDF (PKCS#15 v1.1
/// section 6.1.9) and passed to MSE:SET.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyReference(u8);

impl KeyReference {
    pub(super) const fn of(value: u8) -> Self {
        Self(value)
    }

    /// The key-reference wire byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }
}

/// MSE:SET key reference proven by PKCS#15 directory discovery to belong
/// to the card's unique non-repudiation (qualified-signature) private key.
///
/// Constructible only inside this crate from a validated
/// [`DiscoveredQualifiedSignatureProfile`](super::DiscoveredQualifiedSignatureProfile),
/// preventing authentication key references from being passed to
/// qualified-signature unlock APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QualifiedKeyReference(KeyReference);

impl QualifiedKeyReference {
    pub(crate) const fn of(reference: KeyReference) -> Self {
        Self(reference)
    }

    /// The underlying PKCS#15 [`KeyReference`].
    #[must_use]
    pub const fn key_reference(self) -> KeyReference {
        self.0
    }

    /// The key-reference wire byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0.as_u8()
    }
}

/// MSE:SET key reference proven by PKCS#15 directory discovery to belong
/// to the card's unique authentication private key (`sign` set,
/// `nonRepudiation` clear).
///
/// Constructible only inside this crate from a validated
/// [`DiscoveredAuthenticationProfile`](super::DiscoveredAuthenticationProfile),
/// preventing qualified-signature key references from bypassing the
/// PIN 2 typestate via `authentication_key_with_reference`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationKeyReference(KeyReference);

impl AuthenticationKeyReference {
    pub(crate) const fn of(reference: KeyReference) -> Self {
        Self(reference)
    }

    /// The underlying PKCS#15 [`KeyReference`].
    #[must_use]
    pub const fn key_reference(self) -> KeyReference {
        self.0
    }

    /// The key-reference wire byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0.as_u8()
    }
}

/// Key-usage bits from `CommonKeyAttributes.usage` (PKCS#15 v1.1 section
/// 6.1.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUsageFlags {
    decrypt: bool,
    sign: bool,
    derive: bool,
    non_repudiation: bool,
}

impl KeyUsageFlags {
    pub(super) fn parse_bit_string(content: &[u8]) -> Option<Self> {
        let (unused, octets) = validate_bit_string(content)?;
        Some(Self {
            decrypt: bit_string_flag(unused, octets, KEY_USAGE_DECRYPT_BIT),
            sign: bit_string_flag(unused, octets, KEY_USAGE_SIGN_BIT),
            derive: bit_string_flag(unused, octets, KEY_USAGE_DERIVE_BIT),
            non_repudiation: bit_string_flag(unused, octets, KEY_USAGE_NON_REPUDIATION_BIT),
        })
    }

    /// Bit 1 (`decrypt`).
    #[must_use]
    pub const fn decrypt(self) -> bool {
        self.decrypt
    }

    /// Bit 2 (`sign`).
    #[must_use]
    pub const fn sign(self) -> bool {
        self.sign
    }

    /// Bit 8 (`derive`).
    #[must_use]
    pub const fn derive(self) -> bool {
        self.derive
    }

    /// Bit 9 (`nonRepudiation`): distinguishes qualified / legal
    /// signature keys from authentication keys.
    #[must_use]
    pub const fn non_repudiation(self) -> bool {
        self.non_repudiation
    }

    /// Whether this key's declared usage marks it as an authentication
    /// signing key rather than a non-repudiation (qualified signature)
    /// key: `sign` set and `nonRepudiation` clear.
    #[must_use]
    pub const fn is_authentication(self) -> bool {
        self.sign && !self.non_repudiation
    }

    /// Whether this key's declared usage marks it as a qualified
    /// (non-repudiation) signature key: `nonRepudiation` set.
    #[must_use]
    pub const fn is_qualified_signature(self) -> bool {
        self.non_repudiation
    }
}

/// Where an `ObjectValue` points as far as readable elementary files
/// are concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ObjectValueLocation {
    Path(Pkcs15Path),
    Empty,
    Other,
}

/// Sliced fields of a `PKCS15Object` SEQUENCE (v1.1 section 6.1.13).
pub(super) struct Pkcs15ObjectFields<'a> {
    pub(super) common: &'a [u8],
    pub(super) class: &'a [u8],
    pub(super) type_attributes: &'a [u8],
}

/// Parsed `CommonObjectAttributes` (PKCS#15 v1.1 section 6.1.8).
pub(crate) struct CommonObjectAttributes {
    pub(crate) label: Option<ObjectLabel>,
    pub(crate) auth_id: Option<ObjectIdentifier>,
}

/// Split a `PKCS15Object` SEQUENCE body into its common, class, and
/// unwrapped `typeAttributes` SEQUENCE slices.
pub(super) fn parse_pkcs15_object(body: &[u8]) -> Option<Pkcs15ObjectFields<'_>> {
    let mut fields = tlvs(body)?.into_iter();
    let common = fields.next()?;
    if common.tag() != TAG_SEQUENCE {
        return None;
    }
    let class = fields.next()?;
    if class.tag() != TAG_SEQUENCE {
        return None;
    }
    let mut type_attributes = fields.next()?;
    if type_attributes.tag() == TAG_SUB_CLASS_ATTRIBUTES {
        type_attributes = fields.next()?;
    }
    if type_attributes.tag() != TAG_TYPE_ATTRIBUTES || fields.next().is_some() {
        return None;
    }
    let attributes = BerTlvAny::parse(type_attributes.value()).ok()?;
    if attributes.size() != type_attributes.value().len() || attributes.tag() != TAG_SEQUENCE {
        return None;
    }
    Some(Pkcs15ObjectFields {
        common: common.value(),
        class: class.value(),
        type_attributes: attributes.value(),
    })
}

/// Parse `CommonObjectAttributes` (PKCS#15 v1.1 section 6.1.8):
/// optional `label` (`UTF8String`), optional `flags` (`BIT STRING`),
/// optional `authId` (`OCTET STRING`).
pub(crate) fn parse_common_object_attributes(value: &[u8]) -> Option<CommonObjectAttributes> {
    let mut fields = tlvs(value)?.into_iter().peekable();
    let label = match fields.next_if(|field| field.tag() == TAG_UTF8_STRING) {
        Some(field) => Some(ObjectLabel::of(field.value())?),
        None => None,
    };
    if let Some(flags) = fields.next_if(|field| field.tag() == TAG_BIT_STRING) {
        validate_bit_string(flags.value())?;
    }
    let auth_id = match fields.next_if(|field| field.tag() == TAG_OCTET_STRING) {
        Some(field) => Some(ObjectIdentifier::of(field.value().to_vec())?),
        None => None,
    };
    Some(CommonObjectAttributes { label, auth_id })
}

/// Parse the leading `ObjectValue` field inside a `typeAttributes`
/// SEQUENCE.
pub(super) fn parse_object_value_field(value: &[u8]) -> Option<ObjectValueLocation> {
    let fields = tlvs(value)?;
    parse_object_value(*fields.first()?)
}

fn parse_object_value(value: BerTlvAny<'_>) -> Option<ObjectValueLocation> {
    if value.tag() == TAG_SEQUENCE {
        let (octets, slice) = parse_path_fields(value.value())?;
        return if octets.is_empty() {
            if slice.is_some() {
                None
            } else {
                Some(ObjectValueLocation::Empty)
            }
        } else {
            pkcs15_path_from_octets(octets, slice).map(ObjectValueLocation::Path)
        };
    }
    if value.tag() == TAG_PRINTABLE_STRING {
        return Some(ObjectValueLocation::Other);
    }
    match u8::try_from(value.tag()).ok()? {
        TAG_DIRECT_OBJECT_VALUE
        | TAG_INDIRECT_PROTECTED_OBJECT_VALUE
        | TAG_DIRECT_PROTECTED_OBJECT_VALUE => Some(ObjectValueLocation::Other),
        _ => None,
    }
}
