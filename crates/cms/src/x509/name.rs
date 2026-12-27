// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! X.509 Distinguished Name ([`Name`]) decoding and RFC 5280 §7.1 matching.

use super::error::X509Error;
use crate::identity::{
    CommonName, GivenNamesText, OrganizationName, Peuin, SplitGivenNames, SubjectIdentity, Surname,
};
use crate::oid::{Oid, known};

/// A typed X.509 `Name` (Distinguished Name) view.
///
/// Temporary input views borrow DER. Owned certificates lend the already
/// decoded RDNs. Use semantic matching for issuer discovery.
#[derive(Debug, Clone, Copy)]
pub struct Name<'a>(NameSource<'a>);

#[derive(Debug, Clone, Copy)]
enum NameSource<'a> {
    Input(&'a [u8]),
    Fields(&'a x509_cert::name::Name),
}

impl PartialEq for Name<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (NameSource::Fields(a), NameSource::Fields(b)) => a == b,
            _ => self.to_der() == other.to_der(),
        }
    }
}

impl Eq for Name<'_> {}

impl<'a> Name<'a> {
    pub(super) const fn from_fields(name: &'a x509_cert::name::Name) -> Self {
        Self(NameSource::Fields(name))
    }

    /// The DN's DER bytes for wire consumers such as OCSP.
    #[must_use]
    pub fn to_der(&self) -> std::borrow::Cow<'a, [u8]> {
        match self.0 {
            NameSource::Input(der) => std::borrow::Cow::Borrowed(der),
            NameSource::Fields(name) => std::borrow::Cow::Owned(super::owned::encode(name)),
        }
    }

    fn rdns(self) -> Option<Vec<Vec<(Oid<'a>, ::spki::der::asn1::AnyRef<'a>)>>> {
        match self.0 {
            NameSource::Input(der) => NameHelpers::decode_name_rdns(der),
            NameSource::Fields(name) => Some(
                name.iter_rdn()
                    .map(|rdn| {
                        rdn.iter()
                            .map(|attr| (Oid::from_decoded(&attr.oid), (&attr.value).into()))
                            .collect()
                    })
                    .collect(),
            ),
        }
    }

    /// Return the last matching `DirectoryString` (or `IA5String`) DN
    /// attribute whose type OID matches `oid_body`.
    ///
    /// Fails closed (`None`) when this `Name` is malformed or carries no
    /// matching decodable attribute.
    #[must_use]
    pub fn dn_attribute(&self, oid_body: Oid<'_>) -> Option<String> {
        let rdns = self.rdns()?;
        let mut found: Option<String> = None;
        for rdn in rdns {
            for (oid, value) in rdn {
                if oid == oid_body
                    && let Some(text) = NameHelpers::decode_directory_string(value)
                {
                    found = Some(text);
                }
            }
        }
        found
    }

    /// `commonName` (X.520 `cn`, OID `2.5.4.3`).
    #[must_use]
    pub fn common_name(&self) -> Option<CommonName> {
        CommonName::new(self.dn_attribute(known::COMMON_NAME)?).ok()
    }

    /// `surName` (X.520 `sn`, OID `2.5.4.4`).
    #[must_use]
    pub fn surname(&self) -> Option<Surname> {
        Surname::new(self.dn_attribute(known::SURNAME)?).ok()
    }

    fn given_name_text(&self) -> Option<GivenNamesText> {
        GivenNamesText::new(self.dn_attribute(known::GIVEN_NAME)?).ok()
    }

    /// `givenName` (X.520 `gn`, OID `2.5.4.42`), split into typed slots.
    #[must_use]
    pub fn given_names(&self) -> SplitGivenNames {
        self.given_name_text()
            .map_or_else(SplitGivenNames::default, |text| text.split())
    }

    /// A cardholder label for display only. Preserve spelling and spacing
    /// inside both name fields. Never identify a card by this label.
    #[must_use]
    pub fn person_display_name(&self) -> Option<String> {
        let surname = self.surname().filter(|name| !name.trim().is_empty());
        let given = self
            .given_name_text()
            .filter(|name| !name.as_str().trim().is_empty());
        match (surname, given) {
            (Some(surname), Some(given)) => Some(format!("{surname} {}", given.as_str())),
            (Some(surname), None) => Some(surname.to_string()),
            (None, Some(given)) => Some(given.as_str().to_owned()),
            (None, None) => None,
        }
    }

    /// A signer can be a person or a service. A personal commonName can
    /// contain an identifier even when the name fields failed to decode.
    #[must_use]
    pub fn signer_display_name(&self) -> Option<String> {
        self.person_display_name().or_else(|| {
            if self.rdns()?.into_iter().flatten().any(|(oid, _)| {
                oid == known::SURNAME || oid == known::GIVEN_NAME || oid == known::SERIAL_NUMBER
            }) {
                return None;
            }
            self.common_name()
                .filter(|name| !name.trim().is_empty())
                .map(|name| name.to_string())
                .or_else(|| {
                    self.organization_name()
                        .filter(|name| !name.trim().is_empty())
                        .map(|name| name.to_string())
                })
        })
    }

    /// `organizationName` (X.520 `o`, OID `2.5.4.10`), verbatim. Present
    /// on an organization card's certificate, absent on a citizen's.
    #[must_use]
    pub fn organization_name(&self) -> Option<OrganizationName> {
        OrganizationName::new(self.dn_attribute(known::ORGANIZATION_NAME)?).ok()
    }

    /// PEUIN / SATU from the `serialNumber` DN attribute (OID `2.5.4.5`).
    #[must_use]
    pub fn peuin(&self) -> Option<Peuin> {
        Peuin::new(&self.dn_attribute(known::SERIAL_NUMBER)?).ok()
    }

    /// Extract all typed subject identity attributes into a
    /// [`SubjectIdentity`].
    #[must_use]
    pub fn subject_identity(&self) -> SubjectIdentity {
        SubjectIdentity::from_name(*self)
    }

    /// Compare two Distinguished Names for semantic equality per
    /// RFC 5280 §7.1 and RFC 4518:
    ///
    /// - `RDNSequence` order is significant;
    /// - within each `RelativeDistinguishedName` (`SET OF`), attribute
    ///   order is insignificant and matched one-to-one;
    /// - attribute type OIDs must match;
    /// - `DirectoryString` values (`UTF8String`, `PrintableString`,
    ///   `TeletexString`, `BMPString`, `UniversalString`) compare equal
    ///   across encodings after case folding and whitespace collapsing;
    /// - `IA5String` values compare case-insensitively with whitespace
    ///   collapsing against other `IA5String` values;
    /// - all other attribute value types require identical tag and bytes.
    ///
    /// Fails closed (`false`) if either `Name` is malformed.
    #[must_use]
    pub fn semantically_eq(&self, other: Name<'_>) -> bool {
        let Some(lhs_rdns) = self.rdns() else {
            return false;
        };
        let Some(rhs_rdns) = other.rdns() else {
            return false;
        };
        if lhs_rdns.len() != rhs_rdns.len() {
            return false;
        }
        lhs_rdns.iter().zip(rhs_rdns.iter()).all(|(lhs, rhs)| {
            if lhs.len() != rhs.len() {
                return false;
            }
            let mut matched = vec![false; rhs.len()];
            lhs.iter().all(|lhs_atv| {
                for (index, rhs_atv) in rhs.iter().enumerate() {
                    if let Some(slot) = matched.get_mut(index)
                        && !*slot
                        && NameHelpers::atvs_semantically_eq(*lhs_atv, *rhs_atv)
                    {
                        *slot = true;
                        return true;
                    }
                }
                false
            })
        })
    }
}

/// Boundary parser: mint a [`Name`] from raw DN DER. Checks that the
/// bytes are exactly one DER TLV with the SEQUENCE tag; the
/// `RelativeDistinguishedName`s inside are not walked (see [`Name`]).
impl<'a> TryFrom<&'a [u8]> for Name<'a> {
    type Error = X509Error;
    fn try_from(dn_der: &'a [u8]) -> Result<Self, X509Error> {
        use ::spki::der::asn1::AnyRef;
        use ::spki::der::{Decode as _, Tag, Tagged as _};
        let any = AnyRef::from_der(dn_der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("Name not a TLV"))?;
        if any.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("Name not SEQUENCE"));
        }
        Ok(Self(NameSource::Input(dn_der)))
    }
}

/// Internal DN decoding and RFC 5280 §7.1 string-matching helpers.
struct NameHelpers;

impl NameHelpers {
    /// Decode an X.509 `Name` (`RDNSequence`) into its list of RDNs, each
    /// containing `(AttributeType, AttributeValue)` pairs.
    fn decode_name_rdns<'a>(
        dn_der: &'a [u8],
    ) -> Option<Vec<Vec<(Oid<'a>, ::spki::der::asn1::AnyRef<'a>)>>> {
        use ::spki::der::asn1::AnyRef;
        use ::spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

        let outer = AnyRef::from_der(dn_der).ok()?;
        if outer.tag() != Tag::Sequence {
            return None;
        }
        let mut rdn_reader = SliceReader::new(outer.value()).ok()?;
        let mut rdns = Vec::new();
        while !rdn_reader.is_finished() {
            let rdn = AnyRef::from_der(rdn_reader.tlv_bytes().ok()?).ok()?;
            if rdn.tag() != Tag::Set {
                return None;
            }
            let mut atv_reader = SliceReader::new(rdn.value()).ok()?;
            let mut atvs = Vec::new();
            while !atv_reader.is_finished() {
                let atv = AnyRef::from_der(atv_reader.tlv_bytes().ok()?).ok()?;
                if atv.tag() != Tag::Sequence {
                    return None;
                }
                let mut fields = SliceReader::new(atv.value()).ok()?;
                let oid_any = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
                if oid_any.tag() != Tag::ObjectIdentifier {
                    return None;
                }
                let oid = Oid::new(oid_any.value()).ok()?;
                let value = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
                if !fields.is_finished() {
                    return None;
                }
                atvs.push((oid, value));
            }
            if atvs.is_empty() {
                return None;
            }
            rdns.push(atvs);
        }
        Some(rdns)
    }

    /// Compare two `AttributeTypeAndValue` entries per RFC 5280 §7.1.
    fn atvs_semantically_eq(
        lhs: (Oid<'_>, ::spki::der::asn1::AnyRef<'_>),
        rhs: (Oid<'_>, ::spki::der::asn1::AnyRef<'_>),
    ) -> bool {
        use ::spki::der::{Tag, Tagged as _};

        if lhs.0 != rhs.0 {
            return false;
        }
        let lhs_tag = lhs.1.tag();
        let rhs_tag = rhs.1.tag();
        if Self::is_directory_string_tag(lhs_tag) && Self::is_directory_string_tag(rhs_tag) {
            let Some(lhs_text) = Self::decode_asn1_string(lhs.1) else {
                return false;
            };
            let Some(rhs_text) = Self::decode_asn1_string(rhs.1) else {
                return false;
            };
            return Self::normalize_dn_string(&lhs_text) == Self::normalize_dn_string(&rhs_text);
        }
        if lhs_tag == Tag::Ia5String && rhs_tag == Tag::Ia5String {
            let Some(lhs_text) = Self::decode_asn1_string(lhs.1) else {
                return false;
            };
            let Some(rhs_text) = Self::decode_asn1_string(rhs.1) else {
                return false;
            };
            return Self::normalize_dn_string(&lhs_text) == Self::normalize_dn_string(&rhs_text);
        }
        lhs_tag == rhs_tag && lhs.1.value() == rhs.1.value()
    }

    /// Whether `tag` belongs to ASN.1 `DirectoryString` (RFC 5280 §4.1.2.4).
    const fn is_directory_string_tag(tag: ::spki::der::Tag) -> bool {
        use ::spki::der::Tag;
        matches!(
            tag,
            Tag::Utf8String | Tag::PrintableString | Tag::TeletexString | Tag::BmpString
        )
    }

    /// Decode a `DirectoryString` or `IA5String` value to UTF-8 text for
    /// DN attribute extraction (printable ASCII without control characters
    /// for `PrintableString`, `IA5String`, and `TeletexString`; UCS-2
    /// non-surrogate code units for `BMPString`).
    fn decode_directory_string(any: ::spki::der::asn1::AnyRef<'_>) -> Option<String> {
        use ::spki::der::{Tag, Tagged as _};
        /// Octets per UCS-2 code unit in ASN.1 `BMPString` (X.690 §8.23.8).
        const BMP_UNIT_BYTES: usize = 2;

        let bytes = any.value();
        match any.tag() {
            Tag::Utf8String => core::str::from_utf8(bytes).ok().map(str::to_owned),
            Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => {
                if !bytes
                    .iter()
                    .all(|&byte| byte.is_ascii() && !byte.is_ascii_control())
                {
                    return None;
                }
                core::str::from_utf8(bytes).ok().map(str::to_owned)
            }
            Tag::BmpString => {
                let (chunks, remainder) = bytes.as_chunks::<BMP_UNIT_BYTES>();
                if !remainder.is_empty() {
                    return None;
                }
                let mut out = String::with_capacity(chunks.len());
                for &[hi, lo] in chunks {
                    // BMPString is UCS-2 (Basic Multilingual Plane only):
                    // `char::from_u32` rejects UTF-16 surrogate code units.
                    let code = u32::from(u16::from_be_bytes([hi, lo]));
                    out.push(char::from_u32(code)?);
                }
                Some(out)
            }
            _ => None,
        }
    }

    /// Decode a `DirectoryString` or `IA5String` value to UTF-8 text.
    fn decode_asn1_string(any: ::spki::der::asn1::AnyRef<'_>) -> Option<String> {
        use ::spki::der::{Tag, Tagged as _};
        /// Octets per UTF-16 code unit in ASN.1 `BMPString` (X.690 §8.23.8).
        const BMP_UNIT_BYTES: usize = 2;

        let bytes = any.value();
        match any.tag() {
            Tag::Utf8String => core::str::from_utf8(bytes).ok().map(str::to_owned),
            Tag::PrintableString | Tag::Ia5String => {
                if !bytes.is_ascii() {
                    return None;
                }
                core::str::from_utf8(bytes).ok().map(str::to_owned)
            }
            Tag::TeletexString => Some(bytes.iter().map(|&byte| char::from(byte)).collect()),
            Tag::BmpString => {
                let (chunks, remainder) = bytes.as_chunks::<BMP_UNIT_BYTES>();
                if !remainder.is_empty() {
                    return None;
                }
                let units: Vec<u16> = chunks.iter().copied().map(u16::from_be_bytes).collect();
                String::from_utf16(&units).ok()
            }
            _ => None,
        }
    }

    /// RFC 5280 §7.1 / RFC 4518 string preparation for DN matching:
    /// collapse whitespace runs to a single ASCII space, trim leading and
    /// trailing whitespace (preserving an all-whitespace non-empty string
    /// as a single space), and apply Unicode case folding.
    fn normalize_dn_string(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut has_word = false;
        for word in text.split_whitespace() {
            if has_word {
                out.push(' ');
            }
            for ch in word.chars().flat_map(char::to_lowercase) {
                out.push(ch);
            }
            has_word = true;
        }
        if !has_word && !text.is_empty() {
            out.push(' ');
        }
        out
    }
}
