// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! X.509 extension URL and metadata extractors.

use crate::email::EmailAddress;
use crate::identity::{CertSerial, CommonName, Peuin, SplitGivenNames, Surname};
use crate::uri::Uri;
use refineid_ber::{BerTlv, BerTlvAny, BerTlvIter, Sequence};
use refineid_cms::oid::Oid;
use refineid_cms::x509::{Certificate, Name};
use spki::der::asn1::AnyRef;
use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

/// `id-pe-authorityInfoAccess` (RFC 5280 sec.4.2.2.1).
const OID_AUTHORITY_INFO_ACCESS: Oid<'static> =
    Oid::const_new(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]);

/// `id-ad-ocsp` (RFC 5280 sec.4.2.2.1 / RFC 6960).
const OID_AD_OCSP: Oid<'static> = Oid::const_new(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);

/// `id-ad-caIssuers` (RFC 5280 sec.4.2.2.1).
const OID_AD_CA_ISSUERS: Oid<'static> =
    Oid::const_new(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02]);

/// `id-ce-cRLDistributionPoints` (RFC 5280 sec.4.2.1.13).
const OID_CRL_DISTRIBUTION_POINTS: Oid<'static> = Oid::const_new(&[0x55, 0x1D, 0x1F]);
/// `id-ce-subjectAltName` (RFC 5280 sec.4.2.1.6).
const OID_SUBJECT_ALT_NAME: Oid<'static> = Oid::const_new(&[0x55, 0x1D, 0x11]);

/// `[0] EXPLICIT` wrapper for `DistributionPointName`.
const TAG_DP_DISTRIBUTION_POINT_NAME: u16 = 0xA0;
/// `[1] IMPLICIT` `ReasonFlags` in `DistributionPoint` (RFC 5280 sec.4.2.1.13).
const TAG_DP_REASONS: u16 = 0x81;
/// `[1]` constructed `ReasonFlags` variant in `DistributionPoint`.
const TAG_DP_REASONS_CONSTRUCTED: u16 = 0xA1;
/// `[2] IMPLICIT` `cRLIssuer` (`GeneralNames`) in `DistributionPoint`.
const TAG_DP_CRL_ISSUER: u16 = 0xA2;
/// `[0] IMPLICIT` choice `fullName` in `DistributionPointName`.
const TAG_DP_FULL_NAME: u16 = 0xA0;
/// `[1] IMPLICIT` `rfc822Name` in `GeneralName` (RFC 5280 sec.4.2.1.6).
const TAG_GN_RFC822_NAME: u16 = 0x81;
/// `[6] IMPLICIT` `uniformResourceIdentifier` in `GeneralName`.
const TAG_GN_URI: u16 = 0x86;
/// DER-encoded `BOOLEAN FALSE` content octet (X.690 sec.11.1).
const DER_BOOLEAN_FALSE: u8 = 0x00;
/// DER-encoded `BOOLEAN TRUE` content octet (X.690 sec.11.1).
const DER_BOOLEAN_TRUE: u8 = 0xFF;
const GN_URI: Tag = Tag::ContextSpecific {
    constructed: false,
    number: spki::der::TagNumber(6),
};

/// Return the `extnValue` octets for the unique `Extension` whose OID matches
/// `oid_value`. Non-matching or malformed sibling entries are skipped; a
/// matched entry with any structural defect or duplicate OID fails closed
/// (`None`, RFC 5280 §4.2).
fn find_extension<'a>(extensions: &'a [u8], oid_value: Oid<'_>) -> Option<&'a [u8]> {
    let mut reader = SliceReader::new(extensions).ok()?;
    let mut found: Option<&'a [u8]> = None;
    while !reader.is_finished() {
        let Ok(ext_bytes) = reader.tlv_bytes() else {
            return None;
        };
        let Ok(ext) = AnyRef::from_der(ext_bytes) else {
            continue;
        };
        if ext.tag() != Tag::Sequence {
            continue;
        }
        let Ok(mut fields) = SliceReader::new(ext.value()) else {
            continue;
        };
        let Ok(oid_bytes) = fields.tlv_bytes() else {
            continue;
        };
        let Ok(oid) = AnyRef::from_der(oid_bytes) else {
            continue;
        };
        if oid.tag() != Tag::ObjectIdentifier || oid.value() != oid_value.as_bytes() {
            continue;
        }
        if found.is_some() {
            return None;
        }
        let Ok(mut next) = fields.tlv_bytes().and_then(AnyRef::from_der) else {
            return None;
        };
        if next.tag() == Tag::Boolean {
            if next.value() != [DER_BOOLEAN_FALSE] && next.value() != [DER_BOOLEAN_TRUE] {
                return None;
            }
            let Ok(val) = fields.tlv_bytes().and_then(AnyRef::from_der) else {
                return None;
            };
            next = val;
        }
        if next.tag() != Tag::OctetString || !fields.is_finished() {
            return None;
        }
        found = Some(next.value());
    }
    found
}

fn aia_urls_for(extensions: &[u8], access_method: Oid<'_>) -> Vec<Uri> {
    let mut urls = Vec::new();
    let Some(extn_value) = find_extension(extensions, OID_AUTHORITY_INFO_ACCESS) else {
        return urls;
    };
    let Ok(outer) = AnyRef::from_der(extn_value) else {
        return urls;
    };
    if outer.tag() != Tag::Sequence {
        return urls;
    }
    let Ok(mut reader) = SliceReader::new(outer.value()) else {
        return urls;
    };
    while !reader.is_finished() {
        let Ok(ad_bytes) = reader.tlv_bytes() else {
            break;
        };
        let Ok(ad) = AnyRef::from_der(ad_bytes) else {
            continue;
        };
        if ad.tag() != Tag::Sequence {
            continue;
        }
        let Ok(mut fields) = SliceReader::new(ad.value()) else {
            continue;
        };
        let Ok(oid) = fields.tlv_bytes().and_then(AnyRef::from_der) else {
            continue;
        };
        if oid.tag() != Tag::ObjectIdentifier || oid.value() != access_method.as_bytes() {
            continue;
        }
        let Ok(loc) = fields.tlv_bytes().and_then(AnyRef::from_der) else {
            continue;
        };
        if !fields.is_finished() {
            continue;
        }
        if loc.tag() == GN_URI
            && let Ok(s) = core::str::from_utf8(loc.value())
            && let Ok(url) = Uri::parse(s.to_owned())
        {
            urls.push(url);
        }
    }
    urls
}

/// Extract CRL distribution-point URLs from a certificate extensions block.
#[must_use]
pub fn extract_crl_distribution_urls(extensions: &[u8]) -> Vec<Uri> {
    let Some(extn_value) = find_extension(extensions, OID_CRL_DISTRIBUTION_POINTS) else {
        return Vec::new();
    };
    let Ok(outer) = BerTlv::<Sequence>::parse(extn_value) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for dp in BerTlvIter::new(outer.value()) {
        let Ok(dp) = dp.and_then(BerTlvAny::expect::<Sequence>) else {
            continue;
        };
        let mut dp_urls = Vec::new();
        let mut restricted = false;
        for field in BerTlvIter::new(dp.value()) {
            let Ok(field) = field else {
                restricted = true;
                break;
            };
            match field.tag() {
                TAG_DP_REASONS | TAG_DP_REASONS_CONSTRUCTED | TAG_DP_CRL_ISSUER => {
                    // Skip reason-partitioned or indirect CRL distribution
                    // points: our CRL verifier validates complete direct CRLs.
                    restricted = true;
                    break;
                }
                TAG_DP_DISTRIBUTION_POINT_NAME => {
                    for gn_wrap in BerTlvIter::new(field.value()) {
                        let Ok(gn_wrap) = gn_wrap else { continue };
                        if gn_wrap.tag() != TAG_DP_FULL_NAME {
                            continue;
                        }
                        for gn in BerTlvIter::new(gn_wrap.value()) {
                            let Ok(gn) = gn else { continue };
                            if gn.tag() == TAG_GN_URI
                                && let Ok(s) = core::str::from_utf8(gn.value())
                                && let Ok(url) = Uri::parse(s.to_owned())
                            {
                                dp_urls.push(url);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if !restricted {
            urls.extend(dp_urls);
        }
    }
    urls
}

/// Extract OCSP responder URLs from the Authority Information Access extension.
#[must_use]
pub fn extract_ocsp_urls(extensions: &[u8]) -> Vec<Uri> {
    aia_urls_for(extensions, OID_AD_OCSP)
}

/// Extract `caIssuers` URLs from the Authority Information Access extension.
#[must_use]
pub fn extract_ca_issuers_urls(extensions: &[u8]) -> Vec<Uri> {
    aia_urls_for(extensions, OID_AD_CA_ISSUERS)
}

fn decode_directory_string(value: AnyRef<'_>) -> Option<String> {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "der::Tag has ~25 variants; only the DirectoryString string types decode to text"
    )]
    match value.tag() {
        Tag::Utf8String => core::str::from_utf8(value.value()).ok().map(String::from),
        Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => value
            .value()
            .iter()
            .all(u8::is_ascii)
            .then(|| String::from_utf8_lossy(value.value()).into_owned()),
        Tag::BmpString => {
            // X.690 BMPString consists of complete UCS-2 code units.
            let (units, tail) = value.value().as_chunks::<{ size_of::<u16>() }>();
            if !tail.is_empty() {
                return None;
            }
            let mut out = String::with_capacity(units.len());
            for &[hi, lo] in units {
                let code = u32::from(u16::from_be_bytes([hi, lo]));
                out.push(char::from_u32(code)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// The attribute types RFC 4514 sec.3 names by a short string, with
/// that string; any other type is written as its dotted object
/// identifier.
const RFC4514_SHORT_NAMES: &[(&str, &str)] = &[
    ("2.5.4.3", "CN"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.6", "C"),
    ("2.5.4.9", "STREET"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("0.9.2342.19200300.100.1.1", "UID"),
];

/// Characters RFC 4514 sec.2.4 escapes with a backslash anywhere in a
/// value.
const RFC4514_ESCAPED: &[char] = &['"', '+', ',', ';', '<', '>', '\\'];

/// The NUL character, which RFC 4514 sec.2.4 escapes as a hex pair.
const NUL: char = '\0';

/// The escaped spelling of [`NUL`].
const ESCAPED_NUL: &str = "\\00";

/// `value` escaped as RFC 4514 sec.2.4 writes an attribute value.
fn rfc4514_escape(value: &str, out: &mut String) {
    let last = value.chars().count().saturating_sub(1);
    for (position, character) in value.chars().enumerate() {
        let leading = position == 0 && (character == '#' || character == ' ');
        let trailing = position == last && character == ' ';
        if leading || trailing || RFC4514_ESCAPED.contains(&character) {
            out.push('\\');
            out.push(character);
        } else if character == NUL {
            out.push_str(ESCAPED_NUL);
        } else {
            out.push(character);
        }
    }
}

/// `dn_der` as RFC 4514 sec.2 writes a distinguished name: the RDNs in
/// reverse order separated by commas, the attributes of one RDN by
/// plus signs, each `type=value`: a short-named type with its string
/// value escaped, a type written as its dotted identifier (or a value
/// that is not a directory string) with `#` and the hexadecimal BER
/// encoding of the value.
fn rfc4514_name(dn_der: &[u8]) -> Option<String> {
    let name = AnyRef::from_der(dn_der).ok()?;
    if name.tag() != Tag::Sequence {
        return None;
    }
    let mut rdns = SliceReader::new(name.value()).ok()?;
    let mut rendered: Vec<String> = Vec::new();
    while !rdns.is_finished() {
        let rdn = AnyRef::from_der(rdns.tlv_bytes().ok()?).ok()?;
        if rdn.tag() != Tag::Set {
            return None;
        }
        let mut atvs = SliceReader::new(rdn.value()).ok()?;
        let mut parts: Vec<String> = Vec::new();
        while !atvs.is_finished() {
            let atv = AnyRef::from_der(atvs.tlv_bytes().ok()?).ok()?;
            if atv.tag() != Tag::Sequence {
                return None;
            }
            let mut fields = SliceReader::new(atv.value()).ok()?;
            let oid = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
            let value_der = fields.tlv_bytes().ok()?;
            let value = AnyRef::from_der(value_der).ok()?;
            if !fields.is_finished() || oid.tag() != Tag::ObjectIdentifier {
                return None;
            }
            let dotted = ::const_oid::ObjectIdentifier::from_bytes(oid.value())
                .ok()?
                .to_string();
            let short = RFC4514_SHORT_NAMES
                .iter()
                .find(|(number, _)| *number == dotted)
                .map(|(_, short)| *short);
            let mut part = short.map_or_else(|| dotted.clone(), str::to_owned);
            part.push('=');
            // A type written as its dotted identifier takes its value as
            // `#` and the hexadecimal BER encoding (sec.2.4); so does a
            // short-named one whose value is not a directory string.
            match short.and(decode_directory_string(value)) {
                Some(text) => rfc4514_escape(&text, &mut part),
                None => {
                    part.push('#');
                    part.push_str(&crate::hexcodec::Hex::encode(value_der));
                }
            }
            parts.push(part);
        }
        rendered.push(parts.join("+"));
    }
    rendered.reverse();
    Some(rendered.join(","))
}

/// Extension methods for [`Name`] to extract identity attributes.
pub trait NameExt {
    /// `commonName` (X.520 `cn`, OID 2.5.4.3).
    fn common_name(&self) -> Option<CommonName>;

    /// `surname` (X.520 `sn`, OID 2.5.4.4).
    fn surname(&self) -> Option<Surname>;

    /// `givenName` (X.520 `gn`, OID 2.5.4.42), split into typed slots.
    fn given_names(&self) -> SplitGivenNames;

    /// PEUIN / SATU from the `serialNumber` DN attribute (OID 2.5.4.5).
    fn peuin(&self) -> Option<Peuin>;
    /// The name as RFC 4514 sec.2 writes it; `None` when the encoding
    /// is not a `Name`.
    fn rfc4514(&self) -> Option<String>;
}

impl NameExt for Name<'_> {
    fn common_name(&self) -> Option<CommonName> {
        Name::common_name(self)
    }

    fn surname(&self) -> Option<Surname> {
        Name::surname(self)
    }

    fn given_names(&self) -> SplitGivenNames {
        Name::given_names(self)
    }

    fn peuin(&self) -> Option<Peuin> {
        Name::peuin(self)
    }

    fn rfc4514(&self) -> Option<String> {
        rfc4514_name(&self.to_der())
    }
}

/// Extract email addresses from a `subjectAltName` extension's `rfc822Name`
/// entries (RFC 5280 sec.4.2.1.6).
#[must_use]
pub fn extract_subject_alt_emails(extensions: &[u8]) -> Vec<EmailAddress> {
    let Some(extn_value) = find_extension(extensions, OID_SUBJECT_ALT_NAME) else {
        return Vec::new();
    };
    let Ok(outer) = BerTlv::<Sequence>::parse(extn_value) else {
        return Vec::new();
    };
    let mut emails = Vec::new();
    for entry in BerTlvIter::new(outer.value()) {
        let Ok(entry) = entry else { continue };
        if entry.tag() == TAG_GN_RFC822_NAME
            && let Ok(text) = core::str::from_utf8(entry.value())
            && let Ok(email) = EmailAddress::new(text)
        {
            emails.push(email);
        }
    }
    emails
}

/// Extension methods for [`Certificate`].
pub trait CertificateExt {
    /// Certificate serial number.
    fn serial(&self) -> CertSerial;

    /// Extract CRL distribution-point URLs from the certificate's extensions.
    fn crl_distribution_urls(&self) -> Vec<Uri>;

    /// Extract OCSP responder URLs from the Authority Information Access extension.
    fn ocsp_urls(&self) -> Vec<Uri>;

    /// Extract `caIssuers` URLs from the Authority Information Access extension.
    fn ca_issuers_urls(&self) -> Vec<Uri>;

    /// Extract email addresses from `subjectAltName` `rfc822Name` entries.
    fn subject_alt_emails(&self) -> Vec<EmailAddress>;
}

impl CertificateExt for Certificate<'_> {
    fn serial(&self) -> CertSerial {
        CertSerial::from_bytes(self.serial_der.as_bytes().to_vec())
    }

    fn crl_distribution_urls(&self) -> Vec<Uri> {
        self.extensions_der()
            .as_deref()
            .map_or_else(Vec::new, extract_crl_distribution_urls)
    }

    fn ocsp_urls(&self) -> Vec<Uri> {
        self.extensions_der()
            .as_deref()
            .map_or_else(Vec::new, extract_ocsp_urls)
    }

    fn ca_issuers_urls(&self) -> Vec<Uri> {
        self.extensions_der()
            .as_deref()
            .map_or_else(Vec::new, extract_ca_issuers_urls)
    }

    fn subject_alt_emails(&self) -> Vec<EmailAddress> {
        self.extensions_der()
            .as_deref()
            .map_or_else(Vec::new, extract_subject_alt_emails)
    }
}

impl CertificateExt for &Certificate<'_> {
    fn serial(&self) -> CertSerial {
        (*self).serial()
    }

    fn crl_distribution_urls(&self) -> Vec<Uri> {
        (*self).crl_distribution_urls()
    }

    fn ocsp_urls(&self) -> Vec<Uri> {
        (*self).ocsp_urls()
    }

    fn ca_issuers_urls(&self) -> Vec<Uri> {
        (*self).ca_issuers_urls()
    }

    fn subject_alt_emails(&self) -> Vec<EmailAddress> {
        (*self).subject_alt_emails()
    }
}

#[cfg(test)]
mod tests;
