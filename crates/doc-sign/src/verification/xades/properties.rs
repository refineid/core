// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! References, signing-certificate binding, and `SigningTime` parsing
//! for `XAdES` signatures.

use super::algorithms::{DigestValue, canonicalization_method};
use super::constants::{
    ATTRIBUTE_TYPE, ATTRIBUTE_URI, ELEMENT_CERT, ELEMENT_CERT_DIGEST, ELEMENT_SIGNING_TIME,
    ELEMENT_TRANSFORM, ELEMENT_TRANSFORMS, FRAGMENT_MARK, TYPE_COUNTERSIGNED_SIGNATURE,
};
use super::signature::{XadesReadError, XadesUnsupported};
use crate::verification::xml::{
    ATTRIBUTE_ID, Algorithm, Canonicalization, Comments, ElementRef, XmlDocument,
};
use crate::xades::{NAMESPACE_DSIG, NAMESPACE_XADES, TYPE_SIGNED_PROPERTIES};
use refineid_cms::x509::{DateTime, OwnedCert};

/// What a reference digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Target {
    /// A container entry, by the URI that names it.
    DataFile(String),
    /// This signature's own `xades:SignedProperties`, named by a
    /// reference of the `SignedProperties` type, canonicalised.
    SignedProperties(Vec<u8>),
    /// The `ds:SignatureValue` of the signature this one is embedded in
    /// as a counter-signature, named by a reference of the
    /// `CountersignedSignature` type (EN 319 132-1 sec.5.2.7.1),
    /// canonicalised.
    Countersigned(Vec<u8>),
    /// Another same-document element, canonicalised.
    SameDocument(Vec<u8>),
    /// Nothing this verifier can recompute, or a typed reference that
    /// does not resolve to what its type claims.
    Unresolvable,
}

/// One `ds:Reference`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reference {
    /// What it digests.
    pub(super) target: Target,
    /// The digest, under a method this verifier accepts.
    pub(super) digest: DigestValue,
}

/// What the signed properties say about the signer certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SignerBinding {
    /// Neither `SigningCertificateV2` nor `SigningCertificate`.
    Absent,
    /// The property names its certificate under a digest method this
    /// verifier does not accept.
    Unverifiable,
    /// The digest of the signer certificate.
    Digest(DigestValue),
}

/// Read the first `xades:Cert/xades:CertDigest` of a signing
/// certificate property: in `SigningCertificateV2` and
/// `SigningCertificate` alike the first `Cert` names the signer.
pub(crate) fn read_cert_digest(
    property: ElementRef<'_>,
) -> Result<Option<DigestValue>, XadesReadError> {
    const MALFORMED: &str = "SigningCertificate without a readable CertDigest";
    let digest = property
        .child(NAMESPACE_XADES, ELEMENT_CERT)
        .and_then(|cert| cert.child(NAMESPACE_XADES, ELEMENT_CERT_DIGEST))
        .ok_or(XadesReadError::Malformed(MALFORMED))?;
    DigestValue::read(digest, MALFORMED)
}

/// Pick the signer: the candidate the binding digest names, else the
/// first `ds:KeyInfo` certificate.
pub(super) fn select_signer(
    key_info: &[Vec<u8>],
    certificate_values: &[Vec<u8>],
    binding: &SignerBinding,
) -> Result<Option<OwnedCert>, XadesReadError> {
    let der = match binding {
        SignerBinding::Digest(digest) => key_info
            .iter()
            .chain(certificate_values)
            .find(|der| digest.matches(der)),
        SignerBinding::Absent | SignerBinding::Unverifiable => Some(key_info.first().ok_or(
            XadesReadError::Malformed("no signer certificate in KeyInfo"),
        )?),
    };
    der.map(|der| {
        OwnedCert::from_der(der)
            .map_err(|_ignored| XadesReadError::Malformed("signer certificate does not parse"))
    })
    .transpose()
}

/// Read one `ds:Reference` into what it digests; `Ok(Err(feature))`
/// when it uses a feature this verifier does not implement.
pub(super) fn read_reference(
    document: &XmlDocument,
    reference: ElementRef<'_>,
    signed_properties: Option<ElementRef<'_>>,
    countersigned: Option<ElementRef<'_>>,
) -> Result<Result<Reference, XadesUnsupported>, XadesReadError> {
    let Some(digest) = DigestValue::read(reference, "Reference without a readable DigestValue")?
    else {
        return Ok(Err(XadesUnsupported::DigestAlgorithm));
    };
    let uri = reference.attribute(ATTRIBUTE_URI).unwrap_or_default();
    let claims_properties = reference.attribute(ATTRIBUTE_TYPE) == Some(TYPE_SIGNED_PROPERTIES);
    let claims_countersigned =
        reference.attribute(ATTRIBUTE_TYPE) == Some(TYPE_COUNTERSIGNED_SIGNATURE);

    // At most one transform, and that one a canonicalisation: anything
    // else chains octet streams this verifier does not model.
    let transforms: Vec<ElementRef<'_>> = reference
        .child(NAMESPACE_DSIG, ELEMENT_TRANSFORMS)
        .into_iter()
        .flat_map(ElementRef::children)
        .collect();
    let canonicalization = match transforms.as_slice() {
        [] => None,
        [transform] if transform.is(NAMESPACE_DSIG, ELEMENT_TRANSFORM) => {
            match canonicalization_method(*transform) {
                Some(method) => Some(method),
                None => return Ok(Err(XadesUnsupported::TransformChain)),
            }
        }
        _ => return Ok(Err(XadesUnsupported::TransformChain)),
    };

    let target = if let Some(id) = uri.strip_prefix(FRAGMENT_MARK) {
        // A bare-name reference `#id` yields the element's subtree with
        // every comment node deleted (XML Signature 1.1 sec.4.4.3.3),
        // so a `WithComments` transform after it has no comment to
        // keep; only `#xpointer(id('id'))` retains them, and that form
        // does not resolve here. Without a transform the node set is
        // serialised by Canonical XML 1.0 (sec.4.4.3.2). The reader
        // refuses a repeated `Id`, so at most one element matches.
        match document
            .elements()
            .find(|element| element.attribute(ATTRIBUTE_ID) == Some(id))
        {
            Some(element) => {
                let algorithm =
                    canonicalization.map_or(Algorithm::Canonical10, |method| method.algorithm);
                let octets = element.canonicalize(&Canonicalization {
                    algorithm,
                    comments: Comments::Omitted,
                });
                // A typed reference counts only when it names what its
                // type claims: this signature's own properties, or the
                // value of the signature it is embedded in.
                match (claims_properties, claims_countersigned) {
                    (true, _) if signed_properties == Some(element) => {
                        Target::SignedProperties(octets)
                    }
                    (_, true) if countersigned == Some(element) => Target::Countersigned(octets),
                    (false, false) => Target::SameDocument(octets),
                    _ => Target::Unresolvable,
                }
            }
            None => Target::Unresolvable,
        }
    } else if canonicalization.is_some() {
        return Ok(Err(XadesUnsupported::TransformChain));
    } else if uri.is_empty() || claims_properties || claims_countersigned {
        // `URI=""` names the whole document, which needs the prolog and
        // epilog rules of a document node set; it is not computed.
        Target::Unresolvable
    } else {
        Target::DataFile(uri.to_owned())
    };
    Ok(Ok(Reference { target, digest }))
}

/// The instant the one `SigningTime` of `properties` names; `None`
/// without one, with more than one (`ETSI EN 319 132-1` clause 5.2.1
/// allows at most one), or with one that does not read.
pub(super) fn single_signing_time(properties: ElementRef<'_>) -> Option<DateTime> {
    let mut times = properties.children_named(NAMESPACE_XADES, ELEMENT_SIGNING_TIME);
    let only = times.next()?;
    if times.next().is_some() {
        return None;
    }
    xml_date_time(&only.text())
}

/// An `xsd:dateTime` (XML Schema Part 2 sec.3.2.7) with a time zone,
/// as UTC: `YYYY-MM-DDThh:mm:ss`, optional fractional seconds, then
/// `Z` or an offset `+hh:mm` / `-hh:mm`. Fractional seconds, one or
/// more digits, are dropped. A value without a time zone names no instant, an offset
/// beyond `14:00` or with minutes of sixty or more is malformed, and an
/// instant before 1970 is not representable; each yields `None`.
pub(crate) fn xml_date_time(text: &str) -> Option<DateTime> {
    /// Separator of date and time.
    const DATE_TIME_SEPARATOR: char = 'T';
    /// Separator of the date fields.
    const DATE_SEPARATOR: char = '-';
    /// Separator of the clock fields and of the offset's.
    const CLOCK_SEPARATOR: char = ':';
    /// Start of fractional seconds.
    const FRACTION_SEPARATOR: char = '.';
    /// The UTC time zone designator.
    const UTC_DESIGNATOR: char = 'Z';
    /// Sign of an offset east of UTC.
    const EAST: char = '+';
    /// Sign of an offset west of UTC.
    const WEST: char = '-';
    /// Seconds in a minute.
    const SECONDS_PER_MINUTE: u64 = 60;
    /// Minutes in an hour.
    const MINUTES_PER_HOUR: u64 = 60;
    /// The largest offset's hours (XML Schema Part 2 sec.3.2.7.3:
    /// `14:00`).
    const MAX_OFFSET_HOURS: u64 = 14;
    /// The largest offset, in minutes.
    const MAX_OFFSET_MINUTES: u64 = MAX_OFFSET_HOURS * MINUTES_PER_HOUR;

    /// One or more ASCII digits.
    fn digits(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
    }

    /// One field of ASCII digits.
    fn field<T: core::str::FromStr>(text: &str) -> Option<T> {
        digits(text).then(|| text.parse().ok()).flatten()
    }

    /// Exactly three digit fields separated by `separator`.
    fn three<T: core::str::FromStr>(text: &str, separator: char) -> Option<(T, T, T)> {
        let mut fields = text.split(separator);
        let first = field(fields.next()?)?;
        let second = field(fields.next()?)?;
        let third = field(fields.next()?)?;
        fields.next().is_none().then_some((first, second, third))
    }

    let text = text.trim();
    let (date, time) = text.split_once(DATE_TIME_SEPARATOR)?;
    let (year, month, day): (u16, u16, u16) = three(date, DATE_SEPARATOR)?;
    let (month, day) = (u8::try_from(month).ok()?, u8::try_from(day).ok()?);
    let (clock, east_of_utc, offset) = if let Some(clock) = time.strip_suffix(UTC_DESIGNATOR) {
        (clock, true, None)
    } else {
        let at = time.rfind([EAST, WEST])?;
        let (clock, zone) = time.split_at(at);
        let mut zone_chars = zone.chars();
        let east = zone_chars.next() == Some(EAST);
        let (hours, minutes) = zone_chars.as_str().split_once(CLOCK_SEPARATOR)?;
        let hours: u64 = field(hours)?;
        let minutes: u64 = field(minutes)?;
        if minutes >= MINUTES_PER_HOUR {
            return None;
        }
        let offset_minutes = hours.checked_mul(MINUTES_PER_HOUR)?.checked_add(minutes)?;
        if offset_minutes > MAX_OFFSET_MINUTES {
            return None;
        }
        let seconds = offset_minutes.checked_mul(SECONDS_PER_MINUTE)?;
        (clock, east, Some(core::time::Duration::from_secs(seconds)))
    };
    let whole = match clock.split_once(FRACTION_SEPARATOR) {
        None => clock,
        Some((whole, fraction)) if digits(fraction) => whole,
        Some(_) => return None,
    };
    let (hour, minute, second): (u8, u8, u8) = three(whole, CLOCK_SEPARATOR)?;
    let local = DateTime::new(year, month, day, hour, minute, second).ok()?;
    let Some(offset) = offset else {
        return Some(local);
    };
    let local = local.unix_duration();
    let utc = if east_of_utc {
        local.checked_sub(offset)?
    } else {
        local.checked_add(offset)?
    };
    DateTime::from_unix_duration(utc).ok()
}
