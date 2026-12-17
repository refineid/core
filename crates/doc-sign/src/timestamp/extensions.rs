// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Strict X.509 and `TSTInfo` extension parsing for TSA validation.

use super::TimestampError;
use super::asn1::{
    BER_FALSE, DER_TRUE, TAG_RFC822_NAME, next_any, next_octet_string, next_oid, parse_exact,
    unsigned_integer, validate_bit_string,
};
use crate::ber::{
    BerTag, BerTlvIter, BitString, Boolean, Integer, OctetString, Oid as BerOid, Sequence,
};
use refineid_cms::oid::{Oid, known};

/// Relevant fields from a strictly parsed X.509 `Extensions` value.
pub(super) struct ParsedExtensions<'a> {
    /// Unique subject-key-identifier value.
    pub(super) subject_key_identifier: Option<&'a [u8]>,
    /// Whether Basic Constraints asserts `cA`.
    pub(super) basic_constraints_ca: bool,
    /// Optional Key Usage.
    pub(super) key_usage: Option<ParsedKeyUsage>,
    /// Optional Extended Key Usage.
    pub(super) extended_key_usage: Option<ParsedExtendedKeyUsage<'a>>,
    /// Validated SAN rfc822Name values, retained as exact wire bytes.
    pub(super) subject_alt_rfc822_names: Vec<&'a [u8]>,
}

/// Timestamp-relevant Key Usage bits.
#[derive(Debug, Clone, Copy)]
pub(super) struct ParsedKeyUsage {
    /// `digitalSignature` or `nonRepudiation` / `contentCommitment`.
    pub(super) allows_timestamp_signature: bool,
    /// `keyCertSign` or `cRLSign`.
    pub(super) allows_ca_signing: bool,
}

/// Strict EKU value and extension criticality.
pub(super) struct ParsedExtendedKeyUsage<'a> {
    /// `KeyPurposeId` values.
    pub(super) oids: Vec<Oid<'a>>,
    /// Extension critical flag.
    pub(super) critical: bool,
}

/// Parse every Extension, reject duplicates, and retain the fields used
/// by signer selection and the TSA profile.
pub(super) fn parse_extensions(extensions: &[u8]) -> Result<ParsedExtensions<'_>, TimestampError> {
    parse_extensions_with_policy(extensions, ExtensionBooleanPolicy::StrictDer)
}

/// Parse the extensions carried inside `TSTInfo`.
///
/// Sectigo's deployed qualified service writes the DEFAULT FALSE critical
/// field explicitly. Its meaning is unambiguous, but DER would omit it. Keep
/// that compatibility here; certificate extensions remain strict above.
pub(super) fn parse_timestamp_extensions(
    extensions: &[u8],
) -> Result<ParsedExtensions<'_>, TimestampError> {
    parse_extensions_with_policy(extensions, ExtensionBooleanPolicy::AllowExplicitFalse)
}

/// BOOLEAN compatibility permitted at one precisely chosen boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtensionBooleanPolicy {
    /// RFC 5280 DER: absent is FALSE and the only encoded value is TRUE.
    StrictDer,
    /// Also admit an explicitly encoded FALSE in `TSTInfo` extensions.
    AllowExplicitFalse,
}

/// Parse extensions under the selected BOOLEAN encoding policy.
fn parse_extensions_with_policy(
    extensions: &[u8],
    boolean_policy: ExtensionBooleanPolicy,
) -> Result<ParsedExtensions<'_>, TimestampError> {
    let mut seen = Vec::new();
    let mut subject_key_identifier = None;
    let mut basic_constraints_ca = false;
    let mut key_usage = None;
    let mut extended_key_usage = None;
    let mut subject_alt_rfc822_names = Vec::new();

    for extension in BerTlvIter::new(extensions) {
        let extension = extension
            .map_err(|_ignored| TimestampError::Malformed("extension malformed"))?
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::Malformed("extension is not SEQUENCE"))?;
        let mut fields = extension.iter_children();
        let oid = next_oid(&mut fields, "extension missing OID")?;
        let oid = Oid::new(oid.value())
            .map_err(|_ignored| TimestampError::Malformed("extension OID malformed"))?;
        if seen.contains(&oid) {
            return Err(TimestampError::Malformed("duplicate certificate extension"));
        }
        seen.push(oid);

        let next = next_any(&mut fields, "extension missing extnValue")?;
        let (critical, value) = if next.tag() == <Boolean as BerTag>::TAG {
            let critical = match next.value() {
                [DER_TRUE] => true,
                [BER_FALSE] if boolean_policy == ExtensionBooleanPolicy::AllowExplicitFalse => {
                    false
                }
                _ => {
                    return Err(TimestampError::Malformed(
                        "extension critical flag is not canonical DER TRUE",
                    ));
                }
            };
            let value = next_octet_string(&mut fields, "extension missing extnValue")?;
            (critical, value)
        } else {
            let value = next
                .expect::<OctetString>()
                .map_err(|_ignored| TimestampError::Malformed("extnValue is not OCTET STRING"))?;
            (false, value)
        };
        if fields.next().is_some() {
            return Err(TimestampError::Malformed("extension has trailing fields"));
        }

        if oid == crate::oids::SUBJECT_KEY_IDENTIFIER {
            let ski = parse_exact::<OctetString>(
                value.value(),
                "subjectKeyIdentifier extension malformed",
            )?;
            if ski.value().is_empty() {
                return Err(TimestampError::Malformed(
                    "subjectKeyIdentifier extension is empty",
                ));
            }
            subject_key_identifier = Some(ski.value());
        } else if oid == known::BASIC_CONSTRAINTS {
            basic_constraints_ca = parse_basic_constraints(value.value())?;
        } else if oid == known::KEY_USAGE {
            key_usage = Some(parse_key_usage(value.value())?);
        } else if oid == known::EXT_KEY_USAGE {
            extended_key_usage = Some(parse_extended_key_usage(value.value(), critical)?);
        } else if oid == known::SUBJECT_ALT_NAME {
            subject_alt_rfc822_names = parse_subject_alt_names(value.value(), critical)?;
        } else if critical {
            return Err(TimestampError::Malformed(
                "unsupported critical TSA certificate extension",
            ));
        }
    }
    if seen.is_empty() {
        return Err(TimestampError::Malformed("Extensions is empty"));
    }
    Ok(ParsedExtensions {
        subject_key_identifier,
        basic_constraints_ca,
        key_usage,
        extended_key_usage,
        subject_alt_rfc822_names,
    })
}

/// Strictly parse SANs and retain the one name form this verifier compares.
pub(super) fn parse_subject_alt_names(
    value: &[u8],
    critical: bool,
) -> Result<Vec<&[u8]>, TimestampError> {
    let outer = parse_exact::<Sequence>(value, "Subject Alternative Name malformed")?;
    let mut mailboxes = Vec::new();
    let mut saw_name = false;
    for name in outer.iter_children() {
        let name = name.map_err(|_ignored| TimestampError::Malformed("GeneralName malformed"))?;
        saw_name = true;
        if name.tag() == TAG_RFC822_NAME {
            let mailbox = core::str::from_utf8(name.value())
                .map_err(|_ignored| TimestampError::Malformed("SAN rfc822Name is not UTF-8"))?;
            crate::email::EmailAddress::new(mailbox)
                .map_err(|_ignored| TimestampError::Malformed("SAN rfc822Name malformed"))?;
            mailboxes.push(name.value());
        } else if critical {
            return Err(TimestampError::Malformed(
                "unsupported GeneralName in critical TSA SAN",
            ));
        }
    }
    if !saw_name {
        return Err(TimestampError::Malformed(
            "Subject Alternative Name is empty",
        ));
    }
    Ok(mailboxes)
}

/// Parse Basic Constraints and return its `cA` flag.
pub(super) fn parse_basic_constraints(value: &[u8]) -> Result<bool, TimestampError> {
    let outer = parse_exact::<Sequence>(value, "Basic Constraints malformed")?;
    let mut fields = outer.iter_children();
    let mut ca = false;
    let mut next = fields
        .next()
        .transpose()
        .map_err(|_ignored| TimestampError::Malformed("Basic Constraints child malformed"))?;
    if next.is_some_and(|field| field.tag() == <Boolean as BerTag>::TAG) {
        let flag = next.ok_or(TimestampError::Malformed("Basic Constraints cA missing"))?;
        if flag.value() != [DER_TRUE] {
            return Err(TimestampError::Malformed(
                "Basic Constraints cA is not canonical DER TRUE",
            ));
        }
        ca = true;
        next = fields
            .next()
            .transpose()
            .map_err(|_ignored| TimestampError::Malformed("Basic Constraints pathLen malformed"))?;
    }
    if let Some(path_len) = next {
        let path_len = path_len.expect::<Integer>().map_err(|_ignored| {
            TimestampError::Malformed("Basic Constraints pathLen is not INTEGER")
        })?;
        if !ca || unsigned_integer(path_len.value()).is_none() {
            return Err(TimestampError::Malformed(
                "Basic Constraints pathLen invalid",
            ));
        }
    }
    if fields.next().is_some() {
        return Err(TimestampError::Malformed(
            "Basic Constraints has trailing fields",
        ));
    }
    Ok(ca)
}

/// Parse Key Usage with DER named-bit-list canonicality checks.
fn parse_key_usage(value: &[u8]) -> Result<ParsedKeyUsage, TimestampError> {
    /// Any signing-capable bit accepted for a TSA key.
    const TIMESTAMP_SIGNATURE_MASK: u8 = 0xC0;
    /// CA-signing bits forbidden on a TSA end entity.
    const CA_SIGNING_MASK: u8 = 0x06;
    /// Only `decipherOnly` is defined in the second Key Usage octet.
    const SECOND_OCTET_UNKNOWN_MASK: u8 = 0x7F;
    /// Key Usage spans at most two octets in RFC 5280.
    const MAX_KEY_USAGE_OCTETS: usize = 2;

    let bit_string = parse_exact::<BitString>(value, "Key Usage malformed")?;
    validate_bit_string(bit_string.value(), "Key Usage BIT STRING malformed")?;
    let unused = bit_string
        .value()
        .first()
        .copied()
        .ok_or(TimestampError::Malformed("Key Usage BIT STRING empty"))?;
    let bits = bit_string
        .value()
        .get(1..)
        .ok_or(TimestampError::Malformed("Key Usage BIT STRING empty"))?;
    if bits.is_empty() || bits.len() > MAX_KEY_USAGE_OCTETS {
        return Err(TimestampError::Malformed("Key Usage width invalid"));
    }
    let last = bits
        .last()
        .copied()
        .ok_or(TimestampError::Malformed("Key Usage BIT STRING empty"))?;
    if last == 0 || last.trailing_zeros() != u32::from(unused) {
        return Err(TimestampError::Malformed(
            "Key Usage named bits are not DER-minimal",
        ));
    }
    let first = bits.first().copied().unwrap_or(0);
    let second = bits.get(1).copied().unwrap_or(0);
    if second & SECOND_OCTET_UNKNOWN_MASK != 0 {
        return Err(TimestampError::Malformed("Key Usage has unknown bits"));
    }
    Ok(ParsedKeyUsage {
        allows_timestamp_signature: first & TIMESTAMP_SIGNATURE_MASK != 0,
        allows_ca_signing: first & CA_SIGNING_MASK != 0,
    })
}

/// Parse Extended Key Usage.
fn parse_extended_key_usage(
    value: &[u8],
    critical: bool,
) -> Result<ParsedExtendedKeyUsage<'_>, TimestampError> {
    let outer = parse_exact::<Sequence>(value, "Extended Key Usage malformed")?;
    let mut oids = Vec::new();
    for oid in outer.iter_children() {
        let oid = oid
            .map_err(|_ignored| TimestampError::Malformed("EKU entry malformed"))?
            .expect::<BerOid>()
            .map_err(|_ignored| TimestampError::Malformed("EKU entry is not OID"))?;
        let oid = Oid::new(oid.value())
            .map_err(|_ignored| TimestampError::Malformed("EKU OID malformed"))?;
        if oids.contains(&oid) {
            return Err(TimestampError::Malformed("duplicate EKU OID"));
        }
        oids.push(oid);
    }
    if oids.is_empty() {
        return Err(TimestampError::Malformed("Extended Key Usage is empty"));
    }
    Ok(ParsedExtendedKeyUsage { oids, critical })
}
