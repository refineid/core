// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! RFC 3161 `PKIStatusInfo`, `TSTInfo`, `MessageImprint`, and `Accuracy` parsing.

use super::TimestampError;
use super::asn1::{
    DER_TRUE, TAG_ACCURACY_MICROS, TAG_ACCURACY_MILLIS, TAG_CONTEXT_0_CONSTRUCTED,
    TAG_CONTEXT_1_CONSTRUCTED, TAG_DIRECTORY_NAME, TAG_GENERALIZED_TIME, TAG_RFC822_NAME,
    VERSION_V1, next_any, next_integer, next_octet_string, next_oid, next_sequence,
    nonnegative_der_integer, parse_algorithm_identifier, unsigned_integer, validate_bit_string,
};
use super::extensions::parse_timestamp_extensions;
use crate::ber::{
    BerTag, BerTlv, BerTlvAny, BerTlvIter, BitString, Boolean, Integer, Sequence, Utf8String, tlv,
};
use refineid_cms::oid::Oid;
use refineid_cms::x509::{DateTime, Name};
use spki::der::Decode as _;
use spki::der::asn1::GeneralizedTime;

/// Minimum RFC 3161 sub-second accuracy value.
const MIN_SUBSECOND_ACCURACY: u64 = 1;

/// Maximum RFC 3161 millis/micros accuracy value.
const MAX_SUBSECOND_ACCURACY: u64 = 999;

/// Parsed RFC 3161 `TSTInfo` fields this module needs.
pub(super) struct TstInfo<'a> {
    /// `messageImprint.hashAlgorithm.algorithm`.
    pub(super) imprint_algorithm_oid: &'a [u8],
    /// `messageImprint.hashedMessage`.
    pub(super) message_imprint: &'a [u8],
    /// `genTime`.
    pub(super) gen_time: DateTime,
    /// Optional nonce INTEGER value, as canonical DER content bytes.
    pub(super) nonce: Option<&'a [u8]>,
    /// Optional authority name, retained for exact signer binding.
    pub(super) tsa: Option<TsaName<'a>>,
}

/// `GeneralName` forms this verifier can compare exactly to a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TsaName<'a> {
    /// Exact DER `Name`, compared byte-for-byte with the signer subject.
    DirectoryName(&'a [u8]),
    /// Validated UTF-8 mailbox, compared byte-for-byte with a SAN rfc822Name.
    Rfc822Name(&'a [u8]),
}

/// Parsed optional `TSTInfo` tail.
struct TstInfoOptionalFields<'a> {
    nonce: Option<&'a [u8]>,
    tsa: Option<TsaName<'a>>,
}

/// Parse the signed `TSTInfo` eContent.
pub(super) fn parse_tst_info(econtent: &[u8]) -> Result<TstInfo<'_>, TimestampError> {
    let outer = BerTlv::<Sequence>::parse(econtent)
        .map_err(|_ignored| TimestampError::Malformed("TSTInfo is not a SEQUENCE"))?;
    if outer.size() != econtent.len() {
        return Err(TimestampError::Malformed("trailing bytes after TSTInfo"));
    }
    let mut it = outer.iter_children();

    let version = next_integer(&mut it, "TSTInfo missing version")?;
    if unsigned_integer(version.value()) != Some(u64::from(VERSION_V1)) {
        return Err(TimestampError::Malformed("TSTInfo version is not v1"));
    }
    let policy = next_oid(&mut it, "TSTInfo missing policy")?;
    Oid::new(policy.value())
        .map_err(|_ignored| TimestampError::Malformed("TSTInfo policy OID malformed"))?;
    let imprint = next_sequence(&mut it, "TSTInfo missing messageImprint")?;
    let (imprint_algorithm_oid, message_imprint) = parse_message_imprint(imprint.value())?;
    let serial = next_integer(&mut it, "TSTInfo missing serialNumber")?;
    if !nonnegative_der_integer(serial.value()) {
        return Err(TimestampError::Malformed(
            "TSTInfo serialNumber is not a non-negative DER INTEGER",
        ));
    }
    let gen_time = next_any(&mut it, "TSTInfo missing genTime")?;
    if gen_time.tag() != u16::from(TAG_GENERALIZED_TIME) {
        return Err(TimestampError::Malformed(
            "TSTInfo genTime is not GeneralizedTime",
        ));
    }
    let gen_time = parse_generalized_time(gen_time.value())?;

    let mut optional = Vec::new();
    for child in it {
        optional.push(
            child.map_err(|_ignored| {
                TimestampError::Malformed("TSTInfo optional field malformed")
            })?,
        );
    }
    let optional = parse_tst_info_optional_fields(&optional)?;

    Ok(TstInfo {
        imprint_algorithm_oid,
        message_imprint,
        gen_time,
        nonce: optional.nonce,
        tsa: optional.tsa,
    })
}

/// Parse the optional tail of `TSTInfo` in ASN.1 field order.
fn parse_tst_info_optional_fields<'a>(
    optional: &[BerTlvAny<'a>],
) -> Result<TstInfoOptionalFields<'a>, TimestampError> {
    let mut index = 0_usize;
    let mut tsa_name = None;
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == <Sequence as BerTag>::TAG)
    {
        parse_accuracy(
            optional
                .get(index)
                .ok_or(TimestampError::Malformed("TSTInfo accuracy missing"))?
                .value(),
        )?;
        index = index.saturating_add(1);
    }
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == <Boolean as BerTag>::TAG)
    {
        let ordering = optional
            .get(index)
            .ok_or(TimestampError::Malformed("TSTInfo ordering missing"))?;
        if ordering.value() != [DER_TRUE] {
            return Err(TimestampError::Malformed(
                "TSTInfo ordering is not canonical DER TRUE",
            ));
        }
        index = index.saturating_add(1);
    }
    let mut nonce = None;
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == <Integer as BerTag>::TAG)
    {
        let value = optional
            .get(index)
            .ok_or(TimestampError::Malformed("TSTInfo nonce missing"))?
            .value();
        if !nonnegative_der_integer(value) {
            return Err(TimestampError::Malformed(
                "TSTInfo nonce is not a non-negative DER INTEGER",
            ));
        }
        nonce = Some(value);
        index = index.saturating_add(1);
    }
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == TAG_CONTEXT_0_CONSTRUCTED)
    {
        let tsa = optional
            .get(index)
            .ok_or(TimestampError::Malformed("TSTInfo tsa missing"))?;
        let name = BerTlvAny::parse(tsa.value())
            .map_err(|_ignored| TimestampError::Malformed("TSTInfo tsa malformed"))?;
        if name.size() != tsa.value().len() {
            return Err(TimestampError::Malformed("TSTInfo tsa has trailing bytes"));
        }
        tsa_name = Some(match name.tag() {
            TAG_DIRECTORY_NAME => {
                Name::try_from(name.value()).map_err(|_ignored| {
                    TimestampError::Malformed("TSTInfo tsa directoryName malformed")
                })?;
                TsaName::DirectoryName(name.value())
            }
            TAG_RFC822_NAME => {
                let mailbox = core::str::from_utf8(name.value()).map_err(|_ignored| {
                    TimestampError::Malformed("TSTInfo tsa rfc822Name is not UTF-8")
                })?;
                crate::email::EmailAddress::new(mailbox).map_err(|_ignored| {
                    TimestampError::Malformed("TSTInfo tsa rfc822Name malformed")
                })?;
                TsaName::Rfc822Name(name.value())
            }
            _ => {
                return Err(TimestampError::Malformed(
                    "unsupported TSTInfo tsa GeneralName",
                ));
            }
        });
        index = index.saturating_add(1);
    }
    if optional
        .get(index)
        .is_some_and(|child| child.tag() == TAG_CONTEXT_1_CONSTRUCTED)
    {
        let extensions = optional
            .get(index)
            .ok_or(TimestampError::Malformed("TSTInfo extensions missing"))?;
        parse_timestamp_extensions(extensions.value())?;
        index = index.saturating_add(1);
    }
    if index != optional.len() {
        return Err(TimestampError::Malformed(
            "TSTInfo has duplicate, unknown, or out-of-order optional fields",
        ));
    }
    Ok(TstInfoOptionalFields {
        nonce,
        tsa: tsa_name,
    })
}

/// Parse `MessageImprint`.
fn parse_message_imprint(imprint: &[u8]) -> Result<(&[u8], &[u8]), TimestampError> {
    let mut it = BerTlvIter::new(imprint);
    let algorithm = next_sequence(&mut it, "messageImprint missing hashAlgorithm")?;
    let algorithm_oid = parse_algorithm_identifier(algorithm.value())?;
    let hashed = next_octet_string(&mut it, "messageImprint missing hashedMessage")?;
    if it.next().is_some() {
        return Err(TimestampError::Malformed(
            "messageImprint has trailing fields",
        ));
    }
    Ok((algorithm_oid.value(), hashed.value()))
}

/// Decode RFC 3161 `genTime`.
fn parse_generalized_time(value: &[u8]) -> Result<DateTime, TimestampError> {
    let encoded = tlv(TAG_GENERALIZED_TIME, value);
    GeneralizedTime::from_der(&encoded)
        .map(|time| time.to_date_time())
        .map_err(|_ignored| TimestampError::Malformed("TSTInfo genTime is invalid"))
}

/// Validate the complete `PKIStatusInfo` and return its status code.
pub(super) fn parse_status_info(status_info: BerTlv<'_, Sequence>) -> Result<u64, TimestampError> {
    let mut fields = Vec::new();
    for field in status_info.iter_children() {
        fields
            .push(field.map_err(|_ignored| TimestampError::Malformed("PKIStatusInfo malformed"))?);
    }
    let status = fields
        .first()
        .ok_or(TimestampError::Malformed("no PKIStatus"))?
        .expect::<Integer>()
        .map_err(|_ignored| TimestampError::Malformed("PKIStatus is not INTEGER"))?;
    let status = unsigned_integer(status.value())
        .ok_or(TimestampError::Malformed("PKIStatus out of range"))?;

    let mut index = 1_usize;
    if fields
        .get(index)
        .is_some_and(|field| field.tag() == <Sequence as BerTag>::TAG)
    {
        let free_text = fields
            .get(index)
            .ok_or(TimestampError::Malformed("statusString missing"))?
            .expect::<Sequence>()
            .map_err(|_ignored| TimestampError::Malformed("statusString malformed"))?;
        let mut count = 0_usize;
        for text in free_text.iter_children() {
            text.map_err(|_ignored| TimestampError::Malformed("statusString malformed"))?
                .expect::<Utf8String>()
                .map_err(|_ignored| {
                    TimestampError::Malformed("statusString entry is not UTF8String")
                })?;
            count = count.saturating_add(1);
        }
        if count == 0 {
            return Err(TimestampError::Malformed("statusString is empty"));
        }
        index = index.saturating_add(1);
    }
    if fields
        .get(index)
        .is_some_and(|field| field.tag() == <BitString as BerTag>::TAG)
    {
        validate_bit_string(
            fields
                .get(index)
                .ok_or(TimestampError::Malformed("failInfo missing"))?
                .value(),
            "failInfo BIT STRING malformed",
        )?;
        index = index.saturating_add(1);
    }
    if index != fields.len() {
        return Err(TimestampError::Malformed(
            "PKIStatusInfo has unknown or duplicate fields",
        ));
    }
    Ok(status)
}

/// Validate RFC 3161 `Accuracy` optional fields and ranges.
fn parse_accuracy(body: &[u8]) -> Result<(), TimestampError> {
    let mut fields = Vec::new();
    for field in BerTlvIter::new(body) {
        fields.push(field.map_err(|_ignored| TimestampError::Malformed("Accuracy malformed"))?);
    }
    let mut index = 0_usize;
    if fields
        .get(index)
        .is_some_and(|field| field.tag() == <Integer as BerTag>::TAG)
    {
        let seconds = unsigned_integer(
            fields
                .get(index)
                .ok_or(TimestampError::Malformed("Accuracy seconds missing"))?
                .value(),
        )
        .ok_or(TimestampError::Malformed("Accuracy seconds malformed"))?;
        if seconds == 0 {
            return Err(TimestampError::Malformed("Accuracy seconds is zero"));
        }
        index = index.saturating_add(1);
    }
    for (tag, label) in [
        (TAG_ACCURACY_MILLIS, "Accuracy millis malformed"),
        (TAG_ACCURACY_MICROS, "Accuracy micros malformed"),
    ] {
        if fields.get(index).is_some_and(|field| field.tag() == tag) {
            let value = unsigned_integer(
                fields
                    .get(index)
                    .ok_or(TimestampError::Malformed(label))?
                    .value(),
            )
            .ok_or(TimestampError::Malformed(label))?;
            if !(MIN_SUBSECOND_ACCURACY..=MAX_SUBSECOND_ACCURACY).contains(&value) {
                return Err(TimestampError::Malformed(label));
            }
            index = index.saturating_add(1);
        }
    }
    if index != fields.len() || fields.is_empty() {
        return Err(TimestampError::Malformed(
            "Accuracy has unknown, duplicate, or out-of-order fields",
        ));
    }
    Ok(())
}
