// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! DER tag constants, primitive encoders, names and fixture timestamps.

use crate::oid::{Oid, known};
use crate::signed_data::HashAlgorithm;
use crate::x509::DateTime;

/// Universal BOOLEAN.
pub const BOOLEAN: u8 = 0x01;
/// Universal INTEGER.
pub const INTEGER: u8 = 0x02;
/// Universal BIT STRING.
pub const BIT_STRING: u8 = 0x03;
/// Universal OCTET STRING.
pub const OCTET_STRING: u8 = 0x04;
/// Universal NULL.
pub const NULL: u8 = 0x05;
/// Universal OBJECT IDENTIFIER.
pub const OBJECT_IDENTIFIER: u8 = 0x06;
/// Universal ENUMERATED.
pub const ENUMERATED: u8 = 0x0A;
/// Universal `UTF8String`.
pub const UTF8_STRING: u8 = 0x0C;
/// Universal `PrintableString`.
pub const PRINTABLE_STRING: u8 = 0x13;
/// Universal `UTCTime`.
pub const UTC_TIME: u8 = 0x17;
/// Universal `GeneralizedTime`.
pub const GENERALIZED_TIME: u8 = 0x18;
/// Universal SEQUENCE.
pub const SEQUENCE: u8 = 0x30;
/// Universal SET.
pub const SET: u8 = 0x31;
/// Context-specific primitive `[0]`.
pub const CONTEXT_0_PRIMITIVE: u8 = 0x80;
/// Context-specific primitive `[1]`: TBS `issuerUniqueID`.
pub const CONTEXT_1_PRIMITIVE: u8 = 0x81;
/// Context-specific primitive `[2]`: TBS `subjectUniqueID`.
pub const CONTEXT_2_PRIMITIVE: u8 = 0x82;
/// Context-specific constructed `[0]`.
pub const CONTEXT_0: u8 = 0xA0;
/// Context-specific constructed `[1]`.
pub const CONTEXT_1: u8 = 0xA1;
/// Context-specific constructed `[2]`.
pub const CONTEXT_2: u8 = 0xA2;
/// Context-specific constructed `[3]`: TBS `extensions`.
pub const CONTEXT_3: u8 = 0xA3;
/// DER BOOLEAN TRUE (X.690 sec.11.1).
pub const DER_TRUE: u8 = 0xFF;
/// BIT STRING leading octet: no unused bits.
pub const NO_UNUSED_BITS: u8 = 0x00;
/// X.509 `Version` v3, encoded as INTEGER 2 (RFC 5280 sec.4.1).
pub const X509_VERSION_3: u8 = 0x02;
/// `SignerInfo` version 1: issuer and serial (RFC 5652 sec.5.3).
pub const SIGNER_INFO_VERSION: u8 = 0x01;
/// `SignedData` version 3 (RFC 5652 sec.5.1), the version a signer
/// identified by issuer and serial writes for any `eContentType`
/// once `crls` may hold other revocation formats.
pub const SIGNED_DATA_VERSION: u8 = 0x03;
/// Key Usage `keyCertSign` and `cRLSign` (RFC 5280 sec.4.2.1.3):
/// bits 5 and 6 of the first octet.
pub const KEY_USAGE_CA: u8 = 0x06;
/// Unused bits after `cRLSign`, the last named bit set.
pub const KEY_USAGE_CA_UNUSED: u8 = 0x01;
/// Key Usage `keyCertSign` alone (RFC 5280 sec.4.2.1.3): bit 5.
pub const KEY_USAGE_CERT_SIGN: u8 = 0x04;
/// Unused bits after `keyCertSign`.
pub const KEY_USAGE_CERT_SIGN_UNUSED: u8 = 0x02;
/// Key Usage `digitalSignature` (RFC 5280 sec.4.2.1.3): bit 0.
pub const KEY_USAGE_DIGITAL_SIGNATURE: u8 = 0x80;
/// Unused bits after `digitalSignature`.
pub const KEY_USAGE_DIGITAL_SIGNATURE_UNUSED: u8 = 0x07;
/// Key Usage `nonRepudiation` (`contentCommitment`, RFC 5280
/// sec.4.2.1.3): bit 1.
pub const KEY_USAGE_NON_REPUDIATION: u8 = 0x40;
/// Unused bits after `nonRepudiation`.
pub const KEY_USAGE_NON_REPUDIATION_UNUSED: u8 = 0x06;

/// The top bit of an INTEGER's first content octet, which marks a
/// negative value (X.690 sec.8.3.3).
pub const INTEGER_SIGN_BIT: u8 = 0x80;
/// The octet prepended to a magnitude whose top bit is set, so the
/// INTEGER stays positive.
pub const INTEGER_SIGN_PAD: u8 = 0x00;

/// Divisor for the two-digit `UTCTime` year.
const CENTURY: u16 = 100;
/// The year every fixture instant falls in.
const FIXTURE_YEAR: u16 = 2026;
/// The month every fixture instant falls in.
const FIXTURE_MONTH: u8 = 6;
/// Hour of every fixture instant.
const FIXTURE_HOUR: u8 = 12;

/// Encode one TLV. Fixture values stay far below the DER length
/// bound, so encoding cannot fail.
#[must_use]
pub fn tlv(tag: u8, value: impl AsRef<[u8]>) -> Vec<u8> {
    refineid_ber::tlv(tag, value).expect("fixture TLV encodes")
}

/// Noon on `day` of the fixture month.
///
/// # Panics
/// When `day` is not a day of the fixture month.
#[must_use]
pub fn day(day: u8) -> DateTime {
    DateTime::new(FIXTURE_YEAR, FIXTURE_MONTH, day, FIXTURE_HOUR, 0, 0).expect("fixture day")
}

/// An INTEGER's content octets without the sign pad.
pub(super) fn magnitude(value: &[u8]) -> &[u8] {
    match value {
        [INTEGER_SIGN_PAD, rest @ ..] if !rest.is_empty() => rest,
        _ => value,
    }
}

/// The DER INTEGER of the non-negative `magnitude`, sign-padded when
/// its top bit is set.
#[must_use]
pub fn positive_integer(magnitude: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(magnitude.len().saturating_add(1));
    if magnitude
        .first()
        .is_some_and(|first| first & INTEGER_SIGN_BIT != 0)
    {
        value.push(INTEGER_SIGN_PAD);
    }
    value.extend_from_slice(magnitude);
    tlv(INTEGER, value)
}

/// A SHA-2 `AlgorithmIdentifier` with absent parameters (RFC 5754
/// sec.2).
#[must_use]
pub fn digest_algorithm_identifier(hash: HashAlgorithm) -> Vec<u8> {
    tlv(SEQUENCE, tlv(OBJECT_IDENTIFIER, hash.oid().as_bytes()))
}

/// A BIT STRING with no unused bits around `bits`.
#[must_use]
pub fn bit_string(bits: &[u8]) -> Vec<u8> {
    let mut body = vec![NO_UNUSED_BITS];
    body.extend_from_slice(bits);
    tlv(BIT_STRING, body)
}

/// A `Name` holding one common name.
#[must_use]
pub fn name(common_name: &str) -> Vec<u8> {
    let mut attribute = tlv(OBJECT_IDENTIFIER, known::COMMON_NAME.as_bytes());
    attribute.extend_from_slice(&tlv(UTF8_STRING, common_name.as_bytes()));
    tlv(SEQUENCE, tlv(SET, tlv(SEQUENCE, attribute)))
}

/// A `Name` holding one relative distinguished name per entry of
/// `attributes`, each an attribute type, its string tag and its value.
#[must_use]
pub fn name_of(attributes: &[(Oid<'_>, u8, &str)]) -> Vec<u8> {
    let mut rdns = Vec::new();
    for (oid, tag, value) in attributes {
        let mut attribute = tlv(OBJECT_IDENTIFIER, oid.as_bytes());
        attribute.extend_from_slice(&tlv(*tag, value.as_bytes()));
        rdns.extend_from_slice(&tlv(SET, tlv(SEQUENCE, attribute)));
    }
    tlv(SEQUENCE, rdns)
}

/// A `UTCTime` TLV (RFC 5280 sec.4.1.2.5.1).
#[must_use]
pub fn utc_time(time: DateTime) -> Vec<u8> {
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        time.year() % CENTURY,
        time.month(),
        time.day(),
        time.hour(),
        time.minutes(),
        time.seconds()
    );
    tlv(UTC_TIME, text.as_bytes())
}

/// A `GeneralizedTime` TLV (RFC 5280 sec.4.1.2.5.2).
#[must_use]
pub fn generalized_time(time: DateTime) -> Vec<u8> {
    let text = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        time.year(),
        time.month(),
        time.day(),
        time.hour(),
        time.minutes(),
        time.seconds()
    );
    tlv(GENERALIZED_TIME, text.as_bytes())
}
