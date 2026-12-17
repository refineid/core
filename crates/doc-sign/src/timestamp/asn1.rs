// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! ASN.1/DER primitives and RFC 3161 wire constants for timestamp parsing.

use super::TimestampError;
use crate::ber::{
    BerTag, BerTlv, BerTlvAny, BerTlvIter, Integer, OctetString, Oid as BerOid, Sequence,
};
use refineid_cms::oid::Oid;

/// Universal SEQUENCE tag.
pub(super) const TAG_SEQUENCE: u8 = 0x30;

/// Universal INTEGER tag.
pub(super) const TAG_INTEGER: u8 = 0x02;

/// Universal OCTET STRING tag.
pub(super) const TAG_OCTET_STRING: u8 = 0x04;

/// Universal BOOLEAN tag.
pub(super) const TAG_BOOLEAN: u8 = 0x01;

/// Universal `GeneralizedTime` tag.
pub(super) const TAG_GENERALIZED_TIME: u8 = 0x18;

/// Context-specific constructed tag zero.
pub(super) const TAG_CONTEXT_0_CONSTRUCTED: u16 = 0xA0;

/// Context-specific constructed tag one.
pub(super) const TAG_CONTEXT_1_CONSTRUCTED: u16 = 0xA1;

/// `GeneralName.directoryName [4]`.
pub(super) const TAG_DIRECTORY_NAME: u16 = 0xA4;

/// `GeneralName.rfc822Name [1]`.
pub(super) const TAG_RFC822_NAME: u16 = 0x81;

/// `Accuracy.millis [0] IMPLICIT INTEGER`.
pub(super) const TAG_ACCURACY_MILLIS: u16 = 0x80;

/// `Accuracy.micros [1] IMPLICIT INTEGER`.
pub(super) const TAG_ACCURACY_MICROS: u16 = 0x81;

/// Universal NULL tag.
const TAG_NULL: u16 = 0x05;

/// `TimeStampReq` version 1, the only version RFC 3161 defines.
pub(super) const VERSION_V1: u8 = 0x01;

/// DER TRUE. X.690 sec.11.1 allows exactly this encoding.
pub(super) const DER_TRUE: u8 = 0xFF;

/// BER FALSE value.
pub(super) const BER_FALSE: u8 = 0x00;

/// `PKIStatus` granted (RFC 3161 sec.2.4.2).
pub(super) const STATUS_GRANTED: u64 = 0;

/// `PKIStatus` granted with modifications. The token is still usable;
/// the TSA is saying it did not honour every field of the request.
pub(super) const STATUS_GRANTED_WITH_MODS: u64 = 1;

/// High-bit sign mask in a big-endian DER INTEGER octet.
const INTEGER_SIGN_BIT: u8 = 0x80;

/// Maximum unused-bit count in a BIT STRING.
const MAX_UNUSED_BITS: u8 = 7;

/// Base for shifting a byte into a `u64` accumulator.
const BYTE_RADIX: u64 = 256;

/// Make `bytes` a valid non-negative DER INTEGER body.
///
/// A nonce is a bag of random bits, and half of them have the top bit
/// set, which DER would read as a negative number. A leading zero octet
/// keeps it positive without changing the value.
pub(super) fn positive_integer(bytes: &[u8]) -> Vec<u8> {
    // Strip leading zero octets first. A nonce is random, so one byte
    // in 256 starts with zero, and prepending a sign octet to that
    // yields two leading zero octets -- a non-minimal INTEGER, which DER
    // forbids and a strict TSA may reject. Minimise, then re-add the
    // sign octet only when the top bit actually needs it.
    let magnitude = bytes
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&[][..], |first| bytes.get(first..).unwrap_or_default());
    if magnitude.is_empty() {
        // All zero, or empty. A DER INTEGER always has one content
        // octet, and zero is written as a single zero octet.
        return vec![0];
    }
    let mut out = Vec::with_capacity(magnitude.len().saturating_add(1));
    if magnitude
        .first()
        .is_some_and(|byte| *byte & INTEGER_SIGN_BIT != 0)
    {
        out.push(0);
    }
    out.extend_from_slice(magnitude);
    out
}

/// Parse an `AlgorithmIdentifier` body, allowing only absent or NULL
/// parameters, and return its validated OID TLV.
pub(super) fn parse_algorithm_identifier(
    body: &[u8],
) -> Result<BerTlv<'_, BerOid>, TimestampError> {
    let mut it = BerTlvIter::new(body);
    let oid = next_oid(&mut it, "AlgorithmIdentifier missing OID")?;
    Oid::new(oid.value())
        .map_err(|_ignored| TimestampError::Malformed("AlgorithmIdentifier OID malformed"))?;
    if let Some(parameters) = it.next() {
        let parameters = parameters
            .map_err(|_ignored| TimestampError::Malformed("AlgorithmIdentifier malformed"))?;
        if parameters.tag() != TAG_NULL || !parameters.value().is_empty() {
            return Err(TimestampError::Malformed(
                "AlgorithmIdentifier parameters are not NULL",
            ));
        }
        if it.next().is_some() {
            return Err(TimestampError::Malformed(
                "AlgorithmIdentifier has trailing fields",
            ));
        }
    }
    Ok(oid)
}

/// Parse one exact typed TLV.
pub(super) fn parse_exact<'a, T: BerTag>(
    input: &'a [u8],
    malformed: &'static str,
) -> Result<BerTlv<'a, T>, TimestampError> {
    let value =
        BerTlv::<T>::parse(input).map_err(|_ignored| TimestampError::Malformed(malformed))?;
    if value.size() != input.len() {
        return Err(TimestampError::Malformed(malformed));
    }
    Ok(value)
}

/// Validate a DER BIT STRING body, including unused-bit zeroing.
pub(super) fn validate_bit_string(
    value: &[u8],
    malformed: &'static str,
) -> Result<(), TimestampError> {
    let unused = value
        .first()
        .copied()
        .ok_or(TimestampError::Malformed(malformed))?;
    if unused > MAX_UNUSED_BITS {
        return Err(TimestampError::Malformed(malformed));
    }
    let bits = value.get(1..).ok_or(TimestampError::Malformed(malformed))?;
    if bits.is_empty() {
        return (unused == 0)
            .then_some(())
            .ok_or(TimestampError::Malformed(malformed));
    }
    let mask = if unused == 0 {
        0
    } else {
        (1_u8 << unused).saturating_sub(1)
    };
    if bits.last().is_none_or(|last| last & mask != 0) {
        return Err(TimestampError::Malformed(malformed));
    }
    Ok(())
}

/// Whether an INTEGER body is canonical DER and non-negative.
pub(super) fn nonnegative_der_integer(value: &[u8]) -> bool {
    let Some((&first, rest)) = value.split_first() else {
        return false;
    };
    if first & INTEGER_SIGN_BIT != 0 {
        return false;
    }
    if first == 0
        && rest
            .first()
            .is_some_and(|second| second & INTEGER_SIGN_BIT == 0)
    {
        return false;
    }
    true
}

pub(super) fn next_any<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlvAny<'a>, TimestampError> {
    it.next()
        .ok_or(TimestampError::Malformed(missing))?
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

pub(super) fn next_integer<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlv<'a, Integer>, TimestampError> {
    next_any(it, missing)?
        .expect::<Integer>()
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

pub(super) fn next_oid<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlv<'a, BerOid>, TimestampError> {
    next_any(it, missing)?
        .expect::<BerOid>()
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

pub(super) fn next_sequence<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlv<'a, Sequence>, TimestampError> {
    next_any(it, missing)?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

pub(super) fn next_octet_string<'a>(
    it: &mut BerTlvIter<'a>,
    missing: &'static str,
) -> Result<BerTlv<'a, OctetString>, TimestampError> {
    next_any(it, missing)?
        .expect::<OctetString>()
        .map_err(|_ignored| TimestampError::Malformed(missing))
}

/// Total encoded length of the `PKIStatusInfo` at the front of `body`.
pub(super) fn status_info_size(body: &[u8]) -> Result<usize, TimestampError> {
    BerTlvAny::parse(body)
        .map(|tlv| tlv.size())
        .map_err(|_ignored| TimestampError::Malformed("no PKIStatusInfo"))
}

/// A small DER INTEGER as a `u64`, or `None` if it will not fit.
pub(super) fn unsigned_integer(value: &[u8]) -> Option<u64> {
    /// Widest INTEGER body a `u64` can hold, allowing a sign octet.
    const MAX_BODY: usize = 9;
    if !nonnegative_der_integer(value) || value.len() > MAX_BODY {
        return None;
    }
    let mut out = 0_u64;
    for byte in value {
        out = out.checked_mul(BYTE_RADIX)?.checked_add(u64::from(*byte))?;
    }
    Some(out)
}
