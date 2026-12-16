// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared BER/DER tag constants and primitive decoders for PKCS#15
//! directory parsing.

use refineid_ber::{
    BerTag, BerTlvAny, BitString, Boolean, Integer, OctetString, PrintableString, Sequence,
    Utf8String,
};

/// Universal DER tag of a SEQUENCE (ITU-T X.690 table 1).
pub(super) const TAG_SEQUENCE: u16 = <Sequence as BerTag>::TAG;
/// Universal DER tag of an OCTET STRING (ITU-T X.690 table 1).
pub(super) const TAG_OCTET_STRING: u16 = <OctetString as BerTag>::TAG;
/// Universal DER tag of an INTEGER (ITU-T X.690 table 1).
pub(super) const TAG_INTEGER: u16 = <Integer as BerTag>::TAG;
/// Universal DER tag of a BOOLEAN (ITU-T X.690 table 1).
pub(super) const TAG_BOOLEAN: u16 = <Boolean as BerTag>::TAG;
/// Universal DER tag of a BIT STRING (ITU-T X.690 table 1).
pub(super) const TAG_BIT_STRING: u16 = <BitString as BerTag>::TAG;
/// Universal DER tag of a `UTF8String` (ITU-T X.690 table 1).
pub(super) const TAG_UTF8_STRING: u16 = <Utf8String as BerTag>::TAG;
/// Universal DER tag of a `PrintableString` (ITU-T X.690 table 1;
/// PKCS#15 v1.1 section 6.1.3).
pub(super) const TAG_PRINTABLE_STRING: u16 = <PrintableString as BerTag>::TAG;

/// First byte of a DER SEQUENCE (ITU-T X.690 table 1).
pub(super) const DER_SEQUENCE_TAG_OCTET: u8 = 0x30;
/// Bit 8 of a DER length octet announcing the long form (ITU-T X.690
/// section 8.1.3).
const LONG_FORM_MASK: u8 = 0x80;
/// Low seven bits of a long-form length octet carrying the length-octet
/// count.
const LENGTH_COUNT_MASK: u8 = 0x7F;
/// Indefinite-length marker forbidden by DER (ITU-T X.690 section 10.1).
pub(super) const INDEFINITE_LENGTH: u8 = 0x80;
/// End-of-contents / zero padding octet (ITU-T X.690 section 8.1.5).
pub(super) const END_OF_CONTENTS_OCTET: u8 = 0x00;
/// Padding octet FF permitted alongside 00 between or after BER-TLV
/// records in EF.DIR (ISO/IEC 7816-4 section 5.2.2.1).
pub(super) const PADDING_FF_OCTET: u8 = 0xFF;
/// Maximum length octets a DER certificate file may carry here.
const MAXIMUM_DER_LENGTH_OCTETS: usize = 2;
/// Tag octet plus the first length octet of a DER SEQUENCE.
const TAG_AND_LENGTH_OCTETS: usize = 2;

/// Maximum DER INTEGER octets for an unsigned 32-bit PKCS#15 path
/// index or length: four magnitude octets plus one optional leading
/// zero octet.
const MAXIMUM_U32_INTEGER_OCTETS: usize = 5;

/// PKCS#15 v1.1 section 6.1.5: `Path.length [0] INTEGER` under
/// `IMPLICIT TAGS`.
pub(super) const TAG_PATH_LENGTH: u16 = 0x80;

/// PKCS#15 v1.1 section 6.2: the context-specific constructed tags of
/// `PKCS15Objects` records inside EF.ODF.
pub(super) const TAG_PRIVATE_KEYS: u8 = 0xA0;
pub(super) const TAG_PUBLIC_KEYS: u8 = 0xA1;
pub(super) const TAG_TRUSTED_PUBLIC_KEYS: u8 = 0xA2;
pub(super) const TAG_SECRET_KEYS: u8 = 0xA3;
pub(super) const TAG_CERTIFICATES: u8 = 0xA4;
pub(super) const TAG_TRUSTED_CERTIFICATES: u8 = 0xA5;
pub(super) const TAG_USEFUL_CERTIFICATES: u8 = 0xA6;
pub(super) const TAG_DATA_OBJECTS: u8 = 0xA7;
pub(super) const TAG_AUTH_OBJECTS: u8 = 0xA8;

/// PKCS#15 v1.1 section 6.1.7: the non-path `PathOrObjects` choices.
pub(super) const TAG_OBJECTS: u8 = 0xA0;
pub(super) const TAG_INDIRECT_PROTECTED: u8 = 0xA1;
pub(super) const TAG_DIRECT_PROTECTED: u8 = 0xA2;

/// Class and constructed bits of a context-specific constructed tag.
pub(super) const CONTEXT_CONSTRUCTED_MASK: u8 = 0xE0;
pub(super) const CONTEXT_CONSTRUCTED_VALUE: u8 = 0xA0;

/// PKCS#15 v1.1 section 6.3.1: tagged non-RSA `PrivateKeyType` choices.
pub(super) const TAG_PRIVATE_EC_KEY: u8 = 0xA0;
pub(super) const TAG_PRIVATE_KEA_KEY: u8 = 0xA3;

/// PKCS#15 v1.1 section 6.6.1: tagged non-X.509 `CertificateType`
/// choices.
pub(super) const TAG_X509_ATTRIBUTE_CERTIFICATE: u8 = 0xA0;
pub(super) const TAG_CV_CERTIFICATE: u8 = 0xA5;

/// PKCS#15 v1.1 section 6.1.13: optional `subClassAttributes [0]`.
pub(super) const TAG_SUB_CLASS_ATTRIBUTES: u16 = 0xA0;
/// PKCS#15 v1.1 section 6.1.13: required `typeAttributes [1]`.
pub(super) const TAG_TYPE_ATTRIBUTES: u16 = 0xA1;

/// PKCS#15 v1.1 section 6.1.5: non-path `ObjectValue` choices.
pub(super) const TAG_DIRECT_OBJECT_VALUE: u8 = 0xA0;
pub(super) const TAG_INDIRECT_PROTECTED_OBJECT_VALUE: u8 = 0xA1;
pub(super) const TAG_DIRECT_PROTECTED_OBJECT_VALUE: u8 = 0xA2;

/// High bit of a DER INTEGER's leading content octet (sign bit, ITU-T
/// X.690 section 8.3.1).
pub(super) const INTEGER_SIGN_MASK: u8 = 0x80;
/// Bits per octet.
pub(super) const OCTET_BITS: u32 = 8;
/// Maximum unused-bit count in a DER/BER BIT STRING (ITU-T X.690
/// section 8.6.2.2).
const MAXIMUM_BIT_STRING_UNUSED: u8 = 7;
/// Mask for bit 0 (the most-significant bit) in one BIT STRING octet.
const BIT_STRING_MSB_MASK: u8 = 0x80;
/// Least-significant bit base used to mask trailing unused BIT STRING
/// bits (ITU-T X.690 section 8.6.2.2).
const BIT_STRING_LSB_MASK: u8 = 0x01;
/// Bits per octet as `usize`, for BIT STRING bit indexing.
const BITS_PER_OCTET: usize = 8;

/// ISO/IEC 7816-4 table 100: EF.DIR application template (tag 61) and
/// its entries: AID (tag 4F), label (tag 50), and path (tag 51).
pub(super) const TAG_APPLICATION_TEMPLATE: u16 = 0x61;
pub(super) const TAG_APPLICATION_IDENTIFIER: u16 = 0x4F;
pub(super) const TAG_APPLICATION_LABEL: u16 = 0x50;
pub(super) const TAG_APPLICATION_PATH: u16 = 0x51;

/// Read bit `bit_index` from a validated BER BIT STRING content slice
/// (`[unused_bits, octets...]`, ITU-T X.690 section 8.6.2).
///
/// Returns `None` when the BIT STRING header itself is malformed:
/// empty content, `unused_bits > 7`, non-zero `unused_bits` with no
/// data octets, or non-zero trailing unused bits in the final octet
/// (ITU-T X.690 section 8.6.2.2).
pub(crate) fn validate_bit_string(content: &[u8]) -> Option<(u8, &[u8])> {
    let (&unused_bits, octets) = content.split_first()?;
    if unused_bits > MAXIMUM_BIT_STRING_UNUSED {
        return None;
    }
    if octets.is_empty() && unused_bits != 0 {
        return None;
    }
    if unused_bits != 0 {
        let &last = octets.last()?;
        let unused_mask = (BIT_STRING_LSB_MASK << unused_bits).wrapping_sub(BIT_STRING_LSB_MASK);
        if last & unused_mask != 0 {
            return None;
        }
    }
    Some((unused_bits, octets))
}

/// Whether `bit_index` is present and set inside a validated BIT STRING
/// `(unused_bits, octets)`.
pub(crate) fn bit_string_flag(unused_bits: u8, octets: &[u8], bit_index: usize) -> bool {
    let total_bits = octets
        .len()
        .saturating_mul(BITS_PER_OCTET)
        .saturating_sub(usize::from(unused_bits));
    if bit_index >= total_bits {
        return false;
    }
    let byte_index = bit_index / BITS_PER_OCTET;
    let bit_offset = bit_index % BITS_PER_OCTET;
    let Some(&octet) = octets.get(byte_index) else {
        return false;
    };
    let mask = BIT_STRING_MSB_MASK >> bit_offset;
    octet & mask != 0
}

/// Total octets of the single minimal-length DER SEQUENCE at the start
/// of `bytes`, or `None` on wrong tag, truncation, indefinite length,
/// non-minimal length, or overflow.
pub(super) fn der_sequence_total(bytes: &[u8]) -> Option<usize> {
    let (&tag, rest) = bytes.split_first()?;
    if tag != DER_SEQUENCE_TAG_OCTET {
        return None;
    }
    let (&first, after_first) = rest.split_first()?;
    if first < LONG_FORM_MASK {
        return TAG_AND_LENGTH_OCTETS.checked_add(usize::from(first));
    }
    if first == INDEFINITE_LENGTH {
        return None;
    }
    let count = usize::from(first & LENGTH_COUNT_MASK);
    if count > MAXIMUM_DER_LENGTH_OCTETS {
        return None;
    }
    let length_octets = after_first.get(..count)?;
    if length_octets.first() == Some(&END_OF_CONTENTS_OCTET) {
        return None;
    }
    let mut content = 0_usize;
    for octet in length_octets {
        content = content
            .checked_shl(OCTET_BITS)?
            .checked_add(usize::from(*octet))?;
    }
    if content < usize::from(LONG_FORM_MASK) {
        return None;
    }
    TAG_AND_LENGTH_OCTETS
        .checked_add(count)?
        .checked_add(content)
}

/// Parse a minimal-DER non-negative `INTEGER` fitting in `u32`.
pub(super) fn parse_non_negative_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > MAXIMUM_U32_INTEGER_OCTETS {
        return None;
    }
    let first = *bytes.first()?;
    if first & INTEGER_SIGN_MASK != 0 {
        return None;
    }
    if bytes.len() > 1
        && first == END_OF_CONTENTS_OCTET
        && (*bytes.get(1)? & INTEGER_SIGN_MASK) == 0
    {
        return None;
    }
    let mut value = 0_u64;
    for &octet in bytes {
        value = value
            .checked_shl(OCTET_BITS)?
            .checked_add(u64::from(octet))?;
    }
    u32::try_from(value).ok()
}

/// Parse a sequence of BER-TLV records terminated by uniform `00` or
/// `FF` trailing padding, validating each record's outer tag with
/// `accepts`.
pub(super) fn parse_record_list(
    bytes: &[u8],
    accepts: fn(u8) -> bool,
) -> Option<Vec<BerTlvAny<'_>>> {
    let mut records = Vec::new();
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
        if !accepts(tag) {
            return None;
        }
        records.push(record);
        rest = rest.get(record.size()..)?;
    }
    Some(records)
}

/// Parse every BER-TLV child spanning `value` with no trailing octets.
pub(super) fn tlvs(value: &[u8]) -> Option<Vec<BerTlvAny<'_>>> {
    let mut rest = value;
    let mut fields = Vec::new();
    while !rest.is_empty() {
        let field = BerTlvAny::parse(rest).ok()?;
        rest = rest.get(field.size()..)?;
        fields.push(field);
    }
    Some(fields)
}
