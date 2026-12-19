// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.TokenInfo parsing.

use refineid_ber::{
    BerError, BerTag, BerTlv, BerTlvIter, Integer, OctetString, PrintableString, Sequence,
    Utf8String,
};

use crate::chip_serial::{ChipSerial, hex_encode};

/// Context tag zero: the implicit-tagged label field in PKCS#15
/// `TokenInfo`, the alternate location for the label string.
const TAG_TOKEN_INFO_LABEL_IMPLICIT: u16 = 0x80;

/// The sign bit of an INTEGER's leading content octet (ITU-T X.690
/// section 8.3.3).
const INTEGER_SIGN_BIT: u8 = 0x80;

/// The octets of the `u32` that holds `TokenInfo.version`.
const VERSION_OCTETS: usize = core::mem::size_of::<u32>();

/// Subset of PKCS#15 `TokenInfo` that card-status surfaces need, per
/// ISO/IEC 7816-15 section 8.2.
///
/// A value exists only as the result of [`TokenInfo::parse`]; the fields
/// are private, so the type cannot be built past that trust boundary.
#[derive(Debug, Clone)]
pub struct TokenInfo {
    version: u32,
    serial_number_hex: Option<ChipSerial>,
    manufacturer_id: Option<String>,
    label: Option<String>,
}

impl TokenInfo {
    /// `TokenInfo.version`: the structure's mandatory integer version.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// `TokenInfo.serialNumber` as a hex string, when present: the
    /// chip-side long serial, kept distinct from the plastic-printed and
    /// certificate serials by the typed form.
    #[must_use]
    pub fn serial_number_hex(&self) -> Option<&ChipSerial> {
        self.serial_number_hex.as_ref()
    }

    /// `TokenInfo.manufacturerID`, when present.
    #[must_use]
    pub fn manufacturer_id(&self) -> Option<&str> {
        self.manufacturer_id.as_deref()
    }

    /// `TokenInfo.label`, when present.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Validating constructor: parse raw EF.TokenInfo bytes into a typed
    /// `TokenInfo`. This is the trust boundary; the card hands raw bytes
    /// and construction and validation are one step.
    ///
    /// The decode is total, not best-effort. Every child of the outer
    /// SEQUENCE must BER-decode, so a malformed sub-object is a parse
    /// error rather than a silently absent field. The mandatory `version`
    /// must be present as an INTEGER. The optional fields are consumed by
    /// position and tag, so an absent optional never swallows the field
    /// that follows it. Fields of `TokenInfo` beyond the subset modelled
    /// here are left untouched.
    ///
    /// # Errors
    ///
    /// [`BerError`] when the outer SEQUENCE or any child does not decode,
    /// or when the mandatory `version` INTEGER is absent.
    pub fn parse(der: &[u8]) -> Result<Self, BerError> {
        let outer = BerTlv::<Sequence>::parse_exact(der)?;
        let children = BerTlvIter::new(outer.value()).collect::<Result<Vec<_>, _>>()?;
        let mut next = 0;

        // version: mandatory INTEGER (ISO/IEC 7816-15 section 8.2).
        let version_tlv = children.get(next).ok_or(BerError::Truncated)?;
        if version_tlv.tag() != <Integer as BerTag>::TAG {
            return Err(BerError::UnexpectedTag {
                expected: <Integer as BerTag>::TAG,
                got: version_tlv.tag(),
            });
        }
        let version = unsigned_version(version_tlv.value())?;
        next += 1;

        // serialNumber: OPTIONAL OCTET STRING.
        let serial_number_hex = match children.get(next) {
            Some(tlv) if tlv.tag() == <OctetString as BerTag>::TAG => {
                next += 1;
                Some(ChipSerial::new(hex_encode(tlv.value())))
            }
            _ => None,
        };

        // manufacturerID: OPTIONAL Label (a UTF-8 or printable string).
        let manufacturer_id = match children.get(next) {
            Some(tlv) if is_label_string(tlv.tag()) => {
                next += 1;
                let text =
                    core::str::from_utf8(tlv.value()).map_err(|_utf8| BerError::InvalidUtf8)?;
                Some(text.to_owned())
            }
            _ => None,
        };

        // label: OPTIONAL [0]-tagged Label, or a bare Label string.
        let label = match children.get(next) {
            Some(tlv)
                if tlv.tag() == TAG_TOKEN_INFO_LABEL_IMPLICIT || is_label_string(tlv.tag()) =>
            {
                let text =
                    core::str::from_utf8(tlv.value()).map_err(|_utf8| BerError::InvalidUtf8)?;
                Some(text.to_owned())
            }
            _ => None,
        };

        Ok(Self {
            version,
            serial_number_hex,
            manufacturer_id,
            label,
        })
    }
}

/// The `TokenInfo.version` INTEGER content as a minimal non-negative `u32`
/// (ITU-T X.690 section 8.3.2): rejects empty, negative, and non-minimal
/// leading zero octets while permitting the 5-octet DER form for values
/// `>= 2^31`.
pub(crate) fn unsigned_version(content: &[u8]) -> Result<u32, BerError> {
    let (&first, rest) = content.split_first().ok_or(BerError::IntegerOutOfRange)?;
    if first & INTEGER_SIGN_BIT != 0 {
        return Err(BerError::IntegerOutOfRange);
    }
    let magnitude = if first == 0 {
        match rest.first() {
            None => content,
            Some(&next) if next & INTEGER_SIGN_BIT != 0 => rest,
            Some(_) => return Err(BerError::IntegerOutOfRange),
        }
    } else {
        content
    };
    if magnitude.len() > VERSION_OCTETS {
        return Err(BerError::IntegerOutOfRange);
    }
    Ok(magnitude
        .iter()
        .fold(0, |version, &byte| (version << u8::BITS) | u32::from(byte)))
}

/// Whether `tag` is one of the universal string tags a PKCS#15 `Label`
/// uses.
fn is_label_string(tag: u16) -> bool {
    tag == <Utf8String as BerTag>::TAG || tag == <PrintableString as BerTag>::TAG
}

#[cfg(test)]
mod tests;
