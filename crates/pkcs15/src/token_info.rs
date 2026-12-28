// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.TokenInfo parsing.

use refineid_apdu::{ResponseApdu, StatusWord};
use refineid_ber::{
    BerError, BerTag, BerTlv, BerTlvIter, Integer, OctetString, PrintableString, Sequence,
    Utf8String,
};

use crate::chip_serial::{ChipSerial, hex_encode};

/// One complete serialNumber from EF.CIAInfo (FINEID S4-1 section 8.1.3).
/// Keep their lossless canonical hex encoding before rendering. An ASCII spelling and packed
/// binary can have the same display text. A match grants no key access.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenSerial(ChipSerial);

impl core::fmt::Debug for TokenSerial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TokenSerial(..)")
    }
}

impl TokenSerial {
    /// First read of EF.CIAInfo on supported FINEID citizen cards.
    /// The iPhone trace in https://github.com/refineid/apple/issues/138
    /// covered both leading fields in this window. It limits the transfer,
    /// never the number of bytes compared.
    pub(crate) const WINDOW: u8 = 32;

    pub(crate) fn from_reply<E>(reply: ResponseApdu) -> Result<Self, crate::Pkcs15Error<E>> {
        let limit = match reply.status_word() {
            StatusWord::EndOfFile => reply.body.len(),
            StatusWord::Success => crate::fs::MAX_OBJECT_BYTES,
            status => return Err(crate::Pkcs15Error::Status(status)),
        };
        if reply.body.len() > usize::from(Self::WINDOW) {
            return Err(crate::Pkcs15Error::TooLarge);
        }
        BerTlvIter::new(&reply.body)
            .prefix_children::<Sequence>(limit)
            .and_then(Self::from_fields)
            .map_err(|_| crate::Pkcs15Error::InvalidData("EF.TokenInfo serial"))
    }

    fn from_fields(mut fields: BerTlvIter<'_>) -> Result<Self, BerError> {
        let version = fields
            .next()
            .ok_or(BerError::Truncated)??
            .expect::<Integer>()?;
        unsigned_version(version.value())?;
        let serial = fields
            .next()
            .ok_or(BerError::Truncated)??
            .expect::<OctetString>()?;
        Self::from_octets(serial.value())
    }

    fn from_octets(bytes: &[u8]) -> Result<Self, BerError> {
        if bytes.is_empty() {
            return Err(BerError::Empty);
        }
        Ok(Self(ChipSerial::new(hex_encode(bytes))))
    }

    /// Same display form as the full TokenInfo reader.
    #[must_use]
    pub fn rendered(&self) -> ChipSerial {
        crate::render_chip_serial(self.0.clone())
    }
}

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
    serial: Option<TokenSerial>,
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
        self.serial.as_ref().map(|serial| &serial.0)
    }

    /// Take the complete serial for exact token continuity checks.
    #[must_use]
    pub fn into_serial(self) -> Option<TokenSerial> {
        self.serial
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
        let serial = match children.get(next) {
            Some(tlv) if tlv.tag() == <OctetString as BerTag>::TAG => {
                next += 1;
                Some(TokenSerial::from_octets(tlv.value())?)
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
            serial,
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
