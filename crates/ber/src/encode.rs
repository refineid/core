// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! BER-TLV encoder: owned buffer builder and one-shot wrappers.

use core::fmt;

use crate::{
    LONG_FORM_1B, LONG_FORM_2B, LONG_FORM_3B, LONG_FORM_4B, MAX_LENGTH_BYTES, MAX_TAG_BYTES,
    MULTI_BYTE_TAG_MASK, SHORT_FORM_CEILING, TAG_MORE_OCTETS, U24_MAX,
};

/// Capacity hint covering the largest tag and length octets of one record.
const TLV_OVERHEAD_HINT: usize = MAX_TAG_BYTES + MAX_LENGTH_BYTES;

/// Encoder-side error: a value or tag that cannot be encoded into a
/// well-formed BER-TLV record the decoder reads back unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BerEncodeError {
    /// The value length exceeds the four-byte long form.
    LengthTooLarge {
        /// The rejected length in bytes.
        got: usize,
    },
    /// The tag is not a well-formed BER identifier. A one-byte tag's number
    /// bits must not all be set -- that marks a multi-byte tag -- and a
    /// two-byte tag must lead with those bits set and carry a single
    /// continuation octet whose high bit is clear (X.690 section 8.1.2).
    /// Encoding any other tag would emit wire the decoder reframes.
    MalformedTag {
        /// The rejected tag.
        tag: u16,
    },
}

impl fmt::Display for BerEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthTooLarge { got } => write!(
                f,
                "BER length of {got} bytes exceeds the four-byte long form"
            ),
            Self::MalformedTag { tag } => {
                write!(f, "BER tag {tag:#06X} is not a well-formed identifier")
            }
        }
    }
}

impl core::error::Error for BerEncodeError {}

/// Owned BER-TLV building buffer.
///
/// Wraps the output vector so length and tag arithmetic stays inside the
/// `push` methods; call [`BerEncoder::finish`] to take the assembled
/// bytes.
#[derive(Debug)]
pub struct BerEncoder {
    out: Vec<u8>,
}

impl Default for BerEncoder {
    fn default() -> Self {
        Self::with_capacity(0)
    }
}

impl BerEncoder {
    /// New empty encoder with the buffer pre-sized to avoid
    /// reallocations.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
        }
    }

    /// Append a single TLV record with a one-byte tag.
    ///
    /// # Errors
    ///
    /// [`BerEncodeError::MalformedTag`] when `tag`'s number bits are all set
    /// (a multi-byte-tag leader, not a complete one-byte tag), or
    /// [`BerEncodeError::LengthTooLarge`] when the value exceeds the
    /// four-byte long form.
    pub fn push_tlv(&mut self, tag: u8, value: &[u8]) -> Result<(), BerEncodeError> {
        if tag & MULTI_BYTE_TAG_MASK == MULTI_BYTE_TAG_MASK {
            return Err(BerEncodeError::MalformedTag {
                tag: u16::from(tag),
            });
        }
        let start = self.out.len();
        self.out.push(tag);
        if let Err(error) = self.push_length(value.len()) {
            self.out.truncate(start);
            return Err(error);
        }
        self.out.extend_from_slice(value);
        Ok(())
    }

    /// Append a single TLV record with a two-byte tag; the high byte of
    /// `tag2` leads.
    ///
    /// # Errors
    ///
    /// [`BerEncodeError::MalformedTag`] when `tag2` is not a well-formed
    /// two-byte tag -- its high octet must be a multi-byte-tag leader and its
    /// low octet a single continuation with the high bit clear -- or
    /// [`BerEncodeError::LengthTooLarge`] when the value exceeds the
    /// four-byte long form.
    pub fn push_tlv_tag2(&mut self, tag2: u16, value: &[u8]) -> Result<(), BerEncodeError> {
        let [tag_hi, tag_lo] = tag2.to_be_bytes();
        // ITU-T X.690 section 8.1.2.4.2 c: bits 7 through 1 of the first
        // subsequent octet shall not all be zero.
        if tag_hi & MULTI_BYTE_TAG_MASK != MULTI_BYTE_TAG_MASK
            || tag_lo & TAG_MORE_OCTETS != 0
            || tag_lo == 0
        {
            return Err(BerEncodeError::MalformedTag { tag: tag2 });
        }
        let start = self.out.len();
        self.out.push(tag_hi);
        self.out.push(tag_lo);
        if let Err(error) = self.push_length(value.len()) {
            self.out.truncate(start);
            return Err(error);
        }
        self.out.extend_from_slice(value);
        Ok(())
    }

    /// Append length octets in the short form or the matching long form.
    fn push_length(&mut self, len: usize) -> Result<(), BerEncodeError> {
        let error = BerEncodeError::LengthTooLarge { got: len };
        if len < SHORT_FORM_CEILING {
            let byte = u8::try_from(len).map_err(|_| error)?;
            self.out.push(byte);
        } else if let Ok(byte) = u8::try_from(len) {
            self.out.push(LONG_FORM_1B);
            self.out.push(byte);
        } else if let Ok(short) = u16::try_from(len) {
            self.out.push(LONG_FORM_2B);
            self.out.extend_from_slice(&short.to_be_bytes());
        } else if len <= U24_MAX {
            let wide = u32::try_from(len).map_err(|_| error)?;
            let [_, byte_1, byte_2, byte_3] = wide.to_be_bytes();
            self.out.push(LONG_FORM_3B);
            self.out.extend_from_slice(&[byte_1, byte_2, byte_3]);
        } else if let Ok(wide) = u32::try_from(len) {
            self.out.push(LONG_FORM_4B);
            self.out.extend_from_slice(&wide.to_be_bytes());
        } else {
            return Err(error);
        }
        Ok(())
    }

    /// Finalise and return the assembled bytes.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

/// Wrap `value` in a one-byte-tag TLV and return it as a fresh buffer.
///
/// # Errors
///
/// [`BerEncodeError`] on a malformed tag or a value beyond the four-byte
/// long form.
pub fn tlv(tag: u8, value: &[u8]) -> Result<Vec<u8>, BerEncodeError> {
    let mut enc = BerEncoder::with_capacity(value.len().saturating_add(TLV_OVERHEAD_HINT));
    enc.push_tlv(tag, value)?;
    Ok(enc.finish())
}

/// Wrap `value` in a two-byte-tag TLV and return it as a fresh buffer.
///
/// # Errors
///
/// [`BerEncodeError`] on a malformed tag or a value beyond the four-byte
/// long form.
pub fn tlv2(tag2: u16, value: &[u8]) -> Result<Vec<u8>, BerEncodeError> {
    let mut enc = BerEncoder::with_capacity(value.len().saturating_add(TLV_OVERHEAD_HINT));
    enc.push_tlv_tag2(tag2, value)?;
    Ok(enc.finish())
}
