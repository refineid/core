// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! BER-TLV decoder: zero-copy typed and untyped views, iterator, and
//! universal ASN.1 tag markers.

use core::fmt;
use core::marker::PhantomData;

use crate::{
    LENGTH_OCTET_COUNT_MASK, LONG_FORM_1B, LONG_FORM_2B, LONG_FORM_3B, LONG_FORM_4B,
    MULTI_BYTE_TAG_MASK, SHORT_FORM_CEILING, TAG_MORE_OCTETS,
};

/// Decoder-side errors for parsing a BER-TLV byte stream.
///
/// The variants cover only the structural failures the decoder detects
/// locally; semantic mismatches are surfaced by the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BerError {
    /// Input slice was empty; not even a tag byte present.
    Empty,
    /// Input ended before the declared length or value bytes were
    /// available.
    Truncated,
    /// The length octet demanded a form above the four-byte long form,
    /// or the indefinite-length marker.
    UnsupportedLengthForm,
    /// The tag ran to three or more octets; this crate frames only one-
    /// and two-octet tags.
    UnsupportedTagForm,
    /// An INTEGER whose content does not fit the unsigned field it
    /// decodes into: no content octets at all, more octets than the
    /// field holds, or the sign bit set (ITU-T X.690 section 8.3), as
    /// for the PKCS#15 `TokenInfo` version INTEGER (ISO/IEC 7816-15
    /// section 8.2) read into a `u32`.
    IntegerOutOfRange,
    /// Tag mismatch when promoting an untyped TLV to a typed one.
    UnexpectedTag {
        /// The tag the typed marker requires.
        expected: u16,
        /// The tag actually parsed.
        got: u16,
    },
    /// Extra bytes remained after the parsed TLV when an exact single
    /// object was required.
    TrailingBytes,
    /// A BER string TLV whose value bytes are not valid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for BerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("BER: empty input"),
            Self::Truncated => f.write_str("BER: truncated input"),
            Self::UnsupportedLengthForm => f.write_str("BER: length form not supported"),
            Self::UnsupportedTagForm => f.write_str("BER: tag form not supported"),
            Self::IntegerOutOfRange => f.write_str("BER: INTEGER does not fit its field"),
            Self::UnexpectedTag { expected, got } => {
                write!(f, "BER: expected tag {expected:#X}, got {got:#X}")
            }
            Self::TrailingBytes => f.write_str("BER: trailing bytes after TLV"),
            Self::InvalidUtf8 => f.write_str("BER: invalid UTF-8 string"),
        }
    }
}

impl core::error::Error for BerError {}

/// Marker for a BER tag value.
///
/// Single-byte tags occupy the low eight bits; two-byte tags use both
/// bytes. Implementors are zero-sized marker types whose only contract
/// is the `TAG` constant.
pub trait BerTag {
    /// Encoded tag value.
    const TAG: u16;
}

/// Typed BER-TLV slice.
///
/// Constructed at a trust boundary via [`BerTlv::parse`], which rejects
/// mismatched tags; downstream code consumes [`BerTlv::value`] knowing
/// the tag is `T::TAG`.
pub struct BerTlv<'a, T: BerTag> {
    value: &'a [u8],
    size: usize,
    _phantom: PhantomData<fn() -> T>,
}

impl<T: BerTag> fmt::Debug for BerTlv<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BerTlv {{ tag: {:#X}, value_len: {}, size: {} }}",
            T::TAG,
            self.value.len(),
            self.size,
        )
    }
}

impl<T: BerTag> Clone for BerTlv<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: BerTag> Copy for BerTlv<'_, T> {}

impl<T: BerTag> PartialEq for BerTlv<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value && self.size == other.size
    }
}
impl<T: BerTag> Eq for BerTlv<'_, T> {}

impl<'a, T: BerTag> BerTlv<'a, T> {
    /// Parse `bytes` as a TLV whose tag must equal `T::TAG`.
    ///
    /// # Errors
    ///
    /// Structural [`BerError`] values from the underlying parse, or
    /// [`BerError::UnexpectedTag`] when the tag does not match.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, BerError> {
        BerTlvAny::parse(bytes)?.expect::<T>()
    }

    /// Parse `bytes` as a single TLV whose tag must equal `T::TAG`,
    /// rejecting any trailing bytes after the object.
    ///
    /// # Errors
    ///
    /// Structural [`BerError`] values from the underlying parse,
    /// [`BerError::TrailingBytes`] when bytes remain after the TLV, or
    /// [`BerError::UnexpectedTag`] when the tag does not match.
    pub fn parse_exact(bytes: &'a [u8]) -> Result<Self, BerError> {
        BerTlvAny::parse_exact(bytes)?.expect::<T>()
    }

    /// Value bytes, without the tag and length octets.
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    /// Total bytes consumed: tag, length octets, and value. Useful for
    /// advancing a parser cursor.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Iterate the children of this TLV's value.
    ///
    /// Children may carry heterogeneous tags, so the iterator yields
    /// [`BerTlvAny`]; consumers promote each child via
    /// [`BerTlvAny::expect`] once they know what to expect.
    #[must_use]
    pub const fn iter_children(self) -> BerTlvIter<'a> {
        BerTlvIter::new(self.value)
    }
}

/// Untyped TLV: the peek form.
///
/// Use when the protocol can produce children with several tag classes
/// that the parser branches on; promote with [`BerTlvAny::expect`] once
/// the expected tag is known.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BerTlvAny<'a> {
    tag: u16,
    value: &'a [u8],
    size: usize,
}

impl fmt::Debug for BerTlvAny<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BerTlvAny {{ tag: {:#X}, value_len: {}, size: {} }}",
            self.tag,
            self.value.len(),
            self.size,
        )
    }
}

impl<'a> BerTlvAny<'a> {
    /// Parse `bytes` as a TLV without enforcing a particular tag.
    ///
    /// Supports single-byte tags and two-byte tags whose first byte
    /// declares a continuation per ISO 7816-4 section 5.2.2.1.
    ///
    /// # Errors
    ///
    /// [`BerError::Empty`] for empty input, [`BerError::Truncated`] when
    /// the tag, length, or value is shorter than declared, and
    /// [`BerError::UnsupportedLengthForm`] for length forms above the
    /// four-byte long form.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, BerError> {
        let Header { tag, content } = BerTlvIter::new(bytes).header()?;
        let size = content.end;
        let value = bytes.get(content).ok_or(BerError::Truncated)?;
        Ok(Self { tag, value, size })
    }

    /// Parse `bytes` as a single TLV and reject any trailing bytes.
    ///
    /// # Errors
    ///
    /// All errors from [`Self::parse`], plus [`BerError::TrailingBytes`]
    /// when `bytes` contains extra data after the parsed TLV.
    pub fn parse_exact(bytes: &'a [u8]) -> Result<Self, BerError> {
        let parsed = Self::parse(bytes)?;
        if parsed.size != bytes.len() {
            return Err(BerError::TrailingBytes);
        }
        Ok(parsed)
    }

    /// The parsed tag value.
    #[must_use]
    pub const fn tag(&self) -> u16 {
        self.tag
    }

    /// Value bytes, without the tag and length octets.
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    /// Total bytes consumed: tag, length octets, and value.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Promote to a typed [`BerTlv`].
    ///
    /// # Errors
    ///
    /// [`BerError::UnexpectedTag`] when the parsed tag does not match
    /// `T::TAG`.
    pub fn expect<T: BerTag>(self) -> Result<BerTlv<'a, T>, BerError> {
        if self.tag != T::TAG {
            return Err(BerError::UnexpectedTag {
                expected: T::TAG,
                got: self.tag,
            });
        }
        Ok(BerTlv {
            value: self.value,
            size: self.size,
            _phantom: PhantomData,
        })
    }
}

/// A complete tag and canonical length. The declared value can extend
/// beyond a prefix. A full parse must also check that the value is present.
struct Header {
    tag: u16,
    content: core::ops::Range<usize>,
}

/// Iterator over heterogeneous TLV children; yielded values are
/// [`BerTlvAny`].
#[derive(Debug)]
pub struct BerTlvIter<'a> {
    remaining: &'a [u8],
}

impl<'a> BerTlvIter<'a> {
    fn header(&self) -> Result<Header, BerError> {
        let bytes = self.remaining;
        let mut idx: usize = 0;
        let mut next = |label_first_byte: bool| -> Result<u8, BerError> {
            let byte = bytes
                .get(idx)
                .copied()
                .ok_or(if label_first_byte && idx == 0 {
                    BerError::Empty
                } else {
                    BerError::Truncated
                })?;
            idx = idx.saturating_add(1);
            Ok(byte)
        };

        let first = next(true)?;
        let tag: u16 = if first & MULTI_BYTE_TAG_MASK == MULTI_BYTE_TAG_MASK {
            let second = next(false)?;
            // ITU-T X.690 section 8.1.2.4.2 c: bits 7 through 1 of the first
            // subsequent octet shall not all be zero.
            if second & TAG_MORE_OCTETS != 0 || second == 0 {
                return Err(BerError::UnsupportedTagForm);
            }
            (u16::from(first) << u8::BITS) | u16::from(second)
        } else {
            u16::from(first)
        };

        let len_first = next(false)?;
        let length: usize = if usize::from(len_first) < SHORT_FORM_CEILING {
            usize::from(len_first)
        } else {
            let nbytes: usize = match len_first {
                LONG_FORM_1B | LONG_FORM_2B | LONG_FORM_3B | LONG_FORM_4B => {
                    usize::from(len_first & LENGTH_OCTET_COUNT_MASK)
                }
                _ => return Err(BerError::UnsupportedLengthForm),
            };
            let len_bytes = bytes
                .get(idx..idx.saturating_add(nbytes))
                .ok_or(BerError::Truncated)?;
            if len_bytes.first() == Some(&0) {
                return Err(BerError::UnsupportedLengthForm);
            }
            idx = idx.saturating_add(nbytes);
            let decoded = len_bytes
                .iter()
                .fold(0_usize, |acc, &byte| (acc << u8::BITS) | usize::from(byte));
            if decoded < SHORT_FORM_CEILING {
                return Err(BerError::UnsupportedLengthForm);
            }
            decoded
        };

        let value_end = idx.checked_add(length).ok_or(BerError::Truncated)?;
        Ok(Header {
            tag,
            content: idx..value_end,
        })
    }

    /// Enter the available prefix of a length-bounded parent. Each
    /// child returned by this iterator must still be a complete TLV.
    ///
    /// # Errors
    ///
    /// Refuses a truncated or malformed header, a different tag or a
    /// declared total beyond the enclosing file's size limit.
    pub fn prefix_children<T: BerTag>(self, limit: usize) -> Result<Self, BerError> {
        let bytes = self.remaining;
        let Header { tag, content } = self.header()?;
        if tag != T::TAG {
            return Err(BerError::UnexpectedTag {
                expected: T::TAG,
                got: tag,
            });
        }
        if content.end > limit {
            return Err(BerError::UnsupportedLengthForm);
        }
        let fields = bytes
            .get(content.start..content.end.min(bytes.len()))
            .ok_or(BerError::Truncated)?;
        Ok(Self::new(fields))
    }

    /// Wrap a value slice: the inside of a constructed TLV.
    #[must_use]
    pub const fn new(value: &'a [u8]) -> Self {
        Self { remaining: value }
    }
}

impl<'a> Iterator for BerTlvIter<'a> {
    type Item = Result<BerTlvAny<'a>, BerError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        match BerTlvAny::parse(self.remaining) {
            Ok(parsed) => {
                self.remaining = self.remaining.get(parsed.size..).unwrap_or(&[]);
                Some(Ok(parsed))
            }
            Err(error) => {
                self.remaining = &[];
                Some(Err(error))
            }
        }
    }
}

/// ASN.1 universal `BOOLEAN` (ITU-T X.680 table 1, X.690 section 8.2).
pub struct Boolean;
impl BerTag for Boolean {
    const TAG: u16 = 0x01;
}

/// ASN.1 universal `INTEGER` (ITU-T X.680 table 1, X.690 section 8.3).
pub struct Integer;
impl BerTag for Integer {
    const TAG: u16 = 0x02;
}

/// ASN.1 universal `BIT STRING` (ITU-T X.680 table 1, X.690 section 8.6).
pub struct BitString;
impl BerTag for BitString {
    const TAG: u16 = 0x03;
}

/// ASN.1 universal `OCTET STRING` (ITU-T X.680 table 1, X.690 section 8.7).
pub struct OctetString;
impl BerTag for OctetString {
    const TAG: u16 = 0x04;
}

/// ASN.1 universal `OBJECT IDENTIFIER` (ITU-T X.680 table 1, X.690 section 8.19).
pub struct Oid;
impl BerTag for Oid {
    const TAG: u16 = 0x06;
}

/// ASN.1 universal `UTF8String` (ITU-T X.680 table 1, X.690 section 8.23).
pub struct Utf8String;
impl BerTag for Utf8String {
    const TAG: u16 = 0x0C;
}

/// ASN.1 universal `PrintableString` (ITU-T X.680 table 1, X.690 section 8.23).
pub struct PrintableString;
impl BerTag for PrintableString {
    const TAG: u16 = 0x13;
}

/// ASN.1 universal `SEQUENCE` and `SEQUENCE OF`, constructed
/// (ITU-T X.680 table 1, X.690 sections 8.9 and 8.10).
pub struct Sequence;
impl BerTag for Sequence {
    const TAG: u16 = 0x30;
}

/// ASN.1 universal `SET` and `SET OF`, constructed
/// (ITU-T X.680 table 1, X.690 sections 8.11 and 8.12).
pub struct Set;
impl BerTag for Set {
    const TAG: u16 = 0x31;
}
