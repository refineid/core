// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Byte-oriented parser for the PDF value grammar and basic tokens.

use super::super::PdfError;
use super::dictionary::{PdfDictionary, PdfDictionaryEntry, PdfObjectReference};

/// Maximum nesting accepted while reading PDF values.
///
/// The document security store can carry extension dictionaries and a
/// `/VRI` tree that the writer must preserve without interpreting, and
/// the reader parses every live dictionary. A fixed bound keeps both
/// from becoming an unbounded parser recursion on an attacker-supplied
/// PDF.
pub(crate) const MAX_PDF_VALUE_DEPTH: usize = 64;

/// The NUL white-space character (ISO 32000-1 sec.7.2.2, Table 1).
const NUL: u8 = 0x00;

/// Opens a comment, which runs to the end of the line (ISO 32000-1
/// sec.7.2.3).
pub(crate) const COMMENT_MARK: u8 = b'%';

/// The FORM FEED white-space character (ISO 32000-1 sec.7.2.2, Table 1).
pub(crate) const FORM_FEED: u8 = 0x0C;

/// Bits carried by one hexadecimal digit (ISO 32000-1 sec.7.3.4.3).
pub(crate) const HEX_DIGIT_BITS: u32 = 4;
/// Hex digits per decoded byte.
pub(crate) const HEX_DIGITS_PER_BYTE: usize = (u8::BITS / HEX_DIGIT_BITS) as usize;

/// Value of the first hexadecimal letter digit, `A`.
const HEX_LETTER_VALUE: u8 = 10;

/// Radix of a decimal integer.
const DECIMAL_RADIX: usize = 10;

/// Bytes of a `#xx` name escape (ISO 32000-1 sec.7.3.5).
pub(crate) const NAME_ESCAPE_LEN: usize = 1 + HEX_DIGITS_PER_BYTE;

/// Introduces a `#xx` escape inside a name.
pub(crate) const NAME_ESCAPE: u8 = b'#';

/// Introduces a name (ISO 32000-1 sec.7.3.5).
pub(super) const NAME_OPEN: &[u8] = b"/";

/// Opens a dictionary (ISO 32000-1 sec.7.3.7).
pub(crate) const DICTIONARY_OPEN: &[u8] = b"<<";

/// Closes a dictionary.
pub(super) const DICTIONARY_CLOSE: &[u8] = b">>";

/// Opens an array (ISO 32000-1 sec.7.3.6).
pub(crate) const ARRAY_OPEN: &[u8] = b"[";

/// Closes an array.
pub(crate) const ARRAY_CLOSE: &[u8] = b"]";

/// Opens a literal string (ISO 32000-1 sec.7.3.4.2).
const LITERAL_OPEN: &[u8] = b"(";

/// Opens a hexadecimal string (ISO 32000-1 sec.7.3.4.3).
const HEX_OPEN: &[u8] = b"<";

/// The keyword closing an indirect reference (ISO 32000-1 sec.7.3.10).
const REFERENCE_KEYWORD: &[u8] = b"R";

/// Byte-oriented parser for the PDF value grammar.
pub(crate) struct PdfValueParser<'a> {
    /// The bytes being read.
    pub(crate) bytes: &'a [u8],
    /// The next unread offset.
    pub(crate) offset: usize,
}

impl<'a> PdfValueParser<'a> {
    /// A parser at the start of `bytes`.
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    /// A dictionary at the current position, `depth` levels deep.
    pub(crate) fn dictionary(&mut self, depth: usize) -> Result<PdfDictionary, PdfError> {
        Self::check_depth(depth)?;
        if !self.consume(DICTIONARY_OPEN) {
            return Err(PdfError::MalformedValue);
        }
        let mut entries = Vec::new();
        loop {
            self.skip_trivia();
            let closing = self.offset;
            if self.consume(DICTIONARY_CLOSE) {
                return Ok(PdfDictionary { entries, closing });
            }
            let name = self.name()?;
            self.skip_trivia();
            let value = self.value(depth)?;
            entries.push(PdfDictionaryEntry { name, value });
        }
    }

    /// The byte span of one value at the current position.
    pub(crate) fn value(&mut self, depth: usize) -> Result<core::ops::Range<usize>, PdfError> {
        self.skip_trivia();
        let start = self.offset;
        if self.starts_with(DICTIONARY_OPEN) {
            let _dictionary = self.dictionary(depth.saturating_add(1))?;
        } else if self.consume(ARRAY_OPEN) {
            self.array_remainder(depth.saturating_add(1))?;
        } else if self.consume(LITERAL_OPEN) {
            self.literal_string_remainder()?;
        } else if self.consume(HEX_OPEN) {
            self.hex_string_remainder()?;
        } else if self.starts_with(NAME_OPEN) {
            let _name = self.name()?;
        } else {
            let first = self.atom()?;
            self.consume_reference_tail(first);
        }
        Ok(start..self.offset)
    }

    /// The rest of an array after its `[`.
    pub(crate) fn array_remainder(&mut self, depth: usize) -> Result<(), PdfError> {
        Self::check_depth(depth)?;
        loop {
            self.skip_trivia();
            if self.consume(ARRAY_CLOSE) {
                return Ok(());
            }
            let _value = self.value(depth)?;
        }
    }

    /// The rest of a literal string after its `(`, balanced parentheses
    /// and escapes honoured (ISO 32000-1 sec.7.3.4.2).
    pub(crate) fn literal_string_remainder(&mut self) -> Result<(), PdfError> {
        let mut depth = 1_usize;
        while let Some(byte) = self.bytes.get(self.offset).copied() {
            self.offset = self.offset.saturating_add(1);
            match byte {
                b'\\' => {
                    let Some(escaped) = self.bytes.get(self.offset).copied() else {
                        return Err(PdfError::MalformedValue);
                    };
                    self.offset = self.offset.saturating_add(1);
                    if escaped == b'\r' && self.bytes.get(self.offset) == Some(&b'\n') {
                        self.offset = self.offset.saturating_add(1);
                    }
                }
                b'(' => {
                    depth = depth.saturating_add(1);
                    Self::check_depth(depth)?;
                }
                b')' => {
                    depth = depth.checked_sub(1).ok_or(PdfError::MalformedValue)?;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Err(PdfError::MalformedValue)
    }

    /// The rest of a hexadecimal string after its `<` (ISO 32000-1 sec.7.3.4.3).
    pub(crate) fn hex_string_remainder(&mut self) -> Result<(), PdfError> {
        while let Some(byte) = self.bytes.get(self.offset).copied() {
            self.offset = self.offset.saturating_add(1);
            if byte == b'>' {
                return Ok(());
            }
            if !byte.is_ascii_hexdigit() && !Self::is_whitespace(byte) {
                return Err(PdfError::MalformedValue);
            }
        }
        Err(PdfError::MalformedValue)
    }

    /// A name decoded according to PDF's `#xx` byte escapes.
    pub(crate) fn name(&mut self) -> Result<Vec<u8>, PdfError> {
        if !self.consume(NAME_OPEN) {
            return Err(PdfError::MalformedValue);
        }
        let mut decoded = Vec::new();
        while let Some(byte) = self.bytes.get(self.offset).copied() {
            if Self::is_whitespace(byte) || Self::is_delimiter(byte) {
                break;
            }
            if byte == NAME_ESCAPE {
                let escaped = self
                    .bytes
                    .get(self.offset..)
                    .and_then(Self::name_escape)
                    .ok_or(PdfError::MalformedValue)?;
                decoded.push(escaped);
                self.offset = self.offset.saturating_add(NAME_ESCAPE_LEN);
            } else {
                decoded.push(byte);
                self.offset = self.offset.saturating_add(1);
            }
        }
        Ok(decoded)
    }

    /// One non-delimiter token.
    pub(crate) fn atom(&mut self) -> Result<core::ops::Range<usize>, PdfError> {
        let start = self.offset;
        while self
            .bytes
            .get(self.offset)
            .is_some_and(|byte| !Self::is_whitespace(*byte) && !Self::is_delimiter(*byte))
        {
            self.offset = self.offset.saturating_add(1);
        }
        if start == self.offset {
            return Err(PdfError::MalformedValue);
        }
        Ok(start..self.offset)
    }

    /// Extend an atom value across `N G R` when that complete shape follows.
    pub(crate) fn consume_reference_tail(&mut self, first: core::ops::Range<usize>) {
        if self.bytes.get(first).and_then(parse_u32).is_none() {
            return;
        }
        let after_first = self.offset;
        let Some(_generation) = self.unsigned_u16() else {
            self.offset = after_first;
            return;
        };
        self.skip_trivia();
        if !self.consume_keyword(REFERENCE_KEYWORD) {
            self.offset = after_first;
        }
    }

    /// A complete indirect reference at the current position.
    pub(crate) fn reference(&mut self) -> Option<PdfObjectReference> {
        let start = self.offset;
        let number = self.unsigned_u32()?;
        let Some(generation) = self.unsigned_u16() else {
            self.offset = start;
            return None;
        };
        self.skip_trivia();
        if !self.consume_keyword(REFERENCE_KEYWORD) {
            self.offset = start;
            return None;
        }
        Some(PdfObjectReference { number, generation })
    }

    /// A non-negative integer that fits `u32`.
    pub(crate) fn unsigned_u32(&mut self) -> Option<u32> {
        self.unsigned_digits().and_then(parse_u32)
    }

    /// A non-negative integer that fits `u16`.
    pub(crate) fn unsigned_u16(&mut self) -> Option<u16> {
        self.unsigned_digits().and_then(parse_u16)
    }

    /// A run of decimal digits that forms a whole token.
    pub(crate) fn unsigned_digits(&mut self) -> Option<&'a [u8]> {
        self.skip_trivia();
        let start = self.offset;
        while self.bytes.get(self.offset).is_some_and(u8::is_ascii_digit) {
            self.offset = self.offset.saturating_add(1);
        }
        if start == self.offset
            || self
                .bytes
                .get(self.offset)
                .is_some_and(|byte| !Self::is_whitespace(*byte) && !Self::is_delimiter(*byte))
        {
            self.offset = start;
            return None;
        }
        self.bytes.get(start..self.offset)
    }

    /// Consume `keyword` when it stands as a whole token.
    pub(crate) fn consume_keyword(&mut self, keyword: &[u8]) -> bool {
        if !self.starts_with(keyword) {
            return false;
        }
        let after = self.offset.saturating_add(keyword.len());
        if self
            .bytes
            .get(after)
            .is_some_and(|byte| !Self::is_whitespace(*byte) && !Self::is_delimiter(*byte))
        {
            return false;
        }
        self.offset = after;
        true
    }

    /// Require that only trivia remains.
    pub(crate) fn require_end(&mut self) -> Result<(), PdfError> {
        self.skip_trivia();
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(PdfError::MalformedValue)
        }
    }

    /// Skip white space and comments.
    pub(crate) fn skip_trivia(&mut self) {
        loop {
            while self
                .bytes
                .get(self.offset)
                .is_some_and(|byte| Self::is_whitespace(*byte))
            {
                self.offset = self.offset.saturating_add(1);
            }
            if self.bytes.get(self.offset) != Some(&COMMENT_MARK) {
                return;
            }
            while self
                .bytes
                .get(self.offset)
                .is_some_and(|byte| *byte != b'\r' && *byte != b'\n')
            {
                self.offset = self.offset.saturating_add(1);
            }
        }
    }

    /// Consume `token` when the unread bytes start with it.
    pub(crate) fn consume(&mut self, token: &[u8]) -> bool {
        if !self.starts_with(token) {
            return false;
        }
        self.offset = self.offset.saturating_add(token.len());
        true
    }

    /// Whether the unread bytes start with `token`.
    pub(crate) fn starts_with(&self, token: &[u8]) -> bool {
        self.bytes
            .get(self.offset..)
            .is_some_and(|rest| rest.starts_with(token))
    }

    /// The six white-space characters of ISO 32000-1 sec.7.2.2,
    /// Table 1: NUL, HT, LF, FF, CR and SP.
    pub(crate) const fn is_whitespace(byte: u8) -> bool {
        matches!(byte, NUL | b'\t' | b'\n' | FORM_FEED | b'\r' | b' ')
    }

    /// The delimiter characters of ISO 32000-1 sec.7.2.2, Table 2.
    pub(crate) const fn is_delimiter(byte: u8) -> bool {
        matches!(
            byte,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
    }

    /// One complete #xx name escape, including its introducer.
    pub(crate) fn name_escape(bytes: &[u8]) -> Option<u8> {
        let [NAME_ESCAPE, high, low, ..] = bytes else {
            return None;
        };
        Some((Self::hex_digit(*high)? << HEX_DIGIT_BITS) | Self::hex_digit(*low)?)
    }

    /// The value of one hexadecimal digit.
    pub(crate) const fn hex_digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + HEX_LETTER_VALUE),
            b'A'..=b'F' => Some(byte - b'A' + HEX_LETTER_VALUE),
            _ => None,
        }
    }

    /// Refuse nesting past [`MAX_PDF_VALUE_DEPTH`].
    pub(crate) const fn check_depth(depth: usize) -> Result<(), PdfError> {
        if depth <= MAX_PDF_VALUE_DEPTH {
            Ok(())
        } else {
            Err(PdfError::NestingTooDeep)
        }
    }
}

/// The first offset at or after `cursor` that is neither white space
/// nor inside a comment: ISO 32000-1 sec.7.2.3 lets a comment stand
/// wherever white space may, and treats it as one white-space
/// character.
pub(super) fn skip_pdf_trivia(pdf: &[u8], cursor: usize) -> usize {
    let mut parser = PdfValueParser::new(pdf);
    parser.offset = cursor;
    parser.skip_trivia();
    parser.offset
}

/// The next token at `cursor`, delimited by white space or a comment,
/// advancing `cursor` past it.
pub(super) fn read_pdf_token<'a>(pdf: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    *cursor = skip_pdf_trivia(pdf, *cursor);
    let start = *cursor;
    while pdf
        .get(*cursor)
        .is_some_and(|byte| !PdfValueParser::is_whitespace(*byte) && *byte != COMMENT_MARK)
    {
        *cursor = (*cursor).saturating_add(1);
    }
    (start < *cursor).then(|| &pdf[start..*cursor])
}

/// A whole token of decimal digits.
pub(crate) fn parse_usize(digits: &[u8]) -> Option<usize> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut out = 0_usize;
    for digit in digits {
        out = out
            .checked_mul(DECIMAL_RADIX)?
            .checked_add(usize::from(digit.saturating_sub(b'0')))?;
    }
    Some(out)
}

/// A whole token of decimal digits that fits `u32`.
pub(crate) fn parse_u32(digits: &[u8]) -> Option<u32> {
    parse_usize(digits).and_then(|value| u32::try_from(value).ok())
}

/// A whole token of decimal digits that fits `u16`.
pub(super) fn parse_u16(digits: &[u8]) -> Option<u16> {
    parse_usize(digits).and_then(|value| u16::try_from(value).ok())
}
