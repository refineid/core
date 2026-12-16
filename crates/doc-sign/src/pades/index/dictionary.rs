// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! PDF object references, dictionaries and typed value lookups.

use super::super::PdfError;
use super::parser::{
    ARRAY_CLOSE, ARRAY_OPEN, DICTIONARY_CLOSE, DICTIONARY_OPEN, NAME_OPEN, PdfValueParser,
    parse_usize, skip_pdf_trivia,
};

/// One indirect PDF object reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PdfObjectReference {
    /// The object number.
    pub(crate) number: u32,
    /// The generation number.
    pub(crate) generation: u16,
}

impl PdfObjectReference {
    /// A new object of an update: generation zero (ISO 32000-1
    /// sec.7.5.6; an updated object keeps the generation it had).
    pub(crate) const fn fresh(number: u32) -> Self {
        Self {
            number,
            generation: 0,
        }
    }

    /// `N G`, as an object header writes it before `obj`.
    pub(crate) fn header(self) -> String {
        format!("{} {}", self.number, self.generation)
    }

    /// The reference as written: `N G R`.
    pub(crate) fn rendered(self) -> String {
        format!("{} {} R", self.number, self.generation)
    }
}

/// One top-level dictionary entry, retaining the exact value byte span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PdfDictionaryEntry {
    /// Decoded name bytes, without the leading slash.
    pub(crate) name: Vec<u8>,
    /// Exact value bytes in the dictionary source.
    pub(crate) value: core::ops::Range<usize>,
}

/// A parsed top-level dictionary.
pub(crate) struct PdfDictionary {
    /// The entries, in source order.
    pub(crate) entries: Vec<PdfDictionaryEntry>,
    /// Offset of the outer dictionary's closing `>>`.
    pub(crate) closing: usize,
}

impl PdfDictionary {
    /// Parse one complete dictionary, with only trivia around it.
    ///
    /// # Errors
    /// [`PdfError::MalformedValue`] when the bytes are not one
    /// dictionary, [`PdfError::NestingTooDeep`] past
    /// [`MAX_PDF_VALUE_DEPTH`](super::parser::MAX_PDF_VALUE_DEPTH).
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, PdfError> {
        let mut parser = PdfValueParser::new(bytes);
        parser.skip_trivia();
        let dictionary = parser.dictionary(1)?;
        parser.require_end()?;
        Ok(dictionary)
    }

    /// Parse the dictionary that opens `bytes`, ignoring what follows
    /// it, such as the `stream` keyword and payload of a stream object.
    ///
    /// # Errors
    /// As [`Self::parse`].
    pub(crate) fn parse_leading(bytes: &[u8]) -> Result<Self, PdfError> {
        let mut parser = PdfValueParser::new(bytes);
        parser.skip_trivia();
        parser.dictionary(1)
    }

    /// The sole entry whose decoded name equals `name`.
    ///
    /// Duplicate spellings such as `/DSS` and `/D#53S` are ambiguous and
    /// refused instead of silently choosing one.
    ///
    /// # Errors
    /// [`PdfError::MalformedValue`] when the name occurs more than once.
    pub(crate) fn entry(&self, name: &[u8]) -> Result<Option<&PdfDictionaryEntry>, PdfError> {
        let mut matching = self.entries.iter().filter(|entry| entry.name == name);
        let found = matching.next();
        if matching.next().is_some() {
            return Err(PdfError::MalformedValue);
        }
        Ok(found)
    }
}

/// Parse a value as exactly one indirect reference.
///
/// `Ok(None)` when the value is not a reference.
///
/// # Errors
/// [`PdfError::MalformedValue`] when a reference is followed by more.
pub(crate) fn complete_object_reference(
    value: &[u8],
) -> Result<Option<PdfObjectReference>, PdfError> {
    let mut parser = PdfValueParser::new(value);
    parser.skip_trivia();
    let reference = parser.reference();
    if reference.is_some() {
        parser.require_end()?;
    }
    Ok(reference)
}

/// Parse an array containing only indirect references.
///
/// # Errors
/// [`PdfError::MalformedValue`] for any other shape.
pub(crate) fn complete_reference_array(value: &[u8]) -> Result<Vec<PdfObjectReference>, PdfError> {
    let mut parser = PdfValueParser::new(value);
    parser.skip_trivia();
    if !parser.consume(ARRAY_OPEN) {
        return Err(PdfError::MalformedValue);
    }
    let mut references = Vec::new();
    loop {
        parser.skip_trivia();
        if parser.consume(ARRAY_CLOSE) {
            parser.require_end()?;
            return Ok(references);
        }
        let Some(reference) = parser.reference() else {
            return Err(PdfError::MalformedValue);
        };
        references.push(reference);
    }
}

/// Where the tokenizer is while walking an object body.
enum Scan {
    /// Between tokens.
    Regular,
    /// Inside a comment.
    Comment,
    /// Inside a hexadecimal string.
    HexString,
    /// Inside a literal string, `depth` parentheses deep.
    LiteralString {
        /// Open parentheses.
        depth: u32,
        /// Whether the previous byte was a backslash.
        escaped: bool,
    },
}

/// The dictionary opening at `cursor`, and the offset just past it.
///
/// Strings and comments are skipped so a `>>` inside them does not
/// close the dictionary.
pub(crate) fn dictionary_at(pdf: &[u8], cursor: usize) -> Option<(Vec<u8>, usize)> {
    let start = skip_pdf_trivia(pdf, cursor);
    if !pdf.get(start..)?.starts_with(DICTIONARY_OPEN) {
        return None;
    }

    let mut cursor = start;
    let mut depth = 0_u32;
    let mut state = Scan::Regular;
    while let Some(&byte) = pdf.get(cursor) {
        match state {
            Scan::Regular => match byte {
                b'%' => {
                    state = Scan::Comment;
                    cursor = cursor.saturating_add(1);
                }
                b'(' => {
                    state = Scan::LiteralString {
                        depth: 1,
                        escaped: false,
                    };
                    cursor = cursor.saturating_add(1);
                }
                b'<' if pdf.get(cursor.saturating_add(1)) == Some(&b'<') => {
                    depth = depth.saturating_add(1);
                    cursor = cursor.saturating_add(DICTIONARY_OPEN.len());
                }
                b'<' => {
                    state = Scan::HexString;
                    cursor = cursor.saturating_add(1);
                }
                b'>' if pdf.get(cursor.saturating_add(1)) == Some(&b'>') => {
                    depth = depth.checked_sub(1)?;
                    cursor = cursor.saturating_add(DICTIONARY_CLOSE.len());
                    if depth == 0 {
                        return Some((pdf[start..cursor].to_vec(), cursor));
                    }
                }
                _ => cursor = cursor.saturating_add(1),
            },
            Scan::Comment => {
                cursor = cursor.saturating_add(1);
                if byte == b'\r' || byte == b'\n' {
                    state = Scan::Regular;
                }
            }
            Scan::HexString => {
                cursor = cursor.saturating_add(1);
                if byte == b'>' {
                    state = Scan::Regular;
                }
            }
            Scan::LiteralString {
                mut depth,
                mut escaped,
            } => {
                cursor = cursor.saturating_add(1);
                if escaped {
                    escaped = false;
                    state = Scan::LiteralString { depth, escaped };
                    continue;
                }
                match byte {
                    b'\\' => {
                        escaped = true;
                        state = Scan::LiteralString { depth, escaped };
                    }
                    b'(' => {
                        depth = depth.saturating_add(1);
                        state = Scan::LiteralString { depth, escaped };
                    }
                    b')' => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            state = Scan::Regular;
                        } else {
                            state = Scan::LiteralString { depth, escaped };
                        }
                    }
                    _ => state = Scan::LiteralString { depth, escaped },
                }
            }
        }
    }
    None
}

/// The value bytes stored under `key` (written with or without its
/// slash) in the dictionary opening `dictionary`, found through the
/// value grammar so a longer name or a string never matches.
pub(crate) fn dictionary_value<'d>(dictionary: &'d [u8], key: &[u8]) -> Option<&'d [u8]> {
    let name = key.strip_prefix(NAME_OPEN).unwrap_or(key);
    let parsed = PdfDictionary::parse_leading(dictionary).ok()?;
    let entry = parsed.entry(name).ok()??;
    dictionary.get(entry.value.clone())
}

/// The name `value` holds, decoded through the grammar (ISO 32000-1
/// sec.7.3.5: `#xx` escapes), without its slash, or the one name of a
/// one-element array; `None` for any other value.
pub(crate) fn sole_name(value: &[u8]) -> Option<Vec<u8>> {
    let mut parser = PdfValueParser::new(value);
    parser.skip_trivia();
    let in_array = parser.consume(ARRAY_OPEN);
    parser.skip_trivia();
    let name = parser.name().ok()?;
    if in_array {
        parser.skip_trivia();
        if !parser.consume(ARRAY_CLOSE) {
            return None;
        }
    }
    parser.require_end().ok()?;
    Some(name)
}

/// The indirect reference stored under `key`, generation included.
pub(crate) fn dictionary_reference(dictionary: &[u8], key: &[u8]) -> Option<PdfObjectReference> {
    complete_object_reference(dictionary_value(dictionary, key)?)
        .ok()
        .flatten()
}

/// The integer stored directly under `key`, when it fits `u32`.
pub(crate) fn dictionary_integer(dictionary: &[u8], key: &[u8]) -> Option<u32> {
    dictionary_usize(dictionary, key).and_then(|value| u32::try_from(value).ok())
}

/// The non-negative integer stored directly under `key`; `None` when
/// absent, indirect or not an integer.
pub(crate) fn dictionary_usize(dictionary: &[u8], key: &[u8]) -> Option<usize> {
    let value = dictionary_value(dictionary, key)?;
    let mut parser = PdfValueParser::new(value);
    let digits = parser.unsigned_digits()?;
    parser.require_end().ok()?;
    parse_usize(digits)
}
