// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Cross-reference section parsing and direct object header lookups.

use super::super::{PdfError, xref_stream};
use super::dictionary::{PdfDictionary, PdfObjectReference, dictionary_at, dictionary_usize};
use super::parser::{
    DICTIONARY_OPEN, PdfValueParser, parse_u16, parse_u32, parse_usize, read_pdf_token,
    skip_pdf_trivia,
};

/// Most cross-reference entries a file may declare, through `/Size`, a
/// classic subsection count or a stream's `/Index` pairs: this
/// implementation's limit, two to the twentieth.
///
/// ISO 32000-1 Annex C, Table C.1, allows up to 8 388 607 indirect
/// objects, but a compressed cross-reference stream can declare that
/// many from a few bytes, and every entry costs memory before any is
/// checked. A signed document holds a few thousand objects; a million
/// leaves room for the largest real files. Every object number this
/// reader admits is below this, so the merged index never holds more
/// objects than this either.
pub(crate) const MAX_XREF_ENTRIES: usize = 1 << 20;

/// Most cross-reference entries read across every section of the
/// `/Prev` chain together: this implementation's limit, two to the
/// twenty-third, the ISO 32000-1 Annex C, Table C.1, object ceiling
/// with entry zero. Eight sections at [`MAX_XREF_ENTRIES`] fit; a chain
/// of sections that each repeat a large table does not.
pub(crate) const MAX_XREF_ENTRIES_READ: usize = 1 << 23;

/// The keyword that starts an indirect object.
const OBJ_KEYWORD: &[u8] = b"obj";

/// The keyword that ends an indirect object.
const ENDOBJ_KEYWORD: &[u8] = b"endobj";

/// The keyword naming the newest cross-reference section
/// (ISO 32000-1 sec.7.5.5).
const STARTXREF_KEYWORD: &[u8] = b"startxref";

/// The keyword opening a classic cross-reference table
/// (ISO 32000-1 sec.7.5.4).
const XREF_KEYWORD: &[u8] = b"xref";

/// The keyword opening the trailer dictionary (ISO 32000-1 sec.7.5.5).
const TRAILER_KEYWORD: &[u8] = b"trailer";

/// Cross-reference table keyword of an object in use
/// (ISO 32000-1 sec.7.5.4).
const XREF_IN_USE: &[u8] = b"n";

/// Cross-reference table keyword of a free entry.
const XREF_FREE: &[u8] = b"f";

/// Trailer key of the previous cross-reference section
/// (ISO 32000-1 sec.7.5.5, Table 15).
pub(super) const KEY_PREV: &[u8] = b"Prev";

/// Trailer key of a hybrid file's cross-reference stream
/// (ISO 32000-1 sec.7.5.8.4, Table 19).
const KEY_XREF_STREAM: &[u8] = b"XRefStm";

/// Trailer key of the number of entries (ISO 32000-1 sec.7.5.5).
const KEY_SIZE: &[u8] = b"Size";

/// Trailer key present on an encrypted revision (ISO 32000-1
/// sec.7.6.1).
pub(super) const KEY_ENCRYPT: &[u8] = b"Encrypt";

/// The offset recorded by the file's last `startxref`.
///
/// # Errors
/// [`PdfError::MissingStartXref`] without a keyword followed by an
/// offset.
pub(crate) fn find_start_xref(pdf: &[u8]) -> Result<usize, PdfError> {
    let at = find_last(pdf, STARTXREF_KEYWORD).ok_or(PdfError::MissingStartXref)?;
    let mut parser = PdfValueParser::new(pdf);
    parser.offset = at.saturating_add(STARTXREF_KEYWORD.len());
    parser
        .unsigned_digits()
        .and_then(parse_usize)
        .ok_or(PdfError::MissingStartXref)
}

/// Where one live object's bytes sit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XrefLocation {
    /// Free, or a stream entry type this reader does not know: the
    /// number is claimed so older sections' copies stay shadowed, and
    /// a reference to it resolves to nothing.
    Free,
    /// At a byte offset in the file, written as `N G obj`.
    Direct {
        /// The offset of the object header.
        offset: usize,
    },
    /// Inside an object stream (ISO 32000-1 sec.7.5.7).
    Compressed {
        /// The object stream's own number.
        container: u32,
        /// The object's position among the stream's contents.
        position: u32,
    },
}

/// One object entry resolved from the xref chain.
#[derive(Debug, Clone, Copy)]
pub(crate) struct XrefEntry {
    /// The object number.
    pub(crate) number: u32,
    /// The generation the entry names.
    pub(crate) generation: u16,
    /// Where the object is.
    pub(crate) location: XrefLocation,
}

/// One cross-reference section and its trailer.
pub(crate) struct XrefSection {
    /// The trailer dictionary, or the stream dictionary that doubles
    /// as one.
    pub(crate) trailer: Vec<u8>,
    /// The section's entries, the authoritative copy first.
    pub(crate) entries: Vec<XrefEntry>,
    /// Whether the section is a cross-reference stream.
    pub(crate) is_stream: bool,
}

/// The byte offset a trailer stores under `name`, `None` when absent.
///
/// The trailer must parse, and a present value must be one
/// non-negative integer: a chain link that cannot be read is an error,
/// never the end of the chain.
pub(super) fn trailer_offset(trailer: &[u8], name: &[u8]) -> Result<Option<usize>, PdfError> {
    let parsed = PdfDictionary::parse(trailer).map_err(|_ignored| PdfError::MissingTrailer)?;
    let Some(entry) = parsed
        .entry(name)
        .map_err(|_ignored| PdfError::MissingTrailer)?
    else {
        return Ok(None);
    };
    let value = trailer
        .get(entry.value.clone())
        .ok_or(PdfError::MissingTrailer)?;
    parse_usize(value).map(Some).ok_or(PdfError::MissingTrailer)
}

/// The entries read across the chain once `more` are added to `read`.
///
/// # Errors
/// [`PdfError::MissingTrailer`] past [`MAX_XREF_ENTRIES_READ`].
pub(super) fn entries_read(read: usize, more: usize) -> Result<usize, PdfError> {
    read.checked_add(more)
        .filter(|total| *total <= MAX_XREF_ENTRIES_READ)
        .ok_or(PdfError::MissingTrailer)
}

/// The cross-reference section at `offset`: a classic table, or a
/// stream when no `xref` keyword is there.
///
/// # Errors
/// [`PdfError::MissingTrailer`] for a section that does not read, a
/// flag other than `n` or `f`, or a declared count past
/// [`MAX_XREF_ENTRIES`].
pub(crate) fn parse_xref_section(pdf: &[u8], offset: usize) -> Result<XrefSection, PdfError> {
    let mut cursor = skip_pdf_trivia(pdf, offset);
    let Some(rest) = pdf.get(cursor..) else {
        return Err(PdfError::MissingStartXref);
    };
    if !rest.starts_with(XREF_KEYWORD) {
        return xref_stream::parse_stream_section(pdf, cursor);
    }
    cursor = cursor.saturating_add(XREF_KEYWORD.len());

    let mut entries = Vec::new();
    loop {
        let token = read_pdf_token(pdf, &mut cursor).ok_or(PdfError::MissingTrailer)?;
        if token == TRAILER_KEYWORD {
            let (trailer, _after) = dictionary_at(pdf, cursor).ok_or(PdfError::MissingTrailer)?;
            if dictionary_usize(&trailer, KEY_SIZE).is_some_and(|size| size > MAX_XREF_ENTRIES) {
                return Err(PdfError::MissingTrailer);
            }
            return hybrid_merged(pdf, trailer, entries);
        }

        let start = parse_u32(token).ok_or(PdfError::MissingTrailer)?;
        let count = read_pdf_token(pdf, &mut cursor)
            .and_then(parse_u32)
            .ok_or(PdfError::MissingTrailer)?;
        let end = usize::try_from(start)
            .ok()
            .zip(usize::try_from(count).ok())
            .and_then(|(start, count)| start.checked_add(count))
            .ok_or(PdfError::MissingTrailer)?;
        // The subsections together declare no more entries than the
        // ceiling either.
        let total = usize::try_from(count)
            .ok()
            .and_then(|count| entries.len().checked_add(count))
            .ok_or(PdfError::MissingTrailer)?;
        if end > MAX_XREF_ENTRIES || total > MAX_XREF_ENTRIES {
            return Err(PdfError::MissingTrailer);
        }

        for index in 0..count {
            let object_offset = read_pdf_token(pdf, &mut cursor)
                .and_then(parse_usize)
                .ok_or(PdfError::MissingTrailer)?;
            let generation = read_pdf_token(pdf, &mut cursor)
                .and_then(parse_u16)
                .ok_or(PdfError::MissingTrailer)?;
            let flag = read_pdf_token(pdf, &mut cursor).ok_or(PdfError::MissingTrailer)?;
            let number = start.checked_add(index).ok_or(PdfError::MissingTrailer)?;
            // An in-use entry at offset 0 points at the file header, where
            // no object can start; writers emit it for an unused number,
            // and a reference to it is the null object (ISO 32000-1
            // sec.7.3.10).
            let location = if flag == XREF_IN_USE && object_offset != 0 {
                XrefLocation::Direct {
                    offset: object_offset,
                }
            } else if flag == XREF_IN_USE || flag == XREF_FREE {
                XrefLocation::Free
            } else {
                return Err(PdfError::MissingTrailer);
            };
            entries.push(XrefEntry {
                number,
                generation,
                location,
            });
        }
    }
}

/// A classic table section, merged with the cross-reference stream a
/// hybrid trailer names.
///
/// A hybrid revision keeps the authoritative copy of its entries in
/// the stream its `/XRefStm` key points at; the table is the fallback
/// for readers that predate streams (ISO 32000-1 sec.7.5.8.4). The
/// stream's entries go first, so they win the newest-copy merge.
fn hybrid_merged(
    pdf: &[u8],
    trailer: Vec<u8>,
    entries: Vec<XrefEntry>,
) -> Result<XrefSection, PdfError> {
    let Some(hybrid) = trailer_offset(&trailer, KEY_XREF_STREAM)? else {
        return Ok(XrefSection {
            trailer,
            entries,
            is_stream: false,
        });
    };
    let stream = xref_stream::parse_stream_section(pdf, skip_pdf_trivia(pdf, hybrid))?;
    let mut combined = stream.entries;
    combined.extend(entries);
    Ok(XrefSection {
        trailer,
        entries: combined,
        is_stream: false,
    })
}

/// The body of object `number` `generation` at `offset`: the bytes
/// between its `obj` and `endobj` keywords.
pub(super) fn object_body_at(
    pdf: &[u8],
    number: u32,
    generation: u16,
    offset: usize,
) -> Option<Vec<u8>> {
    let cursor = object_header_end(pdf, PdfObjectReference { number, generation }, offset)?;
    let end = find_first(pdf.get(cursor..)?, ENDOBJ_KEYWORD)?;
    pdf.get(cursor..cursor.saturating_add(end))
        .map(<[u8]>::to_vec)
}

/// The offset just past `N G obj` at `offset`, when that header names
/// `reference`. The keyword may be followed directly by a delimiter,
/// as in `1 0 obj<<`.
pub(crate) fn object_header_end(
    pdf: &[u8],
    reference: PdfObjectReference,
    offset: usize,
) -> Option<usize> {
    let mut parser = PdfValueParser::new(pdf);
    parser.offset = offset;
    let number = parser.unsigned_u32()?;
    let generation = parser.unsigned_u16()?;
    parser.skip_trivia();
    (number == reference.number
        && generation == reference.generation
        && parser.consume_keyword(OBJ_KEYWORD))
    .then_some(parser.offset)
}

/// The dictionary opening the object `reference` at `offset`, without
/// reading any stream data after it.
///
/// `None` when the header is not `reference`'s or a dictionary there
/// does not close; `Some(None)` when the object is another value.
pub(super) fn object_dictionary_at(
    pdf: &[u8],
    reference: PdfObjectReference,
    offset: usize,
) -> Option<Option<(usize, Vec<u8>)>> {
    let cursor = object_header_end(pdf, reference, offset)?;
    leading_dictionary(pdf, cursor)
}

/// The dictionary at `cursor`, with the offset of its `<<`, when the
/// value there opens with `<<`.
///
/// `None` when it opens one that does not close; `Some(None)` when the
/// value is not a dictionary.
pub(super) fn leading_dictionary(bytes: &[u8], cursor: usize) -> Option<Option<(usize, Vec<u8>)>> {
    let start = skip_pdf_trivia(bytes, cursor);
    if !bytes.get(start..)?.starts_with(DICTIONARY_OPEN) {
        // Another value is no dictionary; a body that is no value at
        // all cannot be classified and is an error.
        let mut parser = PdfValueParser::new(bytes);
        parser.offset = start;
        return parser.value(0).ok().map(|_value| None);
    }
    dictionary_at(bytes, start).map(|(dictionary, _end)| Some((start, dictionary)))
}

/// First occurrence of `needle`.
pub(crate) fn find_first(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Last occurrence of `needle`.
pub(crate) fn find_last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}
