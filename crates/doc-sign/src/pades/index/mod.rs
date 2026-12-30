// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! The cross-reference index and value grammar shared by the `PAdES`
//! writer and the document reader.
//!
//! [`PdfIndex`] follows `startxref` and the `/Prev` chain through
//! classic tables, cross-reference streams and hybrid files, keeping
//! the newest entry for each object number with its generation.
//! [`PdfValueParser`] and [`PdfDictionary`] read the value grammar with
//! exact byte spans, so a caller can either interpret a value or carry
//! it forward unchanged. Keys are found through the grammar, never by
//! searching bytes: `/Preview` is not `/Prev`, and a key spelled inside
//! a string is not a key.
//!
//! Every count the file declares is bounded before anything is
//! allocated for it: [`MAX_XREF_ENTRIES`] entries per section,
//! [`MAX_XREF_ENTRIES_READ`](xref::MAX_XREF_ENTRIES_READ) entries across the `/Prev` chain,
//! [`PdfIndex::MAX_XREF_SECTIONS`] sections in the `/Prev` chain, and
//! [`MAX_PDF_VALUE_DEPTH`](parser::MAX_PDF_VALUE_DEPTH) levels of value nesting. A file past a bound
//! is refused with an error; nothing is read in part.
//!
//! # Conformance
//!
//! - ISO 32000-1 sec.7.2.2 Table 1: the white-space characters.
//! - ISO 32000-1 sec.7.3: objects, names, strings, dictionaries.
//! - ISO 32000-1 sec.7.5.4, sec.7.5.5, sec.7.5.6: the cross-reference
//!   table, the trailer and incremental updates.
//! - ISO 32000-1 sec.7.5.7, sec.7.5.8: object and cross-reference
//!   streams, read in `xref_stream`.

mod dictionary;
mod document;
mod parser;
mod xref;

#[cfg(test)]
mod tests;

#[cfg(test)]
use super::PdfError;
#[cfg(test)]
use xref::entries_read;

pub(crate) use dictionary::{
    PdfDictionary, PdfObjectReference, complete_object_reference, complete_reference_array,
    dictionary_at, dictionary_integer, dictionary_reference, dictionary_usize, dictionary_value,
    sole_name,
};
pub(crate) use document::{ObjectDictionary, PdfIndex, validation_references};
pub(crate) use parser::{
    ARRAY_CLOSE, ARRAY_OPEN, COMMENT_MARK, DICTIONARY_OPEN, FORM_FEED, HEX_DIGIT_BITS,
    HEX_DIGITS_PER_BYTE, NAME_ESCAPE, NAME_ESCAPE_LEN, PdfValueParser, parse_u32, parse_usize,
};
pub(crate) use xref::{
    MAX_XREF_ENTRIES, XrefEntry, XrefLocation, XrefSection, find_first, object_header_end,
};

#[cfg(test)]
pub(crate) use parser::MAX_PDF_VALUE_DEPTH;
#[cfg(test)]
pub(crate) use xref::{MAX_XREF_ENTRIES_READ, find_last, find_start_xref, parse_xref_section};
