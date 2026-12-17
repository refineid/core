// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Cross-reference streams and the object streams they index.
//!
//! A PDF 1.5 writer closes a revision with a *cross-reference stream*
//! (ISO 32000-1 sec.7.5.8): the section's entries are binary rows in a
//! stream object whose dictionary doubles as the trailer. The same
//! writers move small objects -- typically the catalog and the page
//! tree -- into *object streams* (sec.7.5.7), so reading such a file
//! means decoding both. Rows and object streams are `FlateDecode`
//! compressed, often behind a PNG row predictor (sec.7.4.4.4).
//!
//! Writing follows reading: a document whose newest section is a
//! stream is extended with a stream, because its readers have already
//! committed to following them. The rows this writer emits are left
//! unfiltered -- a handful of entries buys nothing from compression,
//! and unfiltered rows keep the update inspectable.

mod decode;
mod section;

pub(crate) use decode::FILTER_FLATE;
pub(super) use decode::stream_payload;
pub(super) use section::{ObjectStream, parse_stream_section, push_stream_close};

#[cfg(test)]
use super::PdfError;
#[cfg(test)]
use super::index::{MAX_XREF_ENTRIES, XrefLocation};
#[cfg(test)]
use decode::{MAX_PREDICTOR_COLUMNS, PNG_NONE, png_unfiltered};
#[cfg(test)]
use section::{
    ENTRY_FIELDS, INDEX_PAIR, MAX_FIELD_WIDTH, MAX_INDEX_PAIRS, TYPE_DIRECT, entry_from_row,
};

#[cfg(test)]
mod tests;
