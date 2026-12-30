// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Cross-reference stream sections, object streams, and incremental
//! stream-close emission.

use super::super::PdfError;
use super::super::index::{
    ARRAY_CLOSE, ARRAY_OPEN, MAX_XREF_ENTRIES, PdfObjectReference, PdfValueParser, XrefEntry,
    XrefLocation, XrefSection, dictionary_usize, dictionary_value, parse_u32, parse_usize,
    sole_name,
};
use super::decode::{parse_stream_object, trim};

/// Widest `/W` field this reader accepts, in bytes: a 64-bit offset,
/// on every target. A value wider than the platform's offsets is
/// refused when the field is decoded, not by its declared width.
pub(super) const MAX_FIELD_WIDTH: usize = size_of::<u64>();

/// Most `/Index` pairs this reader accepts, an implementation limit:
/// one subsection per object of a revision that changes 65 536
/// non-adjacent objects.
pub(super) const MAX_INDEX_PAIRS: usize = 1 << 16;

/// Numbers in one `/Index` pair: the first object number and the count.
pub(super) const INDEX_PAIR: usize = 2;

/// Fields in one cross-reference stream entry: `/W` is three wide
/// (ISO 32000-1 sec.7.5.8.2).
pub(super) const ENTRY_FIELDS: usize = 3;

/// Type code of an entry at a byte offset in the file
/// (ISO 32000-1 Table 18; type 0 is free).
pub(super) const TYPE_DIRECT: usize = 1;

/// Type code of an entry inside an object stream.
const TYPE_COMPRESSED: usize = 2;

/// Tokens per pair in an object stream's leading table: an object
/// number and its offset relative to `/First`.
const PAIR_TOKENS: usize = 2;

/// Field widths this writer emits: one type byte, a four-byte offset,
/// a two-byte generation.
const WRITTEN_WIDTHS: [usize; ENTRY_FIELDS] = [1, 4, 2];

/// Position of the type field in an entry row.
const FIELD_TYPE: usize = 0;

/// Position of the second field: the offset of a direct entry, the
/// object stream number of a compressed one.
const FIELD_SECOND: usize = 1;

/// Position of the third field: the generation of a direct entry, the
/// index inside the object stream of a compressed one.
const FIELD_THIRD: usize = 2;

/// Radix of one big-endian field byte.
const BYTE_RADIX: usize = 1 << u8::BITS;

/// `/Type` of a cross-reference stream (ISO 32000-1 sec.7.5.8.2).
const TYPE_XREF: &[u8] = b"XRef";

/// `/Type` key.
const KEY_TYPE: &[u8] = b"Type";

/// Stream dictionary key: the cross-reference entry field widths.
const KEY_WIDTHS: &[u8] = b"W";

/// Stream dictionary key: the subsection pairs.
const KEY_INDEX: &[u8] = b"Index";

/// Stream dictionary key: the number of entries.
const KEY_SIZE: &[u8] = b"Size";

/// Object stream key: the offset of the first object.
const KEY_FIRST: &[u8] = b"First";

/// Object stream key: the number of objects.
const KEY_COUNT: &[u8] = b"N";

/// One cross-reference stream section at `offset`.
pub(in crate::pades) fn parse_stream_section(
    pdf: &[u8],
    offset: usize,
) -> Result<XrefSection, PdfError> {
    let object = parse_stream_object(pdf, offset)?;
    if dictionary_value(&object.dictionary, KEY_TYPE)
        .and_then(sole_name)
        .as_deref()
        != Some(TYPE_XREF)
    {
        return Err(PdfError::MissingTrailer);
    }
    let widths: [usize; ENTRY_FIELDS] =
        integer_array(&object.dictionary, KEY_WIDTHS, ENTRY_FIELDS)?
            .ok_or(PdfError::MissingTrailer)?
            .try_into()
            .map_err(|_ignored| PdfError::MissingTrailer)?;
    let size = dictionary_usize(&object.dictionary, KEY_SIZE).ok_or(PdfError::MissingTrailer)?;
    if size > MAX_XREF_ENTRIES {
        return Err(PdfError::MissingTrailer);
    }
    // `/Index` defaults to one subsection of every object below `/Size`
    // (ISO 32000-1 Table 17).
    let subsections = integer_array(
        &object.dictionary,
        KEY_INDEX,
        MAX_INDEX_PAIRS.saturating_mul(INDEX_PAIR),
    )?
    .unwrap_or_else(|| vec![0, size]);
    let entries = stream_entries(&object.payload, &widths, &subsections, size)?;
    Ok(XrefSection {
        trailer: object.dictionary,
        entries,
        is_stream: true,
    })
}

/// One object stream, decoded once so each object it holds can be
/// sliced out of it (ISO 32000-1 sec.7.5.7).
pub(in crate::pades) struct ObjectStream {
    /// Offset of the first object, past the leading number table.
    first: usize,
    /// How many objects the stream holds.
    count: usize,
    /// The decoded payload.
    payload: Vec<u8>,
}

impl ObjectStream {
    /// The object stream at `container_offset`, `None` when it does
    /// not parse.
    pub(in crate::pades) fn at(pdf: &[u8], container_offset: usize) -> Option<Self> {
        let object = parse_stream_object(pdf, container_offset).ok()?;
        let first = dictionary_usize(&object.dictionary, KEY_FIRST)?;
        let count = dictionary_usize(&object.dictionary, KEY_COUNT)?;
        if first > object.payload.len() {
            return None;
        }
        Some(Self {
            first,
            count,
            payload: object.payload,
        })
    }

    /// The bytes of object `number` at `position` in the stream,
    /// `None` when the table does not name it there.
    pub(in crate::pades) fn body(&self, number: u32, position: u32) -> Option<Vec<u8>> {
        let position = usize::try_from(position).ok()?;
        if position >= self.count {
            return None;
        }
        let header = self.payload.get(..self.first)?;
        let tokens: Vec<&[u8]> = header
            .split(|byte| PdfValueParser::is_whitespace(*byte))
            .filter(|token| !token.is_empty())
            .collect();
        let declared = parse_u32(tokens.get(position.saturating_mul(PAIR_TOKENS)).copied()?)?;
        if declared != number {
            return None;
        }
        let offset_token = tokens
            .get(position.saturating_mul(PAIR_TOKENS).saturating_add(1))
            .copied()?;
        let start = self.first.saturating_add(parse_usize(offset_token)?);
        let next = position.saturating_add(1);
        let end = if next < self.count {
            let token = tokens
                .get(next.saturating_mul(PAIR_TOKENS).saturating_add(1))
                .copied()?;
            self.first.saturating_add(parse_usize(token)?)
        } else {
            self.payload.len()
        };
        self.payload.get(start..end).map(<[u8]>::to_vec)
    }
}

/// Close the revision with a cross-reference stream: one subsection
/// per object, unfiltered rows, the stream object taking the number
/// just past the revision's other additions.
pub(in crate::pades) fn push_stream_close(
    update: &mut Vec<u8>,
    xref_at: usize,
    offsets: &[(PdfObjectReference, usize)],
    size: u32,
    catalog: PdfObjectReference,
    previous_xref: usize,
    carried: &[u8],
) -> Result<(), PdfError> {
    let stream_number = size;
    let mut entries: Vec<(PdfObjectReference, usize)> = offsets.to_vec();
    entries.push((PdfObjectReference::fresh(stream_number), xref_at));
    entries.sort_unstable_by_key(|(reference, _)| reference.number);
    let mut index = String::new();
    let mut rows: Vec<u8> = Vec::new();
    for (reference, offset) in &entries {
        let narrow = u32::try_from(*offset).map_err(|_ignored| PdfError::MissingStartXref)?;
        let _ignored =
            core::fmt::Write::write_fmt(&mut index, format_args!("{} 1 ", reference.number));
        rows.push(u8::try_from(TYPE_DIRECT).unwrap_or(1));
        rows.extend_from_slice(&narrow.to_be_bytes());
        rows.extend_from_slice(&reference.generation.to_be_bytes());
    }
    let catalog_number = catalog.rendered();
    update.extend_from_slice(
        format!(
            "{stream_number} 0 obj\n<< /Type /XRef /Size {} /Root {catalog_number} \
             /Prev {previous_xref}",
            stream_number.saturating_add(1),
        )
        .as_bytes(),
    );
    update.extend_from_slice(carried);
    let [kind_width, offset_width, generation_width] = WRITTEN_WIDTHS;
    update.extend_from_slice(
        format!(
            " /Index [ {index}] /W [{kind_width} {offset_width} {generation_width}] /Length {} >>\nstream\n",
            rows.len()
        )
        .as_bytes(),
    );
    update.extend_from_slice(&rows);
    update.extend_from_slice(
        format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes(),
    );
    Ok(())
}

/// The decoded entry rows as section entries (ISO 32000-1 sec.7.5.8.3).
fn stream_entries(
    payload: &[u8],
    widths: &[usize; ENTRY_FIELDS],
    subsections: &[usize],
    size: usize,
) -> Result<Vec<XrefEntry>, PdfError> {
    if widths.iter().any(|width| *width > MAX_FIELD_WIDTH) {
        return Err(PdfError::MissingTrailer);
    }
    let row_length = widths.iter().sum::<usize>();
    let (pairs, odd) = subsections.as_chunks::<INDEX_PAIR>();
    if row_length == 0 || !odd.is_empty() {
        return Err(PdfError::MissingTrailer);
    }
    // Every declared entry is a number below `/Size` (one greater than
    // the highest object number the section uses, ISO 32000-1 Table 17)
    // and below the file-wide ceiling, and a full row of the payload,
    // and the pairs together declare no more entries than the ceiling;
    // all hold before anything is allocated.
    let mut declared = 0_usize;
    for [first, count] in pairs {
        let end = first.checked_add(*count).ok_or(PdfError::MissingTrailer)?;
        declared = declared
            .checked_add(*count)
            .ok_or(PdfError::MissingTrailer)?;
        if end > size || end > MAX_XREF_ENTRIES || declared > MAX_XREF_ENTRIES {
            return Err(PdfError::MissingTrailer);
        }
    }
    if declared
        .checked_mul(row_length)
        .is_none_or(|needed| needed > payload.len())
    {
        return Err(PdfError::MissingTrailer);
    }
    let mut entries = Vec::with_capacity(declared);
    let mut cursor = 0_usize;
    for [first, count] in pairs {
        let first = *first;
        for entry in 0..*count {
            let row = payload
                .get(cursor..cursor.saturating_add(row_length))
                .ok_or(PdfError::MissingTrailer)?;
            cursor = cursor.saturating_add(row_length);
            let number = u32::try_from(first.saturating_add(entry))
                .map_err(|_ignored| PdfError::MissingTrailer)?;
            entries.push(entry_from_row(number, row, widths)?);
        }
    }
    Ok(entries)
}

/// One entry from one row's big-endian fields.
///
/// A zero-width type field defaults to a direct entry; other absent
/// fields default to zero. Free, and any type this reader does not
/// know, claims the number with no location -- a reference to such an
/// object is a reference to null.
pub(super) fn entry_from_row(
    number: u32,
    row: &[u8],
    widths: &[usize; ENTRY_FIELDS],
) -> Result<XrefEntry, PdfError> {
    let mut fields = [0_usize; ENTRY_FIELDS];
    let mut at = 0_usize;
    for (position, width) in widths.iter().enumerate() {
        let mut value = 0_usize;
        for _ in 0..*width {
            let byte = row.get(at).copied().ok_or(PdfError::MissingTrailer)?;
            value = value
                .checked_mul(BYTE_RADIX)
                .and_then(|wide| wide.checked_add(usize::from(byte)))
                .ok_or(PdfError::MissingTrailer)?;
            at = at.saturating_add(1);
        }
        if position == FIELD_TYPE && *width == 0 {
            value = TYPE_DIRECT;
        }
        fields[position] = value;
    }
    // A direct entry's third field is its generation; an object inside
    // an object stream has generation zero (ISO 32000-1 Table 18).
    let (location, generation) = match fields[FIELD_TYPE] {
        TYPE_DIRECT => (
            XrefLocation::Direct {
                offset: fields[FIELD_SECOND],
            },
            u16::try_from(fields[FIELD_THIRD]).map_err(|_ignored| PdfError::MissingTrailer)?,
        ),
        TYPE_COMPRESSED => (
            XrefLocation::Compressed {
                container: u32::try_from(fields[FIELD_SECOND])
                    .map_err(|_ignored| PdfError::MissingTrailer)?,
                position: u32::try_from(fields[FIELD_THIRD])
                    .map_err(|_ignored| PdfError::MissingTrailer)?,
            },
            0,
        ),
        _ => (XrefLocation::Free, 0),
    };
    Ok(XrefEntry {
        number,
        generation,
        location,
    })
}

/// The direct array of non-negative integers under `key`; `None` when
/// the key is absent.
///
/// # Errors
/// [`PdfError::MissingTrailer`] when the value is not a bracketed list
/// of non-negative integers, or once it holds more than `limit`
/// numbers; collecting stops there.
fn integer_array(
    dictionary: &[u8],
    key: &[u8],
    limit: usize,
) -> Result<Option<Vec<usize>>, PdfError> {
    let Some(value) = dictionary_value(dictionary, key) else {
        return Ok(None);
    };
    let body = trim(value)
        .strip_prefix(ARRAY_OPEN)
        .and_then(|inner| inner.strip_suffix(ARRAY_CLOSE))
        .ok_or(PdfError::MissingTrailer)?;
    let mut values = Vec::new();
    for token in body
        .split(|byte| PdfValueParser::is_whitespace(*byte))
        .filter(|token| !token.is_empty())
    {
        if values.len() == limit {
            return Err(PdfError::MissingTrailer);
        }
        values.push(parse_usize(token).ok_or(PdfError::MissingTrailer)?);
    }
    Ok(Some(values))
}
