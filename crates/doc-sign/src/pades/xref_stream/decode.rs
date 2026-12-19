// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Stream object parsing, `FlateDecode` decompression, and PNG row
//! predictor unfiltering.

use super::super::PdfError;
use super::super::index::{
    DICTIONARY_OPEN, PdfDictionary, PdfObjectReference, PdfValueParser, dictionary_at,
    dictionary_usize, dictionary_value, find_first, object_header_end, parse_usize, sole_name,
};

/// Bound on any one decoded stream, so a hostile document cannot make
/// this reader allocate without limit.
const DECODED_LIMIT: usize = 1 << 26;

/// Widest predictor row this reader accepts, in samples. ISO 32000-1
/// sec.7.4.4.4 leaves `/Columns` open; a cross-reference row is the sum
/// of `/W`, three fields of at most 8 bytes, and an object stream's text
/// is not written behind a row predictor by any mainstream writer, so a
/// few hundred samples is ample headroom.
pub(super) const MAX_PREDICTOR_COLUMNS: usize = 256;

/// The `/Columns` value when the key is absent (ISO 32000-1 Table 8).
const DEFAULT_COLUMNS: usize = 1;

/// The predictor value meaning none was applied.
const NO_PREDICTOR: usize = 1;

/// The first PNG row predictor; lower values other than none are the
/// TIFF predictor, which this reader does not decode.
const PNG_PREDICTOR_FLOOR: usize = 10;

/// PNG row filter: the row as written.
pub(super) const PNG_NONE: u8 = 0;

/// PNG row filter: each byte relative to its left neighbour.
const PNG_SUB: u8 = 1;

/// PNG row filter: each byte relative to the byte above.
const PNG_UP: u8 = 2;

/// PNG row filter: each byte relative to the mean of left and above.
const PNG_AVERAGE: u8 = 3;

/// PNG row filter: each byte relative to the Paeth prediction.
const PNG_PAETH: u8 = 4;

/// The sample shape this reader decodes: one colour of eight bits,
/// which is what cross-reference streams use.
const SUPPORTED_COLORS: usize = 1;

/// Bits per component in the supported shape.
const SUPPORTED_BITS: usize = 8;

/// The one filter this reader decodes (ISO 32000-1 sec.7.4.4).
pub(crate) const FILTER_FLATE: &[u8] = b"FlateDecode";

/// One stream object: its dictionary and its decoded payload.
pub(super) struct StreamObject {
    /// The stream dictionary, as written.
    pub(super) dictionary: Vec<u8>,
    /// The payload with its filter and predictor undone.
    pub(super) payload: Vec<u8>,
}

/// The decoded payload of the stream object `reference` at `offset`.
///
/// # Errors
/// [`PdfError::MissingTrailer`] when the object at `offset` is not
/// `reference` or not a stream, and
/// [`PdfError::UnsupportedCrossReferenceStream`] for a filter other
/// than `FlateDecode`.
pub(in crate::pades) fn stream_payload(
    pdf: &[u8],
    offset: usize,
    reference: PdfObjectReference,
) -> Result<Vec<u8>, PdfError> {
    if object_header_end(pdf, reference, offset).is_none() {
        return Err(PdfError::MissingTrailer);
    }
    parse_stream_object(pdf, offset).map(|object| object.payload)
}

/// The stream object at `offset`, its payload decoded.
pub(super) fn parse_stream_object(pdf: &[u8], offset: usize) -> Result<StreamObject, PdfError> {
    let mut parser = PdfValueParser::new(pdf);
    parser.offset = offset;
    let number = parser.unsigned_u32().ok_or(PdfError::MissingTrailer)?;
    let generation = parser.unsigned_u16().ok_or(PdfError::MissingTrailer)?;
    let cursor = object_header_end(pdf, PdfObjectReference { number, generation }, offset)
        .ok_or(PdfError::MissingTrailer)?;
    let (dictionary, after) = dictionary_at(pdf, cursor).ok_or(PdfError::MissingTrailer)?;
    let raw = raw_payload(pdf, after, &dictionary)?;
    let payload = decoded(&raw, &dictionary)?;
    Ok(StreamObject {
        dictionary,
        payload,
    })
}

/// The raw payload bytes between `stream` and `endstream`.
///
/// A direct `/Length` names the span exactly; without one the payload
/// runs to the `endstream` keyword, less the line ending the format
/// puts before it.
fn raw_payload(pdf: &[u8], after: usize, dictionary: &[u8]) -> Result<Vec<u8>, PdfError> {
    let keyword = find_first(pdf.get(after..).ok_or(PdfError::MissingTrailer)?, b"stream")
        .ok_or(PdfError::MissingTrailer)?;
    // The keyword is followed by CRLF or LF (ISO 32000-1 sec.7.3.8.1).
    let mut start = after
        .saturating_add(keyword)
        .saturating_add(b"stream".len());
    let rest = pdf.get(start..).ok_or(PdfError::MissingTrailer)?;
    if rest.starts_with(b"\r\n") {
        start = start.saturating_add(b"\r\n".len());
    } else if rest.starts_with(b"\n") {
        start = start.saturating_add(b"\n".len());
    } else {
        return Err(PdfError::MissingTrailer);
    }
    if let Some(length) = direct_length(dictionary)
        && let Some(payload) = pdf.get(start..start.saturating_add(length))
    {
        return Ok(payload.to_vec());
    }
    let tail = pdf.get(start..).ok_or(PdfError::MissingTrailer)?;
    let keyword_at = find_first(tail, b"endstream").ok_or(PdfError::MissingTrailer)?;
    let mut end = keyword_at;
    if end > 0 && tail.get(end.saturating_sub(1)) == Some(&b'\n') {
        end = end.saturating_sub(1);
    }
    if end > 0 && tail.get(end.saturating_sub(1)) == Some(&b'\r') {
        end = end.saturating_sub(1);
    }
    Ok(tail[..end].to_vec())
}

/// The direct `/Length` value, or `None` when absent or indirect.
fn direct_length(dictionary: &[u8]) -> Option<usize> {
    let parsed = PdfDictionary::parse(dictionary).ok()?;
    let entry = parsed.entry(b"Length").ok()??;
    parse_usize(trim(&dictionary[entry.value.clone()]))
}

/// The payload with its filter chain and predictor undone.
fn decoded(raw: &[u8], dictionary: &[u8]) -> Result<Vec<u8>, PdfError> {
    let inflated = if flate_only(dictionary)? {
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw, DECODED_LIMIT)
            .map_err(|_ignored| PdfError::MissingTrailer)?
    } else {
        raw.to_vec()
    };
    unpredicted(inflated, dictionary)
}

/// Whether the filter chain is exactly `FlateDecode`; absent means
/// the payload is raw, anything else is refused.
fn flate_only(dictionary: &[u8]) -> Result<bool, PdfError> {
    let parsed = PdfDictionary::parse(dictionary).map_err(|_ignored| PdfError::MissingTrailer)?;
    let Some(entry) = parsed
        .entry(b"Filter")
        .map_err(|_ignored| PdfError::MissingTrailer)?
    else {
        return Ok(false);
    };
    let name = dictionary
        .get(entry.value.clone())
        .and_then(sole_name)
        .ok_or(PdfError::UnsupportedCrossReferenceStream)?;
    if name == FILTER_FLATE {
        Ok(true)
    } else {
        Err(PdfError::UnsupportedCrossReferenceStream)
    }
}

/// The payload with the predictor `/DecodeParms` names undone
/// (ISO 32000-1 sec.7.4.4.4).
fn unpredicted(data: Vec<u8>, dictionary: &[u8]) -> Result<Vec<u8>, PdfError> {
    let Some(parameters) = decode_parameters(dictionary)? else {
        return Ok(data);
    };
    let predictor = dictionary_usize(&parameters, b"/Predictor").unwrap_or(NO_PREDICTOR);
    if predictor == NO_PREDICTOR {
        return Ok(data);
    }
    if predictor < PNG_PREDICTOR_FLOOR
        || dictionary_usize(&parameters, b"/Colors").unwrap_or(SUPPORTED_COLORS) != SUPPORTED_COLORS
        || dictionary_usize(&parameters, b"/BitsPerComponent").unwrap_or(SUPPORTED_BITS)
            != SUPPORTED_BITS
    {
        return Err(PdfError::UnsupportedCrossReferenceStream);
    }
    let columns = match dictionary_value(&parameters, b"/Columns") {
        None => DEFAULT_COLUMNS,
        Some(_) => dictionary_usize(&parameters, b"/Columns")
            .ok_or(PdfError::UnsupportedCrossReferenceStream)?,
    };
    if columns == 0 || columns > MAX_PREDICTOR_COLUMNS {
        return Err(PdfError::UnsupportedCrossReferenceStream);
    }
    png_unfiltered(&data, columns)
}

/// The direct `/DecodeParms` dictionary, under either spelling.
fn decode_parameters(dictionary: &[u8]) -> Result<Option<Vec<u8>>, PdfError> {
    let parsed = PdfDictionary::parse(dictionary).map_err(|_ignored| PdfError::MissingTrailer)?;
    let entry = match parsed
        .entry(b"DecodeParms")
        .map_err(|_ignored| PdfError::MissingTrailer)?
    {
        Some(entry) => Some(entry),
        None => parsed
            .entry(b"DP")
            .map_err(|_ignored| PdfError::MissingTrailer)?,
    };
    let Some(entry) = entry else { return Ok(None) };
    let value = trim(&dictionary[entry.value.clone()]);
    if value.starts_with(DICTIONARY_OPEN) {
        return Ok(Some(value.to_vec()));
    }
    // An indirect or array-shaped parameter set is not a shape this
    // reader follows.
    Err(PdfError::UnsupportedCrossReferenceStream)
}

/// The rows with their per-row PNG filters undone, one-byte samples.
pub(super) fn png_unfiltered(data: &[u8], columns: usize) -> Result<Vec<u8>, PdfError> {
    let stride = columns.saturating_add(1);
    if columns == 0 || !data.len().is_multiple_of(stride) {
        return Err(PdfError::MissingTrailer);
    }
    let mut out = Vec::with_capacity(data.len().saturating_sub(data.len() / stride));
    let mut above = vec![0_u8; columns];
    for row in data.chunks_exact(stride) {
        let filter = row[0];
        let mut decoded = vec![0_u8; columns];
        for column in 0..columns {
            let raw = row[column.saturating_add(1)];
            let left = if column > 0 { decoded[column - 1] } else { 0 };
            let upper = above[column];
            let upper_left = if column > 0 { above[column - 1] } else { 0 };
            let prediction = match filter {
                PNG_NONE => 0,
                PNG_SUB => left,
                PNG_UP => upper,
                PNG_AVERAGE => average(left, upper),
                PNG_PAETH => paeth(left, upper, upper_left),
                _ => return Err(PdfError::MissingTrailer),
            };
            decoded[column] = raw.wrapping_add(prediction);
        }
        out.extend_from_slice(&decoded);
        above = decoded;
    }
    Ok(out)
}

/// The mean of the left and upper neighbours, rounded down.
fn average(left: u8, upper: u8) -> u8 {
    let sum = u16::from(left) + u16::from(upper);
    u8::try_from(sum / 2).unwrap_or(u8::MAX)
}

/// The Paeth prediction: whichever neighbour is closest to the
/// initial estimate `left + upper - upper_left`.
fn paeth(left: u8, upper: u8, upper_left: u8) -> u8 {
    let estimate = i32::from(left) + i32::from(upper) - i32::from(upper_left);
    let distance_left = (estimate - i32::from(left)).abs();
    let distance_upper = (estimate - i32::from(upper)).abs();
    let distance_upper_left = (estimate - i32::from(upper_left)).abs();
    if distance_left <= distance_upper && distance_left <= distance_upper_left {
        left
    } else if distance_upper <= distance_upper_left {
        upper
    } else {
        upper_left
    }
}

/// `bytes` without leading and trailing PDF whitespace.
pub(super) fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !PdfValueParser::is_whitespace(*byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !PdfValueParser::is_whitespace(*byte))
        .map_or(start, |found| found.saturating_add(1));
    &bytes[start..end]
}
