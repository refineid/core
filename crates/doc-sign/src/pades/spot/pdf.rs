// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PDF page, stream, resource, and XObject extraction for spot search.

use super::super::index::{
    PdfDictionary, PdfIndex, PdfObjectReference, PdfValueParser, complete_object_reference,
    complete_reference_array, parse_usize, sole_name, validation_references,
};
use super::super::xref_stream::FILTER_FLATE;
use crate::pdf_geometry::Rectangle;

/// Decoded content larger than this is not a page, and inflating it
/// unchecked would hand the input control of memory.
const DECODED_LIMIT: usize = 1 << 26;

/// Whether `byte` is PDF white space: the one definition in
/// [`PdfValueParser::is_whitespace`] (ISO 32000-1 sec.7.2.2 Table 1).
pub(super) const fn is_whitespace(byte: &u8) -> bool {
    PdfValueParser::is_whitespace(*byte)
}

/// Every existing annotation's `/Rect`, or `None` when one cannot be
/// read - an annotation whose place is unknown could be anywhere.
pub(super) fn annotation_boxes(
    index: &PdfIndex<'_>,
    dictionary: &PdfDictionary,
    page: &[u8],
) -> Option<Vec<Rectangle>> {
    let Some(entry) = dictionary.entry(b"Annots").ok()? else {
        return Some(Vec::new());
    };
    let references = validation_references(index, &page[entry.value.clone()]).ok()?;
    let mut boxes = Vec::new();
    for reference in references {
        let body = index.object_body_reference(reference)?;
        let annotation = PdfDictionary::parse(&body).ok()?;
        let rectangle = annotation.entry(b"Rect").ok()??;
        let numbers = numbers_in(&body[rectangle.value.clone()])?;
        let &[x0, y0, x1, y1] = numbers.as_slice() else {
            return None;
        };
        boxes.push(Rectangle::from_corners([x0, y0, x1, y1])?);
    }
    Some(boxes)
}

/// The page's decoded content, in stream order, or `None` when any
/// stream cannot be read.
///
/// An absent `/Contents` is a blank page, which reads as no content
/// rather than as a failure.
pub(super) fn content_bytes(
    index: &PdfIndex<'_>,
    dictionary: &PdfDictionary,
    page: &[u8],
) -> Option<Vec<u8>> {
    let Some(entry) = dictionary.entry(b"Contents").ok()? else {
        return Some(Vec::new());
    };
    let mut content = Vec::new();
    for reference in content_references(index, &page[entry.value.clone()])? {
        content.extend_from_slice(&stream_data(index, reference)?);
        // Streams split mid-token must not join into one token.
        content.push(b'\n');
    }
    Some(content)
}

/// `/Contents` as references: a direct array, one stream reference, or
/// a reference to an array of streams.
fn content_references(index: &PdfIndex<'_>, value: &[u8]) -> Option<Vec<PdfObjectReference>> {
    let trimmed = trim(value);
    if trimmed.starts_with(b"[") {
        return complete_reference_array(trimmed).ok();
    }
    let reference = complete_object_reference(trimmed).ok()??;
    let body = index.object_body_reference(reference)?;
    let body = trim(&body);
    if body.starts_with(b"[") {
        complete_reference_array(body).ok()
    } else {
        Some(vec![reference])
    }
}

/// One stream object's decoded data, or `None` when its length,
/// filter, or framing cannot be read.
fn stream_data(index: &PdfIndex<'_>, reference: PdfObjectReference) -> Option<Vec<u8>> {
    let body = index.object_body_reference(reference)?;
    let mut parser = PdfValueParser::new(&body);
    parser.skip_trivia();
    let dictionary = parser.dictionary(1).ok()?;
    let mut cursor = parser.offset;
    while body.get(cursor).is_some_and(is_whitespace) {
        cursor = cursor.saturating_add(1);
    }
    if !body.get(cursor..)?.starts_with(b"stream") {
        return None;
    }
    cursor = cursor.saturating_add(b"stream".len());
    // ISO 32000-1 sec.7.3.8.1: `stream` must be followed by CRLF or LF.
    let rest = body.get(cursor..)?;
    if rest.starts_with(b"\r\n") {
        cursor = cursor.saturating_add(b"\r\n".len());
    } else if rest.starts_with(b"\n") {
        cursor = cursor.saturating_add(b"\n".len());
    } else {
        return None;
    }
    let length = stream_length(index, &body, &dictionary)?;
    let data = body.get(cursor..cursor.checked_add(length)?)?;

    // Predictors change what inflation yields; none are expected on a
    // page and none are interpreted.
    if dictionary.entry(b"DecodeParms").ok()?.is_some() || dictionary.entry(b"DP").ok()?.is_some() {
        return None;
    }
    let Some(filter) = dictionary.entry(b"Filter").ok()? else {
        return Some(data.to_vec());
    };
    let filter_name = body.get(filter.value.clone()).and_then(sole_name)?;
    if filter_name == FILTER_FLATE {
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, DECODED_LIMIT).ok()
    } else {
        None
    }
}

/// A stream's `/Length`, directly or through one reference.
fn stream_length(index: &PdfIndex<'_>, body: &[u8], dictionary: &PdfDictionary) -> Option<usize> {
    let entry = dictionary.entry(b"Length").ok()??;
    let value = trim(&body[entry.value.clone()]);
    if let Some(length) = parse_usize(value) {
        return Some(length);
    }
    let reference = complete_object_reference(value).ok()??;
    let resolved = index.object_body_reference(reference)?;
    parse_usize(trim(&resolved))
}

/// `bytes` without leading or trailing PDF whitespace.
pub(super) fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !is_whitespace(byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !is_whitespace(byte))
        .map_or(start, |at| at.saturating_add(1));
    &bytes[start..end]
}

/// Whitespace-separated numbers, with any surrounding brackets.
pub(super) fn numbers_in(value: &[u8]) -> Option<Vec<f64>> {
    let mut inner = trim(value);
    if let Some(stripped) = inner
        .strip_prefix(b"[")
        .and_then(|stripped| stripped.strip_suffix(b"]"))
    {
        inner = stripped;
    }
    let mut numbers = Vec::new();
    for token in inner.split(is_whitespace).filter(|token| !token.is_empty()) {
        let number: f64 = core::str::from_utf8(token).ok()?.parse().ok()?;
        if !number.is_finite() {
            return None;
        }
        numbers.push(number);
    }
    Some(numbers)
}

/// The nearest `/Resources`, on the page or inherited from the tree.
pub(super) fn inherited_resources(index: &PdfIndex<'_>, page: &[u8]) -> Option<Vec<u8>> {
    const MAX_DEPTH: usize = 32;

    let mut body = page.to_vec();
    for _ in 0..MAX_DEPTH {
        let dictionary = PdfDictionary::parse(&body).ok()?;
        if let Some(entry) = dictionary.entry(b"Resources").ok()? {
            let value = trim(&body[entry.value.clone()]);
            if value.starts_with(b"<<") {
                return Some(value.to_vec());
            }
            let reference = complete_object_reference(value).ok()??;
            return index.object_body_reference(reference);
        }
        let entry = dictionary.entry(b"Parent").ok()??;
        let parent = complete_object_reference(trim(&body[entry.value.clone()])).ok()??;
        body = index.object_body_reference(parent)?;
    }
    None
}

/// The named object under the resources' `/XObject`.
pub(super) fn xobject_body(index: &PdfIndex<'_>, resources: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let dictionary = PdfDictionary::parse(resources).ok()?;
    let entry = dictionary.entry(b"XObject").ok()??;
    let value = trim(&resources[entry.value.clone()]);
    let owned;
    let xobjects = if value.starts_with(b"<<") {
        value
    } else {
        let reference = complete_object_reference(value).ok()??;
        owned = index.object_body_reference(reference)?;
        &owned
    };
    let map = PdfDictionary::parse(xobjects).ok()?;
    let entry = map.entry(name).ok()??;
    let reference = complete_object_reference(trim(&xobjects[entry.value.clone()])).ok()??;
    index.object_body_reference(reference)
}
