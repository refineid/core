// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Page tree traversal and visible signature rectangle placement.

use super::error::PdfError;
use super::index::{
    PdfDictionary, PdfIndex, PdfObjectReference, dictionary_reference, dictionary_value,
    validation_references,
};
use super::spot;
use crate::pdf_geometry::{Corners, Rectangle};

/// The page carrying the signature widget.
///
/// A visible mark goes where a paper signature does: the end of the
/// document, so it stands under everything it signs. An invisible
/// widget has no such place, and stays on the first page a reader
/// opens.
pub(super) fn signature_page(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    visible: bool,
) -> Result<(u32, Vec<u8>), PdfError> {
    let number = if visible {
        last_page_number(index, catalog)?
    } else {
        first_page_number(index, catalog)?
    };
    let page = index
        .object_body(number)
        .ok_or(PdfError::MissingObject(number))?;
    Ok((number, page))
}

/// The object number of the first page.
///
/// Walks catalog -> `/Pages` -> `/Kids[0]`, descending through
/// intermediate `/Pages` nodes until a leaf is reached. The signature
/// widget has to live on a page, and with an invisible `/Rect` any page
/// serves; the first is the one a reader opens.
pub(super) fn first_page_number(index: &PdfIndex<'_>, catalog: &[u8]) -> Result<u32, PdfError> {
    page_leaf(index, catalog, |kids| kids.first().copied())
}

/// The object number of the last page.
///
/// Walks catalog -> `/Pages` -> last of `/Kids`, descending through
/// intermediate `/Pages` nodes until a leaf is reached. This is where a
/// visible signature lives -- see [`signature_page`].
pub(super) fn last_page_number(index: &PdfIndex<'_>, catalog: &[u8]) -> Result<u32, PdfError> {
    page_leaf(index, catalog, |kids| kids.last().copied())
}

/// Walk the page tree from the catalog's `/Pages`, at each node taking
/// the kid `pick` chooses from its `/Kids`, until a node without
/// `/Kids`: that leaf is the page. `/Kids` is read through the
/// dictionary grammar, direct or as an indirect array, so a key such as
/// `/Kidsx` or a `/Kids` inside a nested dictionary or a string is not
/// taken for the node's own.
fn page_leaf(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    pick: impl Fn(&[PdfObjectReference]) -> Option<PdfObjectReference>,
) -> Result<u32, PdfError> {
    /// Depth bound. A page tree deeper than this is not a document, and
    /// a `/Kids` cycle would otherwise spin here forever.
    const MAX_DEPTH: usize = 32;

    let mut number = dictionary_reference(catalog, b"Pages")
        .ok_or(PdfError::MissingPageTree)?
        .number;
    for _ in 0..MAX_DEPTH {
        let node = index
            .object_body(number)
            .ok_or(PdfError::MissingObject(number))?;
        let Some(kids) = dictionary_value(&node, b"Kids") else {
            // No `/Kids`: this is a leaf, so it is the page.
            return Ok(number);
        };
        let kids =
            validation_references(index, kids).map_err(|_unreadable| PdfError::MissingPageTree)?;
        number = pick(&kids).ok_or(PdfError::MissingPageTree)?.number;
    }
    Err(PdfError::MissingPageTree)
}

/// Placement for a visible signature on its page.
///
/// The mark goes where the page has room: [`spot::free`] reads the
/// page's own content and finds the conventional spot nearest the
/// lower right that covers nothing already printed. When the content
/// cannot be read conservatively, the fixed lower-right corner is the
/// fallback -- ink there is covered rather than misplaced.
///
/// Page boxes are inherited through the page tree. A malformed or unusual box
/// falls back to ISO A4 dimensions rather than putting the annotation at an
/// unbounded coordinate supplied by the input.
pub(super) fn visible_signature_rectangle(
    index: &PdfIndex<'_>,
    page_number: u32,
    page: &[u8],
    natural_side: f64,
) -> Corners {
    const A4_WIDTH_POINTS: f64 = 595.0;
    const A4_HEIGHT_POINTS: f64 = 842.0;
    const MAX_MARGIN: f64 = 24.0;
    const MARGIN_SHARE: f64 = 0.05;
    const MINIMUM_SIDE: f64 = 1.0;

    const DEFAULT_MEDIA_BOX: Corners = [0.0, 0.0, A4_WIDTH_POINTS, A4_HEIGHT_POINTS];
    let [left, bottom, right, top] = inherited_page_rectangle(index, page_number, page)
        .and_then(Rectangle::from_corners)
        .filter(|rect| rect.has_area())
        .map_or(DEFAULT_MEDIA_BOX, Rectangle::corners);
    if let Some(rectangle) = spot::free(index, page, [left, bottom, right, top], natural_side) {
        return rectangle;
    }
    let width = right - left;
    let height = top - bottom;
    let shorter = width.min(height).max(MINIMUM_SIDE);
    let margin = (shorter * MARGIN_SHARE).min(MAX_MARGIN);
    let margins = margin + margin;
    let side = natural_side
        .min((width - margins).max(MINIMUM_SIDE))
        .min((height - margins).max(MINIMUM_SIDE));
    let x1 = right - margin;
    let x0 = x1 - side;
    let y0 = bottom + margin;
    let y1 = y0 + side;
    [x0, y0, x1, y1]
}

/// Nearest inherited `/CropBox`, otherwise nearest inherited `/MediaBox`.
fn inherited_page_rectangle(
    index: &PdfIndex<'_>,
    page_number: u32,
    page: &[u8],
) -> Option<Corners> {
    const MAX_DEPTH: usize = 32;

    let mut number = page_number;
    let mut body = page.to_vec();
    let mut media_box = None;
    for _ in 0..MAX_DEPTH {
        if let Some(crop) = dictionary_rectangle(&body, b"CropBox") {
            return Some(crop);
        }
        media_box = media_box.or_else(|| dictionary_rectangle(&body, b"MediaBox"));
        let Some(parent) = dictionary_reference(&body, b"/Parent").map(|parent| parent.number)
        else {
            break;
        };
        if parent == number {
            break;
        }
        number = parent;
        body = index.object_body(number)?;
    }
    media_box
}

/// Four finite numbers carried by one direct page-box array.
fn dictionary_rectangle(dictionary: &[u8], name: &[u8]) -> Option<Corners> {
    let parsed = PdfDictionary::parse(dictionary).ok()?;
    let entry = parsed.entry(name).ok()??;
    let value = core::str::from_utf8(&dictionary[entry.value.clone()]).ok()?;
    let trimmed = value.trim();
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let numbers = inner
        .split_ascii_whitespace()
        .map(str::parse::<f64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let &[x0, y0, x1, y1] = numbers.as_slice() else {
        return None;
    };
    if [x0, y0, x1, y1].iter().all(|value| value.is_finite()) {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}
