// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Page box geometry and PDF numeric syntax helpers.

use super::constants::{BOX_CORNERS, MAX_WIDGET_PAGE_FRACTION};

/// Whether a widget's rectangle draws nothing.
pub(super) fn is_invisible(rect: Option<[f64; BOX_CORNERS]>) -> bool {
    rect.is_some_and(|rect| {
        if !rect.iter().all(|value| value.is_finite()) {
            return false;
        }
        let box_ = normalized_box(rect);
        box_[1] - box_[0] == 0.0 && box_[3] - box_[2] == 0.0
    })
}

/// The area of a normalized box.
pub(super) fn box_area(box_: [f64; BOX_CORNERS]) -> f64 {
    (box_[1] - box_[0]) * (box_[3] - box_[2])
}

/// The intersection of two normalized boxes, when it has an area.
pub(super) fn intersect_boxes(
    first: [f64; BOX_CORNERS],
    second: [f64; BOX_CORNERS],
) -> Option<[f64; BOX_CORNERS]> {
    let box_ = [
        first[0].max(second[0]),
        first[1].min(second[1]),
        first[2].max(second[2]),
        first[3].min(second[3]),
    ];
    (box_.iter().all(|value| value.is_finite()) && box_[1] > box_[0] && box_[3] > box_[2])
        .then_some(box_)
}

/// Whether `rect` sits inside `page` and covers no more than
/// [`MAX_WIDGET_PAGE_FRACTION`] of its area.
pub(super) fn fits_in_page(rect: [f64; BOX_CORNERS], page: [f64; BOX_CORNERS]) -> bool {
    if !rect
        .iter()
        .chain(page.iter())
        .all(|value| value.is_finite())
    {
        return false;
    }
    let widget = normalized_box(rect);
    let page_area = (page[1] - page[0]) * (page[3] - page[2]);
    if !page_area.is_finite() || page_area <= 0.0 {
        return false;
    }
    if widget[0] < page[0] || widget[1] > page[1] || widget[2] < page[2] || widget[3] > page[3] {
        return false;
    }
    let area = (widget[1] - widget[0]) * (widget[3] - widget[2]);
    area.is_finite() && area <= page_area * MAX_WIDGET_PAGE_FRACTION
}

/// `(minX, maxX, minY, maxY)` of a four-number box.
pub(super) fn normalized_box(box_: [f64; BOX_CORNERS]) -> [f64; BOX_CORNERS] {
    [
        box_[0].min(box_[2]),
        box_[0].max(box_[2]),
        box_[1].min(box_[3]),
        box_[1].max(box_[3]),
    ]
}

/// Parse a number according to PDF numeric syntax (ISO 32000-1
/// sec.7.3.3): an integer or real consisting of an optional sign, one
/// or more decimal digits, and at most one decimal point. Rejects
/// exponents, NaN, infinity, and empty tokens.
pub(super) fn parse_pdf_number(token: &[u8]) -> Option<f64> {
    if token.is_empty() {
        return None;
    }
    let mut has_digit = false;
    let mut has_dot = false;
    for (i, &byte) in token.iter().enumerate() {
        if (byte == b'+' || byte == b'-') && i == 0 {
            continue;
        }
        if byte == b'.' && !has_dot {
            has_dot = true;
            continue;
        }
        if byte.is_ascii_digit() {
            has_digit = true;
            continue;
        }
        return None;
    }
    if !has_digit {
        return None;
    }
    let s = core::str::from_utf8(token).ok()?;
    let n: f64 = s.parse().ok()?;
    if n.is_finite() { Some(n) } else { None }
}
