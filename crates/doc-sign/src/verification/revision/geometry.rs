// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Page box geometry and PDF numeric syntax helpers.

use super::constants::MAX_WIDGET_PAGE_FRACTION;
use crate::pdf_geometry::Rectangle;

/// A point has no visible extent. A line may still have a stroke.
pub(super) fn is_invisible(rect: Option<Rectangle>) -> bool {
    rect.is_some_and(Rectangle::is_point)
}

/// A visible widget must lie within the effective page and its area budget.
pub(super) fn fits_in_page(widget: Rectangle, page: Rectangle) -> bool {
    page.has_area()
        && page.contains(widget)
        && widget.area() <= page.area() * MAX_WIDGET_PAGE_FRACTION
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
