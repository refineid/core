// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Finds somewhere on the signature page the mark can sit without
//! covering anything.
//!
//! The page's content streams are interpreted just far enough to know
//! where ink lands: paths and text are reduced to conservative
//! bounding boxes, images and forms to their placed extents, and every
//! existing annotation counts as occupied, so a mark left by an
//! earlier signer is avoided without being a special case.
//!
//! The estimate errs toward occupied, never toward free. Text width is
//! taken above any common font's, colour spaces that cannot be read
//! are treated as ink, and anything this module cannot interpret -- an
//! unknown filter, a shading, an inline image, a malformed stream --
//! abandons the search entirely rather than mistaking unread content
//! for blank paper. The caller then falls back to the fixed corner
//! placement, so the search can only ever do better than not having
//! one.
//!
//! Within a size, the bottom-right corner is where a signature
//! conventionally sits: the search starts there, steps left along the
//! foot of the page, and rises a row to sweep right to left again only
//! once a whole row is occupied. Shrinking is the last thing given up,
//! not the first, because a mark sitting a little further in is worth
//! more than one small enough for the very corner.

mod interpret;
mod lex;
mod pdf;

#[cfg(test)]
mod tests;

use super::index::{PdfDictionary, PdfIndex};
use interpret::Interpreter;
use pdf::{annotation_boxes, content_bytes};

/// Nesting bound for the graphics-state and operand structures.
pub(super) const STACK_LIMIT: usize = 64;

/// How far the search moves between candidate positions, in points.
const SEARCH_STEP: f64 = 6.0;

/// Clear space demanded around the mark, in points.
const CLEARANCE: f64 = 4.0;

/// The sizes tried, as shares of the mark's full size, largest first.
///
/// The mark carries a name and an identifier, and below the smallest
/// share here they stop being readable on paper - a mark nobody can
/// read is worse than one sitting further from the corner.
const SHARES: [f64; 5] = [1.0, 0.9, 0.8, 0.7, 0.6];

/// Where a mark of `natural_side` points fits free of content, in page
/// coordinates, or `None` when the page has no room at any accepted
/// size or its content cannot be read conservatively.
pub(super) fn free(
    index: &PdfIndex<'_>,
    page: &[u8],
    page_box: [f64; 4],
    natural_side: f64,
) -> Option<[f64; 4]> {
    let dictionary = PdfDictionary::parse(page).ok()?;
    let mut occupied = annotation_boxes(index, &dictionary, page)?;
    let content = content_bytes(index, &dictionary, page)?;
    let mut interpreter = Interpreter::new(index, page);
    occupied.extend(interpreter.run(&content)?);
    search(page_box, &occupied, natural_side)
}

/// The same right-to-left, bottom-to-top sweep the desktop platforms
/// use, over boxes instead of rendered pixels.
#[expect(
    clippy::while_float,
    reason = "the sweep walks page coordinates in fixed steps and both bounds are finite"
)]
fn search(page_box: [f64; 4], occupied: &[[f64; 4]], natural_side: f64) -> Option<[f64; 4]> {
    let [left, bottom, right, top] = page_box;
    let reach = natural_side / 2.0;
    for share in SHARES {
        // Each size keeps its own margin to the page's edge, so a
        // shrunken mark sits in the corner rather than floating where
        // a larger one would have.
        let room = reach.mul_add(share, CLEARANCE);
        let mut centre_y = bottom + room;
        while centre_y + room <= top {
            let mut centre_x = right - room;
            while centre_x - room >= left {
                let candidate = [
                    centre_x - room,
                    centre_y - room,
                    centre_x + room,
                    centre_y + room,
                ];
                if occupied
                    .iter()
                    .all(|region| !intersects(*region, candidate))
                {
                    let half = reach * share;
                    return Some([
                        centre_x - half,
                        centre_y - half,
                        centre_x + half,
                        centre_y + half,
                    ]);
                }
                centre_x -= SEARCH_STEP;
            }
            centre_y += SEARCH_STEP;
        }
    }
    None
}

/// Whether two normalised boxes share any interior.
fn intersects(a: [f64; 4], b: [f64; 4]) -> bool {
    a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1]
}
