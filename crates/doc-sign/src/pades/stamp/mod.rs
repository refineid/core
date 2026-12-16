// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The round red mark that tells a reader to check the document's
//! electronic signature.
//!
//! Two rings, the advice along the top and bottom of the band between
//! them in two other languages, and the advice in the reader's own
//! language on four lines in the middle. The mark is presentation only:
//! the signature in the file is the evidence.

mod glyphs;
mod language;
mod render;

pub(super) use glyphs::BASE_FONT;
#[cfg(test)]
use glyphs::{A_DIAERESIS_LITERAL, Bounds, O_DIAERESIS_LITERAL, literal, representable};
pub use language::StampLanguage;
#[cfg(test)]
use language::{
    ENGLISH_BAND, ENGLISH_WORDS, ESTONIAN_WORDS, FINNISH_BAND, FINNISH_WORDS, SWEDISH_BAND,
    SWEDISH_WORDS,
};
#[cfg(test)]
use render::{
    ARC_BAND_CENTRE_RADIUS, BORDER_INNER_RADIUS, CENTRE_FONT_SIZE, CENTRE_WIDTH_SHARE,
    LEAST_TILT_DEGREES, MOST_TILT_DEGREES, centre_layout, operators_tilted, tilt_degrees,
};
#[allow(unused_imports)]
pub(super) use render::{RADIUS, REACH};
pub(super) use render::{SIDE, operators};

#[cfg(test)]
mod tests;
