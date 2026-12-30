// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PDF content stream rendering and geometry layout for the verification stamp.

use core::f64::consts::FRAC_PI_2;
use core::fmt::Write as _;

use crate::rng;

use super::super::appearance::FONT_RESOURCE_NAME;
use super::glyphs::{BAND_TEXT_MID_Y, Bounds, UNITS_PER_EM, advance, literal};
use super::language::{CENTRE_LINE_COUNT, CentreLines, StampLanguage, texts};

/// The outer ring's radius, in points.
pub(in super::super) const RADIUS: f64 = 64.0;
/// Stroke bleed outside the outer ring.
const BLEED: f64 = 2.0;
/// The mark's reach from its centre, bleed included.
pub(in super::super) const REACH: f64 = RADIUS + BLEED;
/// The form box's side: the whole reach both ways.
pub(in super::super) const SIDE: f64 = REACH * 2.0;
/// The form box's centre, where the mark's origin is placed.
const CENTRE: f64 = REACH;

/// The counterclockwise tilt, in degrees: a stamp put down by hand.
pub(super) const LEAST_TILT_DEGREES: f64 = 5.0;
pub(super) const MOST_TILT_DEGREES: f64 = 15.0;

pub(super) const BORDER_INNER_RADIUS: f64 = 48.0;
/// The ink, #C62828, as the fractions PDF reads.
const INK: &str = "0.7765 0.1569 0.1569";
/// The Bezier control distance that makes four curves a circle.
const KAPPA: f64 = 0.552_284_749_830_793_5;
const OUTER_RING_LINE_WIDTH: f64 = 1.8;
const BORDER_SEPARATOR_LINE_WIDTH: f64 = 0.9;
const ARC_FONT_SIZE: f64 = 4.8;
pub(super) const ARC_BAND_CENTRE_RADIUS: f64 = 56.0;
const ARC_SWEEP_DEGREES: f64 = 156.0;
pub(super) const CENTRE_FONT_SIZE: f64 = 9.0;
const CENTRE_LINE_GAP: f64 = 4.0;
/// The share of the inner ring's diameter the middle lines may span.
pub(super) const CENTRE_WIDTH_SHARE: f64 = 0.82;
const BULLET_RADIUS: f64 = 0.55;

/// The content stream of the mark, drawn about the form box's centre
/// with a tilt no two stamps share.
pub(in super::super) fn operators(language: StampLanguage) -> Vec<u8> {
    operators_tilted(language, tilt_degrees(random_fraction()))
}

/// A fraction of one from the system's random bytes; the middle when
/// they cannot be read, since the tilt is presentation and the signature
/// stands either way.
fn random_fraction() -> f64 {
    const MID_TILT: f64 = 0.5;
    rng::array().map_or(MID_TILT, |bytes| {
        f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX)
    })
}

/// The tilt `fraction` of the way from the least to the most.
pub(super) fn tilt_degrees(fraction: f64) -> f64 {
    fraction.mul_add(MOST_TILT_DEGREES - LEAST_TILT_DEGREES, LEAST_TILT_DEGREES)
}

pub(super) fn operators_tilted(language: StampLanguage, degrees: f64) -> Vec<u8> {
    let (sine, cosine) = degrees.to_radians().sin_cos();
    let mut out = String::from("q\n");
    let _ignored = writeln!(&mut out, "1 0 0 1 {CENTRE:.4} {CENTRE:.4} cm");
    let _ignored = writeln!(
        &mut out,
        "{cosine:.8} {sine:.8} {minus_sine:.8} {cosine:.8} 0 0 cm",
        minus_sine = -sine
    );
    let _ignored = writeln!(&mut out, "{INK} RG {INK} rg");
    rings(&mut out);
    let words = texts(language);
    arc(&mut out, words.top, true);
    arc(&mut out, words.bottom, false);
    bullets(&mut out);
    centre_lines(&mut out, &words.middle);
    out.push_str("Q\n");
    out.into_bytes()
}

fn rings(out: &mut String) {
    let _ignored = writeln!(out, "{OUTER_RING_LINE_WIDTH} w");
    circle(out, RADIUS);
    out.push_str("S\n");
    let _ignored = writeln!(out, "{BORDER_SEPARATOR_LINE_WIDTH} w");
    circle(out, BORDER_INNER_RADIUS);
    out.push_str("S\n");
}

/// A closed circle about the origin, as four Bezier quarters starting at
/// the rightmost point.
fn circle(out: &mut String, radius: f64) {
    let pull = radius * KAPPA;
    let _ignored = writeln!(out, "{radius:.2} 0.00 m");
    let _ignored = writeln!(
        out,
        "{radius:.2} {pull:.2} {pull:.2} {radius:.2} 0.00 {radius:.2} c"
    );
    let _ignored = writeln!(
        out,
        "-{pull:.2} {radius:.2} -{radius:.2} {pull:.2} -{radius:.2} 0.00 c"
    );
    let _ignored = writeln!(
        out,
        "-{radius:.2} -{pull:.2} -{pull:.2} -{radius:.2} 0.00 -{radius:.2} c"
    );
    let _ignored = writeln!(
        out,
        "{pull:.2} -{radius:.2} {radius:.2} -{pull:.2} {radius:.2} 0.00 c"
    );
    out.push_str("h\n");
}

/// The advice along the band, each glyph turned to the ring at its own
/// angle and the glyphs spread evenly over the sweep.
fn arc(out: &mut String, text: &str, top: bool) {
    const HALF_ADVANCE: f64 = 0.5;
    let sweep = ARC_SWEEP_DEGREES.to_radians();
    let mid_y = BAND_TEXT_MID_Y * ARC_FONT_SIZE / UNITS_PER_EM;
    let radius = if top {
        ARC_BAND_CENTRE_RADIUS - mid_y
    } else {
        ARC_BAND_CENTRE_RADIUS + mid_y
    };
    let advances: Vec<f64> = text
        .chars()
        .map(|character| advance(character) * ARC_FONT_SIZE / UNITS_PER_EM)
        .collect();
    let total: f64 = advances.iter().sum();
    let gaps = advances.len().saturating_sub(1);
    let Ok(gaps) = u32::try_from(gaps) else {
        return;
    };
    let gap_count = f64::from(gaps);
    let tracking = if gaps == 0 {
        f64::default()
    } else {
        (radius * sweep - total) / gap_count
    };
    let length = tracking.mul_add(gap_count, total);
    let mut distance = -length * HALF_ADVANCE;
    let centre_angle = if top { FRAC_PI_2 } else { -FRAC_PI_2 };
    out.push_str("BT\n");
    let _ignored = writeln!(out, "/{FONT_RESOURCE_NAME} {ARC_FONT_SIZE:.2} Tf");
    for (character, glyph_advance) in text.chars().zip(advances) {
        let half_advance = glyph_advance * HALF_ADVANCE;
        let offset = (distance + half_advance) / radius;
        let angle = if top {
            centre_angle - offset
        } else {
            centre_angle + offset
        };
        let text_angle = if top {
            angle - FRAC_PI_2
        } else {
            angle + FRAC_PI_2
        };
        let (sine, cosine) = text_angle.sin_cos();
        let point_x = radius.mul_add(angle.cos(), -(half_advance * cosine));
        let point_y = radius.mul_add(angle.sin(), -(half_advance * sine));
        let _ignored = writeln!(
            out,
            "{cosine:.4} {sine:.4} {minus_sine:.4} {cosine:.4} {point_x:.2} {point_y:.2} Tm",
            minus_sine = -sine
        );
        let _ignored = writeln!(out, "({}) Tj", literal(character));
        distance += glyph_advance + tracking;
    }
    out.push_str("ET\n");
}

/// The two dots that part the band's upper and lower advice, each drawn
/// in its own graphics state.
fn bullets(out: &mut String) {
    for point_x in [-ARC_BAND_CENTRE_RADIUS, ARC_BAND_CENTRE_RADIUS] {
        let _ignored = writeln!(out, "q 1 0 0 1 {point_x:.2} 0 cm");
        circle(out, BULLET_RADIUS);
        out.push_str("f\nQ\n");
    }
}

/// One placed middle line: its text, size, and origin about the centre.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct PlacedLine {
    pub(super) text: &'static str,
    pub(super) size: f64,
    pub(super) x: f64,
    pub(super) y: f64,
}

/// The middle lines, one size for all so the widest fills its share of
/// the inner ring, stacked by their outline boxes and centred as a block.
pub(super) fn centre_layout(lines: &CentreLines) -> [PlacedLine; CENTRE_LINE_COUNT] {
    let room = (BORDER_INNER_RADIUS + BORDER_INNER_RADIUS) * CENTRE_WIDTH_SHARE;
    let boxes = lines.map(Bounds::of);
    let widest = boxes
        .iter()
        .map(|bounds| bounds.scaled(CENTRE_FONT_SIZE).width())
        .reduce(f64::max)
        .unwrap_or_default();
    let size = if widest > room {
        CENTRE_FONT_SIZE * room / widest
    } else {
        CENTRE_FONT_SIZE
    };
    let mut previous: Option<(f64, Bounds)> = None;
    let mut placed = core::array::from_fn(|index| {
        let bounds = boxes[index].scaled(size);
        let baseline = previous
            .map(|(previous_y, previous_bounds)| {
                previous_y + previous_bounds.min_y - CENTRE_LINE_GAP - bounds.max_y
            })
            .unwrap_or_default();
        previous = Some((baseline, bounds));
        PlacedLine {
            text: lines[index],
            size,
            x: -bounds.mid_x(),
            y: baseline,
        }
    });
    let ink_top = placed
        .iter()
        .zip(boxes)
        .map(|(line, bounds)| line.y + bounds.scaled(size).max_y)
        .fold(f64::NEG_INFINITY, f64::max);
    let ink_bottom = placed
        .iter()
        .zip(boxes)
        .map(|(line, bounds)| line.y + bounds.scaled(size).min_y)
        .fold(f64::INFINITY, f64::min);
    let ink_mid_y = f64::midpoint(ink_top, ink_bottom);
    for line in &mut placed {
        line.y -= ink_mid_y;
    }
    placed
}

fn centre_lines(out: &mut String, lines: &CentreLines) {
    out.push_str("BT\n");
    for line in centre_layout(lines) {
        let _ignored = writeln!(out, "/{FONT_RESOURCE_NAME} {:.2} Tf", line.size);
        let _ignored = writeln!(
            out,
            "1.0000 0.0000 0.0000 1.0000 {:.2} {:.2} Tm",
            line.x, line.y
        );
        let _ignored = writeln!(
            out,
            "({}) Tj",
            line.text.chars().map(literal).collect::<String>()
        );
    }
    out.push_str("ET\n");
}
