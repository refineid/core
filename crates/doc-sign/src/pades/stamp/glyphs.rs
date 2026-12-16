// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Base-font glyph metrics, text representability, and PDF literal escaping.

/// Font units per em in the metrics below.
pub(super) const UNITS_PER_EM: f64 = 1000.0;
/// The base font the metrics below belong to.
pub(in super::super) const BASE_FONT: &str = "Helvetica-Bold";

/// A glyph of the base font: its advance and outline box, in font units.
#[derive(Debug, Clone, Copy)]
struct Glyph {
    advance: f64,
    left: f64,
    bottom: f64,
    right: f64,
    top: f64,
}

/// The outline bottom of a glyph standing on the baseline.
const ON_BASELINE: f64 = 0.0;
/// The outline top of a flat capital.
const CAPITAL_TOP: f64 = 719.7;
/// The overshoot a round capital reaches below the baseline.
const ROUND_BOTTOM: f64 = -20.0;
/// The overshoot a round capital reaches above the capital height.
const ROUND_TOP: f64 = 741.7;

/// The band's text sits on the axis of a line of capitals' outline, the
/// round ones' overshoot included: the axis of the Swedish and English
/// bands, applied to every band whatever letters it carries.
pub(super) const BAND_TEXT_MID_Y: f64 = f64::midpoint(ROUND_BOTTOM, ROUND_TOP);

const SPACE: Glyph = Glyph {
    advance: 277.8,
    left: 0.0,
    bottom: 0.0,
    right: 0.0,
    top: 0.0,
};
const LETTER_A: Glyph = Glyph {
    advance: 722.2,
    left: 25.4,
    bottom: ON_BASELINE,
    right: 707.0,
    top: CAPITAL_TOP,
};
const LETTER_C: Glyph = Glyph {
    advance: 722.2,
    left: 44.9,
    bottom: ROUND_BOTTOM,
    right: 685.1,
    top: 733.4,
};
const LETTER_D: Glyph = Glyph {
    advance: 722.2,
    left: 76.2,
    bottom: ON_BASELINE,
    right: 685.1,
    top: CAPITAL_TOP,
};
const LETTER_E: Glyph = Glyph {
    advance: 667.0,
    left: 80.6,
    bottom: ON_BASELINE,
    right: 626.0,
    top: CAPITAL_TOP,
};
const LETTER_G: Glyph = Glyph {
    advance: 777.8,
    left: 41.5,
    bottom: -19.0,
    right: 710.4,
    top: 738.3,
};
const LETTER_H: Glyph = Glyph {
    advance: 722.2,
    left: 75.2,
    bottom: ON_BASELINE,
    right: 654.8,
    top: CAPITAL_TOP,
};
const LETTER_I: Glyph = Glyph {
    advance: 277.8,
    left: 64.5,
    bottom: ON_BASELINE,
    right: 213.9,
    top: CAPITAL_TOP,
};
const LETTER_J: Glyph = Glyph {
    advance: 556.2,
    left: 22.0,
    bottom: -17.6,
    right: 483.4,
    top: CAPITAL_TOP,
};
const LETTER_K: Glyph = Glyph {
    advance: 722.2,
    left: 78.6,
    bottom: ON_BASELINE,
    right: 713.9,
    top: CAPITAL_TOP,
};
const LETTER_L: Glyph = Glyph {
    advance: 610.8,
    left: 76.2,
    bottom: ON_BASELINE,
    right: 583.0,
    top: CAPITAL_TOP,
};
const LETTER_M: Glyph = Glyph {
    advance: 833.0,
    left: 73.7,
    bottom: ON_BASELINE,
    right: 769.5,
    top: CAPITAL_TOP,
};
const LETTER_N: Glyph = Glyph {
    advance: 722.2,
    left: 73.7,
    bottom: ON_BASELINE,
    right: 658.2,
    top: CAPITAL_TOP,
};
const LETTER_O: Glyph = Glyph {
    advance: 777.8,
    left: 49.3,
    bottom: ROUND_BOTTOM,
    right: 739.3,
    top: ROUND_TOP,
};
const LETTER_R: Glyph = Glyph {
    advance: 722.2,
    left: 79.6,
    bottom: ON_BASELINE,
    right: 680.2,
    top: CAPITAL_TOP,
};
const LETTER_S: Glyph = Glyph {
    advance: 667.0,
    left: 41.5,
    bottom: -18.6,
    right: 631.8,
    top: 740.7,
};
const LETTER_T: Glyph = Glyph {
    advance: 610.8,
    left: 16.1,
    bottom: ON_BASELINE,
    right: 599.1,
    top: CAPITAL_TOP,
};
const LETTER_U: Glyph = Glyph {
    advance: 722.2,
    left: 76.2,
    bottom: -18.6,
    right: 654.8,
    top: CAPITAL_TOP,
};
const LETTER_A_DIAERESIS: Glyph = Glyph {
    advance: 722.2,
    left: 25.4,
    bottom: ON_BASELINE,
    right: 707.0,
    top: 902.3,
};
const LETTER_O_DIAERESIS: Glyph = Glyph {
    advance: 777.8,
    left: 49.3,
    bottom: ROUND_BOTTOM,
    right: 739.3,
    top: 924.3,
};

/// A with diaeresis, and its `WinAnsiEncoding` byte as an octal escape.
const A_DIAERESIS: char = '\u{00C4}';
#[cfg(test)]
pub(super) const A_DIAERESIS_LITERAL: &str = "\\304";
#[cfg(not(test))]
const A_DIAERESIS_LITERAL: &str = "\\304";
/// O with diaeresis, and its `WinAnsiEncoding` byte as an octal escape.
const O_DIAERESIS: char = '\u{00D6}';
#[cfg(test)]
pub(super) const O_DIAERESIS_LITERAL: &str = "\\326";
#[cfg(not(test))]
const O_DIAERESIS_LITERAL: &str = "\\326";

/// The glyph of one character the mark's texts are made of.
const fn glyph(character: char) -> Option<Glyph> {
    Some(match character {
        ' ' => SPACE,
        'A' => LETTER_A,
        'C' => LETTER_C,
        'D' => LETTER_D,
        'E' => LETTER_E,
        'G' => LETTER_G,
        'H' => LETTER_H,
        'I' => LETTER_I,
        'J' => LETTER_J,
        'K' => LETTER_K,
        'L' => LETTER_L,
        'M' => LETTER_M,
        'N' => LETTER_N,
        'O' => LETTER_O,
        'R' => LETTER_R,
        'S' => LETTER_S,
        'T' => LETTER_T,
        'U' => LETTER_U,
        A_DIAERESIS => LETTER_A_DIAERESIS,
        O_DIAERESIS => LETTER_O_DIAERESIS,
        _ => return None,
    })
}

/// The fixed bits of a two-byte UTF-8 lead and the bits it carries.
const TWO_BYTE_LEAD_MASK: u8 = 0b1110_0000;
const TWO_BYTE_LEAD: u8 = 0b1100_0000;
const TWO_BYTE_LEAD_BITS: u8 = 0b0001_1111;
/// The fixed bits of a UTF-8 trail byte and the bits it carries.
const TRAIL_MASK: u8 = 0b1100_0000;
const TRAIL: u8 = 0b1000_0000;
const TRAIL_BITS: u8 = 0b0011_1111;
const TRAIL_BIT_COUNT: u32 = 6;

/// Whether every character of `text` has a glyph and a literal, judged
/// when the texts are built so a text outside the set does not compile.
/// Only ASCII and two-byte sequences can name a glyph, so any other lead
/// byte refuses the text.
pub(super) const fn representable(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let character = if byte.is_ascii() {
            byte as char
        } else if byte & TWO_BYTE_LEAD_MASK == TWO_BYTE_LEAD
            && index + 1 < bytes.len()
            && bytes[index + 1] & TRAIL_MASK == TRAIL
        {
            // Two-byte UTF-8: five bits of the lead, six of the trail.
            let lead = (byte & TWO_BYTE_LEAD_BITS) as u32;
            let trail = (bytes[index + 1] & TRAIL_BITS) as u32;
            index += 1;
            match char::from_u32((lead << TRAIL_BIT_COUNT) | trail) {
                Some(character) => character,
                None => return false,
            }
        } else {
            return false;
        };
        if glyph(character).is_none() {
            return false;
        }
        index += 1;
    }
    true
}

/// The glyph outline box of one line of text, in font units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Bounds {
    pub(super) min_x: f64,
    pub(super) min_y: f64,
    pub(super) max_x: f64,
    pub(super) max_y: f64,
}

impl Bounds {
    /// The box of `text`: from the first glyph's left edge to the last
    /// glyph's right edge, as tall as its tallest and deepest glyphs.
    pub(super) fn of(text: &str) -> Self {
        let glyphs: Vec<Glyph> = text.chars().filter_map(glyph).collect();
        let Some((first, rest)) = glyphs.split_first() else {
            return Self {
                min_x: 0.0,
                min_y: 0.0,
                max_x: 0.0,
                max_y: 0.0,
            };
        };
        let last = rest.last().unwrap_or(first);
        let before_last: f64 = glyphs[..glyphs.len() - 1]
            .iter()
            .map(|glyph| glyph.advance)
            .sum();
        Self {
            min_x: first.left,
            min_y: glyphs
                .iter()
                .map(|glyph| glyph.bottom)
                .fold(f64::INFINITY, f64::min),
            max_x: before_last + last.right,
            max_y: glyphs
                .iter()
                .map(|glyph| glyph.top)
                .fold(f64::NEG_INFINITY, f64::max),
        }
    }

    pub(super) const fn width(self) -> f64 {
        self.max_x - self.min_x
    }

    pub(super) const fn mid_x(self) -> f64 {
        f64::midpoint(self.min_x, self.max_x)
    }

    pub(super) const fn scaled(self, size: f64) -> Self {
        let factor = size / UNITS_PER_EM;
        Self {
            min_x: self.min_x * factor,
            min_y: self.min_y * factor,
            max_x: self.max_x * factor,
            max_y: self.max_y * factor,
        }
    }
}

/// The advance of one character of the mark's texts, in font units.
pub(super) fn advance(character: char) -> f64 {
    glyph(character).map_or(0.0, |glyph| glyph.advance)
}

/// One character of the mark's texts as a PDF literal under
/// `WinAnsiEncoding`: the texts hold only ASCII capitals, spaces, and the
/// two diaereses, as judged when they are built.
pub(super) fn literal(character: char) -> String {
    match character {
        '(' | ')' | '\\' => format!("\\{character}"),
        A_DIAERESIS => A_DIAERESIS_LITERAL.to_owned(),
        O_DIAERESIS => O_DIAERESIS_LITERAL.to_owned(),
        other => other.to_string(),
    }
}
