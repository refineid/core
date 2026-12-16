// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Conservative content-stream interpreter for bounding page ink.

use super::super::index::{PdfIndex, PdfValueParser};
use super::STACK_LIMIT;
use super::lex::{Operand, Token, Tokens};
use super::pdf::{inherited_resources, numbers_in, trim, xobject_body};

/// How light a fill may be and still count as ink, as a luminance
/// share, so that a page-sized white background does not occupy the
/// whole page.
const INK_LUMINANCE: f64 = 0.95;

/// Text width allowed per shown byte, in em - above any common font's
/// average, so an estimated line never ends before the printed one.
const TEXT_EM_PER_BYTE: f64 = 0.6;

/// Interpreting more operators than this is not a page either.
const OPERATOR_LIMIT: usize = 200_000;

/// More occupied regions than this and the search would cost more than
/// it is worth; give up and let the corner fallback answer.
const REGION_LIMIT: usize = 4_096;

/// A PDF transformation matrix `[a b c d e f]`.
#[derive(Clone, Copy)]
struct Matrix {
    a: f64,
    b: f64,
    c: f64,
    d: f64,
    e: f64,
    f: f64,
}

impl Matrix {
    const IDENTITY: Self = Self {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        e: 0.0,
        f: 0.0,
    };

    const fn translation(tx: f64, ty: f64) -> Self {
        Self {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            e: tx,
            f: ty,
        }
    }

    const fn from_numbers(numbers: [f64; 6]) -> Self {
        Self {
            a: numbers[0],
            b: numbers[1],
            c: numbers[2],
            d: numbers[3],
            e: numbers[4],
            f: numbers[5],
        }
    }

    /// The matrix applying `self` first and `after` second.
    fn then(self, after: Self) -> Self {
        Self {
            a: self.a.mul_add(after.a, self.b * after.c),
            b: self.a.mul_add(after.b, self.b * after.d),
            c: self.c.mul_add(after.a, self.d * after.c),
            d: self.c.mul_add(after.b, self.d * after.d),
            e: self.e.mul_add(after.a, self.f * after.c) + after.e,
            f: self.e.mul_add(after.b, self.f * after.d) + after.f,
        }
    }

    fn apply(self, x: f64, y: f64) -> (f64, f64) {
        (
            self.a.mul_add(x, self.c * y) + self.e,
            self.b.mul_add(x, self.d * y) + self.f,
        )
    }
}

/// Interprets a page's content just far enough to bound its ink.
pub(super) struct Interpreter<'a> {
    index: &'a PdfIndex<'a>,
    page: &'a [u8],
    /// Page resources, resolved on the first `Do` and kept.
    resources: Option<Vec<u8>>,
    resources_resolved: bool,
    matrix: Matrix,
    saved: Vec<Matrix>,
    /// Device-space bound of the path being built, if any.
    path: Option<[f64; 4]>,
    line_width: f64,
    fill_is_ink: bool,
    stroke_is_ink: bool,
    text_matrix: Matrix,
    line_matrix: Matrix,
    font_size: f64,
    leading: f64,
    occupied: Vec<[f64; 4]>,
}

impl<'a> Interpreter<'a> {
    pub(super) const fn new(index: &'a PdfIndex<'a>, page: &'a [u8]) -> Self {
        Self {
            index,
            page,
            resources: None,
            resources_resolved: false,
            matrix: Matrix::IDENTITY,
            saved: Vec::new(),
            path: None,
            line_width: 1.0,
            fill_is_ink: true,
            stroke_is_ink: true,
            text_matrix: Matrix::IDENTITY,
            line_matrix: Matrix::IDENTITY,
            font_size: 0.0,
            leading: 0.0,
            occupied: Vec::new(),
        }
    }

    /// Every box the content may have inked, or `None` when the
    /// content cannot be interpreted conservatively.
    pub(super) fn run(&mut self, content: &[u8]) -> Option<Vec<[f64; 4]>> {
        let mut tokens = Tokens::new(content);
        let mut operands: Vec<Operand> = Vec::new();
        for _ in 0..OPERATOR_LIMIT {
            match tokens.next()? {
                Token::End => return Some(core::mem::take(&mut self.occupied)),
                Token::Operand(operand) => {
                    if operands.len() >= STACK_LIMIT {
                        return None;
                    }
                    operands.push(operand);
                }
                Token::Operator(name) => {
                    self.operate(&name, &operands)?;
                    operands.clear();
                }
            }
            if self.occupied.len() > REGION_LIMIT {
                return None;
            }
        }
        None
    }

    fn operate(&mut self, name: &[u8], operands: &[Operand]) -> Option<()> {
        match name {
            b"q" => {
                if self.saved.len() >= STACK_LIMIT {
                    return None;
                }
                self.saved.push(self.matrix);
            }
            b"Q" => self.matrix = self.saved.pop()?,
            b"cm" => {
                self.matrix = Matrix::from_numbers(numbers::<6>(operands)?).then(self.matrix);
            }
            b"w" => self.line_width = numbers::<1>(operands)?[0].abs(),
            b"g" => self.fill_is_ink = numbers::<1>(operands)?[0] < INK_LUMINANCE,
            b"G" => self.stroke_is_ink = numbers::<1>(operands)?[0] < INK_LUMINANCE,
            b"rg" => self.fill_is_ink = rgb_is_ink(numbers::<3>(operands)?),
            b"RG" => self.stroke_is_ink = rgb_is_ink(numbers::<3>(operands)?),
            b"k" => self.fill_is_ink = cmyk_is_ink(numbers::<4>(operands)?),
            b"K" => self.stroke_is_ink = cmyk_is_ink(numbers::<4>(operands)?),
            // A colour this module cannot read must be assumed dark.
            b"cs" | b"sc" | b"scn" => self.fill_is_ink = true,
            b"CS" | b"SC" | b"SCN" => self.stroke_is_ink = true,
            b"m" | b"l" => {
                let [x, y] = numbers::<2>(operands)?;
                self.extend_path(&[[x, y]]);
            }
            b"c" => {
                let [x1, y1, x2, y2, x3, y3] = numbers::<6>(operands)?;
                self.extend_path(&[[x1, y1], [x2, y2], [x3, y3]]);
            }
            b"v" | b"y" => {
                let [x1, y1, x2, y2] = numbers::<4>(operands)?;
                self.extend_path(&[[x1, y1], [x2, y2]]);
            }
            b"re" => {
                let [x, y, width, height] = numbers::<4>(operands)?;
                self.extend_path(&[
                    [x, y],
                    [x + width, y],
                    [x, y + height],
                    [x + width, y + height],
                ]);
            }
            b"n" => self.path = None,
            b"f" | b"F" | b"f*" => self.paint(self.fill_is_ink, 0.0),
            b"S" | b"s" => self.paint(self.stroke_is_ink, self.line_width),
            b"B" | b"B*" | b"b" | b"b*" => {
                self.paint(self.fill_is_ink || self.stroke_is_ink, self.line_width);
            }
            b"BT" => {
                self.text_matrix = Matrix::IDENTITY;
                self.line_matrix = Matrix::IDENTITY;
            }
            b"TL" => self.leading = numbers::<1>(operands)?[0],
            b"Tf" => self.font_size = numbers::<1>(operands)?[0].abs(),
            b"Tm" => {
                self.line_matrix = Matrix::from_numbers(numbers::<6>(operands)?);
                self.text_matrix = self.line_matrix;
            }
            b"Td" => {
                let [tx, ty] = numbers::<2>(operands)?;
                self.next_line(tx, ty);
            }
            b"TD" => {
                let [tx, ty] = numbers::<2>(operands)?;
                self.leading = -ty;
                self.next_line(tx, ty);
            }
            b"T*" => self.next_line(0.0, -self.leading),
            b"Tj" => self.show_text(last_text(operands)?),
            b"'" | b"\"" => {
                self.next_line(0.0, -self.leading);
                self.show_text(last_text(operands)?);
            }
            b"TJ" => {
                let Some(Operand::Array(elements)) = operands.last() else {
                    return None;
                };
                let bytes = elements
                    .iter()
                    .map(|element| match element {
                        Operand::Text(count) => *count,
                        _ => 0,
                    })
                    .sum();
                self.show_text(bytes);
            }
            b"Do" => {
                let Some(Operand::Name(xobject)) = operands.last() else {
                    return None;
                };
                let placed = self.xobject_box(&xobject.clone())?;
                self.occupied.push(placed);
            }
            b"h" | b"W" | b"W*" | b"ET" | b"Tc" | b"Tw" | b"Tz" | b"Tr" | b"Ts" | b"gs" | b"ri"
            | b"i" | b"j" | b"J" | b"M" | b"d" | b"d0" | b"d1" | b"BMC" | b"BDC" | b"EMC"
            | b"MP" | b"DP" | b"BX" | b"EX" => {}
            // Shadings and inline images paint where only rendering
            // can say; reading past them would mistake ink for paper.
            _ => return None,
        }
        Some(())
    }

    /// Widen the pending path bound by these user-space points.
    fn extend_path(&mut self, points: &[[f64; 2]]) {
        for &[x, y] in points {
            let (device_x, device_y) = self.matrix.apply(x, y);
            let bound = self
                .path
                .get_or_insert([device_x, device_y, device_x, device_y]);
            bound[0] = bound[0].min(device_x);
            bound[1] = bound[1].min(device_y);
            bound[2] = bound[2].max(device_x);
            bound[3] = bound[3].max(device_y);
        }
    }

    /// Commit the pending path as occupied, when it lands ink.
    fn paint(&mut self, is_ink: bool, pad: f64) {
        if let Some([x0, y0, x1, y1]) = self.path.take()
            && is_ink
        {
            self.occupied.push([x0 - pad, y0 - pad, x1 + pad, y1 + pad]);
        }
    }

    /// Move the text and line matrices to the next line's start.
    fn next_line(&mut self, tx: f64, ty: f64) {
        self.line_matrix = Matrix::translation(tx, ty).then(self.line_matrix);
        self.text_matrix = self.line_matrix;
    }

    /// Commit an over-wide bound for `bytes` shown glyphs and advance.
    fn show_text(&mut self, bytes: usize) {
        let count = u32::try_from(bytes.min(1 << 20)).map_or(f64::INFINITY, f64::from);
        let width = TEXT_EM_PER_BYTE * self.font_size * count;
        if width > 0.0 && self.fill_is_ink {
            let placed = self.text_matrix.then(self.matrix);
            let corners = [
                (0.0, -0.25 * self.font_size),
                (width, -0.25 * self.font_size),
                (0.0, self.font_size),
                (width, self.font_size),
            ];
            let mut bound: Option<[f64; 4]> = None;
            for (x, y) in corners {
                let (device_x, device_y) = placed.apply(x, y);
                let bound = bound.get_or_insert([device_x, device_y, device_x, device_y]);
                bound[0] = bound[0].min(device_x);
                bound[1] = bound[1].min(device_y);
                bound[2] = bound[2].max(device_x);
                bound[3] = bound[3].max(device_y);
            }
            if let Some(bound) = bound {
                self.occupied.push(bound);
            }
        }
        self.text_matrix = Matrix::translation(width, 0.0).then(self.text_matrix);
    }

    /// The device-space extent of a placed image or form, or `None`
    /// when the object cannot be found or read.
    fn xobject_box(&mut self, name: &[u8]) -> Option<[f64; 4]> {
        if !self.resources_resolved {
            self.resources = inherited_resources(self.index, self.page);
            self.resources_resolved = true;
        }
        let resources = self.resources.as_deref()?;
        let body = xobject_body(self.index, resources, name)?;
        let mut parser = PdfValueParser::new(&body);
        parser.skip_trivia();
        let dictionary = parser.dictionary(1).ok()?;
        let subtype_entry = dictionary.entry(b"Subtype").ok()??;
        let subtype = trim(&body[subtype_entry.value.clone()]);
        let (corners_box, placement) = if subtype == b"/Image" {
            // An image is drawn into the unit square.
            ([0.0, 0.0, 1.0, 1.0], self.matrix)
        } else if subtype == b"/Form" {
            let bbox_entry = dictionary.entry(b"BBox").ok()??;
            let numbers = numbers_in(&body[bbox_entry.value.clone()])?;
            let &[x0, y0, x1, y1] = numbers.as_slice() else {
                return None;
            };
            let form_matrix = match dictionary.entry(b"Matrix").ok()? {
                Some(entry) => {
                    let numbers = numbers_in(&body[entry.value.clone()])?;
                    let entries: [f64; 6] = numbers.as_slice().try_into().ok()?;
                    Matrix::from_numbers(entries)
                }
                None => Matrix::IDENTITY,
            };
            ([x0, y0, x1, y1], form_matrix.then(self.matrix))
        } else {
            return None;
        };
        let [x0, y0, x1, y1] = corners_box;
        let mut bound: Option<[f64; 4]> = None;
        for (x, y) in [(x0, y0), (x1, y0), (x0, y1), (x1, y1)] {
            let (device_x, device_y) = placement.apply(x, y);
            let bound = bound.get_or_insert([device_x, device_y, device_x, device_y]);
            bound[0] = bound[0].min(device_x);
            bound[1] = bound[1].min(device_y);
            bound[2] = bound[2].max(device_x);
            bound[3] = bound[3].max(device_y);
        }
        bound
    }
}

/// Whether an RGB fill is dark enough to read as ink.
fn rgb_is_ink([red, green, blue]: [f64; 3]) -> bool {
    let luminance = 0.299_f64.mul_add(red, 0.587_f64.mul_add(green, 0.114 * blue));
    luminance < INK_LUMINANCE
}

/// Whether a CMYK fill is dark enough to read as ink.
fn cmyk_is_ink([cyan, magenta, yellow, key]: [f64; 4]) -> bool {
    let ink = 0.299_f64.mul_add(cyan, 0.587_f64.mul_add(magenta, 0.114 * yellow));
    (1.0 - key) * (1.0 - ink) < INK_LUMINANCE
}

/// The last `N` operands as numbers.
fn numbers<const N: usize>(operands: &[Operand]) -> Option<[f64; N]> {
    let tail = operands.len().checked_sub(N)?;
    let mut out = [0.0; N];
    for (slot, operand) in out.iter_mut().zip(&operands[tail..]) {
        let Operand::Number(value) = operand else {
            return None;
        };
        *slot = *value;
    }
    Some(out)
}

/// The last operand's shown-string byte count.
fn last_text(operands: &[Operand]) -> Option<usize> {
    match operands.last()? {
        Operand::Text(count) => Some(*count),
        _ => None,
    }
}
