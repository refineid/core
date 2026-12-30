// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Conservative content-stream interpreter for bounding page ink.

use super::super::index::{PdfIndex, PdfValueParser};
use super::STACK_LIMIT;
use super::lex::{Operand, Token, Tokens};
use super::pdf::{inherited_resources, numbers_in, trim, xobject_body};
use crate::pdf_geometry::{Corners, Rectangle};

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

/// ISO 32000-1 sections 8.3 and 8.6. Device colour components and
/// transformation operands appear in this order in the content stream.
const MATRIX_OPERANDS: usize = 6;
const RGB_COMPONENTS: usize = 3;
const CMYK_COMPONENTS: usize = 4;
const ORIGIN: f64 = 0.0;
const UNIT: f64 = 1.0;
const UNIT_SQUARE: Corners = [ORIGIN, ORIGIN, UNIT, UNIT];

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
            e: tx,
            f: ty,
            ..Self::IDENTITY
        }
    }

    const fn from_numbers([a, b, c, d, e, f]: [f64; MATRIX_OPERANDS]) -> Self {
        Self { a, b, c, d, e, f }
    }

    fn extend(self, bound: &mut Option<Rectangle>, x: f64, y: f64) -> Option<()> {
        let (x, y) = self.apply(x, y);
        if let Some(rect) = bound {
            rect.include(x, y)?;
        } else {
            *bound = Some(Rectangle::from_corners([x, y, x, y])?);
        }
        Some(())
    }

    fn bounds(self, [x0, y0, x1, y1]: Corners) -> Option<Rectangle> {
        let mut bound = None;
        for (x, y) in [(x0, y0), (x1, y0), (x0, y1), (x1, y1)] {
            self.extend(&mut bound, x, y)?;
        }
        bound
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

/// Graphics parameters restored together by q/Q (ISO 32000-1 section 8.4).
/// The current path and text matrices are outside the saved state.
#[derive(Clone, Copy)]
struct GraphicsState {
    matrix: Matrix,
    line_width: f64,
    fill_is_ink: bool,
    stroke_is_ink: bool,
    font_size: f64,
    leading: f64,
}

impl GraphicsState {
    const INITIAL: Self = Self {
        matrix: Matrix::IDENTITY,
        line_width: 1.0,
        fill_is_ink: true,
        stroke_is_ink: true,
        font_size: 0.0,
        leading: 0.0,
    };
}

/// Interprets a page's content just far enough to bound its ink.
pub(super) struct Interpreter<'a> {
    index: &'a PdfIndex<'a>,
    page: &'a [u8],
    resources: Option<Vec<u8>>,
    resources_resolved: bool,
    state: GraphicsState,
    saved: Vec<GraphicsState>,
    path: Option<Rectangle>,
    text_matrix: Matrix,
    line_matrix: Matrix,
    occupied: Vec<Rectangle>,
}

impl<'a> Interpreter<'a> {
    pub(super) const fn new(index: &'a PdfIndex<'a>, page: &'a [u8]) -> Self {
        Self {
            index,
            page,
            resources: None,
            resources_resolved: false,
            state: GraphicsState::INITIAL,
            saved: Vec::new(),
            path: None,
            text_matrix: Matrix::IDENTITY,
            line_matrix: Matrix::IDENTITY,
            occupied: Vec::new(),
        }
    }

    /// Every box the content may have inked, or `None` when the
    /// content cannot be interpreted conservatively.
    pub(super) fn run(&mut self, content: &[u8]) -> Option<Vec<Rectangle>> {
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
                self.saved.push(self.state);
            }
            b"Q" => self.state = self.saved.pop()?,
            b"cm" => {
                self.state.matrix =
                    Matrix::from_numbers(numbers(operands)?).then(self.state.matrix);
            }
            b"w" => self.state.line_width = numbers::<1>(operands)?[0].abs(),
            b"g" => self.state.fill_is_ink = numbers::<1>(operands)?[0] < INK_LUMINANCE,
            b"G" => self.state.stroke_is_ink = numbers::<1>(operands)?[0] < INK_LUMINANCE,
            b"rg" => self.state.fill_is_ink = rgb_is_ink(numbers(operands)?),
            b"RG" => self.state.stroke_is_ink = rgb_is_ink(numbers(operands)?),
            b"k" => self.state.fill_is_ink = cmyk_is_ink(numbers(operands)?),
            b"K" => self.state.stroke_is_ink = cmyk_is_ink(numbers(operands)?),
            // A colour this module cannot read must be assumed dark.
            b"cs" | b"sc" | b"scn" => self.state.fill_is_ink = true,
            b"CS" | b"SC" | b"SCN" => self.state.stroke_is_ink = true,
            b"m" | b"l" => {
                let [x, y] = numbers(operands)?;
                self.state.matrix.extend(&mut self.path, x, y)?;
            }
            b"c" => {
                let [x1, y1, x2, y2, x3, y3] = numbers(operands)?;
                self.extend_path(&[(x1, y1), (x2, y2), (x3, y3)])?;
            }
            b"v" | b"y" => {
                let [x1, y1, x2, y2] = numbers(operands)?;
                self.extend_path(&[(x1, y1), (x2, y2)])?;
            }
            b"re" => {
                let [x, y, width, height] = numbers(operands)?;
                self.extend_path(&[
                    (x, y),
                    (x + width, y),
                    (x, y + height),
                    (x + width, y + height),
                ])?;
            }
            b"n" => self.path = None,
            b"f" | b"F" | b"f*" => self.paint(self.state.fill_is_ink, None)?,
            b"S" | b"s" => self.paint(self.state.stroke_is_ink, Some(self.state.line_width))?,
            b"B" | b"B*" | b"b" | b"b*" => {
                self.paint(
                    self.state.fill_is_ink || self.state.stroke_is_ink,
                    Some(self.state.line_width),
                )?;
            }
            b"BT" => {
                self.text_matrix = Matrix::IDENTITY;
                self.line_matrix = Matrix::IDENTITY;
            }
            b"TL" => self.state.leading = numbers::<1>(operands)?[0],
            b"Tf" => self.state.font_size = numbers::<1>(operands)?[0].abs(),
            b"Tm" => {
                self.line_matrix = Matrix::from_numbers(numbers(operands)?);
                self.text_matrix = self.line_matrix;
            }
            b"Td" => {
                let [tx, ty] = numbers(operands)?;
                self.next_line(tx, ty);
            }
            b"TD" => {
                let [tx, ty] = numbers(operands)?;
                self.state.leading = -ty;
                self.next_line(tx, ty);
            }
            b"T*" => self.next_line(ORIGIN, -self.state.leading),
            b"Tj" => self.show_text(last_text(operands)?)?,
            b"'" | b"\"" => {
                self.next_line(ORIGIN, -self.state.leading);
                self.show_text(last_text(operands)?)?;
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
                self.show_text(bytes)?;
            }
            b"Do" => {
                let Some(Operand::Name(xobject)) = operands.last() else {
                    return None;
                };
                let placed = self.xobject_box(xobject)?;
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
    fn extend_path(&mut self, points: &[(f64, f64)]) -> Option<()> {
        for &(x, y) in points {
            self.state.matrix.extend(&mut self.path, x, y)?;
        }
        Some(())
    }

    fn paint(&mut self, is_ink: bool, stroke_width: Option<f64>) -> Option<()> {
        if let Some(path) = self.path.take()
            && is_ink
        {
            let Some(pad) = stroke_width else {
                self.occupied.push(path);
                return Some(());
            };
            let [x0, y0, x1, y1] = path.corners();
            self.occupied.push(Rectangle::from_corners([
                x0 - pad,
                y0 - pad,
                x1 + pad,
                y1 + pad,
            ])?);
        }
        Some(())
    }

    /// Move the text and line matrices to the next line's start.
    fn next_line(&mut self, tx: f64, ty: f64) {
        self.line_matrix = Matrix::translation(tx, ty).then(self.line_matrix);
        self.text_matrix = self.line_matrix;
    }

    /// Commit an over-wide bound for `bytes` shown glyphs and advance.
    fn show_text(&mut self, bytes: usize) -> Option<()> {
        // Allow a quarter em for descenders below the text baseline.
        const DESCENT_EM: f64 = 0.25;
        let count = f64::from(u32::try_from(bytes).ok()?);
        let width = TEXT_EM_PER_BYTE * self.state.font_size * count;
        if width.is_normal() && width.is_sign_positive() && self.state.fill_is_ink {
            let placed = self.text_matrix.then(self.state.matrix);
            let descent = DESCENT_EM * self.state.font_size;
            self.occupied
                .push(placed.bounds([ORIGIN, -descent, width, self.state.font_size])?);
        }
        self.text_matrix = Matrix::translation(width, ORIGIN).then(self.text_matrix);
        Some(())
    }

    /// The device-space extent of a placed image or form, or `None`
    /// when the object cannot be found or read.
    fn xobject_box(&mut self, name: &[u8]) -> Option<Rectangle> {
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
            (UNIT_SQUARE, self.state.matrix)
        } else if subtype == b"/Form" {
            let bbox_entry = dictionary.entry(b"BBox").ok()??;
            let numbers = numbers_in(&body[bbox_entry.value.clone()])?;
            let &[x0, y0, x1, y1] = numbers.as_slice() else {
                return None;
            };
            let form_matrix = match dictionary.entry(b"Matrix").ok()? {
                Some(entry) => {
                    let numbers = numbers_in(&body[entry.value.clone()])?;
                    let entries = numbers.as_slice().try_into().ok()?;
                    Matrix::from_numbers(entries)
                }
                None => Matrix::IDENTITY,
            };
            ([x0, y0, x1, y1], form_matrix.then(self.state.matrix))
        } else {
            return None;
        };
        placement.bounds(corners_box)
    }
}

/// ITU-R BT.601 luma coefficients for red, green and blue.
fn luminance([red, green, blue]: [f64; RGB_COMPONENTS]) -> f64 {
    const RED: f64 = 0.299;
    const GREEN: f64 = 0.587;
    const BLUE: f64 = 0.114;
    RED.mul_add(red, GREEN.mul_add(green, BLUE * blue))
}

fn rgb_is_ink(rgb: [f64; RGB_COMPONENTS]) -> bool {
    luminance(rgb) < INK_LUMINANCE
}

fn cmyk_is_ink([cyan, magenta, yellow, key]: [f64; CMYK_COMPONENTS]) -> bool {
    (UNIT - key) * (UNIT - luminance([cyan, magenta, yellow])) < INK_LUMINANCE
}

/// The last `N` operands as numbers.
fn numbers<const N: usize>(operands: &[Operand]) -> Option<[f64; N]> {
    let tail = operands.len().checked_sub(N)?;
    let mut out = [f64::default(); N];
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
