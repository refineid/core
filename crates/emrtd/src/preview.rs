// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Presentation of decoded DG2 and DG7 copies. Never modify the source
//! image or export the display mask. Output channels are premultiplied.

use std::collections::VecDeque;

/// One decoded pixel in blue, green, red, alpha order.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bgra {
    /// Blue intensity.
    pub blue: u8,
    /// Green intensity.
    pub green: u8,
    /// Red intensity.
    pub red: u8,
    /// Opacity.
    pub alpha: u8,
}

const OPAQUE: u8 = u8::MAX;
const HALF: u8 = 128;
// Android's portrait heuristic. Only near-neutral paper connected to the
// upper or side margins can fade. Never start a fill through clothing.
const MAX_TINT: u8 = 20;
const PAPER_WHITE: u8 = 246;
const FADE_RANGE: u8 = 24;
const EDGE_RANGE: u8 = 56;
const SHADOW_LIMIT: u8 = 155;
const LOWEST_PAPER: u8 = 175;
const TOLERANCE: u8 = 12;
const INSET_DIVISOR: usize = 20;
const QUARTER: usize = 4;
const MIN_RUN: usize = 4;

fn scale(channel: u8, alpha: u8) -> u8 {
    ((u16::from(channel) * u16::from(alpha)) / u16::from(OPAQUE)) as u8
}

impl Bgra {
    fn paper(self) -> u8 {
        let min = self.red.min(self.green).min(self.blue);
        let max = self.red.max(self.green).max(self.blue);
        if self.alpha == OPAQUE && max - min <= MAX_TINT {
            min
        } else {
            0
        }
    }

    fn masked(self, alpha: u8) -> Self {
        Self {
            blue: scale(self.blue, alpha),
            green: scale(self.green, alpha),
            red: scale(self.red, alpha),
            alpha,
        }
    }

    fn ink_coverage(self) -> u8 {
        // Rec. 709 luminance coefficients, rounded to the nearest byte.
        const RED: u32 = 2126;
        const GREEN: u32 = 7152;
        const BLUE: u32 = 722;
        const UNIT: u32 = RED + GREEN + BLUE;
        let luma =
            RED * u32::from(self.red) + GREEN * u32::from(self.green) + BLUE * u32::from(self.blue);
        OPAQUE - ((luma + UNIT.midpoint(0)) / UNIT) as u8
    }
}

/// A bounded, tightly packed working copy of an opaque decoded image.
pub struct Preview<'a> {
    pixels: &'a mut [Bgra],
    width: usize,
    height: usize,
}

impl<'a> Preview<'a> {
    /// Reject incomplete rasters and already processed input.
    pub fn new(pixels: &'a mut [Bgra], width: usize, height: usize) -> Option<Self> {
        if width == 0
            || height == 0
            || width.checked_mul(height)? != pixels.len()
            || pixels.iter().any(|pixel| pixel.alpha != OPAQUE)
        {
            return None;
        }
        Some(Self {
            pixels,
            width,
            height,
        })
    }

    /// Map ink to the current text color, letting the real surface show through.
    pub fn signature(self, ink: Bgra) {
        for pixel in self.pixels {
            *pixel = ink.masked(scale(ink.alpha, pixel.ink_coverage()));
        }
    }

    fn rows(&self) -> std::ops::Range<usize> {
        self.height / INSET_DIVISOR..self.height / QUARTER
    }

    fn sample(&self, inset: usize) -> Option<u8> {
        if inset == 0 || self.height < INSET_DIVISOR {
            return None;
        }
        let median = |column: usize| {
            let mut histogram = [0usize; OPAQUE as usize + 1];
            let mut count = 0usize;
            for y in self.rows() {
                for x in column - inset..=column + inset {
                    histogram[usize::from(self.pixels[y * self.width + x].paper())] += 1;
                    count += 1;
                }
            }
            let mut mid = count.midpoint(0);
            for (tone, n) in (0..=OPAQUE).zip(histogram) {
                if mid < n {
                    return tone;
                }
                mid -= n;
            }
            0
        };
        let left = median(inset);
        let right = median(self.width - 1 - inset);
        let light = left.min(right);
        if light < LOWEST_PAPER || left.abs_diff(right) > TOLERANCE {
            return None;
        }
        Some((light - TOLERANCE).min(PAPER_WHITE))
    }

    /// Fade only edge-connected paper. Enclosed highlights survive.
    pub fn portrait(self) {
        let width = self.width;
        let inset = width / INSET_DIVISOR;
        let sampled = self.sample(inset);
        let paper = sampled.unwrap_or(PAPER_WHITE);
        let fade = if sampled.is_some() {
            EDGE_RANGE.min(paper - SHADOW_LIMIT)
        } else {
            FADE_RANGE
        };
        let mut queue = VecDeque::new();
        let visit = |i: usize, queue: &mut VecDeque<usize>, pixels: &mut [Bgra]| {
            let tone = pixels[i].paper();
            if tone <= paper - fade {
                return;
            }
            // Mark visited before enqueue. A softened edge must not open
            // a route through a contour into the face.
            let linear =
                (u16::from(paper.saturating_sub(tone)) * u16::from(OPAQUE) / u16::from(fade)) as u8;
            let alpha = if sampled.is_some() {
                scale(linear, linear)
            } else {
                linear
            };
            pixels[i] = pixels[i].masked(alpha);
            if alpha < HALF {
                queue.push_back(i);
            }
        };
        for x in 0..width {
            visit(x, &mut queue, self.pixels);
        }
        for y in 1..self.height {
            visit(y * width, &mut queue, self.pixels);
            visit((y + 1) * width - 1, &mut queue, self.pixels);
        }
        // A thin dark scanner frame can isolate a measured backdrop.
        if sampled.is_some() {
            let required = MIN_RUN.max(self.rows().len().midpoint(0) + 1);
            for x in [inset, width - 1 - inset] {
                let mut run = 0;
                for y in self.rows() {
                    let i = y * width + x;
                    run = if self.pixels[i].paper() >= paper {
                        run + 1
                    } else {
                        0
                    };
                    if run == required {
                        visit(i, &mut queue, self.pixels);
                        break;
                    }
                }
            }
        }
        while let Some(i) = queue.pop_front() {
            if i >= width {
                visit(i - width, &mut queue, self.pixels);
            }
            if i + width < self.pixels.len() {
                visit(i + width, &mut queue, self.pixels);
            }
            if !i.is_multiple_of(width) {
                visit(i - 1, &mut queue, self.pixels);
            }
            if !(i + 1).is_multiple_of(width) {
                visit(i + 1, &mut queue, self.pixels);
            }
        }
    }
}

#[cfg(test)]
mod tests;
