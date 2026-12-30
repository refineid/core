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
// Use near-neutral paper at the margins to estimate the studio background.
const MAX_TINT: u8 = 20;
const LOWEST_PAPER: u8 = 175;
const TOLERANCE: u8 = 12;
const INSET_DIVISOR: usize = 20;
const QUARTER: usize = 4;
const MIN_RUN: usize = 4;
// A two-pixel radius reaches beyond a subsampled chroma block.
const EDGE_RADIUS: usize = 2;
// Limit contrast gain to four where there is no dark reference.
const MAX_GAIN: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Region {
    Interior,
    Edge,
    Fringe,
    Paper,
}

fn scale(channel: u8, alpha: u8) -> u8 {
    ((u16::from(channel) * u16::from(alpha)) / u16::from(OPAQUE)) as u8
}

impl Bgra {
    fn darkest(self) -> u8 {
        self.red.min(self.green).min(self.blue)
    }

    fn chroma(self) -> u8 {
        self.red.max(self.green).max(self.blue) - self.darkest()
    }

    fn paper(self) -> u8 {
        if self.chroma() <= MAX_TINT {
            self.darkest()
        } else {
            0
        }
    }

    // The scan already contains the backdrop: C = alpha*F + (1-alpha)*P.
    // Subtract the paper contribution to get premultiplied foreground.
    fn remove_paper(&mut self, paper: u8) {
        let spill = paper - scale(paper, self.alpha);
        let clean = |component: u8| component.saturating_sub(spill).min(self.alpha);
        self.red = clean(self.red);
        self.green = clean(self.green);
        self.blue = clean(self.blue);
    }

    // Ease grey transitions into the backdrop. Coloured pixels are
    // progressively less likely to be paper. The inner band accepts
    // only near-neutral pixels.
    fn matte(self, paper: u8) -> u8 {
        let pale = (paper - paper / MAX_GAIN).max(LOWEST_PAPER);
        let shade = self.darkest().saturating_sub(self.chroma());
        let delta = pale.saturating_sub(shade);
        let fade = paper / MAX_GAIN;
        (u16::from(delta.min(fade)) * u16::from(OPAQUE) / u16::from(fade)) as u8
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
        Some(light)
    }

    fn neighbors(&self, i: usize, radius: usize) -> impl Iterator<Item = usize> + '_ {
        let (x, y) = (i % self.width, i / self.width);
        let columns = x.saturating_sub(radius)..=x.saturating_add(radius).min(self.width - 1);
        let rows = y.saturating_sub(radius)..=y.saturating_add(radius).min(self.height - 1);
        rows.flat_map(move |row| columns.clone().map(move |col| row * self.width + col))
    }

    fn regions(&self, inset: usize, sampled: Option<u8>) -> Vec<Region> {
        let width = self.width;
        let paper = sampled.unwrap_or(OPAQUE) - TOLERANCE;
        let mut regions = vec![Region::Interior; self.pixels.len()];
        let mut queue = VecDeque::new();
        let mut seed = |i: usize| {
            if regions[i] == Region::Interior && self.pixels[i].paper() >= paper {
                regions[i] = Region::Paper;
                queue.push_back(i);
            }
        };
        for x in 0..width {
            seed(x);
        }
        for y in 1..self.height {
            seed(y * width);
            seed((y + 1) * width - 1);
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
                        seed(i);
                        break;
                    }
                }
            }
        }
        while let Some(i) = queue.pop_front() {
            for j in self.neighbors(i, 1) {
                if regions[j] != Region::Interior {
                    continue;
                }
                if self.pixels[j].paper() >= paper {
                    regions[j] = Region::Paper;
                    queue.push_back(j);
                } else {
                    regions[j] = Region::Edge;
                }
            }
        }
        // Thin strands can enclose flecks of the studio backdrop. Look
        // behind them only inside half the measured margin, never across
        // the whole image. Freeze the outside first so gaps cannot seed
        // another flood. Without a reliable sample, cross only a pale rim.
        queue.extend(regions.iter().enumerate().filter_map(|(i, region)| {
            (*region == Region::Edge
                && (sampled.is_some() || self.pixels[i].darkest() >= paper - paper / MAX_GAIN))
                .then_some(i)
        }));
        let reach = sampled.map_or(1, |_| inset.midpoint(0).max(1));
        for _ in 0..reach {
            for _ in 0..queue.len() {
                let Some(i) = queue.pop_front() else { break };
                for j in self.neighbors(i, 1) {
                    if regions[j] == Region::Interior {
                        regions[j] = Region::Fringe;
                        queue.push_back(j);
                    }
                }
            }
        }
        regions
    }

    fn edge_coverage(&self, i: usize, paper: u8) -> u8 {
        // Approximate solid foreground from the strongest contrast nearby.
        // Use the same channel statistic on the mixed pixel, so coloured
        // details keep their coverage. Bound the gain in flat, bright areas.
        let darkest = self
            .neighbors(i, EDGE_RADIUS)
            .map(|j| self.pixels[j].darkest())
            .min()
            .unwrap_or(paper);
        let contrast = paper.saturating_sub(darkest).max(paper / MAX_GAIN);
        let difference = paper.saturating_sub(self.pixels[i].darkest());
        let coverage = (u16::from(difference) * u16::from(OPAQUE)) / u16::from(contrast);
        // Neutral paper contributes no chroma. Even on grey paper, the
        // foreground must cover at least the observed channel spread.
        (coverage as u8).max(self.pixels[i].chroma())
    }

    // Use the untouched centre of the portrait as the anchor. Reuse
    // the region map after matting. Diagonal contact keeps fine hairs.
    fn keep_attached(&self, regions: &mut [Region], center: usize) {
        regions.fill(Region::Paper);
        regions[center] = Region::Interior;
        let mut queue = VecDeque::from([center]);
        while let Some(i) = queue.pop_front() {
            for j in self.neighbors(i, 1) {
                if regions[j] != Region::Interior && self.pixels[j].alpha != 0 {
                    regions[j] = Region::Interior;
                    queue.push_back(j);
                }
            }
        }
    }

    /// Remove edge-connected paper and unmix the thin transition around
    /// the silhouette. Enclosed highlights and opaque interiors survive.
    pub fn portrait(self) {
        let inset = self.width / INSET_DIVISOR;
        let sampled = self.sample(inset);
        let paper = sampled.unwrap_or(OPAQUE);
        let mut regions = self.regions(inset, sampled);
        // Keep all original colours intact until every edge has been sampled.
        for (i, &region) in regions.iter().enumerate() {
            self.pixels[i].alpha = match region {
                Region::Paper => 0,
                Region::Interior => OPAQUE,
                Region::Edge => self
                    .edge_coverage(i, paper)
                    .min(self.pixels[i].matte(paper)),
                Region::Fringe if self.pixels[i].chroma() <= MAX_TINT => {
                    self.pixels[i].matte(paper)
                }
                Region::Fringe => OPAQUE,
            };
        }
        // A reliable backdrop and a solid centre are both required.
        // On an uncertain scan leave the foreground alone.
        let center = self.height.midpoint(0) * self.width + self.width.midpoint(0);
        let anchored = sampled.is_some() && regions[center] == Region::Interior;
        if anchored {
            self.keep_attached(&mut regions, center);
        }
        for (pixel, region) in self.pixels.iter_mut().zip(regions) {
            if anchored && region != Region::Interior {
                pixel.alpha = 0;
            }
            if pixel.alpha != OPAQUE {
                pixel.remove_paper(paper);
            }
        }
    }
}

#[cfg(test)]
mod tests;
