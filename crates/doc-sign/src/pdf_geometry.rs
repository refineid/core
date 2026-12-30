// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PDF rectangles shared by signature placement and revision checks.

/// ISO 32000-1 section 7.9.5, two diagonally opposite points in user space.
pub(crate) type Corners = [f64; RECTANGLE_COORDINATES];
const RECTANGLE_COORDINATES: usize = 4;

/// Finite, ordered bounds. A point or line can be a valid path bound.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Rectangle {
    left: f64,
    bottom: f64,
    right: f64,
    top: f64,
}

impl Rectangle {
    pub(crate) fn from_corners(corners: Corners) -> Option<Self> {
        let [x, y, other_x, other_y] = corners;
        if !corners.into_iter().all(f64::is_finite) {
            return None;
        }
        let rect = Self {
            left: x.min(other_x),
            bottom: y.min(other_y),
            right: x.max(other_x),
            top: y.max(other_y),
        };
        (rect.width().is_finite() && rect.height().is_finite() && rect.area().is_finite())
            .then_some(rect)
    }

    pub(crate) const fn corners(self) -> Corners {
        [self.left, self.bottom, self.right, self.top]
    }

    pub(crate) fn width(self) -> f64 {
        self.right - self.left
    }
    pub(crate) fn height(self) -> f64 {
        self.top - self.bottom
    }
    pub(crate) fn area(self) -> f64 {
        self.width() * self.height()
    }

    pub(crate) fn is_point(self) -> bool {
        self.left == self.right && self.bottom == self.top
    }

    pub(crate) fn has_area(self) -> bool {
        self.left < self.right && self.bottom < self.top && self.area().is_normal()
    }

    pub(crate) fn include(&mut self, x: f64, y: f64) -> Option<()> {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        *self = Self::from_corners([
            self.left.min(x),
            self.bottom.min(y),
            self.right.max(x),
            self.top.max(y),
        ])?;
        Some(())
    }

    pub(crate) fn contains(self, other: Self) -> bool {
        self.left <= other.left
            && self.right >= other.right
            && self.bottom <= other.bottom
            && self.top >= other.top
    }

    /// Even a zero-width PDF hairline occupies space when it crosses
    /// the interior of the proposed mark. Touching just an edge is fine.
    pub(crate) fn crosses_interior(self, other: Self) -> bool {
        self.left < other.right
            && self.right > other.left
            && self.bottom < other.top
            && self.top > other.bottom
    }

    pub(crate) fn intersection(self, other: Self) -> Option<Self> {
        let left = self.left.max(other.left);
        let bottom = self.bottom.max(other.bottom);
        let right = self.right.min(other.right);
        let top = self.top.min(other.top);
        (left < right && bottom < top).then_some(Self {
            left,
            bottom,
            right,
            top,
        })
    }
}

#[cfg(test)]
mod tests;
