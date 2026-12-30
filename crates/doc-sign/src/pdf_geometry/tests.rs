// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::Rectangle;

#[test]
fn only_finite_bounds_and_areas_are_accepted() {
    const OVERFLOW: [f64; super::RECTANGLE_COORDINATES] = [f64::MIN, 0.0, f64::MAX, 1.0];
    const INVALID: [f64; super::RECTANGLE_COORDINATES] = [f64::NAN, 0.0, 1.0, 1.0];
    for corners in [INVALID, OVERFLOW] {
        assert!(Rectangle::from_corners(corners).is_none());
    }
}
