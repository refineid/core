// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{StampLanguage, VisibleSignature};

/// Expected square stamp side length in PDF points.
const EXPECTED_STAMP_SIDE_PT: f64 = 132.0;

#[test]
fn the_verification_mark_is_set_in_bold_in_its_own_box() {
    let rendered = VisibleSignature::verification(StampLanguage::Finnish).render();
    assert_eq!(rendered.font, "Helvetica-Bold");
    assert_eq!(rendered.side, EXPECTED_STAMP_SIDE_PT);
    let text = String::from_utf8(rendered.operators).expect("ASCII operators");
    assert!(text.contains("(TARKASTA) Tj"));
}
