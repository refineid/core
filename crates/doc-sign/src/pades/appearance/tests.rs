// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{StampLanguage, VisibleSignature};

#[test]
fn the_verification_mark_is_set_in_bold_in_its_own_box() {
    let rendered = VisibleSignature::verification(StampLanguage::Finnish).render();
    assert_eq!(rendered.font, "Helvetica-Bold");
    assert_eq!(rendered.side, 132.0);
    let text = String::from_utf8(rendered.operators).expect("ASCII operators");
    assert!(text.contains("(TARKASTA) Tj"));
}
