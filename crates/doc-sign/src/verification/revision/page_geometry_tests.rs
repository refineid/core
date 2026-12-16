// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PdfIndex, PdfObjectReference, Snapshot, fits_in_page};

#[test]
fn the_visible_page_box_is_the_crop_box_clipped_to_the_media_box() {
    let pdf = crate::testkit::incremental_update(
        &crate::testkit::minimal_pdf(),
        &[(
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /CropBox [0 0 100 50] >>",
        )],
    );
    let index = PdfIndex::parse(&pdf).expect("indexes");
    let view = Snapshot::new(&index).expect("a view");
    let page = PdfObjectReference {
        number: 3,
        generation: 0,
    };
    let visible = view.visible_page_box(page).expect("a visible box");
    assert_eq!(visible, [0.0, 100.0, 0.0, 50.0]);
    assert!(fits_in_page([0.0, 0.0, 20.0, 20.0], visible));
    assert!(
        !fits_in_page([0.0, 0.0, 100.0, 50.0], visible),
        "the crop box is the page a viewer shows"
    );
}

#[test]
fn a_page_without_a_crop_box_shows_its_media_box() {
    let pdf = crate::testkit::minimal_pdf();
    let index = PdfIndex::parse(&pdf).expect("indexes");
    let view = Snapshot::new(&index).expect("a view");
    let page = PdfObjectReference {
        number: 3,
        generation: 0,
    };
    assert_eq!(view.visible_page_box(page), Some([0.0, 200.0, 0.0, 200.0]));
}
