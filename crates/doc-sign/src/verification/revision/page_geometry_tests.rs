// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PdfIndex, PdfObjectReference, Snapshot, fits_in_page};

const PAGE_OBJECT_NUMBER: u32 = 3;
const RECT_COORDS: usize = 4;
const CROPPED_VISIBLE_BOX: [f64; RECT_COORDS] = [0.0, 100.0, 0.0, 50.0];
const SMALL_INNER_RECT: [f64; RECT_COORDS] = [0.0, 0.0, 20.0, 20.0];
const UNCLIPPED_OUTER_RECT: [f64; RECT_COORDS] = [0.0, 0.0, 100.0, 50.0];
const DEFAULT_MEDIA_BOX: [f64; RECT_COORDS] = [0.0, 200.0, 0.0, 200.0];

#[test]
fn the_visible_page_box_is_the_crop_box_clipped_to_the_media_box() {
    let pdf = crate::testkit::incremental_update(
        &crate::testkit::minimal_pdf(),
        &[(
            PAGE_OBJECT_NUMBER,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /CropBox [0 0 100 50] >>",
        )],
    );
    let index = PdfIndex::parse(&pdf).expect("indexes");
    let view = Snapshot::new(&index).expect("a view");
    let page = PdfObjectReference {
        number: PAGE_OBJECT_NUMBER,
        generation: 0,
    };
    let visible = view.visible_page_box(page).expect("a visible box");
    assert_eq!(visible, CROPPED_VISIBLE_BOX);
    assert!(fits_in_page(SMALL_INNER_RECT, visible));
    assert!(
        !fits_in_page(UNCLIPPED_OUTER_RECT, visible),
        "the crop box is the page a viewer shows"
    );
}

#[test]
fn a_page_without_a_crop_box_shows_its_media_box() {
    let pdf = crate::testkit::minimal_pdf();
    let index = PdfIndex::parse(&pdf).expect("indexes");
    let view = Snapshot::new(&index).expect("a view");
    let page = PdfObjectReference {
        number: PAGE_OBJECT_NUMBER,
        generation: 0,
    };
    assert_eq!(view.visible_page_box(page), Some(DEFAULT_MEDIA_BOX));
}
