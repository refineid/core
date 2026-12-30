// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::index::PdfIndex;
use super::free;

const RECT_COORDS: usize = 4;
const PAGE_OBJECT_NUMBER: u32 = 3;
const PAGE_BOX: [f64; RECT_COORDS] = [0.0, 0.0, 200.0, 200.0];
const DEFAULT_STAMP_SIDE: f64 = 128.0;
const COORD_EPSILON: f64 = 1e-9;
const ZLIB_LEVEL: u8 = 6;
const RECT_MAX_X_INDEX: usize = 2;

const LOWER_RIGHT_SPOT: [f64; RECT_COORDS] = [68.0, 4.0, 196.0, 132.0];
const ABOVE_FOOT_SPOT: [f64; RECT_COORDS] = [68.0, 58.0, 196.0, 186.0];
const ABOVE_ANNOT_SPOT: [f64; RECT_COORDS] = [68.0, 64.0, 196.0, 192.0];
const CROWDED_POCKET_SPOT: [f64; RECT_COORDS] = [119.2, 88.0, 196.0, 164.8];
const SHRUNK_STAMP_SIDE: f64 = 76.8;

/// A one-page PDF whose page dictionary carries `page_extra`, with
/// `extra_objects` numbered from four.
fn one_page_pdf(page_extra: &str, extra_objects: &[Vec<u8>]) -> Vec<u8> {
    let mut bodies = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] {page_extra} >>")
            .into_bytes(),
    ];
    bodies.extend_from_slice(extra_objects);
    let mut pdf = Vec::from("%PDF-1.7\n");
    let mut offsets = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", bodies.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
            bodies.len() + 1
        )
        .as_bytes(),
    );
    pdf
}

fn stream_object(dictionary: &str, data: &[u8]) -> Vec<u8> {
    [dictionary.as_bytes(), b"\nstream\n", data, b"\nendstream"].concat()
}

fn content_object(operators: &str) -> Vec<u8> {
    stream_object(
        &format!("<< /Length {} >>", operators.len()),
        operators.as_bytes(),
    )
}

fn free_spot(pdf: &[u8]) -> Option<[f64; RECT_COORDS]> {
    let index = PdfIndex::parse(pdf).expect("PDF indexes");
    let page = index.object_body(PAGE_OBJECT_NUMBER).expect("page object");
    free(&index, &page, PAGE_BOX, DEFAULT_STAMP_SIDE)
}

fn assert_close(actual: [f64; RECT_COORDS], expected: [f64; RECT_COORDS]) {
    for (value, wanted) in actual.iter().zip(expected) {
        assert!(
            (value - wanted).abs() < COORD_EPSILON,
            "got {actual:?}, wanted {expected:?}"
        );
    }
}

#[test]
fn a_blank_page_offers_the_lower_right_corner() {
    let pdf = one_page_pdf("", &[]);
    let spot = free_spot(&pdf).expect("a blank page has room");
    assert_close(spot, LOWER_RIGHT_SPOT);
}

#[test]
fn ink_along_the_foot_moves_the_mark_up() {
    let pdf = one_page_pdf("/Contents 4 0 R", &[content_object("0 0 200 50 re f")]);
    let spot = free_spot(&pdf).expect("the upper page is clear");
    assert_close(spot, ABOVE_FOOT_SPOT);
}

#[test]
fn a_white_background_is_paper_not_ink() {
    let pdf = one_page_pdf("/Contents 4 0 R", &[content_object("1 g 0 0 200 200 re f")]);
    let spot = free_spot(&pdf).expect("white fill occupies nothing");
    assert_close(spot, LOWER_RIGHT_SPOT);
}

#[test]
fn flate_compressed_content_is_read() {
    let operators = b"0 0 200 50 re f";
    let compressed = miniz_oxide::deflate::compress_to_vec_zlib(operators, ZLIB_LEVEL);
    let pdf = one_page_pdf(
        "/Contents 4 0 R",
        &[stream_object(
            &format!("<< /Length {} /Filter /FlateDecode >>", compressed.len()),
            &compressed,
        )],
    );
    let spot = free_spot(&pdf).expect("inflated content is interpreted");
    assert_close(spot, ABOVE_FOOT_SPOT);
}

#[test]
fn an_unknown_filter_abandons_the_search() {
    let pdf = one_page_pdf(
        "/Contents 4 0 R",
        &[stream_object("<< /Length 3 /Filter /LZWDecode >>", b"abc")],
    );
    assert!(
        free_spot(&pdf).is_none(),
        "unread ink must not count as paper"
    );
}

#[test]
fn an_inline_image_abandons_the_search() {
    let pdf = one_page_pdf("/Contents 4 0 R", &[content_object("BI /W 1 /H 1 ID x EI")]);
    assert!(free_spot(&pdf).is_none(), "inline images paint unknowably");
}

#[test]
fn text_is_avoided_with_width_to_spare() {
    let pdf = one_page_pdf(
        "/Contents 4 0 R",
        &[content_object("BT /F1 12 Tf 20 40 Td (Hello there) Tj ET")],
    );
    let spot = free_spot(&pdf).expect("the page is mostly clear");
    assert_close(spot, ABOVE_FOOT_SPOT);
}

#[test]
fn an_earlier_annotation_is_occupied() {
    let pdf = one_page_pdf(
        "/Annots [4 0 R]",
        &[b"<< /Type /Annot /Subtype /Square /Rect [0 0 200 60] >>".to_vec()],
    );
    let spot = free_spot(&pdf).expect("the page above the annotation is clear");
    assert_close(spot, ABOVE_ANNOT_SPOT);
}

#[test]
fn a_placed_image_is_occupied() {
    let pdf = one_page_pdf(
        "/Contents 4 0 R /Resources << /XObject << /Im0 5 0 R >> >>",
        &[
            content_object("q 200 0 0 50 0 0 cm /Im0 Do Q"),
            stream_object("<< /Subtype /Image /Length 1 >>", b"x"),
        ],
    );
    let spot = free_spot(&pdf).expect("the page above the image is clear");
    assert_close(spot, ABOVE_FOOT_SPOT);
}

#[test]
fn a_crowded_page_shrinks_the_mark_before_giving_up() {
    let pdf = one_page_pdf(
        "/Contents 4 0 R",
        &[content_object("0 0 200 80 re f 0 0 110 200 re f")],
    );
    let spot = free_spot(&pdf).expect("the upper-right pocket fits a smaller mark");
    assert_close(spot, CROWDED_POCKET_SPOT);
    let side = spot[RECT_MAX_X_INDEX] - spot[0];
    assert!(
        (side - SHRUNK_STAMP_SIDE).abs() < COORD_EPSILON,
        "smallest accepted share"
    );
}

#[test]
fn a_page_with_no_room_yields_nothing() {
    let pdf = one_page_pdf("/Contents 4 0 R", &[content_object("0 0 200 200 re f")]);
    assert!(free_spot(&pdf).is_none(), "a full page has no spot");
}

#[test]
fn restoring_graphics_state_restores_the_original_ink() {
    let pdf = one_page_pdf(
        "/Contents 4 0 R",
        &[content_object("q 1 g Q 0 0 200 50 re f")],
    );
    let spot = free_spot(&pdf).expect("the upper page is clear");
    assert_close(spot, ABOVE_FOOT_SPOT);
}

#[test]
fn horizontal_and_vertical_hairlines_block_a_stamp() {
    for (stroke, horizontal) in [
        ("0 w 0 100 m 200 100 l S", true),
        ("0 w 100 0 m 100 200 l S", false),
    ] {
        let pdf = one_page_pdf("/Contents 4 0 R", &[content_object(stroke)]);
        // The middle line bisects this page, so the mark must shrink
        // and fit entirely within one of the two remaining halves.
        let spot = free_spot(&pdf).expect("a smaller stamp fits");
        let [left, bottom, right, top] = spot;
        const MID_PAGE: f64 = 100.0;
        if horizontal {
            assert!(top <= MID_PAGE || bottom >= MID_PAGE);
        } else {
            assert!(right <= MID_PAGE || left >= MID_PAGE);
        }
    }
}

#[test]
fn both_pdf_name_readers_reject_incomplete_or_invalid_escapes() {
    for name in [b"/A#G0".as_slice(), b"/A#", b"/A#2"] {
        assert!(super::lex::Tokens::new(name).next().is_none());
        assert!(
            super::super::index::PdfValueParser::new(name)
                .name()
                .is_err()
        );
    }
}
