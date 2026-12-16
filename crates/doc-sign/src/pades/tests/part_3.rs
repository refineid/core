// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// An `/ID` held in an object is carried forward inline, through
/// the grammar.
#[test]
fn an_indirect_id_is_carried_forward_inline() {
    let pdf = b"%PDF-1.7\n6 0 obj\n[<AA> <BB>]\nendobj\n";
    let index = fragment_index(pdf);
    assert_eq!(
        super::super::trailer_carry_forward(&index, b"<< /Size 7 /ID 6 0 R >>"),
        b" /ID [<AA> <BB>]"
    );
    assert!(
        super::super::trailer_carry_forward(&index, b"<< /Size 7 /ID 5 0 R >>").is_empty(),
        "an /ID naming no object is not carried"
    );
}

/// The two `/ID` strings may hold any bytes; they are carried
/// unchanged, not through text.
#[test]
fn a_binary_id_is_carried_byte_for_byte() {
    let index = fragment_index(b"%PDF-1.7\n");
    let mut trailer = b"<< /Size 5 /ID [(".to_vec();
    trailer.push(u8::MAX);
    trailer.extend_from_slice(b") (");
    trailer.push(u8::MAX);
    trailer.extend_from_slice(b")] >>");
    let mut expected = b" /ID [(".to_vec();
    expected.push(u8::MAX);
    expected.extend_from_slice(b") (");
    expected.push(u8::MAX);
    expected.extend_from_slice(b")]");
    assert!(core::str::from_utf8(&trailer).is_err());
    assert_eq!(
        super::super::trailer_carry_forward(&index, &trailer),
        expected
    );
}

/// The array's own closing `]` is found through the grammar, after a
/// comment or white space inside it; an array that does not parse
/// is an error, never a field silently left out.
#[test]
fn a_field_is_appended_past_comments_and_a_broken_array_is_refused() {
    match plan_annotation(b"<< /Type /Page /Annots [7 0 R % kept\n ] >>", 9).expect("plans") {
        AnnotsTarget::Page(body) => assert_eq!(
            String::from_utf8_lossy(&body),
            "<< /Type /Page /Annots [7 0 R % kept\n  9 0 R] >>"
        ),
        AnnotsTarget::Array(_) => panic!("a direct array is a page rewrite"),
    }
    assert!(plan_annotation(b"<< /Type /Page /Annots (not an array) >>", 9).is_err());
    assert_eq!(
        super::super::append_to_array_object(b"\n[7 0 R\n", "9 0 R"),
        Err(PdfError::MalformedValue)
    );
}

/// An `/AcroForm` without `/SigFlags` gains `/SigFlags 3` with the
/// signature field (ISO 32000-1 sec.12.7.2), beside a reissued
/// indirect `/Fields` array as well.
#[test]
fn a_form_without_sig_flags_gains_them() {
    let pdf = b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /AcroForm 2 0 R >>\nendobj\n\
2 0 obj\n<< /Fields 3 0 R >>\nendobj\n\
3 0 obj\n[7 0 R]\nendobj\n";
    let index = fragment_index(pdf);
    let catalog = object_body(pdf, 1).expect("catalog");
    let targets = plan_field_list(&index, &catalog, 9).expect("plans");
    let [
        FieldListTarget::Object(3, array),
        FieldListTarget::Object(2, form),
    ] = targets.as_slice()
    else {
        panic!("the array and the form are both reissued: {targets:?}");
    };
    assert!(String::from_utf8_lossy(array).contains("7 0 R 9 0 R"));
    assert!(String::from_utf8_lossy(form).contains("/SigFlags 3"));

    let inline = b"<< /Type /Catalog /AcroForm << /Fields [7 0 R] >> >>";
    match only_target(plan_field_list(&index, inline, 9)) {
        FieldListTarget::Catalog(body) => {
            let text = String::from_utf8_lossy(&body).into_owned();
            assert!(
                text.contains("7 0 R 9 0 R") && text.contains("/SigFlags 3"),
                "{text}"
            );
        }
        FieldListTarget::Object(..) => panic!("an inline form is edited in the catalog"),
    }
}

/// A key is inserted into a dictionary only when the dictionary
/// itself lacks it, and before its own closing `>>`.
#[test]
fn insertion_finds_the_key_and_the_close_through_the_grammar() {
    let page = b"<< /Type /Page /Note (/Annots) /Extra << /Annots [1 0 R] >> >>";
    match plan_annotation(page, 9).expect("plans") {
        AnnotsTarget::Page(body) => assert_eq!(
            String::from_utf8_lossy(&body),
            "<< /Type /Page /Note (/Annots) /Extra << /Annots [1 0 R] >> \n/Annots [9 0 R]\n>>"
        ),
        AnnotsTarget::Array(_) => panic!("the page has no /Annots of its own"),
    }
    let catalog = b"<< /Type /Catalog /AcroFormx 5 0 R /Pages 2 0 R >>";
    let index = fragment_index(b"%PDF-1.7\n");
    match only_target(plan_field_list(&index, catalog, 9)) {
        FieldListTarget::Catalog(body) => assert!(
            String::from_utf8_lossy(&body).contains("/AcroForm << /Fields [9 0 R] /SigFlags 3 >>")
        ),
        FieldListTarget::Object(..) => panic!("/AcroFormx is not /AcroForm"),
    }
}
