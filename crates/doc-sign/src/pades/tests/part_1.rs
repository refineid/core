// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AnnotsTarget, FieldListTarget, MAX_XREF_ENTRIES, PdfError, SignatureMetadata, StampLanguage,
    VisibleSignature, append_validation_store, classic_table, classic_table_sized, fragment_index,
    minimal_pdf, object_body, only_target, parse_xref_section, pdf_with_direct_dss,
    pdf_with_stream_mentioning_fake_catalog, plan_annotation, plan_field_list, prepare,
    prepare_document_timestamp, stream_pdf, two_page_pdf,
};

const STREAM_TEST_CAPACITY: usize = 64;
const HALF_DIVISOR: usize = 2;
const TWO_ROWS: usize = 2;
const SAMPLE_CERT_BYTES: &[u8] = &[1, 2, 3];
const WIDGET_TEST_CAPACITY: usize = 512;
const DIAGNOSTIC_SNIPPET_LEN: usize = 200;
const EXTENDED_SNIPPET_LEN: usize = 240;
const WIDGET_OBJECT_NUMBER: u32 = 9;
const INDIRECT_ANNOTS_OBJECT: u32 = 12;
const ACROFORM_OBJECT_NUMBER: u32 = 2;
const FIELDS_ARRAY_OBJECT_NUMBER: u32 = 3;
const HIGH_OBJECT_NUMBER: u32 = 481;

#[test]
fn signs_behind_a_cross_reference_stream() {
    let pdf = stream_pdf(false);
    let signed = prepare(&pdf, &SignatureMetadata::default(), STREAM_TEST_CAPACITY)
        .expect("a stream-indexed PDF prepares")
        .document;
    let update = String::from_utf8_lossy(&signed[pdf.len()..]).into_owned();
    assert!(signed.starts_with(&pdf), "the original bytes survive");
    assert!(
        update.contains("/SubFilter /ETSI.CAdES.detached"),
        "the signature dictionary is written"
    );
}

#[test]
fn the_stream_revision_is_closed_with_a_stream() {
    let pdf = stream_pdf(false);
    let signed = prepare(&pdf, &SignatureMetadata::default(), STREAM_TEST_CAPACITY)
        .expect("prepares")
        .document;
    let update = String::from_utf8_lossy(&signed[pdf.len()..]).into_owned();
    assert!(update.contains("/Type /XRef"), "closed by a stream");
    assert!(
        !update.contains("trailer"),
        "no classic trailer on a stream chain"
    );
    assert!(update.contains("/Prev "), "the chain continues");
}

#[test]
fn the_catalog_is_read_out_of_the_object_stream() {
    let pdf = stream_pdf(false);
    let signed = prepare(&pdf, &SignatureMetadata::default(), STREAM_TEST_CAPACITY)
        .expect("prepares")
        .document;
    let update = String::from_utf8_lossy(&signed[pdf.len()..]).into_owned();
    assert!(
        update.contains("/Type /Catalog") && update.contains("/AcroForm"),
        "the catalog is reissued with the form"
    );
}

#[test]
fn its_own_stream_revision_can_be_extended() {
    let once = prepare(
        &stream_pdf(false),
        &SignatureMetadata::default(),
        STREAM_TEST_CAPACITY,
    )
    .expect("first revision prepares")
    .finish(&[1])
    .expect("first signature fits");
    let again = prepare_document_timestamp(&once, STREAM_TEST_CAPACITY)
        .expect("the writer re-reads its own stream revision")
        .document;
    assert!(again.starts_with(&once), "the chain grows in place");
}

#[test]
fn classic_subsections_together_are_bounded() {
    let half = MAX_XREF_ENTRIES / HALF_DIVISOR;
    let rows = 1;
    // Each subsection lies below the ceiling; the second repeats the
    // first's numbers and declares more entries than it leaves room
    // for.
    let over = classic_table_sized(&[(0, rows, rows), (0, MAX_XREF_ENTRIES, 0)], rows);
    assert!(matches!(
        parse_xref_section(&over, 0),
        Err(PdfError::MissingTrailer)
    ));
    let subsections = [(0, rows, rows), (half, rows, rows)];
    let section = parse_xref_section(&classic_table_sized(&subsections, rows), 0)
        .expect("subsections within the ceiling are read");
    assert_eq!(section.entries.len(), rows + rows);
}

#[test]
fn classic_trailer_size_is_bounded() {
    let rows = 1;
    assert!(matches!(
        parse_xref_section(
            &classic_table_sized(&[(0, rows, rows)], MAX_XREF_ENTRIES + 1),
            0
        ),
        Err(PdfError::MissingTrailer)
    ));
    let section = parse_xref_section(
        &classic_table_sized(&[(0, rows, rows)], MAX_XREF_ENTRIES),
        0,
    )
    .expect("a size at the ceiling is read");
    assert_eq!(section.entries.len(), rows);
}

#[test]
fn classic_table_count_is_bounded() {
    let declared = classic_table(0, MAX_XREF_ENTRIES + 1, 0);
    assert!(matches!(
        parse_xref_section(&declared, 0),
        Err(PdfError::MissingTrailer)
    ));
    // A subsection whose rows are present but whose numbers run past
    // the object ceiling.
    let rows = TWO_ROWS;
    let past = classic_table(MAX_XREF_ENTRIES - 1, rows, rows);
    assert!(matches!(
        parse_xref_section(&past, 0),
        Err(PdfError::MissingTrailer)
    ));
    let below = classic_table(MAX_XREF_ENTRIES - rows, rows, rows);
    let section = parse_xref_section(&below, 0).expect("rows below the ceiling are read");
    assert_eq!(section.entries.len(), rows);
}

#[test]
fn flate_and_up_predictor_are_decoded() {
    let signed = prepare(
        &stream_pdf(true),
        &SignatureMetadata::default(),
        STREAM_TEST_CAPACITY,
    )
    .expect("an encoded stream section decodes")
    .document;
    let text = String::from_utf8_lossy(&signed);
    assert!(text.contains("/AcroForm"), "the catalog was reachable");
}

#[test]
fn the_validation_store_is_appended_behind_a_stream() {
    let pdf = stream_pdf(false);
    let stored = append_validation_store(&pdf, &[SAMPLE_CERT_BYTES.to_vec()], &[], &[])
        .expect("the store appends behind a stream chain");
    let update = String::from_utf8_lossy(&stored[pdf.len()..]).into_owned();
    assert!(update.contains("/Type /DSS"), "the store is written");
    assert!(update.contains("/Type /XRef"), "closed by a stream");
    assert!(!update.contains("trailer"), "no classic trailer");
}

/// A signature field is a widget annotation, and a widget that is
/// on no page is orphaned: a reader walking from the field to its
/// page finds nothing. Poppler tolerates it and reports a valid
/// signature; the EU DSS validator does not, which is the opinion
/// that decides whether a signature is worth anything.
#[test]
fn the_widget_is_attached_to_a_page() {
    let signed = prepare(
        &minimal_pdf(),
        &SignatureMetadata::default(),
        WIDGET_TEST_CAPACITY,
    )
    .expect("prepares")
    .document;
    let text = String::from_utf8_lossy(&signed);
    // Object 3 is the page. It must be reissued carrying the widget.
    let reissued = text
        .rfind("3 0 obj")
        .map(|at| &text[at..])
        .expect("the page is reissued");
    assert!(
        reissued.contains("/Type /Page") && reissued.contains("/Annots [5 0 R]"),
        "the page must carry the widget: {}",
        &reissued[..reissued.len().min(DIAGNOSTIC_SNIPPET_LEN)]
    );
}

#[test]
fn visible_signature_is_the_widget_appearance() {
    let visible = VisibleSignature::verification(StampLanguage::Finnish);
    let metadata = SignatureMetadata {
        visible_signature: Some(visible),
        ..SignatureMetadata::default()
    };
    let prepared =
        prepare(&minimal_pdf(), &metadata, WIDGET_TEST_CAPACITY).expect("visible PDF prepares");
    let text = String::from_utf8_lossy(&prepared.document);
    // The fixture page is blank, so the free-spot search settles
    // the mark at clearance distance from the lower-right corner.
    assert!(
        text.contains("/Rect [64.0000 4.0000 196.0000 136.0000]"),
        "visible field has lower-right page coordinates"
    );
    assert!(
        text.contains("/AP << /N 6 0 R >>"),
        "appearance belongs to the signature widget"
    );
    assert!(text.contains("/Subtype /Form"));
    assert!(text.contains("/BaseFont /Helvetica-Bold"));
    assert!(text.contains("(TARKASTA) Tj"));
    assert!(
        prepared
            .signed_octets()
            .windows(b"TARKASTA".len())
            .any(|window| window == b"TARKASTA"),
        "the PAdES byte range authenticates the appearance"
    );
}

/// A visible mark goes where a paper signature does -- the end of
/// the document -- while an invisible widget stays on the first
/// page a reader opens.
#[test]
fn visible_signature_lands_on_the_last_page() {
    let visible = VisibleSignature::verification(StampLanguage::English);
    let metadata = SignatureMetadata {
        visible_signature: Some(visible),
        ..SignatureMetadata::default()
    };
    let signed = prepare(&two_page_pdf(), &metadata, WIDGET_TEST_CAPACITY)
        .expect("prepares")
        .document;
    let text = String::from_utf8_lossy(&signed);
    assert!(
        text.contains("/P 4 0 R"),
        "the widget lives on the last page"
    );
    let reissued = text
        .rfind("4 0 obj")
        .map(|at| &text[at..])
        .expect("the last page is reissued");
    assert!(
        reissued.contains("/Annots [6 0 R]"),
        "the last page carries the widget: {}",
        &reissued[..reissued.len().min(DIAGNOSTIC_SNIPPET_LEN)]
    );

    let invisible = prepare(
        &two_page_pdf(),
        &SignatureMetadata::default(),
        WIDGET_TEST_CAPACITY,
    )
    .expect("prepares")
    .document;
    let text = String::from_utf8_lossy(&invisible);
    assert!(
        text.contains("/P 3 0 R"),
        "an invisible widget stays on the first page"
    );
}

/// `/Annots` comes in three shapes and all three occur in real
/// files. Absent is the common case; a direct array must be
/// appended to rather than replaced; an indirect reference names
/// another object to rewrite instead.
#[test]
fn annotations_are_added_to_whichever_shape_the_page_uses() {
    let absent = plan_annotation(b"<< /Type /Page >>", WIDGET_OBJECT_NUMBER).expect("plans");
    let body = match absent {
        AnnotsTarget::Page(body) => Some(body),
        AnnotsTarget::Array(_) => None,
    }
    .expect("an absent /Annots is a page rewrite");
    assert!(String::from_utf8_lossy(&body).contains("/Annots [9 0 R]"));

    // An existing entry must survive.
    let direct =
        plan_annotation(b"<< /Type /Page /Annots [7 0 R] >>", WIDGET_OBJECT_NUMBER).expect("plans");
    let body = match direct {
        AnnotsTarget::Page(body) => Some(body),
        AnnotsTarget::Array(_) => None,
    }
    .expect("a direct array is a page rewrite");
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(
        text.contains("7 0 R"),
        "the existing annotation stays: {text}"
    );
    assert!(text.contains("9 0 R"), "the widget is added: {text}");

    assert_eq!(
        plan_annotation(b"<< /Type /Page /Annots 12 0 R >>", WIDGET_OBJECT_NUMBER).expect("plans"),
        AnnotsTarget::Array(INDIRECT_ANNOTS_OBJECT),
        "an indirect /Annots names the object holding the array"
    );
}

/// An incremental update writes a new trailer, and whatever the old
/// one carried and the new one omits is gone. `/Info` points at the
/// title, author and dates; losing it costs the signed document its
/// title while leaving a file that parses cleanly, so nothing
/// complains -- the reader just shows a filename.
#[test]
fn the_update_trailer_carries_id_and_info_forward() {
    let index = fragment_index(b"%PDF-1.7\n");
    assert_eq!(
        super::super::trailer_carry_forward(
            &index,
            b"<< /Size 5 /Root 1 0 R /Info 4 0 R /ID[<AA><BB>] >>"
        ),
        b" /ID [<AA><BB>] /Info 4 0 R"
    );
}

/// `/AcroForm` is usually an indirect reference, and then the
/// catalog holds no `/Fields` to append to. Looking only in the
/// catalog finds nothing, declines to add an `/AcroForm` because
/// one is already named, and leaves the new signature field
/// referenced by nobody -- present in the file, invisible to any
/// reader that walks the form. Poppler reported such a signature as
/// valid; DVV reported the document as `NOT_SIGNED`.
#[test]
fn an_indirect_acroform_is_followed_to_its_field_list() {
    let pdf = b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /AcroForm 2 0 R /Pages 4 0 R >>\nendobj\n\
2 0 obj\n<< /Fields [7 0 R] /SigFlags 3 >>\nendobj\n";
    let index = fragment_index(pdf);
    let catalog = object_body(pdf, 1).expect("catalog");
    let (number, body) = match only_target(plan_field_list(&index, &catalog, WIDGET_OBJECT_NUMBER))
    {
        FieldListTarget::Object(number, body) => Some((number, body)),
        FieldListTarget::Catalog(_) => None,
    }
    .expect("an indirect /AcroForm must not be edited in the catalog");
    assert_eq!(
        number, ACROFORM_OBJECT_NUMBER,
        "the AcroForm object is the one to reissue"
    );
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(text.contains("7 0 R"), "the existing field stays: {text}");
    assert!(text.contains("9 0 R"), "the new field is added: {text}");
}

/// The list can be one hop further out again: `/AcroForm` indirect,
/// and its `/Fields` indirect too.
#[test]
fn an_indirect_field_array_is_followed_as_well() {
    let pdf = b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /AcroForm 2 0 R >>\nendobj\n\
2 0 obj\n<< /Fields 3 0 R /SigFlags 3 >>\nendobj\n\
3 0 obj\n[7 0 R]\nendobj\n";
    let index = fragment_index(pdf);
    let catalog = object_body(pdf, 1).expect("catalog");
    let (number, body) = match only_target(plan_field_list(&index, &catalog, WIDGET_OBJECT_NUMBER))
    {
        FieldListTarget::Object(number, body) => Some((number, body)),
        FieldListTarget::Catalog(_) => None,
    }
    .expect("must follow the indirect array");
    assert_eq!(
        number, FIELDS_ARRAY_OBJECT_NUMBER,
        "the array object is the one to reissue"
    );
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(text.contains("7 0 R") && text.contains("9 0 R"), "{text}");
}

/// A document with no form at all still gets one.
#[test]
fn a_document_without_a_form_gains_one() {
    let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 4 0 R >>\nendobj\n";
    let index = fragment_index(pdf);
    let catalog = object_body(pdf, 1).expect("catalog");
    let body = match only_target(plan_field_list(&index, &catalog, WIDGET_OBJECT_NUMBER)) {
        FieldListTarget::Catalog(body) => Some(body),
        FieldListTarget::Object(..) => None,
    }
    .expect("nothing to follow");
    assert!(String::from_utf8_lossy(&body).contains("/AcroForm << /Fields [9 0 R]"));
}

/// `1 0 obj` is a substring of `481 0 obj`, so a plain search for
/// the header finds the wrong object -- and in a real file, where
/// the low numbers are the catalog and page tree and the high ones
/// are content streams, it reliably finds a stream. That is how a
/// signature widget first ended up inside one.
#[test]
fn object_lookup_matches_whole_numbers_only() {
    let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Pages >>\nendobj\n\
481 0 obj\n<< /Length 10 >>\nendobj\n";
    let body = object_body(pdf, 1).expect("object 1");
    assert!(
        String::from_utf8_lossy(&body).contains("/Type /Pages"),
        "object 1 is the page tree, not the tail of 481: {}",
        String::from_utf8_lossy(&body)
    );
    let body = object_body(pdf, HIGH_OBJECT_NUMBER).expect("object 481");
    assert!(String::from_utf8_lossy(&body).contains("/Length 10"));
}

/// A content stream may contain text that looks like an object
/// header. It is not live unless the xref table points at it.
#[test]
fn object_lookup_follows_xref_not_stream_text() {
    let signed = prepare(
        &pdf_with_stream_mentioning_fake_catalog(),
        &SignatureMetadata::default(),
        WIDGET_TEST_CAPACITY,
    )
    .expect("prepares")
    .document;
    let text = String::from_utf8_lossy(&signed);
    let catalog = text
        .rfind("1 0 obj")
        .map(|at| &text[at..])
        .expect("catalog reissued");
    assert!(
        catalog.contains("/Pages 2 0 R"),
        "the live catalog keeps the real page tree: {}",
        &catalog[..catalog.len().min(EXTENDED_SNIPPET_LEN)]
    );
    let page = text
        .rfind("3 0 obj")
        .map(|at| &text[at..])
        .expect("real first page reissued");
    assert!(
        page.contains("/Annots [9 0 R]"),
        "the widget goes on the real first page: {}",
        &page[..page.len().min(EXTENDED_SNIPPET_LEN)]
    );
}

#[test]
fn a_direct_dss_is_promoted_and_merged() {
    let updated =
        append_validation_store(&pdf_with_direct_dss(), &[b"new cert".to_vec()], &[], &[])
            .expect("validation store appends");
    let text = String::from_utf8_lossy(&updated);

    let catalog = text
        .rfind("1 0 obj")
        .map(|at| &text[at..])
        .expect("catalog reissued");
    assert!(
        catalog.contains("/DSS 10 0 R"),
        "the direct store is promoted to an indirect object: {}",
        &catalog[..catalog.len().min(EXTENDED_SNIPPET_LEN)]
    );

    let store = text
        .rfind("10 0 obj")
        .map(|at| &text[at..])
        .expect("new DSS object");
    assert!(
        store.contains("/Certs [8 0 R 9 0 R]"),
        "existing and new evidence are both retained: {}",
        &store[..store.len().min(EXTENDED_SNIPPET_LEN)]
    );
}
