// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DateTime, DigestAlgorithm, DocumentChange, END_OF_FILE_MARKER, END_OF_LINE_CR,
    END_OF_LINE_CRLF, END_OF_LINE_LF, EXTRA_OBJECT, FIRST_OBJECT, FREE, HIGH_SIZE, IN_USE,
    MIDNIGHT, NONZERO_HEX_DIGIT, NUL, PAGE_GENERATION, PAGE_OBJECTS, PdfDate, PdfDocument,
    PdfIndex, PdfReadError, Revision, Row, SIGNING_TIME_ENTRY, SIGNING_TIME_UTC,
    SYNTHETIC_CERTIFICATE, SYNTHETIC_SIGNED_DATA, UNDEFINED_FLAG, VERTICAL_TAB,
    XREF_GENERATION_DIGITS, XREF_OFFSET_DIGITS, XREF_TYPE_COMPRESSED, XREF_TYPE_DIRECT, ZERO,
    append_update, append_validation_store, classic_pdf, closed_by, entry_line, exactly,
    find_first, find_last, last_start_xref, object_offset, object_stream, only_signature,
    page_objects, pdf_date, read, reflagged, replaced, signed, xref_stream,
};

#[test]
fn a_byte_range_naming_another_dictionarys_hole_is_malformed() {
    let (pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let signature = only_signature(&pdf);
    let hole = signature.byte_range().hole();
    let end = signature.byte_range().end();
    let contents = String::from_utf8(pdf[hole.clone()].to_vec()).expect("hex is ASCII");
    let claimant = format!(
        "<< /Type /Sig /SubFilter /ETSI.CAdES.detached /ByteRange [{ZERO} {} {} {}] \
         /Contents {contents} >>",
        hole.start,
        hole.end,
        end - hole.end
    );
    let extended = append_update(&pdf, &[(HIGH_SIZE, &claimant)], "");
    assert_eq!(
        read(&extended),
        Err(PdfReadError::Malformed(
            "Contents outside the ByteRange hole"
        ))
    );
}

#[test]
fn bytes_after_the_der_in_contents_must_be_zero_padding() {
    let (mut pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let hole = only_signature(&pdf).byte_range().hole();
    // The last hex digit before the closing `>` is padding.
    let last_digit = hole.end - FIRST_OBJECT - FIRST_OBJECT;
    pdf[last_digit] = NONZERO_HEX_DIGIT;
    assert_eq!(read(&pdf), Err(PdfReadError::Malformed("Contents padding")));
}

#[test]
fn an_encrypted_trailer_is_refused() {
    assert_eq!(
        read(&classic_pdf(&page_objects(), " /Encrypt 9 0 R")),
        Err(PdfReadError::Unsupported("encrypted document"))
    );
    // An older revision's trailer counts as much as the newest.
    let older = classic_pdf(&page_objects(), " /Encrypt 9 0 R");
    let updated = append_update(&older, &[(EXTRA_OBJECT, "<< /Type /Annot >>")], "");
    assert_eq!(
        read(&updated),
        Err(PdfReadError::Unsupported("encrypted document"))
    );
}

#[test]
fn a_file_without_the_header_is_not_a_pdf() {
    assert_eq!(read(SYNTHETIC_SIGNED_DATA), Err(PdfReadError::NotAPdf));
}

#[test]
fn dates_without_a_relationship_to_ut_are_not_read() {
    assert!(PdfDate::parse(b"D:20010203040506").is_none());
    assert!(PdfDate::parse(b"20010203040506Z").is_none());
    let (year, month, day, _hour, _minute, _second) = SIGNING_TIME_UTC;
    assert_eq!(
        pdf_date(b"(D:20010203Z)"),
        Some(DateTime::new(year, month, day, MIDNIGHT, MIDNIGHT, MIDNIGHT).expect("valid date"))
    );
    assert_eq!(
        pdf_date(SIGNING_TIME_ENTRY.as_bytes()),
        None,
        "a bare value is not a string"
    );
}

#[test]
fn an_object_keyword_followed_by_a_delimiter_is_read() {
    let (pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let tight = replaced(&pdf, b"1 0 obj\n<<", b"1 0 obj<<\n");
    let mut tight = tight;
    let keyword = find_last(&tight, b"startxref\n").expect("the update has a startxref");
    tight[keyword + b"startxref".len()] = b' ';
    assert_eq!(read(&tight), Ok(FIRST_OBJECT));
}

#[test]
fn a_longer_name_or_a_string_does_not_shadow_prev() {
    let base = classic_pdf(&page_objects(), "");
    let longer = append_update(&base, &[], " /Preview 0");
    assert_eq!(read(&longer), Ok(ZERO), "the chain reaches the catalog");
    let quoted = append_update(&base, &[], " /Note (/Prev 1)");
    assert_eq!(read(&quoted), Ok(ZERO), "a string is not a key");
}

#[test]
fn only_in_use_and_free_flags_are_accepted() {
    let mut objects = page_objects();
    objects.push(Vec::from("(synthetic string object)"));
    let pdf = classic_pdf(&objects, "");
    assert_eq!(read(&pdf), Ok(ZERO), "a string object is no dictionary");
    assert_eq!(read(&reflagged(&pdf, EXTRA_OBJECT, FREE)), Ok(ZERO));
    assert_eq!(
        read(&reflagged(&pdf, EXTRA_OBJECT, UNDEFINED_FLAG)),
        Err(PdfReadError::Malformed("cross-reference chain"))
    );
}

#[test]
fn nul_is_white_space_and_vertical_tab_is_not() {
    let pdf = classic_pdf(&page_objects(), "");
    let line = entry_line(object_offset(&pdf, FIRST_OBJECT), IN_USE);
    let separated = |separator: u8| {
        let mut changed = line.clone().into_bytes();
        changed[XREF_OFFSET_DIGITS] = separator;
        replaced(&pdf, line.as_bytes(), &changed)
    };
    assert_eq!(read(&separated(NUL)), Ok(ZERO));
    assert_eq!(
        read(&separated(VERTICAL_TAB)),
        Err(PdfReadError::Malformed("cross-reference chain"))
    );
}

#[test]
fn a_chain_longer_than_the_section_limit_is_refused() {
    let mut pdf = classic_pdf(&page_objects(), "");
    for _ in FIRST_OBJECT..PdfIndex::MAX_XREF_SECTIONS {
        pdf = append_update(&pdf, &[], "");
    }
    assert_eq!(read(&pdf), Ok(ZERO), "a chain at the bound is read");
    assert_eq!(
        read(&append_update(&pdf, &[], "")),
        Err(PdfReadError::Unsupported("cross-reference chain length"))
    );
}

#[test]
fn a_prev_chain_that_loops_is_refused() {
    let base = classic_pdf(&page_objects(), "");
    let update = append_update(&base, &[], "");
    let own = last_start_xref(&update);
    let previous = last_start_xref(&base);
    let looped = replaced(
        &update,
        format!("/Prev {previous} ").as_bytes(),
        format!("/Prev {own:0width$} ", width = previous.to_string().len()).as_bytes(),
    );
    assert_eq!(
        read(&looped),
        Err(PdfReadError::Malformed("cross-reference chain"))
    );
}

/// Some writers list an unused object number as in use at offset 0.
#[test]
fn an_in_use_entry_at_offset_zero_is_an_unused_number() {
    let objects = page_objects();
    let pdf = classic_pdf(&objects, "");
    let size = objects.len() + FIRST_OBJECT;
    let widened = replaced(
        &replaced(
            &pdf,
            format!("xref\n0 {size}\n").as_bytes(),
            format!("xref\n0 {}\n", size + 1).as_bytes(),
        ),
        format!("trailer\n<< /Size {size} ").as_bytes(),
        format!("{}trailer\n<< /Size {} ", entry_line(0, IN_USE), size + 1).as_bytes(),
    );
    assert_eq!(read(&widened), Ok(ZERO));
}

#[test]
fn a_malformed_live_signature_dictionary_is_an_error() {
    let mut objects = page_objects();
    objects.push(Vec::from(
        "<< /Type /Sig /ByteRange [0 1 2 3] /Contents (unterminated",
    ));
    assert_eq!(
        read(&classic_pdf(&objects, "")),
        Err(PdfReadError::Malformed("object"))
    );
}

/// A comment stands where white space may (ISO 32000-1 sec.7.2.3):
/// before an object's value, a trailer's dictionary and the catalog.
#[test]
fn comments_count_as_white_space_where_a_value_starts() {
    let base = classic_pdf(&page_objects(), "");
    assert_eq!(read(&base), Ok(0));

    let mut commented_catalog = page_objects();
    commented_catalog[0] = format!("% a note\n{}", PAGE_OBJECTS[0]).into_bytes();
    assert_eq!(read(&classic_pdf(&commented_catalog, "")), Ok(0));

    let commented_trailer = replaced(&base, b"trailer\n<<", b"trailer\n% a note\n<<");
    assert_eq!(read(&commented_trailer), Ok(0));

    // A signature dictionary behind a comment is found: its range
    // here contradicts the file, so the document is refused rather
    // than read as unsigned.
    let behind_a_comment = append_update(
        &base,
        &[(
            EXTRA_OBJECT,
            "% a note\n<< /Type /Sig /ByteRange [0 1 2 3] /Contents <00> >>",
        )],
        "",
    );
    assert!(matches!(
        read(&behind_a_comment),
        Err(PdfReadError::Malformed(_))
    ));
    let without_the_comment = append_update(
        &base,
        &[(
            EXTRA_OBJECT,
            "<< /Type /Sig /ByteRange [0 1 2 3] /Contents <00> >>",
        )],
        "",
    );
    assert_eq!(read(&behind_a_comment), read(&without_the_comment));
}

#[test]
fn an_object_body_that_is_no_value_is_an_error() {
    let garbled = append_update(
        &classic_pdf(&page_objects(), ""),
        &[(EXTRA_OBJECT, "]")],
        "",
    );
    assert!(matches!(read(&garbled), Err(PdfReadError::Malformed(_))));
}

/// A later revision that replaces the object number of an earlier
/// signature dictionary does not make that signature vanish.
#[test]
fn a_signature_replaced_in_a_later_revision_is_still_found() {
    let (pdf, digest) = signed(&classic_pdf(&page_objects(), ""));
    let dictionary_at = find_first(&pdf, b"/ByteRange").expect("a signature dictionary");
    let header = find_last(&pdf[..dictionary_at], b" 0 obj").expect("its object header");
    let line_start = find_last(&pdf[..header], b"\n").map_or(0, |at| at + 1);
    let number: usize = core::str::from_utf8(&pdf[line_start..header])
        .expect("ASCII")
        .parse()
        .expect("an object number");
    let replaced = append_update(&pdf, &[(number, "<< /Type /Annot >>")], "");
    let document = PdfDocument::parse(&replaced).expect("the updated PDF parses");
    let [signature] = exactly(document.signatures(), "the replaced signature");
    assert_eq!(
        document.digest(&signature.byte_range(), DigestAlgorithm::Sha256),
        digest
    );
    assert_eq!(
        signature.revision(),
        Some(Revision::ChangedAfterSigning(DocumentChange::Annotation))
    );
}

#[test]
fn a_range_must_end_where_a_revision_ends() {
    let (pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    assert!(only_signature(&pdf).ends_revision());
    let marker = find_last(&pdf, END_OF_FILE_MARKER).expect("an end marker");
    for end in [marker, marker + END_OF_FILE_MARKER.len() - 1] {
        assert!(!super::super::ends_revision(&pdf, end), "cut at {end}");
    }
    for eol in [
        END_OF_LINE_LF,
        END_OF_LINE_CR,
        END_OF_LINE_CRLF,
        b"".as_slice(),
    ] {
        let mut revision = b"1 0 obj\nnull\nendobj\n".to_vec();
        revision.extend_from_slice(END_OF_FILE_MARKER);
        revision.extend_from_slice(eol);
        assert!(super::super::ends_revision(&revision, revision.len()));
    }
}

/// A catalog at generation one keeps its generation through the
/// signature update and the validation-store update.
#[test]
fn a_catalog_at_a_nonzero_generation_is_signed_and_extended() {
    let base = classic_pdf(&page_objects(), "");
    let catalog_offset = object_offset(&base, FIRST_OBJECT);
    let mut generation_one = replaced(&base, b"\n1 0 obj", b"\n1 1 obj");
    generation_one = replaced(
        &generation_one,
        entry_line(catalog_offset, IN_USE).as_bytes(),
        format!(
            "{catalog_offset:0width$} {PAGE_GENERATION:0generation$} {IN_USE} \n",
            width = XREF_OFFSET_DIGITS,
            generation = XREF_GENERATION_DIGITS
        )
        .as_bytes(),
    );
    generation_one = replaced(&generation_one, b"/Root 1 0 R", b"/Root 1 1 R");
    assert_eq!(read(&generation_one), Ok(0));

    let (signed, _digest) = signed(&generation_one);
    assert!(find_first(&signed, b"/Root 1 1 R").is_some());
    assert_eq!(read(&signed), Ok(1));
    let stored = append_validation_store(&signed, &[SYNTHETIC_CERTIFICATE.to_vec()], &[], &[])
        .expect("the store appends");
    let document = PdfDocument::parse(&stored).expect("the extended PDF parses");
    assert_eq!(
        document.validation_store().certificates,
        [SYNTHETIC_CERTIFICATE]
    );
    assert_eq!(document.signatures().len(), 1);
}

/// A later revision that rewrites a page inside a new object stream
/// is seen through the live view and judged a change.
#[test]
fn an_object_rewritten_through_a_new_object_stream_is_a_change() {
    let (pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let page_number = PAGE_OBJECTS.len();
    let index = PdfIndex::parse(&pdf).expect("the signed PDF indexes");
    let page = index
        .object_body(u32::try_from(page_number).expect("small fixture"))
        .expect("the page");
    let size = crate::pades::index::dictionary_usize(index.trailer(), b"/Size").expect("a /Size");
    let container = size;
    let stream_number = container + FIRST_OBJECT;
    let mut updated = pdf.clone();
    let container_at = updated.len();
    updated.extend_from_slice(format!("{container} 0 obj\n").as_bytes());
    updated.extend_from_slice(&object_stream(
        page_number,
        &[replaced(&page, b"200 200", b"200 300")],
    ));
    updated.extend_from_slice(b"\nendobj\n");
    let rows = [
        Row {
            number: page_number,
            kind: XREF_TYPE_COMPRESSED,
            second: container,
            third: u16::MIN,
        },
        Row {
            number: container,
            kind: XREF_TYPE_DIRECT,
            second: container_at,
            third: u16::MIN,
        },
    ];
    let at = updated.len();
    let updated = closed_by(
        updated,
        &xref_stream(
            stream_number,
            at,
            &rows,
            stream_number + FIRST_OBJECT,
            &format!(" /Prev {}", last_start_xref(&pdf)),
        ),
    );
    let [signature] = exactly(
        PdfDocument::parse(&updated)
            .expect("the updated PDF parses")
            .signatures(),
        "one signature",
    )
    .clone();
    assert_eq!(
        signature.revision(),
        Some(Revision::ChangedAfterSigning(DocumentChange::Content))
    );
}
