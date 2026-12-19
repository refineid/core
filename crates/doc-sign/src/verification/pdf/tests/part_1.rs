// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DateTime, DigestAlgorithm, EXTRA_OBJECT, FIRST_OBJECT, FIXTURE_CAPACITY, FLATE_LEVEL, FREE,
    HIGH_SIZE, IN_USE, LOW_SIZE, PAGE_GENERATION, PAGE_OBJECTS, PdfDocument, PdfIndex,
    PdfObjectReference, PdfReadError, Revision, Row, SIGNING_TIME_ENTRY, SIGNING_TIME_UTC,
    SYNTHETIC_CERTIFICATE, SYNTHETIC_CRL, SYNTHETIC_OCSP_RESPONSE, SYNTHETIC_SIGNED_DATA,
    SYNTHETIC_TIMESTAMP_TOKEN, SignatureKind, SignatureMetadata, SubFilter, XREF_TYPE_COMPRESSED,
    XREF_TYPE_DIRECT, ZERO, append_validation_store, classic_pdf, closed_by, direct_rows,
    entry_line, exactly, find_first, find_last, free_head_line, object_stream, object_stream_pdf,
    objects_prefix, only_signature, page_objects, prepare, prepare_document_timestamp, read,
    reflagged, replaced, sequence, signed, stream_pdf, xref_stream,
};

#[test]
fn one_signature_is_found_with_its_kind_subfilter_and_time() {
    let (pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let document = PdfDocument::parse(&pdf).expect("the signed PDF parses");
    let [signature] = exactly(document.signatures(), "exactly one signature");
    assert_eq!(
        signature.kind(),
        SignatureKind::Signature(SubFilter::EtsiCadesDetached)
    );
    assert_eq!(signature.cms(), sequence(SYNTHETIC_SIGNED_DATA));
    assert_eq!(signature.revision(), Some(Revision::WholeDocument));
    let (year, month, day, hour, minute, second) = SIGNING_TIME_UTC;
    assert_eq!(
        signature.signing_time_entry(),
        Some(DateTime::new(year, month, day, hour, minute, second).expect("valid date"))
    );
    assert!(document.validation_store().is_empty());
}

#[test]
fn the_digest_over_the_spans_equals_the_writers_digest() {
    let (pdf, digest) = signed(&classic_pdf(&page_objects(), ""));
    let document = PdfDocument::parse(&pdf).expect("the signed PDF parses");
    let [signature] = exactly(document.signatures(), "exactly one signature");
    assert_eq!(
        document.digest(&signature.byte_range(), DigestAlgorithm::Sha256),
        digest
    );
}

#[test]
fn a_document_timestamp_is_recognised() {
    let (pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let stamped = prepare_document_timestamp(&pdf, FIXTURE_CAPACITY)
        .expect("the timestamp prepares")
        .finish(&sequence(SYNTHETIC_TIMESTAMP_TOKEN))
        .expect("the token fits");
    let document = PdfDocument::parse(&stamped).expect("the stamped PDF parses");
    let [signature, timestamp] = exactly(
        document.signatures(),
        "a signature and a document timestamp",
    );
    assert_eq!(
        signature.kind(),
        SignatureKind::Signature(SubFilter::EtsiCadesDetached)
    );
    assert_eq!(signature.revision(), Some(Revision::LaterRevisionsHarmless));
    assert_eq!(timestamp.kind(), SignatureKind::DocumentTimestamp);
    assert_eq!(timestamp.cms(), sequence(SYNTHETIC_TIMESTAMP_TOKEN));
    assert_eq!(timestamp.revision(), Some(Revision::WholeDocument));
    assert_eq!(timestamp.signing_time_entry(), None);

    // A document timestamp under any other subfilter is refused.
    let respelled = replaced(&stamped, b"/ETSI.RFC3161", b"/ETSI.RFC3162");
    assert_eq!(
        read(&respelled),
        Err(PdfReadError::Unsupported("document timestamp subfilter"))
    );
}

#[test]
fn serial_signatures_each_keep_their_own_range() {
    let (once, _first_digest) = signed(&classic_pdf(&page_objects(), ""));
    let (twice, second_digest) = signed(&once);
    let mut document = PdfDocument::parse(&twice).expect("the twice-signed PDF parses");
    let verified: std::collections::HashSet<u32> = document
        .signatures()
        .iter()
        .map(super::super::PdfSignature::object_number)
        .collect();
    document
        .judge_revisions(&verified)
        .expect("the revisions judge");
    let [first, second] = exactly(document.signatures(), "two signatures");
    assert_eq!(first.revision(), Some(Revision::LaterRevisionsHarmless));
    assert_eq!(first.byte_range().end(), once.len());
    assert_eq!(second.revision(), Some(Revision::WholeDocument));
    assert_eq!(
        document.digest(&second.byte_range(), DigestAlgorithm::Sha256),
        second_digest
    );
}

#[test]
fn signatures_come_back_in_revision_order() {
    let base = classic_pdf(&page_objects(), "");
    let base = replaced(
        &base,
        format!("/Size {EXTRA_OBJECT} ").as_bytes(),
        format!("/Size {HIGH_SIZE} ").as_bytes(),
    );
    let (once, _digest) = signed(&base);
    // An understated trailer `/Size` below existing objects must be refused by `prepare`.
    let mut forged_low = once.clone();
    let size_at =
        find_last(&forged_low, b"/Size ").expect("the update has a trailer") + b"/Size ".len();
    let low = LOW_SIZE.to_string();
    forged_low[size_at..size_at + low.len()].copy_from_slice(low.as_bytes());
    let metadata = SignatureMetadata {
        signing_time: Some(SIGNING_TIME_ENTRY.to_owned()),
        ..SignatureMetadata::default()
    };
    assert_eq!(
        prepare(&forged_low, &metadata, FIXTURE_CAPACITY).err(),
        Some(crate::pades::PdfError::MissingTrailer),
        "understated /Size must be refused before allocating object numbers"
    );

    // Sign cleanly with honest `/Size`, then renumber the second update's objects
    // (`HIGH_SIZE + 2` -> `LOW_SIZE`, `HIGH_SIZE + 3` -> `LOW_SIZE + 1`) while
    // keeping `/Size` valid so revision order is tested independently of object
    // numbers.
    /// Objects added by one signature without a visible appearance (sig + field).
    const OBJECTS_PER_SIGNATURE: usize = 2;
    let (mut twice, _digest) = signed(&once);
    let second_sig_old = HIGH_SIZE + OBJECTS_PER_SIGNATURE;
    let second_field_old = second_sig_old + FIRST_OBJECT;
    let second_sig_new = LOW_SIZE;
    let second_field_new = LOW_SIZE + FIRST_OBJECT;
    let tail_text = core::str::from_utf8(&twice[once.len()..]).expect("ASCII PDF update");
    let rewritten = tail_text
        .replace(
            &format!("{second_sig_old} 0 obj"),
            &format!("{second_sig_new} 0 obj"),
        )
        .replace(
            &format!("{second_field_old} 0 obj"),
            &format!("{second_field_new} 0 obj"),
        )
        .replace(
            &format!("{second_sig_old} 0 R"),
            &format!("{second_sig_new} 0 R"),
        )
        .replace(
            &format!("{second_field_old} 0 R"),
            &format!("{second_field_new} 0 R"),
        )
        .replace(
            &format!("\n{second_sig_old} 1\n"),
            &format!("\n{second_sig_new} 1\n"),
        )
        .replace(
            &format!("\n{second_field_old} 1\n"),
            &format!("\n{second_field_new} 1\n"),
        )
        .replace(
            &format!("Signature{second_sig_old}"),
            &format!("Signature{second_sig_new}"),
        );
    twice.truncate(once.len());
    twice.extend_from_slice(rewritten.as_bytes());

    let mut document = PdfDocument::parse(&twice).expect("the twice-signed PDF parses");
    let verified: std::collections::HashSet<u32> = document
        .signatures()
        .iter()
        .map(super::super::PdfSignature::object_number)
        .collect();
    document
        .judge_revisions(&verified)
        .expect("the revisions judge");
    let [first, second] = exactly(document.signatures(), "two signatures");
    assert!(first.byte_range().end() < second.byte_range().end());
    assert_eq!(first.revision(), Some(Revision::LaterRevisionsHarmless));
    assert_eq!(second.revision(), Some(Revision::WholeDocument));
    assert!(
        find_first(&twice, format!("\n{HIGH_SIZE} 0 obj").as_bytes())
            < find_first(&twice, format!("\n{LOW_SIZE} 0 obj").as_bytes()),
        "the earlier revision holds the higher object number"
    );
}

#[test]
fn the_validation_store_reads_back_byte_exact() {
    let (pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let stored = append_validation_store(
        &pdf,
        &[SYNTHETIC_CERTIFICATE.to_vec()],
        &[SYNTHETIC_OCSP_RESPONSE.to_vec()],
        &[SYNTHETIC_CRL.to_vec()],
    )
    .expect("the store appends");
    let document = PdfDocument::parse(&stored).expect("the PDF with a store parses");
    let store = document.validation_store();
    assert_eq!(store.certificates, [SYNTHETIC_CERTIFICATE]);
    assert_eq!(store.ocsp_responses, [SYNTHETIC_OCSP_RESPONSE]);
    assert_eq!(store.crls, [SYNTHETIC_CRL]);
    let [signature] = exactly(document.signatures(), "exactly one signature");
    assert_eq!(signature.revision(), Some(Revision::LaterRevisionsHarmless));
}

#[test]
fn a_later_store_update_carries_earlier_entries_forward() {
    let (pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let first = append_validation_store(&pdf, &[SYNTHETIC_CERTIFICATE.to_vec()], &[], &[])
        .expect("the first store appends");
    let second = append_validation_store(&first, &[], &[], &[SYNTHETIC_CRL.to_vec()])
        .expect("the second store appends");
    let document = PdfDocument::parse(&second).expect("the PDF parses");
    let store = document.validation_store();
    assert_eq!(store.certificates, [SYNTHETIC_CERTIFICATE]);
    assert!(store.ocsp_responses.is_empty());
    assert_eq!(store.crls, [SYNTHETIC_CRL]);
}

#[test]
fn a_direct_store_with_a_flate_stream_is_decoded() {
    let compressed = miniz_oxide::deflate::compress_to_vec_zlib(SYNTHETIC_CERTIFICATE, FLATE_LEVEL);
    let mut stream = Vec::from(
        format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n",
            compressed.len()
        )
        .as_bytes(),
    );
    stream.extend_from_slice(&compressed);
    stream.extend_from_slice(b"\nendstream");
    let mut objects = page_objects();
    objects[ZERO] = Vec::from(
        format!(
            "<< /Type /Catalog /Pages 2 0 R /DSS << /Type /DSS /Certs [{EXTRA_OBJECT} 0 R] \
             /VRI << >> >> >>"
        )
        .as_bytes(),
    );
    objects.push(stream);
    let pdf = classic_pdf(&objects, "");
    let document = PdfDocument::parse(&pdf).expect("the PDF parses");
    assert_eq!(
        document.validation_store().certificates,
        [SYNTHETIC_CERTIFICATE]
    );
    assert!(document.signatures().is_empty());
}

#[test]
fn a_store_reference_to_a_freed_or_missing_object_is_malformed() {
    let mut stream =
        Vec::from(format!("<< /Length {} >>\nstream\n", SYNTHETIC_CERTIFICATE.len()).as_bytes());
    stream.extend_from_slice(SYNTHETIC_CERTIFICATE);
    stream.extend_from_slice(b"\nendstream");
    let mut objects = page_objects();
    objects[ZERO] = Vec::from(
        format!("<< /Type /Catalog /Pages 2 0 R /DSS << /Certs [{EXTRA_OBJECT} 0 R] >> >>")
            .as_bytes(),
    );
    objects.push(stream);
    let pdf = classic_pdf(&objects, "");
    assert_eq!(read(&pdf), Ok(ZERO), "the live store reads");
    assert_eq!(
        read(&reflagged(&pdf, EXTRA_OBJECT, FREE)),
        Err(PdfReadError::Malformed("DSS stream"))
    );
    objects.pop();
    assert_eq!(
        read(&classic_pdf(&objects, "")),
        Err(PdfReadError::Malformed("DSS stream"))
    );
}

#[test]
fn a_cross_reference_stream_pdf_is_read() {
    let (pdf, digest) = signed(&stream_pdf());
    assert!(
        find_first(&pdf, b"/Type /XRef").is_some(),
        "the fixture is closed by a stream"
    );
    let stored = append_validation_store(&pdf, &[SYNTHETIC_CERTIFICATE.to_vec()], &[], &[])
        .expect("the store appends behind a stream");
    let document = PdfDocument::parse(&stored).expect("the stream PDF parses");
    let [signature] = exactly(document.signatures(), "exactly one signature");
    assert_eq!(
        signature.kind(),
        SignatureKind::Signature(SubFilter::EtsiCadesDetached)
    );
    assert_eq!(
        document.digest(&signature.byte_range(), DigestAlgorithm::Sha256),
        digest
    );
    assert_eq!(
        document.validation_store().certificates,
        [SYNTHETIC_CERTIFICATE]
    );
}

#[test]
fn a_stream_entry_keeps_its_generation() {
    let objects = vec![
        Vec::from(PAGE_OBJECTS[ZERO]),
        Vec::from(format!(
            "<< /Type /Pages /Kids [{EXTRA_OBJECT} {PAGE_GENERATION} R] /Count 1 >>"
        )),
    ];
    let (mut pdf, offsets) = objects_prefix(&objects);
    let page_at = pdf.len();
    pdf.extend_from_slice(
        format!(
            "{EXTRA_OBJECT} {PAGE_GENERATION} obj\n{}\nendobj\n",
            PAGE_OBJECTS[PAGE_OBJECTS.len() - 1]
        )
        .as_bytes(),
    );
    let mut rows = direct_rows(&offsets);
    rows.push(Row {
        number: EXTRA_OBJECT,
        kind: XREF_TYPE_DIRECT,
        second: page_at,
        third: PAGE_GENERATION,
    });
    let stream_number = EXTRA_OBJECT + FIRST_OBJECT;
    let at = pdf.len();
    let pdf = closed_by(
        pdf,
        &xref_stream(stream_number, at, &rows, stream_number + FIRST_OBJECT, ""),
    );
    let index = PdfIndex::parse(&pdf).expect("the stream PDF indexes");
    let number = u32::try_from(EXTRA_OBJECT).expect("small fixture");
    assert!(
        index
            .object_body_reference(PdfObjectReference {
                number,
                generation: PAGE_GENERATION,
            })
            .is_some()
    );
    assert!(
        index.object_body(number).is_none(),
        "generation zero is not it"
    );
    assert_eq!(read(&pdf), Ok(ZERO));
}

#[test]
fn objects_inside_an_object_stream_are_read() {
    let pdf = object_stream_pdf(&[], &page_objects());
    assert_eq!(read(&pdf), Ok(ZERO));
    let (signed_pdf, digest) = signed(&pdf);
    let signature = only_signature(&signed_pdf);
    let document = PdfDocument::parse(&signed_pdf).expect("parses");
    assert_eq!(
        document.digest(&signature.byte_range(), DigestAlgorithm::Sha256),
        digest
    );
}

#[test]
fn a_signature_dictionary_inside_an_object_stream_names_no_hole() {
    // A range that lies inside the file, around a hole the
    // dictionary's own bytes cannot be.
    let hole_end = FIRST_OBJECT + FIRST_OBJECT;
    let packed = Vec::from(format!(
        "<< /Type /Sig /ByteRange [{ZERO} {FIRST_OBJECT} {hole_end} {FIRST_OBJECT}] \
         /Contents <{}> >>",
        crate::hexcodec::Hex::encode(&sequence(SYNTHETIC_SIGNED_DATA))
    ));
    assert_eq!(
        read(&object_stream_pdf(&page_objects(), &[packed])),
        Err(PdfReadError::Malformed(
            "Contents outside the ByteRange hole"
        ))
    );
}

#[test]
fn a_hybrid_file_reads_its_stream_entries() {
    // Catalog and page direct, the page tree inside an object
    // stream that only the `/XRefStm` stream lists.
    let pages = Vec::from(PAGE_OBJECTS[FIRST_OBJECT]);
    let mut pdf = Vec::from("%PDF-1.7\n");
    let catalog_at = pdf.len();
    pdf.extend_from_slice(format!("1 0 obj\n{}\nendobj\n", PAGE_OBJECTS[ZERO]).as_bytes());
    let page_number = PAGE_OBJECTS.len();
    let page_at = pdf.len();
    pdf.extend_from_slice(
        format!(
            "{page_number} 0 obj\n{}\nendobj\n",
            PAGE_OBJECTS[page_number - 1]
        )
        .as_bytes(),
    );
    let container = EXTRA_OBJECT;
    let container_at = pdf.len();
    pdf.extend_from_slice(format!("{container} 0 obj\n").as_bytes());
    pdf.extend_from_slice(&object_stream(FIRST_OBJECT + FIRST_OBJECT, &[pages]));
    pdf.extend_from_slice(b"\nendobj\n");
    let stream_number = container + FIRST_OBJECT;
    let size = stream_number + FIRST_OBJECT;
    let stream_at = pdf.len();
    pdf.extend_from_slice(&xref_stream(
        stream_number,
        stream_at,
        &[
            Row {
                number: FIRST_OBJECT + FIRST_OBJECT,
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
        ],
        size,
        "",
    ));
    let table_at = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", page_number + FIRST_OBJECT).as_bytes());
    pdf.extend_from_slice(free_head_line().as_bytes());
    pdf.extend_from_slice(entry_line(catalog_at, IN_USE).as_bytes());
    pdf.extend_from_slice(entry_line(ZERO, FREE).as_bytes());
    pdf.extend_from_slice(entry_line(page_at, IN_USE).as_bytes());
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root 1 0 R /XRefStm {stream_at} >>\nstartxref\n\
             {table_at}\n%%EOF\n"
        )
        .as_bytes(),
    );
    assert_eq!(read(&pdf), Ok(ZERO));
    let (signed_pdf, digest) = signed(&pdf);
    let document = PdfDocument::parse(&signed_pdf).expect("the signed hybrid parses");
    let [signature] = exactly(document.signatures(), "exactly one signature");
    assert_eq!(
        document.digest(&signature.byte_range(), DigestAlgorithm::Sha256),
        digest
    );
}

#[test]
fn a_byte_range_not_starting_at_zero_is_rejected() {
    let (mut pdf, _digest) = signed(&classic_pdf(&page_objects(), ""));
    let key = b"/ByteRange [";
    let open = find_first(&pdf, key).expect("the range is written") + key.len();
    let close = open + find_first(&pdf[open..], b"]").expect("the range closes");
    let declared = String::from_utf8(pdf[open..close].to_vec()).expect("ASCII range");
    let mut values: Vec<usize> = declared
        .split_ascii_whitespace()
        .map(|value| value.parse().expect("integer"))
        .collect();
    values[ZERO] = FIRST_OBJECT;
    let rewritten = values
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let padded = format!("{rewritten:>width$}", width = declared.len());
    pdf[open..close].copy_from_slice(padded.as_bytes());
    assert_eq!(read(&pdf), Err(PdfReadError::Malformed("ByteRange")));
}
