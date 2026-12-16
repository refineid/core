// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DEFAULT_SIGNATURE_CAPACITY, DataObject, DigestAlgorithm, Format, MAX_FIELD_NAME_BYTES,
    MAX_PDF_VALUE_DEPTH, PdfDictionary, PdfError, PdfIndex, SignatureAlgorithm, SignatureMetadata,
    SignerParameters, ValidationMaterial, append_validation_store, certificate_der,
    existing_field_names, fragment_index, minimal_pdf, object_body, pdf_with_existing_field,
    pdf_with_indirect_dss_store, plan_document, prepare, prepare_document_timestamp,
    validation_object_bodies,
};

const RSA_3072_SIG_LEN: usize = 384;
const EXPECTED_TWO_OBJECTS: usize = 2;
const ARCHIVE_TS_CAPACITY: usize = 128;
const SMALL_PLACEHOLDER_CAPACITY: usize = 32;
const SECOND_SIG_BYTE: u8 = 2;
const FIRST_TS_BYTE: u8 = 3;
const SECOND_TS_BYTE: u8 = 4;
const RAW_PDF_STRING_BYTE: u8 = 233;
const DSS_OBJECT_NUMBER: u32 = 4;
const STANDARD_TEST_CAPACITY: usize = 1024;
const HEX_CHARS_PER_BYTE: usize = 2;
const HEX_BRACKET_OVERHEAD: usize = 2;
const MEDIUM_TEST_CAPACITY: usize = 4096;
const TINY_TEST_CAPACITY: usize = 16;
const OVERSIZED_SIG_LEN: usize = 32;
const SAMPLE_SIG_BYTE: u8 = 0xAB;
const SAMPLE_SIG_LEN: usize = 100;
const HEX_PREFIX_END_OFFSET: usize = 5;
const FIRST_PAGE_OBJECT_NUMBER: u32 = 3;
const LAST_PAGE_OBJECT_NUMBER: u32 = 4;

/// LT evidence is written after the signature and before the
/// document timestamp. The archive timestamp must therefore cover
/// the whole DSS revision, including evidence for both the signer
/// and the TSA that supplied the signature timestamp.
#[test]
fn lt_evidence_precedes_and_is_covered_by_the_archive_timestamp() {
    /// DER tag for the structurally valid stand-in timestamp value.
    const DER_SEQUENCE_TAG: u8 = 0x30;
    /// Empty DER content length.
    const DER_EMPTY_LENGTH: u8 = 0x00;
    const SIGNER_CHAIN_CERTIFICATE: &[u8] = b"SIGNER-CHAIN-CERTIFICATE";
    const TSA_CERTIFICATE: &[u8] = b"TSA-CERTIFICATE";
    const SIGNER_STATUS: &[u8] = b"SIGNER-OCSP-RESPONSE";
    const TSA_STATUS: &[u8] = b"TSA-OCSP-RESPONSE";

    let cert_der = certificate_der();
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: None,
    };
    let material = ValidationMaterial {
        certificates: vec![SIGNER_CHAIN_CERTIFICATE.to_vec(), TSA_CERTIFICATE.to_vec()],
        ocsp_responses: vec![SIGNER_STATUS.to_vec(), TSA_STATUS.to_vec()],
        crls: Vec::new(),
    };
    let signature_timestamp = vec![DER_SEQUENCE_TAG, DER_EMPTY_LENGTH];
    let signed_lt = plan_document(
        Format::Pades,
        vec![DataObject {
            name: "document.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: minimal_pdf(),
        }],
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("PAdES plan")
    .finish(
        &parameters,
        &[b'S'; RSA_3072_SIG_LEN],
        &[signature_timestamp],
        &material,
    )
    .expect("PAdES-LT document");

    let certificate_objects = validation_object_bodies(&signed_lt, b"Certs");
    let status_objects = validation_object_bodies(&signed_lt, b"OCSPs");
    let carries = |objects: &[Vec<u8>], expected: &[u8]| {
        objects.iter().any(|object| {
            object
                .windows(expected.len())
                .any(|window| window == expected)
        })
    };
    assert_eq!(certificate_objects.len(), EXPECTED_TWO_OBJECTS);
    assert!(carries(&certificate_objects, SIGNER_CHAIN_CERTIFICATE));
    assert!(carries(&certificate_objects, TSA_CERTIFICATE));
    assert_eq!(status_objects.len(), EXPECTED_TWO_OBJECTS);
    assert!(carries(&status_objects, SIGNER_STATUS));
    assert!(carries(&status_objects, TSA_STATUS));

    let dss_at = signed_lt
        .windows(b"/Type /DSS".len())
        .position(|window| window == b"/Type /DSS")
        .expect("DSS object");
    let dss_end = signed_lt[dss_at..]
        .windows(b"endobj".len())
        .position(|window| window == b"endobj")
        .map(|length| {
            dss_at
                .saturating_add(length)
                .saturating_add(b"endobj".len())
        })
        .expect("end of DSS object");

    let archive = prepare_document_timestamp(&signed_lt, ARCHIVE_TS_CAPACITY)
        .expect("archive timestamp placeholder");
    let [first_start, first_length, second_start, second_length] = archive.byte_range;
    assert_eq!(first_start, 0);
    assert!(
        dss_end <= first_length,
        "the archive ByteRange must cover the complete DSS object"
    );
    assert_eq!(
        second_start.saturating_add(second_length),
        archive.document.len(),
        "the archive ByteRange must run to the end of its revision"
    );
    assert_eq!(
        &archive.signed_octets()[dss_at..dss_end],
        &signed_lt[dss_at..dss_end],
        "the archive digest input must contain the DSS unchanged"
    );

    let timestamped = archive
        .finish(&[DER_SEQUENCE_TAG, DER_EMPTY_LENGTH])
        .expect("archive timestamp fits");
    let timestamp_at = timestamped
        .windows(b"/Type /DocTimeStamp".len())
        .position(|window| window == b"/Type /DocTimeStamp")
        .expect("document timestamp dictionary");
    assert!(dss_at < timestamp_at);
    assert!(
        timestamp_at >= signed_lt.len(),
        "the document timestamp must be a revision after the DSS"
    );
    assert_eq!(
        &timestamped[..signed_lt.len()],
        signed_lt.as_slice(),
        "adding the archive timestamp must not rewrite the LT revision"
    );
}

/// Each signature field has one fully-qualified name. Reusing a
/// fixed name makes a later revision look like a second value for the
/// first field, which validators report as an inconsistent signature
/// dictionary.
#[test]
fn repeated_signatures_and_timestamps_have_unique_field_names() {
    let first_signature = prepare(
        &minimal_pdf(),
        &SignatureMetadata::default(),
        SMALL_PLACEHOLDER_CAPACITY,
    )
    .expect("first signature prepares");
    let once_signed = first_signature.finish(&[1]).expect("first signature fits");
    let second_signature = prepare(
        &once_signed,
        &SignatureMetadata::default(),
        SMALL_PLACEHOLDER_CAPACITY,
    )
    .expect("second signature prepares");
    let twice_signed = second_signature
        .finish(&[SECOND_SIG_BYTE])
        .expect("second signature fits");

    let first_timestamp = prepare_document_timestamp(&twice_signed, SMALL_PLACEHOLDER_CAPACITY)
        .expect("first timestamp prepares");
    let once_timestamped = first_timestamp
        .finish(&[FIRST_TS_BYTE])
        .expect("first timestamp fits");
    let second_timestamp =
        prepare_document_timestamp(&once_timestamped, SMALL_PLACEHOLDER_CAPACITY)
            .expect("second timestamp prepares");
    let finished = second_timestamp
        .finish(&[SECOND_TS_BYTE])
        .expect("second timestamp fits");
    let text = String::from_utf8_lossy(&finished);

    for name in ["Signature4", "Signature6", "Timestamp8", "Timestamp10"] {
        assert_eq!(
            text.matches(&format!("/T ({name})")).count(),
            1,
            "field name {name} must identify exactly one field"
        );
    }
    assert!(!text.contains("/T (Signature1)"));
    assert!(!text.contains("/T (Timestamp1)"));
}

/// Object numbers do not reserve field names. A form may already
/// use the exact spelling derived from the next object number, so
/// the writer must inspect the form rather than emit a duplicate
/// fully-qualified name.
#[test]
fn a_preexisting_field_name_collision_is_disambiguated() {
    for (existing, timestamp) in [("Signature5", false), ("Timestamp5", true)] {
        let pdf = pdf_with_existing_field(existing);
        let placeholder = if timestamp {
            prepare_document_timestamp(&pdf, SMALL_PLACEHOLDER_CAPACITY)
        } else {
            prepare(
                &pdf,
                &SignatureMetadata::default(),
                SMALL_PLACEHOLDER_CAPACITY,
            )
        }
        .expect("field-name collision is resolved");
        let text = String::from_utf8_lossy(&placeholder.document);
        assert_eq!(
            text.matches(&format!("/T ({existing})")).count(),
            1,
            "the existing field remains unique"
        );
        assert_eq!(
            text.matches(&format!("/T ({existing}-2)")).count(),
            1,
            "the new field receives a free name"
        );
    }
}

/// Individually valid partial names must not combine into an
/// unbounded fully-qualified field name while walking `/Kids`.
#[test]
fn an_overlong_fully_qualified_field_name_is_refused() {
    let parent = "A".repeat(MAX_FIELD_NAME_BYTES);
    let objects = format!(
        "4 0 obj\n<< /T ({parent}) /Kids [5 0 R] >>\nendobj\n\
         5 0 obj\n<< /T (B) >>\nendobj\n"
    );
    let index = fragment_index(objects.as_bytes());
    let catalog = b"<< /AcroForm << /Fields [4 0 R] >> >>";

    assert_eq!(
        existing_field_names(&index, catalog),
        Err(PdfError::UnreadableForm)
    );
}

/// Existing category arrays can be indirect, names can be escaped,
/// and category-looking bytes can live in comments, strings and
/// nested dictionaries. Only the three top-level semantic keys are
/// merged; VRI and extension entries remain byte-for-byte present.
#[test]
fn dss_merge_is_token_aware_deduplicated_and_retains_extensions() {
    let mut store = concat!(
        "<< /Type /DSS /C#65rts 5 0 R /CertsExtra [99 0 R]\n",
        "/OCSPs [7 0 R % ] /Certs 77 0 R\n",
        "] /CRLs [8 0 R]\n",
        "/VRI << /One << /Certs [6 0 R] >> >>\n",
        "/Future [(text ] /Certs 66 0 R) << /OCSPs [88 0 R] >>]\n",
        "/Raw (raw-X-byte) /Extension 10 0 R >>"
    )
    .as_bytes()
    .to_vec();
    let marker = b"raw-X-byte";
    let raw_at = store
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("raw marker")
        .saturating_add(b"raw-".len());
    store[raw_at] = RAW_PDF_STRING_BYTE;
    let original = pdf_with_indirect_dss_store(store);

    let updated = append_validation_store(
        &original,
        &[b"CERT-NEW".to_vec(), b"CERT-NEW".to_vec()],
        &[b"OCSP-NEW".to_vec()],
        &[],
    )
    .expect("validation store appends");
    let index = PdfIndex::parse(&updated).expect("updated PDF indexes");
    let latest_store = index
        .object_body(DSS_OBJECT_NUMBER)
        .expect("DSS object is reissued");
    let text = String::from_utf8_lossy(&latest_store);

    assert!(
        text.contains("/C#65rts [6 0 R 11 0 R]"),
        "escaped Certs key is merged and duplicate references disappear: {text}"
    );
    assert!(
        text.contains("/OCSPs [7 0 R 12 0 R]"),
        "direct OCSP array is merged across a bracket-looking comment: {text}"
    );
    assert!(
        text.contains("/CRLs [8 0 R]"),
        "untouched CRL survives: {text}"
    );
    assert!(
        text.contains("/CertsExtra [99 0 R]"),
        "a prefixed name is not the Certs key: {text}"
    );
    assert!(
        text.contains("/VRI << /One << /Certs [6 0 R] >> >>"),
        "nested VRI is retained: {text}"
    );
    assert!(
        text.contains("/Future [(text ] /Certs 66 0 R) << /OCSPs [88 0 R] >>]"),
        "strings and nested values are retained: {text}"
    );
    assert!(text.contains("/Extension 10 0 R"));
    assert!(
        latest_store.contains(&RAW_PDF_STRING_BYTE),
        "raw PDF string byte is retained"
    );
    assert_eq!(
        updated
            .windows(b"stream\nCERT-NEW".len())
            .filter(|window| *window == b"stream\nCERT-NEW")
            .count(),
        1,
        "duplicate input blobs produce one stream"
    );
}

#[test]
fn an_unreadable_existing_dss_array_is_refused() {
    let original = pdf_with_indirect_dss_store(b"<< /Certs [6 0 R false] >>".to_vec());
    assert_eq!(
        append_validation_store(&original, &[b"new".to_vec()], &[], &[]),
        Err(PdfError::UnreadableValidationStore),
        "malformed earlier evidence must not be silently discarded"
    );
}

#[test]
fn retained_pdf_values_have_a_nesting_limit() {
    let nested =
        |depth: usize| format!("<< /Future {}0{} >>", "[".repeat(depth), "]".repeat(depth));
    assert!(
        PdfDictionary::parse(nested(MAX_PDF_VALUE_DEPTH - 1).as_bytes()).is_ok(),
        "the root dictionary plus one array fewer than the bound is the depth limit"
    );
    assert!(matches!(
        PdfDictionary::parse(nested(MAX_PDF_VALUE_DEPTH).as_bytes()),
        Err(PdfError::NestingTooDeep)
    ));
}

#[test]
fn refuses_what_is_not_a_pdf() {
    assert!(matches!(
        prepare(
            b"not a pdf",
            &SignatureMetadata::default(),
            STANDARD_TEST_CAPACITY
        ),
        Err(PdfError::NotAPdf)
    ));
}

#[test]
fn byte_range_covers_everything_except_the_signature() {
    let placeholder = prepare(
        &minimal_pdf(),
        &SignatureMetadata::default(),
        DEFAULT_SIGNATURE_CAPACITY,
    )
    .expect("prepares");

    let [start1, len1, start2, len2] = placeholder.byte_range;
    let document = &placeholder.document;

    // The hole is exactly the hex string, brackets included.
    assert_eq!(start1, 0);
    assert_eq!(document[len1], b'<', "first span ends at the '<'");
    assert_eq!(document[start2 - 1], b'>', "second span starts after '>'");
    assert_eq!(
        start2 + len2,
        document.len(),
        "second span runs to end of file"
    );
    // Nothing outside the two spans except the hole itself.
    assert_eq!(
        document.len() - (len1 + len2),
        DEFAULT_SIGNATURE_CAPACITY * HEX_CHARS_PER_BYTE + HEX_BRACKET_OVERHEAD
    );
}

#[test]
fn the_original_bytes_are_untouched() {
    let original = minimal_pdf();
    let placeholder = prepare(
        &original,
        &SignatureMetadata::default(),
        MEDIUM_TEST_CAPACITY,
    )
    .expect("prepares");
    assert_eq!(
        &placeholder.document[..original.len()],
        original.as_slice(),
        "an incremental update must not rewrite a single original byte"
    );
}

#[test]
fn a_signature_that_does_not_fit_is_refused() {
    let placeholder = prepare(
        &minimal_pdf(),
        &SignatureMetadata::default(),
        TINY_TEST_CAPACITY,
    )
    .expect("prepares");
    assert_eq!(
        placeholder.finish(&[0_u8; OVERSIZED_SIG_LEN]),
        Err(PdfError::SignatureTooLarge {
            needed: u32::try_from(OVERSIZED_SIG_LEN).expect("u32"),
            capacity: u32::try_from(TINY_TEST_CAPACITY).expect("u32"),
        })
    );
}

#[test]
fn finishing_moves_nothing() {
    let placeholder = prepare(
        &minimal_pdf(),
        &SignatureMetadata::default(),
        MEDIUM_TEST_CAPACITY,
    )
    .expect("prepares");
    let before = placeholder.document.len();
    let contents_open = placeholder.contents_open;
    let signed = placeholder
        .finish(&[SAMPLE_SIG_BYTE; SAMPLE_SIG_LEN])
        .expect("fits");
    assert_eq!(signed.len(), before, "splicing must not resize the file");
    assert_eq!(signed[contents_open], b'<');
    assert_eq!(
        &signed[contents_open + 1..contents_open + HEX_PREFIX_END_OFFSET],
        b"ABAB"
    );
}

#[test]
fn metadata_strings_are_escaped() {
    let metadata = SignatureMetadata {
        reason: Some("a (parenthesised) reason".to_owned()),
        ..SignatureMetadata::default()
    };
    let placeholder = prepare(&minimal_pdf(), &metadata, STANDARD_TEST_CAPACITY).expect("prepares");
    let text = String::from_utf8_lossy(&placeholder.document);
    assert!(
        text.contains(r"/Reason (a \(parenthesised\) reason)"),
        "parentheses must be escaped or the dictionary ends early"
    );
}

/// The page tree is walked through the dictionary grammar: a
/// `/Kidsx` key, a `/Kids` inside a nested dictionary and one
/// spelled inside a string are not the node's `/Kids`.
#[test]
fn the_page_tree_walk_reads_kids_through_the_grammar() {
    let pdf = b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kidsx [9 0 R] /Extra << /Kids [8 0 R] >> \
/Note (/Kids [7 0 R]) /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Kids [7 0 R] >> >>\nendobj\n\
4 0 obj\n<< /Type /Page /Parent 2 0 R /Kidsx [7 0 R] >>\nendobj\n";
    let index = fragment_index(pdf);
    let catalog = object_body(pdf, 1).expect("catalog");
    assert_eq!(
        super::super::first_page_number(&index, &catalog),
        Ok(FIRST_PAGE_OBJECT_NUMBER)
    );
    assert_eq!(
        super::super::last_page_number(&index, &catalog),
        Ok(LAST_PAGE_OBJECT_NUMBER)
    );
}

/// `/ID` is carried forward only when it is the trailer's own key:
/// not from inside a string, a nested dictionary or a longer name.
#[test]
fn only_the_trailer_s_own_id_is_carried_forward() {
    let index = fragment_index(b"%PDF-1.7\n");
    assert!(
        super::super::trailer_carry_forward(
            &index,
            b"<< /Size 5 /Root 1 0 R /Note (/ID [<AA><BB>]) /IDx [<CC>] \
              /Extra << /ID [<DD><EE>] >> >>"
        )
        .is_empty()
    );
    assert_eq!(
        super::super::trailer_carry_forward(
            &index,
            b"<< /Note (/ID [<AA><BB>]) /ID [<CC> <DD>] /Info 4 0 R >>"
        ),
        b" /ID [<CC> <DD>] /Info 4 0 R"
    );
}
