// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_ber::{BerTag, OctetString, Sequence, tlv};

use super::{
    DOCUMENT_NUMBER_CHARS, DocumentNumber, DocumentNumberError, TAG_DOCUMENT_NUMBER_APPLICATION_26,
    TAG_DOCUMENT_NUMBER_OCTET_STRING,
};

/// Synthetic printed document number: two letters and seven digits.
const FIXTURE_DOCUMENT_NUMBER: &str = "AB1234567";

fn octet_string_tlv(value: &[u8]) -> Vec<u8> {
    let tag = u8::try_from(<OctetString as BerTag>::TAG).expect("tag fits one octet");
    tlv(tag, value).expect("fixture encodes")
}

#[test]
fn octet_string_form_parses_the_printed_number() {
    let number = DocumentNumber::parse_tlv(&octet_string_tlv(FIXTURE_DOCUMENT_NUMBER.as_bytes()))
        .expect("the documented form parses");
    assert_eq!(number.as_str(), FIXTURE_DOCUMENT_NUMBER);
    assert_eq!(number.as_str().len(), DOCUMENT_NUMBER_CHARS);
    assert_eq!(
        <OctetString as BerTag>::TAG,
        u16::from(TAG_DOCUMENT_NUMBER_OCTET_STRING)
    );
}

#[test]
fn application_26_form_parses_the_printed_number() {
    let der = tlv(
        TAG_DOCUMENT_NUMBER_APPLICATION_26,
        FIXTURE_DOCUMENT_NUMBER.as_bytes(),
    )
    .expect("fixture encodes");
    let number = DocumentNumber::parse_tlv(&der).expect("the Cosmo X form parses");
    assert_eq!(number.as_str(), FIXTURE_DOCUMENT_NUMBER);
}

#[test]
fn raw_ascii_form_parses_the_printed_number() {
    let number = DocumentNumber::from_ascii(FIXTURE_DOCUMENT_NUMBER.as_bytes())
        .expect("the plain ASCII form parses");
    assert_eq!(number.as_str(), FIXTURE_DOCUMENT_NUMBER);
    assert_eq!(
        DocumentNumber::from_ascii(b"UB001516"),
        Err(DocumentNumberError::WrongShape)
    );
}

#[test]
fn a_foreign_tag_is_refused() {
    let der = tlv(
        u8::try_from(<Sequence as BerTag>::TAG).expect("tag fits"),
        FIXTURE_DOCUMENT_NUMBER.as_bytes(),
    )
    .expect("fixture encodes");
    assert_eq!(
        DocumentNumber::parse_tlv(&der),
        Err(DocumentNumberError::UnexpectedTag)
    );
}

#[test]
fn a_truncated_or_overlong_object_is_refused() {
    let der = octet_string_tlv(FIXTURE_DOCUMENT_NUMBER.as_bytes());
    assert_eq!(
        DocumentNumber::parse_tlv(&der[..der.len() - 1]),
        Err(DocumentNumberError::Truncated)
    );
    let mut trailing = der;
    trailing.push(b' ');
    assert_eq!(
        DocumentNumber::parse_tlv(&trailing),
        Err(DocumentNumberError::LengthMismatch)
    );
    assert_eq!(
        DocumentNumber::parse_tlv(&[]),
        Err(DocumentNumberError::Truncated)
    );
    assert_eq!(
        DocumentNumber::parse_tlv(&[TAG_DOCUMENT_NUMBER_OCTET_STRING]),
        Err(DocumentNumberError::Truncated)
    );
}

#[test]
fn a_long_form_length_is_refused() {
    let der = [
        TAG_DOCUMENT_NUMBER_OCTET_STRING,
        super::SHORT_FORM_LENGTH_MAX.wrapping_add(1),
        u8::try_from(FIXTURE_DOCUMENT_NUMBER.len()).expect("fits"),
    ];
    assert_eq!(
        DocumentNumber::parse_tlv(&der),
        Err(DocumentNumberError::LongFormLength)
    );
}

#[test]
fn text_outside_the_printed_shape_is_refused() {
    for text in [
        "AB123456",
        "AB12345670",
        "ab1234567",
        "A11234567",
        "AB123456X",
        "",
    ] {
        let der = octet_string_tlv(text.as_bytes());
        assert_eq!(
            DocumentNumber::parse_tlv(&der),
            Err(DocumentNumberError::WrongShape),
            "{text:?} must not parse as a document number"
        );
    }
    /// A non-ASCII code point, outside the printed alphabet.
    const NON_ASCII: u32 = 0x00C4;
    let mut text = String::new();
    text.push(char::from_u32(NON_ASCII).expect("valid code point"));
    text.push_str("B0015161");
    assert_eq!(
        DocumentNumber::parse_tlv(&octet_string_tlv(text.as_bytes())),
        Err(DocumentNumberError::WrongShape)
    );
}
