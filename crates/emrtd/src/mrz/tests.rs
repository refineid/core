// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::Date;

use super::ParsedMrzTd1;

const TEST_MRZ_RAW: &[u8] = b"\
I<FIN1234567897<<<<<<<<<<<<<<<\
8507147\
M3102282FIN<<<<<<<<<<<8\
MEIKALAINEN<<MATTI<<<<<<<<<<<<";

/// Document number carried in `TEST_MRZ_RAW`.
const TEST_DOCUMENT_NUMBER: &str = "123456789";

const DG1_HEADER_LEN: usize = 5;
const TEST_DG1_HEADER: [u8; DG1_HEADER_LEN] = [0x61, 0x5D, 0x5F, 0x1F, 0x5A];

#[test]
fn parses_td1_mrz() {
    let mut dg1 = TEST_DG1_HEADER.to_vec();
    dg1.extend_from_slice(TEST_MRZ_RAW);

    let parsed = ParsedMrzTd1::parse(&dg1).expect("parsed mrz");
    assert_eq!(parsed.issuing_country, "FIN");
    assert_eq!(parsed.document_number, TEST_DOCUMENT_NUMBER);
    assert_eq!(parsed.primary_identifier, "MEIKALAINEN");
    assert_eq!(parsed.secondary_identifier, "MATTI");
    assert_eq!(parsed.sex, 'M');
}

const TRAILING_BYTE: u8 = 0x00;

#[test]
fn rejects_trailing_bytes_and_bad_check_digit() {
    let mut trailing = TEST_DG1_HEADER.to_vec();
    trailing.extend_from_slice(TEST_MRZ_RAW);
    trailing.push(TRAILING_BYTE);
    assert!(ParsedMrzTd1::parse(&trailing).is_none());

    let mut bad_digit = TEST_DG1_HEADER.to_vec();
    bad_digit.extend_from_slice(TEST_MRZ_RAW);
    let composite_pos = DG1_HEADER_LEN + super::LINE_THREE_OFFSET - 1;
    bad_digit[composite_pos] = b'0';
    assert!(ParsedMrzTd1::parse(&bad_digit).is_none());
}

const EXTENDED_LINE: &str = "I<FINABC123XYZ<4568<<<<<<<<<<<";
const DOB_AND_CHECK: &str = "7408122";
const SEX_AND_EXPIRY: &str = "F1204159FIN";
const NAME_LINE: &str = "SAMPLE<<ALPHA<<<<<<<<<<<<<<<<<";
const REFERENCE_DAY: [u8; crate::YYYYMMDD_LEN] = *b"20261229";
const BIRTH_MRZ: [u8; crate::MRZ_YYMMDD_LEN] = *b"040812";

fn reference_date() -> Date {
    Date::from_yyyymmdd(REFERENCE_DAY).expect("reference date")
}

#[test]
fn both_td1_parsers_return_the_checked_document_number_without_optional_data() {
    let raw = format!("{EXTENDED_LINE}{DOB_AND_CHECK}{SEX_AND_EXPIRY}<<<<<<<<<<<2{NAME_LINE}");
    let mut dg1 = TEST_DG1_HEADER.to_vec();
    dg1.extend_from_slice(raw.as_bytes());
    let legacy = ParsedMrzTd1::parse(&dg1).expect("extended TD1");
    let parsed = crate::ParsedMrz::parse_td1(&raw).expect("typed extended TD1");
    assert_eq!(legacy.document_number, "ABC123XYZ456");
    assert_eq!(parsed.document_number, legacy.document_number);
    assert!(parsed.optional_data.is_none());
    assert!(parsed.optional_data_2.is_none());
    assert!(parsed.display_personal_number(reference_date()).is_none());
    const CHECKED_SUFFIX: &str = "4568";
    const BAD_SUFFIX: &str = "4567";
    let corrupted = raw.replace(CHECKED_SUFFIX, BAD_SUFFIX);
    assert!(matches!(
        crate::ParsedMrz::parse_td1(&corrupted),
        Err(crate::TypedMrzError::CheckDigit("document_number"))
    ));
}

#[test]
fn td1_personal_number_fields_are_checked_independently() {
    const PREFIX: &str = "120874";
    const ORDINARY_LINE: &str = "I<FINABC123XYZ9OTHER<<<<<<<<<<";
    for (line, check, first) in [
        (EXTENDED_LINE, '3', None),
        (ORDINARY_LINE, '2', Some("OTHER")),
    ] {
        let optional = format!("{PREFIX}<002B");
        let raw = format!("{line}{DOB_AND_CHECK}{SEX_AND_EXPIRY}{optional}{check}{NAME_LINE}");
        let mut parsed = crate::ParsedMrz::parse_td1(&raw).expect("TD1");
        assert_eq!(parsed.optional_data.as_deref(), first);
        assert!(parsed.optional_data_2.as_deref() == Some(optional.as_str()));
        assert!(parsed.display_personal_number(reference_date()) == Some(format!("{PREFIX}-002B")));
        parsed.optional_data = Some(format!("{PREFIX}<003C"));
        assert!(parsed.display_personal_number(reference_date()).is_none());
        parsed.optional_data_2 = None;
        assert!(parsed.display_personal_number(reference_date()) == Some(format!("{PREFIX}-003C")));
    }
}

#[test]
fn td1_retains_a_shared_birth_century_even_when_the_numbers_differ() {
    const PREFIX: &str = "120804";
    let raw = format!("{EXTENDED_LINE}{DOB_AND_CHECK}{SEX_AND_EXPIRY}<<<<<<<<<<<2{NAME_LINE}");
    let mut parsed = crate::ParsedMrz::parse_td1(&raw).expect("TD1");
    parsed.date_of_birth = crate::MrzDate::from_mrz_yymmdd(BIRTH_MRZ).expect("date");
    parsed.optional_data = Some(format!("{PREFIX}Y8997"));
    parsed.optional_data_2 = Some(format!("{PREFIX}X8986"));
    assert!(parsed.display_personal_number(reference_date()).is_none());
    assert_eq!(
        parsed
            .display_birth_date(reference_date())
            .expect("shared century")
            .to_string(),
        "1904-08-12"
    );

    parsed.optional_data_2 = Some(format!("{PREFIX}A8986"));
    assert!(parsed.display_personal_number(reference_date()).is_none());
    assert_eq!(
        parsed
            .display_birth_date(reference_date())
            .expect("fallback")
            .to_string(),
        "2004-08-12"
    );

    parsed.optional_data_2 = Some(format!("{PREFIX}<8986"));
    assert!(parsed.display_personal_number(reference_date()) == parsed.optional_data);
    parsed.optional_data_2 = parsed.optional_data.clone();
    assert!(parsed.display_personal_number(reference_date()) == parsed.optional_data);
}
