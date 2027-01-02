// Copyright Petri Koistinen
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

#[test]
fn td1_extended_document_number_preserves_trailing_optional_data() {
    const EXTENDED_WITH_OPT: &str = "I<FINABC123XYZ<4568<XYZ<<<<<<<";
    const EXTENDED_WITH_DOUBLE_FILLER_OPT: &str = "I<FINABC123XYZ<4568<<XYZ<<<<<<";
    const EXTENDED_LEADING_FILLER: &str = "I<FINABC123XYZ<<4568<<<<<<<<<<";
    const EXTENDED_EMPTY_CONT: &str = "I<FINABC123XYZ<9<XYZ<<<<<<<<<<";

    let raw = format!("{EXTENDED_WITH_OPT}{DOB_AND_CHECK}{SEX_AND_EXPIRY}<<<<<<<<<<<0{NAME_LINE}");
    let parsed = crate::ParsedMrz::parse_td1(&raw).expect("extended TD1 with optional data");
    assert_eq!(parsed.document_number, "ABC123XYZ456");
    assert_eq!(parsed.optional_data.as_deref(), Some("XYZ"));

    let mut dg1 = TEST_DG1_HEADER.to_vec();
    dg1.extend_from_slice(raw.as_bytes());
    let legacy = ParsedMrzTd1::parse(&dg1).expect("legacy extended TD1 with optional data");
    assert_eq!(legacy.document_number, "ABC123XYZ456");

    let double_filler = format!(
        "{EXTENDED_WITH_DOUBLE_FILLER_OPT}{DOB_AND_CHECK}{SEX_AND_EXPIRY}<<<<<<<<<<<0{NAME_LINE}"
    );
    let parsed_double =
        crate::ParsedMrz::parse_td1(&double_filler).expect("extended TD1 with leading < in opt1");
    assert_eq!(parsed_double.document_number, "ABC123XYZ456");
    assert_eq!(parsed_double.optional_data.as_deref(), Some("<XYZ"));

    let leading_filler =
        format!("{EXTENDED_LEADING_FILLER}{DOB_AND_CHECK}{SEX_AND_EXPIRY}<<<<<<<<<<<4{NAME_LINE}");
    assert_eq!(
        crate::ParsedMrz::parse_td1(&leading_filler),
        Err(crate::TypedMrzError::CheckDigit("document_number"))
    );

    let empty_cont =
        format!("{EXTENDED_EMPTY_CONT}{DOB_AND_CHECK}{SEX_AND_EXPIRY}<<<<<<<<<<<4{NAME_LINE}");
    assert_eq!(
        crate::ParsedMrz::parse_td1(&empty_cont),
        Err(crate::TypedMrzError::Shape("document_number_extended"))
    );
}

#[test]
fn td1_parsers_reject_all_filler_mandatory_fields() {
    const EMPTY_DOC_LINE: &str = "I<FIN<<<<<<<<<0<<<<<<<<<<<<<<<";
    const EMPTY_TYPE_LINE: &str = "<<FIN1234567897<<<<<<<<<<<<<<<";
    const EMPTY_ISSUER_LINE: &str = "I<<<<1234567897<<<<<<<<<<<<<<<";
    const NORMAL_LINE: &str = "I<FIN1234567897<<<<<<<<<<<<<<<";
    const ALT_DOB_AND_CHECK: &str = "8507147";
    const ALT_SEX_AND_EXPIRY: &str = "M3102282";
    const EMPTY_EXPIRY_FIELD: &str = "M<<<<<<0";
    const EMPTY_NAME_LINE: &str = "<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<";

    let empty_doc =
        format!("{EMPTY_DOC_LINE}{DOB_AND_CHECK}{SEX_AND_EXPIRY}<<<<<<<<<<<0{NAME_LINE}");
    assert_eq!(
        crate::ParsedMrz::parse_td1(&empty_doc),
        Err(crate::TypedMrzError::Shape("document_number"))
    );
    let mut dg1_empty_doc = TEST_DG1_HEADER.to_vec();
    dg1_empty_doc.extend_from_slice(empty_doc.as_bytes());
    assert!(ParsedMrzTd1::parse(&dg1_empty_doc).is_none());

    for bad_mrz in [
        format!(
            "{EMPTY_TYPE_LINE}{ALT_DOB_AND_CHECK}{ALT_SEX_AND_EXPIRY}FIN<<<<<<<<<<<8{NAME_LINE}"
        ),
        format!(
            "{EMPTY_ISSUER_LINE}{ALT_DOB_AND_CHECK}{ALT_SEX_AND_EXPIRY}FIN<<<<<<<<<<<8{NAME_LINE}"
        ),
        format!("{NORMAL_LINE}{ALT_DOB_AND_CHECK}{ALT_SEX_AND_EXPIRY}<<<<<<<<<<<<<<8{NAME_LINE}"),
        format!("{NORMAL_LINE}{ALT_DOB_AND_CHECK}{EMPTY_EXPIRY_FIELD}FIN<<<<<<<<<<<7{NAME_LINE}"),
        format!(
            "{NORMAL_LINE}{ALT_DOB_AND_CHECK}{ALT_SEX_AND_EXPIRY}FIN<<<<<<<<<<<8{EMPTY_NAME_LINE}"
        ),
    ] {
        let mut dg1 = TEST_DG1_HEADER.to_vec();
        dg1.extend_from_slice(bad_mrz.as_bytes());
        assert!(ParsedMrzTd1::parse(&dg1).is_none());
    }
}
