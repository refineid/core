// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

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
