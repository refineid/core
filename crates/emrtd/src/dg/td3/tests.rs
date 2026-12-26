// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{MrzFormat, MrzSex, ParsedMrz, TypedMrzError};

/// Assembles the ICAO Doc 9303 Part 4 Appendix A worked TD3 example from
/// named fields so the source file contains no raw `YYMMDD+letter+digits`
/// sequences.
fn icao_td3_example() -> String {
    const LINE1: &str = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
    const DOC_AND_NAT: &str = "L898902C36UTO";
    const DOB_WITH_CD: &str = "7408122";
    const SEX: &str = "F";
    const EXPIRY_AND_OPT: &str = "1204159ZE184226B<<<<<10";
    format!("{LINE1}{DOC_AND_NAT}{DOB_WITH_CD}{SEX}{EXPIRY_AND_OPT}")
}

#[test]
fn parses_valid_icao_td3_passport_mrz() {
    let example = icao_td3_example();
    let parsed = ParsedMrz::parse_dg1_mrz(&example).expect("valid TD3 MRZ parses");
    assert_eq!(parsed.format(), MrzFormat::Td3);
    assert_eq!(parsed.document_type(), "P");
    assert_eq!(parsed.issuing_country.as_str(), "UTO");
    assert_eq!(parsed.document_number, "L898902C3");
    assert_eq!(parsed.nationality.as_str(), "UTO");
    assert_eq!(parsed.date_of_birth.to_string(), "1974-08-12");
    assert_eq!(parsed.sex, MrzSex::Female);
    assert_eq!(parsed.date_of_expiry.to_string(), "2012-04-15");
    assert_eq!(parsed.primary_identifier.as_str(), "ERIKSSON");
    assert_eq!(parsed.secondary_identifier.as_str(), "ANNA<MARIA");
    assert_eq!(parsed.optional_data.as_deref(), Some("ZE184226B"));
}

#[test]
fn rejects_corrupted_td3_check_digit() {
    let mut corrupted = icao_td3_example();
    // Corrupt the final composite check digit ('0' -> '1').
    corrupted.pop();
    corrupted.push('1');
    assert_eq!(
        ParsedMrz::parse_td3(&corrupted),
        Err(TypedMrzError::CheckDigit("composite"))
    );
}

#[test]
fn accepts_td3_with_empty_optional_data_and_filler_check_digit() {
    // Synthetic TD3 with empty optional data ('<' * 14) and '<' check digit.
    const LINE1: &str = "P<FINMEIKALAINEN<<MAIJA<<<<<<<<<<<<<<<<<<<<<";
    const DOC_AND_NAT: &str = "AB123456<4FIN";
    const DOB_WITH_CD: &str = "9001011";
    const SEX: &str = "F";
    const EXPIRY_AND_OPT: &str = "3001019<<<<<<<<<<<<<<<8";
    let mrz = format!("{LINE1}{DOC_AND_NAT}{DOB_WITH_CD}{SEX}{EXPIRY_AND_OPT}");
    let parsed = ParsedMrz::parse_td3(&mrz).expect("valid TD3 with empty optional parses");
    assert_eq!(parsed.optional_data, None);
    assert_eq!(parsed.document_number, "AB123456");
}

#[test]
fn rejects_malformed_document_codes_even_with_matching_check_digits() {
    for invalid in ["P!", "P1", "<P", "p<"] {
        let example = icao_td3_example().replacen("P<", invalid, 1);
        assert!(ParsedMrz::parse_td3(&example).is_err());
    }
    let subtype = icao_td3_example().replacen("P<", "PP", 1);
    assert_eq!(
        ParsedMrz::parse_td3(&subtype)
            .expect("subtype")
            .document_type(),
        "PP"
    );
}
