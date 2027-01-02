// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::Date;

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
    assert_eq!(parsed.display_name(), "ERIKSSON ANNA MARIA");
    assert_eq!(parsed.display_personal_number(reference_date()), None);
    assert_eq!(
        parsed
            .display_birth_date(reference_date())
            .expect("birth date")
            .to_string(),
        "1974-08-12"
    );
    assert_eq!(
        parsed
            .display_expiry_date()
            .expect("expiry date")
            .to_string(),
        "2012-04-15"
    );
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
fn rejects_all_filler_td3_document_number() {
    const LINE1: &str = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
    const EMPTY_DOC_AND_NAT: &str = "<<<<<<<<<0UTO";
    const DOB_WITH_CD: &str = "7408122";
    const SEX: &str = "F";
    const EXPIRY_AND_OPT: &str = "1204159ZE184226B<<<<<12";
    let mrz = format!("{LINE1}{EMPTY_DOC_AND_NAT}{DOB_WITH_CD}{SEX}{EXPIRY_AND_OPT}");
    assert_eq!(
        ParsedMrz::parse_td3(&mrz),
        Err(TypedMrzError::Shape("TD3 MRZ document number is empty"))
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

#[test]
fn display_preserves_all_name_components_and_normalizes_short_country_codes() {
    let example = icao_td3_example().replace("UTO", "D<<");
    let mut parsed = ParsedMrz::parse_td3(&example).expect("TD3");
    assert_eq!(parsed.issuing_country.as_str(), "D");
    assert_eq!(parsed.display_issuing_country(), Some("DEU"));
    assert_eq!(parsed.display_nationality(), Some("DEU"));
    parsed.nationality = crate::IcaoCountry::new("ZZ").expect("short code");
    assert_eq!(parsed.display_nationality(), None);
    assert_eq!(parsed.display_sex(), "F");
    parsed.sex = MrzSex::Unspecified;
    assert_eq!(parsed.display_sex(), "X");
    parsed.primary_identifier = crate::MrzSurname::new("DE<LA<ROSA".to_owned()).expect("surname");
    assert_eq!(parsed.display_name(), "DE LA ROSA ANNA MARIA");
    parsed.secondary_identifier = crate::MrzGivenName::new("<".to_owned()).expect("filler");
    assert_eq!(parsed.display_name(), "DE LA ROSA");
    assert_eq!(parsed.display_given_names(), None);
    let no_name = example.replace("ERIKSSON", "<<<<<<<<");
    assert!(ParsedMrz::parse_td3(&no_name).is_err());
}

const REFERENCE_DAY: [u8; crate::YYYYMMDD_LEN] = *b"20261229";
const PREVIOUS_YEAR_END: [u8; crate::YYYYMMDD_LEN] = *b"19731231";
const DAY_BEFORE_BIRTH: [u8; crate::YYYYMMDD_LEN] = *b"20040811";
const BIRTH_DAY: [u8; crate::YYYYMMDD_LEN] = *b"20040812";
const DAY_BEFORE_LEAP: [u8; crate::YYYYMMDD_LEN] = *b"20000228";
const LEAP_DATE: [u8; crate::YYYYMMDD_LEN] = *b"20000229";
const BIRTH_MRZ: [u8; crate::MRZ_YYMMDD_LEN] = *b"040812";
const LEAP_MRZ: [u8; crate::MRZ_YYMMDD_LEN] = *b"000229";

fn reference_date() -> Date {
    Date::from_yyyymmdd(REFERENCE_DAY).expect("reference date")
}
const ICAO_BIRTH_PREFIX: &str = "120874";

#[test]
fn only_valid_finnish_optional_data_can_resolve_the_birth_century() {
    let mut parsed = ParsedMrz::parse_td3(&icao_td3_example()).expect("TD3");
    parsed.nationality = crate::IcaoCountry::new("FIN").expect("nationality");
    parsed.optional_data = Some(format!("{ICAO_BIRTH_PREFIX}<002B"));
    assert!(parsed.display_personal_number(reference_date()).is_none());
    parsed.issuing_country = crate::IcaoCountry::new("FIN").expect("issuer");
    let expected = format!("{ICAO_BIRTH_PREFIX}-002B");
    assert!(parsed.display_personal_number(reference_date()) == Some(expected));

    // Wrong century, future year, invalid individual digits or range, invalid
    // checksum, and unrelated optional data must not supply a personal number.
    for suffix in [
        "G002B", "A002B", "<001A", "<900A", "<00XB", "<002C", "<002BX", "<",
    ] {
        parsed.optional_data = Some(format!("{ICAO_BIRTH_PREFIX}{suffix}"));
        assert!(parsed.display_personal_number(reference_date()).is_none());
        assert_eq!(
            parsed
                .display_birth_date(reference_date())
                .expect("fallback")
                .to_string(),
            "1974-08-12"
        );
    }
    let early_reference = Date::from_yyyymmdd(PREVIOUS_YEAR_END).expect("early reference");
    assert!(parsed.display_birth_date(early_reference).is_err());
}

#[test]
fn explicit_century_markers_require_a_matching_date_and_check_character() {
    const PREFIX: &str = "120804";
    let mut parsed = ParsedMrz::parse_td3(&icao_td3_example()).expect("TD3");
    parsed.issuing_country = crate::IcaoCountry::new("FIN").expect("issuer");
    parsed.optional_data = Some(format!("{PREFIX}Y8997"));
    assert!(parsed.display_personal_number(reference_date()).is_none());
    parsed.date_of_birth = crate::MrzDate::from_mrz_yymmdd(BIRTH_MRZ).expect("date");
    for (markers, expected) in [("-YXWVU", "1904-08-12"), ("ABCDEF", "2004-08-12")] {
        for marker in markers.chars() {
            parsed.optional_data = Some(format!("{PREFIX}{marker}8997"));
            assert!(parsed.display_personal_number(reference_date()) == parsed.optional_data);
            assert_eq!(
                parsed
                    .display_birth_date(reference_date())
                    .expect("date")
                    .to_string(),
                expected
            );
        }
    }
    parsed.optional_data = Some(format!("{PREFIX}Y899X"));
    assert!(parsed.display_personal_number(reference_date()).is_none());
    assert_eq!(
        parsed
            .display_birth_date(reference_date())
            .expect("fallback")
            .to_string(),
        "2004-08-12"
    );
}

#[test]
fn a_missing_separator_is_ambiguous_from_the_birth_date_onward() {
    const PREFIX: &str = "120804";
    let before = Date::from_yyyymmdd(DAY_BEFORE_BIRTH).expect("day before birth");
    let birth = Date::from_yyyymmdd(BIRTH_DAY).expect("birth date");
    let mut parsed = ParsedMrz::parse_td3(&icao_td3_example()).expect("TD3");
    parsed.issuing_country = crate::IcaoCountry::new("FIN").expect("issuer");
    parsed.date_of_birth = crate::MrzDate::from_mrz_yymmdd(BIRTH_MRZ).expect("date");
    parsed.optional_data = Some(format!("{PREFIX}<8997"));
    assert!(parsed.display_personal_number(before) == Some(format!("{PREFIX}-8997")));
    for reference in [birth, reference_date()] {
        assert!(parsed.display_personal_number(reference).is_none());
        assert_eq!(parsed.display_birth_date(reference), Ok(birth));
    }

    parsed.optional_data = Some(format!("{PREFIX}A8997"));
    assert!(parsed.display_personal_number(before).is_none());
    assert!(parsed.display_personal_number(birth) == parsed.optional_data);
    assert_eq!(
        parsed.display_birth_date(before).expect("date").to_string(),
        "1904-08-12"
    );
}

#[test]
fn a_leap_day_does_not_establish_a_missing_separator() {
    const PREFIX: &str = "290200";
    let before = Date::from_yyyymmdd(DAY_BEFORE_LEAP).expect("day before leap day");
    let leap_day = Date::from_yyyymmdd(LEAP_DATE).expect("leap day");
    let mut parsed = ParsedMrz::parse_td3(&icao_td3_example()).expect("TD3");
    parsed.issuing_country = crate::IcaoCountry::new("FIN").expect("issuer");
    parsed.date_of_birth = crate::MrzDate::from_mrz_yymmdd(LEAP_MRZ).expect("date");
    parsed.optional_data = Some(format!("{PREFIX}<002C"));
    assert!(parsed.display_personal_number(before).is_none());
    assert!(parsed.display_birth_date(before).is_err());
    assert!(parsed.display_personal_number(leap_day).is_none());
    assert_eq!(parsed.display_birth_date(leap_day), Ok(leap_day));
}
