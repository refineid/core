// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DateOfBirth, Iso8601Error, IssueDate, MRZ_YYMMDD_LEN, MrzDate, PersonalisationTime,
    YYYYMMDD_LEN, YYYYMMDDHHMMSS_LEN,
};

/// Sample holder date of birth in `YYYYMMDD` wire format.
const SAMPLE_DOB_WIRE: [u8; YYYYMMDD_LEN] = *b"19850714";
/// Sample holder date of birth in MRZ `YYMMDD` text form.
const SAMPLE_DOB_MRZ_TEXT: &str = "850714";
/// Sample holder date of birth in MRZ `YYMMDD` wire bytes.
const SAMPLE_DOB_MRZ_WIRE: [u8; MRZ_YYMMDD_LEN] = *b"850714";
/// Sample document expiry date in MRZ `YYMMDD` wire bytes.
const SAMPLE_EXPIRY_MRZ_WIRE: [u8; MRZ_YYMMDD_LEN] = *b"310228";
/// Sample document issue date in `YYYYMMDD` wire format.
const SAMPLE_ISSUE_DATE_WIRE: [u8; YYYYMMDD_LEN] = *b"20260115";
/// Sample personalisation timestamp in `YYYYMMDDhhmmss` wire format.
const SAMPLE_PERSONALISATION_TIME_WIRE: [u8; YYYYMMDDHHMMSS_LEN] = *b"20260115093045";
/// Valid leap-day date in `YYYYMMDD` wire format.
const LEAP_DAY_VALID_WIRE: [u8; YYYYMMDD_LEN] = *b"20240229";
/// Invalid February 29 in a non-leap year (`YYYYMMDD` wire format).
const LEAP_DAY_NON_LEAP_YEAR_WIRE: [u8; YYYYMMDD_LEN] = *b"20250229";

#[test]
fn wire_dates_parse_and_render_canonically() {
    let dob = DateOfBirth::from_yyyymmdd(SAMPLE_DOB_WIRE).expect("dob");
    assert_eq!(dob.to_string(), "1985-07-14");
    let mrz = MrzDate::from_mrz_yymmdd(SAMPLE_DOB_MRZ_WIRE).expect("mrz");
    assert_eq!(mrz.date(), dob.date());
    assert_eq!(mrz.to_mrz_yymmdd(), SAMPLE_DOB_MRZ_TEXT);
    let expiry = MrzDate::from_mrz_yymmdd(SAMPLE_EXPIRY_MRZ_WIRE).expect("expiry");
    assert_eq!(expiry.to_string(), "2031-02-28");
    let issued = IssueDate::from_yyyymmdd(SAMPLE_ISSUE_DATE_WIRE).expect("issue");
    assert_eq!(issued.to_string(), "2026-01-15");
    let pt =
        PersonalisationTime::from_yyyymmddhhmmss(SAMPLE_PERSONALISATION_TIME_WIRE).expect("pt");
    assert_eq!(pt.to_string(), "2026-01-15T09:30:45");
}

#[test]
fn leap_year_validation_rejects_non_leap_feb29() {
    assert!(DateOfBirth::from_yyyymmdd(LEAP_DAY_VALID_WIRE).is_ok());
    assert!(matches!(
        DateOfBirth::from_yyyymmdd(LEAP_DAY_NON_LEAP_YEAR_WIRE),
        Err(Iso8601Error::DayOutOfRange { .. })
    ));
}
