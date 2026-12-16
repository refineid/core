// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DateOfBirth, Iso8601Error, IssueDate, MrzDate, PersonalisationTime};

#[test]
fn wire_dates_parse_and_render_canonically() {
    let dob = DateOfBirth::from_yyyymmdd(*b"19850714").expect("dob");
    assert_eq!(dob.to_string(), "1985-07-14");
    let mrz = MrzDate::from_mrz_yymmdd(*b"850714").expect("mrz");
    assert_eq!(mrz.date(), dob.date());
    assert_eq!(mrz.to_mrz_yymmdd(), "850714");
    let expiry = MrzDate::from_mrz_yymmdd(*b"310228").expect("expiry");
    assert_eq!(expiry.to_string(), "2031-02-28");
    let issued = IssueDate::from_yyyymmdd(*b"20260115").expect("issue");
    assert_eq!(issued.to_string(), "2026-01-15");
    let pt = PersonalisationTime::from_yyyymmddhhmmss(*b"20260115093045").expect("pt");
    assert_eq!(pt.to_string(), "2026-01-15T09:30:45");
}

#[test]
fn leap_year_validation_rejects_non_leap_feb29() {
    assert!(DateOfBirth::from_yyyymmdd(*b"20240229").is_ok());
    assert!(matches!(
        DateOfBirth::from_yyyymmdd(*b"20250229"),
        Err(Iso8601Error::DayOutOfRange { .. })
    ));
}
