// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_cms::identity::{FirstName, SecondName, Surname};

use super::{
    Dg11FullName, EmrtdConsistencyInputs, ParsedMrz, TypedMrzError, verify_emrtd_consistency,
};
use crate::iso8601::{DateOfBirth, YYYYMMDD_LEN};

const SAMPLE_TD1: &str = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";

/// Holder date of birth matching `SAMPLE_TD1`, in DG11 `YYYYMMDD` wire format.
const SAMPLE_DG11_DOB_WIRE: [u8; YYYYMMDD_LEN] = *b"19850714";

#[test]
fn td1_mrz_rejects_bad_check_digits() {
    let bad_doc = "\
IDFIN1234567890<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    assert_eq!(
        ParsedMrz::parse_td1(bad_doc),
        Err(TypedMrzError::CheckDigit("document_number"))
    );

    let bad_dob = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507140<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    assert_eq!(
        ParsedMrz::parse_td1(bad_dob),
        Err(TypedMrzError::CheckDigit("date_of_birth"))
    );

    let bad_exp = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102287FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    assert_eq!(
        ParsedMrz::parse_td1(bad_exp),
        Err(TypedMrzError::CheckDigit("date_of_expiry"))
    );

    let bad_composite = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<2\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";
    assert_eq!(
        ParsedMrz::parse_td1(bad_composite),
        Err(TypedMrzError::CheckDigit("composite"))
    );
}

#[test]
fn td1_mrz_and_consistency_check_match_finnish_transliteration() {
    let mrz = ParsedMrz::parse_td1(SAMPLE_TD1).expect("TD1 parse");
    assert_eq!(mrz.issuing_country.as_str(), "FIN");
    assert_eq!(mrz.primary_identifier.as_str(), "MAEKI");
    assert_eq!(mrz.secondary_identifier.as_str(), "MATTI<JOHANNES");

    let cert_sn = Surname::new("Mäki".to_owned()).expect("surname");
    let cert_first = FirstName::new("Matti".to_owned()).expect("first");
    let cert_second = SecondName::new("Johannes".to_owned()).expect("second");
    let dg11_name = Dg11FullName::new("Mäki<<Matti<Johannes".to_owned()).expect("dg11 name");
    let dg11_dob = DateOfBirth::from_yyyymmdd(SAMPLE_DG11_DOB_WIRE).expect("dob");

    let verdict = verify_emrtd_consistency(EmrtdConsistencyInputs {
        cert_surname: Some(&cert_sn),
        cert_first: Some(&cert_first),
        cert_second: Some(&cert_second),
        cert_additional: &[],
        dg11_full_name: Some(&dg11_name),
        dg11_dob: Some(&dg11_dob),
        mrz_primary: Some(&mrz.primary_identifier),
        mrz_secondary: Some(&mrz.secondary_identifier),
        mrz_dob: Some(&mrz.date_of_birth),
    });
    assert_eq!(verdict.cert_matches_dg11_surname, Some(true));
    assert_eq!(verdict.cert_matches_dg11_given, Some(true));
    assert_eq!(verdict.cert_transliterates_to_mrz_surname, Some(true));
    assert_eq!(verdict.cert_transliterates_to_mrz_given, Some(true));
    assert_eq!(verdict.mrz_dob_matches_dg11_dob, Some(true));
}
