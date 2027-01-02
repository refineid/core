// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

mod security;
mod selection;

use refineid_cms::identity::{FirstName, SecondName, Surname};

use super::{
    Dg11FullName, EmrtdConsistencyInputs, ParsedMrz, TypedMrzError, parse_dg11, parse_dg12,
    verify_emrtd_consistency,
};
use crate::iso8601::{DateOfBirth, YYYYMMDD_LEN};

/// BER `[APPLICATION 11]` wrapper tag for `EF.DG11` (ICAO Doc 9303 Part 10).
const DG11_TAG: u8 = 0x6B;
/// BER `[APPLICATION 12]` wrapper tag for `EF.DG12` (ICAO Doc 9303 Part 10).
const DG12_TAG: u8 = 0x6C;
/// BER constructed container tag `A0` for repeating DG11/DG12 entries.
const CONTAINER_A0_TAG: u8 = 0xA0;
/// Byte width of a two-byte BER-TLV tag (ITU-T X.690 section 8.1.2.4).
const TWO_BYTE_TAG_LEN: usize = 2;
/// Two-byte BER tag for DG11 `5F 0E` (full name).
const TAG_DG11_FULL_NAME: [u8; TWO_BYTE_TAG_LEN] = [0x5F, 0x0E];
/// Two-byte BER tag for DG11 `5F 0F` (other name).
const TAG_DG11_OTHER_NAME: [u8; TWO_BYTE_TAG_LEN] = [0x5F, 0x0F];
/// Two-byte BER tag for DG11 `5F 11` (place of birth).
const TAG_DG11_PLACE_OF_BIRTH: [u8; TWO_BYTE_TAG_LEN] = [0x5F, 0x11];
/// Two-byte BER tag for DG11 `5F 17` (other travel document numbers).
const TAG_DG11_OTHER_TD_NUMBERS: [u8; TWO_BYTE_TAG_LEN] = [0x5F, 0x17];
/// Two-byte BER tag for DG12 `5F 19` (issuing authority).
const TAG_DG12_ISSUING_AUTHORITY: [u8; TWO_BYTE_TAG_LEN] = [0x5F, 0x19];
/// Two-byte BER tag for DG12 `5F 1A` (name of other person).
const TAG_DG12_OTHER_PERSON: [u8; TWO_BYTE_TAG_LEN] = [0x5F, 0x1A];
/// Two-byte BER tag for DG12 `5F 1B` (endorsements).
const TAG_DG12_ENDORSEMENTS: [u8; TWO_BYTE_TAG_LEN] = [0x5F, 0x1B];

const SAMPLE_TD1: &str = "\
IDFIN1234567897<<<<<<<<<<<<<<<\
8507147<3102282FIN<<<<<<<<<<<8\
MAEKI<<MATTI<JOHANNES<<<<<<<<<";

/// Holder date of birth matching `SAMPLE_TD1`, in DG11 `YYYYMMDD` wire format.
const SAMPLE_DG11_DOB_WIRE: [u8; YYYYMMDD_LEN] = *b"19850714";

fn tlv2(tag: [u8; TWO_BYTE_TAG_LEN], value: &[u8]) -> Vec<u8> {
    let len = u8::try_from(value.len()).expect("short test TLV");
    let mut out = Vec::with_capacity(tag.len() + 1 + value.len());
    out.extend_from_slice(&tag);
    out.push(len);
    out.extend_from_slice(value);
    out
}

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

#[test]
fn dg11_and_dg12_reject_invalid_utf8_without_lossy_replacement() {
    /// Invalid UTF-8 octet that cannot appear anywhere in valid UTF-8 (RFC 3629 section 4).
    const INVALID_UTF8_BYTE: u8 = 0xFF;

    let bad_name = [b"M".as_slice(), &[INVALID_UTF8_BYTE], b"ki".as_slice()].concat();
    let bad_other_td = [b"AB12<CD".as_slice(), &[INVALID_UTF8_BYTE]].concat();
    let valid_other_name = tlv2(TAG_DG11_OTHER_NAME, b"Matti");
    let bad_other_name = tlv2(TAG_DG11_OTHER_NAME, &bad_name);
    let container_a0 = refineid_ber::tlv(
        CONTAINER_A0_TAG,
        &[bad_other_name, valid_other_name].concat(),
    )
    .expect("A0 tlv");

    let dg11_body = [
        tlv2(TAG_DG11_FULL_NAME, &bad_name),
        tlv2(TAG_DG11_PLACE_OF_BIRTH, "Helsinki".as_bytes()),
        tlv2(TAG_DG11_OTHER_TD_NUMBERS, &bad_other_td),
        container_a0,
    ]
    .concat();
    let dg11_wire = refineid_ber::tlv(DG11_TAG, &dg11_body).expect("dg11 tlv");
    let dg11 = parse_dg11(&dg11_wire).expect("dg11 envelope parses");
    assert_eq!(dg11.full_name, None);
    assert_eq!(
        dg11.place_of_birth.as_ref().map(|p| p.as_str()),
        Some("Helsinki")
    );
    assert!(dg11.other_td_numbers.is_empty());
    assert_eq!(dg11.other_names.len(), 1);
    assert_eq!(dg11.other_names[0].as_str(), "Matti");

    let valid_person = tlv2(TAG_DG12_OTHER_PERSON, b"Anna");
    let bad_person = tlv2(TAG_DG12_OTHER_PERSON, &bad_name);
    let dg12_a0 =
        refineid_ber::tlv(CONTAINER_A0_TAG, &[bad_person, valid_person].concat()).expect("A0 tlv");
    let dg12_body = [
        tlv2(TAG_DG12_ISSUING_AUTHORITY, &bad_name),
        tlv2(TAG_DG12_ENDORSEMENTS, b"Valid"),
        dg12_a0,
    ]
    .concat();
    let dg12_wire = refineid_ber::tlv(DG12_TAG, &dg12_body).expect("dg12 tlv");
    let dg12 = parse_dg12(&dg12_wire).expect("dg12 envelope parses");
    assert_eq!(dg12.issuing_authority, None);
    assert_eq!(
        dg12.endorsements.as_ref().map(|e| e.as_str()),
        Some("Valid")
    );
    assert_eq!(dg12.other_persons.len(), 1);
    assert_eq!(dg12.other_persons[0].as_str(), "Anna");
}

#[test]
fn personal_data_error_emrtd_not_present_formats_clearly() {
    let err: crate::PersonalDataError<&str> = crate::PersonalDataError::EmrtdNotPresent;
    assert_eq!(
        err.to_string(),
        "this card does not carry an ICAO eMRTD application"
    );
}
