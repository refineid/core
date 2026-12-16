// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CommonName, FREE_TEXT_MAX_BYTES, FirstName, FreeTextError, GivenNamesText, NativeName,
    OrganizationName, Peuin, PeuinError, SecondName, SubjectIdentity, Surname, holder_line,
};

const SAMPLE_SURNAME: &str = "SPECIMEN-TRAVEL";
const SAMPLE_GIVEN: &str = "VILMA SOFIA";
const SAMPLE_FIRST: &str = "VILMA";
const SAMPLE_SECOND: &str = "SOFIA";
const SAMPLE_PEUIN: &str = "12345678X";
const SAMPLE_DIGIT_CHECKSUM_PEUIN: &str = "123456789";
const SHORT_PEUIN: &str = "1234567";
const SAMPLE_ORG: &str = "Testiorganisaatio Oy";
const SHORT_PEUIN_LEN: usize = 7;
const NON_DIGIT_OFFSET: usize = 2;

fn sample_identity() -> SubjectIdentity {
    SubjectIdentity::new()
        .with_surname(Surname::new(SAMPLE_SURNAME.to_owned()).expect("sample surname is valid"))
        .with_first_name(
            FirstName::new(SAMPLE_FIRST.to_owned()).expect("sample first name is valid"),
        )
        .with_second_name(
            SecondName::new(SAMPLE_SECOND.to_owned()).expect("sample second name is valid"),
        )
        .with_peuin(Peuin::new(SAMPLE_PEUIN).expect("sample PEUIN is valid"))
}

#[test]
fn an_organization_card_holder_line_names_the_organization() {
    let id = sample_identity().with_organization(
        OrganizationName::new(SAMPLE_ORG.to_owned()).expect("sample organization is valid"),
    );
    assert_eq!(id.person_string(), "SPECIMEN-TRAVEL VILMA SOFIA");
    assert_eq!(
        id.holder_line(),
        "SPECIMEN-TRAVEL VILMA SOFIA, Testiorganisaatio Oy"
    );
}

#[test]
fn a_citizen_card_holder_line_is_the_name_alone() {
    let id = sample_identity();
    assert_eq!(id.holder_line(), id.person_string());
}

#[test]
fn an_organization_without_a_name_shows_nothing() {
    let org = OrganizationName::new(SAMPLE_ORG.to_owned()).expect("sample organization is valid");
    assert_eq!(holder_line(String::new(), Some(&org)), "");
    let id = SubjectIdentity::new().with_organization(org);
    assert_eq!(id.holder_line(), "");
}

#[test]
fn display_renders_name_and_peuin_and_skips_none_fields() {
    assert_eq!(
        format!("{}", sample_identity()),
        format!("{SAMPLE_SURNAME} {SAMPLE_GIVEN} {SAMPLE_PEUIN}")
    );
    let empty = SubjectIdentity::default();
    assert_eq!(format!("{empty}"), "");
    assert!(empty.is_empty());
}

#[test]
fn peuin_validates_shape_and_characters() {
    let alpha = Peuin::new("12345678X").expect("eight digits plus alpha checksum parses");
    assert_eq!(alpha.as_str(), "12345678X");
    assert_eq!(alpha, "12345678X");
    let digit = Peuin::new(SAMPLE_DIGIT_CHECKSUM_PEUIN).expect("digit checksum parses");
    assert_eq!(format!("{digit}"), SAMPLE_DIGIT_CHECKSUM_PEUIN);
    assert!(matches!(
        Peuin::new(SHORT_PEUIN),
        Err(PeuinError::WrongLength {
            got: SHORT_PEUIN_LEN
        })
    ));
    assert!(matches!(
        Peuin::new("12X45678Y"),
        Err(PeuinError::NonDigit {
            at: NON_DIGIT_OFFSET,
            byte: b'X'
        })
    ));
    assert!(matches!(
        Peuin::new("12345678!"),
        Err(PeuinError::BadChecksum { byte: b'!' })
    ));
}

#[test]
fn free_text_and_given_name_splitting_validate_bounds() {
    assert!(matches!(
        Surname::new(String::new()),
        Err(FreeTextError::Empty)
    ));
    assert!(matches!(
        CommonName::new(String::new()),
        Err(FreeTextError::Empty)
    ));
    let overlong = FREE_TEXT_MAX_BYTES + 1;
    let huge = "a".repeat(overlong);
    assert_eq!(
        Surname::new(huge),
        Err(FreeTextError::TooLong {
            got: overlong,
            max: FREE_TEXT_MAX_BYTES
        })
    );
    let split = GivenNamesText::new("ANNA MARIA ELENA".to_owned())
        .expect("valid given names")
        .split();
    assert_eq!(split.first.as_deref(), Some("ANNA"));
    assert_eq!(split.second.as_deref(), Some("MARIA"));
    assert_eq!(split.additional.len(), 1);
    assert_eq!(split.additional[0].as_str(), "ELENA");
}

#[test]
fn native_name_title_cases_hyphenated_and_spaced_segments() {
    let native = NativeName::from_legacy_uppercase(SAMPLE_SURNAME).expect("title-casing succeeds");
    assert_eq!(native, "Specimen-Travel");
    let surname = Surname::new(SAMPLE_SURNAME.to_owned()).expect("valid surname");
    assert_eq!(surname.to_native(), "Specimen-Travel");
}

#[test]
fn identity_free_text_rejects_control_bidi_and_invisible_characters() {
    let cases = [
        "Alice\nFake".to_owned(),
        format!("Alice{}ecila", *super::BIDI_EMBEDDINGS_AND_OVERRIDES.end()),
        format!("Alice{}Fake", *super::BIDI_ISOLATES.start()),
        format!("Alice{}Smith", *super::ZERO_WIDTH_AND_MARKS.start()),
        format!("Alice{}Smith", super::BYTE_ORDER_MARK),
    ];
    for bad in cases {
        assert_eq!(
            CommonName::new(bad.clone()),
            Err(FreeTextError::ForbiddenCodePoint),
            "{bad:?} must be refused"
        );
        assert_eq!(
            OrganizationName::new(bad.clone()),
            Err(FreeTextError::ForbiddenCodePoint),
            "{bad:?} must be refused"
        );
    }
}
