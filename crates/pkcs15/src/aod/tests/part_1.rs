// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AUTH_ID_PIN1, AUTH_ID_PUK, AuthenticationObjects, AuthenticationObjectsError,
    AuthenticationObjectsRead, BerEncoder, BerTag, BitString, CITIZEN_PIN1_MIN,
    CITIZEN_PIN1_REFERENCE, CITIZEN_PIN2_MIN, CITIZEN_PIN2_REFERENCE, CITIZEN_PUK_MIN,
    CITIZEN_PUK_REFERENCE, CITIZEN_STORED_LENGTH, EMPTY_FLAGS, END_OF_CONTENTS_OCTET,
    ENUMERATED_TAG, ESTONIAN_PIN1_FLAGS, ESTONIAN_PUK_FLAGS, FF_PAD_SLICE, FLAGS_OCTET,
    FLAGS_UNUSED_BITS, FileContent, FileEnd, Fixture, INVALID_UNUSED_BITS, Integer,
    ORGANIZATION_PIN1_MAX, ORGANIZATION_PIN1_MIN, ORGANIZATION_PIN1_REFERENCE,
    ORGANIZATION_PIN1_STORED, OTHER_AUTHENTICATION_KIND_TAG, ObjectIdentifier, PAD_CHAR_FF,
    PAD_CHAR_ZERO, PADDING_LENGTH, PASSWORD_TYPE_ASCII_NUMERIC, PASSWORD_TYPE_BCD,
    PWD_REFERENCE_DEFAULT, PasswordLengthRange, TWO_OCTET_LENGTH, TWO_OCTET_PAD_CHAR,
    ZERO_PAD_SLICE, attributes, file, integer, object_around, range, tag,
};

#[test]
fn the_citizen_layout_lists_three_password_objects() {
    let bytes = file(&[
        Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN),
        Fixture::citizen(CITIZEN_PIN2_REFERENCE, CITIZEN_PIN2_MIN),
        Fixture::citizen(CITIZEN_PUK_REFERENCE, CITIZEN_PUK_MIN),
    ]);
    let objects = AuthenticationObjects::parse(&bytes).expect("parses");
    let listed: Vec<_> = objects
        .passwords()
        .iter()
        .map(|object| (object.reference(), object.lengths()))
        .collect();
    assert_eq!(
        listed,
        [
            (
                CITIZEN_PIN1_REFERENCE,
                range(CITIZEN_PIN1_MIN, CITIZEN_STORED_LENGTH)
            ),
            (
                CITIZEN_PIN2_REFERENCE,
                range(CITIZEN_PIN2_MIN, CITIZEN_STORED_LENGTH)
            ),
            (
                CITIZEN_PUK_REFERENCE,
                range(CITIZEN_PUK_MIN, CITIZEN_STORED_LENGTH)
            ),
        ]
    );
}

#[test]
fn parses_flags_stored_length_pad_char_and_auth_id_graph() {
    let bytes = file(&[
        Fixture {
            auth_id: AUTH_ID_PIN1,
            protecting_auth_id: Some(AUTH_ID_PUK),
            flags: ESTONIAN_PIN1_FLAGS,
            pad_char: Some(FF_PAD_SLICE),
            ..Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN)
        },
        Fixture {
            auth_id: AUTH_ID_PUK,
            protecting_auth_id: None,
            flags: ESTONIAN_PUK_FLAGS,
            pad_char: Some(ZERO_PAD_SLICE),
            ..Fixture::citizen(CITIZEN_PUK_REFERENCE, CITIZEN_PUK_MIN)
        },
    ]);
    let objects = match AuthenticationObjects::of(FileContent::from_read(
        bytes.clone(),
        FileEnd::Confirmed,
    )) {
        AuthenticationObjectsRead::Parsed(objects) => Some(objects),
        AuthenticationObjectsRead::Incomplete | AuthenticationObjectsRead::Malformed(_) => None,
    }
    .expect("confirmed EF.AOD parses");
    assert_eq!(
        AuthenticationObjects::of(FileContent::from_read(bytes, FileEnd::Incomplete)),
        AuthenticationObjectsRead::Incomplete
    );

    let pin1_id = ObjectIdentifier::of(vec![AUTH_ID_PIN1]).expect("valid id");
    let pin1 = objects
        .unique_by_auth_id(&pin1_id)
        .expect("PIN1 found by authId");
    assert!(pin1.flags().needs_padding());
    assert!(pin1.flags().local());
    assert!(pin1.flags().exchange_ref_data());
    assert!(!pin1.flags().unblocking_password());
    assert_eq!(pin1.stored_length(), CITIZEN_STORED_LENGTH);
    assert_eq!(pin1.pad_char(), Some(PAD_CHAR_FF));

    let puk_id = pin1
        .protecting_auth_id()
        .expect("PIN1 names its protecting PUK authId");
    let puk = objects
        .unique_by_auth_id(puk_id)
        .expect("PUK found by protecting authId");
    assert!(puk.flags().needs_padding());
    assert!(puk.flags().unblocking_password());
    assert_eq!(puk.pad_char(), Some(PAD_CHAR_ZERO));
}

#[test]
fn rejects_malformed_pad_char_and_malformed_pwd_flags() {
    let two_byte_pad = file(&[Fixture {
        pad_char: Some(TWO_OCTET_PAD_CHAR),
        ..Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN)
    }]);
    assert_eq!(
        AuthenticationObjects::parse(&two_byte_pad),
        Err(AuthenticationObjectsError::MalformedPadChar)
    );

    let empty_pad = file(&[Fixture {
        pad_char: Some(&[]),
        ..Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN)
    }]);
    assert_eq!(
        AuthenticationObjects::parse(&empty_pad),
        Err(AuthenticationObjectsError::MalformedPadChar)
    );

    let bad_flags_slice: &[u8] = &[INVALID_UNUSED_BITS, FLAGS_OCTET];
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(tag(<BitString as BerTag>::TAG), bad_flags_slice)
        .expect("encodes");
    fields
        .push_tlv(tag(ENUMERATED_TAG), &[PASSWORD_TYPE_ASCII_NUMERIC])
        .expect("encodes");
    fields
        .push_tlv(tag(<Integer as BerTag>::TAG), &integer(CITIZEN_PIN1_MIN))
        .expect("encodes");
    fields
        .push_tlv(
            tag(<Integer as BerTag>::TAG),
            &integer(CITIZEN_STORED_LENGTH),
        )
        .expect("encodes");
    assert_eq!(
        AuthenticationObjects::parse(&object_around(AUTH_ID_PIN1, None, &fields.finish())),
        Err(AuthenticationObjectsError::MalformedBitString("pwdFlags"))
    );
}

#[test]
fn a_reference_is_reported_from_the_listed_objects() {
    let bytes = file(&[
        Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN),
        Fixture::citizen(CITIZEN_PIN2_REFERENCE, CITIZEN_PIN2_MIN),
    ]);
    let objects = AuthenticationObjects::parse(&bytes).expect("parses");
    assert!(objects.lists_reference(CITIZEN_PIN1_REFERENCE));
    assert!(!objects.lists_reference(CITIZEN_PUK_REFERENCE));
    assert_eq!(
        objects
            .unique_by_reference(CITIZEN_PIN1_REFERENCE)
            .map(super::super::PasswordObject::reference),
        Some(CITIZEN_PIN1_REFERENCE)
    );
}

#[test]
fn max_length_wins_over_stored_length() {
    let bytes = file(&[Fixture {
        auth_id: AUTH_ID_PIN1,
        protecting_auth_id: None,
        flags: EMPTY_FLAGS,
        password_type: PASSWORD_TYPE_ASCII_NUMERIC,
        min: ORGANIZATION_PIN1_MIN,
        stored: ORGANIZATION_PIN1_STORED,
        max: Some(ORGANIZATION_PIN1_MAX),
        reference: Some(ORGANIZATION_PIN1_REFERENCE),
        pad_char: None,
    }]);
    let objects = AuthenticationObjects::parse(&bytes).expect("parses");
    assert_eq!(objects.passwords().len(), 1);
    let object = &objects.passwords()[0];
    assert_eq!(object.reference(), ORGANIZATION_PIN1_REFERENCE);
    assert_eq!(object.stored_length(), ORGANIZATION_PIN1_STORED);
    assert_eq!(object.pad_char(), None);
    assert_eq!(
        object.lengths(),
        range(ORGANIZATION_PIN1_MIN, ORGANIZATION_PIN1_MAX)
    );
}

#[test]
fn an_absent_reference_reads_as_the_default() {
    let fixture = Fixture {
        reference: None,
        ..Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN)
    };
    let objects = AuthenticationObjects::parse(&file(&[fixture])).expect("parses");
    assert_eq!(objects.passwords()[0].reference(), PWD_REFERENCE_DEFAULT);
}

#[test]
fn zero_padding_ends_the_file_and_other_bytes_after_it_reject_it() {
    let mut bytes = file(&[Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN)]);
    bytes.resize(bytes.len() + PADDING_LENGTH, END_OF_CONTENTS_OCTET);
    assert_eq!(
        AuthenticationObjects::parse(&bytes)
            .expect("parses")
            .passwords()
            .len(),
        1
    );
    bytes.push(CITIZEN_PIN1_MIN);
    assert_eq!(
        AuthenticationObjects::parse(&bytes),
        Err(AuthenticationObjectsError::DataAfterPadding)
    );
}

#[test]
fn objects_of_other_kinds_and_other_length_units_are_not_kept() {
    let mut bytes = Vec::new();
    let mut other = BerEncoder::default();
    other
        .push_tlv(
            OTHER_AUTHENTICATION_KIND_TAG,
            &attributes(Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN)),
        )
        .expect("encodes");
    bytes.extend(other.finish());
    bytes.extend(file(&[Fixture {
        password_type: PASSWORD_TYPE_BCD,
        ..Fixture::citizen(CITIZEN_PIN2_REFERENCE, CITIZEN_PIN2_MIN)
    }]));
    let objects = AuthenticationObjects::parse(&bytes).expect("parses");
    assert!(objects.passwords().is_empty());
}

#[test]
fn an_object_whose_range_admits_nothing_is_not_kept() {
    let inverted = Fixture {
        min: CITIZEN_STORED_LENGTH,
        stored: CITIZEN_PIN1_MIN,
        ..Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN)
    };
    let zero_minimum = Fixture {
        min: 0,
        ..Fixture::citizen(CITIZEN_PIN2_REFERENCE, CITIZEN_PIN2_MIN)
    };
    let objects = AuthenticationObjects::parse(&file(&[inverted, zero_minimum])).expect("parses");
    assert!(objects.passwords().is_empty());
}

#[test]
fn a_length_above_one_octet_is_not_kept() {
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(
            tag(<BitString as BerTag>::TAG),
            &[FLAGS_UNUSED_BITS, FLAGS_OCTET],
        )
        .expect("encodes");
    fields
        .push_tlv(tag(ENUMERATED_TAG), &[PASSWORD_TYPE_ASCII_NUMERIC])
        .expect("encodes");
    fields
        .push_tlv(tag(<Integer as BerTag>::TAG), &integer(CITIZEN_PIN1_MIN))
        .expect("encodes");
    fields
        .push_tlv(
            tag(<Integer as BerTag>::TAG),
            &TWO_OCTET_LENGTH.to_be_bytes(),
        )
        .expect("encodes");
    let objects =
        AuthenticationObjects::parse(&object_around(AUTH_ID_PIN1, None, &fields.finish()))
            .expect("parses");
    assert!(objects.passwords().is_empty());
}

#[test]
fn a_password_object_missing_a_mandatory_element_rejects_the_file() {
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(
            tag(<BitString as BerTag>::TAG),
            &[FLAGS_UNUSED_BITS, FLAGS_OCTET],
        )
        .expect("encodes");
    fields
        .push_tlv(tag(ENUMERATED_TAG), &[PASSWORD_TYPE_ASCII_NUMERIC])
        .expect("encodes");
    fields
        .push_tlv(tag(<Integer as BerTag>::TAG), &integer(CITIZEN_PIN1_MIN))
        .expect("encodes");
    assert_eq!(
        AuthenticationObjects::parse(&object_around(AUTH_ID_PIN1, None, &fields.finish())),
        Err(AuthenticationObjectsError::MissingElement("storedLength"))
    );
}

#[test]
fn every_truncation_is_rejected_or_drops_objects_without_panicking() {
    let bytes = file(&[
        Fixture::citizen(CITIZEN_PIN1_REFERENCE, CITIZEN_PIN1_MIN),
        Fixture::citizen(CITIZEN_PIN2_REFERENCE, CITIZEN_PIN2_MIN),
    ]);
    let full = AuthenticationObjects::parse(&bytes).expect("parses");
    for cut in 0..bytes.len() {
        if let Ok(parsed) = AuthenticationObjects::parse(&bytes[..cut]) {
            assert!(parsed.passwords().len() < full.passwords().len());
        }
    }
}

#[test]
fn ranges_intersect_to_the_shared_digit_counts() {
    let card = range(CITIZEN_PIN1_MIN, ORGANIZATION_PIN1_MAX);
    let role = range(CITIZEN_PIN2_MIN, CITIZEN_STORED_LENGTH);
    assert_eq!(
        card.intersection(role),
        Some(range(CITIZEN_PIN2_MIN, ORGANIZATION_PIN1_MAX))
    );
    let below = range(CITIZEN_PIN1_MIN, CITIZEN_PIN1_MIN);
    assert_eq!(below.intersection(role), None);
    assert!(card.contains(CITIZEN_PIN1_MIN.into()));
    assert!(!card.contains(CITIZEN_STORED_LENGTH.into()));
    assert_eq!(PasswordLengthRange::new(0, CITIZEN_PIN1_MIN), None);
    assert_eq!(
        PasswordLengthRange::new(CITIZEN_PIN2_MIN, CITIZEN_PIN1_MIN),
        None
    );
}
