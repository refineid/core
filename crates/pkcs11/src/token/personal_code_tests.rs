// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::PersonalCode;

#[test]
fn the_code_is_the_last_segment_of_the_common_name() {
    for (common_name, expected) in [
        ("TESTI,MATTI TAPIO,39901010000", "39901010000"),
        ("TESTI,MATTI TAPIO,39901010000 ", "39901010000"),
        ("TESTI,MATTI TAPIO,39901010000,", "39901010000"),
        ("TESTI MATTI TAPIO 12345678X", "12345678X"),
        ("TESTI MATTI TAPIO 12345678X ", "12345678X"),
    ] {
        assert_eq!(
            PersonalCode::from_subject_common_name(common_name).map(PersonalCode::into_string),
            Some(expected.to_owned()),
            "{common_name:?} names a code"
        );
    }
}

#[test]
fn the_serial_number_carries_the_code_and_the_estonian_prefix_is_stripped() {
    for (value, expected) in [
        ("PNOEE-39901010000", "39901010000"),
        (" PNOEE-39901010000 ", "39901010000"),
        ("12345678X", "12345678X"),
        (" 12345678X ", "12345678X"),
    ] {
        assert_eq!(
            PersonalCode::from_serial_number(value).map(PersonalCode::into_string),
            Some(expected.to_owned()),
            "{value:?} names a code"
        );
    }
}

#[test]
fn a_serial_number_without_a_holder_code_shape_is_refused() {
    for value in [
        "PNOEE-3990101000",
        "PNOEE-39901010000X",
        "PNOEE-12345678X",
        "PNOEE- 39901010000",
        "1234567",
        "12345678!",
        "123456789012",
        "",
    ] {
        assert!(
            PersonalCode::from_serial_number(value).is_none(),
            "{value:?} must not parse as a personal code"
        );
    }
}

#[test]
fn a_common_name_without_a_code_names_no_personal_code() {
    for common_name in [
        "TESTI MATTI",
        "ACME OY 2024",
        "TESTI,MATTI,12345",
        "TESTI,MATTI,123456",
        "TESTI MATTI 140378-71J",
        "TESTI MATTI 123456789012345678901",
        "TESTI MATTI 1234567!",
    ] {
        assert!(
            PersonalCode::from_subject_common_name(common_name).is_none(),
            "{common_name:?} must not parse as a personal code"
        );
    }
}
