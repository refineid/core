// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CARD_A_SERIAL, CARD_B_SERIAL, PinReferenceScheme, READER_EVENTS, accepted, accepted_held,
    cache, completed, holding, pin_from, pristine, random_digits, random_pin, remaining, serial,
};

#[test]
fn dropping_a_checkout_destroys_the_value() {
    let mut cache = holding(random_pin());
    let checkout = cache.checkout_pin1(
        &serial(CARD_A_SERIAL),
        READER_EVENTS,
        PinReferenceScheme::Citizen,
        pristine(),
    );
    assert!(checkout.is_some());
    drop(checkout);
    assert!(!cache.holds_pin1());
    assert!(
        cache
            .checkout_pin1(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                PinReferenceScheme::Citizen,
                pristine(),
            )
            .is_none()
    );
}

#[test]
fn dropping_an_accepted_value_destroys_it() {
    let mut cache = holding(random_pin());
    let accepted = accepted_held(&mut cache);
    drop(accepted);
    assert!(!cache.holds_pin1());
}

#[test]
fn clearing_during_a_checkout_keeps_the_value_from_coming_back() {
    let mut cache = holding(random_pin());
    let accepted = accepted_held(&mut cache);
    cache.clear_positive();
    assert!(!cache.holds_pin1());
    completed(accepted, &mut cache);
    assert!(!cache.holds_pin1());
}

#[test]
fn a_rejection_on_another_card_destroys_the_held_pin1() {
    let mut cache = holding(random_pin());
    cache.record_rejected(&serial(CARD_B_SERIAL), &random_pin());
    assert!(!cache.holds_pin1());
}

#[test]
fn a_rejection_during_a_checkout_keeps_the_value_from_coming_back() {
    let mut cache = holding(random_pin());
    let accepted = accepted_held(&mut cache);
    cache.record_rejected(&serial(CARD_B_SERIAL), &random_pin());
    completed(accepted, &mut cache);
    assert!(!cache.holds_pin1());
}

#[test]
fn a_stale_checkout_does_not_replace_a_newer_login() {
    let newer = random_digits();
    let mut cache = holding(random_pin());
    let stale = accepted_held(&mut cache);
    cache
        .store_pin1(
            serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pin_from(&newer),
        )
        .expect("a fresh PIN1 is not a rejected one");
    completed(stale, &mut cache);
    let checkout = cache
        .checkout_pin1(
            &serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pristine(),
        )
        .expect("the newer value is held");
    assert_eq!(checkout.pin().as_bytes(), newer.as_slice());
}

#[test]
fn a_checkout_counts_as_the_login_until_it_settles() {
    let mut cache = holding(random_pin());
    let checkout = cache
        .checkout_pin1(
            &serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pristine(),
        )
        .expect("the held value is checked out");
    assert!(cache.holds_pin1());
    let accepted = checkout
        .settle_verify(&mut cache, &accepted())
        .expect("an accepted VERIFY leads to the operation");
    assert!(cache.holds_pin1());
    completed(accepted, &mut cache);
    assert!(cache.holds_pin1());
}

#[test]
fn parameter_mismatch_destroys_directory_held_pin1() {
    const TLV_HEADER_LEN: usize = 2;
    const DER_SIGN_BIT_THRESHOLD: u8 = 0x80;
    const DER_POSITIVE_SIGN_PREFIX: u8 = 0x00;
    const DER_TAG_INTEGER: u8 = 0x02;
    const DER_TAG_BIT_STRING: u8 = 0x03;
    const DER_TAG_OCTET_STRING: u8 = 0x04;
    const DER_TAG_ENUMERATED: u8 = 0x0A;
    const DER_TAG_UTF8_STRING: u8 = 0x0C;
    const DER_TAG_SEQUENCE: u8 = 0x30;
    const DER_TAG_CONTEXT_PRIMITIVE_0: u8 = 0x80;
    const DER_TAG_CONTEXT_CONSTRUCTED_1: u8 = 0xA1;
    const PWD_FLAGS_UNUSED_BITS: u8 = 0x02;
    const PWD_FLAGS_NEEDS_PADDING: u8 = 0x04;
    const PWD_TYPE_ASCII_NUMERIC: u8 = 0x01;
    const AUTH_OBJECT_ID: u8 = 0x01;
    const AOD_MIN_PIN_LENGTH: u8 = 4;
    const PIN1_REF_PRIMARY: u8 = 0x84;
    const PIN1_REF_ALT: u8 = 0x81;
    const STORED_LEN_STANDARD: u8 = 8;
    const STORED_LEN_EXTENDED: u8 = 12;
    const PAD_CHAR_FF: u8 = 0xFF;
    const PAD_CHAR_ZERO: u8 = 0x00;

    let aod_with = |reference: u8, stored: u8, pad: u8| {
        let tlv = |tag: u8, body: &[u8]| {
            let mut out = Vec::with_capacity(body.len() + TLV_HEADER_LEN);
            out.push(tag);
            out.push(u8::try_from(body.len()).expect("short DER len"));
            out.extend_from_slice(body);
            out
        };
        let der_u8_int = |tag: u8, val: u8| {
            if val >= DER_SIGN_BIT_THRESHOLD {
                tlv(tag, &[DER_POSITIVE_SIGN_PREFIX, val])
            } else {
                tlv(tag, &[val])
            }
        };
        let mut attrs = Vec::new();
        // pwdFlags BIT STRING: needs-padding bit in octet 0 with two unused bits.
        attrs.extend_from_slice(&tlv(
            DER_TAG_BIT_STRING,
            &[PWD_FLAGS_UNUSED_BITS, PWD_FLAGS_NEEDS_PADDING],
        ));
        // pwdType ENUMERATED ascii-numeric.
        attrs.extend_from_slice(&tlv(DER_TAG_ENUMERATED, &[PWD_TYPE_ASCII_NUMERIC]));
        // minLength, storedLength, maxLength=storedLength.
        attrs.extend_from_slice(&der_u8_int(DER_TAG_INTEGER, AOD_MIN_PIN_LENGTH));
        attrs.extend_from_slice(&der_u8_int(DER_TAG_INTEGER, stored));
        attrs.extend_from_slice(&der_u8_int(DER_TAG_INTEGER, stored));
        // [0] IMPLICIT INTEGER pwdReference.
        attrs.extend_from_slice(&der_u8_int(DER_TAG_CONTEXT_PRIMITIVE_0, reference));
        // OCTET STRING padChar.
        attrs.extend_from_slice(&tlv(DER_TAG_OCTET_STRING, &[pad]));
        let mut body = Vec::new();
        body.extend_from_slice(&tlv(DER_TAG_SEQUENCE, &tlv(DER_TAG_UTF8_STRING, b"PIN1")));
        body.extend_from_slice(&tlv(
            DER_TAG_SEQUENCE,
            &tlv(DER_TAG_OCTET_STRING, &[AUTH_OBJECT_ID]),
        ));
        body.extend_from_slice(&tlv(
            DER_TAG_CONTEXT_CONSTRUCTED_1,
            &tlv(DER_TAG_SEQUENCE, &attrs),
        ));
        let raw = tlv(DER_TAG_SEQUENCE, &body);
        let parsed =
            refineid_pkcs15::AuthenticationObjects::parse(&raw).expect("synthetic EF.AOD parses");
        let obj = parsed
            .unique_by_reference(reference)
            .expect("synthetic PIN1 object present");
        refineid_auth::CardPinParameters::from_aod(PinReferenceScheme::Estonian, obj)
            .expect("synthetic parameters valid")
    };

    let original = aod_with(PIN1_REF_PRIMARY, STORED_LEN_STANDARD, PAD_CHAR_FF);
    let different_ref = aod_with(PIN1_REF_ALT, STORED_LEN_STANDARD, PAD_CHAR_FF);
    let different_stored = aod_with(PIN1_REF_PRIMARY, STORED_LEN_EXTENDED, PAD_CHAR_FF);
    let different_pad = aod_with(PIN1_REF_PRIMARY, STORED_LEN_STANDARD, PAD_CHAR_ZERO);
    let estonian_pristine = remaining(PinReferenceScheme::Estonian.pin_retry_limit());

    for mismatched in [different_ref, different_stored, different_pad] {
        let mut cache = cache();
        cache
            .store_pin1_with_parameters(
                serial(CARD_A_SERIAL),
                READER_EVENTS,
                original,
                random_pin(),
            )
            .expect("fresh PIN1 stores under exact parameters");
        assert!(
            cache
                .checkout_pin1_with_parameters(
                    &serial(CARD_A_SERIAL),
                    READER_EVENTS,
                    mismatched,
                    estonian_pristine,
                )
                .is_none(),
            "mismatched EF.AOD parameters must destroy held PIN1"
        );
        assert!(!cache.holds_pin1());
    }

    let mut cache = cache();
    cache
        .store_pin1_with_parameters(serial(CARD_A_SERIAL), READER_EVENTS, original, random_pin())
        .expect("fresh PIN1 stores under exact parameters");
    assert!(
        cache
            .checkout_pin1_with_parameters(
                &serial(CARD_A_SERIAL),
                READER_EVENTS,
                original,
                estonian_pristine,
            )
            .is_some(),
        "identical EF.AOD parameters check out held PIN1"
    );
}
