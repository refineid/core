// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
    let aod_with = |reference: u8, stored: u8, pad: u8| {
        let tlv = |tag: u8, body: &[u8]| {
            let mut out = Vec::with_capacity(body.len() + 2);
            out.push(tag);
            out.push(u8::try_from(body.len()).expect("short DER len"));
            out.extend_from_slice(body);
            out
        };
        let der_u8_int = |tag: u8, val: u8| {
            if val >= 0x80 {
                tlv(tag, &[0x00, val])
            } else {
                tlv(tag, &[val])
            }
        };
        let mut attrs = Vec::new();
        // pwdFlags BIT STRING: needs-padding (bit 5 = 0x04 in octet 0, 2 unused bits)
        attrs.extend_from_slice(&tlv(0x03, &[0x02, 0x04]));
        // pwdType ENUMERATED ascii-numeric (1)
        attrs.extend_from_slice(&tlv(0x0A, &[0x01]));
        // minLength=4, storedLength, maxLength=storedLength
        attrs.extend_from_slice(&der_u8_int(0x02, 4));
        attrs.extend_from_slice(&der_u8_int(0x02, stored));
        attrs.extend_from_slice(&der_u8_int(0x02, stored));
        // [0] IMPLICIT INTEGER pwdReference
        attrs.extend_from_slice(&der_u8_int(0x80, reference));
        // OCTET STRING padChar
        attrs.extend_from_slice(&tlv(0x04, &[pad]));
        let mut body = Vec::new();
        body.extend_from_slice(&tlv(0x30, &tlv(0x0C, b"PIN1")));
        body.extend_from_slice(&tlv(0x30, &tlv(0x04, &[0x01])));
        body.extend_from_slice(&tlv(0xA1, &tlv(0x30, &attrs)));
        let raw = tlv(0x30, &body);
        let parsed =
            refineid_pkcs15::AuthenticationObjects::parse(&raw).expect("synthetic EF.AOD parses");
        let obj = parsed
            .unique_by_reference(reference)
            .expect("synthetic PIN1 object present");
        refineid_auth::CardPinParameters::from_aod(PinReferenceScheme::Estonian, obj)
            .expect("synthetic parameters valid")
    };

    let original = aod_with(0x84, 8, 0xFF);
    let different_ref = aod_with(0x81, 8, 0xFF);
    let different_stored = aod_with(0x84, 12, 0xFF);
    let different_pad = aod_with(0x84, 8, 0x00);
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
