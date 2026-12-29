// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::verify::{HeldPin1Use, PinOps};

use super::{
    AuthError, FlooredCredential, PIN_STORED_LENGTH, PinPadByte, PinReferenceScheme, PinSlot,
    RETRIES_FLOOR, RETRIES_LOCKDOWN_IMMINENT, RetryFloorRefusal, StatusWord, THREE_RETRIES,
    VerifyOutcome, WIRE_DIGITS, WireRecorder, counter, pin1, pin2, verify_header,
};

#[test]
fn held_authentication_pin_requires_verified_or_the_full_profile_counter() {
    const FINEID_LIMIT: u8 = 5;
    for (scheme, limit) in [
        (PinReferenceScheme::Citizen, FINEID_LIMIT),
        (PinReferenceScheme::Organizational, FINEID_LIMIT),
        (PinReferenceScheme::Estonian, THREE_RETRIES),
    ] {
        for (status, expected) in [
            (StatusWord::Success, HeldPin1Use::AlreadyVerified),
            (counter(limit), HeldPin1Use::Presented(VerifyOutcome::Ok)),
            (counter(limit - 1), HeldPin1Use::Discard),
            (counter(RETRIES_LOCKDOWN_IMMINENT), HeldPin1Use::Discard),
            (counter(limit + 1), HeldPin1Use::Discard),
        ] {
            let mut card = WireRecorder::answering(status, StatusWord::Success);
            assert_eq!(
                card.use_held_pin1_with_scheme(scheme, pin1(WIRE_DIGITS))
                    .expect("scripted status"),
                expected
            );
            assert_eq!(
                card.credential.is_some(),
                matches!(expected, HeldPin1Use::Presented(_))
            );
        }
    }
}

#[test]
fn estonian_verify_respects_the_three_try_scale_and_one_try_floor() {
    for served_tries in [THREE_RETRIES, RETRIES_FLOOR] {
        let mut served = WireRecorder::answering(counter(served_tries), StatusWord::Success);
        assert_eq!(
            served
                .verify_pin1_with_scheme(PinReferenceScheme::Estonian, pin1(WIRE_DIGITS))
                .expect("three and two tries are served"),
            VerifyOutcome::Ok
        );
        assert!(served.credential.is_some());
    }

    let mut refused =
        WireRecorder::answering(counter(RETRIES_LOCKDOWN_IMMINENT), StatusWord::Success);
    assert!(matches!(
        refused.verify_pin1_with_scheme(PinReferenceScheme::Estonian, pin1(WIRE_DIGITS)),
        Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
            credential: FlooredCredential::Pin1,
            remaining,
        })) if remaining.get() == RETRIES_LOCKDOWN_IMMINENT
    ));
    assert!(refused.credential.is_none());

    let above_estonian_limit = THREE_RETRIES + 1;
    let mut unreadable =
        WireRecorder::answering(counter(above_estonian_limit), StatusWord::Success);
    assert!(matches!(
        unreadable.verify_pin1_with_scheme(PinReferenceScheme::Estonian, pin1(WIRE_DIGITS)),
        Err(AuthError::RetryFloor(
            RetryFloorRefusal::CounterUnreadable {
                credential: FlooredCredential::Pin1,
            }
        ))
    ));
    assert!(unreadable.credential.is_none());
}

#[test]
fn estonian_verify_pin2_probes_and_ships_zero_padded_block_under_pin2_ref() {
    const FIVE_DIGIT_PIN2: &[u8] = b"12345";
    let mut transport = WireRecorder::answering(counter(THREE_RETRIES), StatusWord::Success);
    let outcome = transport
        .verify_pin2_with_scheme(PinReferenceScheme::Estonian, pin2(FIVE_DIGIT_PIN2))
        .expect("Estonian PIN2 verifies in shared PKCS#15 eID app");
    assert_eq!(outcome, VerifyOutcome::Ok);
    let pin2_ref = PinReferenceScheme::Estonian.reference(PinSlot::Pin2);
    assert_eq!(
        transport.plain_all.first().map(Vec::as_slice),
        Some(verify_header(pin2_ref).as_slice())
    );
    assert_eq!(
        transport.plain_all.get(1).and_then(|wire| wire.get(1)),
        Some(&crate::activation::GET_DATA_INS)
    );
    let mut expected = verify_header(pin2_ref).to_vec();
    expected.push(PIN_STORED_LENGTH as u8);
    let mut block = FIVE_DIGIT_PIN2.to_vec();
    block.resize(PIN_STORED_LENGTH, PinPadByte::ESTONIAN_EID.octet());
    expected.extend_from_slice(&block);
    assert_eq!(transport.credential.as_deref(), Some(expected.as_slice()));
}
