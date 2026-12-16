// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::verify::PinOps;

use super::{
    AuthError, CREDENTIAL_BODY_MAX, CREDENTIAL_BODY_SCRATCH, FlooredCredential, LONGEST_DIGITS,
    PIN_FIXTURE_LEN, PIN_MAX_LENGTH, PIN_STORED_LENGTH, PIN1_REFERENCE,
    PIN1_REFERENCE_ORGANIZATIONAL, PIN2_REFERENCE, PIN2_REFERENCE_ORGANIZATIONAL, PinPadByte,
    PinReferenceScheme, PinRetries, PinSlot, PinStatus, RETRIES_EXHAUSTED, RETRIES_FLOOR,
    RETRIES_LOCKDOWN_IMMINENT, RetryFloorRefusal, ScriptedProbes, StatusWord, THREE_RETRIES,
    VerifyOutcome, WIRE_DIGITS, WireRecorder, classify_pin_status_sw, classify_verify_sw, counter,
    pin1, pin2, verify_header, verify_slot, write_credential_blocks,
};

#[test]
fn citizen_verify_probes_the_counter_then_ships_the_padded_block() {
    let mut transport = WireRecorder::new(StatusWord::Success);
    transport
        .verify_pin1_with_scheme(PinReferenceScheme::Citizen, pin1(WIRE_DIGITS))
        .expect("scripted verify succeeds");
    let mut expected = verify_header(PIN1_REFERENCE).to_vec();
    expected.push(PIN_STORED_LENGTH as u8);
    let mut block = WIRE_DIGITS.to_vec();
    block.resize(PIN_STORED_LENGTH, PinPadByte::FINEID.octet());
    expected.extend_from_slice(&block);
    assert_eq!(transport.credential.as_deref(), Some(expected.as_slice()));
    assert_eq!(
        transport.plain.as_deref(),
        Some(verify_header(PIN1_REFERENCE).as_slice()),
        "the only plain command is the counter-safe probe: no digits"
    );
}

#[test]
fn a_verify_at_the_last_try_sends_only_the_probe() {
    // The caller has probed nothing; the primitive still refuses, so
    // no caller can spend the last try by mistake.
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        let mut transport =
            WireRecorder::answering(counter(RETRIES_LOCKDOWN_IMMINENT), StatusWord::Success);
        let refused = verify_slot(&mut transport, PinReferenceScheme::Citizen, slot);
        assert!(matches!(
            refused,
            Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
                credential,
                remaining,
            })) if credential == FlooredCredential::from(slot)
                && remaining.get() == RETRIES_LOCKDOWN_IMMINENT
        ));
        let reference = PinReferenceScheme::Citizen.reference(slot);
        assert_eq!(
            transport.plain.as_deref(),
            Some(verify_header(reference).as_slice()),
            "the probe carries no data"
        );
        assert!(
            transport.credential.is_none(),
            "no VERIFY carrying digits reached the wire"
        );
    }
}

#[test]
fn a_verify_at_an_unreadable_counter_sends_only_the_probe() {
    let mut transport =
        WireRecorder::answering(StatusWord::AuthenticationFailed, StatusWord::Success);
    let refused = transport.verify_pin1_with_scheme(PinReferenceScheme::Citizen, pin1(WIRE_DIGITS));
    assert!(matches!(
        refused,
        Err(AuthError::RetryFloor(
            RetryFloorRefusal::CounterUnreadable {
                credential: FlooredCredential::Pin1
            }
        ))
    ));
    assert!(transport.credential.is_none());
}

#[test]
fn a_verify_at_no_tries_left_or_blocked_goes_to_the_card() {
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        for probe in [
            counter(RETRIES_EXHAUSTED),
            StatusWord::AuthenticationBlocked,
        ] {
            let mut transport = WireRecorder::answering(probe, StatusWord::AuthenticationBlocked);
            let outcome = verify_slot(&mut transport, PinReferenceScheme::Citizen, slot)
                .expect("the card answers for itself");
            assert_eq!(outcome, VerifyOutcome::Locked);
            let wire = transport.credential.expect("the VERIFY was sent");
            assert_eq!(
                wire.get(..verify_header(PIN1_REFERENCE).len()),
                Some(verify_header(PinReferenceScheme::Citizen.reference(slot)).as_slice())
            );
        }
    }
}

#[test]
fn a_verified_pin_and_three_or_two_tries_left_are_served() {
    for probe in [
        StatusWord::Success,
        counter(THREE_RETRIES),
        counter(RETRIES_FLOOR),
    ] {
        let mut transport = WireRecorder::answering(probe, StatusWord::Success);
        let outcome = transport
            .verify_pin2_with_scheme(PinReferenceScheme::Citizen, pin2(WIRE_DIGITS))
            .expect("served");
        assert_eq!(outcome, VerifyOutcome::Ok);
        assert!(transport.credential.is_some());
        assert_eq!(
            transport.plain.as_deref(),
            Some(verify_header(PIN2_REFERENCE).as_slice())
        );
    }
}

#[test]
fn the_scheme_free_verify_floors_on_the_probe_that_resolves_the_numbering() {
    let mut transport =
        WireRecorder::answering(counter(RETRIES_LOCKDOWN_IMMINENT), StatusWord::Success);
    let refused = transport.verify_pin1(pin1(WIRE_DIGITS));
    assert!(matches!(
        refused,
        Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
            credential: FlooredCredential::Pin1,
            ..
        }))
    ));
    assert!(transport.credential.is_none());
}

#[test]
fn organizational_verify_ships_the_bare_typed_digits_under_the_org_reference() {
    let mut transport = WireRecorder::new(StatusWord::Success);
    transport
        .verify_pin1_with_scheme(PinReferenceScheme::Organizational, pin1(WIRE_DIGITS))
        .expect("scripted verify succeeds");
    let mut expected = verify_header(PIN1_REFERENCE_ORGANIZATIONAL).to_vec();
    expected.push(WIRE_DIGITS.len() as u8);
    expected.extend_from_slice(WIRE_DIGITS);
    assert_eq!(transport.credential.as_deref(), Some(expected.as_slice()));
}

#[test]
fn the_counter_safe_probe_sends_only_the_header() {
    let mut transport = WireRecorder::new(StatusWord::Success);
    transport
        .pin_status_with_scheme(PinReferenceScheme::Citizen, PinSlot::Pin1)
        .expect("scripted probe succeeds");
    assert_eq!(
        transport.plain.as_deref(),
        Some(verify_header(PIN1_REFERENCE).as_slice())
    );
    assert!(
        transport.credential.is_none(),
        "the counter-safe probe carries no credential"
    );
}

#[test]
fn slot_references_are_distinct() {
    assert_eq!(PinSlot::Pin1.reference(), super::super::PIN1_REFERENCE);
    assert_eq!(PinSlot::Pin2.reference(), super::super::PIN2_REFERENCE);
    let distinct = PinSlot::Pin1.reference() != PinSlot::Pin2.reference();
    assert!(distinct);
}

#[test]
fn scheme_references_differ_between_citizen_and_organizational() {
    assert_eq!(
        PinReferenceScheme::Citizen.reference(PinSlot::Pin1),
        super::super::PIN1_REFERENCE
    );
    assert_eq!(
        PinReferenceScheme::Organizational.reference(PinSlot::Pin1),
        super::super::PIN1_REFERENCE_ORGANIZATIONAL
    );
    assert_eq!(
        PinReferenceScheme::Organizational.reference(PinSlot::Pin2),
        super::super::PIN2_REFERENCE_ORGANIZATIONAL
    );
}

#[test]
fn estonian_scheme_uses_the_aod_references_and_zero_pad() {
    assert_eq!(
        PinReferenceScheme::Estonian.reference(PinSlot::Pin1),
        super::super::PIN1_REFERENCE_ESTONIAN
    );
    assert_eq!(
        PinReferenceScheme::Estonian.reference(PinSlot::Pin2),
        super::super::PIN2_REFERENCE_ESTONIAN
    );
    assert_eq!(
        PinReferenceScheme::Estonian.puk_reference(),
        super::super::PUK_REFERENCE_ESTONIAN
    );
    assert_eq!(
        PinReferenceScheme::Estonian.pad().octet(),
        super::super::ESTONIAN_EID_PAD_OCTET
    );
}

#[test]
fn citizen_block_pads_and_organizational_block_stays_typed_length() {
    let mut citizen = [PinPadByte::FINEID.octet(); CREDENTIAL_BODY_MAX];
    let citizen_total = write_credential_blocks(
        PinReferenceScheme::Citizen,
        &[WIRE_DIGITS],
        PinPadByte::FINEID,
        &mut citizen,
    )
    .expect("valid citizen block");
    assert_eq!(citizen_total, PIN_STORED_LENGTH);
    assert_eq!(&citizen[..PIN_FIXTURE_LEN], WIRE_DIGITS);
    assert!(
        citizen[PIN_FIXTURE_LEN..PIN_STORED_LENGTH]
            .iter()
            .all(|&byte| byte == PinPadByte::FINEID.octet())
    );

    let mut organizational = [PinPadByte::FINEID.octet(); CREDENTIAL_BODY_MAX];
    let org_total = write_credential_blocks(
        PinReferenceScheme::Organizational,
        &[WIRE_DIGITS],
        PinPadByte::FINEID,
        &mut organizational,
    )
    .expect("valid organizational block");
    assert_eq!(org_total, PIN_FIXTURE_LEN);
    assert_eq!(&organizational[..PIN_FIXTURE_LEN], WIRE_DIGITS);
}

#[test]
fn a_two_block_citizen_body_pads_each_block_to_the_stored_length() {
    /// Second credential block fixture for the two-block padding test.
    const SECOND_BLOCK_DIGITS: &[u8] = b"567890";

    let mut body = [PinPadByte::FINEID.octet(); CREDENTIAL_BODY_MAX];
    let total = write_credential_blocks(
        PinReferenceScheme::Citizen,
        &[WIRE_DIGITS, SECOND_BLOCK_DIGITS],
        PinPadByte::FINEID,
        &mut body,
    )
    .expect("valid two-block body");
    assert_eq!(total, CREDENTIAL_BODY_SCRATCH);
    assert_eq!(&body[..PIN_FIXTURE_LEN], WIRE_DIGITS);
    assert_eq!(
        &body[PIN_STORED_LENGTH..PIN_STORED_LENGTH + SECOND_BLOCK_DIGITS.len()],
        SECOND_BLOCK_DIGITS
    );
}

#[test]
fn organizational_verify_ships_a_twelve_digit_pin_unpadded() {
    assert_eq!(LONGEST_DIGITS.len(), PIN_MAX_LENGTH);
    let mut expected_pin1 = verify_header(PIN1_REFERENCE_ORGANIZATIONAL).to_vec();
    expected_pin1.push(LONGEST_DIGITS.len() as u8);
    expected_pin1.extend_from_slice(LONGEST_DIGITS);
    let mut transport = WireRecorder::new(StatusWord::Success);
    transport
        .verify_pin1_with_scheme(PinReferenceScheme::Organizational, pin1(LONGEST_DIGITS))
        .expect("scripted verify succeeds");
    assert_eq!(
        transport.credential.as_deref(),
        Some(expected_pin1.as_slice())
    );

    let mut expected_pin2 = verify_header(PIN2_REFERENCE_ORGANIZATIONAL).to_vec();
    expected_pin2.push(LONGEST_DIGITS.len() as u8);
    expected_pin2.extend_from_slice(LONGEST_DIGITS);
    let mut transport = WireRecorder::new(StatusWord::Success);
    transport
        .verify_pin2_with_scheme(PinReferenceScheme::Organizational, pin2(LONGEST_DIGITS))
        .expect("scripted verify succeeds");
    assert_eq!(
        transport.credential.as_deref(),
        Some(expected_pin2.as_slice())
    );
}

#[test]
fn verify_classifier_covers_the_outcomes() {
    assert_eq!(classify_verify_sw(StatusWord::Success), VerifyOutcome::Ok);
    let three = PinRetries::from_nibble(THREE_RETRIES).expect("fits a nibble");
    assert_eq!(
        classify_verify_sw(StatusWord::PinIncorrect { retries: three }),
        VerifyOutcome::WrongPin {
            retries_left: three
        }
    );
    assert_eq!(
        classify_verify_sw(StatusWord::AuthenticationBlocked),
        VerifyOutcome::Locked
    );
    assert_eq!(
        classify_verify_sw(StatusWord::ReferenceDataInvalidated),
        VerifyOutcome::Locked
    );
    assert_eq!(
        classify_verify_sw(StatusWord::FileNotFound),
        VerifyOutcome::Other(StatusWord::FileNotFound)
    );
}

#[test]
fn status_classifier_covers_the_states() {
    assert_eq!(
        classify_pin_status_sw(StatusWord::Success),
        PinStatus::Verified
    );
    let three = PinRetries::from_nibble(THREE_RETRIES).expect("fits a nibble");
    assert_eq!(
        classify_pin_status_sw(StatusWord::PinIncorrect { retries: three }),
        PinStatus::Remaining(three)
    );
    assert_eq!(
        classify_pin_status_sw(StatusWord::AuthenticationFailed),
        PinStatus::NoInfo
    );
    assert_eq!(
        classify_pin_status_sw(StatusWord::AuthenticationBlocked),
        PinStatus::Locked
    );
}

#[test]
fn pin1_status_and_scheme_resolves_estonian_across_recognized_states() {
    /// ISO 7816-4 incorrect P1-P2 status word.
    const INCORRECT_P1_P2_SW: u16 = 0x6A86;
    let estonian_ref = PinReferenceScheme::Estonian.reference(PinSlot::Pin1);
    let three = PinRetries::from_nibble(THREE_RETRIES).expect("fits a nibble");
    for (miss_sw, estonian_sw, expected_status) in [
        (
            StatusWord::ReferenceDataNotFound,
            counter(THREE_RETRIES),
            PinStatus::Remaining(three),
        ),
        (
            StatusWord::from_u16(INCORRECT_P1_P2_SW),
            StatusWord::Success,
            PinStatus::Verified,
        ),
        (
            StatusWord::ReferenceDataNotFound,
            StatusWord::AuthenticationBlocked,
            PinStatus::Locked,
        ),
        (
            StatusWord::ReferenceDataNotFound,
            StatusWord::AuthenticationFailed,
            PinStatus::NoInfo,
        ),
    ] {
        let mut transport = ScriptedProbes::new(vec![
            (verify_header(PIN1_REFERENCE), miss_sw),
            (verify_header(PIN1_REFERENCE_ORGANIZATIONAL), miss_sw),
            (verify_header(estonian_ref), estonian_sw),
        ]);
        let resolved = transport
            .pin1_status_and_scheme()
            .expect("probe sequence succeeds");
        assert_eq!(resolved, (PinReferenceScheme::Estonian, expected_status));
        transport.assert_drained();
    }
}

#[test]
fn pin1_status_and_scheme_stops_on_security_refusal_and_falls_back_on_all_miss() {
    let mut pre_pace = ScriptedProbes::new(vec![(
        verify_header(PIN1_REFERENCE),
        StatusWord::SecurityNotSatisfied,
    )]);
    assert_eq!(
        pre_pace.pin1_status_and_scheme().expect("stops cleanly"),
        (
            PinReferenceScheme::Citizen,
            PinStatus::Other(StatusWord::SecurityNotSatisfied),
        )
    );
    pre_pace.assert_drained();

    let estonian_ref = PinReferenceScheme::Estonian.reference(PinSlot::Pin1);
    let mut all_miss = ScriptedProbes::new(vec![
        (
            verify_header(PIN1_REFERENCE),
            StatusWord::ReferenceDataNotFound,
        ),
        (
            verify_header(PIN1_REFERENCE_ORGANIZATIONAL),
            StatusWord::ReferenceDataNotFound,
        ),
        (
            verify_header(estonian_ref),
            StatusWord::ReferenceDataNotFound,
        ),
    ]);
    assert_eq!(
        all_miss
            .pin1_status_and_scheme()
            .expect("falls back cleanly"),
        (
            PinReferenceScheme::Citizen,
            PinStatus::Other(StatusWord::ReferenceDataNotFound),
        )
    );
    all_miss.assert_drained();
}
