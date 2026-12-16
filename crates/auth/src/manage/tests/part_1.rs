// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::manage::PinManageOps;

use super::{
    ApduClass, AuthError, CHANGE_COMMAND_COUNT, CHANGE_INDEX, CHANGE_P1_CURRENT_THEN_NEW,
    CHANGE_REFERENCE_DATA_INS, CITIZEN_UNBLOCK_COMMAND_COUNT, CLA_INDEX,
    CONTAINER_READ_COMMAND_COUNT, CREDENTIAL_BODY_SCRATCH, CURRENT_DIGITS, CardPinLengths,
    DATA_OFFSET, FlooredCredential, GET_DATA_INS, INS_INDEX, LC_INDEX, LONGEST_CURRENT_DIGITS,
    LONGEST_NEW_DIGITS, ManageOutcome, NEW_DIGITS, NEW_PIN2_DIGITS, ORG_UNBLOCK_COMMAND_COUNT,
    P1_INDEX, P2_INDEX, PIN_MAX_LENGTH, PIN_STORED_LENGTH, PROBE_ONLY_COMMAND_COUNT, PUK_DIGITS,
    PUK_REFERENCE_ORGANIZATIONAL, PinReferenceScheme, PinRetries, PinSlot, PinStatus,
    RESET_P1_CODE_THEN_NEW, RESET_P1_NEW_ONLY, RESET_RETRY_COUNTER_INS, RETRIES_EXHAUSTED,
    RETRIES_FLOOR, RETRIES_LOCKDOWN_IMMINENT, RETRIES_ONE_SPENT, RETRIES_PRISTINE, RETRIES_THREE,
    Recorder, RetryFloorRefusal, SCHEMES, StatusWord, TWO_RETRIES, VERIFY_INS, VERIFY_P1,
    back_to_back, change_against, check_retry_floor, classify_manage_sw, pin_counter, pin1, pin2,
    puk, puk_counter, puk_counter_served, unblock_against,
};

#[test]
fn manage_classifier_covers_the_outcomes() {
    assert_eq!(classify_manage_sw(StatusWord::Success), ManageOutcome::Ok);
    let two = PinRetries::from_nibble(TWO_RETRIES).expect("fits a nibble");
    assert_eq!(
        classify_manage_sw(StatusWord::PinIncorrect { retries: two }),
        ManageOutcome::WrongCredential { retries_left: two }
    );
    assert_eq!(
        classify_manage_sw(StatusWord::AuthenticationBlocked),
        ManageOutcome::Locked
    );
    assert_eq!(
        classify_manage_sw(StatusWord::ReferenceDataInvalidated),
        ManageOutcome::Locked
    );
    assert_eq!(
        classify_manage_sw(StatusWord::FileNotFound),
        ManageOutcome::Other(StatusWord::FileNotFound)
    );
}

#[test]
fn citizen_change_pin1_probes_the_counter_then_presents_current_then_new_padded_blocks() {
    let mut transport = Recorder::new(vec![pin_counter(RETRIES_PRISTINE), StatusWord::Success]);
    let outcome = transport
        .change_pin1(
            &CardPinLengths::not_listed(PinReferenceScheme::Citizen),
            pin1(CURRENT_DIGITS),
            pin1(NEW_DIGITS),
        )
        .expect("scripted change succeeds");
    assert_eq!(outcome, ManageOutcome::Ok);
    assert_eq!(transport.commands.len(), CHANGE_COMMAND_COUNT);
    let probe = &transport.commands[0];
    assert_eq!(probe[INS_INDEX], VERIFY_INS);
    assert_eq!(
        probe[P2_INDEX],
        PinReferenceScheme::Citizen.reference(PinSlot::Pin1)
    );
    assert_eq!(probe.len(), LC_INDEX, "the probe carries no data field");
    let wire = &transport.commands[CHANGE_INDEX];
    assert_eq!(wire[CLA_INDEX], ApduClass::Plain.as_byte());
    assert_eq!(wire[INS_INDEX], CHANGE_REFERENCE_DATA_INS);
    assert_eq!(wire[P1_INDEX], CHANGE_P1_CURRENT_THEN_NEW);
    assert_eq!(
        wire[P2_INDEX],
        PinReferenceScheme::Citizen.reference(PinSlot::Pin1)
    );
    // Two blocks, each padded to the stored length.
    assert_eq!(usize::from(wire[LC_INDEX]), CREDENTIAL_BODY_SCRATCH);
    assert_eq!(
        &wire[DATA_OFFSET..DATA_OFFSET + CURRENT_DIGITS.len()],
        CURRENT_DIGITS
    );
    let new_start = DATA_OFFSET + PIN_STORED_LENGTH;
    assert_eq!(&wire[new_start..new_start + NEW_DIGITS.len()], NEW_DIGITS);
}

#[test]
fn organizational_change_pin1_presents_typed_length_blocks() {
    let mut transport = Recorder::new(vec![pin_counter(RETRIES_PRISTINE), StatusWord::Success]);
    transport
        .change_pin1(
            &CardPinLengths::not_listed(PinReferenceScheme::Organizational),
            pin1(CURRENT_DIGITS),
            pin1(NEW_DIGITS),
        )
        .expect("scripted change succeeds");
    let wire = &transport.commands[CHANGE_INDEX];
    assert_eq!(wire[INS_INDEX], CHANGE_REFERENCE_DATA_INS);
    assert_eq!(
        wire[P2_INDEX],
        PinReferenceScheme::Organizational.reference(PinSlot::Pin1)
    );
    // Bare typed blocks, back to back, no padding.
    assert_eq!(
        usize::from(wire[LC_INDEX]),
        CURRENT_DIGITS.len() + NEW_DIGITS.len()
    );
    let mut both = CURRENT_DIGITS.to_vec();
    both.extend_from_slice(NEW_DIGITS);
    assert_eq!(&wire[DATA_OFFSET..], both.as_slice());
}

#[test]
fn citizen_unblock_pin1_presents_puk_then_new() {
    let mut transport = Recorder::new(vec![puk_counter_served(), StatusWord::Success]);
    let outcome = transport
        .unblock_pin1(
            &CardPinLengths::not_listed(PinReferenceScheme::Citizen),
            puk(PUK_DIGITS),
            pin1(NEW_DIGITS),
        )
        .expect("scripted unblock succeeds");
    assert_eq!(outcome, ManageOutcome::Ok);
    assert_eq!(transport.commands.len(), CITIZEN_UNBLOCK_COMMAND_COUNT);
    let probe = &transport.commands[0];
    assert_eq!(probe[INS_INDEX], VERIFY_INS);
    assert_eq!(probe[P2_INDEX], crate::verify::PUK_REFERENCE);
    let wire = &transport.commands[1];
    assert_eq!(wire[INS_INDEX], RESET_RETRY_COUNTER_INS);
    assert_eq!(wire[P1_INDEX], RESET_P1_CODE_THEN_NEW);
    assert_eq!(
        wire[P2_INDEX],
        PinReferenceScheme::Citizen.reference(PinSlot::Pin1)
    );
    assert_eq!(usize::from(wire[LC_INDEX]), CREDENTIAL_BODY_SCRATCH);
    assert_eq!(
        &wire[DATA_OFFSET..DATA_OFFSET + PUK_DIGITS.len()],
        PUK_DIGITS
    );
}

#[test]
fn the_puk_sets_a_new_pin_where_the_retry_floor_refuses_an_attempt() {
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        let status = PinStatus::Remaining(
            PinRetries::from_nibble(RETRIES_LOCKDOWN_IMMINENT).expect("fits a nibble"),
        );
        assert!(check_retry_floor(slot.into(), status).is_err());
        let mut transport = Recorder::new(vec![puk_counter_served(), StatusWord::Success]);
        let outcome = match slot {
            PinSlot::Pin1 => transport.unblock_pin1(
                &CardPinLengths::not_listed(PinReferenceScheme::Citizen),
                puk(PUK_DIGITS),
                pin1(NEW_DIGITS),
            ),
            PinSlot::Pin2 => transport.unblock_pin2(
                &CardPinLengths::not_listed(PinReferenceScheme::Citizen),
                puk(PUK_DIGITS),
                pin2(NEW_PIN2_DIGITS),
            ),
        }
        .expect("scripted unblock succeeds");
        assert_eq!(outcome, ManageOutcome::Ok);
        assert_eq!(transport.commands.len(), CITIZEN_UNBLOCK_COMMAND_COUNT);
        assert_eq!(transport.commands[1][INS_INDEX], RESET_RETRY_COUNTER_INS);
    }
}

#[test]
fn the_puk_is_presented_at_five_four_three_and_two_tries_left() {
    for &scheme in SCHEMES {
        for slot in [PinSlot::Pin1, PinSlot::Pin2] {
            for count in [
                RETRIES_PRISTINE,
                RETRIES_ONE_SPENT,
                RETRIES_THREE,
                RETRIES_FLOOR,
            ] {
                let (result, transport) = unblock_against(scheme, slot, puk_counter(count));
                assert_eq!(result.expect("served"), ManageOutcome::Ok);
                assert!(transport.commands.len() > PROBE_ONLY_COMMAND_COUNT);
            }
        }
    }
}

#[test]
fn the_puk_is_never_presented_at_one_try_left() {
    for &scheme in SCHEMES {
        for slot in [PinSlot::Pin1, PinSlot::Pin2] {
            let (result, transport) =
                unblock_against(scheme, slot, puk_counter(RETRIES_LOCKDOWN_IMMINENT));
            let refused = matches!(
                result,
                Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
                    credential: FlooredCredential::Puk,
                    remaining,
                })) if remaining.get() == RETRIES_LOCKDOWN_IMMINENT
            );
            assert!(refused, "1 try left must refuse the PUK");
            assert_eq!(transport.commands.len(), PROBE_ONLY_COMMAND_COUNT);
        }
    }
}

#[test]
fn the_puk_goes_to_the_card_at_zero_tries_left_or_blocked() {
    // The card answers for itself and spends nothing; whether the
    // holder's code is a PUK or an activation code is never known,
    // so the recovery is not closed here.
    for &scheme in SCHEMES {
        for slot in [PinSlot::Pin1, PinSlot::Pin2] {
            for probe in [
                puk_counter(RETRIES_EXHAUSTED),
                StatusWord::AuthenticationBlocked,
            ] {
                let (result, transport) = unblock_against(scheme, slot, probe);
                assert_eq!(result.expect("sent to the card"), ManageOutcome::Ok);
                assert!(transport.commands.len() > PROBE_ONLY_COMMAND_COUNT);
            }
        }
    }
}

#[test]
fn an_unreadable_puk_counter_is_never_presented() {
    // The organizational card answers the probe without a counter:
    // nothing further is read, and the PUK is refused.
    let (unreadable, transport) = unblock_against(
        PinReferenceScheme::Organizational,
        PinSlot::Pin2,
        StatusWord::AuthenticationFailed,
    );
    assert!(matches!(
        unreadable,
        Err(AuthError::RetryFloor(
            RetryFloorRefusal::CounterUnreadable {
                credential: FlooredCredential::Puk
            }
        ))
    ));
    assert_eq!(transport.commands.len(), PROBE_ONLY_COMMAND_COUNT);
}

#[test]
fn a_citizen_puk_container_reporting_blocked_lets_the_card_answer() {
    // The citizen probe answers without a counter, so the PIN
    // container is read; a container that reports the PUK blocked
    // no longer refuses: the reset goes out and the card decides.
    let mut transport = Recorder::new(vec![
        StatusWord::AuthenticationFailed,
        StatusWord::AuthenticationBlocked,
        StatusWord::Success,
    ]);
    let result = transport.unblock_pin1(
        &CardPinLengths::not_listed(PinReferenceScheme::Citizen),
        puk(PUK_DIGITS),
        pin1(NEW_DIGITS),
    );
    assert_eq!(result.expect("sent to the card"), ManageOutcome::Ok);
    assert!(
        transport
            .commands
            .iter()
            .any(|wire| wire[INS_INDEX] == RESET_RETRY_COUNTER_INS)
    );
}

#[test]
fn a_citizen_probe_answering_success_reads_the_container() {
    let mut transport = Recorder::new(vec![
        StatusWord::Success,
        StatusWord::AuthenticationBlocked,
        StatusWord::Success,
    ]);
    let result = transport.unblock_pin1(
        &CardPinLengths::not_listed(PinReferenceScheme::Citizen),
        puk(PUK_DIGITS),
        pin1(NEW_DIGITS),
    );
    // The container reports the PUK blocked; the reset still goes
    // out after the read, for the card to answer.
    assert_eq!(result.expect("sent to the card"), ManageOutcome::Ok);
    assert!(transport.commands.len() > CONTAINER_READ_COMMAND_COUNT);
    assert_eq!(transport.commands[1][INS_INDEX], GET_DATA_INS);
}

#[test]
fn an_organizational_puk_reported_verified_is_never_presented() {
    let (result, transport) = unblock_against(
        PinReferenceScheme::Organizational,
        PinSlot::Pin1,
        StatusWord::Success,
    );
    assert!(matches!(
        result,
        Err(AuthError::RetryFloor(
            RetryFloorRefusal::CounterUnreadable {
                credential: FlooredCredential::Puk
            }
        ))
    ));
    assert_eq!(transport.commands.len(), PROBE_ONLY_COMMAND_COUNT);
}

#[test]
fn organizational_unblock_verifies_the_puk_then_resets_new_only() {
    let mut transport = Recorder::new(vec![
        puk_counter_served(),
        StatusWord::Success,
        StatusWord::Success,
    ]);
    let outcome = transport
        .unblock_pin1(
            &CardPinLengths::not_listed(PinReferenceScheme::Organizational),
            puk(PUK_DIGITS),
            pin1(NEW_DIGITS),
        )
        .expect("scripted unblock succeeds");
    assert_eq!(outcome, ManageOutcome::Ok);
    assert_eq!(transport.commands.len(), ORG_UNBLOCK_COMMAND_COUNT);

    // First: the counter-safe PUK probe under the org PUK reference.
    let probe = &transport.commands[0];
    assert_eq!(probe[INS_INDEX], VERIFY_INS);
    assert_eq!(probe[P2_INDEX], PUK_REFERENCE_ORGANIZATIONAL);
    assert_eq!(probe.len(), DATA_OFFSET - 1);

    // Then: VERIFY the PUK as its own object under the org PUK reference.
    let verify = &transport.commands[1];
    assert_eq!(verify[INS_INDEX], VERIFY_INS);
    assert_eq!(verify[P1_INDEX], VERIFY_P1);
    assert_eq!(verify[P2_INDEX], PUK_REFERENCE_ORGANIZATIONAL);
    assert_eq!(&verify[DATA_OFFSET..], PUK_DIGITS);

    // Last: RESET carrying only the new PIN under the target reference.
    let reset = &transport.commands[ORG_UNBLOCK_COMMAND_COUNT - 1];
    assert_eq!(reset[INS_INDEX], RESET_RETRY_COUNTER_INS);
    assert_eq!(reset[P1_INDEX], RESET_P1_NEW_ONLY);
    assert_eq!(
        reset[P2_INDEX],
        PinReferenceScheme::Organizational.reference(PinSlot::Pin1)
    );
    assert_eq!(&reset[DATA_OFFSET..], NEW_DIGITS);
}

#[test]
fn organizational_unblock_stops_when_the_puk_is_refused() {
    let two = PinRetries::from_nibble(TWO_RETRIES).expect("fits a nibble");
    let mut transport = Recorder::new(vec![
        puk_counter_served(),
        StatusWord::PinIncorrect { retries: two },
    ]);
    let outcome = transport
        .unblock_pin1(
            &CardPinLengths::not_listed(PinReferenceScheme::Organizational),
            puk(PUK_DIGITS),
            pin1(NEW_DIGITS),
        )
        .expect("scripted unblock completes");
    assert_eq!(
        outcome,
        ManageOutcome::WrongCredential { retries_left: two }
    );
    // The refused PUK ends the flow: the reset never went out.
    assert_eq!(transport.commands.len(), ORG_UNBLOCK_COMMAND_COUNT - 1);
}

#[test]
fn organizational_change_sends_twelve_digit_pins_unpadded() {
    assert_eq!(LONGEST_CURRENT_DIGITS.len(), PIN_MAX_LENGTH);
    assert_eq!(LONGEST_NEW_DIGITS.len(), PIN_MAX_LENGTH);
    let expected = back_to_back(LONGEST_CURRENT_DIGITS, LONGEST_NEW_DIGITS);

    let mut transport = Recorder::new(vec![pin_counter(RETRIES_PRISTINE), StatusWord::Success]);
    transport
        .change_pin1(
            &CardPinLengths::not_listed(PinReferenceScheme::Organizational),
            pin1(LONGEST_CURRENT_DIGITS),
            pin1(LONGEST_NEW_DIGITS),
        )
        .expect("scripted change succeeds");
    let wire = &transport.commands[CHANGE_INDEX];
    assert_eq!(
        wire[P2_INDEX],
        PinReferenceScheme::Organizational.reference(PinSlot::Pin1)
    );
    assert_eq!(usize::from(wire[LC_INDEX]), expected.len());
    assert_eq!(&wire[DATA_OFFSET..], expected.as_slice());

    let mut transport = Recorder::new(vec![pin_counter(RETRIES_PRISTINE), StatusWord::Success]);
    transport
        .change_pin2(
            &CardPinLengths::not_listed(PinReferenceScheme::Organizational),
            pin2(LONGEST_CURRENT_DIGITS),
            pin2(LONGEST_NEW_DIGITS),
        )
        .expect("scripted change succeeds");
    let wire = &transport.commands[CHANGE_INDEX];
    assert_eq!(
        wire[P2_INDEX],
        PinReferenceScheme::Organizational.reference(PinSlot::Pin2)
    );
    assert_eq!(usize::from(wire[LC_INDEX]), expected.len());
    assert_eq!(&wire[DATA_OFFSET..], expected.as_slice());
}

#[test]
fn a_change_at_the_last_try_sends_only_the_probe() {
    // The caller has probed nothing; the primitive still refuses.
    for &scheme in SCHEMES {
        for slot in [PinSlot::Pin1, PinSlot::Pin2] {
            let (refused, transport) = change_against(
                scheme,
                slot,
                pin_counter(RETRIES_LOCKDOWN_IMMINENT),
                StatusWord::Success,
            );
            assert!(matches!(
                refused,
                Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
                    credential,
                    remaining,
                })) if credential == FlooredCredential::from(slot)
                    && remaining.get() == RETRIES_LOCKDOWN_IMMINENT
            ));
            assert_eq!(transport.commands.len(), PROBE_ONLY_COMMAND_COUNT);
            let probe = &transport.commands[0];
            assert_eq!(probe[INS_INDEX], VERIFY_INS);
            assert_eq!(probe[P2_INDEX], scheme.reference(slot));
            assert_eq!(probe.len(), LC_INDEX, "no digits on the wire");
        }
    }
}
