// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::manage::PinManageOps;

use super::{
    ACTIVATION_PIN_DIGITS, ApduClass, AuthError, CHANGE_COMMAND_COUNT, CHANGE_INDEX,
    CHANGE_P1_CURRENT_THEN_NEW, CHANGE_REFERENCE_DATA_INS, CLA_INDEX, CardPinLengths, DATA_OFFSET,
    FlooredCredential, INS_INDEX, LC_INDEX, LONGEST_NEW_DIGITS, ManageOutcome, NEW_DIGITS,
    NEW_PIN2_DIGITS, ORG_UNBLOCK_COMMAND_COUNT, P1_INDEX, P2_INDEX, PIN_MAX_LENGTH, PIN_MIN_LENGTH,
    PRESET_ACTIVATION_INSTRUCTIONS, PRESET_PIN1_CHANGE_INDEX, PRESET_PIN2_CHANGE_INDEX,
    PROBE_ONLY_COMMAND_COUNT, PUK_DIGITS, Pin1, Pin2, PinReferenceScheme, PinRetries, PinSlot,
    PresetCard, RESET_RETRY_COUNTER_INS, RETRIES_EXHAUSTED, RETRIES_FLOOR,
    RETRIES_LOCKDOWN_IMMINENT, RETRIES_ONE_SPENT, RETRIES_PRISTINE, RETRIES_THREE, Recorder,
    RetryFloorRefusal, SCHEMES, StatusWord, TWO_RETRIES, UnvalidatedSecret, VERIFY_INS, VERIFY_P1,
    back_to_back, change_against, pin_counter, pin1, pin2, preset_card_with, puk,
    puk_counter_served,
};

#[test]
fn a_change_at_an_unreadable_counter_sends_only_the_probe() {
    for &scheme in SCHEMES {
        let (refused, transport) = change_against(
            scheme,
            PinSlot::Pin1,
            StatusWord::AuthenticationFailed,
            StatusWord::Success,
        );
        assert!(matches!(
            refused,
            Err(AuthError::RetryFloor(
                RetryFloorRefusal::CounterUnreadable {
                    credential: FlooredCredential::Pin1
                }
            ))
        ));
        assert_eq!(transport.commands.len(), PROBE_ONLY_COMMAND_COUNT);
    }
}

#[test]
fn a_blocked_change_requires_evidence_of_prior_activation() {
    for &scheme in SCHEMES {
        for slot in [PinSlot::Pin1, PinSlot::Pin2] {
            for probe in [
                pin_counter(RETRIES_EXHAUSTED),
                StatusWord::AuthenticationBlocked,
            ] {
                let (outcome, transport) =
                    change_against(scheme, slot, probe, StatusWord::AuthenticationBlocked);
                if scheme == PinReferenceScheme::Organizational {
                    assert!(matches!(outcome, Err(AuthError::ActivationRequired(_))));
                    assert_eq!(transport.commands.len(), PROBE_ONLY_COMMAND_COUNT);
                    continue;
                }
                assert_eq!(
                    outcome.expect("the card answers for itself"),
                    ManageOutcome::Locked
                );
                assert_eq!(transport.commands.len(), CHANGE_COMMAND_COUNT);
                let change = &transport.commands[CHANGE_INDEX];
                assert_eq!(change[INS_INDEX], CHANGE_REFERENCE_DATA_INS);
                assert_eq!(change[P2_INDEX], scheme.reference(slot));
            }
        }
    }
}

#[test]
fn a_change_is_served_at_five_four_three_two_tries_left_and_a_verified_pin() {
    for probe in [
        pin_counter(RETRIES_PRISTINE),
        pin_counter(RETRIES_ONE_SPENT),
        pin_counter(RETRIES_THREE),
        pin_counter(RETRIES_FLOOR),
        StatusWord::Success,
    ] {
        let (outcome, transport) = change_against(
            PinReferenceScheme::Citizen,
            PinSlot::Pin2,
            probe,
            StatusWord::Success,
        );
        assert_eq!(outcome.expect("served"), ManageOutcome::Ok);
        assert_eq!(transport.commands.len(), CHANGE_COMMAND_COUNT);
    }
}

#[test]
fn organizational_unblock_sets_a_twelve_digit_pin_unpadded() {
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        let mut transport = Recorder::new(vec![
            puk_counter_served(),
            StatusWord::Success,
            StatusWord::Success,
        ]);
        let outcome = match slot {
            PinSlot::Pin1 => transport.unblock_pin1(
                &CardPinLengths::not_listed(PinReferenceScheme::Organizational),
                puk(PUK_DIGITS),
                pin1(LONGEST_NEW_DIGITS),
            ),
            PinSlot::Pin2 => transport.unblock_pin2(
                &CardPinLengths::not_listed(PinReferenceScheme::Organizational),
                puk(PUK_DIGITS),
                pin2(LONGEST_NEW_DIGITS),
            ),
        }
        .expect("scripted unblock succeeds");
        assert_eq!(outcome, ManageOutcome::Ok);
        let reset = &transport.commands[ORG_UNBLOCK_COMMAND_COUNT - 1];
        assert_eq!(reset[INS_INDEX], RESET_RETRY_COUNTER_INS);
        assert_eq!(
            reset[P2_INDEX],
            PinReferenceScheme::Organizational.reference(slot)
        );
        assert_eq!(usize::from(reset[LC_INDEX]), LONGEST_NEW_DIGITS.len());
        assert_eq!(&reset[DATA_OFFSET..], LONGEST_NEW_DIGITS);
    }
}

#[test]
fn a_pin_outside_the_role_bounds_never_becomes_a_credential() {
    // Change, unblock and activation take only a validated Pin1 or
    // Pin2, so a PIN that fails here has no path to any command.
    let longest_plus_one = back_to_back(LONGEST_NEW_DIGITS, &NEW_DIGITS[..1]);
    assert_eq!(longest_plus_one.len(), PIN_MAX_LENGTH + 1);
    let pin1_short = &NEW_DIGITS[..PIN_MIN_LENGTH - 1];
    let pin2_short = &NEW_PIN2_DIGITS[..PIN_MIN_LENGTH - 1];
    let secret = |digits: &[u8]| UnvalidatedSecret::from_owned_bytes(digits.to_vec());
    assert!(Pin1::reconstruct(secret(&longest_plus_one)).is_err());
    assert!(Pin2::reconstruct(secret(&longest_plus_one)).is_err());
    assert!(Pin1::reconstruct(secret(pin1_short)).is_err());
    assert!(Pin2::reconstruct(secret(pin2_short)).is_err());
}

#[test]
fn citizen_puk_probe_wire_shape_is_case_1_without_data() {
    let two = PinRetries::from_nibble(TWO_RETRIES).expect("fits a nibble");
    let mut transport = Recorder::new(vec![StatusWord::PinIncorrect { retries: two }]);
    let status = transport
        .probe_puk_status_with_scheme(PinReferenceScheme::Citizen)
        .expect("probe completes");
    assert_eq!(status, crate::verify::PinStatus::Remaining(two));
    assert_eq!(transport.commands.len(), 1);
    let wire = &transport.commands[0];
    // Case 1 APDUs consist strictly of the 4-byte header: CLA, INS, P1, P2.
    // There is no Lc byte and no data field, guaranteeing zero retry consumption.
    const CASE_1_APDU_HEADER_LEN: usize = 4;
    assert_eq!(wire.len(), CASE_1_APDU_HEADER_LEN);
    assert_eq!(wire[CLA_INDEX], ApduClass::Plain.as_byte());
    assert_eq!(wire[INS_INDEX], VERIFY_INS);
    assert_eq!(wire[P1_INDEX], VERIFY_P1);
    assert_eq!(wire[P2_INDEX], crate::verify::PUK_REFERENCE);
}

#[test]
fn citizen_puk_probe_falls_back_to_container_on_unsupported_verify() {
    let mut transport = Recorder::new(vec![
        StatusWord::ReferenceDataNotFound,
        StatusWord::AuthenticationBlocked,
    ]);
    let status = transport
        .probe_puk_status_with_scheme(PinReferenceScheme::Citizen)
        .expect("probe completes via container fallback");
    assert_eq!(status, crate::verify::PinStatus::Locked);
    const EXPECTED_COMMAND_COUNT: usize = 2;
    assert_eq!(transport.commands.len(), EXPECTED_COMMAND_COUNT);
}

#[test]
fn citizen_puk_probe_falls_back_to_container_on_no_info_verify() {
    let mut transport = Recorder::new(vec![
        StatusWord::AuthenticationFailed,
        StatusWord::AuthenticationBlocked,
    ]);
    let status = transport
        .probe_puk_status_with_scheme(PinReferenceScheme::Citizen)
        .expect("probe completes via container fallback");
    assert_eq!(status, crate::verify::PinStatus::Locked);
    const EXPECTED_COMMAND_COUNT: usize = 2;
    assert_eq!(transport.commands.len(), EXPECTED_COMMAND_COUNT);
}

#[test]
fn citizen_puk_probe_propagates_transport_error() {
    let mut transport = Recorder::new(vec![]);
    let err = transport
        .probe_puk_status_with_scheme(PinReferenceScheme::Citizen)
        .expect_err("must propagate transport error");
    assert!(matches!(err, AuthError::Transport(_)));
}

#[test]
fn preset_activation_changes_each_pin_at_or_above_the_floor() {
    for probe in [
        pin_counter(RETRIES_PRISTINE),
        pin_counter(RETRIES_ONE_SPENT),
        pin_counter(RETRIES_THREE),
        pin_counter(RETRIES_FLOOR),
        StatusWord::Success,
    ] {
        let mut card = PresetCard::new(probe, probe);
        let report = card
            .activate(Some(pin1(NEW_DIGITS)), Some(pin2(NEW_PIN2_DIGITS)))
            .expect("both counters are served");
        assert_eq!(report.pin1, Some(ManageOutcome::Ok));
        assert_eq!(report.pin2, Some(ManageOutcome::Ok));
        let instructions = card.commands.iter().map(|wire| wire[INS_INDEX]);
        assert!(instructions.eq(PRESET_ACTIVATION_INSTRUCTIONS.iter().copied()));
        for (index, slot) in [
            (PRESET_PIN1_CHANGE_INDEX, PinSlot::Pin1),
            (PRESET_PIN2_CHANGE_INDEX, PinSlot::Pin2),
        ] {
            let change = &card.commands[index];
            assert_eq!(change[P1_INDEX], CHANGE_P1_CURRENT_THEN_NEW);
            assert_eq!(
                change[P2_INDEX],
                PinReferenceScheme::Citizen.reference(slot)
            );
            assert_eq!(
                &change[DATA_OFFSET..DATA_OFFSET + ACTIVATION_PIN_DIGITS.len()],
                ACTIVATION_PIN_DIGITS
            );
        }
    }
}

#[test]
fn preset_activation_never_presents_the_activation_pin_at_the_last_try() {
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        let mut card = preset_card_with(slot, pin_counter(RETRIES_LOCKDOWN_IMMINENT));
        let result = card.activate(Some(pin1(NEW_DIGITS)), Some(pin2(NEW_PIN2_DIGITS)));
        let refused = matches!(
            result,
            Err(AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor {
                credential,
                remaining,
            })) if credential == FlooredCredential::from(slot)
                && remaining.get() == RETRIES_LOCKDOWN_IMMINENT
        );
        assert!(refused, "1 try left must refuse the activation");
        // A refusal for PIN 2 also holds back PIN 1's change.
        assert!(!card.sent_a_change());
    }
}

#[test]
fn preset_activation_lets_the_card_answer_an_exhausted_or_blocked_pin() {
    // Which code the holder has is inferred, not known: at no tries
    // left or blocked the card decides and spends nothing, so the
    // change goes out rather than closing a recovery here.
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        for probe in [
            pin_counter(RETRIES_EXHAUSTED),
            StatusWord::AuthenticationBlocked,
        ] {
            let mut card = preset_card_with(slot, probe);
            let result = card.activate(Some(pin1(NEW_DIGITS)), Some(pin2(NEW_PIN2_DIGITS)));
            assert!(
                !matches!(result, Err(AuthError::RetryFloor(_))),
                "{probe:?} must not be refused by the software"
            );
            assert!(card.sent_a_change());
        }
    }
}

#[test]
fn preset_activation_never_presents_the_activation_pin_to_an_unreadable_counter() {
    // An unreadable counter might hide a last try; nothing is sent.
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        let credential = FlooredCredential::from(slot);
        let mut card = preset_card_with(slot, StatusWord::AuthenticationFailed);
        let unreadable = card.activate(Some(pin1(NEW_DIGITS)), Some(pin2(NEW_PIN2_DIGITS)));
        assert!(matches!(
            unreadable,
            Err(AuthError::RetryFloor(
                RetryFloorRefusal::CounterUnreadable { credential: refused }
            )) if refused == credential
        ));
        assert!(!card.sent_a_change());
    }
}

#[test]
fn preset_activation_of_pin1_alone_is_not_gated_by_pin2() {
    let mut card = preset_card_with(PinSlot::Pin2, pin_counter(RETRIES_LOCKDOWN_IMMINENT));
    let report = card
        .activate(Some(pin1(NEW_DIGITS)), None)
        .expect("PIN 1's counter is served");
    assert_eq!(report.pin1, Some(ManageOutcome::Ok));
    assert_eq!(report.pin2, None);
    let changes = card
        .commands
        .iter()
        .filter(|wire| wire[INS_INDEX] == CHANGE_REFERENCE_DATA_INS)
        .map(|wire| wire[P2_INDEX]);
    assert!(changes.eq([PinReferenceScheme::Citizen.reference(PinSlot::Pin1)]));
}

#[test]
fn probe_credential_health_propagates_puk_transport_error() {
    let mut transport = Recorder::new(vec![StatusWord::Success, StatusWord::Success]);
    let err = transport
        .probe_credential_health(None)
        .expect_err("must propagate PUK probe transport error");
    assert!(matches!(err, AuthError::Transport(_)));
}

#[test]
fn read_card_pin_lengths_propagates_ef_aod_transport_error() {
    let mut transport = Recorder::new(vec![]);
    let err = transport
        .read_card_pin_lengths_with_scheme(PinReferenceScheme::Estonian)
        .expect_err("transport error during EF.AOD read must not fall back to defaults");
    assert!(matches!(err, AuthError::Transport(_)));
}

#[test]
fn read_card_pin_lengths_falls_back_to_defaults_when_ef_aod_is_absent() {
    // SELECT PKCS#15 succeeds; EF.4401 (two variants), EF.5031 (two variants),
    // and the three PIN-container GET DATA probes (PIN 1, PIN 2, PUK) all
    // answer FileNotFound.
    let mut transport = Recorder::new(vec![
        StatusWord::Success,
        StatusWord::FileNotFound,
        StatusWord::FileNotFound,
        StatusWord::FileNotFound,
        StatusWord::FileNotFound,
        StatusWord::FileNotFound,
        StatusWord::FileNotFound,
        StatusWord::FileNotFound,
    ]);
    let lengths = transport
        .read_card_pin_lengths_with_scheme(PinReferenceScheme::Estonian)
        .expect("absent EF.AOD and PIN policy fall back to Estonian bounds");
    assert_eq!(
        lengths,
        CardPinLengths::not_listed(PinReferenceScheme::Estonian)
    );
}

#[test]
fn refused_activation_status_never_reaches_a_credential_command() {
    use crate::{ActivationCode, ActivationScheme};
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        for refusal in [
            StatusWord::SecurityNotSatisfied,
            StatusWord::SmDataObjectsIncorrect,
        ] {
            for (scheme, digits) in [
                (ActivationScheme::PresetActivationPin, ACTIVATION_PIN_DIGITS),
                (ActivationScheme::ActivationCodeIsPuk, PUK_DIGITS),
            ] {
                for request_both in [false, true] {
                    let mut card = preset_card_with(slot, refusal);
                    let code = ActivationCode::reconstruct(
                        UnvalidatedSecret::from_owned_bytes(digits.to_vec()),
                        scheme,
                    )
                    .expect("fixture");
                    let result = card.activate_bound(
                        &CardPinLengths::not_listed(PinReferenceScheme::Citizen),
                        code,
                        Some(pin1(NEW_DIGITS)),
                        request_both.then(|| pin2(NEW_PIN2_DIGITS)),
                        |_| Ok::<(), AuthError<String>>(()),
                    );
                    assert!(matches!(result, Err(AuthError::ActivationChannelRefused)));
                    let slots: &[PinSlot] = match slot {
                        PinSlot::Pin1 => &[PinSlot::Pin1],
                        PinSlot::Pin2 => &[PinSlot::Pin1, PinSlot::Pin2],
                    };
                    let mut commands = card.commands.iter();
                    for read in slots {
                        let record = commands.next().expect("change record");
                        assert_eq!(record[INS_INDEX], super::GET_DATA_INS);
                        let status = commands.next().expect("status");
                        assert_eq!(status[INS_INDEX], VERIFY_INS);
                        assert_eq!(
                            status[P2_INDEX],
                            PinReferenceScheme::Citizen.reference(*read)
                        );
                        assert!(status.len() < DATA_OFFSET);
                    }
                    assert!(commands.next().is_none());
                }
            }
        }
    }
}
