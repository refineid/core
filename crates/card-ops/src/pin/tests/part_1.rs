// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    EIGHT_DIGITS, ONE_RETRY, POST_CUTOVER_MONTH, POST_CUTOVER_YEAR, PRE_CUTOVER_MONTH,
    PRE_CUTOVER_YEAR, SEVEN_DIGITS, THREE_RETRIES, ZERO_RETRIES, pin1, pin2, puk,
    require_zeroize_on_drop,
};
use super::{
    ActivateOptions, ActivatePreflightOutcome, ActivationEvidence, ActivationInput, ActivationMode,
    ActivationScheme, ActivationTarget, CHANGE_REFERENCE_DATA_INS, CardPinError, CardState,
    ChangePinCredentials, ChipSerial, ManageOutcome, OwnedMockBackend,
    PIN1_REFERENCE_ORGANIZATIONAL, PinActivation, PinManageSlot, PinReferenceScheme, PinRetries,
    PinStatus, RESET_RETRY_COUNTER_INS, StatusWord, UnblockPinTarget, VERIFY_INS, activate,
    change_pin, classify_card_for_activation, ensure_serial, establish_card_session,
    judge_activation, pin2_requires_change, probe_activation_gate, probe_change_gate,
    probe_unblock_gate, unblock_pin,
};

/// Seven-digit preset activation PIN fixture for post-cutover citizen cards.
const PRESET_ACTIVATION_CODE_DIGITS: &[u8] = b"1234567";
/// Eight-digit PUK fixture for pre-cutover activation and unblock flows.
const PUK_CODE_DIGITS: &[u8] = b"12345678";
/// Initial citizen PIN 1 fixture.
const INITIAL_PIN1_DIGITS: &[u8] = b"1234";
/// Replacement citizen PIN 1 fixture.
const UPDATED_PIN1_DIGITS: &[u8] = b"5678";
/// Replacement PIN 1 fixture for organizational unblock tests.
const ORG_UNBLOCK_PIN1_DIGITS: &[u8] = b"123456";
/// Initial FINEID PIN 2 fixture.
const INITIAL_PIN2_DIGITS: &[u8] = b"123456";
/// Replacement FINEID PIN 2 fixture.
const UPDATED_PIN2_DIGITS: &[u8] = b"654321";
/// Five-digit EstEID PIN 2 fixture.
const ESTONIAN_PIN2_DIGITS: &[u8] = b"12345";
/// Alternate chip serial injected to simulate a mid-session card swap.
const SWAPPED_CARD_SERIAL: &[u8] = b"9999999999";

#[test]
fn activation_input_enforces_zeroize_on_drop_and_redacts_debug() {
    require_zeroize_on_drop::<ActivationInput>();
    let input = ActivationInput::new(PRESET_ACTIVATION_CODE_DIGITS.to_vec()).expect("valid digits");
    assert_eq!(format!("{input:?}"), "ActivationInput([redacted])");
    assert!(ActivationInput::new(Vec::new()).is_err());
    assert!(ActivationInput::new(b"12a4".to_vec()).is_err());
}

#[test]
fn citizen_change_pin_runs_inside_pin_sequence_and_detects_card_swap() {
    let backend = OwnedMockBackend::new(CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH));
    let session = establish_card_session(&backend, None).expect("session bound");
    assert_eq!(session.scheme, Some(ActivationScheme::PresetActivationPin));
    let ctx = session.into_pin_management_context();

    probe_change_gate(&backend, &ctx, PinManageSlot::Pin1).expect("change gate passes");
    let report = change_pin(
        &backend,
        ctx.clone(),
        ChangePinCredentials::Pin1 {
            current: pin1(INITIAL_PIN1_DIGITS),
            new: pin1(UPDATED_PIN1_DIGITS),
        },
    )
    .expect("change succeeds");
    assert_eq!(report.outcome, ManageOutcome::Ok);
    assert_eq!(backend.state.borrow().pin_sequences_run, 1);
    assert_eq!(
        backend.state.borrow().credential_ins_sent,
        vec![CHANGE_REFERENCE_DATA_INS]
    );

    // Now simulate a card swap before the transaction begins.
    backend.state.borrow_mut().swap_serial_on_tx = Some(SWAPPED_CARD_SERIAL.to_vec());
    let err = change_pin(
        &backend,
        ctx,
        ChangePinCredentials::Pin1 {
            current: pin1(UPDATED_PIN1_DIGITS),
            new: pin1(INITIAL_PIN1_DIGITS),
        },
    )
    .expect_err("card swap must revoke session");
    assert!(matches!(err, CardPinError::CardSessionRevoked { .. }));
    assert_eq!(backend.state.borrow().credential_ins_sent.len(), 1);
}

#[test]
fn change_pin_refuses_unactivated_slot_and_retry_floor() {
    let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
    st.pin1_changed = Some(false);
    let backend = OwnedMockBackend::new(st);
    let ctx = establish_card_session(&backend, None)
        .expect("session")
        .into_pin_management_context();

    let err = probe_change_gate(&backend, &ctx, PinManageSlot::Pin1)
        .expect_err("unactivated slot refused");
    assert!(matches!(
        err,
        CardPinError::CardLooksUnactivated {
            slot: PinManageSlot::Pin1,
            ..
        }
    ));

    let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
    st.pin1_status = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(ONE_RETRY).expect("1"),
    };
    let backend = OwnedMockBackend::new(st);
    let ctx = establish_card_session(&backend, None)
        .expect("session")
        .into_pin_management_context();
    let err = change_pin(
        &backend,
        ctx,
        ChangePinCredentials::Pin1 {
            current: pin1(INITIAL_PIN1_DIGITS),
            new: pin1(UPDATED_PIN1_DIGITS),
        },
    )
    .expect_err("retry floor refuses last try");
    assert!(matches!(err, CardPinError::RetryFloor(_)));
    assert!(backend.state.borrow().credential_ins_sent.is_empty());
}

#[test]
fn recovery_cannot_overwrite_a_configured_pin_during_partial_setup() {
    let mut state = CardState::organizational();
    state.pin1_status = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(THREE_RETRIES).expect("fixture"),
    };
    let backend = OwnedMockBackend::new(state);
    let ctx = establish_card_session(&backend, None)
        .expect("org session")
        .into_pin_management_context();
    let result = unblock_pin(
        &backend,
        ctx,
        puk(PUK_CODE_DIGITS),
        UnblockPinTarget::Pin1(pin1(ORG_UNBLOCK_PIN1_DIGITS)),
    );
    assert!(matches!(
        result,
        Err(CardPinError::CardLooksUnactivated { .. })
    ));
    assert!(backend.state.borrow().credential_ins_sent.is_empty());
}

#[test]
fn organizational_unblock_succeeds_on_locked_pin_without_pin_changed_flag() {
    let backend = OwnedMockBackend::new(CardState::organizational());
    let ctx = establish_card_session(&backend, None)
        .expect("org session")
        .into_pin_management_context();
    assert_eq!(ctx.numbering(), PinReferenceScheme::Organizational);
    assert_eq!(ctx.scheme(), Some(ActivationScheme::ActivationCodeIsPuk));

    probe_unblock_gate(&backend, &ctx).expect("puk gate passes");
    let report = unblock_pin(
        &backend,
        ctx,
        puk(PUK_CODE_DIGITS),
        UnblockPinTarget::Pin1(pin1(ORG_UNBLOCK_PIN1_DIGITS)),
    )
    .expect("org unblock succeeds");
    assert_eq!(report.outcome, ManageOutcome::Ok);
    assert_eq!(
        backend.state.borrow().credential_ins_sent,
        vec![VERIFY_INS, RESET_RETRY_COUNTER_INS]
    );
}

#[test]
fn override_never_starts_a_pair_with_a_configured_second_pin() {
    for mode in [ActivationMode::AllAwaiting, ActivationMode::SelectedSlots] {
        let mut state = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
        state.pin1_changed = Some(false);
        state.pin2_changed = Some(true);
        let backend = OwnedMockBackend::new(state);
        let ctx = classify_card_for_activation(&backend, None).expect("activation context");
        let result = activate(
            &backend,
            ctx,
            ActivateOptions {
                activation_code: ActivationInput::new(PRESET_ACTIVATION_CODE_DIGITS.to_vec())
                    .expect("fixture"),
                new_pin1: Some(pin1(INITIAL_PIN1_DIGITS)),
                new_pin2: Some(pin2(INITIAL_PIN2_DIGITS)),
                allow_reactivate: true,
                mode,
            },
        );
        assert!(
            matches!(result, Err(CardPinError::ActivationEntriesMismatch { .. }))
                || result.is_ok_and(|report| report.preflight.looks_activated())
        );
        assert!(backend.state.borrow().credential_ins_sent.is_empty());
    }
}

#[test]
fn preset_activation_refuses_atomically_when_pin2_is_at_retry_floor() {
    let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
    st.pin1_changed = Some(false);
    st.pin2_changed = Some(false);
    st.pin2_status = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(ONE_RETRY).expect("1"),
    };
    let backend = OwnedMockBackend::new(st);
    let ctx = classify_card_for_activation(&backend, None).expect("activation ctx");
    assert_eq!(ctx.expected_activation_pin_length(), Some(SEVEN_DIGITS));

    let err = activate(
        &backend,
        ctx,
        ActivateOptions {
            activation_code: ActivationInput::new(PRESET_ACTIVATION_CODE_DIGITS.to_vec())
                .expect("7 digits"),
            new_pin1: Some(pin1(INITIAL_PIN1_DIGITS)),
            new_pin2: Some(pin2(INITIAL_PIN2_DIGITS)),
            allow_reactivate: false,
            mode: ActivationMode::AllAwaiting,
        },
    )
    .expect_err("pin2 floor must prevent pin1 modification too");
    assert!(matches!(err, CardPinError::RetryFloor(_)));
    assert!(backend.state.borrow().credential_ins_sent.is_empty());
}

#[test]
fn preset_activation_single_slot_and_full_activation_work_cleanly() {
    let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
    st.pin1_changed = Some(false);
    st.pin2_changed = Some(false);
    let backend = OwnedMockBackend::new(st);
    let ctx = classify_card_for_activation(&backend, None).expect("activation ctx");

    let preflight = probe_activation_gate(
        &backend,
        &ctx,
        ActivationTarget::One(PinManageSlot::Pin1),
        ActivationMode::SelectedSlots,
        false,
    )
    .expect("probe ok");
    assert!(preflight.is_none());

    let report = activate(
        &backend,
        ctx,
        ActivateOptions {
            activation_code: ActivationInput::new(PRESET_ACTIVATION_CODE_DIGITS.to_vec())
                .expect("7 digits"),
            new_pin1: Some(pin1(INITIAL_PIN1_DIGITS)),
            new_pin2: None,
            allow_reactivate: false,
            mode: ActivationMode::SelectedSlots,
        },
    )
    .expect("single-slot activation ok");
    assert!(report.all_set());
    assert!(report.other_looks_unactivated);
    assert!(matches!(
        report.preflight,
        ActivatePreflightOutcome::AwaitsActivation {
            pin1: PinActivation::AwaitsActivation,
            pin2: PinActivation::AwaitsActivation
        }
    ));
    assert_eq!(
        backend.state.borrow().credential_ins_sent,
        vec![CHANGE_REFERENCE_DATA_INS]
    );
}

#[test]
fn pre_cutover_citizen_uses_puk_activation_and_rejects_seven_digit_code() {
    let mut st = CardState::citizen(PRE_CUTOVER_YEAR, PRE_CUTOVER_MONTH);
    st.pin1_changed = Some(false);
    st.pin2_changed = Some(false);
    st.pin1_status = StatusWord::AuthenticationBlocked;
    st.pin2_status = StatusWord::AuthenticationBlocked;
    let backend = OwnedMockBackend::new(st);
    let ctx = classify_card_for_activation(&backend, None).expect("activation ctx");
    assert_eq!(ctx.expected_activation_pin_length(), Some(EIGHT_DIGITS));

    let err = activate(
        &backend,
        ctx.clone(),
        ActivateOptions {
            activation_code: ActivationInput::new(PRESET_ACTIVATION_CODE_DIGITS.to_vec())
                .expect("7 digits"),
            new_pin1: Some(pin1(INITIAL_PIN1_DIGITS)),
            new_pin2: Some(pin2(INITIAL_PIN2_DIGITS)),
            allow_reactivate: false,
            mode: ActivationMode::AllAwaiting,
        },
    )
    .expect_err("wrong activation code length refused before card");
    assert!(matches!(
        err,
        CardPinError::ActivationLengthMismatch {
            expected: EIGHT_DIGITS,
            ..
        }
    ));
    assert!(backend.state.borrow().credential_ins_sent.is_empty());

    let report = activate(
        &backend,
        ctx,
        ActivateOptions {
            activation_code: ActivationInput::new(PUK_CODE_DIGITS.to_vec()).expect("8 digits"),
            new_pin1: Some(pin1(INITIAL_PIN1_DIGITS)),
            new_pin2: Some(pin2(INITIAL_PIN2_DIGITS)),
            allow_reactivate: false,
            mode: ActivationMode::AllAwaiting,
        },
    )
    .expect("puk activation ok");
    assert!(report.all_set());
    assert_eq!(
        backend.state.borrow().credential_ins_sent,
        vec![RESET_RETRY_COUNTER_INS, RESET_RETRY_COUNTER_INS]
    );
}

#[test]
fn serial_matching_and_estonian_pin2_change_rules_hold() {
    let a = ChipSerial::new("same-card".to_owned());
    let b = ChipSerial::new("other-card".to_owned());
    assert!(ensure_serial(&a, &a).is_ok());
    assert!(matches!(
        ensure_serial(&a, &b),
        Err(CardPinError::CardSessionRevoked { .. })
    ));

    assert_eq!(
        judge_activation(PinActivation::Activated, PinActivation::Activated),
        ActivationEvidence::Activated
    );
    assert_eq!(
        judge_activation(PinActivation::AwaitsActivation, PinActivation::Activated),
        ActivationEvidence::Unactivated
    );

    let ready =
        PinStatus::Remaining(PinRetries::from_nibble(THREE_RETRIES).expect("fits a nibble"));
    let zero = PinStatus::Remaining(PinRetries::from_nibble(ZERO_RETRIES).expect("0"));
    assert!(pin2_requires_change(
        PinReferenceScheme::Estonian,
        Some(ready),
        Some(false)
    ));
    assert!(!pin2_requires_change(
        PinReferenceScheme::Estonian,
        Some(ready),
        Some(true)
    ));
    assert!(!pin2_requires_change(
        PinReferenceScheme::Estonian,
        Some(PinStatus::Locked),
        Some(false)
    ));
    assert!(!pin2_requires_change(
        PinReferenceScheme::Estonian,
        Some(zero),
        Some(false)
    ));
    assert!(pin2_requires_change(
        PinReferenceScheme::Estonian,
        None,
        Some(false)
    ));
    assert!(!pin2_requires_change(
        PinReferenceScheme::Citizen,
        Some(ready),
        Some(false)
    ));

    let _ = PIN1_REFERENCE_ORGANIZATIONAL;
}

#[test]
fn contact_inspect_and_displayed_serial_binding_work_end_to_end() {
    let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
    st.pin1_changed = Some(false);
    st.pin2_changed = Some(true);
    let backend = OwnedMockBackend::new(st);

    let snapshot = crate::inspect::inspect(&backend, None).expect("contact inspect ok");
    assert_eq!(snapshot.reader, "Mock Reader 0");
    assert_eq!(snapshot.numbering, PinReferenceScheme::Citizen);
    assert_eq!(snapshot.scheme, Some(ActivationScheme::PresetActivationPin));
    assert_eq!(snapshot.activation_code_length, Some(SEVEN_DIGITS));
    assert_eq!(snapshot.activation, ActivationEvidence::Unactivated);
    assert_eq!(snapshot.pin1_activation, PinActivation::AwaitsActivation);
    assert_eq!(snapshot.pin2_activation, PinActivation::Activated);
    assert_eq!(snapshot.pin1_changed, Some(false));
    assert_eq!(snapshot.pin2_changed, Some(true));
    assert!(!snapshot.pin2_requires_change_before_signing());
    assert!(!snapshot.model_label().is_empty());

    // Displayed-serial mismatch is refused before any PIN-sequence runs.
    let wrong_serial = ChipSerial::new("wrong-serial".to_owned());
    let err = crate::inspect::change_pin_displayed(
        &backend,
        &wrong_serial,
        None,
        ChangePinCredentials::Pin2 {
            current: pin2(INITIAL_PIN2_DIGITS),
            new: pin2(UPDATED_PIN2_DIGITS),
        },
    )
    .expect_err("wrong displayed serial must fail");
    assert!(matches!(err, CardPinError::CardSessionRevoked { .. }));
    assert_eq!(backend.state.borrow().pin_sequences_run, 0);

    // Matching serial and configured PIN 2 are insufficient while PIN 1 is at issuance.
    let result = crate::inspect::change_pin_displayed(
        &backend,
        &snapshot.serial,
        None,
        ChangePinCredentials::Pin2 {
            current: pin2(INITIAL_PIN2_DIGITS),
            new: pin2(UPDATED_PIN2_DIGITS),
        },
    );
    assert!(matches!(
        result,
        Err(CardPinError::CardLooksUnactivated { .. })
    ));
    assert!(backend.state.borrow().credential_ins_sent.is_empty());

    backend.state.borrow_mut().pin1_changed = Some(true);
    let previous_sequences = backend.state.borrow().pin_sequences_run;
    let report = crate::inspect::change_pin_displayed(
        &backend,
        &snapshot.serial,
        None,
        ChangePinCredentials::Pin2 {
            current: pin2(INITIAL_PIN2_DIGITS),
            new: pin2(UPDATED_PIN2_DIGITS),
        },
    )
    .expect("matching displayed serial succeeds");
    assert_eq!(report.outcome, ManageOutcome::Ok);
    assert_eq!(
        backend.state.borrow().pin_sequences_run,
        previous_sequences + 1
    );
}

#[test]
fn estonian_card_refuses_factory_activation_fail_closed() {
    let mut st = CardState::organizational();
    st.numbering = PinReferenceScheme::Estonian;
    st.pin1_status = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(THREE_RETRIES).expect("fits a nibble"),
    };
    st.pin2_status = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(THREE_RETRIES).expect("fits a nibble"),
    };
    st.puk_status = StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(THREE_RETRIES).expect("fits a nibble"),
    };
    let backend = OwnedMockBackend::new(st);

    let ctx = classify_card_for_activation(&backend, None).expect("estonian ctx");
    assert_eq!(ctx.numbering, PinReferenceScheme::Estonian);
    assert_eq!(ctx.scheme, None);
    assert_eq!(ctx.expected_activation_pin_length(), None);

    let gate_err = probe_activation_gate(
        &backend,
        &ctx,
        ActivationTarget::Both,
        ActivationMode::AllAwaiting,
        false,
    )
    .expect_err("estonian activation gate must refuse");
    assert!(matches!(gate_err, CardPinError::ActivationUnsupported));

    let act_err = activate(
        &backend,
        ctx,
        ActivateOptions {
            activation_code: ActivationInput::new(PUK_CODE_DIGITS.to_vec()).expect("8 digits"),
            new_pin1: Some(pin1(INITIAL_PIN1_DIGITS)),
            new_pin2: Some(pin2(ESTONIAN_PIN2_DIGITS)),
            allow_reactivate: true,
            mode: ActivationMode::AllAwaiting,
        },
    )
    .expect_err("estonian activate must refuse even with allow_reactivate");
    assert!(matches!(act_err, CardPinError::ActivationUnsupported));
    assert_eq!(backend.state.borrow().pin_sequences_run, 0);
}
