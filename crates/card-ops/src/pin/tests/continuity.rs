// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{POST_CUTOVER_MONTH, POST_CUTOVER_YEAR, entry, pin1, puk};
use super::{
    ActivateOptions, ActivationMode, CardPinError, CardState, ChangePinCredentials,
    OwnedMockBackend, PinManageSlot, UnblockPinTarget, activate, change_pin,
    establish_card_session, probe_change_gate, probe_unblock_gate, unblock_pin,
};

/// Initial citizen PIN 1 fixture.
const INITIAL_PIN1_DIGITS: &[u8] = b"1234";
/// Replacement citizen PIN 1 fixture.
const UPDATED_PIN1_DIGITS: &[u8] = b"5678";
/// Eight-digit PUK fixture for pre-cutover activation and unblock flows.
const PUK_CODE_DIGITS: &[u8] = b"12345678";
/// Seven-digit preset activation PIN fixture for post-cutover citizen cards.
const PRESET_ACTIVATION_CODE_DIGITS: &[u8] = b"1234567";
/// Alternate chip serial injected to simulate a mid-session card swap.
const SWAPPED_CARD_SERIAL: &[u8] = b"9999999999";
/// Replacement FINEID PIN 2 fixture.
const UPDATED_PIN2_DIGITS: &[u8] = b"654321";

#[test]
fn same_card_inserted_again_cannot_receive_a_pending_command() {
    let backend = OwnedMockBackend::new(CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH));
    let session = establish_card_session(&backend, None).expect("bound");
    let gate = session.into_pin_management_context();

    const REMOVAL_AND_INSERTION: u32 = 2;
    backend
        .events
        .set(backend.events.get() + REMOVAL_AND_INSERTION);
    assert!(matches!(
        probe_change_gate(&backend, &gate, PinManageSlot::Pin1),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    assert!(matches!(
        probe_unblock_gate(&backend, &gate),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    let change = ChangePinCredentials::Pin1 {
        current: pin1(INITIAL_PIN1_DIGITS),
        new: pin1(UPDATED_PIN1_DIGITS),
    };
    assert!(matches!(
        change_pin(&backend, gate, change),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    let gate = establish_card_session(&backend, None)
        .expect("bound")
        .into_pin_management_context();
    backend
        .events
        .set(backend.events.get() + REMOVAL_AND_INSERTION);
    assert!(matches!(
        unblock_pin(
            &backend,
            gate,
            puk(PUK_CODE_DIGITS),
            UnblockPinTarget::Pin1(pin1(UPDATED_PIN1_DIGITS))
        ),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    let activation = establish_card_session(&backend, None)
        .expect("bound")
        .into_activation_context();
    backend
        .events
        .set(backend.events.get() + REMOVAL_AND_INSERTION);
    let options = ActivateOptions {
        activation_code: entry(PRESET_ACTIVATION_CODE_DIGITS).expect("fixture"),
        new_pin1: Some(pin1(UPDATED_PIN1_DIGITS)),
        new_pin2: None,
        allow_reactivate: false,
        mode: ActivationMode::SelectedSlots,
    };
    assert!(matches!(
        activate(&backend, activation, options),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    assert!(backend.state.borrow().credential_ins_sent.is_empty());
}

#[test]
fn second_activation_requires_the_same_card_and_a_successful_first_command() {
    use super::helpers::pin2;
    use super::{CHANGE_REFERENCE_DATA_INS, StatusWord, classify_card_for_activation};
    for (swap, reinsert, fail_reset) in [
        (true, false, false),
        (false, true, false),
        (false, false, false),
        (false, true, true),
    ] {
        let mut state = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
        state.fail_reset = fail_reset;
        state.pin1_changed = Some(false);
        state.pin2_changed = Some(false);
        if swap {
            state.swap_after_command = Some(SWAPPED_CARD_SERIAL.to_vec());
        } else if reinsert {
            state.reinsert_after_command = true;
        } else {
            state.modify_reply = StatusWord::SecurityNotSatisfied;
        }
        let backend = OwnedMockBackend::new(state);
        let ctx = classify_card_for_activation(&backend, None).expect("bound");
        let answer = activate(
            &backend,
            ctx,
            ActivateOptions {
                activation_code: entry(PRESET_ACTIVATION_CODE_DIGITS).expect("fixture"),
                new_pin1: Some(pin1(UPDATED_PIN1_DIGITS)),
                new_pin2: Some(pin2(UPDATED_PIN2_DIGITS)),
                allow_reactivate: false,
                mode: ActivationMode::AllAwaiting,
            },
        );
        if fail_reset {
            assert!(matches!(answer, Err(CardPinError::ActivationCleanup {
                confirmed: crate::pin::ActivationTarget::One(PinManageSlot::Pin1), cause
            }) if matches!(*cause, CardPinError::Transport(_))));
        } else if swap || reinsert {
            assert!(
                matches!(answer, Err(CardPinError::PartialActivation { cause })
                if matches!(*cause, CardPinError::CardSessionRevoked { .. }))
            );
        } else {
            let report = answer.expect("card refusal");
            assert!(report.pin1_outcome.is_some());
            assert!(report.pin2_outcome.is_none());
        }
        assert_eq!(
            backend.state.borrow().credential_ins_sent,
            [CHANGE_REFERENCE_DATA_INS]
        );
    }
}

#[test]
fn dispatch_invalidates_independently_opened_prompts_for_the_same_reader() {
    let mut state = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
    state.pin1_changed = Some(true);
    state.pin2_changed = Some(true);
    let backend = OwnedMockBackend::new(state);
    let open = || {
        establish_card_session(&backend, None)
            .expect("bound")
            .into_pin_management_context()
    };
    let first = open();
    let competing = open();
    let submit = |ctx| {
        change_pin(
            &backend,
            ctx,
            ChangePinCredentials::Pin1 {
                current: pin1(INITIAL_PIN1_DIGITS),
                new: pin1(UPDATED_PIN1_DIGITS),
            },
        )
    };
    let report = submit(first).expect("first change");
    assert_eq!(report.outcome, refineid_auth::ManageOutcome::Ok);
    assert!(matches!(
        probe_change_gate(&backend, &competing, PinManageSlot::Pin1),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    assert!(matches!(
        submit(competing),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    assert_eq!(
        backend.state.borrow().credential_ins_sent,
        [super::CHANGE_REFERENCE_DATA_INS]
    );
}

#[test]
fn failed_platform_dispatch_retires_competitors_and_excludes_late_entries() {
    use crate::pin::MaintenancePrompt;
    let reader = refineid_pcsc::ReaderId::new("Platform fixture".to_owned());
    let first = MaintenancePrompt::capture(&reader).expect("first");
    let other = MaintenancePrompt::capture(&reader).expect("second");
    let incoming = crate::pin::MaintenanceEntry::start().expect("call before module lock");
    let outcome = first
        .run(|| {
            assert!(MaintenancePrompt::capture(&reader).is_err());
            Err::<(), _>("uncertain outcome")
        })
        .expect("dispatched");
    assert!(outcome.is_err());
    let fresh = MaintenancePrompt::capture(&reader).expect("new generation");
    assert!(incoming.bind(&reader).is_err());
    assert!(other.run(|| ()).is_err());
    assert!(fresh.run(|| ()).is_ok());
}

#[test]
fn management_requires_the_exact_reader_and_chip_shown_by_the_platform() {
    let backend = OwnedMockBackend::new(CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH));
    let mut registry = crate::document::DocumentRegistry::default();
    let shown = registry.open_maintenance(&backend, None).expect("bound");
    let submit = |reader| {
        crate::pin::DisplayedMaintenance::capture(
            &backend,
            crate::pin::MaintenanceEntry::start().expect("entry"),
            reader,
        )
    };
    let capture = |reader| submit(reader).expect("prompt");
    let prefix = refineid_pcsc::ReaderId::new("Mock Reader".into());
    let other = refineid_pkcs15::ChipSerial::new("different".to_owned());
    assert!(matches!(
        submit(&prefix),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    assert!(matches!(
        registry.open_displayed_maintenance(&backend, capture(&shown.reader_id), &other),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    let operation = registry
        .open_displayed_maintenance(&backend, capture(&shown.reader_id), &shown.bound_serial)
        .expect("same reader");
    assert_eq!(operation.insertion(), shown.insertion());
    let removed = capture(&shown.reader_id);
    const REMOVE_INSERT: u32 = 2;
    backend.events.set(backend.events.get() + REMOVE_INSERT);
    assert!(matches!(
        registry.open_displayed_maintenance(&backend, removed, &shown.bound_serial),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
    let queued = capture(&shown.reader_id);
    operation
        .prompt
        .run(|| ())
        .expect("completed competing change");
    assert!(matches!(
        registry.open_displayed_maintenance(&backend, queued, &shown.bound_serial),
        Err(CardPinError::CardSessionRevoked { .. })
    ));
}
