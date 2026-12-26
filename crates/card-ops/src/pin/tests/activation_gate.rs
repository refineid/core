// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A partly spent counter is not evidence that a preset PIN was ever set.

use super::helpers::{FIVE_RETRIES, POST_CUTOVER_MONTH, POST_CUTOVER_YEAR, pin1, pin2, puk};
use super::{
    CardPinError, CardState, MockCard, OwnedMockBackend, PinManageSlot, PinReferenceScheme,
    PinRetries, RefCell, SelectedFile, StatusWord, establish_card_session, probe_change_gate,
    probe_unblock_gate,
};
use refineid_auth::{AuthError, CardPinLengths, PinManageOps as _, PinOps as _};

const FIRST: &[u8] = b"1234";
const SECOND: &[u8] = b"123456";
const REPLACEMENT: &[u8] = b"654321";
const RECOVERY: &[u8] = b"12345678";

#[test]
fn factory_and_partial_setup_stop_every_ordinary_credential_command() {
    for (first, second) in [(false, false), (true, false), (false, true)] {
        let mut state = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
        state.pin1_changed = Some(first);
        state.pin2_changed = Some(second);
        state.pin2_status = StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(FIVE_RETRIES - 1).expect("one try previously spent"),
        };
        let backend = OwnedMockBackend::new(state.clone());
        let ctx = establish_card_session(&backend, None)
            .expect("session")
            .into_pin_management_context();
        for slot in [PinManageSlot::Pin1, PinManageSlot::Pin2] {
            assert!(matches!(
                probe_change_gate(&backend, &ctx, slot),
                Err(CardPinError::CardLooksUnactivated { .. })
            ));
        }
        assert!(matches!(
            probe_unblock_gate(&backend, &ctx),
            Err(CardPinError::CardLooksUnactivated { .. })
        ));

        let state = RefCell::new(state);
        let mut card = MockCard {
            state: &state,
            allow_credentials: true,
            selected: SelectedFile::None,
        };
        let lengths = CardPinLengths::not_listed(PinReferenceScheme::Citizen);
        for result in [
            card.verify_pin1(pin1(FIRST)),
            card.verify_pin2(pin2(SECOND)),
        ] {
            assert!(matches!(result, Err(AuthError::ActivationRequired(_))));
        }
        for result in [
            card.change_pin1(&lengths, pin1(FIRST), pin1(REPLACEMENT)),
            card.change_pin2(&lengths, pin2(SECOND), pin2(REPLACEMENT)),
            card.unblock_pin1(&lengths, puk(RECOVERY), pin1(REPLACEMENT)),
            card.unblock_pin2(&lengths, puk(RECOVERY), pin2(REPLACEMENT)),
        ] {
            assert!(matches!(result, Err(AuthError::ActivationRequired(_))));
        }
        assert!(state.borrow().credential_ins_sent.is_empty());
    }
}

#[test]
fn no_fallback_from_missing_preset_flags() {
    let mut state = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
    state.pin2_changed = None;
    let state = RefCell::new(state);
    let mut card = MockCard {
        state: &state,
        allow_credentials: true,
        selected: SelectedFile::None,
    };
    assert!(matches!(
        card.verify_pin1(pin1(FIRST)),
        Err(AuthError::ActivationUnconfirmed)
    ));
    assert!(state.borrow().credential_ins_sent.is_empty());
}
