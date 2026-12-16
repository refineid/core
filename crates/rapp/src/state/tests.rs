// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Action, EndpointRole, PairingState, RappState, SessionState};

const fn connected(role: EndpointRole) -> RappState {
    RappState {
        role,
        pairing: PairingState::PairedConnected,
        session: SessionState::Healthy,
    }
}

#[test]
fn an_authenticated_violation_closes_the_session_and_keeps_the_pairing() {
    let mut state = connected(EndpointRole::Requester);
    let outcome = state.authenticated_protocol_violation();
    assert_eq!(state.pairing, PairingState::PairedConnected);
    assert_eq!(state.session, SessionState::Closing);
    assert!(
        outcome
            .actions
            .contains(&Action::SendCloseProtocolViolation)
    );
    assert!(!outcome.actions.contains(&Action::DestroyPairKeys));
}

#[test]
fn an_integrity_failure_keeps_the_pairing() {
    let mut state = connected(EndpointRole::Proxy);
    state.session_integrity_failed();
    assert_eq!(state.pairing, PairingState::PairedConnected);
    assert_eq!(state.session, SessionState::Closing);
}

#[test]
fn a_violation_during_pairing_aborts_the_attempt() {
    let mut state = RappState {
        role: EndpointRole::Requester,
        pairing: PairingState::Confirming,
        session: SessionState::Absent,
    };
    state.authenticated_protocol_violation();
    assert_eq!(state.pairing, PairingState::Unpaired);
}
