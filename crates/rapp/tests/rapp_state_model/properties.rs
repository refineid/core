// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Behavioral and security property tests against the normative RAPP state model.

use refineid_rapp::{
    Action, EndpointRole, Guards, PairingEvent, PairingState, SessionEvent, SessionState,
};

use crate::{all_guards, model};

/// Actions that change or end a stored pairing.
const PAIRING_CHANGING_ACTIONS: &[&str] = &[
    "store_pair_record_atomically",
    "mark_record_confirmed",
    "revoke_unconfirmed_pair_record",
    "send_close_pairing_revoked",
    "destroy_pair_keys",
    "clear_residual_pair_record",
];

/// Events that are an endpoint's withdrawal or the notice of its peer's
/// (RAPP section 4.5).
const WITHDRAWAL_EVENTS: &[&str] = &["service_withdrawn", "peer_withdrawal_notice"];

/// Conditions every requester guard that reaches a phone carries
/// (hierarchy specification section 5.2).
const REMOTE_USE_CONDITIONS: &[&str] =
    &["remote use is on", "no card is in a reader attached to it"];

#[test]
fn no_withdrawal_revokes_a_pairing() {
    let model = model();
    let rules = model
        .pairing
        .transitions
        .iter()
        .chain(&model.session.transitions)
        .filter(|rule| WITHDRAWAL_EVENTS.contains(&rule.event.as_str()))
        .collect::<Vec<_>>();
    assert!(!rules.is_empty(), "the model names withdrawal");
    for rule in rules {
        assert!(
            rule.actions
                .iter()
                .all(|action| !PAIRING_CHANGING_ACTIONS.contains(&action.as_str())),
            "withdrawal changes a pairing: {}",
            rule.event
        );
        assert!(rule.to != "revoked", "{}", rule.event);
        assert!(rule.to != "unpaired", "{}", rule.event);
    }
}

#[test]
fn both_endpoints_withdraw_and_only_the_custodian_shows_its_peer_off() {
    for role in [EndpointRole::Requester, EndpointRole::Proxy] {
        let closing = SessionState::Healthy
            .transition(role, SessionEvent::ServiceWithdrawn, all_guards())
            .expect("an open session closes on withdrawal");
        assert_eq!(closing.state, SessionState::Closing);
        assert_eq!(
            closing.actions.first(),
            Some(&Action::SendCloseServiceWithdrawn)
        );
    }
    let off = PairingState::PairedConnected
        .transition(
            EndpointRole::Proxy,
            PairingEvent::PeerWithdrawalNotice,
            all_guards(),
        )
        .expect("the custodian records the computer's withdrawal");
    assert_eq!(off.state, PairingState::PairedDisconnected);
    assert_eq!(off.actions, &[Action::ShowPeerWithdrawn]);
    let back = off
        .state
        .transition(
            EndpointRole::Proxy,
            PairingEvent::SessionHealthy,
            all_guards(),
        )
        .expect("the pairing's next session ends the off display");
    assert_eq!(back.state, PairingState::PairedConnected);
    assert!(
        PairingState::PairedConnected
            .transition(
                EndpointRole::Requester,
                PairingEvent::PeerWithdrawalNotice,
                all_guards(),
            )
            .is_err()
    );
}

#[test]
fn nothing_reaches_a_phone_while_remote_use_is_off_or_suspended() {
    let model = model();
    for guard in ["initiation_permitted", "untried_pairing_candidate"] {
        let statement = model.guards.get(guard).expect("the model names guard");
        for condition in REMOTE_USE_CONDITIONS {
            assert!(
                statement.contains(condition),
                "{guard} lacks \"{condition}\""
            );
        }
    }
    let refused = Guards {
        untried_pairing_candidate: false,
        ..all_guards()
    };
    assert!(
        PairingState::Exchanging
            .transition(
                EndpointRole::Requester,
                PairingEvent::AttemptFailed,
                refused
            )
            .is_err()
    );
    let ended = PairingState::Exchanging
        .transition(
            EndpointRole::Requester,
            PairingEvent::SearchInterrupted,
            all_guards(),
        )
        .expect("suspension ends a pairing search");
    assert_eq!(ended.state, PairingState::Unpaired);
    assert!(
        PairingState::Exchanging
            .transition(
                EndpointRole::Proxy,
                PairingEvent::SearchInterrupted,
                all_guards()
            )
            .is_err(),
        "only a requester searches"
    );
    let refused = Guards {
        initiation_permitted: false,
        ..all_guards()
    };
    assert!(
        SessionState::Absent
            .transition(EndpointRole::Requester, SessionEvent::Connect, refused)
            .is_err()
    );
}

#[test]
fn forgetting_a_pairing_destroys_its_keys_immediately() {
    for role in [EndpointRole::Requester, EndpointRole::Proxy] {
        let disconnected = PairingState::PairedDisconnected
            .transition(role, PairingEvent::ForgetPairing, all_guards())
            .expect("forgetting disconnected destroys immediately");
        assert_eq!(disconnected.state, PairingState::Revoked);
        assert!(disconnected.actions.contains(&Action::DestroyPairKeys));
        assert!(disconnected.actions.contains(&Action::WithdrawIdentity));
        assert!(
            !disconnected
                .actions
                .contains(&Action::SendClosePairingRevoked)
        );

        let connected = PairingState::PairedConnected
            .transition(role, PairingEvent::ForgetPairing, all_guards())
            .expect("forgetting in session sends close and destroys immediately");
        assert_eq!(connected.state, PairingState::Revoked);
        assert!(connected.actions.contains(&Action::SendClosePairingRevoked));
        assert!(connected.actions.contains(&Action::CloseSession));
        assert!(connected.actions.contains(&Action::DestroyPairKeys));
        assert!(connected.actions.contains(&Action::WithdrawIdentity));
    }
}

#[test]
fn a_received_close_is_echoed_and_an_echo_is_never_answered() {
    let model = model();
    let received = model
        .session
        .transitions
        .iter()
        .filter(|rule| rule.event == "peer_close_received")
        .collect::<Vec<_>>();
    assert!(!received.is_empty(), "the model names received closes");
    for rule in received {
        let echoes = rule
            .actions
            .iter()
            .any(|action| action == "echo_peer_close");
        for from in rule.from.values() {
            assert_eq!(
                echoes,
                from != "closing",
                "{from}: a close is echoed unless it is the echo awaited in closing"
            );
        }
    }
    for rule in &model.session.transitions {
        let sends_close = rule
            .actions
            .iter()
            .any(|action| action.starts_with("send_close_"));
        if sends_close {
            assert_eq!(
                rule.to, "closing",
                "{}: a sent close waits for its echo in closing",
                rule.event
            );
        }
    }
}
