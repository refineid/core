// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CandidateError, NextCandidate, NextEndpoint, PAIRING_CANDIDATES_MAX, PairingCandidates,
};
use crate::{
    Action, EndpointRole, Guards, OFFER_ID_SIZE, OfferId, PairingEvent, PairingOffer, PairingState,
    ProfileName, TransitionError, TransportProfile,
};

fn offer(id: u8) -> PairingOffer {
    PairingOffer::create(
        OfferId::from_array([id; OFFER_ID_SIZE]),
        ProfileName::ALL.to_vec(),
        &[TransportProfile::Stream, TransportProfile::Ble],
    )
    .expect("fixture offer is valid")
}

/// The monotonic time of the searches that do not wait.
const NOW_MS: u64 = 10_000;
/// A custodian's busy wait.
const RETRY_AFTER_MS: u64 = 400;
const SECOND_OFFER_ID_BYTE: u8 = 2;

fn open_at(ledger: &mut PairingCandidates<&'static str>, now_ms: u64) -> &'static str {
    match ledger.next_endpoint(now_ms).expect("no connection is open") {
        NextEndpoint::Open(endpoint) => Some(endpoint),
        _ => None,
    }
    .expect("an endpoint is left to open now")
}

fn open(ledger: &mut PairingCandidates<&'static str>) -> &'static str {
    open_at(ledger, NOW_MS)
}

#[test]
fn a_refusal_moves_on_to_the_custodian_that_shows_the_code() {
    let mut ledger = PairingCandidates::new();
    ledger.found("android");
    ledger.found("iphone");
    assert_eq!(open(&mut ledger), "android");
    ledger.begin_try(&offer(1)).expect("first offer");
    assert_eq!(ledger.closed(), Ok(NextCandidate::Try));
    assert_eq!(open(&mut ledger), "iphone");
    ledger
        .begin_try(&offer(SECOND_OFFER_ID_BYTE))
        .expect("second offer");
    assert_eq!(ledger.accepted(), Ok(()));
    assert_eq!(ledger.next_endpoint(NOW_MS), Err(CandidateError::Settled));
}

#[test]
fn the_code_is_refused_only_after_every_custodian_refused_it() {
    let mut ledger = PairingCandidates::new();
    ledger.found("first");
    ledger.found("second");
    open(&mut ledger);
    ledger.begin_try(&offer(1)).expect("first offer");
    assert_eq!(ledger.closed(), Ok(NextCandidate::Try));
    open(&mut ledger);
    ledger
        .begin_try(&offer(SECOND_OFFER_ID_BYTE))
        .expect("second offer");
    assert_eq!(ledger.closed(), Ok(NextCandidate::NotAccepted));
    ledger.found("late");
    assert_eq!(ledger.next_endpoint(NOW_MS), Err(CandidateError::Settled));
}

#[test]
fn an_endpoint_found_during_a_try_is_tried_too() {
    let mut ledger = PairingCandidates::new();
    ledger.found("first");
    open(&mut ledger);
    ledger.begin_try(&offer(1)).expect("first offer");
    ledger.found("second");
    assert_eq!(ledger.closed(), Ok(NextCandidate::Try));
    assert_eq!(open(&mut ledger), "second");
}

#[test]
fn a_custodian_on_two_transports_receives_one_guess() {
    let mut ledger = PairingCandidates::new();
    ledger.found("stream");
    ledger.found("ble");
    ledger.found("stream");
    open(&mut ledger);
    ledger.begin_try(&offer(1)).expect("first offer");
    assert_eq!(ledger.closed(), Ok(NextCandidate::Try));
    assert_eq!(open(&mut ledger), "ble");
    assert_eq!(
        ledger.begin_try(&offer(1)),
        Err(CandidateError::OfferAlreadyTried)
    );
    assert_eq!(ledger.closed(), Ok(NextCandidate::NotAccepted));
}

#[test]
fn one_pairing_connection_at_a_time() {
    let mut ledger = PairingCandidates::new();
    ledger.found("first");
    ledger.found("second");
    open(&mut ledger);
    assert_eq!(
        ledger.next_endpoint(NOW_MS),
        Err(CandidateError::ConnectionOpen)
    );
    ledger.begin_try(&offer(1)).expect("first offer");
    assert_eq!(
        ledger.next_endpoint(NOW_MS),
        Err(CandidateError::ConnectionOpen)
    );
    assert_eq!(
        ledger.begin_try(&offer(SECOND_OFFER_ID_BYTE)),
        Err(CandidateError::NoConnection)
    );
}

#[test]
fn at_most_the_limit_of_endpoints_is_opened() {
    let mut ledger = PairingCandidates::new();
    for endpoint in ["a", "b", "c", "d", "e", "f", "g", "h", "i"] {
        ledger.found(endpoint);
    }
    let mut opened = 0_usize;
    let mut next = NextCandidate::Try;
    let mut offer_id = 0_u8;
    while next == NextCandidate::Try {
        open(&mut ledger);
        opened += 1;
        offer_id += 1;
        ledger.begin_try(&offer(offer_id)).expect("fresh offer");
        next = ledger.closed().expect("a connection is open");
    }
    assert_eq!(opened, PAIRING_CANDIDATES_MAX);
    assert_eq!(next, NextCandidate::NotAccepted);
}

#[test]
fn endpoints_that_serve_no_offer_are_not_a_refused_code() {
    let mut ledger = PairingCandidates::new();
    ledger.found("session-mode phone");
    open(&mut ledger);
    assert_eq!(ledger.closed(), Ok(NextCandidate::NoneTried));
    assert_eq!(ledger.next_endpoint(NOW_MS), Ok(NextEndpoint::Exhausted));
    ledger.found("pairing phone");
    assert_eq!(open(&mut ledger), "pairing phone");
    ledger.begin_try(&offer(1)).expect("offer");
    assert_eq!(ledger.closed(), Ok(NextCandidate::NotAccepted));
}

#[test]
fn a_busy_endpoint_is_reopened_after_the_others_and_after_its_wait() {
    let mut ledger = PairingCandidates::new();
    ledger.found("busy");
    ledger.found("other");
    assert_eq!(open(&mut ledger), "busy");
    assert_eq!(
        ledger.busy(RETRY_AFTER_MS, NOW_MS),
        Ok(NextCandidate::Deferred)
    );
    assert_eq!(open(&mut ledger), "other", "the others come first");
    ledger.begin_try(&offer(1)).expect("other offer");
    assert_eq!(ledger.closed(), Ok(NextCandidate::Try));
    assert_eq!(
        ledger.next_endpoint(NOW_MS + RETRY_AFTER_MS - 1),
        Ok(NextEndpoint::NotBefore(NOW_MS + RETRY_AFTER_MS))
    );
    assert_eq!(open_at(&mut ledger, NOW_MS + RETRY_AFTER_MS), "busy");
    ledger
        .begin_try(&offer(SECOND_OFFER_ID_BYTE))
        .expect("the busy custodian's offer");
    assert_eq!(ledger.accepted(), Ok(()));
}

#[test]
fn an_endpoint_found_while_one_waits_is_opened_first() {
    let mut ledger = PairingCandidates::new();
    ledger.found("busy");
    open(&mut ledger);
    assert_eq!(ledger.busy(0, NOW_MS), Ok(NextCandidate::Deferred));
    ledger.found("late");
    assert_eq!(open(&mut ledger), "late");
    assert_eq!(ledger.closed(), Ok(NextCandidate::Try));
    assert_eq!(open(&mut ledger), "busy");
}

#[test]
fn a_busy_endpoint_is_reopened_until_the_limit_and_then_refused() {
    let mut ledger = PairingCandidates::new();
    ledger.found("busy");
    let mut now_ms = NOW_MS;
    let mut openings = 0_usize;
    let mut next = NextCandidate::Deferred;
    while next == NextCandidate::Deferred {
        assert_eq!(open_at(&mut ledger, now_ms), "busy");
        openings += 1;
        next = ledger
            .busy(RETRY_AFTER_MS, now_ms)
            .expect("a connection is open");
        now_ms += RETRY_AFTER_MS;
    }
    assert_eq!(openings, PAIRING_CANDIDATES_MAX, "every reopening counts");
    assert_eq!(next, NextCandidate::NotAccepted);
    assert_eq!(ledger.next_endpoint(now_ms), Err(CandidateError::Settled));
}

#[test]
fn a_busy_answer_after_step_1_is_not_a_try() {
    let mut ledger = PairingCandidates::new();
    ledger.found("stream");
    ledger.found("ble");
    open(&mut ledger);
    ledger.begin_try(&offer(1)).expect("offer");
    assert_eq!(ledger.busy(0, NOW_MS), Ok(NextCandidate::Deferred));
    open(&mut ledger);
    ledger
        .begin_try(&offer(1))
        .expect("the busy custodian's offer was not tried");
    assert_eq!(ledger.closed(), Ok(NextCandidate::Try));
    open(&mut ledger);
    assert_eq!(
        ledger.begin_try(&offer(1)),
        Err(CandidateError::OfferAlreadyTried),
        "a busy answer then an admitted attempt is one try"
    );
    assert_eq!(ledger.closed(), Ok(NextCandidate::NotAccepted));
}

#[test]
fn the_connection_limit_counts_reopenings() {
    let mut ledger = PairingCandidates::new();
    for endpoint in ["a", "b", "c", "d", "e", "f", "g", "h"] {
        ledger.found(endpoint);
    }
    open(&mut ledger);
    assert_eq!(ledger.busy(0, NOW_MS), Ok(NextCandidate::Deferred));
    let mut opened = 1_usize;
    let mut next = NextCandidate::Try;
    while next == NextCandidate::Try {
        open(&mut ledger);
        opened += 1;
        next = ledger.closed().expect("a connection is open");
    }
    assert_eq!(opened, PAIRING_CANDIDATES_MAX);
    assert_eq!(
        next,
        NextCandidate::NotAccepted,
        "the custodian still busy at the limit counts as one that refused"
    );
}

#[test]
fn a_search_that_saw_a_busy_answer_does_not_report_none_found() {
    let mut ledger = PairingCandidates::new();
    ledger.found("busy");
    open(&mut ledger);
    assert_eq!(ledger.busy(0, NOW_MS), Ok(NextCandidate::Deferred));
    open(&mut ledger);
    assert_eq!(
        ledger.closed(),
        Ok(NextCandidate::NotAccepted),
        "a custodian that answered busy then served nothing tryable"
    );
}

#[test]
fn deferred_endpoints_are_reopened_in_the_order_their_waits_pass() {
    const A_NOT_BEFORE_MS: u64 = 1_100;
    const B_NOT_BEFORE_MS: u64 = 1_500;
    const BUSY_AT_MS: u64 = 1_000;
    let mut ledger = PairingCandidates::new();
    ledger.found("a");
    ledger.found("b");
    assert_eq!(open_at(&mut ledger, BUSY_AT_MS), "a");
    ledger
        .busy(A_NOT_BEFORE_MS - BUSY_AT_MS, BUSY_AT_MS)
        .expect("a is open");
    assert_eq!(open_at(&mut ledger, BUSY_AT_MS), "b");
    ledger
        .busy(B_NOT_BEFORE_MS - BUSY_AT_MS, BUSY_AT_MS)
        .expect("b is open");
    assert_eq!(
        ledger.next_endpoint(BUSY_AT_MS),
        Ok(NextEndpoint::NotBefore(A_NOT_BEFORE_MS))
    );
    assert_eq!(open_at(&mut ledger, A_NOT_BEFORE_MS), "a");
    assert_eq!(ledger.closed(), Ok(NextCandidate::Try));
    assert_eq!(
        ledger.next_endpoint(A_NOT_BEFORE_MS),
        Ok(NextEndpoint::NotBefore(B_NOT_BEFORE_MS))
    );
    assert_eq!(open_at(&mut ledger, B_NOT_BEFORE_MS), "b");
}

#[test]
fn acceptance_needs_a_running_try() {
    let mut ledger = PairingCandidates::new();
    assert_eq!(ledger.accepted(), Err(CandidateError::NoTry));
    assert_eq!(ledger.closed(), Err(CandidateError::NoConnection));
    ledger.found("only");
    open(&mut ledger);
    assert_eq!(ledger.accepted(), Err(CandidateError::NoTry));
}

#[test]
fn the_outcomes_drive_the_requester_pairing_machine() {
    let requester = EndpointRole::Requester;
    let (event, guards) = NextCandidate::Try.pairing_event(true);
    let next = PairingState::Exchanging
        .transition(requester, event, guards)
        .expect("an untried candidate is tried");
    assert_eq!(next.state, PairingState::Exchanging);
    assert!(next.actions.contains(&Action::TryNextCandidate));
    assert!(!next.actions.contains(&Action::ShowWrongCode));

    let (event, guards) = NextCandidate::NotAccepted.pairing_event(true);
    assert_eq!(event, PairingEvent::LastCandidateFailed);
    let last = PairingState::Exchanging
        .transition(requester, event, guards)
        .expect("the last refusal ends the ceremony");
    assert_eq!(last.state, PairingState::Unpaired);
    assert!(last.actions.contains(&Action::ShowWrongCode));

    let (event, guards) = NextCandidate::Deferred.pairing_event(true);
    assert_eq!(event, PairingEvent::CandidateBusy);
    let deferred = PairingState::Exchanging
        .transition(requester, event, guards)
        .expect("a busy custodian is kept for another opening");
    assert_eq!(deferred.state, PairingState::Exchanging);
    assert!(deferred.actions.contains(&Action::DeferCandidate));
    assert!(!deferred.actions.contains(&Action::ShowWrongCode));

    let (event, guards) = NextCandidate::NoneTried.pairing_event(true);
    let none = PairingState::Exchanging
        .transition(requester, event, guards)
        .expect("a search that tried nobody ends");
    assert!(none.actions.contains(&Action::ShowNoneInPairingMode));
    assert!(!none.actions.contains(&Action::ShowWrongCode));

    let (_, guards) = NextCandidate::NotAccepted.pairing_event(true);
    assert_eq!(
        PairingState::Exchanging.transition(requester, PairingEvent::AttemptFailed, guards),
        Err(TransitionError::GuardFailed),
        "a refusal with nobody left to try never stays exchanging"
    );
}

#[test]
fn a_local_card_or_remote_use_off_ends_the_search() {
    for outcome in [
        NextCandidate::Try,
        NextCandidate::Deferred,
        NextCandidate::NoneTried,
    ] {
        let (event, guards) = outcome.pairing_event(false);
        assert_eq!(event, PairingEvent::SearchInterrupted);
        let ended = PairingState::Exchanging
            .transition(EndpointRole::Requester, event, guards)
            .expect("the search ends");
        assert_eq!(ended.state, PairingState::Unpaired);
        assert_eq!(ended.actions, &[Action::CloseCandidate]);
    }
    let (event, _) = NextCandidate::NotAccepted.pairing_event(false);
    assert_eq!(
        event,
        PairingEvent::LastCandidateFailed,
        "a code every custodian tried refused is still reported"
    );
    let refused = Guards {
        untried_pairing_candidate: false,
        ..Guards::default()
    };
    assert_eq!(
        PairingState::Exchanging.transition(
            EndpointRole::Requester,
            PairingEvent::AttemptFailed,
            refused
        ),
        Err(TransitionError::GuardFailed),
        "no further custodian is tried without the guard"
    );
}
