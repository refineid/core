// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use refineid_rapp::RequesterSessionEnd;

use super::{ConsumerAnswer, CustodianView, FIRST_REDIAL_PAUSE, REDIAL_WINDOW, ViewState};

/// A synthetic service instance.
const INSTANCE: &str = "custodian-1";
/// A fresh instance name of the same phone.
const FRESH_INSTANCE: &str = "custodian-2";

fn sight(instances: &[&str]) -> Vec<String> {
    instances.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn an_idle_view_dials_only_on_an_appearance_or_a_request() {
    let mut view = CustodianView::new();
    let now = Instant::now();
    assert!(!view.redial_due(now));
    assert!(view.looked(sight(&[INSTANCE])));
    assert_eq!(view.state(), ViewState::Connecting);
    view.dial_succeeded();
    view.session_ended(RequesterSessionEnd::Violation, now);
    assert_eq!(view.state(), ViewState::Idle);
    assert!(
        !view.looked(sight(&[INSTANCE])),
        "still in sight: no appearance"
    );
    assert!(
        !view.redial_due(now + REDIAL_WINDOW),
        "a violation opens no window"
    );
    assert_eq!(view.consumer_request(), ConsumerAnswer::Dial);
    assert_eq!(view.state(), ViewState::Connecting);
}

#[test]
fn a_loss_redials_within_the_window_and_then_waits() {
    let mut view = CustodianView::new();
    let lost = Instant::now();
    view.looked(sight(&[INSTANCE]));
    view.dial_succeeded();
    view.session_ended(RequesterSessionEnd::Loss, lost);
    assert_eq!(view.state(), ViewState::Connecting);
    assert!(!view.redial_due(lost));
    assert!(view.redial_due(lost + FIRST_REDIAL_PAUSE));
    view.dial_failed(lost + FIRST_REDIAL_PAUSE);
    assert!(!view.redial_due(lost + FIRST_REDIAL_PAUSE));
    assert!(!view.redial_due(lost + REDIAL_WINDOW + Duration::from_millis(1)));
    assert_eq!(view.state(), ViewState::Idle);
}

#[test]
fn a_withdrawal_dials_nothing_until_the_phone_announces_itself_again() {
    let mut view = CustodianView::new();
    let now = Instant::now();
    view.looked(sight(&[INSTANCE]));
    view.dial_succeeded();
    view.session_ended(RequesterSessionEnd::Withdrawn, now);
    assert_eq!(view.state(), ViewState::Withdrawn);
    assert_eq!(view.consumer_request(), ConsumerAnswer::Refuse);
    assert!(!view.redial_due(now + FIRST_REDIAL_PAUSE));
    assert!(
        !view.looked(sight(&[INSTANCE])),
        "an advertisement already in sight"
    );
    assert!(view.looked(sight(&[INSTANCE, FRESH_INSTANCE])));
    assert_eq!(view.state(), ViewState::Connecting);
}

#[test]
fn a_withdrawn_record_drops_a_dial_but_not_an_open_session() {
    let mut view = CustodianView::new();
    view.looked(sight(&[INSTANCE]));
    view.withdrawal_seen();
    assert_eq!(view.state(), ViewState::Withdrawn);
    assert!(view.looked(sight(&[INSTANCE])), "back after vanishing");
    view.dial_succeeded();
    view.withdrawal_seen();
    assert_eq!(view.state(), ViewState::Connected);
}

#[test]
fn a_failed_dial_opens_the_window_once() {
    let mut view = CustodianView::new();
    let first = Instant::now();
    view.looked(sight(&[INSTANCE]));
    view.dial_failed(first);
    assert_eq!(view.state(), ViewState::Connecting);
    assert!(view.redial_due(first + FIRST_REDIAL_PAUSE));
    view.dial_failed(first + REDIAL_WINDOW);
    assert_eq!(view.state(), ViewState::Idle);
}
