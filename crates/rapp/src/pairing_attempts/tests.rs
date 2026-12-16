// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CPACE_ATTEMPT_WINDOW_MS, CpaceAttemptSlot, PRE_AUTHENTICATION_SPACING_MS,
    PreAuthenticationRateLimit, phase_deadline_ms,
};

const START_MS: u64 = 1_000;
const PARTIAL_WAIT_ELAPSED_MS: u64 = 100;
const PARTIAL_ATTEMPT_ELAPSED_MS: u64 = 2_000;
const AFTER_ENDED_ATTEMPT_MS: u64 = 2_000;
const PHASE_WINDOW_MS: u64 = 10_000;
const OFFER_END: u64 = 60_000;
const FAILED_ATTEMPT_COUNT: u64 = 100;
const ATTEMPT_INTERVAL_MS: u64 = 10;
const NEAR_OFFER_END_MS: u64 = 59_000;
const BEFORE_OFFER_END_MS: u64 = 59_999;

#[test]
fn pre_authentication_attempts_are_spaced_by_500_ms() {
    let mut limit = PreAuthenticationRateLimit::default();
    assert!(limit.admit(START_MS));
    assert!(!limit.admit(START_MS + PRE_AUTHENTICATION_SPACING_MS - 1));
    assert!(limit.admit(START_MS + PRE_AUTHENTICATION_SPACING_MS));
    assert!(!limit.admit(START_MS + PRE_AUTHENTICATION_SPACING_MS + 1));
}

#[test]
fn the_spacing_wait_is_read_without_moving_the_window() {
    let mut limit = PreAuthenticationRateLimit::default();
    assert_eq!(limit.wait_ms(START_MS), 0);
    assert!(limit.admit(START_MS));
    assert_eq!(limit.wait_ms(START_MS), PRE_AUTHENTICATION_SPACING_MS);
    assert_eq!(
        limit.wait_ms(START_MS + PARTIAL_WAIT_ELAPSED_MS),
        PRE_AUTHENTICATION_SPACING_MS - PARTIAL_WAIT_ELAPSED_MS
    );
    assert_eq!(limit.wait_ms(START_MS + PRE_AUTHENTICATION_SPACING_MS), 0);
    assert!(!limit.admit(START_MS + PARTIAL_WAIT_ELAPSED_MS));
    assert_eq!(
        limit.wait_ms(START_MS + PARTIAL_WAIT_ELAPSED_MS),
        PRE_AUTHENTICATION_SPACING_MS - PARTIAL_WAIT_ELAPSED_MS
    );
}

#[test]
fn the_attempt_wait_is_the_time_left_on_its_deadline() {
    let mut slot = CpaceAttemptSlot::default();
    assert_eq!(slot.active_attempt_wait_ms(START_MS), 0);
    assert!(slot.admit(START_MS, OFFER_END));
    assert_eq!(
        slot.active_attempt_wait_ms(START_MS),
        CPACE_ATTEMPT_WINDOW_MS
    );
    assert_eq!(
        slot.active_attempt_wait_ms(START_MS + PARTIAL_ATTEMPT_ELAPSED_MS),
        CPACE_ATTEMPT_WINDOW_MS - PARTIAL_ATTEMPT_ELAPSED_MS
    );
    assert_eq!(
        slot.active_attempt_wait_ms(START_MS + CPACE_ATTEMPT_WINDOW_MS),
        0
    );
    slot.end_active_attempt();
    assert_eq!(slot.active_attempt_wait_ms(AFTER_ENDED_ATTEMPT_MS), 0);
}

#[test]
fn phase_deadlines_saturate() {
    assert_eq!(
        phase_deadline_ms(START_MS, PHASE_WINDOW_MS),
        START_MS + PHASE_WINDOW_MS
    );
    assert_eq!(phase_deadline_ms(u64::MAX - 1, PHASE_WINDOW_MS), u64::MAX);
}

#[test]
fn failed_attempts_never_exhaust_the_offer() {
    let mut slot = CpaceAttemptSlot::default();
    for attempt in 0..FAILED_ATTEMPT_COUNT {
        assert!(
            slot.admit(attempt * ATTEMPT_INTERVAL_MS, OFFER_END),
            "attempt {attempt}"
        );
        assert!(
            !slot.admit(attempt * ATTEMPT_INTERVAL_MS + 1, OFFER_END),
            "single flight"
        );
        slot.end_active_attempt();
        assert!(slot.accepts_another_attempt());
    }
    assert!(slot.admit(START_MS, OFFER_END));
}

#[test]
fn the_attempt_window_is_clamped_to_the_offer_deadline() {
    let mut slot = CpaceAttemptSlot::default();
    assert!(slot.admit(NEAR_OFFER_END_MS, OFFER_END));
    assert!(slot.attempt_is_live(BEFORE_OFFER_END_MS));
    assert!(!slot.attempt_is_live(OFFER_END));
    let mut early = CpaceAttemptSlot::default();
    assert!(early.admit(START_MS, OFFER_END));
    assert!(!early.attempt_is_live(START_MS + CPACE_ATTEMPT_WINDOW_MS));
    assert!(!CpaceAttemptSlot::default().admit(OFFER_END, OFFER_END));
}

#[test]
fn consumption_admits_nothing_more() {
    let mut slot = CpaceAttemptSlot::default();
    assert!(slot.admit(0, OFFER_END));
    slot.consume();
    assert!(slot.is_consumed());
    assert!(!slot.accepts_another_attempt());
    assert!(!slot.admit(1, OFFER_END));
}
