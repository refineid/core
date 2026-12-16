// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CPACE_ATTEMPT_WINDOW_MS, CpaceAttemptSlot, PRE_AUTHENTICATION_SPACING_MS,
    PreAuthenticationRateLimit, phase_deadline_ms,
};

#[test]
fn pre_authentication_attempts_are_spaced_by_500_ms() {
    let mut limit = PreAuthenticationRateLimit::default();
    assert!(limit.admit(1_000));
    assert!(!limit.admit(1_000 + PRE_AUTHENTICATION_SPACING_MS - 1));
    assert!(limit.admit(1_000 + PRE_AUTHENTICATION_SPACING_MS));
    assert!(!limit.admit(1_000 + PRE_AUTHENTICATION_SPACING_MS + 1));
}

#[test]
fn the_spacing_wait_is_read_without_moving_the_window() {
    let mut limit = PreAuthenticationRateLimit::default();
    assert_eq!(limit.wait_ms(1_000), 0);
    assert!(limit.admit(1_000));
    assert_eq!(limit.wait_ms(1_000), PRE_AUTHENTICATION_SPACING_MS);
    assert_eq!(limit.wait_ms(1_100), PRE_AUTHENTICATION_SPACING_MS - 100);
    assert_eq!(limit.wait_ms(1_000 + PRE_AUTHENTICATION_SPACING_MS), 0);
    assert!(!limit.admit(1_100));
    assert_eq!(limit.wait_ms(1_100), PRE_AUTHENTICATION_SPACING_MS - 100);
}

#[test]
fn the_attempt_wait_is_the_time_left_on_its_deadline() {
    let mut slot = CpaceAttemptSlot::default();
    assert_eq!(slot.active_attempt_wait_ms(1_000), 0);
    assert!(slot.admit(1_000, OFFER_END));
    assert_eq!(slot.active_attempt_wait_ms(1_000), CPACE_ATTEMPT_WINDOW_MS);
    assert_eq!(
        slot.active_attempt_wait_ms(3_000),
        CPACE_ATTEMPT_WINDOW_MS - 2_000
    );
    assert_eq!(
        slot.active_attempt_wait_ms(1_000 + CPACE_ATTEMPT_WINDOW_MS),
        0
    );
    slot.end_active_attempt();
    assert_eq!(slot.active_attempt_wait_ms(2_000), 0);
}

#[test]
fn phase_deadlines_saturate() {
    assert_eq!(phase_deadline_ms(1_000, 10_000), 11_000);
    assert_eq!(phase_deadline_ms(u64::MAX - 1, 10_000), u64::MAX);
}

const OFFER_END: u64 = 60_000;

#[test]
fn failed_attempts_never_exhaust_the_offer() {
    let mut slot = CpaceAttemptSlot::default();
    for attempt in 0..100_u64 {
        assert!(slot.admit(attempt * 10, OFFER_END), "attempt {attempt}");
        assert!(!slot.admit(attempt * 10 + 1, OFFER_END), "single flight");
        slot.end_active_attempt();
        assert!(slot.accepts_another_attempt());
    }
    assert!(slot.admit(1_000, OFFER_END));
}

#[test]
fn the_attempt_window_is_clamped_to_the_offer_deadline() {
    let mut slot = CpaceAttemptSlot::default();
    assert!(slot.admit(59_000, OFFER_END));
    assert!(slot.attempt_is_live(59_999));
    assert!(!slot.attempt_is_live(OFFER_END));
    let mut early = CpaceAttemptSlot::default();
    assert!(early.admit(1_000, OFFER_END));
    assert!(!early.attempt_is_live(1_000 + CPACE_ATTEMPT_WINDOW_MS));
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
