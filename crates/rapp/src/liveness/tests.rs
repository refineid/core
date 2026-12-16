// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    LIVENESS_CHALLENGE_SIZE, LIVENESS_PING_AFTER_SILENCE_MS, LivenessDecision, LivenessTracker,
    PingChallenge, PongDisposition, SESSION_SILENCE_LIMIT_MS,
};

const CHALLENGE: PingChallenge = PingChallenge::reconstruct([7; LIVENESS_CHALLENGE_SIZE]);
const UNMATCHED_CHALLENGE: PingChallenge = PingChallenge::reconstruct([8; LIVENESS_CHALLENGE_SIZE]);
const SECOND_PING_SILENCE_MS: u64 = 2 * LIVENESS_PING_AFTER_SILENCE_MS;

#[test]
fn silence_brings_a_ping_and_then_the_end() {
    let mut tracker = LivenessTracker::new(0);
    assert_eq!(
        tracker.poll(LIVENESS_PING_AFTER_SILENCE_MS - 1, CHALLENGE),
        LivenessDecision::NoAction
    );
    assert_eq!(
        tracker.poll(LIVENESS_PING_AFTER_SILENCE_MS, CHALLENGE),
        LivenessDecision::SendPing(CHALLENGE)
    );
    assert_eq!(
        tracker.poll(LIVENESS_PING_AFTER_SILENCE_MS + 1, CHALLENGE),
        LivenessDecision::NoAction
    );
    assert_eq!(
        tracker.poll(SECOND_PING_SILENCE_MS, CHALLENGE),
        LivenessDecision::SendPing(CHALLENGE)
    );
    assert_eq!(
        tracker.poll(SESSION_SILENCE_LIMIT_MS, CHALLENGE),
        LivenessDecision::CloseSession
    );
    assert_eq!(
        tracker.poll(SESSION_SILENCE_LIMIT_MS, CHALLENGE),
        LivenessDecision::AlreadyClosed
    );
}

#[test]
fn a_matching_pong_resets_the_silence() {
    let mut tracker = LivenessTracker::new(0);
    tracker.poll(LIVENESS_PING_AFTER_SILENCE_MS, CHALLENGE);
    assert_eq!(
        tracker.receive_pong(LIVENESS_PING_AFTER_SILENCE_MS, UNMATCHED_CHALLENGE),
        PongDisposition::IgnoredUnmatched
    );
    let answered = SESSION_SILENCE_LIMIT_MS - 1;
    assert_eq!(
        tracker.receive_pong(answered, CHALLENGE),
        PongDisposition::Accepted
    );
    assert_eq!(
        tracker.poll(SESSION_SILENCE_LIMIT_MS, CHALLENGE),
        LivenessDecision::NoAction
    );
}
