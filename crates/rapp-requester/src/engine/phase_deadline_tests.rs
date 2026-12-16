// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use super::{PairingError, PhaseDeadline, Withdrawal};

/// Long wait duration that must wake well before expiry once raised.
const LONG_WAIT: Duration = Duration::from_secs(5);
/// Delay before raising the withdrawal from another thread.
const RAISE_DELAY: Duration = Duration::from_millis(20);
/// Upper bound on wakeup latency after raise.
const WAKE_BOUND: Duration = Duration::from_secs(1);

#[test]
fn a_phase_past_its_window_fails_closed() {
    let open = PhaseDeadline::after(refineid_rapp::POST_PAKE_HANDSHAKE_MS);
    assert_eq!(open.check(), Ok(()));
    let elapsed = PhaseDeadline(Instant::now() - Duration::from_millis(1));
    assert_eq!(elapsed.check(), Err(PairingError::DeadlineExpired));
}

#[test]
fn withdrawal_wait_timeout_wakes_immediately_when_raised() {
    let withdrawal = Withdrawal::new();
    let trigger = withdrawal.clone();
    let started = Instant::now();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(RAISE_DELAY);
        trigger.raise();
    });
    assert!(withdrawal.wait_timeout(LONG_WAIT));
    assert!(started.elapsed() < WAKE_BOUND);
    handle.join().expect("trigger thread");
}
