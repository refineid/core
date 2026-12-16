// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    InstantClock, MILLISECONDS_PER_SECOND, MonotonicClock, monotonic_ms, unix_time_ms,
    unix_time_seconds,
};

#[test]
fn monotonic_clock_never_runs_backwards() {
    let first = monotonic_ms();
    let second = InstantClock.now_ms();
    assert!(second >= first);
}

#[test]
fn wall_clock_is_consistent() {
    let seconds = unix_time_seconds();
    let millis = unix_time_ms();
    assert!(seconds > 0);
    assert!(millis >= seconds * MILLISECONDS_PER_SECOND);
}
