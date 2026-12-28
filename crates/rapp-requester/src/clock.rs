// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Monotonic and wall clocks for workstation RAPP requesters.
//!
//! Protocol deadlines run on a monotonic clock whose readings never move
//! backwards. Platform repositories whose system monotonic clock requires an
//! OS API to advance across sleep/hibernation (for example `GetTickCount64`
//! on Windows) can implement [`MonotonicClock`] without adding `unsafe` code
//! here. Record timestamps and discovery/withdrawal epochs use the wall
//! clock, which both endpoints can relate to.

use std::sync::LazyLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Milliseconds in one second.
const MILLISECONDS_PER_SECOND: u64 = 1_000;

/// Process-local monotonic origin for [`InstantClock`].
static PROCESS_START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Monotonic millisecond clock used for protocol deadlines and appearance
/// holds.
pub trait MonotonicClock: Send + Sync {
    /// Returns monotonic milliseconds since an arbitrary origin.
    fn now_ms(&self) -> u64;
}

/// Default safe [`MonotonicClock`] backed by [`std::time::Instant`].
#[derive(Clone, Copy, Debug, Default)]
pub struct InstantClock;

impl MonotonicClock for InstantClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(PROCESS_START.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Milliseconds elapsed since process start on [`InstantClock`].
#[must_use]
pub fn monotonic_ms() -> u64 {
    InstantClock.now_ms()
}

/// Session deadlines (§8.1) must advance through system suspend. Linux,
/// Android and OpenBSD need the boot clock, since their monotonic clock
/// excludes sleep. Darwin's monotonic clock and Windows QPC include it.
#[cfg(unix)]
pub(crate) fn session_time() -> std::time::Duration {
    use rustix::time::{ClockId, clock_gettime};

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "openbsd"))]
    let clock = ClockId::Boottime;
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "openbsd")))]
    let clock = ClockId::Monotonic;

    clock_gettime(clock)
        .try_into()
        .unwrap_or(std::time::Duration::MAX)
}

#[cfg(not(unix))]
pub(crate) fn session_time() -> std::time::Duration {
    PROCESS_START.elapsed()
}

/// Milliseconds since the Unix epoch on the wall clock, for record
/// timestamps such as pairing creation, last session, or revocation.
#[must_use]
pub fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

/// Seconds since the Unix epoch on the wall clock, for discovery hint
/// epochs and withdrawal hint counters.
#[must_use]
pub fn unix_time_seconds() -> u64 {
    unix_time_ms() / MILLISECONDS_PER_SECOND
}

#[cfg(test)]
mod tests;
