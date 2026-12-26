// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The pairing ceremony's attempt admission, post-PAKE deadlines and
//! pre-authentication rate limit (RAPP v26.12.26 §3.3).

/// Non-extendable window from admission to a verified `T_A`.
pub const CPACE_ATTEMPT_WINDOW_MS: u64 = 5_000;

/// From local CPace handoff to a completed `Noise_XXpsk3` handshake
/// (§3.3 item 7).
pub const POST_PAKE_HANDSHAKE_MS: u64 = 10_000;

/// From local Noise completion to an active pairing: hello, confirmation,
/// storage and the peer's storage confirmation (§3.3 item 7, §4.3 item 4).
pub const POST_PAKE_CONFIRMATION_MS: u64 = 10_000;

/// Minimum spacing of pre-authentication attempts at the custodian
/// (§3.3 item 6).
pub const PRE_AUTHENTICATION_SPACING_MS: u64 = 500;

/// The monotonic deadline `window` milliseconds after `start_ms`.
#[must_use]
pub const fn phase_deadline_ms(start_ms: u64, window_ms: u64) -> u64 {
    start_ms.saturating_add(window_ms)
}

/// The §3.3 item 6 limit of one pre-authentication attempt per 500 ms.
///
/// The custodian pairing bridge applies it to every CPace start, which
/// covers repeated invalid `Y_A` submissions; the platform applies its own
/// instance to accepted pre-authentication connections before reading the
/// routing preamble. Times are the platform's monotonic milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreAuthenticationRateLimit {
    last_admitted_ms: Option<u64>,
}

impl PreAuthenticationRateLimit {
    /// Admit one attempt at `now_ms`, or refuse it when the previous
    /// admitted attempt is less than 500 ms old. A refused attempt does not
    /// move the window.
    pub fn admit(&mut self, now_ms: u64) -> bool {
        if self
            .last_admitted_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < PRE_AUTHENTICATION_SPACING_MS)
        {
            return false;
        }
        self.last_admitted_ms = Some(now_ms);
        true
    }

    /// Milliseconds from `now_ms` until [`Self::admit`] admits an attempt,
    /// zero when it would admit one now. Asking moves nothing.
    #[must_use]
    pub fn wait_ms(&self, now_ms: u64) -> u64 {
        self.last_admitted_ms.map_or(0, |last| {
            PRE_AUTHENTICATION_SPACING_MS.saturating_sub(now_ms.saturating_sub(last))
        })
    }
}

/// The custodian's one attempt slot for an offer (§3.3 items 1 to 5).
///
/// An attempt is admitted before `Y_B` and `T_B` leave the custodian, so a
/// peer that tests `T_B` and disconnects holds the slot no longer than a
/// completed wrong guess does. A failed attempt frees the slot and changes
/// nothing else; a verified `T_A` consumes the offer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpaceAttemptSlot {
    consumed: bool,
    active_deadline_ms: Option<u64>,
}

impl CpaceAttemptSlot {
    /// Whether a verified `T_A` consumed the offer.
    #[must_use]
    pub const fn is_consumed(&self) -> bool {
        self.consumed
    }

    /// Whether an attempt is running under its timer.
    #[must_use]
    pub const fn has_active_attempt(&self) -> bool {
        self.active_deadline_ms.is_some()
    }

    /// Whether another attempt may be admitted under this offer now.
    #[must_use]
    pub const fn accepts_another_attempt(&self) -> bool {
        !self.consumed && self.active_deadline_ms.is_none()
    }

    /// Admit one attempt whose deadline is clamped to the offer deadline.
    /// Returns whether the attempt was admitted.
    pub fn admit(&mut self, now_ms: u64, offer_expires_at_ms: u64) -> bool {
        if !self.accepts_another_attempt() || now_ms >= offer_expires_at_ms {
            return false;
        }
        self.active_deadline_ms = Some(
            now_ms
                .saturating_add(CPACE_ATTEMPT_WINDOW_MS)
                .min(offer_expires_at_ms),
        );
        true
    }

    /// Milliseconds from `now_ms` until the active attempt's deadline, zero
    /// when no attempt is active or its deadline has passed.
    #[must_use]
    pub fn active_attempt_wait_ms(&self, now_ms: u64) -> u64 {
        self.active_deadline_ms
            .map_or(0, |deadline| deadline.saturating_sub(now_ms))
    }

    /// Whether the active attempt may still complete.
    #[must_use]
    pub fn attempt_is_live(&self, now_ms: u64) -> bool {
        self.active_deadline_ms
            .is_some_and(|deadline| now_ms < deadline)
    }

    /// End the active attempt as failed: a disconnect, a timeout or a wrong
    /// `T_A` frees the slot and leaves the offer as it was.
    pub const fn end_active_attempt(&mut self) {
        self.active_deadline_ms = None;
    }

    /// End the active attempt as the one that consumed the offer.
    pub const fn consume(&mut self) {
        self.active_deadline_ms = None;
        self.consumed = true;
    }
}

#[cfg(test)]
mod tests;
