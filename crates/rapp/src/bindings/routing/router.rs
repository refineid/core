// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex};

use crate::RoutingPreamble;
use crate::bindings::{RappBindingError, RappPairRecord, transport_profile};

/// Where a custodian sends one received routing preamble.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappRoute {
    /// Serve the active pairing offer.
    Pairing,
    /// Open a session for the stored pairing at `index` in the list given.
    Session {
        /// Position of the matching pair record.
        index: u32,
    },
    /// Close the connection without answering and change no stored state.
    Refuse,
}

/// Maximum burst of unauthenticated preambles accepted before silent
/// rate-limit refusal.
pub(in crate::bindings) const ROUTER_PREAUTH_BURST: u64 = 32;
/// Refill interval per pre-authentication token (milliseconds): allows 16
/// preambles per second sustained with O(1) memory and no per-attacker state.
const ROUTER_PREAUTH_REFILL_MS: u64 = 62;

/// Constant-memory token bucket gating unauthenticated routing preambles.
#[derive(Debug)]
struct PreAuthTokenBucket {
    tokens: u64,
    last_refill: std::time::Instant,
}

impl Default for PreAuthTokenBucket {
    fn default() -> Self {
        Self {
            tokens: ROUTER_PREAUTH_BURST,
            last_refill: std::time::Instant::now(),
        }
    }
}

impl PreAuthTokenBucket {
    fn try_take(&mut self, now: std::time::Instant) -> bool {
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.last_refill).as_millis())
            .unwrap_or(u64::MAX);
        let refilled = elapsed_ms / ROUTER_PREAUTH_REFILL_MS;
        if refilled > 0 {
            self.tokens = self
                .tokens
                .saturating_add(refilled)
                .min(ROUTER_PREAUTH_BURST);
            let consumed_ms = refilled.saturating_mul(ROUTER_PREAUTH_REFILL_MS);
            self.last_refill = self
                .last_refill
                .checked_add(std::time::Duration::from_millis(consumed_ms))
                .unwrap_or(now);
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

#[derive(Debug, Default)]
struct RouterState {
    replay: crate::RoutingReplayCache,
    rate_limit: PreAuthTokenBucket,
}

/// A custodian's router for received routing preambles (RAPP section
/// 2.2.1). It remembers the nonces of recently routed sessions and rate-limits
/// unauthenticated preambles, so one router serves every connection the
/// custodian accepts.
#[derive(Debug, Default, uniffi::Object)]
pub struct RappSessionRouter {
    state: Mutex<RouterState>,
}

#[uniffi::export]
impl RappSessionRouter {
    /// A router that has routed nothing yet.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Routes the preamble `preamble` received on the transport profile
    /// `profile_name` against the custodian's non-revoked pair records.
    ///
    /// A malformed preamble, a routing value no record keyed, a replayed
    /// nonce, a rate-limited burst, and an unregistered profile name are all
    /// [`RappRoute::Refuse`].
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] when the replay memory is
    /// unavailable.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn route(
        &self,
        profile_name: String,
        preamble: Vec<u8>,
        records: Vec<Arc<RappPairRecord>>,
    ) -> Result<RappRoute, RappBindingError> {
        let admitted = self
            .state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .rate_limit
            .try_take(std::time::Instant::now());
        if !admitted {
            return Ok(RappRoute::Refuse);
        }
        let Ok(profile) = transport_profile(&profile_name) else {
            return Ok(RappRoute::Refuse);
        };
        let routing = match RoutingPreamble::decode(profile, &preamble) {
            Ok(RoutingPreamble::Pairing) => return Ok(RappRoute::Pairing),
            Ok(RoutingPreamble::Session(routing)) => routing,
            Err(_) => return Ok(RappRoute::Refuse),
        };
        // A record the peer never confirmed routes nothing (§4.3 item 4);
        // it is left out, and the answer indexes the caller's list.
        // Every confirmed record caches its static-agreement RoutingKey on
        // first use so unauthenticated preambles perform only symmetric HMAC
        // checks rather than X25519 + HKDF per attempt, and every confirmed
        // record is checked without short-circuiting.
        use subtle::{Choice, ConditionallySelectable as _};
        let mut found = Choice::from(0_u8);
        let mut matched_index: u64 = 0;
        for (index, record) in records.iter().enumerate() {
            let candidate_index =
                u64::try_from(index).map_err(|_| RappBindingError::InvalidInput)?;
            match record.matches_routing(profile, &routing) {
                Ok(is_match) => {
                    let take = Choice::from(u8::from(is_match)) & !found;
                    matched_index = u64::conditional_select(&matched_index, &candidate_index, take);
                    found |= take;
                }
                Err(RappBindingError::StorageUnconfirmed) => {}
                Err(error) => return Err(error),
            }
        }
        if !bool::from(found) {
            return Ok(RappRoute::Refuse);
        }
        let index = u32::try_from(matched_index).map_err(|_| RappBindingError::InvalidInput)?;
        let fresh = self
            .state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .replay
            .admit(routing.nonce());
        if !fresh {
            return Ok(RappRoute::Refuse);
        }
        Ok(RappRoute::Session { index })
    }
}
