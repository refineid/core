// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The stateful SCS transaction flow (DVV SCS specification v1.3
//! sec.2.7): a signed `begin` establishes an encrypted channel, one
//! `execute` inside it produces the signature.
//!
//! `begin` arrives as a compact JWS signed by the relying service's
//! certificate; its payload carries the service's P-256 agreement key.
//! This service answers with an ephemeral public key, signed by the
//! card, and both sides derive the shared transaction key. `execute`
//! then rides as a direct-encryption A256GCM JWE under that key, and
//! so does its response.
//!
//! The specification allows only one active signature creation
//! request at a time (v1.3 sec.2.1), across the JSON and transaction
//! paths alike: one flight slot, reserved before any card I/O and
//! released after. A reservation held across a PIN prompt blocks the
//! next request with the specified "already active" reason instead of
//! queueing a second ceremony. An agreed transaction the caller never
//! executes expires after [`values::TRANSACTION_TIME_TO_LIVE`], so a
//! closed tab cannot wedge the service.
//!
//! The step logic lives in the `begin` and `execution` modules; this
//! module owns only the flight slot. No mutex is ever held across
//! card I/O: reservation, promotion, and release are each a single
//! locked transition.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use refineid_digest::SHA256_LEN;
use zeroize::Zeroizing;

use crate::backend::SigningBackend;
use crate::codec;
use crate::document::ExecuteDocument;
use crate::error::TransactionError;
use crate::jwe;
use crate::purpose::SignPurpose;
use crate::values;

/// One agreed SCS transaction awaiting its `execute` (v1.3 sec.2.7).
pub(crate) struct AgreedTransaction {
    /// The agreed A256GCM transaction key, scrubbed on drop.
    key: Zeroizing<[u8; values::TRANSACTION_KEY_LENGTH]>,
    /// The Origin that began the transaction; `execute` must match.
    pub(crate) origin: String,
    /// The card key the selector chose at `begin`.
    pub(crate) purpose: SignPurpose,
    /// The service's base64 agreement key, which the authentication
    /// challenge is bound to.
    pub(crate) server_key: String,
    /// SHA-256 fingerprint of the leaf certificate returned at `begin`,
    /// verified against the backend chain at `execute`.
    pub(crate) leaf_cert_sha256: [u8; SHA256_LEN],
}

impl AgreedTransaction {
    pub(crate) const fn new(
        key: Zeroizing<[u8; values::TRANSACTION_KEY_LENGTH]>,
        origin: String,
        purpose: SignPurpose,
        server_key: String,
        leaf_cert_sha256: [u8; SHA256_LEN],
    ) -> Self {
        Self {
            key,
            origin,
            purpose,
            server_key,
            leaf_cert_sha256,
        }
    }

    pub(crate) fn decrypt_execute(&self, compact_jwe: &[u8]) -> Result<Vec<u8>, TransactionError> {
        jwe::decrypt(compact_jwe, &self.key)
    }

    pub(crate) fn encrypt_response(self, plaintext: &[u8]) -> Result<String, TransactionError> {
        jwe::encrypt(plaintext, &self.key)
    }
}

/// The single signature flight: idle, reserved across card I/O, or
/// an agreed transaction awaiting its `execute`.
enum Slot {
    /// No ceremony in flight.
    Idle,
    /// A ceremony reserved the flight and has not finished.
    Busy,
    /// An agreed transaction awaiting its `execute`, with the moment
    /// it was agreed.
    Active(AgreedTransaction, SystemTime),
}

/// A held reservation of the single flight, releasing it on drop.
pub(crate) struct FlightReservation<'a> {
    slot: &'a Mutex<Slot>,
    keep: bool,
}

impl FlightReservation<'_> {
    /// Promote the reservation to an agreed transaction awaiting its
    /// `execute`.
    fn promote(mut self, state: AgreedTransaction, now: SystemTime) {
        if let Ok(mut slot) = self.slot.lock() {
            *slot = Slot::Active(state, now);
        }
        self.keep = true;
    }
}

impl Drop for FlightReservation<'_> {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        if let Ok(mut slot) = self.slot.lock()
            && matches!(*slot, Slot::Busy)
        {
            *slot = Slot::Idle;
        }
    }
}

/// Sliding window for per-origin `begin` prompt-fatigue rate limiting.
const BEGIN_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Maximum `begin` ceremonies an origin may initiate within
/// [`BEGIN_RATE_WINDOW`] before core refuses further prompts.
const BEGIN_MAX_PER_WINDOW: usize = 5;
/// Hard bound on tracked distinct origins so rate-limit state cannot grow
/// without bound from synthetic origins.
const MAX_TRACKED_ORIGINS: usize = 64;

/// Per-origin prompt-fatigue rate limiter enforced directly in core so no
/// platform backend can bypass it.
#[derive(Default)]
struct OriginRateLimiter {
    history: BTreeMap<String, VecDeque<SystemTime>>,
}

impl OriginRateLimiter {
    fn admit(&mut self, origin: &str, now: SystemTime) -> bool {
        let cutoff = now.checked_sub(BEGIN_RATE_WINDOW);
        self.history.retain(|_, timestamps| {
            if let Some(floor) = cutoff {
                while timestamps.front().is_some_and(|&ts| ts <= floor) {
                    timestamps.pop_front();
                }
            }
            !timestamps.is_empty()
        });
        if !self.history.contains_key(origin)
            && self.history.len() >= MAX_TRACKED_ORIGINS
            && let Some(oldest_origin) = self
                .history
                .iter()
                .min_by_key(|(_, timestamps)| timestamps.back().copied())
                .map(|(key, _)| key.clone())
        {
            self.history.remove(&oldest_origin);
        }
        let timestamps = self.history.entry(origin.to_owned()).or_default();
        if timestamps.len() >= BEGIN_MAX_PER_WINDOW {
            return false;
        }
        timestamps.push_back(now);
        true
    }
}

/// Maximum unauthenticated JWS verifications admitted globally across
/// [`BEGIN_RATE_WINDOW`] before core sheds verification load (local DoS
/// bound, independent from the per-origin consent-prompt quota).
const VERIFY_MAX_PER_WINDOW: usize = 120;

/// Global pre-verification admission window backed by a monotonic clock
/// (`Instant`) so system-clock adjustments cannot stall admission, and kept
/// independent from per-origin consent-prompt quotas.
#[derive(Default)]
struct GlobalVerifyLimiter {
    timestamps: VecDeque<Instant>,
}

impl GlobalVerifyLimiter {
    fn admit(&mut self, now: Instant) -> bool {
        while self
            .timestamps
            .front()
            .is_some_and(|&ts| now.saturating_duration_since(ts) >= BEGIN_RATE_WINDOW)
        {
            self.timestamps.pop_front();
        }
        if self.timestamps.len() >= VERIFY_MAX_PER_WINDOW {
            return false;
        }
        self.timestamps.push_back(now);
        true
    }
}

/// The single-flight slot, global pre-verification limiter, and per-origin
/// prompt-fatigue rate limiter.
pub struct TransactionManager {
    slot: Mutex<Slot>,
    verify_limiter: Mutex<GlobalVerifyLimiter>,
    rate_limiter: Mutex<OriginRateLimiter>,
}

impl core::fmt::Debug for TransactionManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let occupied = self
            .slot
            .lock()
            .map(|slot| !matches!(*slot, Slot::Idle))
            .unwrap_or(true);
        f.debug_struct("TransactionManager")
            .field("pending", &occupied)
            .finish()
    }
}

impl Default for TransactionManager {
    fn default() -> Self {
        Self {
            slot: Mutex::new(Slot::Idle),
            verify_limiter: Mutex::new(GlobalVerifyLimiter::default()),
            rate_limiter: Mutex::new(OriginRateLimiter::default()),
        }
    }
}

impl TransactionManager {
    /// A manager with no ceremony in flight.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve the flight for one JSON sign, releasing it when the
    /// reservation drops.
    pub(crate) fn reserve_sign(
        &self,
        now: SystemTime,
    ) -> Result<FlightReservation<'_>, TransactionError> {
        let mut slot = self.slot.lock().map_err(|_| busy())?;
        evict_expired(&mut slot, now);
        if !matches!(*slot, Slot::Idle) {
            return Err(busy());
        }
        *slot = Slot::Busy;
        Ok(FlightReservation {
            slot: &self.slot,
            keep: false,
        })
    }

    /// Handle the `begin` JWS: verify it, agree the transaction key,
    /// and answer the card-signed response JWT.
    pub fn begin(
        &self,
        compact_jws: &[u8],
        origin: Option<&str>,
        now: SystemTime,
        backend: &dyn SigningBackend,
    ) -> Result<String, TransactionError> {
        let request_origin = codec::validated_origin(origin)?;
        let compact = core::str::from_utf8(compact_jws)
            .map_err(|_| TransactionError::bad_request("JWT body is not UTF-8"))?;
        let segments: Vec<&str> = compact.split('.').collect();
        if segments.len() != values::JWS_SEGMENT_COUNT
            || segments.iter().any(|segment| segment.is_empty())
        {
            return Err(TransactionError::bad_request(
                "begin transaction must be a compact JWS",
            ));
        }
        // Bound pre-verification admission frequency globally on a monotonic
        // clock without consuming any origin's consent-prompt quota.
        let verify_allowed = self
            .verify_limiter
            .lock()
            .map_err(|_| busy())?
            .admit(Instant::now());
        if !verify_allowed {
            return Err(TransactionError::forbidden(
                "too many signature verification requests",
            ));
        }
        // Verify the JWS before reserving the flight slot or consuming
        // per-origin rate-limit quota so unauthenticated traffic cannot
        // exhaust a victim origin's window.
        let verified = crate::begin::verify_and_decode(&segments, now)?;
        let reservation = self.reserve_sign(now)?;
        let allowed = self
            .rate_limiter
            .lock()
            .map_err(|_| busy())?
            .admit(&request_origin, now);
        if !allowed {
            return Err(TransactionError::forbidden(
                "too many signature requests from this origin",
            ));
        }
        match crate::begin::agreed(&verified, &request_origin, backend) {
            Ok(outcome) => {
                reservation.promote(outcome.state, now);
                Ok(outcome.response)
            }
            Err(error) => Err(error),
        }
    }

    /// Handle the `execute` JWE.
    ///
    /// Decrypts it under the pending key, signs, and answers the
    /// encrypted response; the pending transaction is consumed either
    /// way, and the flight stays reserved across the ceremony.
    pub fn execute(
        &self,
        compact_jwe: &[u8],
        origin: Option<&str>,
        now: SystemTime,
        backend: &dyn SigningBackend,
    ) -> Result<String, TransactionError> {
        let request_origin = codec::validated_origin(origin)?;
        let state = {
            let mut slot = self.slot.lock().map_err(|_| busy())?;
            let expired = is_expired(&slot, now);
            if expired {
                *slot = Slot::Idle;
            }
            if matches!(*slot, Slot::Busy) {
                return Err(busy());
            }
            if let Slot::Active(ref state, _) = *slot
                && state.origin != request_origin
            {
                return Err(TransactionError::forbidden(
                    "execute Origin does not match begin Origin",
                ));
            }
            let Slot::Active(state, _) = core::mem::replace(&mut *slot, Slot::Busy) else {
                *slot = Slot::Idle;
                if expired {
                    return Err(TransactionError::bad_request("transaction expired"));
                }
                return Err(TransactionError::bad_request("no active transaction"));
            };
            state
        };
        let _reservation = FlightReservation {
            slot: &self.slot,
            keep: false,
        };
        let payload_bytes = state.decrypt_execute(compact_jwe)?;
        let value = codec::parse_json_strict(&payload_bytes)
            .map_err(|()| TransactionError::bad_request("execute payload is not valid JSON"))?;
        let payload = ExecuteDocument::decode(&value)
            .map_err(|()| TransactionError::bad_request("execute payload is not valid JSON"))?;
        crate::execution::respond(&payload, state, backend, now)
    }
}

/// The specified "already active" refusal.
fn busy() -> TransactionError {
    TransactionError::forbidden("another signature request is already active")
}

/// Whether the slot holds an agreed transaction older than its
/// time to live.
fn is_expired(slot: &Slot, now: SystemTime) -> bool {
    matches!(slot, Slot::Active(_, agreed) if now
        .duration_since(*agreed)
        .is_ok_and(|age| age > values::TRANSACTION_TIME_TO_LIVE))
}

/// Drop an agreed transaction older than its time to live, so an
/// abandoned `begin` cannot wedge the service.
fn evict_expired(slot: &mut Slot, now: SystemTime) {
    if is_expired(slot, now) {
        *slot = Slot::Idle;
    }
}

#[cfg(test)]
mod tests;
