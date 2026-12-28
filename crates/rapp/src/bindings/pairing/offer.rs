// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Offer creation, bootstrap encoding/decoding, busy answers, candidate
//! queries, and pairing cancellation on [`RappPairingBridge`].

use std::sync::Arc;

use super::{CpaceBridgeState, PairingBridgeState, RappPairingBridge};
use crate::bindings::{
    BootstrapAnswer, EndpointRole, OfferId, PairingOffer, ProfileName, RappBindingError,
    RappOfferCandidate, TransportProfile,
};

#[uniffi::export]
impl RappPairingBridge {
    /// Create the custodian's offer (RAPP v26.12.28 §4.2) from a fresh
    /// platform-CSPRNG `offer_id`, the offered credential profiles, and the
    /// transport profiles the offer is served on.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on a wrong-size identifier, an
    /// unregistered profile, or an offer that fails validation.
    #[uniffi::constructor]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn create_custodian_offer(
        offer_id: Vec<u8>,
        profiles: Vec<String>,
        transport_profiles: Vec<String>,
        started_at_monotonic_ms: u64,
    ) -> Result<Arc<Self>, RappBindingError> {
        let offer_id =
            OfferId::reconstruct(&offer_id).map_err(|_| RappBindingError::InvalidInput)?;
        let profiles = profiles
            .iter()
            .map(|name| ProfileName::parse(name).ok_or(RappBindingError::InvalidInput))
            .collect::<Result<Vec<_>, _>>()?;
        let transports = transport_profiles
            .iter()
            .map(|name| TransportProfile::parse(name).ok_or(RappBindingError::InvalidInput))
            .collect::<Result<Vec<_>, _>>()?;
        let offer = PairingOffer::create(offer_id, profiles, &transports)
            .map_err(|_| RappBindingError::InvalidInput)?;
        Self::with_offer(EndpointRole::Proxy, offer, started_at_monotonic_ms)
    }

    /// Accept the offer bootstrap the requester received over the
    /// transport `transport_profile` (RAPP v26.12.28 §4.2): the Bootstrap
    /// Characteristic value on BLE, or the custodian's first frame after the
    /// pairing preamble on the stream transport.
    ///
    /// # Errors
    /// [`RappBindingError::CustodianBusy`] when the bootstrap is a
    /// `pairing-busy`, [`RappBindingError::VersionMismatch`] when another
    /// version answered, and [`RappBindingError::InvalidInput`] on an
    /// unregistered transport profile, or an answer that decodes as neither
    /// a busy answer nor an offer listing the transport it arrived over.
    #[uniffi::constructor]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn from_bootstrap(
        offer_bytes: Vec<u8>,
        transport_profile: String,
        started_at_monotonic_ms: u64,
    ) -> Result<Arc<Self>, RappBindingError> {
        let profile =
            TransportProfile::parse(&transport_profile).ok_or(RappBindingError::InvalidInput)?;
        match BootstrapAnswer::from_bootstrap(&offer_bytes, profile).map_err(
            |error| match error {
                crate::PairingOfferError::UnsupportedVersion => RappBindingError::VersionMismatch,
                _ => RappBindingError::InvalidInput,
            },
        )? {
            BootstrapAnswer::Offer(offer) => {
                Self::with_offer(EndpointRole::Requester, offer, started_at_monotonic_ms)
            }
            BootstrapAnswer::Busy(_) => Err(RappBindingError::CustodianBusy),
        }
    }

    /// The custodian's bootstrap answer while its offer is live (RAPP
    /// v26.12.28 §4.2, Bootstrap Read Flow): the offer,
    /// `encode_deterministic_cbor(pairing-offer)`, while it can admit an
    /// attempt, and `encode_deterministic_cbor(pairing-busy)` while it
    /// cannot, because an attempt holds the offer or the 500 ms spacing has
    /// not passed. After a busy answer the platform closes the connection.
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer, the requester role, or a
    /// phase with no live offer.
    pub fn bootstrap_bytes(&self, now_monotonic_ms: u64) -> Result<Vec<u8>, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let offer = match &*state {
            PairingBridgeState::Offer {
                role: EndpointRole::Proxy,
                offer,
                ..
            } => offer,
            PairingBridgeState::Cpace(cpace) if cpace.role() == EndpointRole::Proxy => {
                drop(state);
                return self.busy_answer(now_monotonic_ms, 0);
            }
            _ => return Err(RappBindingError::WrongPhase),
        };
        if self.admission_wait_ms(now_monotonic_ms)? > 0 {
            drop(state);
            return self.busy_answer(now_monotonic_ms, 0);
        }
        let bytes = offer
            .to_cbor()
            .map_err(|_| RappBindingError::ProtocolFailure);
        drop(state);
        bytes
    }

    /// The `pairing-busy` the custodian sends on a pairing connection it
    /// refused while its offer is live, before closing the connection
    /// (RAPP v26.12.28 §4.2, "Busy Refusal"). It carries the time until the
    /// custodian can admit an attempt: the larger of the time left on the
    /// active attempt, the time left of this bridge's spacing, and
    /// `spacing_wait_ms`, held between 1 and 5000 ms. The platform calls it
    ///
    /// - with `spacing_wait_ms` from
    ///   [`RappPreAuthenticationLimiter::wait_ms`](crate::bindings::RappPreAuthenticationLimiter::wait_ms)
    ///   in place of [`Self::bootstrap_bytes`], when that limiter refused a
    ///   connection whose routing preamble named `"pairing"`;
    /// - with `spacing_wait_ms` of zero in place of CPace step 2, when
    ///   [`Self::begin_cpace`] refused the connection's step 1 with
    ///   [`RappBindingError::RateLimited`] or [`RappBindingError::WrongPhase`].
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer, the requester role, or a
    /// phase with no live offer.
    pub fn busy_bytes(
        &self,
        now_monotonic_ms: u64,
        spacing_wait_ms: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let (live_offer, step1_wait_ms) = match &*state {
            PairingBridgeState::Offer { role, .. } => (*role == EndpointRole::Proxy, 0),
            PairingBridgeState::Cpace(cpace) => {
                let wait = match &**cpace {
                    CpaceBridgeState::CustodianWaitingStep1 {
                        step1_deadline_ms, ..
                    } => step1_deadline_ms.saturating_sub(now_monotonic_ms),
                    _ => 0,
                };
                (cpace.role() == EndpointRole::Proxy, wait)
            }
            _ => (false, 0),
        };
        drop(state);
        if !live_offer {
            return Err(RappBindingError::WrongPhase);
        }
        self.busy_answer(now_monotonic_ms, spacing_wait_ms.max(step1_wait_ms))
    }

    /// Advertised lifetime used by the platform to schedule visible expiry.
    ///
    /// # Errors
    /// [`RappBindingError::WrongPhase`] outside the offer phase.
    pub fn offer_ttl_ms(&self) -> Result<u64, RappBindingError> {
        let state = self.lock()?;
        match &*state {
            PairingBridgeState::Offer { offer, .. } => Ok(offer.offer_ttl_ms),
            _ => Err(RappBindingError::WrongPhase),
        }
    }

    /// Transport entries of the live offer.
    ///
    /// # Errors
    /// [`RappBindingError::WrongPhase`] outside the offer phase.
    pub fn offer_candidates(&self) -> Result<Vec<RappOfferCandidate>, RappBindingError> {
        let state = self.lock()?;
        let PairingBridgeState::Offer { offer, .. } = &*state else {
            return Err(RappBindingError::WrongPhase);
        };
        let candidates = offer
            .transports
            .iter()
            .map(|candidate| RappOfferCandidate {
                profile: candidate.profile.clone(),
                candidate_id: candidate.candidate_id.clone(),
            })
            .collect();
        drop(state);
        Ok(candidates)
    }

    /// Discard one unauthenticated transport candidate. A requester retains
    /// the same still-live offer and absolute deadline; a proxy discards its
    /// scanned copy. Returns whether the requester offer remains reusable.
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer or the wrong phase.
    pub fn candidate_failed(&self, now_monotonic_ms: u64) -> Result<bool, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let (role, offer, deadline) = match previous {
            PairingBridgeState::Handshake { .. } => {
                // CPace consumed the offer; a lost candidate after handoff
                // destroys candidate trust (§3.3 items 5 and 7).
                drop(state);
                return Ok(false);
            }
            PairingBridgeState::Cpace(cpace) if cpace.role() == EndpointRole::Proxy => {
                let deadline = cpace.deadline();
                let (next, _) =
                    self.custodian_attempt_failed(cpace.into_offer(), deadline, now_monotonic_ms)?;
                let retained = matches!(next, PairingBridgeState::Offer { .. });
                *state = next;
                drop(state);
                return Ok(retained);
            }
            PairingBridgeState::Cpace(cpace) => {
                let role = cpace.role();
                let deadline = cpace.deadline();
                (role, cpace.into_offer(), deadline)
            }
            _ => {
                *state = previous;
                return Err(RappBindingError::WrongPhase);
            }
        };
        let retained = role == EndpointRole::Requester;
        *state = if role == EndpointRole::Requester {
            PairingBridgeState::Offer {
                role,
                offer,
                deadline,
            }
        } else {
            PairingBridgeState::Failed
        };
        drop(state);
        Ok(retained)
    }

    /// Cancel pairing and destroy every in-progress offer or handshake secret.
    /// Cancelled in the storage phase, the record the caller stored is not
    /// active; the caller revokes it.
    ///
    /// # Errors
    /// [`RappBindingError::WrongPhase`] after the pairing completed.
    #[allow(
        clippy::match_same_arms,
        reason = "phases whose secrets are destroyed and already-inert phases are distinct classifications that both cancel cleanly"
    )]
    pub fn cancel_pairing(&self) -> Result<(), RappBindingError> {
        let mut state = self.lock()?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        match previous {
            PairingBridgeState::Offer { .. }
            | PairingBridgeState::Cpace(_)
            | PairingBridgeState::Handshake { .. }
            | PairingBridgeState::Confirmation { .. }
            | PairingBridgeState::Storage { .. } => Ok(()),
            PairingBridgeState::Expired | PairingBridgeState::Failed => Ok(()),
            PairingBridgeState::Completed => {
                *state = PairingBridgeState::Completed;
                drop(state);
                Err(RappBindingError::WrongPhase)
            }
        }
    }
}
