// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Internal state machine and synchronization helpers for [`RappPairingBridge`].

use std::sync::{Arc, Mutex, MutexGuard};

use crate::bindings::{
    BinaryFrame, CPACE_RANDOM_SIZE, CpaceAttemptSlot, CpaceKc2Initiator, CpaceKc2ResponderWaiting,
    EndpointRole, PairKeyMaterial, PairingBusy, PairingCode, PairingConfirmation, PairingError,
    PairingHandshake, PairingOffer, PairingOfferDeadline, PairingSecret, PairingStorage,
    PreAuthenticationRateLimit, RappBindingError, RappPairRecord, Zeroizing,
    standard_pairing_context_v2,
};

pub(in crate::bindings) enum CpaceBridgeState {
    RequesterStep1 {
        initiator: Box<CpaceKc2Initiator>,
        step1_frame: BinaryFrame,
        offer: PairingOffer,
        candidate_id: String,
        local_keys: PairKeyMaterial,
        deadline: PairingOfferDeadline,
    },
    RequesterStep3 {
        step3_frame: BinaryFrame,
        pairing_secret: PairingSecret,
        offer: PairingOffer,
        candidate_id: String,
        local_keys: PairKeyMaterial,
        deadline: PairingOfferDeadline,
    },
    CustodianWaitingStep1 {
        pairing_code: PairingCode,
        random_bytes_64: Zeroizing<[u8; CPACE_RANDOM_SIZE]>,
        offer: PairingOffer,
        candidate_id: String,
        local_keys: PairKeyMaterial,
        deadline: PairingOfferDeadline,
        /// Bounded deadline before step 1 arrives so an idle connection
        /// cannot park the custodian in `pairing-busy` for the full
        /// offer lifetime.
        step1_deadline_ms: u64,
    },
    CustodianWaitingStep3 {
        waiting: Box<CpaceKc2ResponderWaiting>,
        step2_frame: BinaryFrame,
        offer: PairingOffer,
        candidate_id: String,
        local_keys: PairKeyMaterial,
        deadline: PairingOfferDeadline,
    },
}

impl CpaceBridgeState {
    pub(super) fn deadline(&self) -> PairingOfferDeadline {
        match self {
            Self::RequesterStep1 { deadline, .. }
            | Self::RequesterStep3 { deadline, .. }
            | Self::CustodianWaitingStep1 { deadline, .. }
            | Self::CustodianWaitingStep3 { deadline, .. } => *deadline,
        }
    }

    pub(super) fn role(&self) -> EndpointRole {
        match self {
            Self::RequesterStep1 { .. } | Self::RequesterStep3 { .. } => EndpointRole::Requester,
            Self::CustodianWaitingStep1 { .. } | Self::CustodianWaitingStep3 { .. } => {
                EndpointRole::Proxy
            }
        }
    }

    pub(super) fn into_offer(self) -> PairingOffer {
        match self {
            Self::RequesterStep1 { offer, .. }
            | Self::RequesterStep3 { offer, .. }
            | Self::CustodianWaitingStep1 { offer, .. }
            | Self::CustodianWaitingStep3 { offer, .. } => offer,
        }
    }
}

pub(in crate::bindings) enum PairingBridgeState {
    Offer {
        role: EndpointRole,
        offer: PairingOffer,
        deadline: PairingOfferDeadline,
    },
    Cpace(Box<CpaceBridgeState>),
    /// `Noise_XXpsk3` after CPace handoff, bounded by the post-PAKE
    /// handshake deadline instead of the offer lifetime (§3.3 item 7).
    Handshake {
        handshake: Box<PairingHandshake>,
        deadline_ms: u64,
    },
    /// Hello, grant confirmation and storage, bounded by the deadline that
    /// starts at local Noise completion (§3.3 item 7).
    Confirmation {
        confirmation: Box<PairingConfirmation>,
        deadline_ms: u64,
    },
    /// The stored record awaiting the peer's storage confirmation, under
    /// the confirmation deadline (§3.3 item 7, §4.3 item 4).
    Storage {
        storage: Box<PairingStorage>,
        record: Arc<RappPairRecord>,
        deadline_ms: u64,
    },
    Completed,
    Expired,
    Failed,
}

impl PairingBridgeState {
    /// Enforce the deadline of the current phase: the offer lifetime before
    /// CPace handoff, the post-PAKE deadlines after it. Any expiry destroys
    /// the candidate.
    pub(super) fn require_live_offer(
        &mut self,
        now_monotonic_ms: u64,
    ) -> Result<(), RappBindingError> {
        let step1_timed_out = matches!(
            self,
            Self::Cpace(cpace)
                if matches!(
                    &**cpace,
                    CpaceBridgeState::CustodianWaitingStep1 { step1_deadline_ms, .. }
                        if now_monotonic_ms >= *step1_deadline_ms
                )
        );
        if step1_timed_out {
            let prev = core::mem::replace(self, Self::Failed);
            if let Self::Cpace(timed_out) = prev {
                let deadline = timed_out.deadline();
                let offer = timed_out.into_offer();
                if deadline.is_live(now_monotonic_ms) {
                    *self = Self::Offer {
                        role: EndpointRole::Proxy,
                        offer,
                        deadline,
                    };
                    return Ok(());
                }
                *self = Self::Expired;
                return Err(RappBindingError::OfferExpired);
            }
        }
        let deadline = match self {
            Self::Offer { deadline, .. } => *deadline,
            Self::Handshake { deadline_ms, .. } | Self::Confirmation { deadline_ms, .. } => {
                if now_monotonic_ms < *deadline_ms {
                    return Ok(());
                }
                *self = Self::Expired;
                return Err(RappBindingError::OfferExpired);
            }
            Self::Storage { deadline_ms, .. } => {
                if now_monotonic_ms < *deadline_ms {
                    return Ok(());
                }
                *self = Self::Failed;
                return Err(RappBindingError::StorageUnconfirmed);
            }
            Self::Cpace(cpace) => cpace.deadline(),
            _ => return Ok(()),
        };
        if deadline.is_live(now_monotonic_ms) {
            return Ok(());
        }
        *self = Self::Expired;
        Err(RappBindingError::OfferExpired)
    }

    /// The state after a CPace failure that spent no admitted attempt: the
    /// offer stays for another connection on either role.
    pub(super) const fn after_cpace_failure(
        role: EndpointRole,
        offer: PairingOffer,
        deadline: PairingOfferDeadline,
    ) -> Self {
        Self::Offer {
            role,
            offer,
            deadline,
        }
    }
}

/// Opaque pairing lifecycle used by generated Swift and Kotlin bindings.
#[allow(
    missing_debug_implementations,
    reason = "state holds the bearer secret and candidate keys; no formatted view exists"
)]
#[derive(uniffi::Object)]
pub struct RappPairingBridge {
    pub(in crate::bindings) state: Mutex<PairingBridgeState>,
    attempt: Mutex<CpaceAttemptSlot>,
    pub(super) pre_authentication: Mutex<PreAuthenticationRateLimit>,
}

impl RappPairingBridge {
    pub(in crate::bindings) fn lock(
        &self,
    ) -> Result<MutexGuard<'_, PairingBridgeState>, RappBindingError> {
        self.state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)
    }

    /// Run one confirmation step before the post-PAKE deadline; a failed
    /// step destroys candidate trust (§3.3 item 7).
    pub(super) fn with_confirmation<T>(
        &self,
        now_monotonic_ms: u64,
        step: impl FnOnce(&mut PairingConfirmation) -> Result<T, PairingError>,
    ) -> Result<T, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let PairingBridgeState::Confirmation { confirmation, .. } = &mut *state else {
            return Err(RappBindingError::WrongPhase);
        };
        let outcome = step(confirmation);
        if outcome.is_err() {
            *state = PairingBridgeState::Failed;
        }
        drop(state);
        outcome.map_err(|_| RappBindingError::ProtocolFailure)
    }

    /// Run one storage-confirmation step before the deadline; a failed step
    /// ends the ceremony, and the caller revokes the record it stored.
    pub(super) fn with_storage<T>(
        &self,
        now_monotonic_ms: u64,
        step: impl FnOnce(&mut PairingStorage) -> Result<T, PairingError>,
    ) -> Result<T, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let PairingBridgeState::Storage { storage, .. } = &mut *state else {
            return Err(RappBindingError::WrongPhase);
        };
        let outcome = step(storage);
        if outcome.is_err() {
            *state = PairingBridgeState::Failed;
        }
        drop(state);
        outcome.map_err(|_| RappBindingError::ProtocolFailure)
    }

    /// Milliseconds from `now_monotonic_ms` until the custodian can admit
    /// an attempt: the larger of the time left on the active attempt's
    /// deadline and the time left of the 500 ms spacing (§3.3 item 6).
    pub(super) fn admission_wait_ms(&self, now_monotonic_ms: u64) -> Result<u64, RappBindingError> {
        let attempt = self
            .lock_attempt()?
            .active_attempt_wait_ms(now_monotonic_ms);
        let spacing = self
            .pre_authentication
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .wait_ms(now_monotonic_ms);
        Ok(attempt.max(spacing))
    }

    /// The encoded `pairing-busy` for the larger of the custodian's own wait
    /// at `now_monotonic_ms` and `spacing_wait_ms`, the platform limiter's.
    pub(super) fn busy_answer(
        &self,
        now_monotonic_ms: u64,
        spacing_wait_ms: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        PairingBusy::until_admissible(
            self.admission_wait_ms(now_monotonic_ms)?
                .max(spacing_wait_ms),
        )
        .to_cbor()
        .map_err(|_| RappBindingError::ProtocolFailure)
    }

    pub(super) fn lock_attempt(
        &self,
    ) -> Result<MutexGuard<'_, CpaceAttemptSlot>, RappBindingError> {
        self.attempt
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)
    }

    /// End the custodian's active attempt (§3.3 item 4) and decide what the
    /// offer becomes: kept as it was while its lifetime remains, otherwise
    /// destroyed.
    pub(super) fn custodian_attempt_failed(
        &self,
        offer: PairingOffer,
        deadline: PairingOfferDeadline,
        now_monotonic_ms: u64,
    ) -> Result<(PairingBridgeState, RappBindingError), RappBindingError> {
        self.lock_attempt()?.end_active_attempt();
        if deadline.is_live(now_monotonic_ms) {
            return Ok((
                PairingBridgeState::Offer {
                    role: EndpointRole::Proxy,
                    offer,
                    deadline,
                },
                RappBindingError::ProtocolFailure,
            ));
        }
        Ok((
            PairingBridgeState::Failed,
            RappBindingError::ProtocolFailure,
        ))
    }

    pub(super) fn with_offer(
        role: EndpointRole,
        offer: PairingOffer,
        started_at_monotonic_ms: u64,
    ) -> Result<Arc<Self>, RappBindingError> {
        let deadline = PairingOfferDeadline::from_offer(&offer, started_at_monotonic_ms)
            .map_err(|_| RappBindingError::InvalidInput)?;
        Ok(Arc::new(Self {
            state: Mutex::new(PairingBridgeState::Offer {
                role,
                offer,
                deadline,
            }),
            attempt: Mutex::new(CpaceAttemptSlot::default()),
            pre_authentication: Mutex::new(PreAuthenticationRateLimit::default()),
        }))
    }
}

/// The CPace context of `offer` for the connection whose offer entry has
/// `candidate_id` (RAPP v26.12.29 §6.1.1).
pub(super) fn pairing_context(
    offer: &PairingOffer,
    offer_hash: &[u8; crate::OFFER_HASH_SIZE],
    candidate_id: &str,
) -> Result<Vec<u8>, RappBindingError> {
    let mut entries = offer
        .transports
        .iter()
        .filter(|candidate| candidate.candidate_id == candidate_id);
    let (Some(entry), None) = (entries.next(), entries.next()) else {
        return Err(RappBindingError::InvalidInput);
    };
    standard_pairing_context_v2(offer_hash, &entry.profile, &entry.candidate_id)
        .map_err(|_| RappBindingError::ProtocolFailure)
}
