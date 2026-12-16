// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) enum CpaceBridgeState {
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
    fn deadline(&self) -> PairingOfferDeadline {
        match self {
            Self::RequesterStep1 { deadline, .. }
            | Self::RequesterStep3 { deadline, .. }
            | Self::CustodianWaitingStep1 { deadline, .. }
            | Self::CustodianWaitingStep3 { deadline, .. } => *deadline,
        }
    }

    fn role(&self) -> EndpointRole {
        match self {
            Self::RequesterStep1 { .. } | Self::RequesterStep3 { .. } => EndpointRole::Requester,
            Self::CustodianWaitingStep1 { .. } | Self::CustodianWaitingStep3 { .. } => {
                EndpointRole::Proxy
            }
        }
    }

    fn into_offer(self) -> PairingOffer {
        match self {
            Self::RequesterStep1 { offer, .. }
            | Self::RequesterStep3 { offer, .. }
            | Self::CustodianWaitingStep1 { offer, .. }
            | Self::CustodianWaitingStep3 { offer, .. } => offer,
        }
    }
}

pub(super) enum PairingBridgeState {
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
    fn require_live_offer(&mut self, now_monotonic_ms: u64) -> Result<(), RappBindingError> {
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
    const fn after_cpace_failure(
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
    pub(super) state: Mutex<PairingBridgeState>,
    attempt: Mutex<CpaceAttemptSlot>,
    pre_authentication: Mutex<PreAuthenticationRateLimit>,
}

#[uniffi::export]
impl RappPairingBridge {
    /// Create the custodian's offer (RAPP v26.11.8 §4.2) from a fresh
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
    /// transport `transport_profile` (RAPP v26.11.8 §4.2): the Bootstrap
    /// Characteristic value on BLE, or the custodian's first frame after the
    /// pairing preamble on the stream transport.
    ///
    /// # Errors
    /// [`RappBindingError::CustodianBusy`] when the bootstrap is a
    /// `pairing-busy`, and [`RappBindingError::InvalidInput`] on an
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
        match BootstrapAnswer::from_bootstrap(&offer_bytes, profile)
            .map_err(|_| RappBindingError::InvalidInput)?
        {
            BootstrapAnswer::Offer(offer) => {
                Self::with_offer(EndpointRole::Requester, offer, started_at_monotonic_ms)
            }
            BootstrapAnswer::Busy(_) => Err(RappBindingError::CustodianBusy),
        }
    }

    /// The custodian's bootstrap answer while its offer is live (RAPP
    /// v26.11.8 §4.2, Bootstrap Read Flow): the offer,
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
    /// (RAPP v26.11.8 §4.2, "Busy Refusal"). It carries the time until the
    /// custodian can admit an attempt: the larger of the time left on the
    /// active attempt, the time left of this bridge's spacing, and
    /// `spacing_wait_ms`, held between 1 and 5000 ms. The platform calls it
    ///
    /// - with `spacing_wait_ms` from [`RappPreAuthenticationLimiter::wait_ms`]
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

    /// Begin CPace PAKE key exchange for a selected transport candidate using the pairing code.
    ///
    /// The code is parsed before anything else in the offer is touched: a
    /// code that is not six symbols of the pairing-code alphabet (RAPP
    /// v26.11.8 section 3.1) is refused locally, the offer stays as it was,
    /// and no attempt is admitted (section 3.3).
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] for a malformed pairing code or
    /// random input; otherwise [`RappBindingError`] on expired offer, wrong
    /// phase, or rate limiting.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn begin_cpace(
        &self,
        candidate_id: String,
        pairing_code: String,
        random_bytes_64: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<(), RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        // If a prior custodian attempt stalled waiting for step 3 past
        // its attempt window, end it and restore the offer so the next
        // connection can proceed.
        if let PairingBridgeState::Cpace(cpace) = &*state
            && matches!(&**cpace, CpaceBridgeState::CustodianWaitingStep3 { .. })
            && !self.lock_attempt()?.attempt_is_live(now_monotonic_ms)
        {
            let prev = core::mem::replace(&mut *state, PairingBridgeState::Failed);
            if let PairingBridgeState::Cpace(timed_out) = prev {
                let deadline = timed_out.deadline();
                let offer = timed_out.into_offer();
                let (next, _) = self.custodian_attempt_failed(offer, deadline, now_monotonic_ms)?;
                *state = next;
            }
        }
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Offer {
            role,
            offer,
            deadline,
        } = previous
        else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        let Ok(pairing_code) = PairingCode::parse(&pairing_code) else {
            *state = PairingBridgeState::Offer {
                role,
                offer,
                deadline,
            };
            return Err(RappBindingError::InvalidInput);
        };
        let Ok(random_array): Result<[u8; CPACE_RANDOM_SIZE], _> =
            random_bytes_64.as_slice().try_into()
        else {
            *state = PairingBridgeState::Offer {
                role,
                offer,
                deadline,
            };
            return Err(RappBindingError::InvalidInput);
        };
        let random_array = Zeroizing::new(random_array);
        let Ok(local_keys) = generate_pair_key_material() else {
            *state = PairingBridgeState::Offer {
                role,
                offer,
                deadline,
            };
            return Err(RappBindingError::ProtocolFailure);
        };
        let offer_hash = match offer.offer_hash() {
            Ok(h) => h,
            Err(_) => {
                *state = PairingBridgeState::Offer {
                    role,
                    offer,
                    deadline,
                };
                return Err(RappBindingError::ProtocolFailure);
            }
        };
        let context = match pairing_context(&offer, &offer_hash, &candidate_id) {
            Ok(c) => c,
            Err(_) => {
                *state = PairingBridgeState::Offer {
                    role,
                    offer,
                    deadline,
                };
                return Err(RappBindingError::ProtocolFailure);
            }
        };

        match role {
            EndpointRole::Requester => {
                let (initiator, ya) = match CpaceKc2Initiator::new(
                    &pairing_code,
                    &context,
                    &offer.offer_id,
                    &random_array,
                ) {
                    Ok(res) => res,
                    Err(_) => {
                        *state = PairingBridgeState::Offer {
                            role,
                            offer,
                            deadline,
                        };
                        return Err(RappBindingError::InvalidInput);
                    }
                };
                let step1_frame = match encode_kc2_step1_frame(&ya) {
                    Ok(f) => f,
                    Err(_) => {
                        *state = PairingBridgeState::Offer {
                            role,
                            offer,
                            deadline,
                        };
                        return Err(RappBindingError::ProtocolFailure);
                    }
                };
                *state = PairingBridgeState::Cpace(Box::new(CpaceBridgeState::RequesterStep1 {
                    initiator: Box::new(initiator),
                    step1_frame,
                    offer,
                    candidate_id,
                    local_keys,
                    deadline,
                }));
                Ok(())
            }
            EndpointRole::Proxy => {
                // §3.3 item 6: check the single-guess slot before
                // charging the 500 ms pre-authentication limiter so a
                // busy-slot refusal never consumes spacing quota.
                if !self.lock_attempt()?.accepts_another_attempt() {
                    *state = PairingBridgeState::Offer {
                        role,
                        offer,
                        deadline,
                    };
                    return Err(RappBindingError::WrongPhase);
                }
                // §3.3 item 6: one pre-authentication attempt per 500 ms, which
                // also spaces repeated invalid Y_A submissions.
                let admitted = self
                    .pre_authentication
                    .lock()
                    .map_err(|_| RappBindingError::LocalStateFailure)?
                    .admit(now_monotonic_ms);
                if !admitted {
                    *state = PairingBridgeState::Offer {
                        role,
                        offer,
                        deadline,
                    };
                    return Err(RappBindingError::RateLimited);
                }
                let step1_deadline_ms =
                    phase_deadline_ms(now_monotonic_ms, CPACE_ATTEMPT_WINDOW_MS)
                        .min(deadline.expires_at_ms());
                *state =
                    PairingBridgeState::Cpace(Box::new(CpaceBridgeState::CustodianWaitingStep1 {
                        pairing_code,
                        random_bytes_64: random_array,
                        offer,
                        candidate_id,
                        local_keys,
                        deadline,
                        step1_deadline_ms,
                    }));
                Ok(())
            }
        }
    }

    /// Produce the local CPace public point frame to send to the peer.
    ///
    /// # Errors
    /// [`RappBindingError`] on wrong phase or framing error.
    pub fn write_cpace_frame(&self, now_monotonic_ms: u64) -> Result<Vec<u8>, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Cpace(cpace_state) = previous else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        match *cpace_state {
            CpaceBridgeState::RequesterStep1 {
                initiator,
                step1_frame,
                offer,
                candidate_id,
                local_keys,
                deadline,
            } => {
                let bytes = step1_frame.as_bytes().to_vec();
                *state = PairingBridgeState::Cpace(Box::new(CpaceBridgeState::RequesterStep1 {
                    initiator,
                    step1_frame,
                    offer,
                    candidate_id,
                    local_keys,
                    deadline,
                }));
                Ok(bytes)
            }
            CpaceBridgeState::RequesterStep3 {
                step3_frame,
                pairing_secret,
                offer,
                candidate_id,
                local_keys,
                deadline,
            } => {
                let bytes = step3_frame.as_bytes().to_vec();
                match PairingHandshake::begin(
                    EndpointRole::Requester,
                    offer,
                    &candidate_id,
                    local_keys,
                    &pairing_secret,
                ) {
                    Ok(handshake) => {
                        *state = PairingBridgeState::Handshake {
                            handshake: Box::new(handshake),
                            deadline_ms: phase_deadline_ms(
                                now_monotonic_ms,
                                POST_PAKE_HANDSHAKE_MS,
                            ),
                        };
                        Ok(bytes)
                    }
                    Err(failure) => {
                        let (_, offer) = failure.into_parts();
                        *state = PairingBridgeState::after_cpace_failure(
                            EndpointRole::Requester,
                            offer,
                            deadline,
                        );
                        Err(RappBindingError::ProtocolFailure)
                    }
                }
            }
            CpaceBridgeState::CustodianWaitingStep3 {
                waiting,
                step2_frame,
                offer,
                candidate_id,
                local_keys,
                deadline,
            } => {
                if !self.lock_attempt()?.attempt_is_live(now_monotonic_ms) {
                    let (next, error) =
                        self.custodian_attempt_failed(offer, deadline, now_monotonic_ms)?;
                    *state = next;
                    return Err(error);
                }
                let bytes = step2_frame.as_bytes().to_vec();
                *state =
                    PairingBridgeState::Cpace(Box::new(CpaceBridgeState::CustodianWaitingStep3 {
                        waiting,
                        step2_frame,
                        offer,
                        candidate_id,
                        local_keys,
                        deadline,
                    }));
                Ok(bytes)
            }
            CpaceBridgeState::CustodianWaitingStep1 {
                pairing_code,
                random_bytes_64,
                offer,
                candidate_id,
                local_keys,
                deadline,
                step1_deadline_ms,
            } => {
                *state =
                    PairingBridgeState::Cpace(Box::new(CpaceBridgeState::CustodianWaitingStep1 {
                        pairing_code,
                        random_bytes_64,
                        offer,
                        candidate_id,
                        local_keys,
                        deadline,
                        step1_deadline_ms,
                    }));
                Err(RappBindingError::WrongPhase)
            }
        }
    }

    /// Consume the peer's CPace frame, derive the shared pairing secret, and immediately
    /// begin the Noise XXpsk3 handshake.
    ///
    /// # Errors
    /// [`RappBindingError`] on wrong phase, invalid point, or handshake creation failure.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn read_cpace_frame(
        &self,
        frame: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<(), RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Cpace(cpace_state) = previous else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        match *cpace_state {
            CpaceBridgeState::CustodianWaitingStep1 {
                pairing_code,
                random_bytes_64,
                offer,
                candidate_id,
                local_keys,
                deadline,
                step1_deadline_ms: _,
            } => {
                let binary_frame = match BinaryFrame::reconstruct(frame) {
                    Ok(f) => f,
                    Err(_) => {
                        *state = PairingBridgeState::after_cpace_failure(
                            EndpointRole::Proxy,
                            offer,
                            deadline,
                        );
                        return Err(RappBindingError::ProtocolFailure);
                    }
                };
                let offer_hash = match offer.offer_hash() {
                    Ok(h) => h,
                    Err(_) => {
                        *state = PairingBridgeState::after_cpace_failure(
                            EndpointRole::Proxy,
                            offer,
                            deadline,
                        );
                        return Err(RappBindingError::ProtocolFailure);
                    }
                };
                let context = match pairing_context(&offer, &offer_hash, &candidate_id) {
                    Ok(c) => c,
                    Err(_) => {
                        *state = PairingBridgeState::after_cpace_failure(
                            EndpointRole::Proxy,
                            offer,
                            deadline,
                        );
                        return Err(RappBindingError::ProtocolFailure);
                    }
                };
                let (step2_frame, waiting) = match CpaceKc2Responder::process_step1_frame(
                    &pairing_code,
                    &context,
                    &offer.offer_id,
                    &binary_frame,
                    &random_bytes_64,
                ) {
                    Ok(res) => res,
                    Err(_) => {
                        *state = PairingBridgeState::after_cpace_failure(
                            EndpointRole::Proxy,
                            offer,
                            deadline,
                        );
                        return Err(RappBindingError::ProtocolFailure);
                    }
                };
                // §3.3 item 2: the attempt is admitted before Y_B and T_B leave.
                if !self
                    .lock_attempt()?
                    .admit(now_monotonic_ms, deadline.expires_at_ms())
                {
                    *state = PairingBridgeState::after_cpace_failure(
                        EndpointRole::Proxy,
                        offer,
                        deadline,
                    );
                    return Err(RappBindingError::WrongPhase);
                }
                *state =
                    PairingBridgeState::Cpace(Box::new(CpaceBridgeState::CustodianWaitingStep3 {
                        waiting: Box::new(waiting),
                        step2_frame,
                        offer,
                        candidate_id,
                        local_keys,
                        deadline,
                    }));
                Ok(())
            }
            CpaceBridgeState::CustodianWaitingStep3 {
                waiting,
                offer,
                candidate_id,
                local_keys,
                deadline,
                ..
            } => {
                let verified = self
                    .lock_attempt()?
                    .attempt_is_live(now_monotonic_ms)
                    .then(|| BinaryFrame::reconstruct(frame).ok())
                    .flatten()
                    .and_then(|binary_frame| waiting.process_step3_frame(&binary_frame).ok());
                let Some(pairing_secret) = verified else {
                    let (next, error) =
                        self.custodian_attempt_failed(offer, deadline, now_monotonic_ms)?;
                    *state = next;
                    return Err(error);
                };
                self.lock_attempt()?.consume();
                match PairingHandshake::begin(
                    EndpointRole::Proxy,
                    offer,
                    &candidate_id,
                    local_keys,
                    &pairing_secret,
                ) {
                    Ok(handshake) => {
                        *state = PairingBridgeState::Handshake {
                            handshake: Box::new(handshake),
                            deadline_ms: phase_deadline_ms(
                                now_monotonic_ms,
                                POST_PAKE_HANDSHAKE_MS,
                            ),
                        };
                        Ok(())
                    }
                    Err(_) => {
                        // The verified T_A consumed the offer.
                        *state = PairingBridgeState::Failed;
                        Err(RappBindingError::ProtocolFailure)
                    }
                }
            }
            CpaceBridgeState::RequesterStep1 {
                initiator,
                offer,
                candidate_id,
                local_keys,
                deadline,
                ..
            } => {
                // A frame that decodes as pairing-busy is the custodian's busy
                // answer in place of step 2 (§4.2, "Busy Refusal").
                if PairingBusy::from_cbor(&frame).is_ok() {
                    *state = PairingBridgeState::after_cpace_failure(
                        EndpointRole::Requester,
                        offer,
                        deadline,
                    );
                    return Err(RappBindingError::CustodianBusy);
                }
                let binary_frame = match BinaryFrame::reconstruct(frame) {
                    Ok(f) => f,
                    Err(_) => {
                        *state = PairingBridgeState::after_cpace_failure(
                            EndpointRole::Requester,
                            offer,
                            deadline,
                        );
                        return Err(RappBindingError::ProtocolFailure);
                    }
                };
                let (step3_frame, pairing_secret) =
                    match initiator.process_step2_frame(&binary_frame) {
                        Ok(res) => res,
                        Err(_) => {
                            *state = PairingBridgeState::after_cpace_failure(
                                EndpointRole::Requester,
                                offer,
                                deadline,
                            );
                            return Err(RappBindingError::ProtocolFailure);
                        }
                    };
                *state = PairingBridgeState::Cpace(Box::new(CpaceBridgeState::RequesterStep3 {
                    step3_frame,
                    pairing_secret,
                    offer,
                    candidate_id,
                    local_keys,
                    deadline,
                }));
                Ok(())
            }
            CpaceBridgeState::RequesterStep3 {
                offer, deadline, ..
            } => {
                *state = PairingBridgeState::after_cpace_failure(
                    EndpointRole::Requester,
                    offer,
                    deadline,
                );
                Err(RappBindingError::WrongPhase)
            }
        }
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

    /// Produce the next role-specific Noise handshake frame.
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer, the wrong phase, or a
    /// failed handshake.
    pub fn write_handshake_frame(
        &self,
        now_monotonic_ms: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Handshake {
            mut handshake,
            deadline_ms,
        } = previous
        else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        if let Ok(frame) = handshake.write_message() {
            *state = PairingBridgeState::Handshake {
                handshake,
                deadline_ms,
            };
            Ok(frame.into_bytes())
        } else {
            drop(state);
            Err(RappBindingError::ProtocolFailure)
        }
    }

    /// Consume the next role-specific Noise handshake frame.
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer, the wrong phase, an
    /// oversized frame, or a failed handshake.
    pub fn read_handshake_frame(
        &self,
        bytes: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<(), RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Handshake {
            mut handshake,
            deadline_ms,
        } = previous
        else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        let Ok(frame) = BinaryFrame::reconstruct(bytes) else {
            return Err(RappBindingError::InvalidInput);
        };
        if matches!(handshake.read_message(&frame), Ok(())) {
            *state = PairingBridgeState::Handshake {
                handshake,
                deadline_ms,
            };
            Ok(())
        } else {
            drop(state);
            Err(RappBindingError::ProtocolFailure)
        }
    }

    /// Whether the role-specific three-message Noise exchange has completed.
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer or the wrong phase.
    pub fn handshake_complete(&self, now_monotonic_ms: u64) -> Result<bool, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let PairingBridgeState::Handshake { handshake, .. } = &*state else {
            return Err(RappBindingError::WrongPhase);
        };
        let complete = handshake.is_complete();
        drop(state);
        Ok(complete)
    }

    /// Enter authenticated confirmation after Noise completes; hello,
    /// confirmation, storage and the peer's storage confirmation must
    /// follow within 10 seconds of `now_monotonic_ms` (§3.3 item 7).
    ///
    /// # Errors
    /// [`RappBindingError`] on an expired offer, the wrong phase, or an
    /// incomplete handshake.
    pub fn enter_confirmation(&self, now_monotonic_ms: u64) -> Result<(), RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Handshake { handshake, .. } = previous else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        match (*handshake).into_confirmation() {
            Ok(confirmation) => {
                *state = PairingBridgeState::Confirmation {
                    confirmation: Box::new(confirmation),
                    deadline_ms: phase_deadline_ms(now_monotonic_ms, POST_PAKE_CONFIRMATION_MS),
                };
                Ok(())
            }
            Err(_) => Err(RappBindingError::ProtocolFailure),
        }
    }

    /// Send this endpoint's display name and platform description with the
    /// exact negotiated-parameter echo (RAPP §4.3 item 3). Both are 1 to
    /// [`rapp_display_name_max_bytes`] bytes of UTF-8 and not blank; a
    /// sender shortens its device's name at a character boundary to fit.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on a blank or over-long name or
    /// platform, and [`RappBindingError`] on the wrong phase or a duplicate
    /// or failed hello.
    pub fn send_hello(
        &self,
        display_name: String,
        platform: String,
        now_monotonic_ms: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        let display_name = display_name_input(display_name)?;
        let platform =
            DisplayText::reconstruct(platform).map_err(|_| RappBindingError::InvalidInput)?;
        self.with_confirmation(now_monotonic_ms, |confirmation| {
            confirmation
                .send_hello(display_name, platform)
                .map(BinaryFrame::into_bytes)
        })
    }

    /// Verify the peer's authenticated label and exact parameter echo.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, an oversized frame, or a
    /// hello that fails verification.
    pub fn receive_hello(
        &self,
        bytes: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<RappPeerHello, RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        self.with_confirmation(now_monotonic_ms, |confirmation| {
            confirmation
                .receive_hello(&frame, now_monotonic_ms)
                .map(|hello| RappPeerHello {
                    display_name: hello.display_name.as_str().to_owned(),
                    platform: hello.platform.as_str().to_owned(),
                    requested_profiles: hello.requested_profiles.as_ref().map(|profiles| {
                        profiles
                            .iter()
                            .map(|profile| profile.as_str().to_owned())
                            .collect()
                    }),
                })
        })
    }

    /// Send the exact locally approved grant set.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, an invalid grant set, or a
    /// grant mismatch.
    pub fn send_confirmation(
        &self,
        granted_profiles: Vec<String>,
        now_monotonic_ms: u64,
    ) -> Result<Vec<u8>, RappBindingError> {
        let granted_profiles = parse_profiles(granted_profiles)?;
        self.with_confirmation(now_monotonic_ms, |confirmation| {
            confirmation
                .send_confirmation(granted_profiles)
                .map(BinaryFrame::into_bytes)
        })
    }

    /// Verify and return the peer's exact grant set.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, an oversized frame, or a
    /// confirmation that fails verification.
    pub fn receive_confirmation(
        &self,
        bytes: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<Vec<String>, RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        self.with_confirmation(now_monotonic_ms, |confirmation| {
            confirmation
                .receive_confirmation(&frame, now_monotonic_ms)
                .map(|profiles| {
                    profiles
                        .iter()
                        .map(|profile| profile.as_str().to_owned())
                        .collect()
                })
        })
    }

    /// Build the pair record after equal confirmation and keep the pairing
    /// channel open for the storage confirmation (§4.3 item 4). The record
    /// is unconfirmed: the caller persists it with
    /// [`RappPairRecord::persist_device_only`], then calls
    /// [`Self::send_stored`] and feeds the peer's frame to
    /// [`Self::receive_stored`]; once [`Self::activate_pairing`] returns
    /// the record, the caller stores it again with
    /// [`RappPairRecord::replace_device_only`], and only that stored form
    /// opens sessions. No private key bytes are returned to the platform.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, the passed deadline, or
    /// incomplete or unequal confirmations.
    pub fn build_pair_record(
        &self,
        created_at_ms: u64,
        now_monotonic_ms: u64,
    ) -> Result<Arc<RappPairRecord>, RappBindingError> {
        let mut state = self.lock()?;
        state.require_live_offer(now_monotonic_ms)?;
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Failed);
        let PairingBridgeState::Confirmation {
            confirmation,
            deadline_ms,
        } = previous
        else {
            *state = previous;
            return Err(RappBindingError::WrongPhase);
        };
        let (record, storage) = (*confirmation)
            .into_storage(created_at_ms)
            .map_err(|_| RappBindingError::ProtocolFailure)?;
        let record = Arc::new(RappPairRecord {
            record: Mutex::new(Some(record)),
            cached_routing_key: Mutex::new(None),
        });
        *state = PairingBridgeState::Storage {
            storage: Box::new(storage),
            record: Arc::clone(&record),
            deadline_ms,
        };
        drop(state);
        Ok(record)
    }

    /// Confirm to the peer that the record is durably stored: the frame to
    /// send once the vault reported the record written (§4.3 item 4).
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, the passed deadline, or a
    /// second confirmation.
    pub fn send_stored(&self, now_monotonic_ms: u64) -> Result<Vec<u8>, RappBindingError> {
        self.with_storage(now_monotonic_ms, |storage| {
            storage.send_stored().map(BinaryFrame::into_bytes)
        })
    }

    /// Verify the peer's storage confirmation. A confirmation naming another
    /// pairing is an authenticated protocol violation: the ceremony fails,
    /// and the caller revokes the record it stored.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, the passed deadline, an
    /// oversized frame, or a confirmation that fails verification.
    pub fn receive_stored(
        &self,
        bytes: Vec<u8>,
        now_monotonic_ms: u64,
    ) -> Result<(), RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        self.with_storage(now_monotonic_ms, |storage| {
            storage.receive_stored(&frame, now_monotonic_ms)
        })
    }

    /// The record in its confirmed form once both storage confirmations
    /// have been exchanged, or `None` while the peer's is still awaited.
    /// Returning the record closes the pairing channel and completes the
    /// ceremony; the caller stores the returned record with
    /// [`RappPairRecord::replace_device_only`], and the pairing is active
    /// from that write on. A `None` past the deadline is
    /// [`RappBindingError::StorageUnconfirmed`].
    ///
    /// # Errors
    /// [`RappBindingError`] outside the storage phase or past the deadline.
    pub fn activate_pairing(
        &self,
        now_monotonic_ms: u64,
    ) -> Result<Option<Arc<RappPairRecord>>, RappBindingError> {
        let mut state = self.lock()?;
        let confirmed = match &*state {
            PairingBridgeState::Storage { storage, .. } => storage.is_confirmed(),
            _ => return Err(RappBindingError::WrongPhase),
        };
        if !confirmed {
            state.require_live_offer(now_monotonic_ms)?;
            return Ok(None);
        }
        let previous = core::mem::replace(&mut *state, PairingBridgeState::Completed);
        drop(state);
        let PairingBridgeState::Storage {
            storage, record, ..
        } = previous
        else {
            return Err(RappBindingError::WrongPhase);
        };
        let active = storage
            .into_active()
            .map_err(|_| RappBindingError::ProtocolFailure)?;
        let mut guard = record
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let unconfirmed = guard.take().ok_or(RappBindingError::WrongPhase)?;
        let confirmed = active
            .confirm(unconfirmed)
            .map_err(|_| RappBindingError::ProtocolFailure)?;
        *guard = Some(confirmed);
        drop(guard);
        Ok(Some(record))
    }
}

impl RappPairingBridge {
    pub(super) fn lock(&self) -> Result<MutexGuard<'_, PairingBridgeState>, RappBindingError> {
        self.state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)
    }

    /// Run one confirmation step before the post-PAKE deadline; a failed
    /// step destroys candidate trust (§3.3 item 7).
    fn with_confirmation<T>(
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
    fn with_storage<T>(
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
    fn admission_wait_ms(&self, now_monotonic_ms: u64) -> Result<u64, RappBindingError> {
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
    fn busy_answer(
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

    fn lock_attempt(&self) -> Result<MutexGuard<'_, CpaceAttemptSlot>, RappBindingError> {
        self.attempt
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)
    }

    /// End the custodian's active attempt (§3.3 item 4) and decide what the
    /// offer becomes: kept as it was while its lifetime remains, otherwise
    /// destroyed.
    fn custodian_attempt_failed(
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

    fn with_offer(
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
/// `candidate_id` (RAPP v26.11.8 §6.1.1).
fn pairing_context(
    offer: &PairingOffer,
    offer_hash: &[u8; 32],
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
