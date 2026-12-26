// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CPace PAKE setup and outbound frame generation on [`RappPairingBridge`].

use super::{CpaceBridgeState, PairingBridgeState, RappPairingBridge, pairing_context};
use crate::bindings::{
    CPACE_ATTEMPT_WINDOW_MS, CPACE_RANDOM_SIZE, CpaceKc2Initiator, EndpointRole,
    POST_PAKE_HANDSHAKE_MS, PairingCode, PairingHandshake, RappBindingError, Zeroizing,
    encode_kc2_step1_frame, generate_pair_key_material, phase_deadline_ms,
};

#[uniffi::export]
impl RappPairingBridge {
    /// Begin CPace PAKE key exchange for a selected transport candidate using the pairing code.
    ///
    /// The code is parsed before anything else in the offer is touched: a
    /// code that is not six symbols of the pairing-code alphabet (RAPP
    /// v26.12.25 section 3.1) is refused locally, the offer stays as it was,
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
}
