// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Inbound CPace frame verification and Noise handoff on [`RappPairingBridge`].

use super::{CpaceBridgeState, PairingBridgeState, RappPairingBridge, pairing_context};
use crate::bindings::{
    BinaryFrame, CPACE_RANDOM_SIZE, CpaceKc2Initiator, CpaceKc2Responder, CpaceKc2ResponderWaiting,
    EndpointRole, POST_PAKE_HANDSHAKE_MS, PairKeyMaterial, PairingBusy, PairingCode,
    PairingHandshake, PairingOffer, PairingOfferDeadline, RappBindingError, Zeroizing,
    phase_deadline_ms,
};

#[uniffi::export]
impl RappPairingBridge {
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
        let (next, result) = match *cpace_state {
            CpaceBridgeState::CustodianWaitingStep1 {
                pairing_code,
                random_bytes_64,
                offer,
                candidate_id,
                local_keys,
                deadline,
                step1_deadline_ms: _,
            } => self.custodian_read_step1(
                frame,
                now_monotonic_ms,
                &pairing_code,
                &random_bytes_64,
                offer,
                candidate_id,
                local_keys,
                deadline,
            ),
            CpaceBridgeState::CustodianWaitingStep3 {
                waiting,
                offer,
                candidate_id,
                local_keys,
                deadline,
                ..
            } => self.custodian_read_step3(
                frame,
                now_monotonic_ms,
                waiting,
                offer,
                &candidate_id,
                local_keys,
                deadline,
            ),
            CpaceBridgeState::RequesterStep1 {
                initiator,
                offer,
                candidate_id,
                local_keys,
                deadline,
                ..
            } => Self::requester_read_step2(
                frame,
                *initiator,
                offer,
                candidate_id,
                local_keys,
                deadline,
            ),
            CpaceBridgeState::RequesterStep3 {
                offer, deadline, ..
            } => (
                PairingBridgeState::after_cpace_failure(EndpointRole::Requester, offer, deadline),
                Err(RappBindingError::WrongPhase),
            ),
        };
        *state = next;
        drop(state);
        result
    }
}

impl RappPairingBridge {
    #[allow(
        clippy::too_many_arguments,
        reason = "unpacks CustodianWaitingStep1 fields cleanly without allocating an intermediate struct"
    )]
    fn custodian_read_step1(
        &self,
        frame: Vec<u8>,
        now_monotonic_ms: u64,
        pairing_code: &PairingCode,
        random_bytes_64: &Zeroizing<[u8; CPACE_RANDOM_SIZE]>,
        offer: PairingOffer,
        candidate_id: String,
        local_keys: PairKeyMaterial,
        deadline: PairingOfferDeadline,
    ) -> (PairingBridgeState, Result<(), RappBindingError>) {
        let Ok(binary_frame) = BinaryFrame::reconstruct(frame) else {
            return (
                PairingBridgeState::after_cpace_failure(EndpointRole::Proxy, offer, deadline),
                Err(RappBindingError::ProtocolFailure),
            );
        };
        let Ok(offer_hash) = offer.offer_hash() else {
            return (
                PairingBridgeState::after_cpace_failure(EndpointRole::Proxy, offer, deadline),
                Err(RappBindingError::ProtocolFailure),
            );
        };
        let Ok(context) = pairing_context(&offer, &offer_hash, &candidate_id) else {
            return (
                PairingBridgeState::after_cpace_failure(EndpointRole::Proxy, offer, deadline),
                Err(RappBindingError::ProtocolFailure),
            );
        };
        let Ok((step2_frame, waiting)) = CpaceKc2Responder::process_step1_frame(
            pairing_code,
            &context,
            &offer.offer_id,
            &binary_frame,
            random_bytes_64,
        ) else {
            return (
                PairingBridgeState::after_cpace_failure(EndpointRole::Proxy, offer, deadline),
                Err(RappBindingError::ProtocolFailure),
            );
        };
        // §3.3 item 2: the attempt is admitted before Y_B and T_B leave.
        let Ok(mut attempt) = self.lock_attempt() else {
            return (
                PairingBridgeState::Failed,
                Err(RappBindingError::LocalStateFailure),
            );
        };
        if !attempt.admit(now_monotonic_ms, deadline.expires_at_ms()) {
            return (
                PairingBridgeState::after_cpace_failure(EndpointRole::Proxy, offer, deadline),
                Err(RappBindingError::WrongPhase),
            );
        }
        drop(attempt);
        (
            PairingBridgeState::Cpace(Box::new(CpaceBridgeState::CustodianWaitingStep3 {
                waiting: Box::new(waiting),
                step2_frame,
                offer,
                candidate_id,
                local_keys,
                deadline,
            })),
            Ok(()),
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "unpacks CustodianWaitingStep3 fields cleanly without allocating an intermediate struct"
    )]
    fn custodian_read_step3(
        &self,
        frame: Vec<u8>,
        now_monotonic_ms: u64,
        waiting: Box<CpaceKc2ResponderWaiting>,
        offer: PairingOffer,
        candidate_id: &str,
        local_keys: PairKeyMaterial,
        deadline: PairingOfferDeadline,
    ) -> (PairingBridgeState, Result<(), RappBindingError>) {
        let Ok(attempt) = self.lock_attempt() else {
            return (
                PairingBridgeState::Failed,
                Err(RappBindingError::LocalStateFailure),
            );
        };
        let verified = attempt
            .attempt_is_live(now_monotonic_ms)
            .then(|| BinaryFrame::reconstruct(frame).ok())
            .flatten()
            .and_then(|binary_frame| waiting.process_step3_frame(&binary_frame).ok());
        drop(attempt);
        let Some(pairing_secret) = verified else {
            return match self.custodian_attempt_failed(offer, deadline, now_monotonic_ms) {
                Ok((next, error)) => (next, Err(error)),
                Err(error) => (PairingBridgeState::Failed, Err(error)),
            };
        };
        let Ok(mut attempt) = self.lock_attempt() else {
            return (
                PairingBridgeState::Failed,
                Err(RappBindingError::LocalStateFailure),
            );
        };
        attempt.consume();
        drop(attempt);
        match PairingHandshake::begin(
            EndpointRole::Proxy,
            offer,
            candidate_id,
            local_keys,
            &pairing_secret,
        ) {
            Ok(handshake) => (
                PairingBridgeState::Handshake {
                    handshake: Box::new(handshake),
                    deadline_ms: phase_deadline_ms(now_monotonic_ms, POST_PAKE_HANDSHAKE_MS),
                },
                Ok(()),
            ),
            Err(_) => (
                // The verified T_A consumed the offer.
                PairingBridgeState::Failed,
                Err(RappBindingError::ProtocolFailure),
            ),
        }
    }

    fn requester_read_step2(
        frame: Vec<u8>,
        initiator: CpaceKc2Initiator,
        offer: PairingOffer,
        candidate_id: String,
        local_keys: PairKeyMaterial,
        deadline: PairingOfferDeadline,
    ) -> (PairingBridgeState, Result<(), RappBindingError>) {
        // A frame that decodes as pairing-busy is the custodian's busy
        // answer in place of step 2 (§4.2, "Busy Refusal").
        if PairingBusy::from_cbor(&frame).is_ok() {
            return (
                PairingBridgeState::after_cpace_failure(EndpointRole::Requester, offer, deadline),
                Err(RappBindingError::CustodianBusy),
            );
        }
        let Ok(binary_frame) = BinaryFrame::reconstruct(frame) else {
            return (
                PairingBridgeState::after_cpace_failure(EndpointRole::Requester, offer, deadline),
                Err(RappBindingError::ProtocolFailure),
            );
        };
        let Ok((step3_frame, pairing_secret)) = initiator.process_step2_frame(&binary_frame) else {
            return (
                PairingBridgeState::after_cpace_failure(EndpointRole::Requester, offer, deadline),
                Err(RappBindingError::ProtocolFailure),
            );
        };
        (
            PairingBridgeState::Cpace(Box::new(CpaceBridgeState::RequesterStep3 {
                step3_frame,
                pairing_secret,
                offer,
                candidate_id,
                local_keys,
                deadline,
            })),
            Ok(()),
        )
    }
}
