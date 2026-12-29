// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Custodian (proxy) operation control, status reporting, and completion
//! entry points on [`RappOperationBridge`].

use super::{
    OperationBridgeState, RappBridgeAction, RappBridgeActionKind, RappCardReader,
    RappOperationBridge, RappProgressEvent,
    dispatch::{decode_operation_id, live, proxy_dispatch, send_proxy},
};
use crate::{
    CardIdentity, CardInspection, CardOperationResult, CardPresence, CardStatusMessage,
    CertificateFingerprint, OperationResultMessage, ProxyEngineError, ProxyFailure, UserApproval,
    bindings::RappBindingError,
};

#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
impl RappOperationBridge {
    /// The operation has the card and its prerequisite reads are done. An
    /// action that needs the holder's authorization gives
    /// `AwaitUserApproval`; a read skips consent and gives `ExecuteSafeRead`
    /// (RAPP section 8.2 items 3 and 6). An operation past its deadline is
    /// cancelled instead, with the result to send. `now_ms` is the
    /// continuous clock. Before this call the custodian adapter must
    /// enforce section 8.4. A signing request requires a qualified leaf
    /// selected by the same session on this uninterrupted offer. Deferred
    /// discovery runs as a PIN-free read, never as approval to sign.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn prerequisites_complete(
        &self,
        operation_id: Vec<u8>,
        now_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let operation_id = decode_operation_id(&operation_id)?;
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime,
                engine,
                live_request,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let dispatch = engine
                .prerequisites_complete(operation_id, now_ms, self.maximum_lifetime_ms)
                .map_err(|_| RappBindingError::WrongPhase)?;
            let action = proxy_dispatch(runtime, engine, live_request.as_ref(), dispatch);
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }

    /// Approve exactly the admitted request: the holder entered the PIN
    /// on the prompt it rendered, the custodian holds PIN 1 for TLS, or
    /// the Custodian authorized the selected travel fields under §9.4.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn approve(
        &self,
        operation_id: Vec<u8>,
        approved_at_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let operation_id = decode_operation_id(&operation_id)?;
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime,
                engine,
                live_request,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let approval = UserApproval::for_request(
                live(live_request.as_ref(), operation_id)?,
                approved_at_ms,
            );
            let dispatch = engine
                .approve(
                    operation_id,
                    approval,
                    approved_at_ms,
                    self.maximum_lifetime_ms,
                )
                .map_err(|_| RappBindingError::WrongPhase)?;
            let action = proxy_dispatch(runtime, engine, live_request.as_ref(), dispatch);
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }

    /// The holder declined.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn deny(&self, operation_id: Vec<u8>) -> Result<RappBridgeAction, RappBindingError> {
        self.finish_failure(&operation_id, ProxyFailure::UserDenied)
    }

    /// Reject a request the custodian cannot serve, such as one naming a key
    /// the card does not hold.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn request_invalid_or_unsupported(
        &self,
        operation_id: Vec<u8>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.finish_failure(&operation_id, ProxyFailure::RequestInvalidOrUnsupported)
    }

    /// The retry floor ended the operation: one remaining attempt
    /// for the PIN or an unreadable counter, with no verification sent, or
    /// no tries left or a blocked PIN (section 10.2).
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn retry_floor(&self, operation_id: Vec<u8>) -> Result<RappBridgeAction, RappBindingError> {
        self.finish_failure(&operation_id, ProxyFailure::RetryFloor)
    }

    /// The card did not answer: no card within the wait, the field lost, a
    /// transmission fault.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn card_error(&self, operation_id: Vec<u8>) -> Result<RappBridgeAction, RappBindingError> {
        self.finish_failure(&operation_id, ProxyFailure::CardError)
    }

    /// The custodian could not carry the operation out for a reason of its
    /// own.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn operation_failed(
        &self,
        operation_id: Vec<u8>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.finish_failure(&operation_id, ProxyFailure::OperationFailed)
    }

    /// Cancel the live operation if its deadline passed before the card was
    /// commanded (section 8.1 item 2); `NoAction` when nothing is due.
    /// `now_ms` is the continuous clock.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong protocol phase.
    pub fn expire_due(&self, now_ms: u64) -> Result<RappBridgeAction, RappBindingError> {
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime,
                engine,
                live_request,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let action = match engine
                .expire_due(now_ms, self.maximum_lifetime_ms)
                .map_err(|_| RappBindingError::WrongPhase)?
            {
                Some(dispatch) => proxy_dispatch(runtime, engine, live_request.as_ref(), dispatch),
                None => RappBridgeAction::simple(RappBridgeActionKind::NoAction),
            };
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }

    /// Tell the requester which card the custodian holds and whether a
    /// contact card reader is connected to it (RAPP section 8.4): the DER
    /// authentication certificate of a present card, or `None` when the
    /// custodian holds no card, and the reader's attachment. Call it once
    /// right after `begin_proxy` and again whenever the card, its presence
    /// signing, standalone or card-bound travel availability or reader attachment changes; a card busy with another
    /// session's operation is present, and detaching a reader removes the
    /// card in it.
    ///
    /// # Errors
    /// [`RappBindingError`] on an empty certificate, the wrong protocol
    /// phase, or a poisoned local state.
    pub fn report_card_status(
        &self,
        authentication_certificate: Option<Vec<u8>>,
        card_reader: RappCardReader,
        signing: crate::RappSigningAvailability,
        travel: bool,
        card_travel: crate::RappCardTravel,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let card = match authentication_certificate {
            Some(der) if der.is_empty() => return Err(RappBindingError::InvalidInput),
            Some(der) => CardPresence::Present(
                CertificateFingerprint::of_certificate(&der),
                signing,
                card_travel,
            ),
            None if signing != crate::RappSigningAvailability::Unavailable
                || card_travel != crate::RappCardTravel::Unavailable =>
            {
                return Err(RappBindingError::InvalidInput);
            }
            None => CardPresence::Absent,
        };
        let status = CardStatusMessage {
            travel,
            card,
            reader: card_reader.into(),
        };
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime,
                engine,
                live_request,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let (report, rejection) = engine.report_card_status(status);
            let mut action = send_proxy(runtime, engine, None, &report);
            if let Some(result) = rejection {
                *live_request = None;
                let id = result.operation_id;
                let reason = result.error;
                if action.kind == RappBridgeActionKind::SendFrame {
                    let terminal = send_proxy(
                        runtime,
                        engine,
                        Some(id),
                        &crate::TypedMessage::OperationResult(result),
                    );
                    if terminal.kind == RappBridgeActionKind::SendFrame {
                        action.follow_up_frame = terminal.frame;
                    } else {
                        action = terminal;
                    }
                }
                action.operation_id = Some(id.as_bytes().to_vec());
                action.terminal_reason = reason.map(Into::into);
            }
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }

    /// Report a change of the live operation's state.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn report_progress(
        &self,
        operation_id: Vec<u8>,
        event: RappProgressEvent,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let operation_id = decode_operation_id(&operation_id)?;
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime, engine, ..
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let message = engine
                .report_progress(operation_id, event.try_into()?)
                .map_err(|error| match error {
                    ProxyEngineError::UnknownLocalOperation => RappBindingError::UnknownOperation,
                    _ => RappBindingError::WrongPhase,
                })?;
            let action = send_proxy(runtime, engine, Some(operation_id), &message);
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }

    /// Complete a card inspection with the card's answer to reset, or its
    /// historical bytes; empty when the platform exposes neither.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn complete_inspection(
        &self,
        operation_id: Vec<u8>,
        answer_to_reset: Vec<u8>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.complete(
            &operation_id,
            CardOperationResult::Inspection(CardInspection { answer_to_reset }),
        )
    }

    /// Complete an identity read (RAPP section 9.1).
    ///
    /// Both dates are `YYYY-MM-DD`; at least one DER certificate travels.
    ///
    /// # Errors
    /// [`RappBindingError`] on a field outside its section 9.1 bounds or the
    /// wrong protocol phase.
    pub fn complete_identity(
        &self,
        operation_id: Vec<u8>,
        holder_name: String,
        card_id: String,
        issuance_date: String,
        expiration_date: String,
        certificates: Vec<Vec<u8>>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let identity = CardIdentity::reconstruct(
            holder_name,
            card_id,
            issuance_date,
            expiration_date,
            certificates,
            None,
        )
        .map_err(|_| RappBindingError::InvalidInput)?;
        self.complete(&operation_id, CardOperationResult::Identity(identity))
    }

    /// Complete a certificate read with the certificate bytes.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn complete_certificate(
        &self,
        operation_id: Vec<u8>,
        der: Vec<u8>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.complete(&operation_id, CardOperationResult::Certificate(der))
    }

    /// Complete a signing operation with the signature bytes.
    ///
    /// For Web eID the Custodian adapter must first verify the signature
    /// under the exact selected authentication leaf and reject a changed
    /// selection or session (RAPP §9.2). This bridge has no local card binding.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input or the wrong protocol phase.
    pub fn complete_signature(
        &self,
        operation_id: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        self.complete(&operation_id, CardOperationResult::Signature(signature))
    }

    /// Record one batch signature as the card makes it.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, an operation that is not an
    /// executing batch, or a revoked pairing, whose `pairing_revoked` close
    /// the next serving call returns.
    pub fn record_batch_signature(
        &self,
        operation_id: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<(), RappBindingError> {
        let operation_id = decode_operation_id(&operation_id)?;
        self.pair
            .serve_while_active(|| {
                let mut state = self.lock_state()?;
                let OperationBridgeState::Proxy { engine, .. } = &mut *state else {
                    return Err(RappBindingError::WrongPhase);
                };
                let result = engine
                    .record_batch_signature(operation_id, signature)
                    .map_err(|_| RappBindingError::WrongPhase);
                drop(state);
                result
            })?
            .ok_or(RappBindingError::WrongPhase)
    }

    /// Answer a batch once every document is signed, with exactly those
    /// signatures.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, a batch with documents left, or
    /// the wrong protocol phase.
    pub fn complete_batch(
        &self,
        operation_id: Vec<u8>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let operation_id = decode_operation_id(&operation_id)?;
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime,
                engine,
                live_request,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let dispatch = engine
                .complete_batch(operation_id)
                .map_err(|_| RappBindingError::WrongPhase)?;
            let action = proxy_dispatch(runtime, engine, live_request.as_ref(), dispatch);
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }
}

impl RappOperationBridge {
    fn finish_failure(
        &self,
        operation_id: &[u8],
        failure: ProxyFailure,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let operation_id = decode_operation_id(operation_id)?;
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime,
                engine,
                live_request,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let dispatch = engine
                .finish_failure(operation_id, failure)
                .map_err(|_| RappBindingError::WrongPhase)?;
            let action = proxy_dispatch(runtime, engine, live_request.as_ref(), dispatch);
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }

    fn complete(
        &self,
        operation_id: &[u8],
        result: CardOperationResult,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let operation_id = decode_operation_id(operation_id)?;
        self.serving(|| {
            let mut state = self.lock_state()?;
            let OperationBridgeState::Proxy {
                runtime,
                engine,
                live_request,
            } = &mut *state
            else {
                return Err(RappBindingError::WrongPhase);
            };
            let dispatch = engine
                .finish_completed(
                    operation_id,
                    OperationResultMessage::completed(operation_id, &result),
                )
                .map_err(|_| RappBindingError::WrongPhase)?;
            let action = proxy_dispatch(runtime, engine, live_request.as_ref(), dispatch);
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        })
    }
}
