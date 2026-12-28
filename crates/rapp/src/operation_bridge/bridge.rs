// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Core [`RappOperationBridge`] state, constructors, frame dispatch, liveness,
//! and session closing.

use std::sync::{Arc, Mutex, MutexGuard};

use super::{
    EndedOperation, RappBridgeAction, RappBridgeActionKind, RappCloseReason,
    dispatch::{
        RuntimeFrame, close_down, proxy_dispatch, receive_runtime, requester_dispatch,
        require_lifetime, violation_notice,
    },
};
use crate::{
    BinaryFrame, DisplayName, EndpointRole, EstablishedSessionRuntime, OperationRequest,
    OperationViolation, PingChallenge, ProfileName, ProxyDispatch, ProxyEngineError,
    ProxyOperationEngine, RequesterEngineError, RequesterOperationEngine, RequesterSessionEnd,
    RuntimePoll, RuntimeReceive, SecurityOutcome, TypedMessage,
    bindings::{RappBindingError, RappPairRecord, RappPairVault, RappSessionBridge, fixed_array},
};

pub(super) enum OperationBridgeState {
    /// The session sent its close and waits for the peer's echo (RAPP
    /// section 7.1 item 7); its operations ended.
    Closing {
        runtime: EstablishedSessionRuntime,
    },
    Requester {
        runtime: EstablishedSessionRuntime,
        engine: RequesterOperationEngine,
        granted_profiles: Vec<ProfileName>,
    },
    Proxy {
        runtime: EstablishedSessionRuntime,
        engine: ProxyOperationEngine,
        live_request: Option<OperationRequest>,
    },
    Closed,
}

/// One established RAPP session with closed operation dispatch.
///
/// Every call that serves the session, the liveness poll included, first
/// consults the pairing: once the record is revoked the call does nothing it
/// was asked and returns the sealed `pairing_revoked` close to send instead
/// (RAPP section 4.6).
#[allow(
    missing_debug_implementations,
    reason = "state holds session keys and credential-bearing engines; no formatted view exists"
)]
#[derive(uniffi::Object)]
pub struct RappOperationBridge {
    pub(super) state: Mutex<OperationBridgeState>,
    role: EndpointRole,
    /// The vault the pair record is stored in, for the requester's name
    /// its `session.hello` carries (RAPP section 4.3 item 4).
    vault: Arc<dyn RappPairVault>,
    pub(super) maximum_lifetime_ms: u64,
    /// The pairing the session belongs to; a revoked one serves nothing
    /// (RAPP section 4.6).
    pub(super) pair: Arc<RappPairRecord>,
}

#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
impl RappOperationBridge {
    /// Take the established session as the requester.
    ///
    /// # Errors
    /// [`RappBindingError`] on a zero lifetime or a session that is not
    /// established.
    #[uniffi::constructor]
    pub fn begin_requester(
        session: Arc<RappSessionBridge>,
        maximum_lifetime_ms: u64,
        now_ms: u64,
    ) -> Result<Arc<Self>, RappBindingError> {
        require_lifetime(maximum_lifetime_ms)?;
        let (endpoint, granted_profiles, pair, vault) = session.take_established()?;
        Ok(Arc::new(Self {
            role: EndpointRole::Requester,
            vault,
            state: Mutex::new(OperationBridgeState::Requester {
                runtime: EstablishedSessionRuntime::new(endpoint, now_ms),
                engine: RequesterOperationEngine::new(),
                granted_profiles,
            }),
            maximum_lifetime_ms,
            pair,
        }))
    }

    /// Take the established session as the custodian. Report the card with
    /// [`Self::report_card_status`] right after, so `card.status` follows
    /// `session.ready` (RAPP section 8.4) without waiting for the
    /// requester's `session.hello`. The session admits the requester's
    /// `session.hello` as its first message, or a `pairing_revoked` close in
    /// its place; anything else first closes it as a protocol violation,
    /// so no operation starts before the requester named itself (section
    /// 7.1 item 6).
    ///
    /// # Errors
    /// [`RappBindingError`] on a zero lifetime or a session that is not
    /// established.
    #[uniffi::constructor]
    pub fn begin_proxy(
        session: Arc<RappSessionBridge>,
        maximum_lifetime_ms: u64,
        now_ms: u64,
    ) -> Result<Arc<Self>, RappBindingError> {
        require_lifetime(maximum_lifetime_ms)?;
        let (endpoint, granted_profiles, pair, vault) = session.take_established()?;
        Ok(Arc::new(Self {
            role: EndpointRole::Proxy,
            vault,
            state: Mutex::new(OperationBridgeState::Proxy {
                runtime: EstablishedSessionRuntime::new(endpoint, now_ms),
                engine: ProxyOperationEngine::new(granted_profiles),
                live_request: None,
            }),
            maximum_lifetime_ms,
            pair,
        }))
    }

    /// Decrypt, authenticate, schema-check, and dispatch one opaque frame.
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid input, a protocol failure, or a
    /// poisoned local state.
    pub fn receive_frame(
        &self,
        bytes: Vec<u8>,
        now_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        if let Some(action) = self.receive_while_closing(&frame, now_ms)? {
            return Ok(action);
        }
        let mut requester_name = None;
        let action = self.ending_from_peer(self.serving(|| {
            let mut state = self.lock_state()?;
            let action = match &mut *state {
                OperationBridgeState::Requester {
                    runtime, engine, ..
                } => {
                    let message = match receive_runtime(runtime, &frame, now_ms)? {
                        RuntimeFrame::Message(message) => message,
                        RuntimeFrame::Action(action) => return Ok(action),
                        RuntimeFrame::Closed(action) => {
                            let ended = close_down(&mut state);
                            return Ok(action.ending(ended));
                        }
                    };
                    match engine.receive(now_ms, message) {
                        Ok(dispatch) => {
                            let mut action = requester_dispatch(dispatch);
                            if let Some(id) = engine.withdrawn_operation() {
                                action.operation_id = Some(id.as_bytes().to_vec());
                            }
                            action
                        }
                        Err(RequesterEngineError::AuthenticatedProtocolViolation(violation)) => {
                            let notice = violation_notice(runtime.close_for_operation_violation(
                                OperationViolation::Requester(violation),
                            ));
                            let ended = close_down(&mut state);
                            return Ok(RappBridgeAction::violation_closed(notice).ending(ended));
                        }
                        Err(_) => return Err(RappBindingError::LocalStateFailure),
                    }
                }
                OperationBridgeState::Proxy {
                    runtime,
                    engine,
                    live_request,
                } => {
                    let message = match receive_runtime(runtime, &frame, now_ms)? {
                        RuntimeFrame::Message(message) => message,
                        RuntimeFrame::Action(action) => return Ok(action),
                        RuntimeFrame::Closed(action) => {
                            let ended = close_down(&mut state);
                            return Ok(action.ending(ended));
                        }
                    };
                    if let TypedMessage::SessionHello(hello) = message {
                        requester_name = Some(hello.display_name);
                        return Ok(RappBridgeAction::simple(RappBridgeActionKind::PeerNamed));
                    }
                    let incoming = match &message {
                        TypedMessage::OperationRequest(request) => Some(request.clone()),
                        _ => None,
                    };
                    let dispatch = match engine.receive(message) {
                        Ok(dispatch) => dispatch,
                        Err(ProxyEngineError::AuthenticatedProtocolViolation(violation)) => {
                            let notice = violation_notice(runtime.close_for_operation_violation(
                                OperationViolation::Proxy(violation),
                            ));
                            let ended = close_down(&mut state);
                            return Ok(RappBridgeAction::violation_closed(notice).ending(ended));
                        }
                        Err(_) => return Err(RappBindingError::LocalStateFailure),
                    };
                    if matches!(dispatch, ProxyDispatch::InspectPrerequisites(_)) {
                        *live_request = incoming;
                    }
                    proxy_dispatch(runtime, engine, live_request.as_ref(), dispatch)
                }
                OperationBridgeState::Closing { .. } | OperationBridgeState::Closed => {
                    return Err(RappBindingError::WrongPhase);
                }
            };
            if action.kind == RappBridgeActionKind::SessionClosed {
                *state = OperationBridgeState::Closed;
            }
            drop(state);
            Ok(action)
        }))?;
        match requester_name {
            Some(name) if action.kind == RappBridgeActionKind::PeerNamed => self.peer_named(&name),
            _ => Ok(action),
        }
    }

    /// Advance liveness with the platform's monotonic time and CSPRNG
    /// challenge bytes: a ping after 5 seconds of silence, the session's end
    /// after 30 (RAPP section 8.3).
    ///
    /// # Errors
    /// [`RappBindingError`] on invalid challenge bytes or a protocol failure.
    pub fn poll_liveness(
        &self,
        now_ms: u64,
        challenge: Vec<u8>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let challenge = PingChallenge::reconstruct(fixed_array(challenge)?);
        if matches!(&*self.lock_state()?, OperationBridgeState::Closing { .. }) {
            return Ok(RappBridgeAction::simple(RappBridgeActionKind::NoAction));
        }
        self.ending_from_peer(self.serving(|| {
            let mut state = self.lock_state()?;
            if let OperationBridgeState::Requester { engine, .. } = &*state
                && engine.travel_expired(now_ms)
            {
                return Ok(RappBridgeAction::session_closed(close_down(&mut state)));
            }
            let decision = match &mut *state {
                OperationBridgeState::Requester { runtime, .. }
                | OperationBridgeState::Proxy { runtime, .. } => runtime
                    .poll(now_ms, challenge)
                    .map_err(|_| RappBindingError::ProtocolFailure)?,
                OperationBridgeState::Closing { .. } => {
                    return Ok(RappBridgeAction::simple(RappBridgeActionKind::NoAction));
                }
                OperationBridgeState::Closed => {
                    return Ok(RappBridgeAction::session_closed(EndedOperation::default()));
                }
            };
            let action = match decision {
                RuntimePoll::NoAction => RappBridgeAction::simple(RappBridgeActionKind::NoAction),
                RuntimePoll::Send(frame) => RappBridgeAction::send(None, frame),
                RuntimePoll::SessionClosed(_) | RuntimePoll::AlreadyClosed => {
                    RappBridgeAction::session_closed(close_down(&mut state))
                }
            };
            drop(state);
            Ok(action)
        }))
    }

    /// Close the session; every operation of it is over and the pairing
    /// stays.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] on a poisoned local state.
    pub fn close_session(&self) -> Result<RappBridgeAction, RappBindingError> {
        let mut state = self.lock_state()?;
        match &mut *state {
            OperationBridgeState::Requester { runtime, .. }
            | OperationBridgeState::Proxy { runtime, .. }
            | OperationBridgeState::Closing { runtime } => runtime.close_session(),
            OperationBridgeState::Closed => {}
        }
        let ended = close_down(&mut state);
        drop(state);
        Ok(RappBridgeAction::session_closed(ended))
    }

    /// Close the session with an authenticated `session.close` carrying
    /// `reason` and return the notice frame to deliver, with
    /// `awaits_close_echo` set: keep the link and feed what arrives to
    /// [`Self::receive_frame`] until it gives `CloseAcknowledged`, the
    /// peer's echo, or the wait of `rapp_quit_withdrawal_bound_ms()` ends,
    /// then drop the link (RAPP section 7.1 item 7). Every operation of the
    /// session is over at once. A session that is already closed, or whose
    /// close went out, yields `SessionClosed` without a frame; one that
    /// waits for its echo yields `NoAction` and keeps waiting. An endpoint
    /// that withdraws, custodian or requester, closes every open session with
    /// `ServiceWithdrawn` (RAPP section 4.5 items 3 and 8); an endpoint whose
    /// holder forgets the pairing closes its open session with
    /// `PairingRevoked` (best effort) and revokes the record immediately
    /// (section 4.6).
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] on a poisoned local state.
    pub fn close_with_reason(
        &self,
        reason: RappCloseReason,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let mut state = self.lock_state()?;
        if matches!(&*state, OperationBridgeState::Closing { .. }) {
            return Ok(RappBridgeAction::simple(RappBridgeActionKind::NoAction));
        }
        let sealed = match &mut *state {
            OperationBridgeState::Requester { runtime, .. }
            | OperationBridgeState::Proxy { runtime, .. } => {
                runtime.close_with_reason(reason.into()).ok()
            }
            OperationBridgeState::Closing { .. } | OperationBridgeState::Closed => None,
        };
        let ended = close_down(&mut state);
        drop(state);
        let closed = RappBridgeAction::session_closed(ended);
        Ok(match sealed {
            Some(frame) => RappBridgeAction {
                kind: RappBridgeActionKind::SendFrame,
                frame: Some(frame.into_bytes()),
                close_reason: Some(reason),
                close_session_after_send: true,
                awaits_close_echo: true,
                ..closed
            },
            None => closed,
        })
    }
}

impl RappOperationBridge {
    /// One frame while the session waits for the echo of its close (RAPP
    /// section 7.1 item 7), or `None` when it does not wait: the echo, or a
    /// close that crossed this one, gives `CloseAcknowledged`; anything else
    /// is ignored; a frame that fails authentication gives `SessionClosed`.
    fn receive_while_closing(
        &self,
        frame: &BinaryFrame,
        now_ms: u64,
    ) -> Result<Option<RappBridgeAction>, RappBindingError> {
        let mut state = self.lock_state()?;
        let OperationBridgeState::Closing { runtime } = &mut *state else {
            return Ok(None);
        };
        let received = match runtime.receive(frame, now_ms) {
            Ok(received) => received,
            Err(_) => RuntimeReceive::SessionClosed(SecurityOutcome {
                actions: Vec::new(),
            }),
        };
        let action = match received {
            RuntimeReceive::CloseAcknowledged { reason, crossing } => {
                let acknowledged = RappBridgeAction {
                    close_reason: Some(reason.into()),
                    ..RappBridgeAction::simple(RappBridgeActionKind::CloseAcknowledged)
                };
                if crossing && self.role == EndpointRole::Requester {
                    RappBridgeAction {
                        session_end: Some(
                            RequesterSessionEnd::of_received_close(Some(reason)).into(),
                        ),
                        ..acknowledged
                    }
                } else {
                    acknowledged
                }
            }
            RuntimeReceive::IgnoredWhileClosing => {
                drop(state);
                return Ok(Some(RappBridgeAction::simple(
                    RappBridgeActionKind::NoAction,
                )));
            }
            _ => RappBridgeAction::session_closed(EndedOperation::default()),
        };
        *state = OperationBridgeState::Closed;
        drop(state);
        Ok(Some(action))
    }

    /// On a requester, say how to treat a session that `action` ends: the
    /// path it came from received the close, detected the violation, or
    /// sent the requester's own revocation close.
    fn ending_from_peer(
        &self,
        action: Result<RappBridgeAction, RappBindingError>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        match self.role {
            EndpointRole::Requester => action.map(RappBridgeAction::with_requester_end),
            EndpointRole::Proxy => action,
        }
    }

    /// The requester named itself in `session.hello`: keep the name in the
    /// pair record. A store that fails keeps the old name and the session
    /// goes on (RAPP section 4.3 item 4).
    fn peer_named(&self, display_name: &DisplayName) -> Result<RappBridgeAction, RappBindingError> {
        // A refused store keeps the old name; the next session tries again.
        let _ = self
            .pair
            .record_peer_display_name(self.vault.as_ref(), display_name);
        Ok(RappBridgeAction {
            display_name: self.pair.peer_display_name().ok(),
            ..RappBridgeAction::simple(RappBridgeActionKind::PeerNamed)
        })
    }

    /// Serve one call while the pairing stays active. Once the record is
    /// revoked the session serves nothing and closes with `pairing_revoked`
    /// in place of the call (RAPP section 4.6); the returned action carries
    /// that close.
    pub(super) fn serving(
        &self,
        serve: impl FnOnce() -> Result<RappBridgeAction, RappBindingError>,
    ) -> Result<RappBridgeAction, RappBindingError> {
        match self.pair.serve_while_active(serve)? {
            Some(action) => Ok(action),
            None => self.close_with_reason(RappCloseReason::PairingRevoked),
        }
    }

    pub(super) fn lock_state(
        &self,
    ) -> Result<MutexGuard<'_, OperationBridgeState>, RappBindingError> {
        self.state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)
    }
}
