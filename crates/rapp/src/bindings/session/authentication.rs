// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::bindings::RappBindingError;
use crate::operation_bridge::{EndedOperation, RappBridgeAction, RappBridgeActionKind};
use crate::{
    BinaryFrame, CloseEcho, EndpointRole, ReadyOutcome, RequesterSessionEnd, SessionError,
};

use super::helpers::{display_name_input, fixed_array};
use super::{RappSessionBridge, SessionBridgeState};

#[uniffi::export]
impl RappSessionBridge {
    /// The Custodian's `session.ready`: the exact session parameters with a
    /// platform-CSPRNG nonce and the Custodian's current `display_name`
    /// (RAPP §4.3 item 4). Then call [`Self::enter_established`].
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on a wrong-size nonce or a blank
    /// or over-long name, and [`RappBindingError`] on the wrong phase, a
    /// Requester, a revoked record, or a second ready.
    pub fn send_ready(
        &self,
        nonce: Vec<u8>,
        display_name: String,
    ) -> Result<Vec<u8>, RappBindingError> {
        let nonce = fixed_array(nonce)?;
        let display_name = display_name_input(display_name)?;
        let record = self.active_record()?;
        let mut state = self.lock_state()?;
        let SessionBridgeState::Authentication(authentication) = &mut *state else {
            return Err(RappBindingError::WrongPhase);
        };
        let frame = authentication
            .send_ready(nonce, &display_name)
            .map(BinaryFrame::into_bytes)
            .map_err(|error| match error {
                SessionError::RoleViolation | SessionError::DuplicateReady => {
                    RappBindingError::WrongPhase
                }
                _ => RappBindingError::ProtocolFailure,
            });
        drop(state);
        drop(record);
        frame
    }

    /// The Requester reads the Custodian's first message (RAPP §7.1 items 5
    /// and 6) and answers a verified `session.ready` with `session.hello`
    /// carrying its own current `display_name`:
    ///
    /// - `SendFrame` without `close_session_after_send`: `session.ready`
    ///   verified. The Custodian's name is kept in the pair record (a
    ///   store that fails keeps the old one; §4.3 item 4) and is in
    ///   `display_name`. Deliver `frame`, the `session.hello`, as the
    ///   session's first message, before any other frame of the session,
    ///   a liveness ping included, then call [`Self::enter_established`].
    /// - `SessionClosed`: a frame failed authentication, or the
    ///   Custodian's close could not be echoed, with its reason in
    ///   `close_reason`; `session_end` says how to treat it (§4.5 item 6).
    /// - `SendFrame` with `close_session_after_send` and
    ///   `awaits_close_echo`: the message violated the protocol, a missing,
    ///   blank or over-long name included; deliver the sealed
    ///   `protocol_violation` close, wait for its echo with
    ///   [`Self::receive_close_echo`], then drop the link. `session_end` is
    ///   `Violation`.
    /// - `SendFrame` with `close_session_after_send` alone: the Custodian
    ///   closed the session in place of `session.ready`, reason in
    ///   `close_reason`; deliver the echo, drop the link, and treat the end
    ///   as `session_end` says.
    ///
    /// The pairing stays in every case but a received `PairingRevoked`.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on an oversized frame or a blank
    /// or over-long name, read before the frame, and [`RappBindingError`]
    /// on the wrong phase, a revoked record or a Custodian.
    pub fn receive_ready(
        &self,
        bytes: Vec<u8>,
        now_ms: u64,
        display_name: String,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        let display_name = display_name_input(display_name)?;
        // The record is held, then the state (the one lock order), from the
        // active check to the hello, so no revoke lands between them.
        let record = self.active_record()?;
        let mut state = self.lock_state()?;
        let SessionBridgeState::Authentication(authentication) = &mut *state else {
            return Err(RappBindingError::WrongPhase);
        };
        let action = match authentication.receive_ready(&frame, now_ms) {
            Ok(ReadyOutcome::Verified { custodian_name }) => {
                let hello = authentication
                    .send_hello(&display_name)
                    .map_err(|_| RappBindingError::ProtocolFailure);
                drop(state);
                drop(record);
                let hello = hello?;
                // A refused store keeps the old name; the next session tries again.
                let _ = self
                    .pair
                    .record_peer_display_name(self.vault.as_ref(), &custodian_name);
                return Ok(RappBridgeAction {
                    kind: RappBridgeActionKind::SendFrame,
                    frame: Some(hello.into_bytes()),
                    display_name: self.pair.peer_display_name().ok(),
                    ..RappBridgeAction::simple(RappBridgeActionKind::SendFrame)
                });
            }
            Ok(ReadyOutcome::PeerClosed { reason, echo }) => {
                RappBridgeAction::peer_closed(reason.into(), echo)
            }
            Ok(ReadyOutcome::ViolationClosed { notice, .. }) => {
                let action = RappBridgeAction::violation_closed(notice);
                if !action.awaits_close_echo {
                    *state = SessionBridgeState::Closed;
                }
                drop(state);
                drop(record);
                return Ok(action.with_requester_end());
            }
            Err(SessionError::IntegrityFailure) => {
                RappBridgeAction::session_closed(EndedOperation::default())
            }
            Err(_) => return Err(RappBindingError::WrongPhase),
        };
        *state = SessionBridgeState::Closed;
        drop(state);
        drop(record);
        Ok(action.with_requester_end())
    }

    /// One frame from the peer after this endpoint's close went out before
    /// the session was established, such as the `protocol_violation` close
    /// [`Self::receive_ready`] gave (RAPP §7.1 item 7):
    ///
    /// - `CloseAcknowledged`: the peer's echo arrived, or a close with
    ///   another reason crossed this one, in `close_reason`; drop the link.
    /// - `NoAction`: another message; it is ignored and the wait goes on.
    /// - `SessionClosed`: a frame failed authentication; drop the link.
    ///
    /// # Errors
    /// [`RappBindingError::InvalidInput`] on an oversized frame, and
    /// [`RappBindingError::WrongPhase`] when no close of this session awaits
    /// its echo.
    pub fn receive_close_echo(
        &self,
        bytes: Vec<u8>,
        now_ms: u64,
    ) -> Result<RappBridgeAction, RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        // Acquire `record` before `state` to match the bridge lock order
        // (`record -> state`) and prevent lock-order inversion deadlocks.
        let requester = self
            .pair
            .with_record(|record| Ok(record.role() == EndpointRole::Requester))
            .unwrap_or(false);
        let mut state = self.lock_state()?;
        let SessionBridgeState::Authentication(authentication) = &mut *state else {
            return Err(RappBindingError::WrongPhase);
        };
        let action = match authentication
            .receive_close_echo(&frame, now_ms)
            .map_err(|_| RappBindingError::WrongPhase)?
        {
            CloseEcho::Ignored => {
                return Ok(RappBridgeAction::simple(RappBridgeActionKind::NoAction));
            }
            CloseEcho::Acknowledged { reason, crossing } => {
                let acknowledged = RappBridgeAction {
                    close_reason: Some(reason.into()),
                    ..RappBridgeAction::simple(RappBridgeActionKind::CloseAcknowledged)
                };
                if crossing && requester {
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
            CloseEcho::Closed => RappBridgeAction::session_closed(EndedOperation::default()),
        };
        *state = SessionBridgeState::Closed;
        drop(state);
        Ok(action)
    }

    /// Promote the authenticated channel to healthy established use once the
    /// Custodian sent `session.ready`, or the Requester verified it and its
    /// `session.hello` was produced by [`Self::receive_ready`].
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, a revoked record, or a
    /// ready not yet sent or verified.
    pub fn enter_established(&self) -> Result<(), RappBindingError> {
        let record = self.active_record()?;
        let mut state = self.lock_state()?;
        let previous = core::mem::replace(&mut *state, SessionBridgeState::Failed);
        let SessionBridgeState::Authentication(authentication) = previous else {
            return Err(RappBindingError::WrongPhase);
        };
        let endpoint = authentication
            .into_established()
            .map_err(|_| RappBindingError::ProtocolFailure)?;
        *state = SessionBridgeState::Established(endpoint);
        drop(state);
        drop(record);
        Ok(())
    }
}
