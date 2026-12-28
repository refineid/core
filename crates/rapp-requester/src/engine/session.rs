// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Session establishment, card-status waiting, servicing, and deliberate
//! disconnect or revocation.

use std::time::{Duration, Instant};

use refineid_rapp::{
    CloseEcho, EstablishedSessionRuntime, ExplicitUserIntent, PairingState, ReadyOutcome,
    RequesterOperationEngine, SessionAuthentication, SessionHandshake, TransportProfile,
};

use crate::ids::PairId;
use crate::message::CloseReason;
use crate::store::PairingStore;
use crate::transport::{BinaryFrame, FrameTransport, TransportError};

use super::Requester;
use super::session_types::{CLOSE_ECHO_WAIT, Session, SessionEnd, SessionError};

impl<Store: PairingStore> Requester<Store> {
    /// Opens a session to a paired custodian over a connected transport:
    /// the `Noise_KK` handshake, then the custodian's `session.ready`,
    /// verified against the local view (section 7.1 item 5).
    ///
    /// A custodian that revoked the pairing closes with `pairing_revoked`
    /// in place of `session.ready`; the pairing is then revoked here at
    /// once (section 4.6 item 4).
    ///
    /// # Errors
    /// [`SessionError`] on an unknown or unusable pairing, a failed
    /// handshake, a peer close, a protocol violation, or transport loss;
    /// [`SessionError::WithdrawnHere`] once this computer withdrew, the
    /// connection closed without a notice.
    pub fn connect<Transport: FrameTransport>(
        &mut self,
        pair_id: PairId,
        mut transport: Transport,
    ) -> Result<Session<Transport>, SessionError> {
        if self.withdrawn() {
            return Err(SessionError::WithdrawnHere);
        }
        let record = self
            .store
            .get(pair_id)
            .map_err(|_| SessionError::UnknownPairing)?;
        if record.state() != PairingState::PairedDisconnected {
            return Err(SessionError::NotPaired(record.state()));
        }
        let granted_profiles = record.pairing().profiles().to_vec();
        let mut authentication = self.authenticate(pair_id, &mut transport)?;
        let first = transport.receive_frame().map_err(SessionError::Transport)?;
        let first = BinaryFrame::reconstruct(first)
            .map_err(|_| SessionError::Transport(TransportError::Failed))?;
        let custodian_name =
            match authentication.receive_ready(&first, crate::clock::unix_time_ms()) {
                Ok(ReadyOutcome::Verified { custodian_name }) => custodian_name,
                Ok(ReadyOutcome::PeerClosed { reason, echo }) => {
                    if let Some(echo) = echo {
                        let _ = transport.send_frame(echo.as_bytes());
                    }
                    self.apply_peer_close_reason(pair_id, reason);
                    return Err(SessionError::ClosedByPeer(reason));
                }
                Ok(ReadyOutcome::ViolationClosed { notice, .. }) => {
                    if let Some(notice) = notice
                        && transport.send_frame(notice.as_bytes()).is_ok()
                    {
                        let crossing = await_close_echo(
                            &mut authentication,
                            &mut transport,
                            Instant::now() + CLOSE_ECHO_WAIT,
                        );
                        if let Some(reason) = crossing {
                            self.apply_peer_close_reason(pair_id, reason);
                        }
                    }
                    return Err(SessionError::Violation);
                }
                Err(refineid_rapp::SessionError::IntegrityFailure) => {
                    return Err(SessionError::Transport(TransportError::Failed));
                }
                Err(_) => return Err(SessionError::EngineFault),
            };
        // The phone's current name replaces the stored one; a store that
        // refuses keeps the old name, and the next session tries again
        // (section 4.3 item 4).
        let _ = self.store.rename_peer(pair_id, &custodian_name);
        let hello = authentication
            .send_hello(&self.config.display_name)
            .map_err(|_| SessionError::EngineFault)?;
        transport
            .send_frame(hello.as_bytes())
            .map_err(SessionError::Transport)?;
        let endpoint = authentication
            .into_established()
            .map_err(|_| SessionError::EngineFault)?;
        let started = crate::clock::session_time();
        Ok(Session {
            transport,
            runtime: EstablishedSessionRuntime::new(endpoint, 0),
            operations: RequesterOperationEngine::new(),
            pair_id,
            granted_profiles,
            started,
            end: None,
            card: refineid_rapp::RequesterCard::default(),
        })
    }

    /// Runs the `Noise_KK` handshake for `pair_id` as initiator and enters
    /// the authentication phase. A handshake that fails changes nothing
    /// stored (section 10.1 item 1).
    fn authenticate<Transport: FrameTransport>(
        &mut self,
        pair_id: PairId,
        transport: &mut Transport,
    ) -> Result<SessionAuthentication, SessionError> {
        let profile =
            TransportProfile::parse(transport.profile()).ok_or(SessionError::EngineFault)?;
        let record = self
            .store
            .get(pair_id)
            .map_err(|_| SessionError::UnknownPairing)?;
        let mut handshake = SessionHandshake::begin_requester(
            record.pairing(),
            profile,
            ExplicitUserIntent::record(),
        )
        .map_err(|_| SessionError::EngineFault)?;

        let first = handshake
            .write_message()
            .map_err(|_| SessionError::EngineFault)?;
        transport
            .send_frame(first.as_bytes())
            .map_err(SessionError::Transport)?;

        let answer = transport.receive_frame().map_err(SessionError::Transport)?;
        let answer = BinaryFrame::reconstruct(answer)
            .map_err(|_| SessionError::Transport(TransportError::Failed))?;
        handshake
            .read_message(&answer)
            .map_err(|_| SessionError::HandshakeFailed)?;
        if !handshake.is_complete() {
            return Err(SessionError::EngineFault);
        }
        handshake
            .into_authentication()
            .map_err(|_| SessionError::EngineFault)
    }

    /// Serves an open session for `wait`: answers the custodian's pings,
    /// records its card reports, and keeps the liveness rule of section
    /// 8.3, a ping after five seconds of silence and the end after thirty.
    ///
    /// # Errors
    /// [`SessionError`] once the session ended: a peer close, a protocol
    /// violation, silence, or transport loss.
    pub fn service<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        wait: Duration,
    ) -> Result<(), SessionError> {
        let deadline = Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            self.pump(session, remaining)?;
        }
    }

    /// Waits up to `wait` for the custodian to report a card it can serve
    /// (section 8.4), serving the session meanwhile. Returns whether one
    /// was reported; a wait that runs out leaves the session open, so the
    /// caller decides whether to keep offering nothing or to close.
    ///
    /// # Errors
    /// As [`Self::service`].
    pub fn await_card_present<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        wait: Duration,
    ) -> Result<bool, SessionError> {
        self.await_card(session, wait, |session| {
            session.card_present() == Some(true)
        })
    }

    /// Waits up to `wait` for the custodian's first card report, present or
    /// absent, which it sends right after `session.ready` (section 8.4 item
    /// 1), serving the session meanwhile. Returns whether one arrived.
    ///
    /// # Errors
    /// As [`Self::service`].
    pub fn await_card_report<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        wait: Duration,
    ) -> Result<bool, SessionError> {
        self.await_card(session, wait, |session| session.card_status().is_some())
    }

    /// Serves `session` until `reported` holds of it or `wait` passes;
    /// whether it held.
    fn await_card<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        wait: Duration,
        reported: impl Fn(&Session<Transport>) -> bool,
    ) -> Result<bool, SessionError> {
        let deadline = Instant::now() + wait;
        loop {
            if reported(session) {
                return Ok(true);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            self.pump(session, remaining)?;
        }
    }

    /// Closes a session deliberately with `reason`; an ended session is
    /// left as it ended.
    pub fn disconnect<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        reason: CloseReason,
    ) {
        if session.end.is_some() {
            return;
        }
        let notice = session.runtime.close_with_reason(reason).ok();
        if let Some(crossing) = session.close_with(notice, SessionEnd::LocalClose).crossing {
            self.apply_peer_close_reason(session.pair_id, crossing);
        }
    }

    /// Tells the custodian on `session` that this computer forgot the
    /// pairing (best effort) and removes the pairing record and keys
    /// immediately (section 4.6).
    pub fn revoke_in_session<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
    ) {
        if session.end.is_none() {
            let notice = session
                .runtime
                .close_with_reason(CloseReason::PairingRevoked)
                .ok();
            let _ = session.close_with(notice, SessionEnd::LocalClose);
        }
        let _ = self.store.remove(session.pair_id);
    }
}

/// Reads the phone's frames on `authentication`, a session that sent its
/// close in place of `session.hello`, until the echo arrives or `deadline`
/// passes, ignoring everything but a close (section 7.1 item 7). Returns
/// the echo's reason, or `None` when no close arrived.
fn await_close_echo<Transport: FrameTransport>(
    authentication: &mut SessionAuthentication,
    transport: &mut Transport,
    deadline: Instant,
) -> Option<CloseReason> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || transport.set_receive_deadline(remaining).is_err() {
            return None;
        }
        let frame = BinaryFrame::reconstruct(transport.receive_frame().ok()?).ok()?;
        match authentication.receive_close_echo(&frame, crate::clock::unix_time_ms()) {
            Ok(CloseEcho::Acknowledged { reason, .. }) => return Some(reason),
            Ok(CloseEcho::Ignored) => {}
            Ok(CloseEcho::Closed) | Err(_) => return None,
        }
    }
}
