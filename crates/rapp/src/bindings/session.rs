// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(crate) enum SessionBridgeState {
    Handshake(Box<SessionHandshake>),
    Authentication(SessionAuthentication),
    Established(EstablishedEndpoint),
    Closed,
    Failed,
}

/// Opaque fresh Noise KK session lifecycle for one stored pairing.
#[allow(
    missing_debug_implementations,
    reason = "state holds handshake and session keys; no formatted view exists"
)]
#[derive(uniffi::Object)]
pub struct RappSessionBridge {
    pub(crate) state: Mutex<SessionBridgeState>,
    pair: Arc<RappPairRecord>,
    /// Where the pair record is stored, for the peer's name the session
    /// carries (RAPP §4.3 item 4).
    vault: Arc<dyn RappPairVault>,
    session_id: Mutex<Option<SessionId>>,
}

#[uniffi::export]
impl RappSessionBridge {
    /// Begin a requester session over the transport `transport_profile`
    /// only after a fresh local user action.
    ///
    /// # Errors
    /// [`RappBindingError`] on a revoked or absent pair, a role mismatch, an
    /// unregistered transport profile, or a handshake-construction failure.
    #[uniffi::constructor]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn begin_requester(
        pair: Arc<RappPairRecord>,
        vault: Arc<dyn RappPairVault>,
        transport_profile: String,
    ) -> Result<Arc<Self>, RappBindingError> {
        Self::begin_session(pair, vault, EndpointRole::Requester, &transport_profile)
    }

    /// Begin the proxy response to one incoming connection over the
    /// transport `transport_profile`.
    ///
    /// # Errors
    /// [`RappBindingError`] on a revoked or absent pair, a role mismatch, an
    /// unregistered transport profile, or a handshake-construction failure.
    #[uniffi::constructor]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "uniffi lowers exported arguments as owned values"
    )]
    pub fn begin_proxy(
        pair: Arc<RappPairRecord>,
        vault: Arc<dyn RappPairVault>,
        transport_profile: String,
    ) -> Result<Arc<Self>, RappBindingError> {
        Self::begin_session(pair, vault, EndpointRole::Proxy, &transport_profile)
    }

    /// Produce the next role-specific Noise KK frame.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase or a failed handshake.
    pub fn write_handshake_frame(&self) -> Result<Vec<u8>, RappBindingError> {
        let mut state = self.lock_state()?;
        let SessionBridgeState::Handshake(handshake) = &mut *state else {
            return Err(RappBindingError::WrongPhase);
        };
        let frame = handshake
            .write_message()
            .map(BinaryFrame::into_bytes)
            .map_err(|_| RappBindingError::ProtocolFailure);
        drop(state);
        frame
    }

    /// Consume the next role-specific Noise KK frame.
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase, an oversized frame, or a
    /// failed handshake.
    pub fn read_handshake_frame(&self, bytes: Vec<u8>) -> Result<(), RappBindingError> {
        let frame = BinaryFrame::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)?;
        let mut state = self.lock_state()?;
        let SessionBridgeState::Handshake(handshake) = &mut *state else {
            return Err(RappBindingError::WrongPhase);
        };
        let outcome = handshake
            .read_message(&frame)
            .map_err(|_| RappBindingError::ProtocolFailure);
        drop(state);
        outcome
    }

    /// Whether the two-message Noise KK exchange has completed.
    ///
    /// # Errors
    /// [`RappBindingError::WrongPhase`] outside the handshake phase.
    pub fn handshake_complete(&self) -> Result<bool, RappBindingError> {
        let state = self.lock_state()?;
        let SessionBridgeState::Handshake(handshake) = &*state else {
            return Err(RappBindingError::WrongPhase);
        };
        let complete = handshake.is_complete();
        drop(state);
        Ok(complete)
    }

    /// Enter `session.ready` authentication: the Custodian sends it, the
    /// Requester verifies it (RAPP §7.1 item 5).
    ///
    /// # Errors
    /// [`RappBindingError`] on the wrong phase or an incomplete handshake.
    pub fn enter_authentication(&self) -> Result<(), RappBindingError> {
        let mut state = self.lock_state()?;
        let previous = core::mem::replace(&mut *state, SessionBridgeState::Failed);
        let SessionBridgeState::Handshake(handshake) = previous else {
            return Err(RappBindingError::WrongPhase);
        };
        let authentication = handshake
            .into_authentication()
            .map_err(|_| RappBindingError::ProtocolFailure)?;
        *self
            .session_id
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)? = Some(authentication.session_id());
        *state = SessionBridgeState::Authentication(authentication);
        drop(state);
        Ok(())
    }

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
                crate::SessionError::RoleViolation | crate::SessionError::DuplicateReady => {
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
            Err(crate::SessionError::IntegrityFailure) => {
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
            crate::CloseEcho::Ignored => {
                return Ok(RappBridgeAction::simple(RappBridgeActionKind::NoAction));
            }
            crate::CloseEcho::Acknowledged { reason, crossing } => {
                let acknowledged = RappBridgeAction {
                    close_reason: Some(reason.into()),
                    ..RappBridgeAction::simple(RappBridgeActionKind::CloseAcknowledged)
                };
                if crossing && requester {
                    RappBridgeAction {
                        session_end: Some(
                            crate::RequesterSessionEnd::of_received_close(Some(reason)).into(),
                        ),
                        ..acknowledged
                    }
                } else {
                    acknowledged
                }
            }
            crate::CloseEcho::Closed => RappBridgeAction::session_closed(EndedOperation::default()),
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

    /// Whether `session.ready` produced a healthy session.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] when the lock is poisoned.
    pub fn is_established(&self) -> Result<bool, RappBindingError> {
        let state = self.lock_state()?;
        Ok(matches!(&*state, SessionBridgeState::Established(_)))
    }

    /// Close only the ephemeral session while retaining the pairing.
    ///
    /// # Errors
    /// [`RappBindingError::LocalStateFailure`] when the lock is poisoned.
    pub fn close_session(&self) -> Result<(), RappBindingError> {
        let mut state = self.lock_state()?;
        if let SessionBridgeState::Established(endpoint) = &mut *state {
            endpoint.close_session();
        }
        *state = SessionBridgeState::Closed;
        drop(state);
        Ok(())
    }
}

impl RappSessionBridge {
    fn begin_session(
        pair: Arc<RappPairRecord>,
        vault: Arc<dyn RappPairVault>,
        role: EndpointRole,
        transport_profile: &str,
    ) -> Result<Arc<Self>, RappBindingError> {
        let transport =
            TransportProfile::parse(transport_profile).ok_or(RappBindingError::InvalidInput)?;
        let pair_guard = pair
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        let pair_record = pair_guard.as_ref().ok_or(RappBindingError::PairNotFound)?;
        if pair_record.role() != role {
            return Err(RappBindingError::InvalidInput);
        }
        if vault
            .is_revoked(pair_record.pair_id().as_bytes().to_vec())
            .map_err(|_| RappBindingError::LocalStateFailure)?
        {
            return Err(RappBindingError::PairNotFound);
        }
        let handshake = match role {
            EndpointRole::Requester => SessionHandshake::begin_requester(
                pair_record,
                transport,
                ExplicitUserIntent::record(),
            ),
            EndpointRole::Proxy => SessionHandshake::begin_proxy(pair_record, transport),
        }
        .map_err(|error| match error {
            crate::SessionError::StorageUnconfirmed => RappBindingError::StorageUnconfirmed,
            _ => RappBindingError::ProtocolFailure,
        })?;
        drop(pair_guard);
        Ok(Arc::new(Self {
            state: Mutex::new(SessionBridgeState::Handshake(Box::new(handshake))),
            pair,
            vault,
            session_id: Mutex::new(None),
        }))
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, SessionBridgeState>, RappBindingError> {
        self.state
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)
    }

    /// The pair record, held: [`RappBindingError::WrongPhase`] once it is
    /// revoked. Holding it across a step on the session state (always taken
    /// after it) keeps a revoke from landing in that step.
    fn active_record(&self) -> Result<MutexGuard<'_, Option<PairRecord>>, RappBindingError> {
        let record = self
            .pair
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?;
        if record.is_some() {
            Ok(record)
        } else {
            Err(RappBindingError::WrongPhase)
        }
    }

    /// Hand the established endpoint to an operation bridge, with the
    /// profiles the pairing serves and the record the bridge consults
    /// before it serves anything.
    #[allow(
        clippy::type_complexity,
        reason = "the four parts an operation bridge takes over, handed over once"
    )]
    pub(crate) fn take_established(
        &self,
    ) -> Result<
        (
            EstablishedEndpoint,
            Vec<ProfileName>,
            Arc<RappPairRecord>,
            Arc<dyn RappPairVault>,
        ),
        RappBindingError,
    > {
        let mut state = self.lock_state()?;
        let previous = core::mem::replace(&mut *state, SessionBridgeState::Closed);
        let endpoint = match previous {
            SessionBridgeState::Established(endpoint) => endpoint,
            previous => {
                *state = previous;
                return Err(RappBindingError::WrongPhase);
            }
        };
        drop(state);
        let profiles = self
            .pair
            .record
            .lock()
            .map_err(|_| RappBindingError::LocalStateFailure)?
            .as_ref()
            .ok_or(RappBindingError::PairNotFound)?
            .profiles()
            .to_vec();
        Ok((
            endpoint,
            profiles,
            Arc::clone(&self.pair),
            Arc::clone(&self.vault),
        ))
    }
}

pub(crate) fn fixed_array<const SIZE: usize>(
    bytes: Vec<u8>,
) -> Result<[u8; SIZE], RappBindingError> {
    bytes.try_into().map_err(|_| RappBindingError::InvalidInput)
}

pub(super) fn parse_profiles(names: Vec<String>) -> Result<Vec<ProfileName>, RappBindingError> {
    names
        .into_iter()
        .map(|name| ProfileName::parse(&name).ok_or(RappBindingError::InvalidInput))
        .collect()
}

pub(super) fn pair_metadata(record: &PairRecord) -> RappPairMetadata {
    RappPairMetadata {
        pair_id: record.pair_id().as_bytes().to_vec(),
        role: record.role().into(),
        profiles: record
            .profiles()
            .iter()
            .map(|profile| profile.as_str().to_owned())
            .collect(),
        peer_display_name: record.peer_display_name().as_str().to_owned(),
        created_at_ms: record.created_at_ms(),
        storage_confirmed: record.is_storage_confirmed(),
    }
}

/// A display name handed in by the platform: its own, or one it keeps.
pub(super) fn display_name_input(text: String) -> Result<DisplayName, RappBindingError> {
    DisplayName::parse(text).map_err(|_| RappBindingError::InvalidInput)
}

pub(super) const fn store_error<E>(error: &crate::RecordStoreError<E>) -> RappBindingError {
    match error {
        crate::RecordStoreError::Encoding(_) => RappBindingError::ProtocolFailure,
        crate::RecordStoreError::Store(_) => RappBindingError::LocalStateFailure,
    }
}

pub(super) fn transport_profile(name: &str) -> Result<TransportProfile, RappBindingError> {
    TransportProfile::parse(name).ok_or(RappBindingError::InvalidInput)
}

/// Preamble frame payload the dialing proxy sends to reach the custodian's
/// active pairing offer on the transport profile `profile_name`.
///
/// # Errors
/// [`RappBindingError::InvalidInput`] on an unregistered profile name.
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
pub fn rapp_pairing_preamble(profile_name: String) -> Result<Vec<u8>, RappBindingError> {
    RoutingPreamble::Pairing
        .encode(transport_profile(&profile_name)?)
        .map_err(|_| RappBindingError::ProtocolFailure)
}

/// The wait a custodian's `pairing-busy` asks for, in milliseconds (RAPP
/// v26.11.8 §4.2, "PairingBusy Schema"): read from the bootstrap answer
/// or the frame in place of CPace step 2 after a call returned
/// [`RappBindingError::CustodianBusy`], for [`RappPairingCandidates::busy`].
///
/// # Errors
/// [`RappBindingError::InvalidInput`] when `answer` is not a valid
/// `pairing-busy`.
#[uniffi::export]
#[allow(
    clippy::needless_pass_by_value,
    reason = "uniffi lowers exported arguments as owned values"
)]
pub fn rapp_pairing_busy_retry_after_ms(answer: Vec<u8>) -> Result<u64, RappBindingError> {
    PairingBusy::from_cbor(&answer)
        .map(PairingBusy::retry_after_ms)
        .map_err(|_| RappBindingError::InvalidInput)
}

/// Registered stream transport profile name.
#[uniffi::export]
#[must_use]
pub fn rapp_stream_profile_name() -> String {
    STREAM_PROFILE.to_owned()
}

/// How long a requester that quits waits for its `service_withdrawn` closes
/// to leave before it exits (RAPP v26.11.8 section 4.5 item 8), and one
/// whose user forgot a pairing waits for the echo of its `pairing_revoked`
/// close (section 4.6 item 6).
#[uniffi::export]
#[must_use]
pub const fn rapp_quit_withdrawal_bound_ms() -> u64 {
    crate::QUIT_WITHDRAWAL_BOUND_MS
}

/// How long a requester redials after a loss of the session, counted from
/// the loss or from the first failed dial since the custodian last
/// appeared (RAPP v26.11.8 section 8.3 item 3). It equals the identity
/// offer grace of section 8.4 item 3.
#[uniffi::export]
#[must_use]
pub const fn rapp_redial_window_ms() -> u64 {
    crate::REDIAL_WINDOW_MS
}

/// Most UTF-8 bytes a display name or platform description carries (RAPP
/// v26.11.8 section 7.1).
#[uniffi::export]
#[must_use]
pub const fn rapp_display_name_max_bytes() -> u64 {
    crate::DISPLAY_NAME_MAX_BYTES as u64
}

/// A fresh random service instance name, `refineid-` and eight lowercase
/// hexadecimal digits, for every registration of the stream service
/// (hierarchy specification section 4.2): turning remote access on, a
/// launch with it on, the operating system restoring the listener, and the
/// re-announcement once a card is back after `card_unavailable` closes
/// (RAPP v26.11.8 section 8.4 item 5).
///
/// # Errors
/// [`RappBindingError::LocalStateFailure`] when the random source fails.
#[uniffi::export]
pub fn rapp_fresh_instance_name() -> Result<String, RappBindingError> {
    let name = crate::fresh_instance_name(|bytes| {
        getrandom::fill(bytes).map_err(|_| crate::RandomUnavailable)
    })
    .map_err(|_| RappBindingError::LocalStateFailure)?;
    String::from_utf8(name.as_bytes().to_vec()).map_err(|_| RappBindingError::ProtocolFailure)
}
