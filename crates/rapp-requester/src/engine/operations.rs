// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Operation admission, execution, runtime frame pumping, and liveness.

use std::time::Duration;

use refineid_rapp::{
    OperationRequest, OperationViolation, PingChallenge, ProfileName, RequesterDispatch,
    RequesterEngineError, RuntimePoll, RuntimeReceive,
};

use crate::ids::{OperationId, RandomIdExt};
use crate::message::{CloseReason, ResultError, ResultStatus};
use crate::operations::{CardOperation, CardOperationResult, OperationError};
use crate::store::PairingStore;
use crate::transport::{BinaryFrame, FrameTransport, TransportError};

use super::Requester;
use super::session_types::{Session, SessionEnd, SessionError};

/// How long one receive waits before the liveness clock is read again: a
/// ping is due five seconds into a silence (section 8.3), so it leaves
/// within one tick of that.
const LIVENESS_TICK: Duration = Duration::from_secs(1);

/// How many times a wait on an open session looks for this computer's
/// withdrawal within the quit bound.
const WITHDRAWAL_LOOKS_PER_BOUND: u64 = 4;

/// How long one receive waits before the withdrawal is looked at again:
/// the close of a requester that quits is written well within the quit
/// bound (section 4.5 item 8).
const WITHDRAWAL_POLL: Duration =
    Duration::from_millis(refineid_rapp::QUIT_WITHDRAWAL_BOUND_MS / WITHDRAWAL_LOOKS_PER_BOUND);

/// Why an operation call could not be admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    /// The session is not healthy.
    SessionNotHealthy,
    /// The profile is not in the granted set.
    ProfileNotGranted,
    /// Identifier generation failed.
    RandomUnavailable,
    /// The typed operation violated an invariant.
    Operation(OperationError),
    /// The session's operation engine refused the request: another
    /// operation is live, or the request failed its validation.
    Engine(RequesterEngineError),
}

impl core::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SessionNotHealthy => f.write_str("session is not healthy"),
            Self::ProfileNotGranted => f.write_str("profile is not in granted set"),
            Self::RandomUnavailable => f.write_str("cryptographic random is unavailable"),
            Self::Operation(e) => write!(f, "operation error: {e:?}"),
            Self::Engine(e) => write!(f, "operation refused: {e}"),
        }
    }
}

impl core::error::Error for AdmissionError {}

/// How a finished operation ended (RAPP v26.12.29 section 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationOutcome {
    /// The result arrived and answers the request.
    Completed(CardOperationResult),
    /// The phone rejected the operation with a section 10.3 error, in its
    /// `operation.result` or in an `error` refusing the request.
    Rejected(ResultError),
    /// The phone cancelled the operation before the card was commanded.
    Cancelled(ResultError),
    /// The session or signing selection ended before the result arrived; the operation ended
    /// with it (section 8.1 item 3).
    Lost,
    /// The phone's answer did not fit the operation: the session closed
    /// with `protocol_violation`, and the pairing stands.
    Refused,
}

impl<Store: PairingStore> Requester<Store> {
    /// Runs one typed operation to its outcome (section 8): the request
    /// goes out under a fresh identifier and the session is served until
    /// the result arrives or the session ends. Liveness bounds a phone
    /// that falls silent, a raised withdrawal ends the session and the
    /// operation with it, and the phone's own deadline bounds the rest.
    ///
    /// # Errors
    /// Returns [`AdmissionError`] when the session cannot carry the
    /// operation; a withdrawn engine closes the session unasked.
    pub fn execute<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        operation: &CardOperation,
        expires_after_ms: u64,
    ) -> Result<OperationOutcome, AdmissionError> {
        self.execute_admitted(
            session,
            operation,
            expires_after_ms,
            refineid_rapp::RequesterCard::begin,
            |_| true,
        )
    }

    /// Fetch the qualified leaf only after the user chose a document to sign.
    /// This path permits the phone to ask for a card presentation (section 8.4).
    ///
    /// # Errors
    /// Returns an admission error under the same conditions as [Self::execute].
    pub fn read_document_certificate<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        expires_after_ms: u64,
    ) -> Result<OperationOutcome, AdmissionError> {
        self.execute_admitted(
            session,
            &CardOperation::ReadCertificate {
                kind: refineid_rapp::CertificateKind::Signature,
            },
            expires_after_ms,
            refineid_rapp::RequesterCard::begin_document_read,
            |_| true,
        )
    }

    /// Run one explicit selection, checking cancellation on every poll
    /// (None) and each progress event (Some). Returning false discards
    /// everything and disconnects the session. A successful answer is
    /// [CardOperationResult::TravelDocument]. Bound image decoding and
    /// foreground lifetime remain the view's responsibility (§9.4).
    ///
    /// # Errors
    /// Admission requires the profile grant and current scanner report.
    pub fn read_travel_document<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        scan: refineid_rapp::TravelRequest,
        expires_after_ms: u64,
        keep_reading: impl FnMut(Option<refineid_rapp::ProgressEvent>) -> bool,
    ) -> Result<OperationOutcome, AdmissionError> {
        self.execute_admitted(
            session,
            &CardOperation::ReadTravelDocument(scan),
            expires_after_ms,
            refineid_rapp::RequesterCard::begin,
            keep_reading,
        )
    }

    fn execute_admitted<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        operation: &CardOperation,
        expires_after_ms: u64,
        admit: fn(
            &mut refineid_rapp::RequesterCard,
            &OperationRequest,
        ) -> Option<refineid_rapp::CardBinding>,
        mut keep_reading: impl FnMut(Option<refineid_rapp::ProgressEvent>) -> bool,
    ) -> Result<OperationOutcome, AdmissionError> {
        let profile: ProfileName = operation.required_profile();
        if self.withdrawn() {
            self.disconnect(session, CloseReason::ServiceWithdrawn);
        }
        if session.end.is_some() {
            return Err(AdmissionError::SessionNotHealthy);
        }
        if !session.granted_profiles.contains(&profile) {
            return Err(AdmissionError::ProfileNotGranted);
        }
        let signing = profile == ProfileName::DocumentSigning;
        if (signing || matches!(operation, CardOperation::ReadTravelDocument(_)))
            && self.await_card_report(session, LIVENESS_TICK).is_err()
        {
            return Ok(OperationOutcome::Lost);
        }
        if let CardOperation::ReadTravelDocument(scan) = operation {
            if !session.can_read_travel(*scan) {
                return Ok(OperationOutcome::Rejected(
                    if session.card_status().is_some_and(|s| s.travel) {
                        ResultError::CardError
                    } else {
                        ResultError::UnsupportedParameter
                    },
                ));
            }
            if !keep_reading(None) {
                return Ok(OperationOutcome::Lost);
            }
        }
        let operation_id = OperationId::random().map_err(|_| AdmissionError::RandomUnavailable)?;
        let request = OperationRequest::reconstruct(
            operation_id,
            profile,
            session.clock_ms(),
            expires_after_ms,
            operation.clone(),
        )
        .map_err(AdmissionError::Operation)?;
        // Keep the deadline through the last foreground callback, even after
        // the engine has consumed the terminal result.
        let travel_deadline = matches!(operation, CardOperation::ReadTravelDocument(_))
            .then(|| request.local_deadline_ms(refineid_rapp::DEFAULT_OPERATION_LIFETIME_MS))
            .transpose()
            .map_err(AdmissionError::Operation)?;
        let Some(binding) = admit(&mut session.card, &request) else {
            return Ok(OperationOutcome::Rejected(ResultError::CardError));
        };
        let message = session
            .operations
            .begin(request)
            .map_err(AdmissionError::Engine)?;
        let sent = session
            .runtime
            .endpoint_mut()
            .send(&message)
            .is_ok_and(|frame| session.transport.send_frame(frame.as_bytes()).is_ok());
        if !sent {
            session.finish(SessionEnd::TransportLoss);
            return Ok(OperationOutcome::Lost);
        }
        loop {
            let received = self.pump(session, LIVENESS_TICK);
            if let Some(deadline) = travel_deadline
                && let Ok(dispatch) = &received
            {
                let progress = match dispatch {
                    Some(RequesterDispatch::Progress { event, .. }) => Some(*event),
                    _ => None,
                };
                if !keep_reading(progress)
                    || session.clock_ms() > deadline
                    || matches!(dispatch, Some(RequesterDispatch::TravelInterrupted(_)))
                {
                    self.disconnect(session, CloseReason::UserDisconnect);
                    return Ok(OperationOutcome::Lost);
                }
                if self.withdrawn() {
                    self.disconnect(session, CloseReason::ServiceWithdrawn);
                    return Ok(OperationOutcome::Lost);
                }
            }
            match received {
                Ok(Some(RequesterDispatch::Completed { result, .. })) => {
                    if !session.card.complete(binding) {
                        // A command may have run. Never imply that retrying is safe.
                        return Ok(OperationOutcome::Lost);
                    }
                    return Ok(OperationOutcome::Completed(result));
                }
                Ok(Some(RequesterDispatch::Ended {
                    status: ResultStatus::Cancelled,
                    error,
                    ..
                })) => return Ok(OperationOutcome::Cancelled(error)),
                Ok(Some(
                    RequesterDispatch::Ended { error, .. }
                    | RequesterDispatch::Refused { error, .. },
                )) => return Ok(OperationOutcome::Rejected(error)),
                Ok(_) => {}
                Err(SessionError::Violation) => return Ok(OperationOutcome::Refused),
                Err(_) => return Ok(OperationOutcome::Lost),
            }
        }
    }

    /// Receives at most one frame within `wait`, after keeping the
    /// liveness rule. Pings, pongs, and card reports are handled here; the
    /// live operation's progress and end are returned. A raised withdrawal
    /// closes the session with `service_withdrawn` instead (section 4.5
    /// item 8).
    pub(super) fn pump<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        wait: Duration,
    ) -> Result<Option<RequesterDispatch>, SessionError> {
        if session.end.is_some() {
            return Err(SessionError::EngineFault);
        }
        if self.withdrawn() {
            self.disconnect(session, CloseReason::ServiceWithdrawn);
            return Err(SessionError::WithdrawnHere);
        }
        Self::keep_alive(session)?;
        if let Err(error) = session
            .transport
            .set_receive_deadline(wait.min(LIVENESS_TICK).min(WITHDRAWAL_POLL))
        {
            session.finish(SessionEnd::TransportLoss);
            return Err(SessionError::Transport(error));
        }
        let bytes = match session.transport.receive_frame() {
            Ok(bytes) => bytes,
            Err(TransportError::TimedOut) => return Ok(None),
            Err(error) => {
                session.finish(SessionEnd::TransportLoss);
                return Err(SessionError::Transport(error));
            }
        };
        let Ok(frame) = BinaryFrame::reconstruct(bytes) else {
            session.finish(SessionEnd::IntegrityFailure);
            return Err(SessionError::Transport(TransportError::Failed));
        };
        let now_ms = session.clock_ms();
        let received = match session.runtime.receive(&frame, now_ms) {
            Ok(received) => received,
            Err(_) => {
                session.finish(SessionEnd::IntegrityFailure);
                return Err(SessionError::Transport(TransportError::Failed));
            }
        };
        match received {
            RuntimeReceive::Send(pong) => {
                if let Err(error) = session.transport.send_frame(pong.as_bytes()) {
                    session.finish(SessionEnd::TransportLoss);
                    return Err(SessionError::Transport(error));
                }
                Ok(None)
            }
            RuntimeReceive::LivenessConfirmed | RuntimeReceive::IgnoredStalePong => Ok(None),
            RuntimeReceive::PeerClosed { reason, echo } => {
                if let Some(echo) = echo {
                    let _ = session.transport.send_frame(echo.as_bytes());
                }
                session.finish(SessionEnd::PeerClose(reason));
                self.apply_peer_close_reason(session.pair_id, reason);
                Err(SessionError::ClosedByPeer(reason))
            }
            RuntimeReceive::SessionClosed(_) => {
                session.finish(SessionEnd::IntegrityFailure);
                Err(SessionError::Transport(TransportError::Failed))
            }
            RuntimeReceive::ViolationClosed { notice, .. } => {
                self.close_for_violation(session, notice)
            }
            // This side waits for no echo outside a close it sent, and the
            // close it sent finished the session.
            RuntimeReceive::CloseAcknowledged { .. } | RuntimeReceive::IgnoredWhileClosing => {
                session.finish(SessionEnd::LocalClose);
                Err(SessionError::EngineFault)
            }
            RuntimeReceive::Message(message) => self.dispatch(session, message),
        }
    }

    /// Closes `session` for the phone's authenticated protocol violation
    /// with `notice`, the sealed `protocol_violation` close, and waits for
    /// its echo; the pairing stays (section 10.1 item 2).
    fn close_for_violation<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        notice: Option<BinaryFrame>,
    ) -> Result<Option<RequesterDispatch>, SessionError> {
        if let Some(crossing) = session.close_with(notice, SessionEnd::Violation).crossing {
            self.apply_peer_close_reason(session.pair_id, crossing);
        }
        Err(SessionError::Violation)
    }

    /// Hands one authenticated message to the session's operation engine.
    fn dispatch<Transport: FrameTransport>(
        &mut self,
        session: &mut Session<Transport>,
        message: refineid_rapp::TypedMessage,
    ) -> Result<Option<RequesterDispatch>, SessionError> {
        match session.operations.receive(session.clock_ms(), message) {
            Ok(RequesterDispatch::CardStatus(status)) => {
                session.card.report(status);
                Ok(None)
            }
            Ok(RequesterDispatch::Ignored(_) | RequesterDispatch::PeerError(_)) => Ok(None),
            Ok(RequesterDispatch::NotOperation(_)) => {
                let notice = session
                    .runtime
                    .close_with_reason(CloseReason::ProtocolViolation)
                    .ok();
                self.close_for_violation(session, notice)
            }
            Ok(dispatch) => Ok(Some(dispatch)),
            Err(RequesterEngineError::AuthenticatedProtocolViolation(violation)) => {
                let notice = match session
                    .runtime
                    .close_for_operation_violation(OperationViolation::Requester(violation))
                {
                    RuntimeReceive::ViolationClosed { notice, .. } => notice,
                    _ => None,
                };
                self.close_for_violation(session, notice)
            }
            Err(_) => {
                session.finish(SessionEnd::Violation);
                Err(SessionError::EngineFault)
            }
        }
    }

    /// Advances the session's liveness clock: a ping after five seconds of
    /// silence, the end after thirty (section 8.3).
    fn keep_alive<Transport: FrameTransport>(
        session: &mut Session<Transport>,
    ) -> Result<(), SessionError> {
        let Ok(challenge) = PingChallenge::random() else {
            return Err(SessionError::EngineFault);
        };
        let now_ms = session.clock_ms();
        match session.runtime.poll(now_ms, challenge) {
            Ok(RuntimePoll::NoAction) => Ok(()),
            Ok(RuntimePoll::Send(ping)) => {
                session
                    .transport
                    .send_frame(ping.as_bytes())
                    .map_err(|error| {
                        session.finish(SessionEnd::TransportLoss);
                        SessionError::Transport(error)
                    })
            }
            Ok(RuntimePoll::SessionClosed(_)) => {
                session.finish(SessionEnd::TransportLoss);
                Err(SessionError::Transport(TransportError::TimedOut))
            }
            Ok(RuntimePoll::AlreadyClosed) | Err(_) => {
                session.finish(SessionEnd::TransportLoss);
                Err(SessionError::EngineFault)
            }
        }
    }
}
