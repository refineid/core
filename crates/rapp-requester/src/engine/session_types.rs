// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Session state, error, close-echo, and session-end types.

use std::time::{Duration, Instant};

use refineid_rapp::{
    EstablishedSessionRuntime, PairingState, ProfileName, RequesterOperationEngine,
    RequesterSessionEnd, RuntimeReceive,
};

use crate::ids::PairId;
use crate::message::{CardPresence, CardStatusMessage, CloseReason};
use crate::transport::{BinaryFrame, FrameTransport, TransportError};

/// How long a close sent on an open session waits for the phone's echo
/// (section 7.1 item 7, `quit_withdrawal_bound_ms`).
pub(super) const CLOSE_ECHO_WAIT: Duration =
    Duration::from_millis(refineid_rapp::QUIT_WITHDRAWAL_BOUND_MS);

/// Why a session could not be opened or continued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// No pairing record exists.
    UnknownPairing,
    /// The stored pairing's state opens no such session.
    NotPaired(PairingState),
    /// The session handshake failed before authentication: the
    /// connection closed and nothing stored changed (section 10.1 item 1).
    HandshakeFailed,
    /// The transport failed, or thirty seconds passed without a message
    /// from the phone (section 8.3).
    Transport(TransportError),
    /// The phone's authenticated traffic violated the protocol: the
    /// session closed with `protocol_violation`, and the pairing stands
    /// (section 10.1 item 2).
    Violation,
    /// The peer closed the session.
    ClosedByPeer(CloseReason),
    /// This computer withdrew from remote use (section 4.5 item 8): an
    /// open session closed with `service_withdrawn`, and no session is
    /// dialed. The pairing stands.
    WithdrawnHere,
    /// The engine encountered an internal fault.
    EngineFault,
}

impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownPairing => f.write_str("unknown pairing"),
            Self::NotPaired(d) => write!(f, "pairing not usable ({d:?})"),
            Self::HandshakeFailed => f.write_str("handshake failed"),
            Self::Transport(e) => write!(f, "transport error: {e:?}"),
            Self::Violation | Self::ClosedByPeer(CloseReason::ProtocolViolation) => f.write_str(
                "The devices could not communicate. Check for RefineID updates on both devices.",
            ),
            Self::ClosedByPeer(reason) => write!(f, "session closed by peer: {reason:?}"),
            Self::WithdrawnHere => f.write_str("this computer withdrew from remote use"),
            Self::EngineFault => f.write_str("engine fault"),
        }
    }
}

impl core::error::Error for SessionError {}

/// What ended a session, reported after close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    /// The local side closed deliberately.
    LocalClose,
    /// The peer closed with the carried reason.
    PeerClose(CloseReason),
    /// The transport failed or ended, or the phone fell silent for thirty
    /// seconds (section 8.3).
    TransportLoss,
    /// A frame failed authenticated decryption.
    IntegrityFailure,
    /// The phone's authenticated traffic violated the protocol; the
    /// session closed with `protocol_violation`.
    Violation,
}

impl SessionEnd {
    /// How this computer treats a session that ended so (section 4.5 item
    /// 6, "How a session ends"); `None` for a close this computer sent for
    /// its own reasons.
    #[must_use]
    pub const fn treatment(self) -> Option<RequesterSessionEnd> {
        match self {
            Self::LocalClose => None,
            Self::PeerClose(reason) => Some(RequesterSessionEnd::of_received_close(Some(reason))),
            Self::TransportLoss | Self::IntegrityFailure => {
                Some(RequesterSessionEnd::of_received_close(None))
            }
            Self::Violation => Some(RequesterSessionEnd::of_detected_violation()),
        }
    }
}

/// What the wait for the echo of this side's close found (section 7.1
/// item 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EchoOutcome {
    /// A close of the peer's that crossed this side's, which the caller
    /// acts on.
    pub(super) crossing: Option<CloseReason>,
}

impl EchoOutcome {
    /// The close left and the peer answered it, crossing with `crossing`.
    const fn answered(crossing: Option<CloseReason>) -> Self {
        Self { crossing }
    }

    /// The close never left, or no answer arrived.
    const fn unanswered() -> Self {
        Self { crossing: None }
    }

    /// The close never left; as [`Self::unanswered`].
    const fn unsent() -> Self {
        Self::unanswered()
    }
}

/// One healthy session: its transport, its runtime with the liveness
/// clock, and its operation engine.
pub struct Session<Transport: FrameTransport> {
    pub(super) transport: Transport,
    pub(super) runtime: EstablishedSessionRuntime,
    pub(super) operations: RequesterOperationEngine,
    pub(super) pair_id: PairId,
    pub(super) granted_profiles: Vec<ProfileName>,
    pub(super) started: Duration,
    pub(super) end: Option<SessionEnd>,
    /// What the custodian last said about its card (section 8.4), once it
    /// has said anything on this session.
    pub(super) card: refineid_rapp::RequesterCard,
}

impl<Transport: FrameTransport> Session<Transport> {
    /// The card the custodian last reported on this session (section
    /// 8.4); `None` before its first `card.status` and after the session
    /// ended.
    #[must_use]
    pub const fn card_status(&self) -> Option<CardStatusMessage> {
        self.card.status()
    }

    /// Whether the custodian can serve a card, as it last reported; `None`
    /// before its first `card.status` and after the session ended.
    #[must_use]
    pub fn card_present(&self) -> Option<bool> {
        self.card
            .status()
            .map(|status| matches!(status.card, CardPresence::Present(..)))
    }

    /// The live paired scanner is available for this selection (§9.4).
    /// A standalone request works without a login card or certificate.
    #[must_use]
    pub fn can_read_travel(&self, scan: refineid_rapp::TravelRequest) -> bool {
        self.granted_profiles.contains(&ProfileName::CardStatus)
            && scan.available(self.card_status())
    }

    /// The pairing this session serves.
    #[must_use]
    pub const fn pair_id(&self) -> PairId {
        self.pair_id
    }

    /// How the session ended, once closed.
    #[must_use]
    pub const fn end(&self) -> Option<SessionEnd> {
        self.end
    }

    /// Milliseconds on the session's monotonic clock, which the liveness
    /// rule runs on.
    pub(super) fn clock_ms(&self) -> u64 {
        u64::try_from(
            crate::clock::session_time()
                .saturating_sub(self.started)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    /// Walks the session into closed: the channel goes, the live operation
    /// ends with it, and the card report is no longer the phone's word.
    pub(super) fn finish(&mut self, end: SessionEnd) {
        self.runtime.close_session();
        let _ = self.operations.session_closed();
        self.card = refineid_rapp::RequesterCard::default();
        self.end = Some(end);
    }

    /// Delivers a sealed close, best effort, waits for its echo within
    /// [`CLOSE_ECHO_WAIT`] (section 7.1 item 7), and finishes the session
    /// as `end`, or as the phone's own close when one crossed it. Returns
    /// what the wait found, which the caller acts on.
    pub(super) fn close_with(
        &mut self,
        notice: Option<BinaryFrame>,
        end: SessionEnd,
    ) -> EchoOutcome {
        let sent =
            notice.is_some_and(|notice| self.transport.send_frame(notice.as_bytes()).is_ok());
        let outcome = if sent {
            self.await_echo()
        } else {
            EchoOutcome::unsent()
        };
        self.finish(outcome.crossing.map_or(end, SessionEnd::PeerClose));
        outcome
    }

    /// Reads the phone's frames until the echo of this side's close
    /// arrives or [`CLOSE_ECHO_WAIT`] passes, ignoring everything but a
    /// close; never answers it. A close that crossed this side's counts as
    /// the echo: the peer answered, with its own reason.
    fn await_echo(&mut self) -> EchoOutcome {
        let deadline = Instant::now() + CLOSE_ECHO_WAIT;
        while self.runtime.awaits_close_echo() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || self.transport.set_receive_deadline(remaining).is_err() {
                return EchoOutcome::unanswered();
            }
            let Ok(bytes) = self.transport.receive_frame() else {
                return EchoOutcome::unanswered();
            };
            let Ok(frame) = BinaryFrame::reconstruct(bytes) else {
                return EchoOutcome::unanswered();
            };
            let now_ms = self.clock_ms();
            match self.runtime.receive(&frame, now_ms) {
                Ok(RuntimeReceive::CloseAcknowledged { reason, crossing }) => {
                    return EchoOutcome::answered(crossing.then_some(reason));
                }
                Ok(RuntimeReceive::IgnoredWhileClosing) => {}
                _ => return EchoOutcome::unanswered(),
            }
        }
        EchoOutcome::unanswered()
    }
}

impl<Transport: FrameTransport> core::fmt::Debug for Session<Transport> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("pair_id", &self.pair_id)
            .field("granted_profiles", &self.granted_profiles)
            .field("end", &self.end)
            .field("card", &self.card)
            .finish_non_exhaustive()
    }
}
