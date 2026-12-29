// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bounded bridge action types and ended-operation tracking.

use super::{
    RappCardReader, RappCloseReason, RappOperationDescriptor, RappOperationResult,
    RappProgressEvent, RappRequesterSessionEnd, RappTerminalReason,
};
use crate::{
    BinaryFrame, OperationId, ProxyOperationEngine, ProxySessionCloseAction,
    RequesterOperationEngine, RequesterSessionEnd,
};

/// Bounded action produced by the Rust state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappBridgeActionKind {
    /// Deliver one opaque encrypted frame to the transport. With
    /// `close_session_after_send` the frame ends the session: either this
    /// endpoint's close, with `awaits_close_echo`, or the echo answering
    /// the peer's close, whose reason is `close_reason`; act on a received
    /// reason as `SessionClosed` says (RAPP section 7.1 item 7).
    SendFrame,
    /// Take the card in the order operations arrived, perform the reads
    /// that precede the PIN, then call `prerequisites_complete`.
    InspectPrerequisites,
    /// Present the descriptor and wait for the holder.
    AwaitUserApproval,
    /// Execute the described read; no private key, no PIN.
    ExecuteSafeRead,
    /// Execute the one approved card command.
    ExecuteCardCommand,
    /// The requester's operation completed; `result` carries the answer.
    Completed,
    /// The requester's operation ended without completing; `terminal_reason`
    /// says why.
    Terminal,
    /// The custodian reported the operation's progress.
    Progress,
    /// The custodian reported its card, present with a fingerprint or
    /// absent, and whether a card reader is connected to it (RAPP section
    /// 8.4).
    CardStatus,
    /// The requester's `session.hello` arrived on the custodian (RAPP
    /// section 7.1 item 6): `display_name` is the computer's name now in
    /// the pair record, the new one when it changed and was stored, the old
    /// one when the store failed (section 4.3 item 4). Show the computer
    /// under it; the session goes on either way.
    PeerNamed,
    /// The peer's echo of this endpoint's close arrived, or a close with
    /// another reason that crossed it (RAPP section 7.1 item 7): the peer
    /// received the close and acted on it. `close_reason` is the reason
    /// received; drop the link. A requester's `session_end` is set only for
    /// a crossing close, whose reason it acts on.
    CloseAcknowledged,
    /// Nothing to execute.
    NoAction,
    /// The session closed; the pairing stays unless a revocation closed it.
    /// On a requester, `session_end` says how to treat the end (section 4.5
    /// item 6). `operation_id`, when present,
    /// names the session's operation that ended with it, and
    /// `card_exchange_continues` says whether the custodian's card command
    /// runs on to the card's answer, which is discarded (RAPP section 8.1
    /// item 3). A received close arrives as the `SendFrame` of its echo and
    /// is acted on the same way. On a received `PairingRevoked` close,
    /// revoke the record with
    /// `RappPairRecord::revoke` and withdraw its identity (section 4.6 item
    /// 4). A received `ServiceWithdrawn` close is the peer's withdrawal
    /// (section 4.5) and the pairing stays: a custodian shows that computer
    /// as off, not merely disconnected, until the pairing's next session
    /// (item 9); a requester withdraws the custodian's identity at once and
    /// does not dial it until it is discovered serving again (item 6). A
    /// close with no reason, or with another one, is neither a revocation
    /// nor a withdrawal.
    SessionClosed,
}

/// One bridge action. Only `frame` carries ciphertext; operation data is a
/// closed semantic descriptor.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappBridgeAction {
    /// Bounded action to execute.
    pub kind: RappBridgeActionKind,
    /// Referenced operation identifier bytes.
    pub operation_id: Option<Vec<u8>>,
    /// Closed semantic descriptor of the operation.
    pub operation: Option<RappOperationDescriptor>,
    /// Opaque encrypted frame for the transport.
    pub frame: Option<Vec<u8>>,
    /// After scanner or selected identity withdrawal, stop the named prompt
    /// or read and send this rejection immediately after the status frame.
    pub follow_up_frame: Option<Vec<u8>>,
    /// The answer of a completed requester operation.
    pub result: Option<RappOperationResult>,
    /// Why an operation ended without completing.
    pub terminal_reason: Option<RappTerminalReason>,
    /// Progress event.
    pub progress_event: Option<RappProgressEvent>,
    /// Standalone travel scanner availability on a card report.
    pub travel: Option<bool>,
    /// Capability of the reported card, absent when there is no card.
    pub card_travel: Option<crate::RappCardTravel>,
    /// Distinct chip bytes accepted for travel progress.
    pub accepted: Option<u64>,
    /// Fixed count of chip bytes for travel progress.
    pub total: Option<u64>,
    /// Send this frame before asking for the next travel frame.
    pub more_travel_frames: bool,
    /// Whether the custodian can serve a card now, on a card-status action.
    pub card_present: Option<bool>,
    /// SHA-256 of the present card's authentication certificate.
    pub certificate_fingerprint: Option<Vec<u8>>,
    /// Whether a contact card reader is connected to the custodian, on a
    /// card-status action. While the card is absent, the requester names
    /// the custodian's reader to its user only when this is `Attached`
    /// (RAPP section 8.4 item 6).
    pub card_reader: Option<RappCardReader>,
    /// Signing availability from this card status, absent on other events.
    pub signing: Option<crate::RappSigningAvailability>,
    /// The session closes with this frame: deliver it, then drop the link,
    /// at once for an echo, or, with `awaits_close_echo`, once the peer's
    /// echo arrived or the wait for it ended.
    pub close_session_after_send: bool,
    /// This endpoint sent a close and waits for the peer's echo (RAPP
    /// section 7.1 item 7): keep the link and feed what arrives to the
    /// bridge until it gives `CloseAcknowledged` or the wait ends, at most
    /// `rapp_quit_withdrawal_bound_ms()`.
    pub awaits_close_echo: bool,
    /// Registered reason of a session closed by an authenticated notice,
    /// sent or received.
    pub close_reason: Option<RappCloseReason>,
    /// On a closed session, the custodian's card command for `operation_id`
    /// runs to the card's answer, which is discarded; otherwise the
    /// operation was dropped before the card was commanded.
    pub card_exchange_continues: bool,
    /// The peer's display name as the pair record now holds it: on
    /// `PeerNamed` the requester's, and on the requester's verified
    /// `session.ready` the custodian's (RAPP section 4.3 item 4).
    pub display_name: Option<String>,
    /// On a requester, how to treat a session that ended without the
    /// requester closing it (RAPP section 4.5 item 6), and `Revoked` on the
    /// close the bridge sends by itself for a revoked record. Absent on
    /// a custodian and on a close the platform asked for with
    /// `close_with_reason`, whose purpose the platform knows.
    pub session_end: Option<RappRequesterSessionEnd>,
}

impl RappBridgeAction {
    pub(crate) const fn simple(kind: RappBridgeActionKind) -> Self {
        Self {
            kind,
            operation_id: None,
            operation: None,
            frame: None,
            follow_up_frame: None,
            result: None,
            terminal_reason: None,
            progress_event: None,
            travel: None,
            card_travel: None,
            accepted: None,
            total: None,
            more_travel_frames: false,
            card_present: None,
            certificate_fingerprint: None,
            card_reader: None,
            signing: None,
            close_session_after_send: false,
            awaits_close_echo: false,
            close_reason: None,
            card_exchange_continues: false,
            display_name: None,
            session_end: None,
        }
    }

    /// On a requester, name how to treat the session's end when this
    /// action ends it: the close it carries was received, detected or the
    /// requester's own revocation, or it carries none (a loss).
    pub(crate) fn with_requester_end(self) -> Self {
        let ends_session =
            self.kind == RappBridgeActionKind::SessionClosed || self.close_session_after_send;
        if !ends_session {
            return self;
        }
        Self {
            session_end: Some(
                RequesterSessionEnd::of_received_close(self.close_reason.map(Into::into)).into(),
            ),
            ..self
        }
    }

    pub(super) fn for_operation(kind: RappBridgeActionKind, operation_id: OperationId) -> Self {
        Self {
            operation_id: Some(operation_id.as_bytes().to_vec()),
            ..Self::simple(kind)
        }
    }

    pub(super) fn send(operation_id: Option<OperationId>, frame: BinaryFrame) -> Self {
        Self {
            operation_id: operation_id.map(|id| id.as_bytes().to_vec()),
            frame: Some(frame.into_bytes()),
            ..Self::simple(RappBridgeActionKind::SendFrame)
        }
    }

    pub(crate) fn session_closed(ended: EndedOperation) -> Self {
        Self::simple(RappBridgeActionKind::SessionClosed).ending(ended)
    }

    /// The peer closed the session with `reason`: deliver `echo`, the close
    /// that acknowledges it, then drop the link; without an echo the
    /// session is closed (RAPP section 7.1 item 7).
    pub(crate) fn peer_closed(reason: RappCloseReason, echo: Option<BinaryFrame>) -> Self {
        let closed = Self {
            close_reason: Some(reason),
            ..Self::simple(RappBridgeActionKind::SessionClosed)
        };
        match echo {
            Some(frame) => Self {
                kind: RappBridgeActionKind::SendFrame,
                frame: Some(frame.into_bytes()),
                close_session_after_send: true,
                ..closed
            },
            None => closed,
        }
    }

    /// The session closed on a protocol violation: deliver the sealed
    /// `protocol_violation` notice, when there is one, then drop the link.
    pub(crate) fn violation_closed(notice: Option<BinaryFrame>) -> Self {
        let closed = Self {
            close_reason: Some(RappCloseReason::ProtocolViolation),
            ..Self::simple(RappBridgeActionKind::SessionClosed)
        };
        match notice {
            Some(frame) => Self {
                kind: RappBridgeActionKind::SendFrame,
                frame: Some(frame.into_bytes()),
                close_session_after_send: true,
                awaits_close_echo: true,
                ..closed
            },
            None => closed,
        }
    }

    /// Name the session's operation that ended with the session.
    pub(super) fn ending(self, ended: EndedOperation) -> Self {
        Self {
            operation_id: ended.operation_id.map(|id| id.as_bytes().to_vec()),
            card_exchange_continues: ended.card_exchange_continues,
            ..self
        }
    }
}

/// The session's operation that ended when the session closed (RAPP
/// section 8.1 item 3).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EndedOperation {
    operation_id: Option<OperationId>,
    card_exchange_continues: bool,
}

impl EndedOperation {
    pub(super) fn requester(engine: &mut RequesterOperationEngine) -> Self {
        Self {
            operation_id: engine.session_closed(),
            card_exchange_continues: false,
        }
    }

    pub(super) fn proxy(engine: &mut ProxyOperationEngine) -> Self {
        match engine.session_closed() {
            None => Self::default(),
            Some(ProxySessionCloseAction::Dropped(operation_id)) => Self {
                operation_id: Some(operation_id),
                card_exchange_continues: false,
            },
            Some(ProxySessionCloseAction::ContinueCardExchange(operation_id)) => Self {
                operation_id: Some(operation_id),
                card_exchange_continues: true,
            },
        }
    }
}
