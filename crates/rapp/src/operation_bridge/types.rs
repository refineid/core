// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Closed progress, card-reader, session-end, close-reason, terminal-reason,
//! and operation-result types for the generated binding boundary.

#[cfg(doc)]
use super::RappBridgeAction;
use crate::{
    CardOperationResult, CardReader, CloseReason, ProgressEvent, RequesterSessionEnd, ResultError,
};

/// Progress events exposed to platform callers (RAPP v26.12.28 section 8.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappProgressEvent {
    /// Another session's operation holds the card.
    Queued,
    /// A PIN or travel disclosure prompt is on the custodian’s screen.
    ConsentShown,
    /// The custodian waits for the holder to present the card.
    WaitingForCard,
    /// The card was found or the wait is over.
    CardWaitEnded,
    /// The custodian's device is locked; the holder is told on the lock
    /// screen and the operation waits for the unlock.
    WaitingForUnlock,
    /// Read counts in the bridge action (§9.4).
    TravelRead,
}

impl TryFrom<RappProgressEvent> for ProgressEvent {
    type Error = crate::bindings::RappBindingError;
    fn try_from(value: RappProgressEvent) -> Result<Self, Self::Error> {
        Ok(match value {
            RappProgressEvent::TravelRead => return Err(Self::Error::InvalidInput),
            RappProgressEvent::Queued => Self::Queued,
            RappProgressEvent::ConsentShown => Self::ConsentShown,
            RappProgressEvent::WaitingForCard => Self::WaitingForCard,
            RappProgressEvent::CardWaitEnded => Self::CardWaitEnded,
            RappProgressEvent::WaitingForUnlock => Self::WaitingForUnlock,
        })
    }
}

impl From<ProgressEvent> for RappProgressEvent {
    fn from(value: ProgressEvent) -> Self {
        match value {
            ProgressEvent::TravelRead(_) => Self::TravelRead,
            ProgressEvent::Queued => Self::Queued,
            ProgressEvent::ConsentShown => Self::ConsentShown,
            ProgressEvent::WaitingForCard => Self::WaitingForCard,
            ProgressEvent::CardWaitEnded => Self::CardWaitEnded,
            ProgressEvent::WaitingForUnlock => Self::WaitingForUnlock,
        }
    }
}

/// Whether a contact card reader is connected to the custodian (RAPP
/// v26.12.28 section 8.4 item 1).
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappCardReader {
    /// A contact card reader is connected: built in, or attached to a port.
    Attached,
    /// No contact card reader is connected, as on a custodian that reads
    /// cards only over NFC.
    Absent,
}

impl From<RappCardReader> for CardReader {
    fn from(value: RappCardReader) -> Self {
        match value {
            RappCardReader::Attached => Self::Attached,
            RappCardReader::Absent => Self::Absent,
        }
    }
}

impl From<CardReader> for RappCardReader {
    fn from(value: CardReader) -> Self {
        match value {
            CardReader::Attached => Self::Attached,
            CardReader::Absent => Self::Absent,
        }
    }
}

/// How a requester treats the end of a session to its custodian (RAPP
/// section 4.5 item 6). Every case keeps the pairing but `Revoked`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappRequesterSessionEnd {
    /// A `pairing_revoked` close, received or sent: revoke the record with
    /// `RappPairRecord::revoke` and withdraw its identity at once; after a
    /// received one, show that the phone forgot this computer (section 4.6
    /// item 4).
    Revoked,
    /// A `service_withdrawn` or `card_unavailable` close received: withdraw
    /// the identity at once, without the grace, drop any dial, and dial
    /// nothing until the custodian announces itself again: a `mode=session`
    /// record appears or the BLE advertisement is first seen after this
    /// (section 4.5 item 6, section 8.4 item 5). A consumer asking meanwhile
    /// is answered at once that no remote card is available.
    Withdrawn,
    /// An authenticated protocol violation, received or detected: do not
    /// redial; dial again only when the custodian next appears or a
    /// consumer asks. The identity stays under the grace of section 8.4
    /// item 3.
    Violation,
    /// A loss, or a close with reason `normal`, `complete`,
    /// `user_disconnect`, `policy` or `shutdown`: open the redial window of
    /// `rapp_redial_window_ms()` at once, counted from this loss; redial
    /// the endpoint last reached or scan BLE on a back-off of the
    /// requester's own. The identity stays under the grace of section 8.4
    /// item 3.
    Loss,
}

impl From<RequesterSessionEnd> for RappRequesterSessionEnd {
    fn from(end: RequesterSessionEnd) -> Self {
        match end {
            RequesterSessionEnd::Revoked => Self::Revoked,
            RequesterSessionEnd::Withdrawn => Self::Withdrawn,
            RequesterSessionEnd::Violation => Self::Violation,
            RequesterSessionEnd::Loss => Self::Loss,
        }
    }
}

/// How a requester treats a session to its custodian that ended without
/// the requester closing it: with the custodian's authenticated close
/// `close_reason`, or with none, as on a transport close the platform saw
/// (RAPP section 4.5 item 6). The bridges set
/// [`RappBridgeAction::session_end`] themselves; this serves the ends only
/// the platform sees: a transport close no bridge action ended first. A
/// transport close after the bridge gave an echo to send, or while this
/// endpoint waits for the echo of its own close, is not classified again.
#[uniffi::export]
#[must_use]
pub fn rapp_requester_session_end(
    close_reason: Option<RappCloseReason>,
) -> RappRequesterSessionEnd {
    RequesterSessionEnd::of_received_close(close_reason.map(Into::into)).into()
}

/// Registered reason of an authenticated session close (RAPP section 7.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappCloseReason {
    /// Orderly close.
    Normal,
    /// The work the session existed for is done.
    Complete,
    /// The user disconnected.
    UserDisconnect,
    /// Local policy ended the session.
    Policy,
    /// An authenticated protocol violation.
    ProtocolViolation,
    /// The pairing was revoked.
    PairingRevoked,
    /// The application is shutting down.
    Shutdown,
    /// The custodian can no longer serve the card.
    CardUnavailable,
    /// The sender withdrew: a custodian stopped serving, or a requester
    /// stopped using, every pairing (RAPP section 4.5).
    ServiceWithdrawn,
}

impl From<RappCloseReason> for CloseReason {
    fn from(reason: RappCloseReason) -> Self {
        match reason {
            RappCloseReason::Normal => Self::Normal,
            RappCloseReason::Complete => Self::Complete,
            RappCloseReason::UserDisconnect => Self::UserDisconnect,
            RappCloseReason::Policy => Self::Policy,
            RappCloseReason::ProtocolViolation => Self::ProtocolViolation,
            RappCloseReason::PairingRevoked => Self::PairingRevoked,
            RappCloseReason::Shutdown => Self::Shutdown,
            RappCloseReason::CardUnavailable => Self::CardUnavailable,
            RappCloseReason::ServiceWithdrawn => Self::ServiceWithdrawn,
        }
    }
}

impl From<CloseReason> for RappCloseReason {
    fn from(reason: CloseReason) -> Self {
        match reason {
            CloseReason::Normal => Self::Normal,
            CloseReason::Complete => Self::Complete,
            CloseReason::UserDisconnect => Self::UserDisconnect,
            CloseReason::Policy => Self::Policy,
            CloseReason::ProtocolViolation => Self::ProtocolViolation,
            CloseReason::PairingRevoked => Self::PairingRevoked,
            CloseReason::Shutdown => Self::Shutdown,
            CloseReason::CardUnavailable => Self::CardUnavailable,
            CloseReason::ServiceWithdrawn => Self::ServiceWithdrawn,
        }
    }
}

/// Why an operation ended without completing: the registered error name
/// (RAPP section 10.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappTerminalReason {
    /// Another operation of the session was live.
    Busy,
    /// The identifier was already used on the session.
    DuplicateOperation,
    /// The lifetime was zero.
    InvalidLifetime,
    /// The deadline passed before the card was commanded.
    OperationExpired,
    /// The pairing does not grant the profile.
    Unauthorized,
    /// A parameter is not supported.
    UnsupportedParameter,
    /// The holder declined.
    UserCancelled,
    /// The card's remaining attempts are reserved for its issuer's software.
    RetryFloor,
    /// The card did not answer.
    CardError,
    /// The custodian could not carry the operation out.
    OperationFailed,
}

impl From<ResultError> for RappTerminalReason {
    fn from(error: ResultError) -> Self {
        match error {
            ResultError::Busy => Self::Busy,
            ResultError::DuplicateOperation => Self::DuplicateOperation,
            ResultError::InvalidLifetime => Self::InvalidLifetime,
            ResultError::OperationExpired => Self::OperationExpired,
            ResultError::Unauthorized => Self::Unauthorized,
            ResultError::UnsupportedParameter => Self::UnsupportedParameter,
            ResultError::UserCancelled => Self::UserCancelled,
            ResultError::RetryFloor => Self::RetryFloor,
            ResultError::CardError => Self::CardError,
            ResultError::OperationFailed => Self::OperationFailed,
        }
    }
}

/// Successful requester result in a stable generated-binding shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum RappResultKind {
    /// Card inspection.
    Inspection,
    /// Cardholder identity read.
    Identity,
    /// Entire travel response with custodian-reported hash checks (§9.4).
    TravelDocument,
    /// Certificate read.
    Certificate,
    /// Private-key signature.
    Signature,
    /// The ordered signatures of a batch.
    Signatures,
}

/// Profile-defined result body in a stable generated-binding shape.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct RappOperationResult {
    /// Registered result shape.
    pub kind: RappResultKind,
    /// Present only on completed travel disclosure.
    pub travel_document: Option<crate::RappTravelDocument>,
    /// The card's answer to reset, or its historical bytes; empty when the
    /// custodian's platform exposes neither.
    pub answer_to_reset: Vec<u8>,
    /// Cardholder name (section 9.1 `card_holder_name`).
    pub holder_name: Option<String>,
    /// Card identifier (section 9.1 `card_id`).
    pub card_id: Option<String>,
    /// Issuance date, `YYYY-MM-DD`.
    pub issuance_date: Option<String>,
    /// Expiration date, `YYYY-MM-DD`.
    pub expiration_date: Option<String>,
    /// DER-encoded certificates of an identity read.
    pub certificates: Vec<Vec<u8>>,
    /// Certificate or signature bytes. Before release the Web eID Requester
    /// must verify the signature under the selected authentication leaf
    /// and discard it on a selection or session change (RAPP §9.2).
    pub bytes: Vec<u8>,
    /// The ordered signatures of a batch, one per document.
    pub signatures: Vec<Vec<u8>>,
}

impl RappOperationResult {
    const fn empty(kind: RappResultKind) -> Self {
        Self {
            kind,
            travel_document: None,
            answer_to_reset: Vec::new(),
            holder_name: None,
            card_id: None,
            issuance_date: None,
            expiration_date: None,
            certificates: Vec::new(),
            bytes: Vec::new(),
            signatures: Vec::new(),
        }
    }
}

impl From<CardOperationResult> for RappOperationResult {
    fn from(result: CardOperationResult) -> Self {
        match result {
            CardOperationResult::TravelDocument(value) => Self {
                travel_document: Some(value.fields().clone()),
                ..Self::empty(RappResultKind::TravelDocument)
            },
            CardOperationResult::Inspection(value) => Self {
                answer_to_reset: value.answer_to_reset,
                ..Self::empty(RappResultKind::Inspection)
            },
            CardOperationResult::Identity(identity) => Self {
                holder_name: Some(identity.holder_name),
                card_id: Some(identity.card_id),
                issuance_date: Some(identity.issuance_date),
                expiration_date: Some(identity.expiration_date),
                certificates: identity.certificates,
                ..Self::empty(RappResultKind::Identity)
            },
            CardOperationResult::Certificate(bytes) => Self {
                bytes,
                ..Self::empty(RappResultKind::Certificate)
            },
            CardOperationResult::Signature(bytes) => Self {
                bytes,
                ..Self::empty(RappResultKind::Signature)
            },
            CardOperationResult::Signatures(signatures) => Self {
                signatures,
                ..Self::empty(RappResultKind::Signatures)
            },
        }
    }
}
