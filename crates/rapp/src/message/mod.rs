// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Mandatory semantic decoding for every authenticated RAPP message.

mod pairing;
mod session;
#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::BTreeMap;

use super::{
    CardOperationError, DisplayName, Envelope, MessageType, OperationProgressMessage,
    OperationRequest, OperationRequestRefusal, OperationResultMessage, RequestError, WireValue,
};
pub use pairing::{
    NegotiatedParameters, PairingAbortMessage, PairingConfirmMessage, PairingHelloMessage,
    PairingStoredMessage,
};
use pairing::{
    pairing_abort_from_body, pairing_abort_to_body, pairing_confirm_from_body,
    pairing_confirm_to_body, pairing_hello_from_body, pairing_hello_to_body,
    pairing_stored_from_body, pairing_stored_to_body,
};
pub use session::{
    CardPresence, CardReader, CardStatusMessage, LivenessMessage, ProtocolErrorMessage,
    RappCardTravel, RappSigningAvailability, SessionCloseMessage, SessionHelloMessage,
    SessionParameters, SessionReadyMessage,
};
use session::{
    card_status_from_body, card_status_to_body, error_from_body, error_to_body, liveness_from_body,
    liveness_to_body, session_close_from_body, session_close_to_body, session_hello_from_body,
    session_hello_to_body, session_ready_from_body, session_ready_to_body,
};
#[cfg(test)]
use session::{close_reason_name, parse_close_reason};

/// Fully typed authenticated message. No raw map crosses this boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TypedMessage {
    /// Authenticated pairing peer introduction.
    PairingHello(PairingHelloMessage),
    /// Explicit grant confirmation.
    PairingConfirm(PairingConfirmMessage),
    /// Authenticated pairing cancellation.
    PairingAbort(PairingAbortMessage),
    /// The sender's pairing trust record is durably stored.
    PairingStored(PairingStoredMessage),
    /// Session-ready parameter echo, nonce and the custodian's name.
    SessionReady(SessionReadyMessage),
    /// The requester's name, its first message of a session.
    SessionHello(SessionHelloMessage),
    /// Authenticated close notice.
    SessionClose(SessionCloseMessage),
    /// Liveness challenge.
    LivenessPing(LivenessMessage),
    /// Liveness challenge echo.
    LivenessPong(LivenessMessage),
    /// Typed credential-operation request.
    OperationRequest(OperationRequest),
    /// A well-formed request naming something this endpoint cannot serve;
    /// inbound only, answered with a rejected result.
    OperationRequestRefused(OperationRequestRefusal),
    /// Profile-defined operation result.
    OperationResult(OperationResultMessage),
    /// Operation progress update.
    OperationProgress(OperationProgressMessage),
    /// An authenticated image fragment (§9.4).
    TravelChunk(crate::TravelChunk),
    /// The card the custodian holds, and whether a card reader is attached.
    CardStatus(CardStatusMessage),
    /// Protocol error.
    Error(ProtocolErrorMessage),
}

impl TypedMessage {
    /// Semantically decode a decrypted, envelope-validated message.
    ///
    /// # Errors
    /// [`MessageError`] on a field, schema, or typed-operation violation.
    pub fn from_envelope(envelope: Envelope, local_start_ms: u64) -> Result<Self, MessageError> {
        let message = match envelope.message_type {
            MessageType::PairingHello => {
                Self::PairingHello(pairing_hello_from_body(envelope.body)?)
            }
            MessageType::PairingConfirm => {
                Self::PairingConfirm(pairing_confirm_from_body(envelope.body)?)
            }
            MessageType::PairingAbort => {
                Self::PairingAbort(pairing_abort_from_body(envelope.body)?)
            }
            MessageType::PairingStored => {
                Self::PairingStored(pairing_stored_from_body(envelope.body)?)
            }
            MessageType::SessionReady => {
                Self::SessionReady(session_ready_from_body(envelope.body)?)
            }
            MessageType::SessionHello => {
                Self::SessionHello(session_hello_from_body(envelope.body)?)
            }
            MessageType::SessionClose => {
                Self::SessionClose(session_close_from_body(envelope.body)?)
            }
            MessageType::LivenessPing => Self::LivenessPing(liveness_from_body(envelope.body)?),
            MessageType::LivenessPong => Self::LivenessPong(liveness_from_body(envelope.body)?),
            MessageType::OperationRequest => {
                match OperationRequest::from_wire_body(envelope.body, local_start_ms) {
                    Ok(request) => Self::OperationRequest(request),
                    Err(RequestError::Refused(refusal)) => Self::OperationRequestRefused(refusal),
                    Err(RequestError::Malformed(error)) => {
                        return Err(MessageError::Operation(error));
                    }
                }
            }
            MessageType::OperationResult => Self::OperationResult(
                OperationResultMessage::from_wire_body(envelope.body)
                    .map_err(MessageError::Operation)?,
            ),
            MessageType::OperationProgress => Self::OperationProgress(
                OperationProgressMessage::from_wire_body(envelope.body)
                    .map_err(MessageError::Operation)?,
            ),
            MessageType::TravelChunk => Self::TravelChunk(
                crate::TravelChunk::parse(envelope.body).map_err(MessageError::Operation)?,
            ),
            MessageType::CardStatus => Self::CardStatus(card_status_from_body(envelope.body)?),
            MessageType::Error => Self::Error(error_from_body(envelope.body)?),
        };
        Ok(message)
    }

    /// Registered envelope discriminant.
    #[must_use]
    pub const fn message_type(&self) -> MessageType {
        match self {
            Self::PairingHello(_) => MessageType::PairingHello,
            Self::PairingConfirm(_) => MessageType::PairingConfirm,
            Self::PairingAbort(_) => MessageType::PairingAbort,
            Self::PairingStored(_) => MessageType::PairingStored,
            Self::SessionReady(_) => MessageType::SessionReady,
            Self::SessionHello(_) => MessageType::SessionHello,
            Self::SessionClose(_) => MessageType::SessionClose,
            Self::LivenessPing(_) => MessageType::LivenessPing,
            Self::LivenessPong(_) => MessageType::LivenessPong,
            Self::OperationRequest(_) | Self::OperationRequestRefused(_) => {
                MessageType::OperationRequest
            }
            Self::OperationResult(_) => MessageType::OperationResult,
            Self::OperationProgress(_) => MessageType::OperationProgress,
            Self::TravelChunk(_) => MessageType::TravelChunk,
            Self::CardStatus(_) => MessageType::CardStatus,
            Self::Error(_) => MessageType::Error,
        }
    }

    /// Encode the exact registered body for secure-channel sequence allocation.
    ///
    /// # Errors
    /// [`MessageError`] when a field fails its registered validation.
    pub fn to_wire_body(&self) -> Result<BTreeMap<String, WireValue>, MessageError> {
        match self {
            Self::PairingHello(value) => pairing_hello_to_body(value),
            Self::PairingConfirm(value) => pairing_confirm_to_body(value),
            Self::PairingAbort(value) => pairing_abort_to_body(value),
            Self::PairingStored(value) => Ok(pairing_stored_to_body(*value)),
            Self::SessionReady(value) => session_ready_to_body(value),
            Self::SessionHello(value) => Ok(session_hello_to_body(value)),
            Self::SessionClose(value) => Ok(session_close_to_body(*value)),
            Self::LivenessPing(value) | Self::LivenessPong(value) => Ok(liveness_to_body(*value)),
            Self::OperationRequest(value) => value.to_wire_body().map_err(MessageError::Operation),
            Self::OperationRequestRefused(_) => Err(MessageError::InvalidField("operation")),
            Self::OperationResult(value) => value.to_wire_body().map_err(MessageError::Operation),
            Self::OperationProgress(value) => Ok(value.to_wire_body()),
            Self::TravelChunk(chunk) => Ok(chunk.body()),
            Self::CardStatus(value) => Ok(card_status_to_body(*value)),
            Self::Error(value) => Ok(error_to_body(*value)),
        }
    }
}

/// The `display_name` field, checked as section 7.1 bounds it.
fn take_display_name(body: &mut BTreeMap<String, WireValue>) -> Result<DisplayName, MessageError> {
    DisplayName::parse(take_text(body, "display_name")?)
        .map_err(|_| MessageError::InvalidField("display_name"))
}

use crate::types::version_value;

fn require_version(map: &mut BTreeMap<String, WireValue>) -> Result<(), MessageError> {
    let Some(version) = map.remove("version") else {
        return Err(MessageError::InvalidField("version"));
    };
    if version == version_value() {
        Ok(())
    } else {
        Err(MessageError::InvalidField("version"))
    }
}

/// Local acceptance limit shared with the Apple RAPP engine's
/// FlowLimit.transportNameBytes. This is measured in ASCII bytes.
const MAX_TRANSPORT_NAME_BYTES: usize = 255;

fn validate_transport_name(value: &str, field: &'static str) -> Result<(), MessageError> {
    if value.is_empty()
        || value.len() > MAX_TRANSPORT_NAME_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        Err(MessageError::InvalidField(field))
    } else {
        Ok(())
    }
}

fn take_text(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<String, MessageError> {
    match map.remove(field) {
        Some(WireValue::Text(value)) => Ok(value),
        _ => Err(MessageError::InvalidField(field)),
    }
}

fn take_bytes(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<Vec<u8>, MessageError> {
    match map.remove(field) {
        Some(WireValue::Bytes(value)) => Ok(value),
        _ => Err(MessageError::InvalidField(field)),
    }
}

fn take_fixed<const N: usize>(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<[u8; N], MessageError> {
    take_bytes(map, field)?
        .try_into()
        .map_err(|_| MessageError::InvalidField(field))
}

fn take_bool(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<bool, MessageError> {
    match map.remove(field) {
        Some(WireValue::Bool(value)) => Ok(value),
        _ => Err(MessageError::InvalidField(field)),
    }
}

fn take_map(
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<BTreeMap<String, WireValue>, MessageError> {
    match map.remove(field) {
        Some(WireValue::Map(value)) => Ok(value),
        _ => Err(MessageError::InvalidField(field)),
    }
}

fn require_empty(map: &BTreeMap<String, WireValue>) -> Result<(), MessageError> {
    if map.is_empty() {
        Ok(())
    } else {
        Err(MessageError::UnexpectedField)
    }
}

/// Authenticated semantic-message failure. Every variant is a protocol
/// violation unless a higher-level state machine classifies it as a documented
/// stale-reference race.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageError {
    /// Named field is missing, has the wrong type, or an invalid value.
    InvalidField(&'static str),
    /// Body carries a field outside the registered schema.
    UnexpectedField,
    /// Operation body failed its typed validation.
    Operation(CardOperationError),
}

impl fmt::Display for MessageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for MessageError {}

#[cfg(test)]
mod transport_name_tests;
