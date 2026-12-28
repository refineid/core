// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Core wire value, message registry, and error types for RAPP.

use core::fmt;
use std::collections::BTreeMap;

use zeroize::Zeroize;

/// Restricted CBOR value accepted by RAPP.
///
/// Floating point, tags, indefinite lengths, and non-text map keys cannot be
/// represented. Maps are encoded in RFC 8949 deterministic key order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireValue {
    /// Non-negative integer.
    Unsigned(u64),
    /// Negative integer.
    Negative(i64),
    /// Byte string.
    Bytes(Vec<u8>),
    /// UTF-8 text string.
    Text(String),
    /// Definite-length array.
    Array(Vec<Self>),
    /// Definite-length text-keyed map.
    Map(BTreeMap<String, Self>),
    /// Boolean.
    Bool(bool),
    /// Null.
    Null,
}

impl Zeroize for WireValue {
    /// Zeroize every byte and text string the value holds. Map keys are
    /// field names and stay.
    fn zeroize(&mut self) {
        match self {
            Self::Unsigned(value) => value.zeroize(),
            Self::Negative(value) => value.zeroize(),
            Self::Bytes(bytes) => bytes.zeroize(),
            Self::Text(text) => text.zeroize(),
            Self::Array(values) => values.iter_mut().for_each(Zeroize::zeroize),
            Self::Map(values) => values.values_mut().for_each(Zeroize::zeroize),
            Self::Bool(value) => value.zeroize(),
            Self::Null => {}
        }
    }
}

/// Stable RAPP message registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// Authenticated pairing peer introduction.
    PairingHello,
    /// Explicit grant confirmation.
    PairingConfirm,
    /// Authenticated pairing cancellation.
    PairingAbort,
    /// Confirmation that the pairing trust record is durably stored.
    PairingStored,
    /// Session-ready parameter echo.
    SessionReady,
    /// The requester's first session message, carrying its name.
    SessionHello,
    /// Authenticated close notice.
    SessionClose,
    /// Liveness challenge.
    LivenessPing,
    /// Liveness challenge echo.
    LivenessPong,
    /// Typed credential-operation request.
    OperationRequest,
    /// Profile-defined operation result.
    OperationResult,
    /// Operation progress update.
    OperationProgress,
    /// An image fragment within a consented read (§9.4).
    TravelChunk,
    /// The card the custodian holds, and whether a card reader is attached.
    CardStatus,
    /// Stable generic protocol error.
    Error,
}

impl MessageType {
    /// Stable text discriminant used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PairingHello => "pairing.hello",
            Self::PairingConfirm => "pairing.confirm",
            Self::PairingAbort => "pairing.abort",
            Self::PairingStored => "pairing.stored",
            Self::SessionReady => "session.ready",
            Self::SessionHello => "session.hello",
            Self::SessionClose => "session.close",
            Self::LivenessPing => "liveness.ping",
            Self::LivenessPong => "liveness.pong",
            Self::OperationRequest => "operation.request",
            Self::OperationResult => "operation.result",
            Self::TravelChunk => "travel.chunk",
            Self::OperationProgress => "operation.progress",
            Self::CardStatus => "card.status",
            Self::Error => "error",
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self, WireError> {
        match value {
            "pairing.hello" => Ok(Self::PairingHello),
            "pairing.confirm" => Ok(Self::PairingConfirm),
            "pairing.abort" => Ok(Self::PairingAbort),
            "pairing.stored" => Ok(Self::PairingStored),
            "session.ready" => Ok(Self::SessionReady),
            "session.hello" => Ok(Self::SessionHello),
            "session.close" => Ok(Self::SessionClose),
            "liveness.ping" => Ok(Self::LivenessPing),
            "liveness.pong" => Ok(Self::LivenessPong),
            "operation.request" => Ok(Self::OperationRequest),
            "operation.result" => Ok(Self::OperationResult),
            "travel.chunk" => Ok(Self::TravelChunk),
            "operation.progress" => Ok(Self::OperationProgress),
            "card.status" => Ok(Self::CardStatus),
            "error" => Ok(Self::Error),
            _ => Err(WireError::UnknownMessageType),
        }
    }
}

/// Strict wire-format failure. Once decryption succeeded, every variant is an
/// authenticated protocol violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Input ended inside an encoded item.
    Truncated,
    /// Bytes remain after the complete top-level item.
    TrailingData,
    /// Encoding is not the deterministic form.
    NonCanonical,
    /// CBOR type outside the restricted value set.
    ForbiddenCborType,
    /// Container nesting exceeds the fixed depth limit.
    NestingTooDeep,
    /// Text string exceeds the fixed size limit.
    TextTooLong {
        /// Declared text length in bytes.
        got: usize,
    },
    /// Declared collection length cannot fit the remaining input.
    CollectionTooLarge {
        /// Declared entry count.
        got: usize,
    },
    /// Text string is not valid UTF-8.
    InvalidUtf8,
    /// Map declares the same key twice.
    DuplicateMapKey,
    /// Map key is not a text string.
    NonTextMapKey,
    /// Required field is absent.
    MissingField {
        /// Name of the absent field.
        field: &'static str,
    },
    /// Field outside the registered schema.
    UnknownField,
    /// Field carries the wrong CBOR type.
    WrongType {
        /// Name of the mistyped field.
        field: &'static str,
    },
    /// Fixed-size field has the wrong length.
    WrongLength {
        /// Name of the mis-sized field.
        field: &'static str,
        /// Registered length in bytes.
        expected: usize,
        /// Received length in bytes.
        got: usize,
    },
    /// Field value is outside its registered set.
    InvalidValue {
        /// Name of the invalid field.
        field: &'static str,
    },
    /// Envelope version differs from the supported wire version.
    UnsupportedVersion,
    /// Message type is outside the registry.
    UnknownMessageType,
    /// Plaintext exceeds the single-frame envelope limit.
    OversizedPlaintext {
        /// Plaintext length in bytes.
        got: usize,
    },
    /// Envelope names a different session than this channel.
    WrongSession,
    /// Sequence is not the exact next value for its direction.
    WrongSequence {
        /// Only legal next sequence.
        expected: u64,
        /// Received sequence.
        got: u64,
    },
    /// Directional sequence space is exhausted.
    SequenceWrapped,
    /// Value does not fit the local integer representation.
    IntegerOverflow,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid RAPP wire message")
    }
}

impl core::error::Error for WireError {}
