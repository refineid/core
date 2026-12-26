// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Result status, registered error names, and custodian failure reasons.

use core::fmt;

use crate::CardOperationError;

/// `operation-status-val` (RAPP v26.12.25 section 7.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResultStatus {
    /// The operation completed and carries its response.
    Completed,
    /// The operation was refused or failed; the error says why.
    Rejected,
    /// The deadline passed before the card was commanded.
    Cancelled,
}

impl ResultStatus {
    /// Wire-format status label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parse a wire-format status label.
    ///
    /// # Errors
    /// [`CardOperationError::InvalidField`] when the string does not match a registered status.
    pub fn parse(value: &str) -> Result<Self, CardOperationError> {
        match value {
            "completed" => Ok(Self::Completed),
            "rejected" => Ok(Self::Rejected),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(CardOperationError::InvalidField("status")),
        }
    }
}

impl fmt::Display for ResultStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl core::str::FromStr for ResultStatus {
    type Err = CardOperationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// An `error_name` of RAPP v26.12.25 section 10.3, carried by an `error`
/// message or by the `error` field of an `operation.result`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResultError {
    /// A request arrived while another operation of the session is live.
    Busy,
    /// The operation identifier was already used on this session.
    DuplicateOperation,
    /// `expires_after_ms` of 0.
    InvalidLifetime,
    /// The deadline passed before the card was commanded.
    OperationExpired,
    /// The pairing does not grant the requested profile.
    Unauthorized,
    /// Unsupported key profile, algorithm or parameter value.
    UnsupportedParameter,
    /// The holder declined on the screen.
    UserCancelled,
    /// The card reports two or one remaining attempts for the PIN, or its
    /// counter cannot be read, and no verification was sent; or the PIN has
    /// no tries left or is blocked.
    RetryFloor,
    /// The card did not answer.
    CardError,
    /// The custodian could not carry the operation out for a reason of its own.
    OperationFailed,
}

impl ResultError {
    /// Wire-format error label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::DuplicateOperation => "duplicate_operation",
            Self::InvalidLifetime => "invalid_lifetime",
            Self::OperationExpired => "operation_expired",
            Self::Unauthorized => "unauthorized",
            Self::UnsupportedParameter => "unsupported_parameter",
            Self::UserCancelled => "user_cancelled",
            Self::RetryFloor => "retry_floor",
            Self::CardError => "card_error",
            Self::OperationFailed => "operation_failed",
        }
    }

    /// Parse a registered error label.
    ///
    /// # Errors
    /// [`CardOperationError::InvalidField`] for a name outside section 10.3.
    pub fn parse(value: &str) -> Result<Self, CardOperationError> {
        Ok(match value {
            "busy" => Self::Busy,
            "duplicate_operation" => Self::DuplicateOperation,
            "invalid_lifetime" => Self::InvalidLifetime,
            "operation_expired" => Self::OperationExpired,
            "unauthorized" => Self::Unauthorized,
            "unsupported_parameter" => Self::UnsupportedParameter,
            "user_cancelled" => Self::UserCancelled,
            "retry_floor" => Self::RetryFloor,
            "card_error" => Self::CardError,
            "operation_failed" => Self::OperationFailed,
            _ => return Err(CardOperationError::InvalidField("error")),
        })
    }

    /// Whether an `operation.result` may pair this error with `status`.
    /// `busy` and `duplicate_operation` answer a request the session never
    /// admitted, so they travel only in an `error` message.
    #[must_use]
    pub const fn permits(self, status: ResultStatus) -> bool {
        match self {
            Self::OperationExpired => matches!(status, ResultStatus::Cancelled),
            Self::Busy | Self::DuplicateOperation => false,
            Self::InvalidLifetime
            | Self::Unauthorized
            | Self::UnsupportedParameter
            | Self::UserCancelled
            | Self::RetryFloor
            | Self::CardError
            | Self::OperationFailed => matches!(status, ResultStatus::Rejected),
        }
    }
}

impl fmt::Display for ResultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Why the custodian ends an admitted operation without a response.
///
/// Each reason fixes the status and the registered error the result carries,
/// so a result cannot pair a failure with a status that contradicts it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyFailure {
    /// The deadline passed before the card was commanded.
    RequestExpired,
    /// The request names a parameter this endpoint cannot serve.
    RequestInvalidOrUnsupported,
    /// The pairing did not grant the requested profile.
    Unauthorized,
    /// The holder declined on screen.
    UserDenied,
    /// The retry floor refused before any verification (section 10.2).
    RetryFloor,
    /// The card did not answer: no card within the wait, the field lost, a
    /// transmission fault.
    CardError,
    /// The custodian failed for a reason of its own.
    OperationFailed,
}

impl ProxyFailure {
    /// Result status this failure reports.
    #[must_use]
    pub const fn status(self) -> ResultStatus {
        match self {
            Self::RequestExpired => ResultStatus::Cancelled,
            Self::RequestInvalidOrUnsupported
            | Self::Unauthorized
            | Self::UserDenied
            | Self::RetryFloor
            | Self::CardError
            | Self::OperationFailed => ResultStatus::Rejected,
        }
    }

    /// Registered error this failure reports.
    #[must_use]
    pub const fn error(self) -> ResultError {
        match self {
            Self::RequestExpired => ResultError::OperationExpired,
            Self::RequestInvalidOrUnsupported => ResultError::UnsupportedParameter,
            Self::Unauthorized => ResultError::Unauthorized,
            Self::UserDenied => ResultError::UserCancelled,
            Self::RetryFloor => ResultError::RetryFloor,
            Self::CardError => ResultError::CardError,
            Self::OperationFailed => ResultError::OperationFailed,
        }
    }
}
