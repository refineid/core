// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Requester-side operations of one session (RAPP v26.12.25 section 8).

use core::fmt;
use std::collections::BTreeSet;

use super::{
    CardOperationError, CardOperationResult, CardStatusMessage, OperationId, OperationRequest,
    ProgressEvent, ProtocolErrorMessage, ResultError, ResultStatus, TypedMessage,
};

/// The requester's operations on one session: one live at a time, every
/// identifier used once. Nothing outlives the session; a requester that did
/// not receive a result starts a new operation (section 8.1 item 3).
#[derive(Debug, Default)]
pub struct RequesterOperationEngine {
    live: Option<OperationRequest>,
    used: BTreeSet<OperationId>,
}

impl RequesterOperationEngine {
    /// An engine with no operation.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            live: None,
            used: BTreeSet::new(),
        }
    }

    /// Start an operation; the returned message is its `operation.request`.
    ///
    /// # Errors
    /// [`RequesterEngineError`] while another operation is live, on an
    /// identifier this session has used, or on an invalid request.
    pub fn begin(
        &mut self,
        request: OperationRequest,
    ) -> Result<TypedMessage, RequesterEngineError> {
        if self.live.is_some() {
            return Err(RequesterEngineError::LiveOperation);
        }
        if self.used.contains(&request.operation_id) {
            return Err(RequesterEngineError::DuplicateLocalOperationId);
        }
        request
            .validate()
            .map_err(RequesterEngineError::InvalidLocalRequest)?;
        self.used.insert(request.operation_id);
        self.live = Some(request.clone());
        Ok(TypedMessage::OperationRequest(request))
    }

    /// Stop waiting for the live operation; nothing travels. A result that
    /// arrives for it later is ignored.
    ///
    /// # Errors
    /// [`RequesterEngineError::UnknownLocalOperation`] when it is not live.
    pub fn cancel(&mut self, operation_id: OperationId) -> Result<(), RequesterEngineError> {
        if self.live_id() != Some(operation_id) {
            return Err(RequesterEngineError::UnknownLocalOperation);
        }
        self.live = None;
        Ok(())
    }

    /// Classify one authenticated inbound message.
    ///
    /// # Errors
    /// [`RequesterEngineError::AuthenticatedProtocolViolation`] when the
    /// custodian sends a message only a requester sends, or a result that
    /// does not answer the live request; the session closes.
    pub fn receive(
        &mut self,
        message: TypedMessage,
    ) -> Result<RequesterDispatch, RequesterEngineError> {
        match message {
            TypedMessage::CardStatus(status) => Ok(RequesterDispatch::CardStatus(status)),
            TypedMessage::Error(error) => Ok(self.receive_error(error)),
            TypedMessage::OperationProgress(progress) => {
                Ok(if self.live_id() == Some(progress.operation_id) {
                    RequesterDispatch::Progress {
                        operation_id: progress.operation_id,
                        event: progress.event,
                    }
                } else {
                    RequesterDispatch::Ignored(progress.operation_id)
                })
            }
            TypedMessage::OperationResult(result) => {
                let operation_id = result.operation_id;
                let Some(request) = self.live.take_if(|live| live.operation_id == operation_id)
                else {
                    return Ok(RequesterDispatch::Ignored(operation_id));
                };
                result
                    .validate_for(operation_id, &request.operation)
                    .map_err(|_| {
                        RequesterEngineError::AuthenticatedProtocolViolation(
                            RequesterViolation::InvalidResult,
                        )
                    })?;
                Ok(match (result.status, result.response, result.error) {
                    (ResultStatus::Completed, Some(response), None) => {
                        RequesterDispatch::Completed {
                            operation_id,
                            result: response.typed_for(&request.operation).map_err(|_| {
                                RequesterEngineError::AuthenticatedProtocolViolation(
                                    RequesterViolation::InvalidResult,
                                )
                            })?,
                        }
                    }
                    (status, None, Some(error)) => RequesterDispatch::Ended {
                        operation_id,
                        status,
                        error,
                    },
                    _ => {
                        return Err(RequesterEngineError::AuthenticatedProtocolViolation(
                            RequesterViolation::InvalidResult,
                        ));
                    }
                })
            }
            TypedMessage::OperationRequest(_) | TypedMessage::OperationRequestRefused(_) => {
                Err(RequesterEngineError::AuthenticatedProtocolViolation(
                    RequesterViolation::RequesterOnlyMessage,
                ))
            }
            other => Ok(RequesterDispatch::NotOperation(other)),
        }
    }

    /// The session closed: the live operation, if any, is lost with it.
    pub fn session_closed(&mut self) -> Option<OperationId> {
        self.used.clear();
        self.live.take().map(|request| request.operation_id)
    }

    fn receive_error(&mut self, error: ProtocolErrorMessage) -> RequesterDispatch {
        match error.operation_id {
            Some(operation_id) if self.live_id() == Some(operation_id) => {
                self.live = None;
                RequesterDispatch::Refused {
                    operation_id,
                    error: error.error,
                }
            }
            Some(operation_id) => RequesterDispatch::Ignored(operation_id),
            None => RequesterDispatch::PeerError(error.error),
        }
    }

    fn live_id(&self) -> Option<OperationId> {
        self.live.as_ref().map(|request| request.operation_id)
    }
}

/// What an inbound message means to the requester.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequesterDispatch {
    /// The custodian's card, present with its fingerprint or absent, and
    /// whether a card reader is attached to the custodian (section 8.4).
    CardStatus(CardStatusMessage),
    /// The live operation's state changed.
    Progress {
        /// The live operation.
        operation_id: OperationId,
        /// What changed.
        event: ProgressEvent,
    },
    /// The live operation completed.
    Completed {
        /// The operation.
        operation_id: OperationId,
        /// Its answer.
        result: CardOperationResult,
    },
    /// The live operation ended without completing.
    Ended {
        /// The operation.
        operation_id: OperationId,
        /// Rejected or cancelled.
        status: ResultStatus,
        /// Why.
        error: ResultError,
    },
    /// The custodian refused the request before admitting it (`busy`,
    /// `duplicate_operation`).
    Refused {
        /// The refused operation.
        operation_id: OperationId,
        /// Why.
        error: ResultError,
    },
    /// An `error` naming no operation.
    PeerError(ResultError),
    /// A message for an operation that is no longer live.
    Ignored(OperationId),
    /// Not an operation message.
    NotOperation(TypedMessage),
}

/// Authenticated protocol violation observed by the requester.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequesterViolation {
    /// The custodian sent a message only a requester sends.
    RequesterOnlyMessage,
    /// A result does not answer the live request.
    InvalidResult,
}

/// Requester operation-engine failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequesterEngineError {
    /// Another operation of the session is live.
    LiveOperation,
    /// The identifier was already used on this session.
    DuplicateLocalOperationId,
    /// The request failed its typed validation.
    InvalidLocalRequest(CardOperationError),
    /// The operation is not live.
    UnknownLocalOperation,
    /// Authenticated peer traffic violated the protocol; close the session.
    AuthenticatedProtocolViolation(RequesterViolation),
}

impl fmt::Display for RequesterEngineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for RequesterEngineError {}

#[cfg(test)]
mod tests;
