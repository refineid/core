// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Requester-side operations of one session (RAPP v26.12.29 section 8).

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
    status: Option<CardStatusMessage>,
    incoming: Option<crate::travel::Incoming>,
    withdrawal: Option<Withdrawal>,
    used: BTreeSet<OperationId>,
}

/// Only a request without progress can still be crossing a status report.
#[derive(Clone, Copy, Debug)]
enum Withdrawal {
    InFlight(ResultError),
    Admitted(ResultError),
}

impl RequesterOperationEngine {
    /// An engine with no operation.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            live: None,
            status: None,
            incoming: None,
            withdrawal: None,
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
        // A generic request has no continuous offer binding or single-use
        // agreement with an inherited deadline. It cannot start SCS (§9.5).
        if matches!(request.operation, crate::CardOperation::ScsSign(_)) {
            return Err(RequesterEngineError::InvalidLocalRequest(
                CardOperationError::InvalidField("scs_sign"),
            ));
        }
        if let crate::CardOperation::ReadTravelDocument(scan) = request.operation {
            if !scan.available(self.status) {
                return Err(RequesterEngineError::InvalidLocalRequest(
                    CardOperationError::InvalidField("travel"),
                ));
            }
            self.incoming = Some(crate::travel::Incoming::new(scan));
        }
        self.used.insert(request.operation_id);
        self.live = Some(request.clone());
        Ok(TypedMessage::OperationRequest(request))
    }

    /// Stop waiting for the live operation; nothing travels. A result that
    /// arrives for it later is ignored. For a travel read, also close the session (§9.4).
    ///
    /// # Errors
    /// [`RequesterEngineError::UnknownLocalOperation`] when it is not live.
    pub fn cancel(&mut self, operation_id: OperationId) -> Result<(), RequesterEngineError> {
        if self.live_id() != Some(operation_id) {
            return Err(RequesterEngineError::UnknownLocalOperation);
        }
        self.incoming = None;
        self.live = None;
        self.withdrawal = None;
        Ok(())
    }

    /// Check during silence as well as on incoming messages (§9.4).
    #[must_use]
    pub fn travel_expired(&self, now_ms: u64) -> bool {
        (self.incoming.is_some() || self.withdrawal.is_some())
            && self.live.as_ref().is_some_and(|r| {
                r.local_deadline_ms(crate::DEFAULT_OPERATION_LIFETIME_MS)
                    .is_ok_and(|end| now_ms > end)
            })
    }

    /// Classify one authenticated inbound message at the continuous time supplied.
    ///
    /// # Errors
    /// [`RequesterEngineError::AuthenticatedProtocolViolation`] when the
    /// custodian sends a message only a requester sends, or a result that
    /// does not answer the live request; the session closes.
    pub fn receive(
        &mut self,
        now_ms: u64,
        message: TypedMessage,
    ) -> Result<RequesterDispatch, RequesterEngineError> {
        if self.travel_expired(now_ms)
            && let Some(id) = self.session_closed()
        {
            return Ok(RequesterDispatch::TravelInterrupted(id));
        }
        let result = self.dispatch(message);
        if result.is_err() {
            self.incoming = None;
        }
        result
    }

    fn dispatch(
        &mut self,
        message: TypedMessage,
    ) -> Result<RequesterDispatch, RequesterEngineError> {
        let invalid =
            RequesterEngineError::AuthenticatedProtocolViolation(RequesterViolation::InvalidResult);
        if let Some(withdrawal) = self.withdrawal {
            // Status reports may cross the outbound request before the phone
            // admits it. They cannot restore a withdrawn read (§9.4).
            if let Withdrawal::InFlight(_) = withdrawal
                && let TypedMessage::CardStatus(status) = message
            {
                let Some(crate::CardOperation::ReadTravelDocument(scan)) =
                    self.live.as_ref().map(|request| &request.operation)
                else {
                    return Err(invalid);
                };
                if let Some(reason) = scan.unavailable(Some(status)) {
                    self.status = Some(status);
                    self.withdrawal = Some(Withdrawal::InFlight(reason.error()));
                    return Ok(RequesterDispatch::CardStatus(status));
                }
                let id = self.session_closed().ok_or(invalid)?;
                return Ok(RequesterDispatch::TravelInterrupted(id));
            }
            let (Withdrawal::InFlight(error) | Withdrawal::Admitted(error)) = withdrawal;
            if !matches!(&message, TypedMessage::OperationResult(result)
                if Some(result.operation_id) == self.live_id() && result.error == Some(error))
            {
                return Err(invalid);
            }
            self.withdrawal = None;
        }
        match message {
            TypedMessage::CardStatus(status) => {
                self.status = Some(status);
                if let Some(transfer) = self.incoming.as_ref()
                    && let Some(failure) = transfer.request.unavailable(self.status)
                {
                    // Apply the authenticated status immediately, even if the
                    // custodian disconnects before its required rejection.
                    self.withdrawal = Some(if transfer.read.admitted() {
                        Withdrawal::Admitted(failure.error())
                    } else {
                        Withdrawal::InFlight(failure.error())
                    });
                    self.incoming = None;
                }
                Ok(RequesterDispatch::CardStatus(status))
            }
            TypedMessage::TravelChunk(chunk) => {
                let id = chunk.operation_id;
                if self.live_id() != Some(id) {
                    if self.used.contains(&id) {
                        return Ok(RequesterDispatch::Ignored(id));
                    }
                    return Err(invalid);
                }
                self.incoming
                    .as_mut()
                    .ok_or(invalid)?
                    .append(&chunk)
                    .map_err(|_| invalid)?;
                Ok(RequesterDispatch::Buffered)
            }
            TypedMessage::Error(error) => Ok(self.receive_error(error)),
            TypedMessage::OperationProgress(progress) => {
                Ok(if self.live_id() == Some(progress.operation_id) {
                    if let Some(incoming) = self.incoming.as_mut() {
                        incoming.read.report(progress.event).map_err(|_| invalid)?;
                    } else if matches!(progress.event, ProgressEvent::TravelRead(_)) {
                        return Err(invalid);
                    }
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
                let incoming = self.incoming.take();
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
                            result: if let Some(incoming) = incoming {
                                incoming.finish(response.fields())
                            } else {
                                response.typed_for(&request.operation)
                            }
                            .map_err(|_| invalid)?,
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
        self.incoming = None;
        self.status = None;
        self.withdrawal = None;
        self.live.take().map(|request| request.operation_id)
    }

    fn receive_error(&mut self, error: ProtocolErrorMessage) -> RequesterDispatch {
        match error.operation_id {
            Some(operation_id) if self.live_id() == Some(operation_id) => {
                self.incoming = None;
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

    #[cfg(feature = "bindings")]
    pub(crate) fn withdrawn_operation(&self) -> Option<OperationId> {
        self.withdrawal.and(self.live_id())
    }

    fn live_id(&self) -> Option<OperationId> {
        self.live.as_ref().map(|request| request.operation_id)
    }
}

/// What an inbound message means to the requester.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequesterDispatch {
    /// A valid fragment was buffered. No data may leave the engine.
    Buffered,
    /// The deadline lapsed or a withdrawn selection returned. Close the session and drop the operation.
    TravelInterrupted(OperationId),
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
