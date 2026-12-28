// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Operation state machine: states, events, and transition table.

use super::{Action, EndpointRole, Guards, Transition, TransitionError, require_role};

/// Operation component state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    /// No live operation instance.
    None,
    /// The request is admitted and waits for the card.
    Requested,
    /// Another session's operation holds the card.
    Queued,
    /// The custodian takes the PIN, asking the holder when it does not
    /// hold it.
    AwaitingConsent,
    /// The card is commanded.
    Executing,
    /// The operation completed.
    Completed,
    /// The operation was refused or failed.
    Rejected,
    /// The deadline passed before the card was commanded.
    Cancelled,
}

impl OperationState {
    /// Whether the operation has its result.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Rejected | Self::Cancelled)
    }
}

/// Operation-machine input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationEvent {
    /// An admissible operation.request arrived.
    RequestReceived,
    /// A request reused an identifier the session has seen.
    RequestDuplicate,
    /// A request arrived while another operation is live.
    RequestWhileBusy,
    /// A request named a profile the pairing does not grant.
    RequestUnauthorized,
    /// A request named a lifetime or parameter the custodian cannot serve.
    RequestUnsupported,
    /// Another session's operation holds the card.
    CardHeldElsewhere,
    /// The card is free for an operation that needs consent.
    CardAcquiredForConsent,
    /// The card is free for a read.
    CardAcquiredForRead,
    /// The holder declined.
    UserDenied,
    /// The holder approved.
    UserApproved,
    /// The holder authorized exactly the displayed travel fields.
    TravelApproved,
    /// Distinct bytes accepted in a consented read.
    TravelProgress,
    /// The next approved fragment is ready.
    TravelChunkReady,
    /// The transfer or read reached its deadline.
    TravelExpired,
    /// A valid fragment arrived for a current travel read.
    TravelChunkReceived,
    /// The custodian waits for the holder to present the card.
    WaitingForCard,
    /// The card was found.
    CardFound,
    /// The card refused the PIN and attempts remain above the floor.
    WrongPin,
    /// The retry floor refused the PIN verification.
    RetryFloorRefused,
    /// The card answered.
    CardSuccess,
    /// The card did not answer.
    CardError,
    /// The deadline passed before the card was commanded.
    RequestExpired,
    /// The session closed.
    SessionClosed,
    /// The requester sent the request.
    RequestSent,
    /// An operation.progress arrived.
    ProgressReceived,
    /// A completed operation.result arrived.
    ResultCompletedReceived,
    /// A rejected operation.result, or an error busy or duplicate_operation, arrived.
    ResultRejectedReceived,
    /// A cancelled operation.result arrived.
    ResultCancelledReceived,
}

impl OperationState {
    /// Apply one transition of the operation machine.
    ///
    /// # Errors
    /// [`TransitionError`] on a wrong role, a failed guard, or input with no
    /// transition.
    #[allow(
        clippy::too_many_lines,
        reason = "the match is the operation machine's transition table and reads best whole"
    )]
    #[allow(
        clippy::match_same_arms,
        reason = "arms mirror the formal transition table; distinct transitions stay distinct"
    )]
    pub fn transition(
        self,
        role: EndpointRole,
        event: OperationEvent,
        _guards: Guards,
    ) -> Result<Transition<Self>, TransitionError> {
        use Action as A;
        use OperationEvent as E;

        let transition = match (self, event) {
            (Self::None, E::RequestReceived) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Requested,
                    actions: &[A::StartExpiryClock],
                }
            }
            (Self::None, E::RequestDuplicate) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::None,
                    actions: &[A::SendErrorDuplicateOperation],
                }
            }
            (Self::None, E::RequestWhileBusy) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::None,
                    actions: &[A::SendErrorBusy],
                }
            }
            (Self::None, E::RequestUnauthorized) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Rejected,
                    actions: &[A::SendResultUnauthorized],
                }
            }
            (Self::None, E::RequestUnsupported) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Rejected,
                    actions: &[A::SendResultUnsupportedParameter],
                }
            }
            (Self::Requested, E::CardHeldElsewhere) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Queued,
                    actions: &[A::SendProgressQueued],
                }
            }
            (Self::Requested, E::CardAcquiredForConsent) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::AwaitingConsent,
                    actions: &[A::PresentConsent, A::SendProgressConsentShown],
                }
            }
            (Self::Queued, E::CardAcquiredForConsent) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::AwaitingConsent,
                    actions: &[A::PresentConsent, A::SendProgressConsentShown],
                }
            }
            (Self::Requested, E::CardAcquiredForRead) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::ExecuteRead],
                }
            }
            (Self::Queued, E::CardAcquiredForRead) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::ExecuteRead],
                }
            }
            (Self::AwaitingConsent, E::UserDenied) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Rejected,
                    actions: &[
                        A::DismissConsent,
                        A::SendResultUserCancelled,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::AwaitingConsent, E::UserApproved) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::DismissConsent, A::CheckRetryFloor, A::ConsumeCardCommand],
                }
            }
            (Self::AwaitingConsent, E::TravelApproved) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::DismissConsent, A::ConsumeCardCommand],
                }
            }
            (Self::Executing, E::TravelProgress) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::SendTravelProgress],
                }
            }
            (Self::Executing, E::TravelChunkReady) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::SendTravelChunk],
                }
            }
            (Self::Executing, E::TravelExpired) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Cancelled,
                    actions: &[
                        A::DiscardTravel,
                        A::SendResultOperationExpired,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::Requested, E::TravelChunkReceived) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Requested,
                    actions: &[A::BufferTravelChunk],
                }
            }
            (Self::Executing, E::WaitingForCard) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::SendProgressWaitingForCard],
                }
            }
            (Self::Executing, E::CardFound) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::SendProgressCardWaitEnded],
                }
            }
            (Self::Executing, E::WrongPin) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Executing,
                    actions: &[A::PromptPinAgain],
                }
            }
            (Self::Executing, E::RetryFloorRefused) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Rejected,
                    actions: &[
                        A::ClearOperationCredentials,
                        A::SendResultRetryFloor,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::Executing, E::CardSuccess) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Completed,
                    actions: &[
                        A::ClearOperationCredentials,
                        A::SendResultCompleted,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::Executing, E::CardError) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Rejected,
                    actions: &[
                        A::ClearOperationCredentials,
                        A::SendResultCardError,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::Requested, E::RequestExpired) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Cancelled,
                    actions: &[
                        A::DismissConsent,
                        A::SendResultOperationExpired,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::Queued, E::RequestExpired) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Cancelled,
                    actions: &[
                        A::DismissConsent,
                        A::SendResultOperationExpired,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::AwaitingConsent, E::RequestExpired) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::Cancelled,
                    actions: &[
                        A::DismissConsent,
                        A::SendResultOperationExpired,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::Requested, E::SessionClosed) => match role {
                EndpointRole::Proxy => Transition {
                    state: Self::None,
                    actions: &[
                        A::DismissConsent,
                        A::ClearOperationCredentials,
                        A::ReleaseCard,
                    ],
                },
                EndpointRole::Requester => Transition {
                    state: Self::None,
                    actions: &[A::ReportOperationLost],
                },
            },
            (Self::Queued, E::SessionClosed) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::None,
                    actions: &[
                        A::DismissConsent,
                        A::ClearOperationCredentials,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::AwaitingConsent, E::SessionClosed) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::None,
                    actions: &[
                        A::DismissConsent,
                        A::ClearOperationCredentials,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::Executing, E::SessionClosed) => {
                require_role(role, EndpointRole::Proxy)?;
                Transition {
                    state: Self::None,
                    actions: &[
                        A::ContinueCardExchangeLocally,
                        A::DiscardAnswer,
                        A::ClearOperationCredentials,
                        A::ReleaseCard,
                    ],
                }
            }
            (Self::None, E::RequestSent) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Requested,
                    actions: &[],
                }
            }
            (Self::Requested, E::ProgressReceived) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Requested,
                    actions: &[A::ShowProgress],
                }
            }
            (Self::Requested, E::ResultCompletedReceived) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Completed,
                    actions: &[A::ReleaseResult],
                }
            }
            (Self::Requested, E::ResultRejectedReceived) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Rejected,
                    actions: &[A::ReleaseFailure],
                }
            }
            (Self::Requested, E::ResultCancelledReceived) => {
                require_role(role, EndpointRole::Requester)?;
                Transition {
                    state: Self::Cancelled,
                    actions: &[A::ReleaseFailure],
                }
            }
            (Self::Completed | Self::Rejected | Self::Cancelled, _) => {
                return Err(TransitionError::TerminalOperation);
            }
            _ => return Err(TransitionError::UnexpectedInput),
        };
        Ok(transition)
    }
}
