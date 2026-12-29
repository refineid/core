// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Internal dispatch, frame-receive, and session-teardown helpers for
//! [`super::RappOperationBridge`].

use super::{EndedOperation, OperationBridgeState, RappBridgeAction, RappBridgeActionKind};
use crate::{
    AuthorizedCardCommand, BinaryFrame, CardPresence, CardStatusMessage, EndpointError,
    EstablishedSessionRuntime, OperationId, OperationRequest, ProxyDispatch, ProxyOperationEngine,
    RequesterDispatch, RuntimeError, RuntimeReceive, TypedMessage, bindings::RappBindingError,
};

/// End every operation of a closing session; returns the operation that
/// ended with it. A session whose close went out waits for the peer's echo
/// in `Closing`; any other is `Closed`.
pub(super) fn close_down(state: &mut OperationBridgeState) -> EndedOperation {
    let ended = match state {
        OperationBridgeState::Requester { engine, .. } => EndedOperation::requester(engine),
        OperationBridgeState::Proxy { engine, .. } => EndedOperation::proxy(engine),
        OperationBridgeState::Closing { .. } | OperationBridgeState::Closed => {
            EndedOperation::default()
        }
    };
    let previous = core::mem::replace(state, OperationBridgeState::Closed);
    if let OperationBridgeState::Requester { runtime, .. }
    | OperationBridgeState::Proxy { runtime, .. }
    | OperationBridgeState::Closing { runtime } = previous
        && runtime.awaits_close_echo()
    {
        *state = OperationBridgeState::Closing { runtime };
    }
    ended
}

/// The sealed `protocol_violation` close of a session an operation engine
/// closed.
pub(super) fn violation_notice(received: RuntimeReceive) -> Option<BinaryFrame> {
    match received {
        RuntimeReceive::ViolationClosed { notice, .. } => notice,
        _ => None,
    }
}

pub(super) fn requester_dispatch(dispatch: RequesterDispatch) -> RappBridgeAction {
    match dispatch {
        RequesterDispatch::CardStatus(CardStatusMessage {
            card,
            reader,
            travel,
        }) => {
            let (card_present, certificate_fingerprint, signing, card_travel) = match card {
                CardPresence::Present(fingerprint, signing, capability) => (
                    true,
                    Some(fingerprint.as_bytes().to_vec()),
                    signing,
                    Some(capability),
                ),
                CardPresence::Absent => (
                    false,
                    None,
                    crate::RappSigningAvailability::Unavailable,
                    None,
                ),
            };
            RappBridgeAction {
                travel: Some(travel),
                card_travel,
                card_present: Some(card_present),
                certificate_fingerprint,
                card_reader: Some(reader.into()),
                signing: Some(signing),
                ..RappBridgeAction::simple(RappBridgeActionKind::CardStatus)
            }
        }
        RequesterDispatch::Progress {
            operation_id,
            event,
        } => RappBridgeAction {
            progress_event: Some(event.into()),
            accepted: if let crate::ProgressEvent::TravelRead(p) = event {
                Some(p.accepted())
            } else {
                None
            },
            total: if let crate::ProgressEvent::TravelRead(p) = event {
                Some(p.total())
            } else {
                None
            },
            ..RappBridgeAction::for_operation(RappBridgeActionKind::Progress, operation_id)
        },
        RequesterDispatch::Completed {
            operation_id,
            result,
        } => RappBridgeAction {
            result: Some(result.into()),
            ..RappBridgeAction::for_operation(RappBridgeActionKind::Completed, operation_id)
        },
        RequesterDispatch::Ended {
            operation_id,
            error,
            ..
        }
        | RequesterDispatch::Refused {
            operation_id,
            error,
        } => RappBridgeAction {
            terminal_reason: Some(error.into()),
            ..RappBridgeAction::for_operation(RappBridgeActionKind::Terminal, operation_id)
        },
        RequesterDispatch::TravelInterrupted(id) => {
            RappBridgeAction::for_operation(RappBridgeActionKind::SessionClosed, id)
        }
        RequesterDispatch::Buffered
        | RequesterDispatch::PeerError(_)
        | RequesterDispatch::Ignored(_)
        | RequesterDispatch::NotOperation(_) => {
            RappBridgeAction::simple(RappBridgeActionKind::NoAction)
        }
    }
}

pub(super) fn proxy_dispatch(
    runtime: &mut EstablishedSessionRuntime,
    engine: &mut ProxyOperationEngine,
    live_request: Option<&OperationRequest>,
    dispatch: ProxyDispatch,
) -> RappBridgeAction {
    match dispatch {
        ProxyDispatch::InspectPrerequisites(operation_id) => RappBridgeAction {
            operation: live_request
                .filter(|request| request.operation_id == operation_id)
                .map(|request| (&request.operation).into()),
            ..RappBridgeAction::for_operation(
                RappBridgeActionKind::InspectPrerequisites,
                operation_id,
            )
        },
        ProxyDispatch::AwaitConsent(operation_id) => RappBridgeAction {
            operation: live_request
                .filter(|request| request.operation_id == operation_id)
                .map(|request| (&request.operation).into()),
            ..RappBridgeAction::for_operation(RappBridgeActionKind::AwaitUserApproval, operation_id)
        },
        ProxyDispatch::ExecuteSafeRead { operation_id, read } => RappBridgeAction {
            operation: Some(read.operation().into()),
            ..RappBridgeAction::for_operation(RappBridgeActionKind::ExecuteSafeRead, operation_id)
        },
        ProxyDispatch::ExecuteCardCommand {
            operation_id,
            command,
        } => {
            let operation = command.execute(AuthorizedCardCommand::into_operation);
            RappBridgeAction {
                operation: Some((&operation).into()),
                ..RappBridgeAction::for_operation(
                    RappBridgeActionKind::ExecuteCardCommand,
                    operation_id,
                )
            }
        }
        ProxyDispatch::Send(message) => {
            let operation_id = referenced_operation_id(&message);
            let mut action = send_proxy(runtime, engine, operation_id, &message);
            action.more_travel_frames = matches!(message, TypedMessage::TravelChunk(_))
                && action.kind == RappBridgeActionKind::SendFrame;
            action
        }
        ProxyDispatch::NotOperation(_) => RappBridgeAction::simple(RappBridgeActionKind::NoAction),
    }
}

pub(super) fn send_proxy(
    runtime: &mut EstablishedSessionRuntime,
    engine: &mut ProxyOperationEngine,
    operation_id: Option<OperationId>,
    message: &TypedMessage,
) -> RappBridgeAction {
    if let Ok(frame) = runtime.endpoint_mut().send(message) {
        RappBridgeAction::send(operation_id, frame)
    } else {
        runtime.close_session();
        RappBridgeAction::session_closed(EndedOperation::proxy(engine))
    }
}

pub(super) enum RuntimeFrame {
    Message(TypedMessage),
    Action(RappBridgeAction),
    Closed(RappBridgeAction),
}

pub(super) fn receive_runtime(
    runtime: &mut EstablishedSessionRuntime,
    frame: &BinaryFrame,
    now_ms: u64,
) -> Result<RuntimeFrame, RappBindingError> {
    let received = match runtime.receive(frame, now_ms) {
        Ok(received) => received,
        Err(RuntimeError::Receive(EndpointError::SessionClosed)) => {
            return Ok(RuntimeFrame::Closed(RappBridgeAction::session_closed(
                EndedOperation::default(),
            )));
        }
        Err(_) => return Err(RappBindingError::ProtocolFailure),
    };
    Ok(match received {
        RuntimeReceive::Message(message) => RuntimeFrame::Message(message),
        RuntimeReceive::Send(frame) => RuntimeFrame::Action(RappBridgeAction::send(None, frame)),
        RuntimeReceive::LivenessConfirmed | RuntimeReceive::IgnoredStalePong => {
            RuntimeFrame::Action(RappBridgeAction::simple(RappBridgeActionKind::NoAction))
        }
        RuntimeReceive::SessionClosed(_) => {
            RuntimeFrame::Closed(RappBridgeAction::session_closed(EndedOperation::default()))
        }
        RuntimeReceive::ViolationClosed { notice, .. } => {
            RuntimeFrame::Closed(RappBridgeAction::violation_closed(notice))
        }
        RuntimeReceive::PeerClosed { reason, echo } => {
            RuntimeFrame::Closed(RappBridgeAction::peer_closed(reason.into(), echo))
        }
        RuntimeReceive::CloseAcknowledged { .. } | RuntimeReceive::IgnoredWhileClosing => {
            RuntimeFrame::Action(RappBridgeAction::simple(RappBridgeActionKind::NoAction))
        }
    })
}

pub(super) fn live(
    live_request: Option<&OperationRequest>,
    operation_id: OperationId,
) -> Result<&OperationRequest, RappBindingError> {
    live_request
        .filter(|request| request.operation_id == operation_id)
        .ok_or(RappBindingError::WrongPhase)
}

pub(super) fn decode_operation_id(bytes: &[u8]) -> Result<OperationId, RappBindingError> {
    OperationId::reconstruct(bytes).map_err(|_| RappBindingError::InvalidInput)
}

pub(super) const fn require_lifetime(maximum_lifetime_ms: u64) -> Result<(), RappBindingError> {
    if maximum_lifetime_ms == 0 {
        Err(RappBindingError::InvalidInput)
    } else {
        Ok(())
    }
}

const fn referenced_operation_id(message: &TypedMessage) -> Option<OperationId> {
    match message {
        TypedMessage::OperationRequest(request) => Some(request.operation_id),
        TypedMessage::OperationRequestRefused(refusal) => Some(refusal.operation_id),
        TypedMessage::OperationResult(result) => Some(result.operation_id),
        TypedMessage::TravelChunk(chunk) => Some(chunk.operation_id),
        TypedMessage::OperationProgress(progress) => Some(progress.operation_id),
        TypedMessage::Error(error) => error.operation_id,
        _ => None,
    }
}
