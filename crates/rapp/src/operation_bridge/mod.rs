// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Closed generated binding for the operations of one RAPP session
//! (RAPP v26.12.28 section 8).
//!
//! The platform transports only opaque encrypted frames and receives bounded
//! semantic actions. It never receives a generic decrypted protocol message,
//! raw APDU, CAN, PIN, PUK, or pair key. Nothing of an operation outlives its
//! session.

mod action;
mod bridge;
mod descriptor;
mod dispatch;
mod proxy;
mod requester;
mod travel;
mod types;

pub(crate) use action::EndedOperation;
pub use action::{RappBridgeAction, RappBridgeActionKind};
use bridge::OperationBridgeState;
pub use bridge::RappOperationBridge;
pub use descriptor::{
    RappCardKeyProfile, RappOperationDescriptor, RappOperationKind, RappSignatureAlgorithm,
};
pub use types::{
    RappCardReader, RappCloseReason, RappOperationResult, RappProgressEvent,
    RappRequesterSessionEnd, RappResultKind, RappTerminalReason, rapp_requester_session_end,
};

#[cfg(test)]
mod tests;
