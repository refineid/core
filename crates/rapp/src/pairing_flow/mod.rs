// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Manual pairing from one-use offer through mutually confirmed grants.

mod confirmation;
mod error;
mod handshake;
mod storage;

#[cfg(test)]
mod tests;

#[cfg(test)]
use crate::DisplayText;
use crate::{BinaryFrame, SecureChannel, TypedMessage};

pub use confirmation::PairingConfirmation;
pub use error::PairingError;
#[allow(
    unused_imports,
    reason = "preserve pub(crate) item path from pairing_flow"
)]
pub(crate) use handshake::handshake_role;
pub use handshake::{PairingAttemptFailure, PairingHandshake};
pub use storage::{ActivePairing, PairingStorage};

fn seal_typed(
    channel: &mut SecureChannel,
    message: &TypedMessage,
) -> Result<BinaryFrame, PairingError> {
    let body = message.to_wire_body().map_err(PairingError::Message)?;
    channel
        .seal(message.message_type(), body)
        .map_err(PairingError::Crypto)
}

fn open_typed(
    channel: &mut SecureChannel,
    frame: &BinaryFrame,
    now_ms: u64,
) -> Result<TypedMessage, PairingError> {
    let envelope = channel.open(frame).map_err(PairingError::Open)?;
    TypedMessage::from_envelope(envelope, now_ms).map_err(PairingError::Message)
}
