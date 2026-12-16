// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Strict deterministic-CBOR wire representation for RAPP.

mod cbor;
mod envelope;
mod schema;
mod types;

#[cfg(test)]
mod tests;

pub(crate) use cbor::encode_deterministic_cbor_into;
pub use cbor::{decode_deterministic_cbor, encode_deterministic_cbor};
pub use envelope::{Envelope, SequenceGuard};
pub use types::{MessageType, WireError, WireValue};
