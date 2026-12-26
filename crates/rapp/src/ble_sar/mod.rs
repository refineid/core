// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The RAPP BLE segmentation and reassembly framing (RAPP v26.12.25 §5.3).
//!
//! Every message on the Channel Characteristic travels as one or more
//! fragments, each a 6-byte header (total length, chunk sequence, flags,
//! reserved) followed by payload. [`segment`] sends; [`BleSarReassembler`]
//! receives. Neither touches a radio.

mod error;
mod header;
mod reassembler;
mod segment;

#[cfg(test)]
mod tests;

pub use error::BleSarError;
pub use header::{
    BLE_MINIMUM_ATT_MTU, BLE_SAR_HEADER_SIZE, BLE_SAR_MAXIMUM_MESSAGE,
    BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD, BLE_SAR_REASSEMBLY_TIMEOUT_MS, BLE_SAR_SEQUENCE_LIMIT,
};
#[cfg(test)]
use header::{FragmentFlags, FragmentHeader, FragmentSequence, MessageLength};
pub use reassembler::BleSarReassembler;
pub use segment::{payload_capacity, segment};
