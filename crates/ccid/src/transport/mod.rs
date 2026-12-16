// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CCID card transport adapter implementing [`refineid_apdu::CardTransport`].
//!
//! Connects the deterministic [`CcidEngine`](crate::engine::CcidEngine) with a platform-provided
//! [`UsbHostTransport`] (e.g. Android USB Host API, libusb, or mock).
//! Handles:
//! - T=0 / T=1 APDU and TPDU preparation.
//! - ISO 7816-4 `SW=61xx` `GET RESPONSE` chaining.
//! - ISO 7816-4 `SW=6Cxx` wrong-Le single retry on eligible read commands.
//! - Single-shot credential transmission with zeroized scratch buffers.
//! - USB CCID Class-Specific Abort (§5.3.1) on timeout or cancel.

mod exchange;
mod protocol;
mod session;
#[cfg(test)]
mod tests;

pub use protocol::{CardProtocol, UsbHostTransport};
pub use session::CcidCardTransport;

#[cfg(test)]
use crate::descriptor::{CcidExchangeLevel, CcidFunctionalDescriptor};
#[cfg(test)]
use crate::engine::Operation;
#[cfg(test)]
use crate::error::CcidError;
#[cfg(test)]
use alloc::collections::VecDeque;
#[cfg(test)]
use refineid_apdu::iso7816::GetResponse;
#[cfg(test)]
use refineid_apdu::{CardTransport, TransportOutcome};
