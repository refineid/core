// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! USB Chip Card Interface Device (CCID) protocol stack and transport engine for RefineID.
//!
//! Provides:
//! - [`descriptor`]: USB CCID Functional Descriptor parser (§5.1) validating exchange levels,
//!   message bounds, and multi-slot capabilities.
//! - [`codec`]: 10-byte bulk message encoders and decoders (§6.1, §6.2), slot change interrupt
//!   parsers (§6.3), and parameter structures.
//! - [`engine`]: Pure deterministic CCID state machine engine ([`CcidEngine`]) separated
//!   completely from OS threads and physical USB handles.
//! - [`transport`]: Synchronous smart card transport adapter ([`CcidCardTransport`]) implementing
//!   [`refineid_apdu::CardTransport`] over a platform [`UsbHostTransport`].
//!
//! ### Architecture and Execution Scope
//! - The core [`CcidEngine`] is designed as a pure deterministic state machine that accepts explicit
//!   events (such as hardware I/O completions, interrupt notifications, and monotonic deadlines)
//!   and outputs discrete transitions with zero side effects.
//! - [`CcidCardTransport`] provides the synchronous reference transport adapter for single-slot
//!   blocking operations (such as Android USB Host synchronous bulk endpoints or CLI tools).
//! - The asynchronous background daemon event pump (driving continuous interrupt transfers,
//!   monotonic deadlines, and concurrent cancellation) will be delivered in the companion
//!   Android service daemon slice.
//!
//! ### Hardware Validation Status
//! All protocol paths in this crate—including the `0010h` continuation kick requirement, mid-chain
//! sequence number echoing, extended APDU chained reassembly, and the abort control-bulk handshake—are
//! verified exclusively via deterministic unit tests and scripted synthetic USB host mock suites.
//! Observation against physical CCID readers and smart card silicon remains pending live hardware testing.

#![forbid(unsafe_code)]

extern crate alloc;

pub mod codec;
pub mod daemon;
pub mod descriptor;
pub mod engine;
pub mod error;
pub mod hotplug;
pub mod transport;

pub use codec::{
    CardStatus, CcidResponse, ChainParameter, ClockStatus, HardwareErrorNotification,
    SlotChangeNotification,
};
pub use daemon::{CcidDaemon, CcidEventPoller, CcidSlotEvent, SlotState};
pub use descriptor::{CcidExchangeLevel, CcidFunctionalDescriptor};
pub use engine::{
    Action, CardGen, CcidEngine, ChainLevel, ConnectionGen, Deadline, DeadlineId, DurationMs,
    InputEvent, IoCompletion, MonotonicTime, Operation, OperationId, OperationResult, PowerVoltage,
    SlotIndex, Transition, UsbInterface, WaitingInteger,
};
pub use error::{CcidDescriptorError, CcidError, CcidIoError, CcidProtocolDesync};
pub use hotplug::{
    MockHotplugMonitor, PlatformHotplugMonitor, UsbDeviceId, UsbHotplugEvent, UsbHotplugMonitor,
};
pub use transport::{CardProtocol, CcidCardTransport, UsbHostTransport};
