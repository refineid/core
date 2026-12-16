// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! State-machine operations, input events, output actions, and transitions for [`super::CcidEngine`].

use super::primitives::{
    CardGen, ChainLevel, Deadline, DeadlineId, OperationId, PowerVoltage, SlotIndex, WaitingInteger,
};
use crate::error::CcidError;
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Non-secret descriptor of an in-flight operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingOperation {
    PowerOn,
    PowerOff,
    GetSlotStatus,
    GetParameters,
    SetParametersT0,
    TransferBlock,
    Secure,
    Abort,
}

/// Logical operation requested by the application.
#[derive(PartialEq, Eq)]
pub enum Operation {
    /// Cold or warm reset / power on the card slot.
    PowerOn {
        /// Voltage selection for slot power-on.
        voltage: PowerVoltage,
    },
    /// Cut power to the card slot.
    PowerOff,
    /// Query card presence and slot status.
    GetSlotStatus,
    /// Read active slot parameters (T=0 / T=1 parameters).
    GetParameters,
    /// Configure T=0 parameters.
    SetParametersT0 {
        /// Fi/Di transmission factor.
        fi_di: u8,
        /// Guard time.
        guard_time: u8,
        /// Waiting integer.
        waiting_integer: u8,
        /// Clock stop parameter.
        clock_stop: u8,
        /// Inverse convention indicator.
        inverse_convention: bool,
    },
    /// Transfer an APDU or TPDU block to the card.
    TransferBlock {
        /// Waiting integer / block waiting integer.
        b_wi: WaitingInteger,
        /// Command chaining level parameter.
        chain_level: ChainLevel,
        /// Command payload bytes.
        data: Zeroizing<Vec<u8>>,
    },
    /// Secure PIN verification or modification on reader PIN pad.
    Secure {
        /// Waiting integer / block waiting integer.
        b_wi: WaitingInteger,
        /// Command chaining level parameter.
        chain_level: ChainLevel,
        /// Command payload bytes (PIN format and template).
        data: Zeroizing<Vec<u8>>,
    },
    /// Abort an ongoing or stalled command.
    Abort,
}

impl Operation {
    /// Power on the slot with automatic voltage selection.
    #[must_use]
    pub const fn power_on_auto() -> Self {
        Self::PowerOn {
            voltage: PowerVoltage::Auto,
        }
    }

    /// Construct an unfragmented `TransferBlock` operation with the default waiting integer.
    #[must_use]
    pub fn transfer(data: Vec<u8>) -> Self {
        Self::TransferBlock {
            b_wi: WaitingInteger::DEFAULT,
            chain_level: ChainLevel::Single,
            data: Zeroizing::new(data),
        }
    }

    /// Construct an unfragmented `Secure` PIN-pad operation with the default waiting integer.
    #[must_use]
    pub fn secure(data: Vec<u8>) -> Self {
        Self::Secure {
            b_wi: WaitingInteger::DEFAULT,
            chain_level: ChainLevel::Single,
            data: Zeroizing::new(data),
        }
    }
}

impl core::fmt::Debug for Operation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PowerOn { voltage } => {
                f.debug_struct("PowerOn").field("voltage", voltage).finish()
            }
            Self::PowerOff => write!(f, "PowerOff"),
            Self::GetSlotStatus => write!(f, "GetSlotStatus"),
            Self::GetParameters => write!(f, "GetParameters"),
            Self::SetParametersT0 {
                fi_di,
                guard_time,
                waiting_integer,
                clock_stop,
                inverse_convention,
            } => f
                .debug_struct("SetParametersT0")
                .field("fi_di", fi_di)
                .field("guard_time", guard_time)
                .field("waiting_integer", waiting_integer)
                .field("clock_stop", clock_stop)
                .field("inverse_convention", inverse_convention)
                .finish(),
            Self::TransferBlock {
                b_wi, chain_level, ..
            } => f
                .debug_struct("TransferBlock")
                .field("b_wi", b_wi)
                .field("chain_level", chain_level)
                .field("data", &"[redacted]")
                .finish(),
            Self::Secure {
                b_wi, chain_level, ..
            } => f
                .debug_struct("Secure")
                .field("b_wi", b_wi)
                .field("chain_level", chain_level)
                .field("data", &"[redacted]")
                .finish(),
            Self::Abort => write!(f, "Abort"),
        }
    }
}

/// Outcome of a completed logical operation.
#[derive(Clone, PartialEq, Eq)]
pub enum OperationResult {
    /// Power on succeeded, returning ATR bytes.
    PowerOn(Vec<u8>),
    /// Power off succeeded.
    PowerOff,
    /// Slot status retrieved.
    SlotStatus {
        /// Card status (active, inactive, not present).
        card_present: bool,
    },
    /// Active parameters retrieved.
    Parameters(Vec<u8>),
    /// Set parameters succeeded.
    ParametersSet,
    /// Transfer block succeeded, returning response payload (R-APDU).
    TransferBlock(Vec<u8>),
    /// Secure PIN operation succeeded, returning response payload.
    Secure(Vec<u8>),
    /// Abort completed.
    Aborted,
}

impl core::fmt::Debug for OperationResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PowerOn(atr) => f.debug_tuple("PowerOn").field(atr).finish(),
            Self::PowerOff => write!(f, "PowerOff"),
            Self::SlotStatus { card_present } => f
                .debug_struct("SlotStatus")
                .field("card_present", card_present)
                .finish(),
            Self::Parameters(p) => f.debug_tuple("Parameters").field(p).finish(),
            Self::ParametersSet => write!(f, "ParametersSet"),
            Self::TransferBlock(_) => f
                .debug_struct("TransferBlock")
                .field("payload", &"[redacted]")
                .finish(),
            Self::Secure(_) => f
                .debug_struct("Secure")
                .field("payload", &"[redacted]")
                .finish(),
            Self::Aborted => write!(f, "Aborted"),
        }
    }
}

/// I/O completion report from the platform USB executor.
#[derive(Clone, PartialEq, Eq)]
pub enum IoCompletion {
    /// Bulk-IN read completed with received bytes.
    BulkIn(Vec<u8>),
    /// Bulk-OUT write completed with transferred byte count.
    BulkOut {
        /// Number of bytes actually transferred.
        transferred: usize,
    },
    /// Control transfer completed.
    Control,
    /// Hardware I/O failed.
    Failure(CcidError),
}

impl core::fmt::Debug for IoCompletion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BulkIn(_) => f
                .debug_struct("BulkIn")
                .field("data", &"[redacted]")
                .finish(),
            Self::BulkOut { transferred } => f
                .debug_struct("BulkOut")
                .field("transferred", transferred)
                .finish(),
            Self::Control => write!(f, "Control"),
            Self::Failure(e) => f.debug_tuple("Failure").field(e).finish(),
        }
    }
}

/// Input event presented to the engine.
#[derive(Debug, PartialEq, Eq)]
pub enum InputEvent {
    /// Start a new logical operation.
    Start {
        /// Operation identifier.
        id: OperationId,
        /// Operation to perform.
        op: Operation,
    },
    /// Low-level USB transfer completion.
    IoCompleted(IoCompletion),
    /// Interrupt-IN packet received from reader.
    InterruptReceived(Vec<u8>),
    /// Deadline expired.
    DeadlineExpired(DeadlineId),
    /// Cancel a running operation.
    Cancel(OperationId),
    /// USB device connection was lost or disconnected.
    ConnectionLost,
}

/// Discrete action produced by the state machine for the platform executor.
#[derive(PartialEq, Eq)]
pub enum Action {
    /// Submit raw bytes to Bulk-OUT endpoint.
    SubmitBulkOut {
        /// Sequence number for correlation.
        seq: u8,
        /// Message packet.
        data: Zeroizing<Vec<u8>>,
    },
    /// Submit read to Bulk-IN endpoint.
    SubmitBulkIn {
        /// Buffer capacity needed.
        buffer_size: usize,
    },
    /// Submit a standard USB Control transfer (e.g. for CCID ABORT §5.3.1).
    SubmitControl {
        /// `bmRequestType`
        request_type: u8,
        /// `bRequest`
        request: u8,
        /// `wValue`
        value: u16,
        /// `wIndex` (interface number)
        index: u16,
        /// Control payload data.
        data: Vec<u8>,
    },
    /// Complete a logical operation.
    Complete {
        /// Operation identifier.
        id: OperationId,
        /// Result or error.
        result: Result<OperationResult, CcidError>,
    },
    /// Publish card presence change to application.
    PublishSlotChange {
        /// Card slot number.
        slot: SlotIndex,
        /// Whether card is present.
        card_present: bool,
        /// Incrementing card generation counter.
        card_gen: CardGen,
    },
    /// Cancel active USB transfers.
    CancelTransfers,
}

impl core::fmt::Debug for Action {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SubmitBulkOut { seq, .. } => f
                .debug_struct("SubmitBulkOut")
                .field("seq", seq)
                .field("data", &"[redacted]")
                .finish(),
            Self::SubmitBulkIn { buffer_size } => f
                .debug_struct("SubmitBulkIn")
                .field("buffer_size", buffer_size)
                .finish(),
            Self::SubmitControl {
                request_type,
                request,
                value,
                index,
                ..
            } => f
                .debug_struct("SubmitControl")
                .field("request_type", request_type)
                .field("request", request)
                .field("value", value)
                .field("index", index)
                .field("data", &"[redacted]")
                .finish(),
            Self::Complete { id, result } => f
                .debug_struct("Complete")
                .field("id", id)
                .field("result", result)
                .finish(),
            Self::PublishSlotChange {
                slot,
                card_present,
                card_gen,
            } => f
                .debug_struct("PublishSlotChange")
                .field("slot", slot)
                .field("card_present", card_present)
                .field("card_gen", card_gen)
                .finish(),
            Self::CancelTransfers => write!(f, "CancelTransfers"),
        }
    }
}

/// Complete output transition from an engine step.
#[derive(Debug, PartialEq, Eq)]
pub struct Transition {
    /// Ordered actions to execute.
    pub actions: Vec<Action>,
    /// Optional next deadline to arm.
    pub next_deadline: Option<Deadline>,
}

impl Transition {
    /// Construct a transition with a single action.
    #[must_use]
    pub fn single(action: Action) -> Self {
        Self {
            actions: alloc::vec![action],
            next_deadline: None,
        }
    }

    /// Construct an empty transition.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            actions: Vec::new(),
            next_deadline: None,
        }
    }
}
