// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CCID decoded response and interrupt notification types.

use alloc::vec::Vec;

/// Card presence status in slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardStatus {
    /// Card is present and active (powered).
    Active,
    /// Card is present but inactive.
    Inactive,
    /// No card present in slot.
    NotPresent,
}

/// Clock status reported by reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockStatus {
    /// Clock is running.
    Running,
    /// Clock stopped in low state.
    StoppedLow,
    /// Clock stopped in high state.
    StoppedHigh,
    /// Clock stopped in unknown state.
    StoppedUnknown,
}

/// Message chaining parameter reported by reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainParameter {
    /// Single complete message.
    Complete,
    /// First block of multi-block chain.
    Begin,
    /// Final block of multi-block chain.
    End,
    /// Intermediate block of multi-block chain.
    Continue,
    /// Command continuation expected.
    CommandContinuationExpected,
}

/// Decoded successful or failure CCID response.
#[derive(Clone, PartialEq, Eq)]
pub enum CcidResponse {
    /// Data block reply with card payload (e.g. ATR or R-APDU).
    DataBlock {
        /// Card power status.
        card_status: CardStatus,
        /// Message chain parameter.
        chain_parameter: ChainParameter,
        /// Received payload bytes.
        payload: Vec<u8>,
    },
    /// Slot status reply without payload.
    SlotStatus {
        /// Card power status.
        card_status: CardStatus,
        /// Card clock status.
        clock_status: ClockStatus,
    },
    /// Parameters reply with protocol information.
    Parameters {
        /// Card power status.
        card_status: CardStatus,
        /// Active protocol number (0 for T=0, 1 for T=1).
        protocol_num: u8,
        /// Parameter payload bytes.
        payload: Vec<u8>,
    },
    /// Command failed with error code.
    CommandFailure {
        /// Card power status.
        card_status: CardStatus,
        /// Signed error code.
        error_code: i8,
    },
    /// Time extension requested by reader.
    TimeExtension {
        /// Card power status.
        card_status: CardStatus,
        /// Waiting time multiplier.
        multiplier: u8,
    },
}

impl core::fmt::Debug for CcidResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DataBlock {
                card_status,
                chain_parameter,
                ..
            } => f
                .debug_struct("DataBlock")
                .field("card_status", card_status)
                .field("chain_parameter", chain_parameter)
                .field("payload", &"[redacted]")
                .finish(),
            Self::SlotStatus {
                card_status,
                clock_status,
            } => f
                .debug_struct("SlotStatus")
                .field("card_status", card_status)
                .field("clock_status", clock_status)
                .finish(),
            Self::Parameters {
                card_status,
                protocol_num,
                payload,
            } => f
                .debug_struct("Parameters")
                .field("card_status", card_status)
                .field("protocol_num", protocol_num)
                .field("payload", payload)
                .finish(),
            Self::CommandFailure {
                card_status,
                error_code,
            } => f
                .debug_struct("CommandFailure")
                .field("card_status", card_status)
                .field("error_code", error_code)
                .finish(),
            Self::TimeExtension {
                card_status,
                multiplier,
            } => f
                .debug_struct("TimeExtension")
                .field("card_status", card_status)
                .field("multiplier", multiplier)
                .finish(),
        }
    }
}

impl CcidResponse {
    /// Returns the card status for this response.
    #[must_use]
    pub const fn card_status(&self) -> CardStatus {
        match self {
            Self::DataBlock { card_status, .. }
            | Self::SlotStatus { card_status, .. }
            | Self::Parameters { card_status, .. }
            | Self::CommandFailure { card_status, .. }
            | Self::TimeExtension { card_status, .. } => *card_status,
        }
    }
}

/// Decoded interrupt slot change notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotChangeNotification {
    /// Per-slot presence indicator: `slot_presence[i]` is true if slot `i` has a card present.
    pub slot_presence: Vec<bool>,
    /// Per-slot change indicator: `slot_changed[i]` is true if slot `i` presence changed.
    pub slot_changed: Vec<bool>,
}

impl SlotChangeNotification {
    /// Check if a specific slot has a card present.
    #[must_use]
    pub fn is_card_present(&self, slot: u8) -> bool {
        self.slot_presence
            .get(slot as usize)
            .copied()
            .unwrap_or(false)
    }

    /// Check if a specific slot had its presence changed.
    #[must_use]
    pub fn has_slot_changed(&self, slot: u8) -> bool {
        self.slot_changed
            .get(slot as usize)
            .copied()
            .unwrap_or(false)
    }
}

/// Decoded hardware error notification from Interrupt-IN endpoint (USB-IF CCID Rev 1.1 §6.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareErrorNotification {
    /// Slot number where the hardware error occurred.
    pub slot: u8,
    /// Sequence number of bulk-OUT command that generated the error.
    pub seq: u8,
    /// Hardware error code reported by reader.
    pub hardware_error_code: u8,
}
