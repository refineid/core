// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Pure deterministic CCID state machine engine.
//!
//! Separated completely from physical I/O, threads, and OS handles.
//! Accepts explicit events and monotonic time, returning discrete actions and deadlines.

mod bulk_in;
mod messages;
mod primitives;
mod step;

#[cfg(test)]
mod tests;

pub use messages::{Action, InputEvent, IoCompletion, Operation, OperationResult, Transition};
pub use primitives::{
    CardGen, ChainLevel, ConnectionGen, Deadline, DeadlineId, DurationMs, MonotonicTime,
    OperationId, PowerVoltage, SlotIndex, UsbInterface, WaitingInteger,
};

use crate::codec::CCID_HEADER_SIZE;
use crate::descriptor::{CcidExchangeLevel, CcidFunctionalDescriptor};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use messages::PendingOperation;
use zeroize::Zeroizing;

/// Default timeout for CCID engine operations in milliseconds.
pub const DEFAULT_ENGINE_TIMEOUT_MS: u64 = 5_000;

/// Default waiting unit in milliseconds for time-extension calculations (CCID Rev 1.1 §6.2.6).
pub const DEFAULT_WAITING_UNIT_MS: u32 = 1_000;

/// Maximum attempts to drain stale Bulk-IN packets following an abort handshake (CCID Rev 1.1 §5.3.1).
pub const MAX_ABORT_DRAIN_ATTEMPTS: u8 = 5;

/// Most time extensions one operation may chain before the host treats the
/// reader as stalled. USB-IF CCID Rev 1.1 section 6.2.6 does not bound how
/// many `RDR_to_PC_DataBlock` frames with `bmCommandStatus` = 2 a reader may
/// send for one command; this count is host policy.
pub const MAX_TIME_EXTENSIONS: u32 = 60;

/// Longest total wait one operation may accumulate through time extensions,
/// in milliseconds, measured from the operation's start. USB-IF CCID Rev 1.1
/// section 6.2.6 bounds neither the `bError` multiplier nor the number of
/// extensions; this is host policy: ten seconds, several times the slowest
/// card computation a FINEID profile performs, so a stalled reader fails
/// the operation quickly.
pub const MAX_TIME_EXTENSION_WALL_MS: u64 = 10_000;

/// Bit shift placing `bSeq` into the upper byte of the USB CCID ABORT control `wValue`.
pub(super) const ABORT_VALUE_SEQ_SHIFT: u32 = 8;

/// Pure deterministic CCID protocol engine for a single CCID slot.
pub struct CcidEngine {
    /// Hardware interface index.
    interface: UsbInterface,
    /// Physical CCID slot index (`bSlot`).
    slot: SlotIndex,
    /// Monotonically increasing card generation (bumped on card removal/replacement).
    card_gen: CardGen,
    /// Monotonically increasing connection generation.
    connection_gen: ConnectionGen,
    /// Next CCID sequence number (0..=255).
    next_seq: u8,
    /// Whether a card is currently physically present in the slot.
    card_present: bool,
    /// Whether the card has completed ATR power-on activation.
    activated: bool,
    /// Whether the underlying USB CCID device connection is alive.
    connected: bool,
    /// Whether a timeout or desync occurred requiring slot abort recovery.
    needs_recovery: bool,
    /// Negotiated exchange level from descriptor.
    exchange_level: CcidExchangeLevel,
    /// Maximum CCID message length.
    max_message_length: usize,
    /// Maximum APDU/TPDU payload length supported by reader.
    max_payload_length: usize,
    /// Maximum slot index for multi-slot notifications.
    max_slot_index: u8,

    // Internal state tracking
    pending_op: Option<(OperationId, PendingOperation)>,
    expected_response_type: u8,
    expected_seq: u8,
    expected_bulk_out_len: usize,
    active_deadline_id: u64,
    current_deadline: Option<Deadline>,
    default_timeout: DurationMs,
    chain_buffer: Option<Zeroizing<Vec<u8>>>,
    chain_fragment_count: usize,
    chain_empty_fragments: usize,
    outgoing_chain: VecDeque<Zeroizing<Vec<u8>>>,
    pending_b_wi: WaitingInteger,
    wtx_count: u32,
    /// Monotonic time at which the pending operation started.
    op_started_at: MonotonicTime,
    abort_drain_count: u8,
    waiting_unit_ms: u32,
}

impl core::fmt::Debug for CcidEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CcidEngine")
            .field("interface", &self.interface)
            .field("slot", &self.slot)
            .field("card_gen", &self.card_gen)
            .field("connection_gen", &self.connection_gen)
            .field("next_seq", &self.next_seq)
            .field("card_present", &self.card_present)
            .field("activated", &self.activated)
            .field("connected", &self.connected)
            .field("needs_recovery", &self.needs_recovery)
            .field("exchange_level", &self.exchange_level)
            .field("max_message_length", &self.max_message_length)
            .field("max_payload_length", &self.max_payload_length)
            .field("max_slot_index", &self.max_slot_index)
            .field("pending_op", &self.pending_op)
            .field("expected_response_type", &self.expected_response_type)
            .field("expected_seq", &self.expected_seq)
            .field("expected_bulk_out_len", &self.expected_bulk_out_len)
            .field("active_deadline_id", &self.active_deadline_id)
            .field("current_deadline", &self.current_deadline)
            .field("default_timeout", &self.default_timeout)
            .field("chain_buffer", &"[redacted]")
            .field("outgoing_chain", &"[redacted]")
            .field("wtx_count", &self.wtx_count)
            .field("op_started_at", &self.op_started_at)
            .field("abort_drain_count", &self.abort_drain_count)
            .field("waiting_unit_ms", &self.waiting_unit_ms)
            .finish()
    }
}

impl CcidEngine {
    /// Create a new CCID engine instance from a validated functional descriptor.
    #[must_use]
    pub fn new(
        interface: UsbInterface,
        slot: SlotIndex,
        connection_gen: ConnectionGen,
        descriptor: &CcidFunctionalDescriptor,
    ) -> Self {
        Self {
            interface,
            slot,
            card_gen: CardGen::INITIAL,
            connection_gen,
            next_seq: 0,
            card_present: false,
            activated: false,
            connected: true,
            needs_recovery: false,
            exchange_level: descriptor.exchange_level(),
            max_message_length: descriptor.maximum_message_length(),
            max_payload_length: descriptor.maximum_transfer_block_length(),
            max_slot_index: descriptor.max_slot_index(),
            pending_op: None,
            expected_response_type: 0,
            expected_seq: 0,
            expected_bulk_out_len: 0,
            active_deadline_id: 0,
            current_deadline: None,
            default_timeout: DurationMs::from_millis(DEFAULT_ENGINE_TIMEOUT_MS),
            chain_buffer: None,
            chain_fragment_count: 0,
            chain_empty_fragments: 0,
            outgoing_chain: VecDeque::new(),
            pending_b_wi: WaitingInteger::DEFAULT,
            wtx_count: 0,
            op_started_at: MonotonicTime::ZERO,
            abort_drain_count: 0,
            waiting_unit_ms: DEFAULT_WAITING_UNIT_MS,
        }
    }

    /// USB interface number for control transfers.
    #[must_use]
    pub const fn interface(&self) -> UsbInterface {
        self.interface
    }

    /// Target slot index on the reader.
    #[must_use]
    pub const fn slot(&self) -> SlotIndex {
        self.slot
    }

    /// Monotonically increasing card generation (bumped on card removal/replacement).
    #[must_use]
    pub const fn card_gen(&self) -> CardGen {
        self.card_gen
    }

    /// Monotonically increasing connection generation.
    #[must_use]
    pub const fn connection_gen(&self) -> ConnectionGen {
        self.connection_gen
    }

    /// Next command sequence number to assign.
    #[must_use]
    pub const fn next_seq(&self) -> u8 {
        self.next_seq
    }

    /// Whether smart card presence is currently indicated.
    #[must_use]
    pub const fn is_card_present(&self) -> bool {
        self.card_present
    }

    /// Whether the smart card is powered and activated.
    #[must_use]
    pub const fn is_activated(&self) -> bool {
        self.activated
    }

    /// Whether a logical operation is currently in flight.
    #[must_use]
    pub const fn has_pending_operation(&self) -> bool {
        self.pending_op.is_some()
    }

    /// Sets card activation state (and updates presence accordingly).
    pub fn set_activated(&mut self, activated: bool) {
        self.activated = activated;
        if activated {
            self.card_present = true;
        }
    }

    /// Mark the card as deactivated.
    pub fn mark_deactivated(&mut self) {
        self.activated = false;
    }

    /// Whether the underlying USB CCID device connection is alive.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.connected
    }

    /// Whether a timeout or desync occurred requiring slot abort recovery.
    #[must_use]
    pub const fn needs_recovery(&self) -> bool {
        self.needs_recovery
    }

    /// Negotiated exchange level from descriptor.
    #[must_use]
    pub const fn exchange_level(&self) -> CcidExchangeLevel {
        self.exchange_level
    }

    /// Maximum CCID message length.
    #[must_use]
    pub const fn max_message_length(&self) -> usize {
        self.max_message_length
    }

    /// Maximum APDU/TPDU payload length supported by reader.
    #[must_use]
    pub const fn max_payload_length(&self) -> usize {
        self.max_payload_length
    }

    /// Maximum slot index for multi-slot notifications.
    #[must_use]
    pub const fn max_slot_index(&self) -> u8 {
        self.max_slot_index
    }

    /// Base waiting unit in milliseconds for time-extension calculations.
    #[must_use]
    pub const fn waiting_unit(&self) -> DurationMs {
        DurationMs::from_millis(self.waiting_unit_ms as u64)
    }

    /// Configure base waiting unit in milliseconds for time-extension calculations (CCID Rev 1.1 §6.2.6).
    pub fn set_waiting_unit_ms(&mut self, ms: u32) {
        self.waiting_unit_ms = ms.max(1);
    }

    /// Allocate the next sequence number and record it as expected.
    pub(super) fn allocate_seq(&mut self) -> u8 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.expected_seq = seq;
        seq
    }

    /// Arm a fresh deadline at `expires_at` and return it.
    pub(super) fn arm_deadline(&mut self, expires_at: MonotonicTime) -> Deadline {
        self.active_deadline_id = self.active_deadline_id.wrapping_add(1);
        let dl = Deadline {
            id: DeadlineId(self.active_deadline_id),
            expires_at,
        };
        self.current_deadline = Some(dl);
        dl
    }

    /// Buffer size required for the next Bulk-IN transfer.
    pub(super) fn bulk_in_buffer_size(&self) -> usize {
        self.max_message_length.max(CCID_HEADER_SIZE)
    }

    /// Mark the card absent and deactivated, bumping `card_gen`.
    pub(super) fn revoke_card(&mut self) {
        self.card_present = false;
        self.activated = false;
        self.card_gen = self.card_gen.next();
    }

    /// Clear transient state owned by a terminating pending operation.
    pub(super) fn clear_pending_buffers(&mut self) {
        self.current_deadline = None;
        self.chain_buffer = None;
        self.chain_fragment_count = 0;
        self.chain_empty_fragments = 0;
        self.outgoing_chain.clear();
    }
}
