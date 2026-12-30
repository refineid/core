// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Invariant-checking test harness and frame builders for [`CcidEngine`].

mod invariants;
mod lifecycle;

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::{
    Action, CardGen, CcidEngine, ConnectionGen, Deadline, DurationMs, InputEvent, IoCompletion,
    MonotonicTime, Operation, OperationId, OperationResult, SlotIndex, Transition, UsbInterface,
};
use crate::codec::{
    CARD_STATUS_ACTIVE, CARD_STATUS_INACTIVE, CARD_STATUS_NOT_PRESENT, CHAIN_BEGIN, CHAIN_COMPLETE,
    CHAIN_CONTINUE, CHAIN_END, COMMAND_STATUS_FAILED, COMMAND_STATUS_SHIFT,
    COMMAND_STATUS_TIME_EXTENSION, RDR_TO_PC_DATA_BLOCK, RDR_TO_PC_HARDWARE_ERROR,
    RDR_TO_PC_NOTIFY_SLOT_CHANGE, RDR_TO_PC_PARAMETERS, RDR_TO_PC_SLOT_STATUS,
};
use crate::descriptor::{
    AUTOMATIC_ACTIVATION, CcidExchangeLevel, CcidFunctionalDescriptor,
    SHORT_AND_EXTENDED_APDU_EXCHANGE, SHORT_APDU_EXCHANGE,
};
use crate::error::CcidError;

pub(super) const TEST_INTERFACE: UsbInterface = UsbInterface::new(0);
pub(super) const TEST_SLOT: SlotIndex = SlotIndex::PRIMARY;
pub(super) const TEST_SHORT_APDU_MAX_MSG_LEN: usize = 271;
pub(super) const TEST_PROTOCOLS_T0_AND_T1: u32 = 3;
pub(super) const IO_ROUNDTRIP_MS: DurationMs = DurationMs::from_millis(10);
pub(super) const SLOT_ZERO_REMOVED_MASK: u8 = 0x02;
pub(super) const SLOT_ZERO_INSERTED_MASK: u8 = 0x03;
pub(super) const NO_ERROR_BYTE: u8 = 0x00;
pub(super) const PROTOCOL_T0_BYTE: u8 = 0x00;
pub(super) const CLOCK_RUNNING_BYTE: u8 = 0x00;
pub(super) const SAMPLE_ATR: &[u8] = &[0x3B, 0x80, 0x00];
pub(super) const SAMPLE_SELECT_APDU: &[u8] = &[0x00, 0xA4, 0x04, 0x00, 0x00];
pub(super) const SAMPLE_GET_CHALLENGE_APDU: &[u8] = &[0x00, 0x84, 0x00, 0x00, 0x08];
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
pub(super) const SAMPLE_SW_OK: &[u8] = &[0x90, 0x00];
pub(super) const SAMPLE_T0_PARAMS: &[u8] = &[0x11, 0x00, 0x00, 0x0A, 0x00];

/// Build a validated CCID descriptor for the requested exchange level.
pub(super) fn test_descriptor(level: CcidExchangeLevel) -> CcidFunctionalDescriptor {
    let exchange_feature = match level {
        CcidExchangeLevel::ShortAndExtendedApdu => SHORT_AND_EXTENDED_APDU_EXCHANGE,
        _ => SHORT_APDU_EXCHANGE,
    };
    CcidFunctionalDescriptor::from_parts_unchecked(
        level,
        TEST_SHORT_APDU_MAX_MSG_LEN,
        TEST_SLOT.as_u8(),
        exchange_feature | AUTOMATIC_ACTIVATION,
        TEST_PROTOCOLS_T0_AND_T1,
    )
}

/// Encode a `RDR_to_PC_DataBlock` frame with the chosen chain parameter and payload.
pub(super) fn data_block_frame(
    slot: SlotIndex,
    seq: u8,
    card_status: u8,
    chain_param: u8,
    payload: &[u8],
) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("test payload fits in u32");
    let mut frame = Vec::new();
    frame.push(RDR_TO_PC_DATA_BLOCK);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.push(slot.as_u8());
    frame.push(seq);
    frame.push(card_status);
    frame.push(NO_ERROR_BYTE);
    frame.push(chain_param);
    frame.extend_from_slice(payload);
    frame
}

/// Encode an unchained active `RDR_to_PC_DataBlock` response.
pub(super) fn complete_data_block(slot: SlotIndex, seq: u8, payload: &[u8]) -> Vec<u8> {
    data_block_frame(slot, seq, CARD_STATUS_ACTIVE, CHAIN_COMPLETE, payload)
}

/// Encode a `RDR_to_PC_DataBlock` requesting a waiting-time extension.
pub(super) fn time_extension_frame(slot: SlotIndex, seq: u8, multiplier: u8) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.push(RDR_TO_PC_DATA_BLOCK);
    frame.extend_from_slice(&0_u32.to_le_bytes());
    frame.push(slot.as_u8());
    frame.push(seq);
    frame.push((COMMAND_STATUS_TIME_EXTENSION << COMMAND_STATUS_SHIFT) | CARD_STATUS_ACTIVE);
    frame.push(multiplier);
    frame.push(CHAIN_COMPLETE);
    frame
}

/// Encode a `RDR_to_PC_SlotStatus` frame.
pub(super) fn slot_status_frame(slot: SlotIndex, seq: u8, card_status: u8) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.push(RDR_TO_PC_SLOT_STATUS);
    frame.extend_from_slice(&0_u32.to_le_bytes());
    frame.push(slot.as_u8());
    frame.push(seq);
    frame.push(card_status);
    frame.push(NO_ERROR_BYTE);
    frame.push(CLOCK_RUNNING_BYTE);
    frame
}

/// Encode a `RDR_to_PC_Parameters` T=0 frame.
pub(super) fn parameters_frame(slot: SlotIndex, seq: u8, card_status: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("test parameters fit in u32");
    let mut frame = Vec::new();
    frame.push(RDR_TO_PC_PARAMETERS);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.push(slot.as_u8());
    frame.push(seq);
    frame.push(card_status);
    frame.push(NO_ERROR_BYTE);
    frame.push(PROTOCOL_T0_BYTE);
    frame.extend_from_slice(body);
    frame
}

/// Encode a CCID command-failure response frame.
pub(super) fn command_failure_frame(
    response_type: u8,
    slot: SlotIndex,
    seq: u8,
    card_status: u8,
    error_code: u8,
) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.push(response_type);
    frame.extend_from_slice(&0_u32.to_le_bytes());
    frame.push(slot.as_u8());
    frame.push(seq);
    frame.push((COMMAND_STATUS_FAILED << COMMAND_STATUS_SHIFT) | card_status);
    frame.push(error_code);
    frame.push(NO_ERROR_BYTE);
    frame
}

/// Structured view of one [`CcidEngine::step`] transition.
pub(super) struct StepOutcome {
    pub(super) transition: Transition,
}

impl StepOutcome {
    pub(super) fn completion_for(
        &self,
        id: OperationId,
    ) -> Option<&Result<OperationResult, CcidError>> {
        self.transition
            .actions
            .iter()
            .find_map(|action| match action {
                Action::Complete {
                    id: completed_id,
                    result,
                } if *completed_id == id => Some(result),
                _ => None,
            })
    }

    pub(super) fn completed(&self, id: OperationId) -> &Result<OperationResult, CcidError> {
        self.completion_for(id)
            .expect("expected completion for operation")
    }

    pub(super) fn cancelled_transfers(&self) -> bool {
        self.transition
            .actions
            .iter()
            .any(|action| matches!(action, Action::CancelTransfers))
    }

    pub(super) fn expects_bulk_in(&self) -> bool {
        self.transition
            .actions
            .iter()
            .any(|action| matches!(action, Action::SubmitBulkIn { .. }))
    }

    pub(super) fn submitted_bulk_out(&self) -> Option<(u8, &[u8])> {
        self.transition
            .actions
            .iter()
            .find_map(|action| match action {
                Action::SubmitBulkOut { seq, data } => Some((*seq, data.as_slice())),
                _ => None,
            })
    }

    pub(super) fn submitted_control(&self) -> Option<(u8, u8, u16, u16)> {
        self.transition
            .actions
            .iter()
            .find_map(|action| match action {
                Action::SubmitControl {
                    request_type,
                    request,
                    value,
                    index,
                    ..
                } => Some((*request_type, *request, *value, *index)),
                _ => None,
            })
    }

    pub(super) fn slot_change(&self) -> Option<(SlotIndex, bool, CardGen)> {
        self.transition
            .actions
            .iter()
            .find_map(|action| match action {
                Action::PublishSlotChange {
                    slot,
                    card_present,
                    card_gen,
                } => Some((*slot, *card_present, *card_gen)),
                _ => None,
            })
    }
}

/// Deterministic driver wrapping [`CcidEngine`] that owns virtual time,
/// allocates opaque [`OperationId`]s, tracks in-flight wire transfers,
/// and enforces global state-machine invariants after every single step.
pub(super) struct EngineHarness {
    pub(super) engine: CcidEngine,
    clock: MonotonicTime,
    next_op: OperationId,
    last_bulk_out: Option<(u8, usize)>,
    armed_deadline: Option<Deadline>,
    started_ops: BTreeSet<OperationId>,
    completed_ops: BTreeSet<OperationId>,
    last_card_gen: CardGen,
    was_needs_recovery: bool,
    was_connected: bool,
}

impl EngineHarness {
    pub(super) fn new() -> Self {
        Self::with_exchange_level(CcidExchangeLevel::ShortApdu)
    }

    pub(super) fn with_exchange_level(level: CcidExchangeLevel) -> Self {
        let descriptor = test_descriptor(level);
        let engine = CcidEngine::new(
            TEST_INTERFACE,
            TEST_SLOT,
            ConnectionGen::INITIAL,
            &descriptor,
        );
        let initial_gen = engine.card_gen();
        Self {
            engine,
            clock: MonotonicTime::ZERO,
            next_op: OperationId::FIRST,
            last_bulk_out: None,
            armed_deadline: None,
            started_ops: BTreeSet::new(),
            completed_ops: BTreeSet::new(),
            last_card_gen: initial_gen,
            was_needs_recovery: false,
            was_connected: true,
        }
    }

    pub(super) const fn now(&self) -> MonotonicTime {
        self.clock
    }

    pub(super) const fn armed_deadline(&self) -> Option<Deadline> {
        self.armed_deadline
    }

    pub(super) const fn last_bulk_seq(&self) -> Option<u8> {
        match self.last_bulk_out {
            Some((seq, _)) => Some(seq),
            None => None,
        }
    }

    pub(super) fn advance(&mut self, delta: DurationMs) -> MonotonicTime {
        self.clock = self.clock.saturating_add(delta);
        self.clock
    }

    pub(super) fn jump_to(&mut self, target: MonotonicTime) {
        assert!(target >= self.clock, "virtual clock must stay monotonic");
        self.clock = target;
    }

    pub(super) fn allocate_op_id(&mut self) -> OperationId {
        let id = self.next_op;
        self.next_op = self.next_op.next();
        id
    }

    /// Feed one event into the engine and verify all state-machine invariants.
    pub(super) fn step(&mut self, event: InputEvent) -> StepOutcome {
        if let InputEvent::Start { id, .. } = event {
            assert!(
                self.started_ops.insert(id),
                "test harness must not reuse OperationId"
            );
        }

        let transition = self.engine.step(self.clock, event);
        self.verify_invariants(&transition);

        for action in &transition.actions {
            if let Action::SubmitBulkOut { seq, data } = action {
                self.last_bulk_out = Some((*seq, data.len()));
            }
        }
        self.armed_deadline = transition.next_deadline;

        StepOutcome { transition }
    }

    fn verify_invariants(&mut self, transition: &Transition) {
        // 1. Pending operation <-> armed deadline equivalence.
        assert_eq!(
            self.engine.has_pending_operation(),
            transition.next_deadline.is_some(),
            "pending operation and armed deadline must stay in lockstep"
        );

        // 2. Activated card implies card present.
        if self.engine.is_activated() {
            assert!(
                self.engine.is_card_present(),
                "activated card must also be reported present"
            );
        }

        // 3. Card generation never goes backward.
        assert!(
            self.engine.card_gen() >= self.last_card_gen,
            "card_gen must never decrease"
        );
        self.last_card_gen = self.engine.card_gen();

        // 4. Disconnected engine never returns to connected and never submits USB I/O.
        if !self.was_connected {
            assert!(!self.engine.is_connected());
        }
        if !self.engine.is_connected() {
            assert!(
                !transition.actions.iter().any(|action| matches!(
                    action,
                    Action::SubmitBulkOut { .. }
                        | Action::SubmitBulkIn { .. }
                        | Action::SubmitControl { .. }
                )),
                "disconnected engine must not schedule USB transfers"
            );
        }
        self.was_connected = self.engine.is_connected();

        // 5. Every OperationId completes at most once and only if started.
        let mut aborted_completed = false;
        for action in &transition.actions {
            if let Action::Complete { id, result } = action {
                assert!(
                    self.started_ops.contains(id),
                    "engine completed an unknown OperationId"
                );
                assert!(
                    self.completed_ops.insert(*id),
                    "engine completed the same OperationId twice"
                );
                if matches!(result, Ok(OperationResult::Aborted)) {
                    aborted_completed = true;
                }
            }
        }

        // 6. Recovery requirement clears only on a completed Abort handshake.
        if self.was_needs_recovery && !self.engine.needs_recovery() {
            assert!(
                aborted_completed,
                "needs_recovery may only clear when Operation::Abort completes"
            );
        }
        self.was_needs_recovery = self.engine.needs_recovery();
    }

    pub(super) fn start(&mut self, op: Operation) -> (OperationId, StepOutcome) {
        let id = self.allocate_op_id();
        let outcome = self.step(InputEvent::Start { id, op });
        (id, outcome)
    }

    pub(super) fn complete_bulk_out(&mut self) -> StepOutcome {
        let (_, expected_len) = self
            .last_bulk_out
            .expect("no Bulk-OUT submission recorded to complete");
        self.advance(IO_ROUNDTRIP_MS);
        self.step(InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: expected_len,
        }))
    }

    pub(super) fn deliver_data_block(&mut self, payload: &[u8]) -> StepOutcome {
        let seq = self.last_bulk_seq().expect("no sequence number recorded");
        self.advance(IO_ROUNDTRIP_MS);
        let frame = complete_data_block(TEST_SLOT, seq, payload);
        self.step(InputEvent::IoCompleted(IoCompletion::BulkIn(frame)))
    }

    pub(super) fn deliver_time_extension(&mut self, multiplier: u8) -> StepOutcome {
        let seq = self.last_bulk_seq().expect("no sequence number recorded");
        let frame = time_extension_frame(TEST_SLOT, seq, multiplier);
        self.step(InputEvent::IoCompleted(IoCompletion::BulkIn(frame)))
    }

    pub(super) fn expire_deadline(&mut self) -> StepOutcome {
        let deadline = self
            .armed_deadline
            .expect("expected an armed deadline to expire");
        self.jump_to(deadline.expires_at);
        self.step(InputEvent::DeadlineExpired(deadline.id))
    }

    /// Bring the engine into a real activated card state via a complete PowerOn exchange.
    pub(super) fn power_on_card(&mut self, atr: &[u8]) {
        let (op, started) = self.start(Operation::power_on_auto());
        assert!(started.submitted_bulk_out().is_some());
        let bulk_out = self.complete_bulk_out();
        assert!(bulk_out.expects_bulk_in());
        let done = self.deliver_data_block(atr);
        assert_eq!(
            done.completed(op),
            &Ok(OperationResult::PowerOn(atr.to_vec()))
        );
        assert!(self.engine.is_card_present() && self.engine.is_activated());
    }

    /// Drive the engine into `needs_recovery` via a real deadline timeout.
    pub(super) fn enter_recovery_via_timeout(&mut self) {
        let (op, _) = self.start(Operation::GetSlotStatus);
        let expired = self.expire_deadline();
        assert_eq!(expired.completed(op), &Err(CcidError::Timeout));
        assert!(self.engine.needs_recovery());
    }
}

pub(super) const CHAIN_TAGS: &[u8] = &[CHAIN_BEGIN, CHAIN_CONTINUE, CHAIN_END, CHAIN_COMPLETE];

pub(super) const CARD_STATUSES: &[u8] = &[
    CARD_STATUS_ACTIVE,
    CARD_STATUS_INACTIVE,
    CARD_STATUS_NOT_PRESENT,
];
