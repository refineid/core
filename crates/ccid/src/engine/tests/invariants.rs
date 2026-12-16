// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Deterministic state-machine property and adversarial sequence tests for [`super::CcidEngine`].
//!
//! Instead of scripting one-off timestamps, these tests drive [`EngineHarness`]
//! through hundreds of seeded event sequences covering every event kind, frame
//! variant, chaining order, deadline expiry, cancellation, interrupt, and abort
//! recovery. [`EngineHarness::step`] asserts all global engine invariants after
//! every single transition.

use alloc::vec::Vec;

use super::{
    CARD_STATUS_ACTIVE, CARD_STATUSES, CHAIN_TAGS, EngineHarness, IO_ROUNDTRIP_MS,
    RDR_TO_PC_DATA_BLOCK, RDR_TO_PC_HARDWARE_ERROR, RDR_TO_PC_NOTIFY_SLOT_CHANGE,
    RDR_TO_PC_PARAMETERS, RDR_TO_PC_SLOT_STATUS, SAMPLE_ATR, SAMPLE_SELECT_APDU, SAMPLE_SW_OK,
    SAMPLE_T0_PARAMS, SLOT_ZERO_INSERTED_MASK, SLOT_ZERO_REMOVED_MASK, TEST_SLOT,
    command_failure_frame, data_block_frame, parameters_frame, slot_status_frame,
    time_extension_frame,
};
use crate::codec::CHAIN_COMMAND_CONTINUATION_EXPECTED;
use crate::descriptor::CcidExchangeLevel;
use crate::engine::{
    DeadlineId, DurationMs, InputEvent, IoCompletion, MAX_TIME_EXTENSION_WALL_MS, Operation,
    OperationId, OperationResult, PowerVoltage,
};
use crate::error::{CcidError, CcidIoError};

const SEED_COUNT: u64 = 64;
const STEPS_PER_SEED: usize = 120;
const LCG_MULTIPLIER: u64 = 6_364_136_223_846_793_005;
const LCG_INCREMENT: u64 = 1_442_695_040_888_963_407;
const LCG_SHIFT: u32 = 32;
const MAX_STEP_ADVANCE_MS: u64 = 400;
const EXTENDED_APDU_FILL: u8 = 0x5A;
const EXTENDED_APDU_EXTRA: usize = 40;
const TRUNCATED_FRAME_LEN: usize = 4;
const SAMPLE_T0_FIDI: u8 = 0x11;
const SAMPLE_T0_WI: u8 = 0x0A;
const SAMPLE_HW_ERROR_CODE: u8 = 0x01;
const SAMPLE_CMD_ERROR_CODE: u8 = 0xFE;
const WTX_MULTIPLIERS_TO_SWEEP: &[u8] = &[0, 1, 2, 5, 10, 11, 25, 255];
const MAX_WTX_LOOP_GUARD: usize = 128;
const COIN_FLIP_DIVISOR: usize = 2;
const RARE_DISCONNECT_DIVISOR: usize = 8;

#[derive(Clone, Copy)]
enum SimulatedOp {
    PowerOn,
    PowerOff,
    GetSlotStatus,
    GetParameters,
    SetParametersT0,
    ShortTransfer,
    ExtendedTransfer,
    Abort,
}

const SIMULATED_OPS: &[SimulatedOp] = &[
    SimulatedOp::PowerOn,
    SimulatedOp::PowerOff,
    SimulatedOp::GetSlotStatus,
    SimulatedOp::GetParameters,
    SimulatedOp::SetParametersT0,
    SimulatedOp::ShortTransfer,
    SimulatedOp::ExtendedTransfer,
    SimulatedOp::Abort,
];

#[derive(Clone, Copy)]
enum SimulatedFrame {
    DataBlock,
    CommandContinuation,
    TimeExtension,
    SlotStatus,
    Parameters,
    DataBlockFailure,
    SlotStatusFailure,
    ParametersFailure,
    Truncated,
}

const SIMULATED_FRAMES: &[SimulatedFrame] = &[
    SimulatedFrame::DataBlock,
    SimulatedFrame::CommandContinuation,
    SimulatedFrame::TimeExtension,
    SimulatedFrame::SlotStatus,
    SimulatedFrame::Parameters,
    SimulatedFrame::DataBlockFailure,
    SimulatedFrame::SlotStatusFailure,
    SimulatedFrame::ParametersFailure,
    SimulatedFrame::Truncated,
];

#[derive(Clone, Copy)]
enum SimulatedEvent {
    Start,
    BulkOut,
    Control,
    BulkIn,
    IoFailure,
    Deadline,
    Cancel,
    Interrupt,
    ConnectionLost,
}

const SIMULATED_EVENTS: &[SimulatedEvent] = &[
    SimulatedEvent::Start,
    SimulatedEvent::Start,
    SimulatedEvent::Start,
    SimulatedEvent::BulkOut,
    SimulatedEvent::BulkOut,
    SimulatedEvent::Control,
    SimulatedEvent::BulkIn,
    SimulatedEvent::BulkIn,
    SimulatedEvent::BulkIn,
    SimulatedEvent::IoFailure,
    SimulatedEvent::Deadline,
    SimulatedEvent::Cancel,
    SimulatedEvent::Interrupt,
    SimulatedEvent::ConnectionLost,
];

#[derive(Clone, Copy)]
enum SimulatedFailure {
    Timeout,
    CardRemoved,
    ConnectionLost,
}

const SIMULATED_FAILURES: &[SimulatedFailure] = &[
    SimulatedFailure::Timeout,
    SimulatedFailure::CardRemoved,
    SimulatedFailure::ConnectionLost,
];

#[derive(Clone, Copy)]
enum SimulatedInterrupt {
    CardRemoved,
    CardInserted,
    HardwareError,
}

const SIMULATED_INTERRUPTS: &[SimulatedInterrupt] = &[
    SimulatedInterrupt::CardRemoved,
    SimulatedInterrupt::CardInserted,
    SimulatedInterrupt::HardwareError,
];

struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    const fn seeded(seed: u64) -> Self {
        Self {
            state: seed.wrapping_add(LCG_INCREMENT),
        }
    }

    fn next_u32(&mut self) -> u32 {
        self.state = self
            .state
            .wrapping_mul(LCG_MULTIPLIER)
            .wrapping_add(LCG_INCREMENT);
        (self.state >> LCG_SHIFT) as u32
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u32() as usize) % bound
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u32() as u8
    }

    fn coin_flip(&mut self) -> bool {
        self.next_usize(COIN_FLIP_DIVISOR) == 0
    }

    fn choose<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.next_usize(items.len())]
    }
}

fn random_operation(rng: &mut DeterministicRng, max_payload: usize) -> Operation {
    match rng.choose(SIMULATED_OPS) {
        SimulatedOp::PowerOn => Operation::PowerOn {
            voltage: PowerVoltage::Auto,
        },
        SimulatedOp::PowerOff => Operation::PowerOff,
        SimulatedOp::GetSlotStatus => Operation::GetSlotStatus,
        SimulatedOp::GetParameters => Operation::GetParameters,
        SimulatedOp::SetParametersT0 => Operation::SetParametersT0 {
            fi_di: SAMPLE_T0_FIDI,
            guard_time: 0,
            waiting_integer: SAMPLE_T0_WI,
            clock_stop: 0,
            inverse_convention: false,
        },
        SimulatedOp::ShortTransfer => Operation::transfer(SAMPLE_SELECT_APDU.to_vec()),
        SimulatedOp::ExtendedTransfer => {
            let len = max_payload.saturating_add(EXTENDED_APDU_EXTRA);
            Operation::transfer(vec![EXTENDED_APDU_FILL; len])
        }
        SimulatedOp::Abort => Operation::Abort,
    }
}

fn random_bulk_in_frame(rng: &mut DeterministicRng, h: &EngineHarness) -> Vec<u8> {
    let active_seq = h.last_bulk_seq().unwrap_or(0);
    let seq = if rng.coin_flip() {
        active_seq
    } else {
        active_seq.wrapping_sub(1)
    };
    let status = rng.choose(CARD_STATUSES);
    let chain = rng.choose(CHAIN_TAGS);

    match rng.choose(SIMULATED_FRAMES) {
        SimulatedFrame::DataBlock => data_block_frame(TEST_SLOT, seq, status, chain, SAMPLE_SW_OK),
        SimulatedFrame::CommandContinuation => data_block_frame(
            TEST_SLOT,
            seq,
            CARD_STATUS_ACTIVE,
            CHAIN_COMMAND_CONTINUATION_EXPECTED,
            &[],
        ),
        SimulatedFrame::TimeExtension => time_extension_frame(TEST_SLOT, seq, rng.next_u8()),
        SimulatedFrame::SlotStatus => slot_status_frame(TEST_SLOT, seq, status),
        SimulatedFrame::Parameters => parameters_frame(TEST_SLOT, seq, status, SAMPLE_T0_PARAMS),
        SimulatedFrame::DataBlockFailure => command_failure_frame(
            RDR_TO_PC_DATA_BLOCK,
            TEST_SLOT,
            seq,
            status,
            SAMPLE_CMD_ERROR_CODE,
        ),
        SimulatedFrame::SlotStatusFailure => command_failure_frame(
            RDR_TO_PC_SLOT_STATUS,
            TEST_SLOT,
            seq,
            status,
            SAMPLE_CMD_ERROR_CODE,
        ),
        SimulatedFrame::ParametersFailure => command_failure_frame(
            RDR_TO_PC_PARAMETERS,
            TEST_SLOT,
            seq,
            status,
            SAMPLE_CMD_ERROR_CODE,
        ),
        SimulatedFrame::Truncated => vec![RDR_TO_PC_DATA_BLOCK; TRUNCATED_FRAME_LEN],
    }
}

fn run_seeded_exploration(level: CcidExchangeLevel) {
    for seed in 0..SEED_COUNT {
        let mut rng = DeterministicRng::seeded(seed);
        let mut h = EngineHarness::with_exchange_level(level);
        let mut last_started: Option<OperationId> = None;

        for _ in 0..STEPS_PER_SEED {
            let delta = DurationMs::from_millis(u64::from(rng.next_u32()) % MAX_STEP_ADVANCE_MS);
            h.advance(delta);

            match rng.choose(SIMULATED_EVENTS) {
                SimulatedEvent::Start => {
                    let op = random_operation(&mut rng, h.engine.max_payload_length());
                    let (id, _) = h.start(op);
                    last_started = Some(id);
                }
                SimulatedEvent::BulkOut => {
                    if h.last_bulk_seq().is_some() && rng.coin_flip() {
                        let _ = h.complete_bulk_out();
                    } else {
                        let _ = h.step(InputEvent::IoCompleted(IoCompletion::BulkOut {
                            transferred: rng.next_usize(TRUNCATED_FRAME_LEN),
                        }));
                    }
                }
                SimulatedEvent::Control => {
                    let _ = h.step(InputEvent::IoCompleted(IoCompletion::Control));
                }
                SimulatedEvent::BulkIn => {
                    let frame = random_bulk_in_frame(&mut rng, &h);
                    let _ = h.step(InputEvent::IoCompleted(IoCompletion::BulkIn(frame)));
                }
                SimulatedEvent::IoFailure => {
                    let err = match rng.choose(SIMULATED_FAILURES) {
                        SimulatedFailure::Timeout => CcidError::Timeout,
                        SimulatedFailure::CardRemoved => CcidError::CardRemoved,
                        SimulatedFailure::ConnectionLost => {
                            CcidError::Io(CcidIoError::ConnectionLost)
                        }
                    };
                    let _ = h.step(InputEvent::IoCompleted(IoCompletion::Failure(err)));
                }
                SimulatedEvent::Deadline => {
                    if let Some(deadline) = h.armed_deadline() {
                        if rng.coin_flip() {
                            let _ = h.expire_deadline();
                        } else {
                            let stale_id = DeadlineId(deadline.id.0.wrapping_add(1));
                            let _ = h.step(InputEvent::DeadlineExpired(stale_id));
                        }
                    }
                }
                SimulatedEvent::Cancel => {
                    if let Some(id) = last_started {
                        let _ = h.step(InputEvent::Cancel(id));
                    }
                }
                SimulatedEvent::Interrupt => {
                    let packet = match rng.choose(SIMULATED_INTERRUPTS) {
                        SimulatedInterrupt::CardRemoved => {
                            vec![RDR_TO_PC_NOTIFY_SLOT_CHANGE, SLOT_ZERO_REMOVED_MASK]
                        }
                        SimulatedInterrupt::CardInserted => {
                            vec![RDR_TO_PC_NOTIFY_SLOT_CHANGE, SLOT_ZERO_INSERTED_MASK]
                        }
                        SimulatedInterrupt::HardwareError => vec![
                            RDR_TO_PC_HARDWARE_ERROR,
                            TEST_SLOT.as_u8(),
                            h.last_bulk_seq().unwrap_or(0),
                            SAMPLE_HW_ERROR_CODE,
                        ],
                    };
                    let _ = h.step(InputEvent::InterruptReceived(packet));
                }
                SimulatedEvent::ConnectionLost => {
                    if rng.next_usize(RARE_DISCONNECT_DIVISOR) == 0 {
                        let _ = h.step(InputEvent::ConnectionLost);
                    }
                }
            }
        }
    }
}

#[test]
fn short_apdu_engine_preserves_invariants_across_adversarial_sequences() {
    run_seeded_exploration(CcidExchangeLevel::ShortApdu);
}

#[test]
fn extended_apdu_engine_preserves_invariants_across_adversarial_sequences() {
    run_seeded_exploration(CcidExchangeLevel::ShortAndExtendedApdu);
}

#[test]
fn time_extension_never_exceeds_wall_cap_for_any_multiplier() {
    for &multiplier in WTX_MULTIPLIERS_TO_SWEEP {
        let mut h = EngineHarness::new();
        let started_at = h.now();
        let (op, _) = h.start(Operation::transfer(SAMPLE_SELECT_APDU.to_vec()));
        h.complete_bulk_out();

        let mut timed_out = false;
        for _ in 0..MAX_WTX_LOOP_GUARD {
            h.advance(IO_ROUNDTRIP_MS);
            let step = h.deliver_time_extension(multiplier);
            if let Some(result) = step.completion_for(op) {
                assert_eq!(result, &Err(CcidError::Timeout));
                assert!(h.engine.needs_recovery());
                timed_out = true;
                break;
            }
            let deadline = step.transition.next_deadline.expect("armed WTX deadline");
            assert!(
                deadline.expires_at.elapsed_since(started_at).as_millis()
                    <= MAX_TIME_EXTENSION_WALL_MS,
                "armed WTX deadline must never exceed wall-time cap"
            );
            h.jump_to(deadline.expires_at);
        }
        assert!(
            timed_out,
            "unbounded WTX stream must terminate with Timeout"
        );
    }
}

#[test]
fn abort_recovery_always_restores_slot_for_fresh_operations() {
    let mut h = EngineHarness::new();
    h.power_on_card(SAMPLE_ATR);
    h.enter_recovery_via_timeout();

    // Non-abort operations are refused while recovery is required.
    let (blocked_op, blocked) = h.start(Operation::GetSlotStatus);
    assert!(matches!(
        blocked.completed(blocked_op),
        Err(CcidError::ProtocolDesync(_))
    ));

    // Complete a full Abort control + bulk handshake.
    let (abort_op, _) = h.start(Operation::Abort);
    h.advance(IO_ROUNDTRIP_MS);
    let bulk_step = h.step(InputEvent::IoCompleted(IoCompletion::Control));
    let (abort_seq, _) = bulk_step.submitted_bulk_out().expect("PC_to_RDR_Abort");
    h.complete_bulk_out();
    let done = h.step(InputEvent::IoCompleted(IoCompletion::BulkIn(
        slot_status_frame(TEST_SLOT, abort_seq, CARD_STATUS_ACTIVE),
    )));
    assert_eq!(done.completed(abort_op), &Ok(OperationResult::Aborted));
    assert!(!h.engine.needs_recovery());

    // Normal PowerOn works cleanly again after Abort completes.
    h.power_on_card(SAMPLE_ATR);
}
