// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Behavioral scenario tests for [`super::CcidEngine`] driven through [`EngineHarness`].

use super::{
    CARD_STATUS_ACTIVE, CHAIN_BEGIN, EngineHarness, IO_ROUNDTRIP_MS, RDR_TO_PC_HARDWARE_ERROR,
    RDR_TO_PC_NOTIFY_SLOT_CHANGE, SAMPLE_ATR, SAMPLE_GET_CHALLENGE_APDU, SAMPLE_SELECT_APDU,
    SAMPLE_SW_OK, SLOT_ZERO_REMOVED_MASK, TEST_SLOT, complete_data_block, data_block_frame,
    slot_status_frame,
};
use crate::codec::MAX_RESPONSE_PAYLOAD_SIZE;
use crate::codec::{CCID_CONTROL_REQUEST_ABORT, CCID_CONTROL_REQUEST_TYPE, PC_TO_RDR_ABORT};
use crate::engine::{
    DurationMs, InputEvent, IoCompletion, MAX_TIME_EXTENSION_WALL_MS, MAX_TIME_EXTENSIONS,
    Operation, OperationResult, PowerVoltage,
};
use crate::error::{CcidError, CcidIoError, CcidProtocolDesync};

const TIME_EXTENSION_MULTIPLIER: u8 = 3;
const WALL_CAP_PROBE_MULTIPLIER: u8 = 6;
const DOUBLE_EXTENSION_FACTOR: u64 = 2;
const SAMPLE_CHALLENGE_RAPDU: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x90, 0x00];
const SAMPLE_VERIFY_APDU: &[u8] = &[0x00, 0x20, 0x00, 0x80];
const OVERFLOW_FILL_BYTE: u8 = 0xAA;
const HW_ERROR_CODE_SAMPLE: u8 = 0x42;
const CONTROL_SEQ_SHIFT: u32 = 8;
const LOW_BYTE_MASK: u16 = 0xFF;
const ABORT_SLOT_OFFSET: usize = 5;
const ABORT_SEQ_OFFSET: usize = 6;
const WTX_TICK_MS: DurationMs = DurationMs::from_millis(1);

#[test]
fn power_on_activates_card_and_returns_atr() {
    let mut h = EngineHarness::new();
    assert!(!h.engine.is_card_present());
    assert!(!h.engine.is_activated());

    let (op, started) = h.start(Operation::PowerOn {
        voltage: PowerVoltage::Auto,
    });
    let (seq, _) = started.submitted_bulk_out().expect("PowerOn Bulk-OUT");
    assert_eq!(seq, 0);

    let after_out = h.complete_bulk_out();
    assert!(after_out.expects_bulk_in());

    let done = h.deliver_data_block(SAMPLE_ATR);
    assert_eq!(
        done.completed(op),
        &Ok(OperationResult::PowerOn(SAMPLE_ATR.to_vec()))
    );
    assert!(h.engine.is_card_present());
    assert!(h.engine.is_activated());
}

#[test]
fn transfer_block_completes_with_response_apdu() {
    let mut h = EngineHarness::new();
    h.power_on_card(SAMPLE_ATR);

    let (op, started) = h.start(Operation::transfer(SAMPLE_SELECT_APDU.to_vec()));
    assert!(started.submitted_bulk_out().is_some());
    assert!(h.complete_bulk_out().expects_bulk_in());

    let done = h.deliver_data_block(SAMPLE_SW_OK);
    assert_eq!(
        done.completed(op),
        &Ok(OperationResult::TransferBlock(SAMPLE_SW_OK.to_vec()))
    );
}

#[test]
fn time_extension_rearms_deadline_and_keeps_reading() {
    let mut h = EngineHarness::new();
    let (op, _) = h.start(Operation::transfer(SAMPLE_GET_CHALLENGE_APDU.to_vec()));
    h.complete_bulk_out();

    let requested_at = h.advance(IO_ROUNDTRIP_MS);
    let extended = h.deliver_time_extension(TIME_EXTENSION_MULTIPLIER);
    assert!(extended.expects_bulk_in());
    let expected_expiry = requested_at.saturating_add(
        h.engine
            .waiting_unit()
            .saturating_mul(u64::from(TIME_EXTENSION_MULTIPLIER)),
    );
    assert_eq!(
        extended
            .transition
            .next_deadline
            .expect("re-armed deadline")
            .expires_at,
        expected_expiry
    );

    let done = h.deliver_data_block(SAMPLE_CHALLENGE_RAPDU);
    assert_eq!(
        done.completed(op),
        &Ok(OperationResult::TransferBlock(
            SAMPLE_CHALLENGE_RAPDU.to_vec()
        ))
    );
}

#[test]
fn time_extension_total_wall_time_is_capped() {
    let mut h = EngineHarness::new();
    let extension = h
        .engine
        .waiting_unit()
        .saturating_mul(u64::from(WALL_CAP_PROBE_MULTIPLIER));
    assert!(extension.as_millis() <= MAX_TIME_EXTENSION_WALL_MS);
    assert!(
        extension
            .saturating_mul(DOUBLE_EXTENSION_FACTOR)
            .as_millis()
            > MAX_TIME_EXTENSION_WALL_MS
    );

    let started_at = h.now();
    let (op, _) = h.start(Operation::transfer(SAMPLE_SELECT_APDU.to_vec()));
    h.complete_bulk_out();

    // First extension fits within the wall-time cap.
    let first_at = h.advance(IO_ROUNDTRIP_MS);
    let first = h.deliver_time_extension(WALL_CAP_PROBE_MULTIPLIER);
    assert!(first.expects_bulk_in());
    let first_deadline = first.transition.next_deadline.expect("re-armed deadline");
    assert_eq!(
        first_deadline.expires_at,
        first_at.saturating_add(extension)
    );
    assert!(!h.engine.needs_recovery());

    // Second extension at the end of the first window exceeds the wall-time cap.
    h.jump_to(first_deadline.expires_at);
    assert!(
        first_deadline
            .expires_at
            .saturating_add(extension)
            .elapsed_since(started_at)
            .as_millis()
            > MAX_TIME_EXTENSION_WALL_MS
    );
    let second = h.deliver_time_extension(WALL_CAP_PROBE_MULTIPLIER);
    assert!(second.cancelled_transfers());
    assert_eq!(second.completed(op), &Err(CcidError::Timeout));
    assert!(h.engine.needs_recovery());
}

#[test]
fn wtx_count_limit_fails_with_timeout_and_requires_recovery() {
    let mut h = EngineHarness::new();
    // Use a minimal waiting unit so we hit the count cap before the wall-time cap.
    h.engine.set_waiting_unit_ms(1);

    let (op, _) = h.start(Operation::transfer(SAMPLE_GET_CHALLENGE_APDU.to_vec()));
    h.complete_bulk_out();

    for _ in 0..MAX_TIME_EXTENSIONS {
        h.advance(WTX_TICK_MS);
        let step = h.deliver_time_extension(1);
        assert!(step.expects_bulk_in());
    }

    h.advance(WTX_TICK_MS);
    let exceeded = h.deliver_time_extension(1);
    assert!(exceeded.cancelled_transfers());
    assert_eq!(exceeded.completed(op), &Err(CcidError::Timeout));
    assert!(h.engine.needs_recovery());
}

#[test]
fn interrupt_card_removal_revokes_activation_and_aborts_pending_op() {
    let mut h = EngineHarness::new();
    h.power_on_card(SAMPLE_ATR);
    let initial_gen = h.engine.card_gen();

    let (op, _) = h.start(Operation::transfer(SAMPLE_VERIFY_APDU.to_vec()));
    h.advance(IO_ROUNDTRIP_MS);
    let removed = h.step(InputEvent::InterruptReceived(vec![
        RDR_TO_PC_NOTIFY_SLOT_CHANGE,
        SLOT_ZERO_REMOVED_MASK,
    ]));

    assert!(!h.engine.is_card_present());
    assert!(!h.engine.is_activated());
    assert_eq!(h.engine.card_gen(), initial_gen.next());
    assert!(removed.cancelled_transfers());
    assert_eq!(removed.completed(op), &Err(CcidError::CardRemoved));
    assert_eq!(
        removed.slot_change(),
        Some((TEST_SLOT, false, initial_gen.next()))
    );
}

#[test]
fn concurrent_operation_is_rejected_without_disarming_active_deadline() {
    let mut h = EngineHarness::new();
    let (_, first) = h.start(Operation::power_on_auto());
    let active_deadline = first.transition.next_deadline;
    assert!(active_deadline.is_some());

    h.advance(IO_ROUNDTRIP_MS);
    let (second_op, rejected) = h.start(Operation::GetSlotStatus);
    assert_eq!(
        rejected.completed(second_op),
        &Err(CcidError::ProtocolDesync(
            CcidProtocolDesync::OperationAlreadyPending
        ))
    );
    assert_eq!(rejected.transition.next_deadline, active_deadline);
}

#[test]
fn deadline_expiration_cancels_transfers_and_requires_recovery() {
    let mut h = EngineHarness::new();
    let (op, _) = h.start(Operation::GetSlotStatus);

    let expired = h.expire_deadline();
    assert!(expired.cancelled_transfers());
    assert_eq!(expired.completed(op), &Err(CcidError::Timeout));
    assert!(h.engine.needs_recovery());
}

#[test]
fn cancel_event_aborts_operation_and_requires_recovery() {
    let mut h = EngineHarness::new();
    h.power_on_card(SAMPLE_ATR);

    let (op, _) = h.start(Operation::GetSlotStatus);
    assert!(!h.engine.needs_recovery());

    h.advance(IO_ROUNDTRIP_MS);
    let cancelled = h.step(InputEvent::Cancel(op));
    assert!(cancelled.cancelled_transfers());
    assert_eq!(cancelled.completed(op), &Err(CcidError::Cancelled));
    assert!(h.engine.needs_recovery());
}

#[test]
fn connection_lost_clears_state_and_aborts_pending_operation() {
    let mut h = EngineHarness::new();
    h.power_on_card(SAMPLE_ATR);

    let (op, _) = h.start(Operation::PowerOff);
    h.advance(IO_ROUNDTRIP_MS);
    let lost = h.step(InputEvent::ConnectionLost);

    assert!(!h.engine.is_connected());
    assert!(!h.engine.is_card_present());
    assert!(!h.engine.is_activated());
    assert_eq!(
        lost.completed(op),
        &Err(CcidError::Io(CcidIoError::DeviceDisconnected))
    );
}

#[test]
fn chain_buffer_overflow_fails_with_response_length_out_of_range() {
    let mut h = EngineHarness::new();
    let (op, _) = h.start(Operation::transfer(SAMPLE_GET_CHALLENGE_APDU.to_vec()));
    h.complete_bulk_out();

    let seq = h.last_bulk_seq().expect("bulk seq");
    let oversized = vec![OVERFLOW_FILL_BYTE; MAX_RESPONSE_PAYLOAD_SIZE + 1];
    let frame = data_block_frame(TEST_SLOT, seq, CARD_STATUS_ACTIVE, CHAIN_BEGIN, &oversized);
    h.advance(IO_ROUNDTRIP_MS);
    let done = h.step(InputEvent::IoCompleted(IoCompletion::BulkIn(frame)));
    assert_eq!(
        done.completed(op),
        &Err(CcidError::ResponseLengthOutOfRange)
    );
}

#[test]
fn io_timeout_and_card_removed_failures_update_engine_state() {
    let mut h = EngineHarness::new();
    h.power_on_card(SAMPLE_ATR);
    let initial_gen = h.engine.card_gen();

    let (op_removed, _) = h.start(Operation::GetSlotStatus);
    h.advance(IO_ROUNDTRIP_MS);
    let removed = h.step(InputEvent::IoCompleted(IoCompletion::Failure(
        CcidError::CardRemoved,
    )));
    assert!(removed.cancelled_transfers());
    assert_eq!(removed.completed(op_removed), &Err(CcidError::CardRemoved));
    assert!(!h.engine.is_card_present());
    assert!(!h.engine.is_activated());
    assert_eq!(h.engine.card_gen(), initial_gen.next());

    let (op_timeout, _) = h.start(Operation::transfer(SAMPLE_GET_CHALLENGE_APDU.to_vec()));
    h.advance(IO_ROUNDTRIP_MS);
    let timed_out = h.step(InputEvent::IoCompleted(IoCompletion::Failure(
        CcidError::Timeout,
    )));
    assert!(timed_out.cancelled_transfers());
    assert_eq!(timed_out.completed(op_timeout), &Err(CcidError::Timeout));
    assert!(h.engine.needs_recovery());
}

#[test]
fn abort_handshake_pairs_control_wvalue_with_bulk_abort_seq_and_drains_stale_frames() {
    let mut h = EngineHarness::new();
    h.power_on_card(SAMPLE_ATR);
    h.enter_recovery_via_timeout();

    // Step 1: Control pipe ABORT with wValue = (bSeq << 8) | bSlot.
    let (op, ctrl_step) = h.start(Operation::Abort);
    let (req_type, req, value, index) = ctrl_step.submitted_control().expect("SubmitControl");
    assert_eq!(req_type, CCID_CONTROL_REQUEST_TYPE);
    assert_eq!(req, CCID_CONTROL_REQUEST_ABORT);
    assert_eq!(index, h.engine.interface().as_u16());
    let control_seq = (value >> CONTROL_SEQ_SHIFT) as u8;
    let control_slot = (value & LOW_BYTE_MASK) as u8;
    assert_eq!(control_slot, h.engine.slot().as_u8());
    assert!(h.engine.needs_recovery());

    // Step 2: Control ack -> Bulk-OUT PC_to_RDR_Abort carrying the identical bSeq.
    h.advance(IO_ROUNDTRIP_MS);
    let bulk_step = h.step(InputEvent::IoCompleted(IoCompletion::Control));
    let (bulk_seq, wire) = bulk_step.submitted_bulk_out().expect("PC_to_RDR_Abort");
    assert_eq!(wire[0], PC_TO_RDR_ABORT);
    assert_eq!(wire[ABORT_SLOT_OFFSET], h.engine.slot().as_u8());
    assert_eq!(wire[ABORT_SEQ_OFFSET], bulk_seq);
    assert_eq!(control_seq, bulk_seq);

    // Step 3: Bulk-OUT ack -> Bulk-IN drain.
    assert!(h.complete_bulk_out().expects_bulk_in());

    // Step 4: Stale frame with mismatched bSeq is drained while recovery stays active.
    let stale = complete_data_block(TEST_SLOT, control_seq.wrapping_sub(1), SAMPLE_SW_OK);
    h.advance(IO_ROUNDTRIP_MS);
    let drained = h.step(InputEvent::IoCompleted(IoCompletion::BulkIn(stale)));
    assert!(drained.expects_bulk_in());
    assert!(h.engine.needs_recovery());

    // Step 5: Matching RDR_to_PC_SlotStatus completes Abort and clears recovery.
    let status = slot_status_frame(TEST_SLOT, bulk_seq, CARD_STATUS_ACTIVE);
    h.advance(IO_ROUNDTRIP_MS);
    let finished = h.step(InputEvent::IoCompleted(IoCompletion::BulkIn(status)));
    assert_eq!(finished.completed(op), &Ok(OperationResult::Aborted));
    assert!(!h.engine.needs_recovery());
}

#[test]
fn hardware_error_interrupt_revokes_card_and_requires_recovery() {
    let mut h = EngineHarness::new();
    h.power_on_card(SAMPLE_ATR);
    let initial_gen = h.engine.card_gen();

    let (op, _) = h.start(Operation::GetSlotStatus);
    let seq = h.last_bulk_seq().expect("bulk seq");
    h.advance(IO_ROUNDTRIP_MS);
    let hw_err = h.step(InputEvent::InterruptReceived(vec![
        RDR_TO_PC_HARDWARE_ERROR,
        TEST_SLOT.as_u8(),
        seq,
        HW_ERROR_CODE_SAMPLE,
    ]));

    assert!(h.engine.needs_recovery());
    assert!(!h.engine.is_card_present());
    assert!(!h.engine.is_activated());
    assert_eq!(h.engine.card_gen(), initial_gen.next());
    assert!(hw_err.cancelled_transfers());
    assert_eq!(
        hw_err.completed(op),
        &Err(CcidError::Io(CcidIoError::ConnectionLost))
    );
}

#[test]
fn spurious_bulk_out_while_idle_does_not_schedule_bulk_in() {
    let mut h = EngineHarness::new();
    let idle = h.step(InputEvent::IoCompleted(IoCompletion::BulkOut {
        transferred: 0,
    }));
    assert!(idle.transition.actions.is_empty());
    assert!(!idle.expects_bulk_in());
}
