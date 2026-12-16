// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, BULK_OUT_HEADER_ONLY_LEN, BULK_OUT_SHORT_APDU_LEN, CARD_STATUS_ACTIVE,
    CCID_CONTROL_REQUEST_ABORT, CCID_CONTROL_REQUEST_TYPE, CHAIN_BEGIN, CcidEngine, CcidError,
    InputEvent, IoCompletion, MAX_RESPONSE_PAYLOAD_SIZE, MAX_TIME_EXTENSIONS, MonotonicTime,
    Operation, OperationId, OperationResult, PC_TO_RDR_ABORT, RDR_TO_PC_DATA_BLOCK,
    RDR_TO_PC_HARDWARE_ERROR, RDR_TO_PC_SLOT_STATUS, TEST_B_WI, TWO_ACTIONS, W_LEVEL_NONE,
    Zeroizing, make_test_data_block_response, make_test_descriptor, make_test_time_extension_frame,
};

const T_100: u64 = 100;
const T_110: u64 = 110;
const T_120: u64 = 120;
const T_130: u64 = 130;
const T_140: u64 = 140;
const T_200: u64 = 200;
const T_210: u64 = 210;
const T_300: u64 = 300;
const T_310: u64 = 310;
const T_320: u64 = 320;
const T_400: u64 = 400;
const T_500: u64 = 500;
const T_510: u64 = 510;
const T_520: u64 = 520;
const T_600: u64 = 600;
const T_610: u64 = 610;
const T_700: u64 = 700;
const T_710: u64 = 710;

const OP_WTX_LIMIT: u64 = 33;
const OP_CHAIN_OVERFLOW: u64 = 34;
const OP_IO_TIMEOUT: u64 = 35;
const OP_CARD_REMOVED: u64 = 36;
const OP_ABORT: u64 = 99;
const OP_CANCEL_RECOVERY: u64 = 101;
const OP_HW_ERROR: u64 = 102;

const SAMPLE_GET_CHALLENGE_APDU: &[u8] = &[0x00, 0x84, 0x00, 0x00, 0x08];
const OVERFLOW_FILL_BYTE: u8 = 0xAA;
const STALE_SW_OK: &[u8] = &[0x90, 0x00];
const HW_ERROR_CODE_SAMPLE: u8 = 0x42;

const CONTROL_SEQ_SHIFT: u32 = 8;
const LOW_BYTE_MASK: u16 = 0xFF;
const ABORT_SLOT_OFFSET: usize = 5;
const ABORT_SEQ_OFFSET: usize = 6;

fn extract_submit_control(action: &Action) -> Option<(u8, u8, u16)> {
    match action {
        Action::SubmitControl {
            request_type,
            request,
            value,
            ..
        } => Some((*request_type, *request, *value)),
        _ => None,
    }
}

fn extract_submit_bulk_out(action: &Action) -> Option<(u8, &[u8])> {
    match action {
        Action::SubmitBulkOut { seq, data } => Some((*seq, data.as_slice())),
        _ => None,
    }
}

#[test]
fn wtx_limit_exceeded_fails_with_timeout_and_requires_recovery() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(OP_WTX_LIMIT);
    let _ = engine.step(
        MonotonicTime(T_300),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(SAMPLE_GET_CHALLENGE_APDU.to_vec()),
            },
        },
    );

    let _ = engine.step(
        MonotonicTime(T_310),
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: BULK_OUT_SHORT_APDU_LEN,
        }),
    );

    let time_ext_frame = make_test_time_extension_frame(0, 1);

    for i in 0..MAX_TIME_EXTENSIONS {
        let t = engine.step(
            MonotonicTime(T_320 + u64::from(i)),
            InputEvent::IoCompleted(IoCompletion::BulkIn(time_ext_frame.clone())),
        );
        assert!(
            t.actions
                .iter()
                .any(|a| matches!(a, Action::SubmitBulkIn { .. }))
        );
    }

    let t_exceeded = engine.step(
        MonotonicTime(T_400),
        InputEvent::IoCompleted(IoCompletion::BulkIn(time_ext_frame)),
    );

    assert!(engine.needs_recovery);
    assert_eq!(t_exceeded.actions.len(), TWO_ACTIONS);
    assert_eq!(t_exceeded.actions[0], Action::CancelTransfers);
    assert_eq!(
        t_exceeded.actions[1],
        Action::Complete {
            id: op_id,
            result: Err(CcidError::Timeout),
        }
    );
}

#[test]
fn chain_buffer_overflow_fails_with_response_length_out_of_range() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(OP_CHAIN_OVERFLOW);
    let _ = engine.step(
        MonotonicTime(T_500),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(SAMPLE_GET_CHALLENGE_APDU.to_vec()),
            },
        },
    );

    let _ = engine.step(
        MonotonicTime(T_510),
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: BULK_OUT_SHORT_APDU_LEN,
        }),
    );

    let large_payload = vec![OVERFLOW_FILL_BYTE; MAX_RESPONSE_PAYLOAD_SIZE + 1];
    let mut f = Vec::new();
    f.push(RDR_TO_PC_DATA_BLOCK);
    f.extend_from_slice(&(large_payload.len() as u32).to_le_bytes());
    f.push(0);
    f.push(0);
    f.push(CARD_STATUS_ACTIVE);
    f.push(0);
    f.push(CHAIN_BEGIN);
    f.extend_from_slice(&large_payload);

    let t = engine.step(
        MonotonicTime(T_520),
        InputEvent::IoCompleted(IoCompletion::BulkIn(f)),
    );

    assert_eq!(t.actions.len(), 1);
    assert_eq!(
        t.actions[0],
        Action::Complete {
            id: op_id,
            result: Err(CcidError::ResponseLengthOutOfRange),
        }
    );
}

#[test]
fn io_timeout_failure_sets_needs_recovery() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(OP_IO_TIMEOUT);
    let _ = engine.step(
        MonotonicTime(T_600),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(SAMPLE_GET_CHALLENGE_APDU.to_vec()),
            },
        },
    );

    let t = engine.step(
        MonotonicTime(T_610),
        InputEvent::IoCompleted(IoCompletion::Failure(CcidError::Timeout)),
    );

    assert!(engine.needs_recovery);
    assert_eq!(t.actions.len(), TWO_ACTIONS);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    assert_eq!(
        t.actions[1],
        Action::Complete {
            id: op_id,
            result: Err(CcidError::Timeout),
        }
    );
}

#[test]
fn host_failure_card_removed_revokes_presence_and_activation() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;
    let initial_gen = engine.card_gen;

    let op_id = OperationId(OP_CARD_REMOVED);
    let _ = engine.step(
        MonotonicTime(T_700),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );

    let t = engine.step(
        MonotonicTime(T_710),
        InputEvent::IoCompleted(IoCompletion::Failure(CcidError::CardRemoved)),
    );

    assert!(!engine.card_present);
    assert!(!engine.activated);
    assert_eq!(engine.card_gen, initial_gen + 1);
    assert_eq!(t.actions.len(), TWO_ACTIONS);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    assert_eq!(
        t.actions[1],
        Action::Complete {
            id: op_id,
            result: Err(CcidError::CardRemoved),
        }
    );
}

#[test]
fn abort_handshake_pairs_control_wvalue_and_bulk_abort_seq() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;
    engine.needs_recovery = true;

    let op_id = OperationId(OP_ABORT);
    let t1 = engine.step(
        MonotonicTime(T_100),
        InputEvent::Start {
            id: op_id,
            op: Operation::Abort,
        },
    );

    // Turn 1: Submits Control pipe ABORT with wValue = (bSeq << 8) | bSlot
    assert_eq!(t1.actions.len(), 1);
    let (request_type, request, value) =
        extract_submit_control(&t1.actions[0]).expect("SubmitControl action");
    assert_eq!(request_type, CCID_CONTROL_REQUEST_TYPE);
    assert_eq!(request, CCID_CONTROL_REQUEST_ABORT);
    let control_seq = (value >> CONTROL_SEQ_SHIFT) as u8;
    let control_slot = (value & LOW_BYTE_MASK) as u8;
    assert_eq!(control_slot, engine.b_slot);
    assert!(engine.needs_recovery); // Not cleared until successful response!

    // Turn 2: Control acknowledged -> Submits Bulk-OUT PC_to_RDR_Abort
    let t2 = engine.step(
        MonotonicTime(T_110),
        InputEvent::IoCompleted(IoCompletion::Control),
    );
    assert_eq!(t2.actions.len(), 1);
    let (bulk_seq, data) = extract_submit_bulk_out(&t2.actions[0]).expect("SubmitBulkOut action");
    assert_eq!(data[0], PC_TO_RDR_ABORT);
    assert_eq!(data[ABORT_SLOT_OFFSET], engine.b_slot);
    assert_eq!(data[ABORT_SEQ_OFFSET], bulk_seq);

    // Assert exact pairing required by USB-IF CCID Rev 1.1 §5.3.1
    assert_eq!(control_seq, bulk_seq);

    // Turn 3: Bulk-OUT write completed -> Submits Bulk-IN
    let t3 = engine.step(
        MonotonicTime(T_120),
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: BULK_OUT_HEADER_ONLY_LEN,
        }),
    );
    assert_eq!(t3.actions.len(), 1);
    assert!(matches!(t3.actions[0], Action::SubmitBulkIn { .. }));

    // Turn 4: Stale data frame arrives -> Drained!
    let stale_frame = make_test_data_block_response(control_seq.wrapping_sub(1), STALE_SW_OK);
    let t4 = engine.step(
        MonotonicTime(T_130),
        InputEvent::IoCompleted(IoCompletion::BulkIn(stale_frame)),
    );
    assert_eq!(t4.actions.len(), 1);
    assert!(matches!(t4.actions[0], Action::SubmitBulkIn { .. }));
    assert!(engine.needs_recovery);

    // Turn 5: Matching SlotStatus response arrives -> Abort completes and clears needs_recovery!
    let mut slot_status = Vec::new();
    slot_status.push(RDR_TO_PC_SLOT_STATUS);
    slot_status.extend_from_slice(&0_u32.to_le_bytes());
    slot_status.push(engine.b_slot);
    slot_status.push(bulk_seq);
    slot_status.push(CARD_STATUS_ACTIVE);
    slot_status.push(0);
    slot_status.push(0);

    let t5 = engine.step(
        MonotonicTime(T_140),
        InputEvent::IoCompleted(IoCompletion::BulkIn(slot_status)),
    );
    assert_eq!(t5.actions.len(), 1);
    assert_eq!(
        t5.actions[0],
        Action::Complete {
            id: op_id,
            result: Ok(OperationResult::Aborted),
        }
    );
    assert!(!engine.needs_recovery);
}

#[test]
fn cancel_pending_command_marks_recovery_required() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;

    let op_id = OperationId(OP_CANCEL_RECOVERY);
    let _ = engine.step(
        MonotonicTime(T_200),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );
    assert!(!engine.needs_recovery);

    let t = engine.step(MonotonicTime(T_210), InputEvent::Cancel(op_id));
    assert!(engine.needs_recovery);
    assert_eq!(t.actions.len(), TWO_ACTIONS);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    assert_eq!(
        t.actions[1],
        Action::Complete {
            id: op_id,
            result: Err(CcidError::Cancelled),
        }
    );
}

#[test]
fn hardware_error_interrupt_revokes_card_and_requires_recovery() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;
    let initial_gen = engine.card_gen();

    let op_id = OperationId(OP_HW_ERROR);
    let _ = engine.step(
        MonotonicTime(T_300),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );

    let hw_err_packet = [RDR_TO_PC_HARDWARE_ERROR, 0, 1, HW_ERROR_CODE_SAMPLE];
    let t = engine.step(
        MonotonicTime(T_310),
        InputEvent::InterruptReceived(hw_err_packet.to_vec()),
    );

    assert!(engine.needs_recovery());
    assert!(!engine.is_card_present());
    assert!(!engine.is_activated());
    assert_eq!(engine.card_gen(), initial_gen + 1);
    assert_eq!(t.actions.len(), TWO_ACTIONS);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    assert!(matches!(
        t.actions[1],
        Action::Complete {
            id,
            result: Err(CcidError::Io(_))
        } if id == op_id
    ));
}
