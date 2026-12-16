// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn wtx_limit_exceeded_fails_with_timeout_and_requires_recovery() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(33);
    let _ = engine.step(
        MonotonicTime(300),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(vec![0x00, 0x84, 0x00, 0x00, 0x08]),
            },
        },
    );

    let _ = engine.step(
        MonotonicTime(310),
        InputEvent::IoCompleted(IoCompletion::BulkOut { transferred: 15 }),
    );

    let time_ext_frame = make_test_time_extension_frame(0, 1);

    for i in 0..MAX_TIME_EXTENSIONS {
        let t = engine.step(
            MonotonicTime(320 + u64::from(i)),
            InputEvent::IoCompleted(IoCompletion::BulkIn(time_ext_frame.clone())),
        );
        assert!(
            t.actions
                .iter()
                .any(|a| matches!(a, Action::SubmitBulkIn { .. }))
        );
    }

    let t_exceeded = engine.step(
        MonotonicTime(400),
        InputEvent::IoCompleted(IoCompletion::BulkIn(time_ext_frame)),
    );

    assert!(engine.needs_recovery);
    assert_eq!(t_exceeded.actions.len(), 2);
    assert_eq!(t_exceeded.actions[0], Action::CancelTransfers);
    match &t_exceeded.actions[1] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Err(CcidError::Timeout));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn chain_buffer_overflow_fails_with_response_length_out_of_range() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(34);
    let _ = engine.step(
        MonotonicTime(500),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(vec![0x00, 0x84, 0x00, 0x00, 0x08]),
            },
        },
    );

    let _ = engine.step(
        MonotonicTime(510),
        InputEvent::IoCompleted(IoCompletion::BulkOut { transferred: 15 }),
    );

    let large_payload = vec![0xAA; MAX_RESPONSE_PAYLOAD_SIZE + 1];
    let mut f = Vec::new();
    f.push(RDR_TO_PC_DATA_BLOCK);
    f.extend_from_slice(&(large_payload.len() as u32).to_le_bytes());
    f.push(0);
    f.push(0);
    f.push(CARD_STATUS_ACTIVE);
    f.push(0);
    f.push(crate::codec::CHAIN_BEGIN);
    f.extend_from_slice(&large_payload);

    let t = engine.step(
        MonotonicTime(520),
        InputEvent::IoCompleted(IoCompletion::BulkIn(f)),
    );

    assert_eq!(t.actions.len(), 1);
    match &t.actions[0] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Err(CcidError::ResponseLengthOutOfRange));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn io_timeout_failure_sets_needs_recovery() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(35);
    let _ = engine.step(
        MonotonicTime(600),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(vec![0x00, 0x84, 0x00, 0x00, 0x08]),
            },
        },
    );

    let t = engine.step(
        MonotonicTime(610),
        InputEvent::IoCompleted(IoCompletion::Failure(CcidError::Timeout)),
    );

    assert!(engine.needs_recovery);
    assert_eq!(t.actions.len(), 2);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    match &t.actions[1] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Err(CcidError::Timeout));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn host_failure_card_removed_revokes_presence_and_activation() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;
    let initial_gen = engine.card_gen;

    let op_id = OperationId(36);
    let _ = engine.step(
        MonotonicTime(700),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );

    let t = engine.step(
        MonotonicTime(710),
        InputEvent::IoCompleted(IoCompletion::Failure(CcidError::CardRemoved)),
    );

    assert!(!engine.card_present);
    assert!(!engine.activated);
    assert_eq!(engine.card_gen, initial_gen + 1);
    assert_eq!(t.actions.len(), 2);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    match &t.actions[1] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Err(CcidError::CardRemoved));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn abort_handshake_pairs_control_wvalue_and_bulk_abort_seq() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;
    engine.needs_recovery = true;

    let op_id = OperationId(99);
    let t1 = engine.step(
        MonotonicTime(100),
        InputEvent::Start {
            id: op_id,
            op: Operation::Abort,
        },
    );

    // Turn 1: Submits Control pipe ABORT with wValue = (bSeq << 8) | bSlot
    assert_eq!(t1.actions.len(), 1);
    let (control_seq, control_slot) = match &t1.actions[0] {
        Action::SubmitControl {
            request_type,
            request,
            value,
            ..
        } => {
            assert_eq!(*request_type, CCID_CONTROL_REQUEST_TYPE);
            assert_eq!(*request, CCID_CONTROL_REQUEST_ABORT);
            ((value >> 8) as u8, (value & 0xFF) as u8)
        }
        _ => panic!("expected SubmitControl action"),
    };
    assert_eq!(control_slot, engine.b_slot);
    assert!(engine.needs_recovery); // Not cleared until successful response!

    // Turn 2: Control acknowledged -> Submits Bulk-OUT PC_to_RDR_Abort
    let t2 = engine.step(
        MonotonicTime(110),
        InputEvent::IoCompleted(IoCompletion::Control),
    );
    assert_eq!(t2.actions.len(), 1);
    let bulk_seq = match &t2.actions[0] {
        Action::SubmitBulkOut { seq, data } => {
            assert_eq!(data[0], crate::codec::PC_TO_RDR_ABORT);
            assert_eq!(data[5], engine.b_slot);
            assert_eq!(data[6], *seq);
            *seq
        }
        _ => panic!("expected SubmitBulkOut action"),
    };

    // Assert exact pairing required by USB-IF CCID Rev 1.1 §5.3.1
    assert_eq!(control_seq, bulk_seq);

    // Turn 3: Bulk-OUT write completed -> Submits Bulk-IN
    let t3 = engine.step(
        MonotonicTime(120),
        InputEvent::IoCompleted(IoCompletion::BulkOut { transferred: 10 }),
    );
    assert_eq!(t3.actions.len(), 1);
    assert!(matches!(t3.actions[0], Action::SubmitBulkIn { .. }));

    // Turn 4: Stale data frame arrives -> Drained!
    let stale_frame = make_test_data_block_response(control_seq.wrapping_sub(1), &[0x90, 0x00]);
    let t4 = engine.step(
        MonotonicTime(130),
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
        MonotonicTime(140),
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

    let op_id = OperationId(101);
    let _ = engine.step(
        MonotonicTime(200),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );
    assert!(!engine.needs_recovery);

    let t = engine.step(MonotonicTime(210), InputEvent::Cancel(op_id));
    assert!(engine.needs_recovery);
    assert_eq!(t.actions.len(), 2);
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

    let op_id = OperationId(102);
    let _ = engine.step(
        MonotonicTime(300),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );

    let hw_err_packet = [RDR_TO_PC_HARDWARE_ERROR, 0, 1, 0x42];
    let t = engine.step(
        MonotonicTime(310),
        InputEvent::InterruptReceived(hw_err_packet.to_vec()),
    );

    assert!(engine.needs_recovery());
    assert!(!engine.is_card_present());
    assert!(!engine.is_activated());
    assert_eq!(engine.card_gen(), initial_gen + 1);
    assert_eq!(t.actions.len(), 2);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    assert!(matches!(
        t.actions[1],
        Action::Complete {
            id,
            result: Err(CcidError::Io(_))
        } if id == op_id
    ));
}
