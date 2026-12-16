// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn power_on_success_lifecycle() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    assert!(!engine.card_present);
    assert!(!engine.activated);

    let op_id = OperationId(1);
    let t1 = engine.step(
        MonotonicTime(100),
        InputEvent::Start {
            id: op_id,
            op: Operation::PowerOn { voltage: 0 },
        },
    );

    assert_eq!(t1.actions.len(), 1);
    assert!(matches!(
        t1.actions[0],
        Action::SubmitBulkOut { seq: 0, .. }
    ));
    assert!(t1.next_deadline.is_some());

    let t_out = engine.step(
        MonotonicTime(110),
        InputEvent::IoCompleted(IoCompletion::BulkOut { transferred: 10 }),
    );
    assert_eq!(t_out.actions.len(), 1);
    assert!(matches!(t_out.actions[0], Action::SubmitBulkIn { .. }));

    let atr = [0x3B, 0x80, 0x00];
    let resp_bytes = make_test_data_block_response(0, &atr);

    let t2 = engine.step(
        MonotonicTime(120),
        InputEvent::IoCompleted(IoCompletion::BulkIn(resp_bytes)),
    );

    assert_eq!(t2.actions.len(), 1);
    match &t2.actions[0] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Ok(OperationResult::PowerOn(atr.to_vec())));
        }
        _ => panic!("expected Complete action"),
    }

    assert!(engine.card_present);
    assert!(engine.activated);
}

#[test]
fn transfer_block_success() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(2);
    let apdu = [0x00, 0xA4, 0x04, 0x00, 0x00];
    let _ = engine.step(
        MonotonicTime(200),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(apdu.to_vec()),
            },
        },
    );

    let rapdu = [0x90, 0x00];
    let resp_bytes = make_test_data_block_response(0, &rapdu);

    let t_out = engine.step(
        MonotonicTime(210),
        InputEvent::IoCompleted(IoCompletion::BulkOut { transferred: 15 }),
    );
    assert_eq!(t_out.actions.len(), 1);
    assert!(matches!(t_out.actions[0], Action::SubmitBulkIn { .. }));

    let t = engine.step(
        MonotonicTime(220),
        InputEvent::IoCompleted(IoCompletion::BulkIn(resp_bytes)),
    );

    assert_eq!(t.actions.len(), 1);
    match &t.actions[0] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Ok(OperationResult::TransferBlock(rapdu.to_vec())));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn time_extension_rearms_deadline_and_submits_bulkin() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(3);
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

    let time_ext_frame = make_test_time_extension_frame(0, TEST_TIME_EXTENSION_MULTIPLIER);

    let t1 = engine.step(
        MonotonicTime(350),
        InputEvent::IoCompleted(IoCompletion::BulkIn(time_ext_frame)),
    );

    // Re-arms the deadline at now + multiplier x waiting unit and keeps reading.
    assert_eq!(t1.actions.len(), 1);
    assert!(matches!(t1.actions[0], Action::SubmitBulkIn { .. }));
    assert_eq!(
        t1.next_deadline.expect("new deadline").expires_at.0,
        350 + u64::from(TEST_TIME_EXTENSION_MULTIPLIER) * u64::from(engine.waiting_unit_ms)
    );

    // Then real data block arrives
    let rapdu = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x90, 0x00];
    let resp_bytes = make_test_data_block_response(0, &rapdu);

    let t2 = engine.step(
        MonotonicTime(400),
        InputEvent::IoCompleted(IoCompletion::BulkIn(resp_bytes)),
    );

    assert_eq!(t2.actions.len(), 1);
    match &t2.actions[0] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Ok(OperationResult::TransferBlock(rapdu.to_vec())));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn time_extension_total_wall_time_is_capped() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    let unit_ms = u64::from(engine.waiting_unit_ms);
    let extension_ms = u64::from(TEST_WALL_CAP_PROBE_MULTIPLIER) * unit_ms;
    assert!(extension_ms <= MAX_TIME_EXTENSION_WALL_MS);
    assert!(2 * extension_ms > MAX_TIME_EXTENSION_WALL_MS);

    let started_at = MonotonicTime(300);
    let op_id = OperationId(5);
    let _ = engine.step(
        started_at,
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(vec![0; TEST_TRANSFER_PAYLOAD_LEN]),
            },
        },
    );
    let _ = engine.step(
        MonotonicTime(310),
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: CCID_HEADER_SIZE + TEST_TRANSFER_PAYLOAD_LEN,
        }),
    );

    let time_ext_frame = make_test_time_extension_frame(0, TEST_WALL_CAP_PROBE_MULTIPLIER);

    // The first extension stays within the wall cap: the deadline moves and the read continues.
    let first_requested_at = MonotonicTime(350);
    let t1 = engine.step(
        first_requested_at,
        InputEvent::IoCompleted(IoCompletion::BulkIn(time_ext_frame.clone())),
    );
    assert_eq!(t1.actions.len(), 1);
    assert!(matches!(t1.actions[0], Action::SubmitBulkIn { .. }));
    let first_deadline = t1.next_deadline.expect("re-armed deadline");
    assert_eq!(
        first_deadline.expires_at.0,
        first_requested_at.0 + extension_ms
    );
    assert!(!engine.needs_recovery());

    // The second extension, requested as the first window ends, would hold the
    // operation open past the cap measured from its start: it fails instead.
    let t2 = engine.step(
        first_deadline.expires_at,
        InputEvent::IoCompleted(IoCompletion::BulkIn(time_ext_frame)),
    );
    assert!(first_deadline.expires_at.0 + extension_ms - started_at.0 > MAX_TIME_EXTENSION_WALL_MS);
    assert_eq!(t2.next_deadline, None);
    assert_eq!(t2.actions.len(), 2);
    assert_eq!(t2.actions[0], Action::CancelTransfers);
    match &t2.actions[1] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Err(CcidError::Timeout));
        }
        _ => panic!("expected Complete action"),
    }
    assert!(engine.needs_recovery());
    assert!(engine.pending_op.is_none());
}

#[test]
fn interrupt_card_removal_during_pending_op_causes_immediate_revocation() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;
    let initial_gen = engine.card_gen;

    let op_id = OperationId(4);
    let _ = engine.step(
        MonotonicTime(500),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(vec![0x00, 0x20, 0x00, 0x80]),
            },
        },
    );

    // Slot 0: not present (0), changed (1) -> 0x02
    let interrupt = [RDR_TO_PC_NOTIFY_SLOT_CHANGE, 0x02];
    let t = engine.step(
        MonotonicTime(510),
        InputEvent::InterruptReceived(interrupt.to_vec()),
    );

    assert!(!engine.card_present);
    assert!(!engine.activated);
    assert_eq!(engine.card_gen, initial_gen + 1);

    // Operation immediately completed with CardRemoved and slot change published
    assert_eq!(t.actions.len(), 3);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    match &t.actions[1] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Err(CcidError::CardRemoved));
        }
        _ => panic!("expected Complete action"),
    }
    match &t.actions[2] {
        Action::PublishSlotChange {
            card_present,
            card_gen,
            ..
        } => {
            assert!(!card_present);
            assert_eq!(*card_gen, initial_gen + 1);
        }
        _ => panic!("expected PublishSlotChange action"),
    }
}

#[test]
fn reject_concurrent_operation() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op1 = OperationId(10);
    let _ = engine.step(
        MonotonicTime(600),
        InputEvent::Start {
            id: op1,
            op: Operation::PowerOn { voltage: 0 },
        },
    );

    let op2 = OperationId(11);
    let t = engine.step(
        MonotonicTime(610),
        InputEvent::Start {
            id: op2,
            op: Operation::GetSlotStatus,
        },
    );

    assert_eq!(t.actions.len(), 1);
    match &t.actions[0] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op2);
            assert!(matches!(result, Err(CcidError::ProtocolDesync(_))));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn deadline_expiration_cancels_transfers_and_aborts_op() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(20);
    let t1 = engine.step(
        MonotonicTime(700),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );

    let deadline_id = t1.next_deadline.expect("deadline armed").id;

    let t2 = engine.step(
        MonotonicTime(5701),
        InputEvent::DeadlineExpired(deadline_id),
    );

    assert_eq!(t2.actions.len(), 2);
    assert_eq!(t2.actions[0], Action::CancelTransfers);
    match &t2.actions[1] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Err(CcidError::Timeout));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn cancel_event_aborts_operation() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(30);
    let _ = engine.step(
        MonotonicTime(800),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );

    let t = engine.step(MonotonicTime(850), InputEvent::Cancel(op_id));

    assert_eq!(t.actions.len(), 2);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    match &t.actions[1] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert_eq!(result, &Err(CcidError::Cancelled));
        }
        _ => panic!("expected Complete action"),
    }
}

#[test]
fn connection_lost_clears_state_and_aborts_op() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;

    let op_id = OperationId(40);
    let _ = engine.step(
        MonotonicTime(900),
        InputEvent::Start {
            id: op_id,
            op: Operation::PowerOff,
        },
    );

    let t = engine.step(MonotonicTime(910), InputEvent::ConnectionLost);

    assert!(!engine.card_present);
    assert!(!engine.activated);
    assert_eq!(t.actions.len(), 1);
    match &t.actions[0] {
        Action::Complete { id, result } => {
            assert_eq!(*id, op_id);
            assert!(matches!(result, Err(CcidError::Io(_))));
        }
        _ => panic!("expected Complete action"),
    }
}
