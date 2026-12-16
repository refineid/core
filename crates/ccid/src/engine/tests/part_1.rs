// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, BULK_OUT_HEADER_ONLY_LEN, BULK_OUT_SHORT_APDU_LEN, CCID_HEADER_SIZE, CcidEngine,
    CcidError, DOUBLE_EXTENSION_FACTOR, InputEvent, IoCompletion, MAX_TIME_EXTENSION_WALL_MS,
    MonotonicTime, Operation, OperationId, OperationResult, RDR_TO_PC_NOTIFY_SLOT_CHANGE,
    TEST_B_WI, TEST_TIME_EXTENSION_MULTIPLIER, TEST_TRANSFER_PAYLOAD_LEN,
    TEST_WALL_CAP_PROBE_MULTIPLIER, THREE_ACTIONS, TWO_ACTIONS, W_LEVEL_NONE, Zeroizing,
    make_test_data_block_response, make_test_descriptor, make_test_time_extension_frame,
};

const T_100: u64 = 100;
const T_110: u64 = 110;
const T_120: u64 = 120;
const T_200: u64 = 200;
const T_210: u64 = 210;
const T_220: u64 = 220;
const T_300: u64 = 300;
const T_310: u64 = 310;
const T_350: u64 = 350;
const T_400: u64 = 400;
const T_500: u64 = 500;
const T_510: u64 = 510;
const T_600: u64 = 600;
const T_610: u64 = 610;
const T_700: u64 = 700;
const T_800: u64 = 800;
const T_850: u64 = 850;
const T_900: u64 = 900;
const T_910: u64 = 910;
const T_EXPIRED: u64 = 5701;

const OP_TRANSFER: u64 = 2;
const OP_TIME_EXT: u64 = 3;
const OP_CARD_REMOVAL: u64 = 4;
const OP_WALL_CAP: u64 = 5;
const OP_CONCURRENT_FIRST: u64 = 10;
const OP_CONCURRENT_SECOND: u64 = 11;
const OP_DEADLINE: u64 = 20;
const OP_CANCEL: u64 = 30;
const OP_CONNECTION_LOST: u64 = 40;

const SAMPLE_ATR: &[u8] = &[0x3B, 0x80, 0x00];
const SAMPLE_SELECT_APDU: &[u8] = &[0x00, 0xA4, 0x04, 0x00, 0x00];
const SAMPLE_GET_CHALLENGE_APDU: &[u8] = &[0x00, 0x84, 0x00, 0x00, 0x08];
const SAMPLE_VERIFY_APDU: &[u8] = &[0x00, 0x20, 0x00, 0x80];
const SAMPLE_SW_OK: &[u8] = &[0x90, 0x00];
const SAMPLE_CHALLENGE_RAPDU: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x90, 0x00];
const SLOT_ZERO_REMOVED_MASK: u8 = 0x02;
const ACTION_INDEX_THIRD: usize = 2;

fn extract_slot_change(action: &Action) -> Option<(bool, u64)> {
    match action {
        Action::PublishSlotChange {
            card_present,
            card_gen,
            ..
        } => Some((*card_present, *card_gen)),
        _ => None,
    }
}

#[test]
fn power_on_success_lifecycle() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    assert!(!engine.card_present);
    assert!(!engine.activated);

    let op_id = OperationId(1);
    let t1 = engine.step(
        MonotonicTime(T_100),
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
        MonotonicTime(T_110),
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: BULK_OUT_HEADER_ONLY_LEN,
        }),
    );
    assert_eq!(t_out.actions.len(), 1);
    assert!(matches!(t_out.actions[0], Action::SubmitBulkIn { .. }));

    let resp_bytes = make_test_data_block_response(0, SAMPLE_ATR);

    let t2 = engine.step(
        MonotonicTime(T_120),
        InputEvent::IoCompleted(IoCompletion::BulkIn(resp_bytes)),
    );

    assert_eq!(t2.actions.len(), 1);
    assert_eq!(
        t2.actions[0],
        Action::Complete {
            id: op_id,
            result: Ok(OperationResult::PowerOn(SAMPLE_ATR.to_vec())),
        }
    );

    assert!(engine.card_present);
    assert!(engine.activated);
}

#[test]
fn transfer_block_success() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(OP_TRANSFER);
    let _ = engine.step(
        MonotonicTime(T_200),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(SAMPLE_SELECT_APDU.to_vec()),
            },
        },
    );

    let resp_bytes = make_test_data_block_response(0, SAMPLE_SW_OK);

    let t_out = engine.step(
        MonotonicTime(T_210),
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: BULK_OUT_SHORT_APDU_LEN,
        }),
    );
    assert_eq!(t_out.actions.len(), 1);
    assert!(matches!(t_out.actions[0], Action::SubmitBulkIn { .. }));

    let t = engine.step(
        MonotonicTime(T_220),
        InputEvent::IoCompleted(IoCompletion::BulkIn(resp_bytes)),
    );

    assert_eq!(t.actions.len(), 1);
    assert_eq!(
        t.actions[0],
        Action::Complete {
            id: op_id,
            result: Ok(OperationResult::TransferBlock(SAMPLE_SW_OK.to_vec())),
        }
    );
}

#[test]
fn time_extension_rearms_deadline_and_submits_bulkin() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(OP_TIME_EXT);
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

    let time_ext_frame = make_test_time_extension_frame(0, TEST_TIME_EXTENSION_MULTIPLIER);

    let t1 = engine.step(
        MonotonicTime(T_350),
        InputEvent::IoCompleted(IoCompletion::BulkIn(time_ext_frame)),
    );

    // Re-arms the deadline at now + multiplier x waiting unit and keeps reading.
    assert_eq!(t1.actions.len(), 1);
    assert!(matches!(t1.actions[0], Action::SubmitBulkIn { .. }));
    assert_eq!(
        t1.next_deadline.expect("new deadline").expires_at.0,
        T_350 + u64::from(TEST_TIME_EXTENSION_MULTIPLIER) * u64::from(engine.waiting_unit_ms)
    );

    // Then real data block arrives
    let resp_bytes = make_test_data_block_response(0, SAMPLE_CHALLENGE_RAPDU);

    let t2 = engine.step(
        MonotonicTime(T_400),
        InputEvent::IoCompleted(IoCompletion::BulkIn(resp_bytes)),
    );

    assert_eq!(t2.actions.len(), 1);
    assert_eq!(
        t2.actions[0],
        Action::Complete {
            id: op_id,
            result: Ok(OperationResult::TransferBlock(
                SAMPLE_CHALLENGE_RAPDU.to_vec()
            )),
        }
    );
}

#[test]
fn time_extension_total_wall_time_is_capped() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    let unit_ms = u64::from(engine.waiting_unit_ms);
    let extension_ms = u64::from(TEST_WALL_CAP_PROBE_MULTIPLIER) * unit_ms;
    assert!(extension_ms <= MAX_TIME_EXTENSION_WALL_MS);
    assert!(DOUBLE_EXTENSION_FACTOR * extension_ms > MAX_TIME_EXTENSION_WALL_MS);

    let started_at = MonotonicTime(T_300);
    let op_id = OperationId(OP_WALL_CAP);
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
        MonotonicTime(T_310),
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: CCID_HEADER_SIZE + TEST_TRANSFER_PAYLOAD_LEN,
        }),
    );

    let time_ext_frame = make_test_time_extension_frame(0, TEST_WALL_CAP_PROBE_MULTIPLIER);

    // The first extension stays within the wall cap: the deadline moves and the read continues.
    let first_requested_at = MonotonicTime(T_350);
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
    assert_eq!(t2.actions.len(), TWO_ACTIONS);
    assert_eq!(t2.actions[0], Action::CancelTransfers);
    assert_eq!(
        t2.actions[1],
        Action::Complete {
            id: op_id,
            result: Err(CcidError::Timeout),
        }
    );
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

    let op_id = OperationId(OP_CARD_REMOVAL);
    let _ = engine.step(
        MonotonicTime(T_500),
        InputEvent::Start {
            id: op_id,
            op: Operation::TransferBlock {
                b_wi: TEST_B_WI,
                w_level_parameter: W_LEVEL_NONE,
                data: Zeroizing::new(SAMPLE_VERIFY_APDU.to_vec()),
            },
        },
    );

    // Slot 0: not present, changed
    let interrupt = [RDR_TO_PC_NOTIFY_SLOT_CHANGE, SLOT_ZERO_REMOVED_MASK];
    let t = engine.step(
        MonotonicTime(T_510),
        InputEvent::InterruptReceived(interrupt.to_vec()),
    );

    assert!(!engine.card_present);
    assert!(!engine.activated);
    assert_eq!(engine.card_gen, initial_gen + 1);

    // Operation immediately completed with CardRemoved and slot change published
    assert_eq!(t.actions.len(), THREE_ACTIONS);
    assert_eq!(t.actions[0], Action::CancelTransfers);
    assert_eq!(
        t.actions[1],
        Action::Complete {
            id: op_id,
            result: Err(CcidError::CardRemoved),
        }
    );
    let (card_present, card_gen) =
        extract_slot_change(&t.actions[ACTION_INDEX_THIRD]).expect("PublishSlotChange action");
    assert!(!card_present);
    assert_eq!(card_gen, initial_gen + 1);
}

#[test]
fn reject_concurrent_operation() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op1 = OperationId(OP_CONCURRENT_FIRST);
    let _ = engine.step(
        MonotonicTime(T_600),
        InputEvent::Start {
            id: op1,
            op: Operation::PowerOn { voltage: 0 },
        },
    );

    let op2 = OperationId(OP_CONCURRENT_SECOND);
    let t = engine.step(
        MonotonicTime(T_610),
        InputEvent::Start {
            id: op2,
            op: Operation::GetSlotStatus,
        },
    );

    assert_eq!(t.actions.len(), 1);
    assert!(matches!(
        &t.actions[0],
        Action::Complete {
            id,
            result: Err(CcidError::ProtocolDesync(_)),
        } if *id == op2
    ));
}

#[test]
fn deadline_expiration_cancels_transfers_and_aborts_op() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(OP_DEADLINE);
    let t1 = engine.step(
        MonotonicTime(T_700),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );

    let deadline_id = t1.next_deadline.expect("deadline armed").id;

    let t2 = engine.step(
        MonotonicTime(T_EXPIRED),
        InputEvent::DeadlineExpired(deadline_id),
    );

    assert_eq!(t2.actions.len(), TWO_ACTIONS);
    assert_eq!(t2.actions[0], Action::CancelTransfers);
    assert_eq!(
        t2.actions[1],
        Action::Complete {
            id: op_id,
            result: Err(CcidError::Timeout),
        }
    );
}

#[test]
fn cancel_event_aborts_operation() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);

    let op_id = OperationId(OP_CANCEL);
    let _ = engine.step(
        MonotonicTime(T_800),
        InputEvent::Start {
            id: op_id,
            op: Operation::GetSlotStatus,
        },
    );

    let t = engine.step(MonotonicTime(T_850), InputEvent::Cancel(op_id));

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
fn connection_lost_clears_state_and_aborts_op() {
    let desc = make_test_descriptor();
    let mut engine = CcidEngine::new(0, 0, 1, &desc);
    engine.card_present = true;
    engine.activated = true;

    let op_id = OperationId(OP_CONNECTION_LOST);
    let _ = engine.step(
        MonotonicTime(T_900),
        InputEvent::Start {
            id: op_id,
            op: Operation::PowerOff,
        },
    );

    let t = engine.step(MonotonicTime(T_910), InputEvent::ConnectionLost);

    assert!(!engine.card_present);
    assert!(!engine.activated);
    assert_eq!(t.actions.len(), 1);
    assert!(matches!(
        &t.actions[0],
        Action::Complete {
            id,
            result: Err(CcidError::Io(_)),
        } if *id == op_id
    ));
}
