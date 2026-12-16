// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::common::{
    BYTE_STEP, CHANGED_PRESENT, CONTINUATION_EXPECTED, EXTENDED_PAYLOAD_LEN, LATER, NOW, OP_B,
    SW_OK, SYNTHETIC_INS, TRUNCATED_BULK_IN_LEN, TS_DIRECT, TWO, W_LEVEL_OFFSET_END,
    W_LEVEL_OFFSET_START, W_LEVEL_SIZE, ZERO, completed_ok, data_frame, engine, frame, start,
};
use refineid_ccid::codec::{
    CARD_STATUS_ACTIVE, CARD_STATUS_NOT_PRESENT, CCID_HEADER_SIZE, CHAIN_BEGIN, CLOCK_RUNNING,
    CLOCK_STOPPED_LOW, RDR_TO_PC_DATA_BLOCK, RDR_TO_PC_NOTIFY_SLOT_CHANGE, RDR_TO_PC_SLOT_STATUS,
};
use refineid_ccid::descriptor::CcidExchangeLevel;
use refineid_ccid::{
    Action, CcidError, ChainLevel, InputEvent, IoCompletion, Operation, OperationResult,
};

#[test]
fn cancel_other_operation_preserves_pending_operation() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    start(&mut e, Operation::power_on_auto());
    e.step(LATER, InputEvent::Cancel(OP_B));
    let t = e.step(
        LATER,
        InputEvent::IoCompleted(IoCompletion::BulkIn(data_frame(ZERO, &[TS_DIRECT, ZERO]))),
    );
    assert!(completed_ok(&t));
}

#[test]
fn bulk_out_ack_preserves_current_deadline() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let t = start(&mut e, Operation::GetSlotStatus);
    let ack = e.step(
        LATER,
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: CCID_HEADER_SIZE,
        }),
    );
    assert_eq!(ack.next_deadline, t.next_deadline);
}

#[test]
fn changed_present_revokes_activation_and_pending_operation() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    start(&mut e, Operation::GetSlotStatus);
    let t = e.step(
        LATER,
        InputEvent::InterruptReceived(vec![RDR_TO_PC_NOTIFY_SLOT_CHANGE, CHANGED_PRESENT]),
    );
    assert!(!e.is_activated());
    assert!(
        t.actions
            .iter()
            .any(|a| matches!(a, Action::Complete { result: Err(_), .. }))
    );
}

#[test]
fn disconnected_engine_refuses_new_usb_work() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    e.step(NOW, InputEvent::ConnectionLost);
    let t = start(&mut e, Operation::GetSlotStatus);
    assert!(
        !t.actions
            .iter()
            .any(|a| matches!(a, Action::SubmitBulkOut { .. }))
    );
}

#[test]
fn timeout_requires_recovery_before_next_command() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let t = start(&mut e, Operation::GetSlotStatus);
    let d = t.next_deadline.expect("deadline");
    e.step(d.expires_at, InputEvent::DeadlineExpired(d.id));
    let t = e.step(
        d.expires_at,
        InputEvent::Start {
            id: OP_B,
            op: Operation::GetSlotStatus,
        },
    );
    assert!(
        !t.actions
            .iter()
            .any(|a| matches!(a, Action::SubmitBulkOut { .. }))
    );
}

#[test]
fn bulk_status_absence_revokes_activation_and_generation() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let generation = e.card_gen();
    start(&mut e, Operation::GetSlotStatus);
    let f = frame(
        RDR_TO_PC_SLOT_STATUS,
        ZERO,
        CARD_STATUS_NOT_PRESENT,
        CLOCK_STOPPED_LOW,
        &[],
    );
    e.step(LATER, InputEvent::IoCompleted(IoCompletion::BulkIn(f)));
    assert!(!e.is_activated() && e.card_gen() != generation);
}

#[test]
fn short_write_cannot_complete_successfully() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    start(&mut e, Operation::GetSlotStatus);
    e.step(
        LATER,
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: usize::from(ZERO),
        }),
    );
    let f = frame(
        RDR_TO_PC_SLOT_STATUS,
        ZERO,
        CARD_STATUS_ACTIVE,
        CLOCK_RUNNING,
        &[],
    );
    let t = e.step(LATER, InputEvent::IoCompleted(IoCompletion::BulkIn(f)));
    assert!(!completed_ok(&t));
}

#[test]
fn ccid_chain_begin_is_not_a_complete_apdu() {
    let mut e = engine(CcidExchangeLevel::ShortAndExtendedApdu);
    start(&mut e, Operation::transfer(b"synthetic".to_vec()));
    let f = frame(
        RDR_TO_PC_DATA_BLOCK,
        ZERO,
        CARD_STATUS_ACTIVE,
        CHAIN_BEGIN,
        &[SW_OK, ZERO],
    );
    let t = e.step(LATER, InputEvent::IoCompleted(IoCompletion::BulkIn(f)));
    assert!(!completed_ok(&t));
}

#[test]
fn oversized_block_is_not_sent_to_reader() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let data = vec![ZERO; e.max_payload_length() + BYTE_STEP];
    let t = start(&mut e, Operation::transfer(data));
    assert!(
        !t.actions
            .iter()
            .any(|a| matches!(a, Action::SubmitBulkOut { .. }))
    );
}

#[test]
fn timer_event_cannot_expire_operation_early() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let t = start(&mut e, Operation::GetSlotStatus);
    let deadline = t.next_deadline.expect("deadline");
    let t = e.step(LATER, InputEvent::DeadlineExpired(deadline.id));
    assert!(
        !t.actions
            .iter()
            .any(|a| matches!(a, Action::Complete { .. }))
    );
}

#[test]
fn short_bulk_out_write_requires_recovery() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let _ = start(&mut e, Operation::GetSlotStatus);
    let transition = e.step(
        NOW,
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: usize::from(ZERO),
        }),
    );
    assert!(e.needs_recovery());
    assert!(
        transition
            .actions
            .iter()
            .any(|a| matches!(a, Action::Complete { .. }))
    );
}

#[test]
fn malformed_response_requires_recovery() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let _ = start(&mut e, Operation::GetSlotStatus);
    let _ = e.step(
        NOW,
        InputEvent::IoCompleted(IoCompletion::BulkIn(vec![ZERO; TRUNCATED_BULK_IN_LEN])),
    );
    assert!(e.needs_recovery());
}

#[test]
fn invalid_chain_transition_requires_recovery() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let _ = start(&mut e, Operation::transfer(vec![]));
    let transition = e.step(
        NOW,
        InputEvent::IoCompleted(IoCompletion::BulkIn(frame(
            RDR_TO_PC_DATA_BLOCK,
            ZERO,
            CARD_STATUS_ACTIVE,
            TWO, // Chain End without preceding Begin
            &[SW_OK, ZERO],
        ))),
    );
    assert!(e.needs_recovery());
    assert!(transition.actions.iter().any(|a| matches!(
        a,
        Action::Complete {
            result: Err(CcidError::ProtocolDesync(_)),
            ..
        }
    )));
}

#[test]
fn outgoing_extended_apdu_chaining_via_wlevelparameter() {
    let mut e = engine(CcidExchangeLevel::ShortAndExtendedApdu);
    let large_payload = vec![SYNTHETIC_INS; EXTENDED_PAYLOAD_LEN];
    let op = Operation::transfer(large_payload);
    let t1 = start(&mut e, op);
    let (seq1, first_out) = t1
        .actions
        .iter()
        .find_map(|a| match a {
            Action::SubmitBulkOut { seq, data } => Some((*seq, data.clone())),
            _ => None,
        })
        .expect("first chunk bulk out");
    let level_bytes: [u8; W_LEVEL_SIZE] = first_out
        .get(W_LEVEL_OFFSET_START..W_LEVEL_OFFSET_END)
        .and_then(|slice| slice.try_into().ok())
        .expect("wLevelParameter slice");
    let w_level = u16::from_le_bytes(level_bytes);
    assert_eq!(w_level, ChainLevel::Begin.wire_u16());

    let t2 = e.step(
        NOW,
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: first_out.len(),
        }),
    );
    assert!(
        t2.actions
            .iter()
            .any(|a| matches!(a, Action::SubmitBulkIn { .. }))
    );

    let cont_resp = frame(RDR_TO_PC_DATA_BLOCK, seq1, ZERO, CONTINUATION_EXPECTED, &[]);
    let t3 = e.step(
        NOW,
        InputEvent::IoCompleted(IoCompletion::BulkIn(cont_resp)),
    );

    let (seq2, second_out) = t3
        .actions
        .iter()
        .find_map(|a| match a {
            Action::SubmitBulkOut { seq, data } => Some((*seq, data.clone())),
            _ => None,
        })
        .expect("second chunk bulk out");
    let level_bytes2: [u8; W_LEVEL_SIZE] = second_out
        .get(W_LEVEL_OFFSET_START..W_LEVEL_OFFSET_END)
        .and_then(|slice| slice.try_into().ok())
        .expect("wLevelParameter slice");
    let w_level2 = u16::from_le_bytes(level_bytes2);
    assert_eq!(w_level2, ChainLevel::End.wire_u16());

    let _ = e.step(
        NOW,
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: second_out.len(),
        }),
    );
    let ok_resp = frame(RDR_TO_PC_DATA_BLOCK, seq2, ZERO, ZERO, &[SW_OK, ZERO]);
    let t4 = e.step(NOW, InputEvent::IoCompleted(IoCompletion::BulkIn(ok_resp)));
    assert!(t4.actions.iter().any(|a| matches!(
        a,
        Action::Complete {
            result: Ok(OperationResult::TransferBlock(_)),
            ..
        }
    )));
}
