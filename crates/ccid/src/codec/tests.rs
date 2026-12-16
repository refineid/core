// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn encode_power_on_message() {
    let msg = encode_icc_power_on(0, 1, VOLTAGE_5_0V);
    assert_eq!(msg[0], PC_TO_RDR_ICC_POWER_ON);
    assert_eq!(&msg[1..5], &[0, 0, 0, 0]);
    assert_eq!(msg[5], 0); // slot
    assert_eq!(msg[6], 1); // seq
    assert_eq!(msg[7], VOLTAGE_5_0V);
    assert_eq!(&msg[8..10], &[0, 0]);
}

#[test]
fn encode_power_off_message() {
    let msg = encode_icc_power_off(1, 42);
    assert_eq!(msg[0], PC_TO_RDR_ICC_POWER_OFF);
    assert_eq!(msg[5], 1);
    assert_eq!(msg[6], 42);
}

#[test]
fn encode_get_slot_status_message() {
    let msg = encode_get_slot_status(2, 7);
    assert_eq!(msg[0], PC_TO_RDR_GET_SLOT_STATUS);
    assert_eq!(msg[5], 2);
    assert_eq!(msg[6], 7);
}

#[test]
fn encode_xfr_block_message() {
    let payload = [0x00, 0xA4, 0x04, 0x00, 0x00];
    let msg = encode_xfr_block(0, 5, 10, 0x0102, &payload);
    assert_eq!(msg[0], PC_TO_RDR_XFR_BLOCK);
    let len = u32::from_le_bytes([msg[1], msg[2], msg[3], msg[4]]);
    assert_eq!(len as usize, payload.len());
    assert_eq!(msg[5], 0);
    assert_eq!(msg[6], 5);
    assert_eq!(msg[7], 10);
    assert_eq!(&msg[8..10], &[0x02, 0x01]);
    assert_eq!(&msg[10..], &payload);
}

#[test]
fn encode_set_parameters_t0_message() {
    let msg = encode_set_parameters_t0(0, 3, 0x11, 0, 10, 0, false);
    assert_eq!(msg[0], PC_TO_RDR_SET_PARAMETERS);
    assert_eq!(&msg[1..5], &[5, 0, 0, 0]); // 5 bytes payload
    assert_eq!(msg[5], 0);
    assert_eq!(msg[6], 3);
    assert_eq!(msg[7], 0); // bProtocolNum = 0
    assert_eq!(msg[10], 0x11);
    assert_eq!(msg[11], 0);
    assert_eq!(msg[12], 0);
    assert_eq!(msg[13], 10);
    assert_eq!(msg[14], 0);
}

#[test]
fn encode_abort_message() {
    let msg = encode_abort(0, 99);
    assert_eq!(msg[0], PC_TO_RDR_ABORT);
    assert_eq!(msg[5], 0);
    assert_eq!(msg[6], 99);
}

fn build_response_frame(
    msg_type: u8,
    slot: u8,
    seq: u8,
    status: u8,
    error: u8,
    param: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = Vec::with_capacity(10 + payload.len());
    f.push(msg_type);
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.push(slot);
    f.push(seq);
    f.push(status);
    f.push(error);
    f.push(param);
    f.extend_from_slice(payload);
    f
}

#[test]
fn decode_data_block_success() {
    let atr = [0x3B, 0x7F, 0x18, 0x00];
    let frame = build_response_frame(
        RDR_TO_PC_DATA_BLOCK,
        0,
        1,
        CARD_STATUS_ACTIVE,
        0,
        CHAIN_COMPLETE,
        &atr,
    );

    let resp =
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, 0, 1).expect("valid data block response");

    match resp {
        CcidResponse::DataBlock {
            card_status,
            chain_parameter,
            payload,
        } => {
            assert_eq!(card_status, CardStatus::Active);
            assert_eq!(chain_parameter, ChainParameter::Complete);
            assert_eq!(&payload, &atr);
        }
        _ => panic!("unexpected variant"),
    }
}

#[test]
fn decode_slot_status_success() {
    let frame = build_response_frame(
        RDR_TO_PC_SLOT_STATUS,
        0,
        2,
        CARD_STATUS_ACTIVE,
        0,
        CLOCK_RUNNING,
        &[],
    );

    let resp = decode_response(&frame, RDR_TO_PC_SLOT_STATUS, 0, 2).expect("valid slot status");

    match resp {
        CcidResponse::SlotStatus {
            card_status,
            clock_status,
        } => {
            assert_eq!(card_status, CardStatus::Active);
            assert_eq!(clock_status, ClockStatus::Running);
        }
        _ => panic!("unexpected variant"),
    }
}

#[test]
fn decode_command_failure() {
    let status = (COMMAND_STATUS_FAILED << COMMAND_STATUS_SHIFT) | CARD_STATUS_ACTIVE;
    let error_code = -5_i8 as u8;
    let frame = build_response_frame(RDR_TO_PC_DATA_BLOCK, 0, 3, status, error_code, 0, &[]);

    let resp =
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, 0, 3).expect("decoded command failure");

    match resp {
        CcidResponse::CommandFailure {
            card_status,
            error_code,
        } => {
            assert_eq!(card_status, CardStatus::Active);
            assert_eq!(error_code, -5);
        }
        _ => panic!("unexpected variant"),
    }
}

#[test]
fn decode_time_extension() {
    let status = (COMMAND_STATUS_TIME_EXTENSION << COMMAND_STATUS_SHIFT) | CARD_STATUS_ACTIVE;
    let multiplier = 4_u8;
    let frame = build_response_frame(RDR_TO_PC_DATA_BLOCK, 0, 4, status, multiplier, 0, &[]);

    let resp = decode_response(&frame, RDR_TO_PC_DATA_BLOCK, 0, 4).expect("decoded time extension");

    match resp {
        CcidResponse::TimeExtension {
            card_status,
            multiplier: m,
        } => {
            assert_eq!(card_status, CardStatus::Active);
            assert_eq!(m, 4);
        }
        _ => panic!("unexpected variant"),
    }
}

#[test]
fn decode_rejects_truncated_header() {
    let short = [0x80, 0x00, 0x00];
    assert_eq!(
        decode_response(&short, RDR_TO_PC_DATA_BLOCK, 0, 0),
        Err(CcidError::TruncatedHeader)
    );
}

#[test]
fn decode_rejects_length_mismatch() {
    let mut frame = build_response_frame(
        RDR_TO_PC_DATA_BLOCK,
        0,
        1,
        CARD_STATUS_ACTIVE,
        0,
        0,
        &[0x01, 0x02],
    );
    // Truncate payload
    frame.pop();
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, 0, 1),
        Err(CcidError::LengthMismatch)
    );
}

#[test]
fn decode_rejects_unexpected_message_type() {
    let frame = build_response_frame(RDR_TO_PC_SLOT_STATUS, 0, 1, CARD_STATUS_ACTIVE, 0, 0, &[]);
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, 0, 1),
        Err(CcidError::UnexpectedMessageType {
            expected: RDR_TO_PC_DATA_BLOCK,
            actual: RDR_TO_PC_SLOT_STATUS,
        })
    );
}

#[test]
fn decode_rejects_unexpected_slot() {
    let frame = build_response_frame(RDR_TO_PC_DATA_BLOCK, 1, 5, CARD_STATUS_ACTIVE, 0, 0, &[]);
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, 0, 5),
        Err(CcidError::UnexpectedSlot {
            expected: 0,
            actual: 1,
        })
    );
}

#[test]
fn decode_rejects_unexpected_sequence() {
    let frame = build_response_frame(RDR_TO_PC_DATA_BLOCK, 0, 2, CARD_STATUS_ACTIVE, 0, 0, &[]);
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, 0, 1),
        Err(CcidError::UnexpectedSequence {
            expected: 1,
            actual: 2,
        })
    );
}

#[test]
fn decode_rejects_reserved_status_bits() {
    // Reserved bits 2..5 set
    let status = RESERVED_STATUS_MASK | CARD_STATUS_ACTIVE;
    let frame = build_response_frame(RDR_TO_PC_DATA_BLOCK, 0, 1, status, 0, 0, &[]);
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, 0, 1),
        Err(CcidError::ReservedStatusBits)
    );
}

#[test]
fn decode_interrupt_slot_change_single_slot() {
    // Slot 0 present (bit 0 = 1), changed (bit 1 = 1) -> 0x03
    let packet = [RDR_TO_PC_NOTIFY_SLOT_CHANGE, 0x03];
    let notif = decode_interrupt_slot_change(&packet, 0).expect("valid single slot notification");
    assert!(notif.is_card_present(0));
    assert!(notif.has_slot_changed(0));
}

#[test]
fn decode_interrupt_slot_change_multi_slot() {
    // Slot 0: present (1), not changed (0) -> bits 0..1 = 01b
    // Slot 1: not present (0), changed (1) -> bits 2..3 = 10b (card removed!)
    // Byte 1 = 0b1001 = 0x09
    let packet = [RDR_TO_PC_NOTIFY_SLOT_CHANGE, 0x09];
    let notif = decode_interrupt_slot_change(&packet, 1).expect("valid multi slot notification");
    assert!(notif.is_card_present(0));
    assert!(!notif.has_slot_changed(0));
    assert!(!notif.is_card_present(1));
    assert!(notif.has_slot_changed(1));
}

#[test]
fn decode_interrupt_hardware_error_packet() {
    let packet = [RDR_TO_PC_HARDWARE_ERROR, 0x02, 0x07, 0x01];
    let notif = decode_interrupt_hardware_error(&packet).expect("valid hardware error");
    assert_eq!(notif.slot, 2);
    assert_eq!(notif.seq, 7);
    assert_eq!(notif.hardware_error_code, 1);
}
