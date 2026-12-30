// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CARD_STATUS_ACTIVE, CHAIN_COMPLETE, CLOCK_RUNNING, COMMAND_STATUS_FAILED, COMMAND_STATUS_SHIFT,
    COMMAND_STATUS_TIME_EXTENSION, CardStatus, CcidError, CcidResponse, ChainParameter,
    ClockStatus, PC_TO_RDR_ABORT, PC_TO_RDR_GET_SLOT_STATUS, PC_TO_RDR_ICC_POWER_OFF,
    PC_TO_RDR_ICC_POWER_ON, PC_TO_RDR_SET_PARAMETERS, PC_TO_RDR_XFR_BLOCK, RDR_TO_PC_DATA_BLOCK,
    RDR_TO_PC_HARDWARE_ERROR, RDR_TO_PC_NOTIFY_SLOT_CHANGE, RDR_TO_PC_SLOT_STATUS,
    RESERVED_STATUS_MASK, VOLTAGE_5_0V, decode_interrupt_hardware_error,
    decode_interrupt_slot_change, decode_response, encode_abort, encode_get_slot_status,
    encode_icc_power_off, encode_icc_power_on, encode_set_parameters_t0, encode_xfr_block,
};

const CCID_HEADER_LEN: usize = 10;
const LENGTH_FIELD_START: usize = 1;
const LENGTH_FIELD_END: usize = 5;
const LENGTH_BYTE_1: usize = 1;
const LENGTH_BYTE_2: usize = 2;
const LENGTH_BYTE_3: usize = 3;
const LENGTH_BYTE_4: usize = 4;
const SLOT_OFFSET: usize = 5;
const SEQ_OFFSET: usize = 6;
const PARAM_BYTE_0_OFFSET: usize = 7;
const PARAM_TAIL_START: usize = 8;
const PARAM_TAIL_END: usize = 10;
const PAYLOAD_START: usize = 10;
const T0_FI_DI_OFFSET: usize = 10;
const T0_TCCKS_OFFSET: usize = 11;
const T0_GUARD_TIME_OFFSET: usize = 12;
const T0_WAITING_INT_OFFSET: usize = 13;
const T0_CLOCK_STOP_OFFSET: usize = 14;

const SLOT_ZERO: u8 = 0;
const SLOT_ONE: u8 = 1;
const SLOT_TWO: u8 = 2;

const SEQ_TWO: u8 = 2;
const SEQ_THREE: u8 = 3;
const SEQ_FOUR: u8 = 4;
const SEQ_FIVE: u8 = 5;
const SEQ_SEVEN: u8 = 7;
const SEQ_POWER_OFF: u8 = 42;
const SEQ_ABORT: u8 = 99;

const BWI_TEN: u8 = 10;
const LEVEL_PARAM_SAMPLE: u16 = 0x0102;
const LEVEL_PARAM_SAMPLE_LE: &[u8] = &[0x02, 0x01];
const ZERO_LENGTH_LE: &[u8] = &[0, 0, 0, 0];
const ZERO_PARAM_TAIL: &[u8] = &[0, 0];
const T0_PAYLOAD_LENGTH_LE: &[u8] = &[5, 0, 0, 0];
const T0_FI_DI_DEFAULT: u8 = 0x11;
const T0_WAITING_INT_DEFAULT: u8 = 10;
const T0_PROTOCOL_NUM: u8 = 0;

const SAMPLE_SELECT_APDU: &[u8] = &[0x00, 0xA4, 0x04, 0x00, 0x00];
const SAMPLE_ATR: &[u8] = &[0x3B, 0x7F, 0x18, 0x00];
const SAMPLE_TWO_BYTE_PAYLOAD: &[u8] = &[0x01, 0x02];
const TRUNCATED_HEADER_BYTES: &[u8] = &[0x80, 0x00, 0x00];

const SAMPLE_COMMAND_ERROR_CODE: i8 = -5;
const SAMPLE_TIME_EXTENSION_MULTIPLIER: u8 = 4;

const SLOT_ZERO_PRESENT_AND_CHANGED_MASK: u8 = 0x03;
const MULTI_SLOT_PRESENT_AND_REMOVED_MASK: u8 = 0x09;
const HARDWARE_ERROR_CODE_OVERCURRENT: u8 = 0x01;

#[test]
fn encode_power_on_message() {
    let msg = encode_icc_power_on(SLOT_ZERO, 1, VOLTAGE_5_0V);
    assert_eq!(msg[0], PC_TO_RDR_ICC_POWER_ON);
    assert_eq!(&msg[LENGTH_FIELD_START..LENGTH_FIELD_END], ZERO_LENGTH_LE);
    assert_eq!(msg[SLOT_OFFSET], SLOT_ZERO);
    assert_eq!(msg[SEQ_OFFSET], 1);
    assert_eq!(msg[PARAM_BYTE_0_OFFSET], VOLTAGE_5_0V);
    assert_eq!(&msg[PARAM_TAIL_START..PARAM_TAIL_END], ZERO_PARAM_TAIL);
}

#[test]
fn encode_power_off_message() {
    let msg = encode_icc_power_off(SLOT_ONE, SEQ_POWER_OFF);
    assert_eq!(msg[0], PC_TO_RDR_ICC_POWER_OFF);
    assert_eq!(msg[SLOT_OFFSET], SLOT_ONE);
    assert_eq!(msg[SEQ_OFFSET], SEQ_POWER_OFF);
}

#[test]
fn encode_get_slot_status_message() {
    let msg = encode_get_slot_status(SLOT_TWO, SEQ_SEVEN);
    assert_eq!(msg[0], PC_TO_RDR_GET_SLOT_STATUS);
    assert_eq!(msg[SLOT_OFFSET], SLOT_TWO);
    assert_eq!(msg[SEQ_OFFSET], SEQ_SEVEN);
}

#[test]
fn encode_xfr_block_message() {
    let msg = encode_xfr_block(
        SLOT_ZERO,
        SEQ_FIVE,
        BWI_TEN,
        LEVEL_PARAM_SAMPLE,
        SAMPLE_SELECT_APDU,
    );
    assert_eq!(msg[0], PC_TO_RDR_XFR_BLOCK);
    let len = u32::from_le_bytes([
        msg[LENGTH_BYTE_1],
        msg[LENGTH_BYTE_2],
        msg[LENGTH_BYTE_3],
        msg[LENGTH_BYTE_4],
    ]);
    assert_eq!(len as usize, SAMPLE_SELECT_APDU.len());
    assert_eq!(msg[SLOT_OFFSET], SLOT_ZERO);
    assert_eq!(msg[SEQ_OFFSET], SEQ_FIVE);
    assert_eq!(msg[PARAM_BYTE_0_OFFSET], BWI_TEN);
    assert_eq!(
        &msg[PARAM_TAIL_START..PARAM_TAIL_END],
        LEVEL_PARAM_SAMPLE_LE
    );
    assert_eq!(&msg[PAYLOAD_START..], SAMPLE_SELECT_APDU);
}

#[test]
fn encode_set_parameters_t0_message() {
    let msg = encode_set_parameters_t0(
        SLOT_ZERO,
        SEQ_THREE,
        T0_FI_DI_DEFAULT,
        0,
        T0_WAITING_INT_DEFAULT,
        0,
        false,
    );
    assert_eq!(msg[0], PC_TO_RDR_SET_PARAMETERS);
    assert_eq!(
        &msg[LENGTH_FIELD_START..LENGTH_FIELD_END],
        T0_PAYLOAD_LENGTH_LE
    );
    assert_eq!(msg[SLOT_OFFSET], SLOT_ZERO);
    assert_eq!(msg[SEQ_OFFSET], SEQ_THREE);
    assert_eq!(msg[PARAM_BYTE_0_OFFSET], T0_PROTOCOL_NUM);
    assert_eq!(msg[T0_FI_DI_OFFSET], T0_FI_DI_DEFAULT);
    assert_eq!(msg[T0_TCCKS_OFFSET], 0);
    assert_eq!(msg[T0_GUARD_TIME_OFFSET], 0);
    assert_eq!(msg[T0_WAITING_INT_OFFSET], T0_WAITING_INT_DEFAULT);
    assert_eq!(msg[T0_CLOCK_STOP_OFFSET], 0);
}

#[test]
fn encode_abort_message() {
    let msg = encode_abort(SLOT_ZERO, SEQ_ABORT);
    assert_eq!(msg[0], PC_TO_RDR_ABORT);
    assert_eq!(msg[SLOT_OFFSET], SLOT_ZERO);
    assert_eq!(msg[SEQ_OFFSET], SEQ_ABORT);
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
    let mut f = Vec::with_capacity(CCID_HEADER_LEN + payload.len());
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
    let frame = build_response_frame(
        RDR_TO_PC_DATA_BLOCK,
        SLOT_ZERO,
        1,
        CARD_STATUS_ACTIVE,
        0,
        CHAIN_COMPLETE,
        SAMPLE_ATR,
    );

    let resp = decode_response(&frame, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, 1)
        .expect("valid data block response");

    assert_eq!(
        resp,
        CcidResponse::DataBlock {
            card_status: CardStatus::Active,
            chain_parameter: ChainParameter::Complete,
            payload: SAMPLE_ATR.to_vec(),
        }
    );
}

#[test]
fn decode_slot_status_success() {
    let frame = build_response_frame(
        RDR_TO_PC_SLOT_STATUS,
        SLOT_ZERO,
        SEQ_TWO,
        CARD_STATUS_ACTIVE,
        0,
        CLOCK_RUNNING,
        &[],
    );

    let resp =
        decode_response(&frame, RDR_TO_PC_SLOT_STATUS, SLOT_ZERO, SEQ_TWO).expect("valid status");

    assert_eq!(
        resp,
        CcidResponse::SlotStatus {
            card_status: CardStatus::Active,
            clock_status: ClockStatus::Running,
        }
    );
}

#[test]
fn decode_command_failure() {
    let status = (COMMAND_STATUS_FAILED << COMMAND_STATUS_SHIFT) | CARD_STATUS_ACTIVE;
    let error_code = SAMPLE_COMMAND_ERROR_CODE as u8;
    let frame = build_response_frame(
        RDR_TO_PC_DATA_BLOCK,
        SLOT_ZERO,
        SEQ_THREE,
        status,
        error_code,
        0,
        &[],
    );

    let resp = decode_response(&frame, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, SEQ_THREE)
        .expect("decoded command failure");

    assert_eq!(
        resp,
        CcidResponse::CommandFailure {
            card_status: CardStatus::Active,
            error_code: SAMPLE_COMMAND_ERROR_CODE,
        }
    );
}

#[test]
fn decode_time_extension() {
    let status = (COMMAND_STATUS_TIME_EXTENSION << COMMAND_STATUS_SHIFT) | CARD_STATUS_ACTIVE;
    let frame = build_response_frame(
        RDR_TO_PC_DATA_BLOCK,
        SLOT_ZERO,
        SEQ_FOUR,
        status,
        SAMPLE_TIME_EXTENSION_MULTIPLIER,
        0,
        &[],
    );

    let resp = decode_response(&frame, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, SEQ_FOUR)
        .expect("decoded time extension");

    assert_eq!(
        resp,
        CcidResponse::TimeExtension {
            card_status: CardStatus::Active,
            multiplier: SAMPLE_TIME_EXTENSION_MULTIPLIER,
        }
    );
}

#[test]
fn decode_rejects_truncated_header() {
    assert_eq!(
        decode_response(TRUNCATED_HEADER_BYTES, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, 0),
        Err(CcidError::TruncatedHeader)
    );
}

#[test]
fn decode_rejects_length_mismatch() {
    let mut frame = build_response_frame(
        RDR_TO_PC_DATA_BLOCK,
        SLOT_ZERO,
        1,
        CARD_STATUS_ACTIVE,
        0,
        0,
        SAMPLE_TWO_BYTE_PAYLOAD,
    );
    // Truncate payload
    frame.pop();
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, 1),
        Err(CcidError::LengthMismatch)
    );
}

#[test]
fn decode_rejects_unexpected_message_type() {
    let frame = build_response_frame(
        RDR_TO_PC_SLOT_STATUS,
        SLOT_ZERO,
        1,
        CARD_STATUS_ACTIVE,
        0,
        0,
        &[],
    );
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, 1),
        Err(CcidError::UnexpectedMessageType {
            expected: RDR_TO_PC_DATA_BLOCK,
            actual: RDR_TO_PC_SLOT_STATUS,
        })
    );
}

#[test]
fn decode_rejects_unexpected_slot() {
    let frame = build_response_frame(
        RDR_TO_PC_DATA_BLOCK,
        SLOT_ONE,
        SEQ_FIVE,
        CARD_STATUS_ACTIVE,
        0,
        0,
        &[],
    );
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, SEQ_FIVE),
        Err(CcidError::UnexpectedSlot {
            expected: SLOT_ZERO,
            actual: SLOT_ONE,
        })
    );
}

#[test]
fn decode_rejects_unexpected_sequence() {
    let frame = build_response_frame(
        RDR_TO_PC_DATA_BLOCK,
        SLOT_ZERO,
        SEQ_TWO,
        CARD_STATUS_ACTIVE,
        0,
        0,
        &[],
    );
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, 1),
        Err(CcidError::UnexpectedSequence {
            expected: 1,
            actual: SEQ_TWO,
        })
    );
}

#[test]
fn decode_rejects_reserved_status_bits() {
    // Reserved status bits set
    let status = RESERVED_STATUS_MASK | CARD_STATUS_ACTIVE;
    let frame = build_response_frame(RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, 1, status, 0, 0, &[]);
    assert_eq!(
        decode_response(&frame, RDR_TO_PC_DATA_BLOCK, SLOT_ZERO, 1),
        Err(CcidError::ReservedStatusBits)
    );
}

#[test]
fn decode_interrupt_slot_change_single_slot() {
    // Slot 0 present and changed
    let packet = [
        RDR_TO_PC_NOTIFY_SLOT_CHANGE,
        SLOT_ZERO_PRESENT_AND_CHANGED_MASK,
    ];
    let notif =
        decode_interrupt_slot_change(&packet, SLOT_ZERO).expect("valid single slot notification");
    assert!(notif.is_card_present(SLOT_ZERO));
    assert!(notif.has_slot_changed(SLOT_ZERO));
}

#[test]
fn decode_interrupt_slot_change_multi_slot() {
    // Slot 0: present, not changed. Slot 1: not present, changed (card removed).
    let packet = [
        RDR_TO_PC_NOTIFY_SLOT_CHANGE,
        MULTI_SLOT_PRESENT_AND_REMOVED_MASK,
    ];
    let notif =
        decode_interrupt_slot_change(&packet, SLOT_ONE).expect("valid multi slot notification");
    assert!(notif.is_card_present(SLOT_ZERO));
    assert!(!notif.has_slot_changed(SLOT_ZERO));
    assert!(!notif.is_card_present(SLOT_ONE));
    assert!(notif.has_slot_changed(SLOT_ONE));
}

#[test]
fn decode_interrupt_hardware_error_packet() {
    let packet = [
        RDR_TO_PC_HARDWARE_ERROR,
        SLOT_TWO,
        SEQ_SEVEN,
        HARDWARE_ERROR_CODE_OVERCURRENT,
    ];
    let notif = decode_interrupt_hardware_error(&packet).expect("valid hardware error");
    assert_eq!(notif.slot, SLOT_TWO);
    assert_eq!(notif.seq, SEQ_SEVEN);
    assert_eq!(notif.hardware_error_code, HARDWARE_ERROR_CODE_OVERCURRENT);
}

#[test]
fn interrupts_require_exact_framing_across_bitmap_boundaries() {
    const LAST_SLOT: u8 = 4;
    const LAST_PRESENT: u8 = 1;
    const CHANGED: u8 = 0b1000_0000;
    const PREVIOUS_SLOT: u8 = 3;
    let packet = [RDR_TO_PC_NOTIFY_SLOT_CHANGE, CHANGED, LAST_PRESENT];
    let event = decode_interrupt_slot_change(&packet, LAST_SLOT).expect("two bitmap bytes");
    assert!(event.has_slot_changed(PREVIOUS_SLOT));
    assert!(event.is_card_present(LAST_SLOT));
    assert!(decode_interrupt_slot_change(&packet, SLOT_ZERO).is_err());
    assert!(decode_interrupt_slot_change(&packet[..1], LAST_SLOT).is_err());
    assert!(
        decode_interrupt_hardware_error(&[
            RDR_TO_PC_HARDWARE_ERROR,
            SLOT_ZERO,
            SEQ_SEVEN,
            HARDWARE_ERROR_CODE_OVERCURRENT,
            0,
        ])
        .is_err()
    );
}
