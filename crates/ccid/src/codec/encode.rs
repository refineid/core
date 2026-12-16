// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CCID Bulk-OUT message encoding functions.

use alloc::vec::Vec;

use super::constants::{
    CCID_HEADER_SIZE, LENGTH_OFFSET, MESSAGE_TYPE_OFFSET, PC_TO_RDR_ABORT,
    PC_TO_RDR_GET_PARAMETERS, PC_TO_RDR_GET_SLOT_STATUS, PC_TO_RDR_ICC_POWER_OFF,
    PC_TO_RDR_ICC_POWER_ON, PC_TO_RDR_SECURE, PC_TO_RDR_SET_PARAMETERS, PC_TO_RDR_XFR_BLOCK,
    SEQUENCE_OFFSET, SLOT_OFFSET, STATUS_OFFSET, T0_INVERSE_CONVENTION, T0_PARAMETER_LENGTH,
};

/// Encode a 10-byte `PC_to_RDR_IccPowerOn` message.
#[must_use]
pub fn encode_icc_power_on(slot: u8, seq: u8, voltage_selection: u8) -> [u8; CCID_HEADER_SIZE] {
    let mut buf = [0_u8; CCID_HEADER_SIZE];
    buf[MESSAGE_TYPE_OFFSET] = PC_TO_RDR_ICC_POWER_ON;
    buf[SLOT_OFFSET] = slot;
    buf[SEQUENCE_OFFSET] = seq;
    buf[STATUS_OFFSET] = voltage_selection;
    buf
}

/// Encode a 10-byte `PC_to_RDR_IccPowerOff` message.
#[must_use]
pub fn encode_icc_power_off(slot: u8, seq: u8) -> [u8; CCID_HEADER_SIZE] {
    let mut buf = [0_u8; CCID_HEADER_SIZE];
    buf[MESSAGE_TYPE_OFFSET] = PC_TO_RDR_ICC_POWER_OFF;
    buf[SLOT_OFFSET] = slot;
    buf[SEQUENCE_OFFSET] = seq;
    buf
}

/// Encode a 10-byte `PC_to_RDR_GetSlotStatus` message.
#[must_use]
pub fn encode_get_slot_status(slot: u8, seq: u8) -> [u8; CCID_HEADER_SIZE] {
    let mut buf = [0_u8; CCID_HEADER_SIZE];
    buf[MESSAGE_TYPE_OFFSET] = PC_TO_RDR_GET_SLOT_STATUS;
    buf[SLOT_OFFSET] = slot;
    buf[SEQUENCE_OFFSET] = seq;
    buf
}

/// Encode a `PC_to_RDR_XfrBlock` message with payload.
#[must_use]
pub fn encode_xfr_block(
    slot: u8,
    seq: u8,
    b_wi: u8,
    w_level_parameter: u16,
    block: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CCID_HEADER_SIZE + block.len());
    out.push(PC_TO_RDR_XFR_BLOCK);
    let length = u32::try_from(block.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_le_bytes());
    out.push(slot);
    out.push(seq);
    out.push(b_wi);
    out.extend_from_slice(&w_level_parameter.to_le_bytes());
    out.extend_from_slice(block);
    out
}

/// Encode a `PC_to_RDR_Secure` message with PIN verification or modification payload.
#[must_use]
pub fn encode_secure(slot: u8, seq: u8, b_wi: u8, w_level_parameter: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CCID_HEADER_SIZE + data.len());
    out.push(PC_TO_RDR_SECURE);
    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_le_bytes());
    out.push(slot);
    out.push(seq);
    out.push(b_wi);
    out.extend_from_slice(&w_level_parameter.to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Encode a 10-byte `PC_to_RDR_GetParameters` message.
#[must_use]
pub fn encode_get_parameters(slot: u8, seq: u8) -> [u8; CCID_HEADER_SIZE] {
    let mut buf = [0_u8; CCID_HEADER_SIZE];
    buf[MESSAGE_TYPE_OFFSET] = PC_TO_RDR_GET_PARAMETERS;
    buf[SLOT_OFFSET] = slot;
    buf[SEQUENCE_OFFSET] = seq;
    buf
}

/// Encode a 15-byte `PC_to_RDR_SetParameters` message for protocol T=0.
#[must_use]
pub fn encode_set_parameters_t0(
    slot: u8,
    seq: u8,
    fi_di: u8,
    guard_time: u8,
    waiting_integer: u8,
    clock_stop: u8,
    inverse_convention: bool,
) -> [u8; CCID_HEADER_SIZE + T0_PARAMETER_LENGTH] {
    let mut buf = [0_u8; CCID_HEADER_SIZE + T0_PARAMETER_LENGTH];
    buf[MESSAGE_TYPE_OFFSET] = PC_TO_RDR_SET_PARAMETERS;
    buf[LENGTH_OFFSET..LENGTH_OFFSET + 4]
        .copy_from_slice(&(T0_PARAMETER_LENGTH as u32).to_le_bytes());
    buf[SLOT_OFFSET] = slot;
    buf[SEQUENCE_OFFSET] = seq;
    buf[STATUS_OFFSET] = 0; // bProtocolNum = 0 (T=0)
    buf[CCID_HEADER_SIZE] = fi_di;
    buf[CCID_HEADER_SIZE + 1] = if inverse_convention {
        T0_INVERSE_CONVENTION
    } else {
        0
    };
    buf[CCID_HEADER_SIZE + 2] = guard_time;
    buf[CCID_HEADER_SIZE + 3] = waiting_integer;
    buf[CCID_HEADER_SIZE + 4] = clock_stop;
    buf
}

/// Encode a 10-byte `PC_to_RDR_Abort` message.
#[must_use]
pub fn encode_abort(slot: u8, seq: u8) -> [u8; CCID_HEADER_SIZE] {
    let mut buf = [0_u8; CCID_HEADER_SIZE];
    buf[MESSAGE_TYPE_OFFSET] = PC_TO_RDR_ABORT;
    buf[SLOT_OFFSET] = slot;
    buf[SEQUENCE_OFFSET] = seq;
    buf
}
