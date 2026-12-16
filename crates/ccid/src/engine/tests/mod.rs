// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, CCID_CONTROL_REQUEST_ABORT, CCID_CONTROL_REQUEST_TYPE, CCID_HEADER_SIZE, CcidEngine,
    CcidError, CcidExchangeLevel, CcidFunctionalDescriptor, InputEvent, IoCompletion,
    MAX_RESPONSE_PAYLOAD_SIZE, MAX_TIME_EXTENSION_WALL_MS, MAX_TIME_EXTENSIONS, MonotonicTime,
    Operation, OperationId, OperationResult, RDR_TO_PC_DATA_BLOCK, RDR_TO_PC_HARDWARE_ERROR,
    RDR_TO_PC_SLOT_STATUS, W_LEVEL_NONE, Zeroizing,
};
use crate::codec::{
    CARD_STATUS_ACTIVE, CHAIN_BEGIN, CHAIN_COMPLETE, COMMAND_STATUS_SHIFT,
    COMMAND_STATUS_TIME_EXTENSION, PC_TO_RDR_ABORT, RDR_TO_PC_NOTIFY_SLOT_CHANGE,
};
use crate::descriptor::{AUTOMATIC_ACTIVATION, SHORT_APDU_EXCHANGE};

mod part_1;
mod part_2;

pub(super) const TEST_B_WI: u8 = 0;
pub(super) const TEST_SHORT_APDU_MAX_MSG_LEN: usize = 271;
pub(super) const TEST_PROTOCOLS_T0_AND_T1: u32 = 3;

/// Multiplier the within-cap time-extension test requests.
pub(super) const TEST_TIME_EXTENSION_MULTIPLIER: u8 = 3;

/// Multiplier whose second consecutive extension, requested at the end of
/// the first, carries the operation past `MAX_TIME_EXTENSION_WALL_MS`
/// while the first alone stays within it at the default waiting unit.
pub(super) const TEST_WALL_CAP_PROBE_MULTIPLIER: u8 = 6;

/// Payload length of the transfer block the time-extension tests send.
pub(super) const TEST_TRANSFER_PAYLOAD_LEN: usize = 5;

pub(super) const BULK_OUT_HEADER_ONLY_LEN: usize = 10;
pub(super) const BULK_OUT_SHORT_APDU_LEN: usize = 15;
pub(super) const TWO_ACTIONS: usize = 2;
pub(super) const THREE_ACTIONS: usize = 3;
pub(super) const DOUBLE_EXTENSION_FACTOR: u64 = 2;

pub(super) fn make_test_descriptor() -> CcidFunctionalDescriptor {
    CcidFunctionalDescriptor::from_parts_unchecked(
        CcidExchangeLevel::ShortApdu,
        TEST_SHORT_APDU_MAX_MSG_LEN,
        0,
        SHORT_APDU_EXCHANGE | AUTOMATIC_ACTIVATION,
        TEST_PROTOCOLS_T0_AND_T1,
    )
}

/// `RDR_to_PC_DataBlock` carrying a time-extension request (`bmCommandStatus` = 2,
/// `bError` = multiplier) and no payload.
pub(super) fn make_test_time_extension_frame(seq: u8, multiplier: u8) -> Vec<u8> {
    let mut f = Vec::new();
    f.push(RDR_TO_PC_DATA_BLOCK);
    f.extend_from_slice(&0_u32.to_le_bytes());
    f.push(0); // slot
    f.push(seq);
    f.push((COMMAND_STATUS_TIME_EXTENSION << COMMAND_STATUS_SHIFT) | CARD_STATUS_ACTIVE);
    f.push(multiplier);
    f.push(CHAIN_COMPLETE);
    f
}

pub(super) fn make_test_data_block_response(seq: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.push(RDR_TO_PC_DATA_BLOCK);
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.push(0); // slot
    f.push(seq);
    f.push(CARD_STATUS_ACTIVE);
    f.push(0); // error
    f.push(CHAIN_COMPLETE);
    f.extend_from_slice(payload);
    f
}
