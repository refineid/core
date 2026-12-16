// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::*;

pub(super) use crate::codec::{
    CARD_STATUS_ACTIVE, CHAIN_COMPLETE, COMMAND_STATUS_TIME_EXTENSION, RDR_TO_PC_NOTIFY_SLOT_CHANGE,
};

pub(super) use crate::descriptor::{AUTOMATIC_ACTIVATION, SHORT_APDU_EXCHANGE};

mod part_1;

mod part_2;

const TEST_B_WI: u8 = 0;

/// Multiplier the within-cap time-extension test requests.
const TEST_TIME_EXTENSION_MULTIPLIER: u8 = 3;

/// Multiplier whose second consecutive extension, requested at the end of
/// the first, carries the operation past `MAX_TIME_EXTENSION_WALL_MS`
/// while the first alone stays within it at the default waiting unit.
const TEST_WALL_CAP_PROBE_MULTIPLIER: u8 = 6;

/// Payload length of the transfer block the time-extension tests send.
const TEST_TRANSFER_PAYLOAD_LEN: usize = 5;

fn make_test_descriptor() -> CcidFunctionalDescriptor {
    CcidFunctionalDescriptor::from_parts_unchecked(
        CcidExchangeLevel::ShortApdu,
        271,
        0,
        SHORT_APDU_EXCHANGE | AUTOMATIC_ACTIVATION,
        3,
    )
}

/// `RDR_to_PC_DataBlock` carrying a time-extension request (`bmCommandStatus` = 2,
/// `bError` = multiplier) and no payload.
fn make_test_time_extension_frame(seq: u8, multiplier: u8) -> Vec<u8> {
    let mut f = Vec::new();
    f.push(RDR_TO_PC_DATA_BLOCK);
    f.extend_from_slice(&0_u32.to_le_bytes());
    f.push(0); // slot
    f.push(seq);
    f.push((COMMAND_STATUS_TIME_EXTENSION << 6) | CARD_STATUS_ACTIVE);
    f.push(multiplier);
    f.push(CHAIN_COMPLETE);
    f
}

fn make_test_data_block_response(seq: u8, payload: &[u8]) -> Vec<u8> {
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
