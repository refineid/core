// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CCID Bulk-IN and Interrupt-IN message decoding functions.

use crate::error::{CcidError, CcidProtocolDesync};

use super::constants::{
    CARD_STATUS_ACTIVE, CARD_STATUS_INACTIVE, CARD_STATUS_NOT_PRESENT, CCID_HEADER_SIZE,
    CHAIN_BEGIN, CHAIN_COMMAND_CONTINUATION_EXPECTED, CHAIN_COMPLETE, CHAIN_CONTINUE, CHAIN_END,
    CLOCK_RUNNING, CLOCK_STOPPED_HIGH, CLOCK_STOPPED_LOW, CLOCK_STOPPED_UNKNOWN,
    COMMAND_STATUS_FAILED, COMMAND_STATUS_SHIFT, COMMAND_STATUS_SUCCEEDED,
    COMMAND_STATUS_TIME_EXTENSION, ERROR_OFFSET, FIELD_MASK, LENGTH_OFFSET,
    MAX_RESPONSE_PAYLOAD_SIZE, MESSAGE_TYPE_OFFSET, RDR_TO_PC_DATA_BLOCK, RDR_TO_PC_HARDWARE_ERROR,
    RDR_TO_PC_NOTIFY_SLOT_CHANGE, RDR_TO_PC_PARAMETERS, RDR_TO_PC_SLOT_STATUS,
    RESERVED_STATUS_MASK, RESPONSE_PARAMETER_OFFSET, SEQUENCE_OFFSET, SLOT_OFFSET, STATUS_OFFSET,
};
use super::types::{
    CardStatus, CcidResponse, ChainParameter, ClockStatus, HardwareErrorNotification,
    SlotChangeNotification,
};

/// Decode a CCID response frame received on Bulk-IN.
///
/// # Errors
/// Returns `CcidError` if the header is truncated, lengths do not match,
/// or reserved bits/types violate the specification.
pub fn decode_response(
    frame: &[u8],
    expected_msg_type: u8,
    expected_slot: u8,
    expected_seq: u8,
) -> Result<CcidResponse, CcidError> {
    if frame.len() < CCID_HEADER_SIZE {
        return Err(CcidError::TruncatedHeader);
    }

    let length = frame[LENGTH_OFFSET..SLOT_OFFSET]
        .try_into()
        .map_err(|_| CcidError::TruncatedHeader)?;
    let declared_length = usize::try_from(u32::from_le_bytes(length))
        .map_err(|_| CcidError::ResponseLengthOutOfRange)?;

    if declared_length > MAX_RESPONSE_PAYLOAD_SIZE {
        return Err(CcidError::ResponseLengthOutOfRange);
    }

    let expected_total_size = CCID_HEADER_SIZE
        .checked_add(declared_length)
        .ok_or(CcidError::ResponseLengthOutOfRange)?;

    if frame.len() != expected_total_size {
        return Err(CcidError::LengthMismatch);
    }

    let actual_msg_type = frame[MESSAGE_TYPE_OFFSET];
    if actual_msg_type != expected_msg_type {
        return Err(CcidError::UnexpectedMessageType {
            expected: expected_msg_type,
            actual: actual_msg_type,
        });
    }

    let actual_slot = frame[SLOT_OFFSET];
    if actual_slot != expected_slot {
        return Err(CcidError::UnexpectedSlot {
            expected: expected_slot,
            actual: actual_slot,
        });
    }

    let actual_seq = frame[SEQUENCE_OFFSET];
    if actual_seq != expected_seq {
        return Err(CcidError::UnexpectedSequence {
            expected: expected_seq,
            actual: actual_seq,
        });
    }

    if expected_msg_type == RDR_TO_PC_SLOT_STATUS && declared_length != 0 {
        return Err(CcidError::UnexpectedPayload);
    }

    let status = frame[STATUS_OFFSET];
    if (status & RESERVED_STATUS_MASK) != 0 {
        return Err(CcidError::ReservedStatusBits);
    }

    let card_status = match status & FIELD_MASK {
        CARD_STATUS_ACTIVE => CardStatus::Active,
        CARD_STATUS_INACTIVE => CardStatus::Inactive,
        CARD_STATUS_NOT_PRESENT => CardStatus::NotPresent,
        _ => return Err(CcidError::ReservedCardStatus),
    };

    let command_status = (status >> COMMAND_STATUS_SHIFT) & FIELD_MASK;
    let error_byte = frame[ERROR_OFFSET];

    match command_status {
        COMMAND_STATUS_SUCCEEDED => match expected_msg_type {
            RDR_TO_PC_SLOT_STATUS => {
                let clock_param = frame[RESPONSE_PARAMETER_OFFSET];
                let clock_status = match clock_param {
                    CLOCK_RUNNING => ClockStatus::Running,
                    CLOCK_STOPPED_LOW => ClockStatus::StoppedLow,
                    CLOCK_STOPPED_HIGH => ClockStatus::StoppedHigh,
                    CLOCK_STOPPED_UNKNOWN => ClockStatus::StoppedUnknown,
                    _ => return Err(CcidError::InvalidClockStatus),
                };
                Ok(CcidResponse::SlotStatus {
                    card_status,
                    clock_status,
                })
            }
            RDR_TO_PC_DATA_BLOCK => {
                let chain_param = frame[RESPONSE_PARAMETER_OFFSET];
                let chain_parameter = match chain_param {
                    CHAIN_COMPLETE => ChainParameter::Complete,
                    CHAIN_BEGIN => ChainParameter::Begin,
                    CHAIN_END => ChainParameter::End,
                    CHAIN_CONTINUE => ChainParameter::Continue,
                    CHAIN_COMMAND_CONTINUATION_EXPECTED => {
                        ChainParameter::CommandContinuationExpected
                    }
                    _ => return Err(CcidError::InvalidChainParameter),
                };
                let payload = frame[CCID_HEADER_SIZE..].to_vec();
                Ok(CcidResponse::DataBlock {
                    card_status,
                    chain_parameter,
                    payload,
                })
            }
            RDR_TO_PC_PARAMETERS => {
                let protocol_num = frame[RESPONSE_PARAMETER_OFFSET];
                let payload = &frame[CCID_HEADER_SIZE..];
                // CCID 1.1 section 6.2.3, abProtocolDataStructure.
                const T1_PARAMETER_LENGTH: usize = 7;
                if !matches!(
                    (protocol_num, payload.len()),
                    (
                        super::constants::T0_PROTOCOL_NUMBER,
                        super::constants::T0_PARAMETER_LENGTH
                    ) | (super::constants::T1_PROTOCOL_NUMBER, T1_PARAMETER_LENGTH)
                ) {
                    return Err(CcidError::ProtocolDesync(
                        CcidProtocolDesync::InvalidParametersLength {
                            protocol: protocol_num,
                            length: payload.len(),
                        },
                    ));
                }
                Ok(CcidResponse::Parameters {
                    card_status,
                    protocol_num,
                    payload: payload.to_vec(),
                })
            }
            _ => Err(CcidError::UnexpectedMessageType {
                expected: expected_msg_type,
                actual: actual_msg_type,
            }),
        },
        COMMAND_STATUS_FAILED => Ok(CcidResponse::CommandFailure {
            card_status,
            error_code: error_byte as i8,
        }),
        COMMAND_STATUS_TIME_EXTENSION => Ok(CcidResponse::TimeExtension {
            card_status,
            multiplier: error_byte,
        }),
        _ => Err(CcidError::ReservedCommandStatus),
    }
}

/// Decode an Interrupt-IN `RDR_to_PC_NotifySlotChange` packet.
///
/// Per CCID §6.3.1, the packet starts with byte 50h, followed by pairs of bits
/// for each slot: bit 2n = ICC present, bit 2n+1 = ICC presence changed.
///
/// # Errors
/// Returns `CcidError` if the packet has the wrong length or is not a slot change notification.
pub fn decode_interrupt_slot_change(
    frame: &[u8],
    max_slot_index: u8,
) -> Result<SlotChangeNotification, CcidError> {
    if frame.is_empty() {
        return Err(CcidError::TruncatedHeader);
    }
    if frame[0] != RDR_TO_PC_NOTIFY_SLOT_CHANGE {
        return Err(CcidError::UnexpectedMessageType {
            expected: RDR_TO_PC_NOTIFY_SLOT_CHANGE,
            actual: frame[0],
        });
    }

    // CCID 1.1 section 6.3.1 packs a presence and a change flag per slot.
    const BITS_PER_SLOT: usize = 2;
    const SLOTS_PER_BYTE: usize = u8::BITS as usize / BITS_PER_SLOT;
    let slot_count = usize::from(max_slot_index) + 1;
    let bitmap = &frame[1..];
    if bitmap.len() != slot_count.div_ceil(SLOTS_PER_BYTE) {
        return Err(CcidError::LengthMismatch);
    }
    let (slot_presence, slot_changed) = bitmap
        .iter()
        .flat_map(|byte| {
            (0..SLOTS_PER_BYTE).map(move |slot| {
                let flags = byte >> (slot * BITS_PER_SLOT);
                (flags & 1 != 0, (flags >> 1) & 1 != 0)
            })
        })
        .take(slot_count)
        .unzip();

    Ok(SlotChangeNotification {
        slot_presence,
        slot_changed,
    })
}

/// Decode an Interrupt-IN `RDR_to_PC_HardwareError` packet (USB-IF CCID Rev 1.1 §6.3.2).
///
/// # Errors
/// Returns `CcidError` if the packet has the wrong length or is not a hardware error notification.
pub fn decode_interrupt_hardware_error(
    frame: &[u8],
) -> Result<HardwareErrorNotification, CcidError> {
    if frame.is_empty() {
        return Err(CcidError::TruncatedHeader);
    }
    if frame[0] != RDR_TO_PC_HARDWARE_ERROR {
        return Err(CcidError::UnexpectedMessageType {
            expected: RDR_TO_PC_HARDWARE_ERROR,
            actual: frame[0],
        });
    }
    let [_, slot, seq, hardware_error_code] = *frame else {
        return Err(CcidError::LengthMismatch);
    };
    Ok(HardwareErrorNotification {
        slot,
        seq,
        hardware_error_code,
    })
}
