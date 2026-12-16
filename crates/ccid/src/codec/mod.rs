// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CCID bulk and interrupt message encoding and decoding.
//!
//! Defined by USB-IF Smart Card CCID Specification Revision 1.1 §6.1, §6.2, and §6.3.

mod constants;
mod decode;
mod encode;
mod types;

#[cfg(test)]
use crate::error::CcidError;

pub use constants::{
    AUTOMATIC_VOLTAGE_SELECTION, CARD_STATUS_ACTIVE, CARD_STATUS_INACTIVE, CARD_STATUS_NOT_PRESENT,
    CCID_CONTROL_REQUEST_ABORT, CCID_CONTROL_REQUEST_TYPE, CCID_HEADER_SIZE, CHAIN_BEGIN,
    CHAIN_COMMAND_CONTINUATION_EXPECTED, CHAIN_COMPLETE, CHAIN_CONTINUE, CHAIN_END, CLOCK_RUNNING,
    CLOCK_STOPPED_HIGH, CLOCK_STOPPED_LOW, CLOCK_STOPPED_UNKNOWN, COMMAND_STATUS_FAILED,
    COMMAND_STATUS_SHIFT, COMMAND_STATUS_SUCCEEDED, COMMAND_STATUS_TIME_EXTENSION, DEFAULT_T0_FIDI,
    DEFAULT_T0_WAITING_INTEGER, ERROR_OFFSET, FIELD_MASK, LENGTH_OFFSET, MAX_RESPONSE_PAYLOAD_SIZE,
    MESSAGE_TYPE_OFFSET, PC_TO_RDR_ABORT, PC_TO_RDR_GET_PARAMETERS, PC_TO_RDR_GET_SLOT_STATUS,
    PC_TO_RDR_ICC_POWER_OFF, PC_TO_RDR_ICC_POWER_ON, PC_TO_RDR_SECURE, PC_TO_RDR_SET_PARAMETERS,
    PC_TO_RDR_XFR_BLOCK, RDR_TO_PC_DATA_BLOCK, RDR_TO_PC_HARDWARE_ERROR,
    RDR_TO_PC_NOTIFY_SLOT_CHANGE, RDR_TO_PC_PARAMETERS, RDR_TO_PC_SLOT_STATUS,
    RESERVED_STATUS_MASK, RESPONSE_PARAMETER_OFFSET, SEQUENCE_OFFSET, SLOT_OFFSET, STATUS_OFFSET,
    T0_INVERSE_CONVENTION, T0_PARAMETER_LENGTH, VOLTAGE_1_8V, VOLTAGE_3_0V, VOLTAGE_5_0V,
};
pub use decode::{decode_interrupt_hardware_error, decode_interrupt_slot_change, decode_response};
pub use encode::{
    encode_abort, encode_get_parameters, encode_get_slot_status, encode_icc_power_off,
    encode_icc_power_on, encode_secure, encode_set_parameters_t0, encode_xfr_block,
};
pub use types::{
    CardStatus, CcidResponse, ChainParameter, ClockStatus, HardwareErrorNotification,
    SlotChangeNotification,
};

#[cfg(test)]
mod tests;
