// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CCID wire-format constants, offsets, message types, and status bit masks.

/// Standard CCID 10-byte bulk message header size.
pub const CCID_HEADER_SIZE: usize = 10;
/// Maximum allowed response payload size (extended APDU response + SW1/SW2).
pub const MAX_RESPONSE_PAYLOAD_SIZE: usize = 65_538;

/// Byte offset of message type in CCID header.
pub const MESSAGE_TYPE_OFFSET: usize = 0;
/// Byte offset of payload length (4 bytes LE) in CCID header.
pub const LENGTH_OFFSET: usize = 1;
/// Byte offset of slot number in CCID header.
pub const SLOT_OFFSET: usize = 5;
/// Byte offset of sequence number in CCID header.
pub const SEQUENCE_OFFSET: usize = 6;
/// Byte offset of status / parameter byte in CCID header.
pub const STATUS_OFFSET: usize = 7;
/// Byte offset of error code in CCID header.
pub const ERROR_OFFSET: usize = 8;
/// Byte offset of response parameter (chain/clock/protocol) in CCID header.
pub const RESPONSE_PARAMETER_OFFSET: usize = 9;

// --- CCID Message Types (Bulk-OUT: Host -> Reader) ---

/// Set parameters command (`PC_to_RDR_SetParameters`).
pub const PC_TO_RDR_SET_PARAMETERS: u8 = 0x61;
/// Power on card command (`PC_to_RDR_IccPowerOn`).
pub const PC_TO_RDR_ICC_POWER_ON: u8 = 0x62;
/// Power off card command (`PC_to_RDR_IccPowerOff`).
pub const PC_TO_RDR_ICC_POWER_OFF: u8 = 0x63;
/// Get slot status command (`PC_to_RDR_GetSlotStatus`).
pub const PC_TO_RDR_GET_SLOT_STATUS: u8 = 0x65;
/// Abort command (`PC_to_RDR_Abort`, USB-IF CCID Rev 1.1 §6.1.13 Table 6-1 value 72h).
pub const PC_TO_RDR_ABORT: u8 = 0x72;
/// CCID Class-Specific Control Request Type (Host-to-Device, Class, Interface: 21h).
pub const CCID_CONTROL_REQUEST_TYPE: u8 = 0x21;
/// CCID Class-Specific ABORT Control Request (USB-IF CCID Rev 1.1 §5.3 Table 5.3-1 value 01h).
pub const CCID_CONTROL_REQUEST_ABORT: u8 = 0x01;
/// Get parameters command (`PC_to_RDR_GetParameters`).
pub const PC_TO_RDR_GET_PARAMETERS: u8 = 0x6C;
/// Transfer block command (`PC_to_RDR_XfrBlock`).
pub const PC_TO_RDR_XFR_BLOCK: u8 = 0x6F;
/// Secure command (`PC_to_RDR_Secure`, USB-IF CCID Rev 1.1 §6.1.11 Table 6-1 value 69h).
pub const PC_TO_RDR_SECURE: u8 = 0x69;

// --- CCID Message Types (Bulk-IN: Reader -> Host) ---

/// Data block reply (`RDR_to_PC_DataBlock`).
pub const RDR_TO_PC_DATA_BLOCK: u8 = 0x80;
/// Slot status reply (`RDR_to_PC_SlotStatus`).
pub const RDR_TO_PC_SLOT_STATUS: u8 = 0x81;
/// Parameters reply (`RDR_to_PC_Parameters`).
pub const RDR_TO_PC_PARAMETERS: u8 = 0x82;

// --- CCID Message Types (Interrupt-IN: Reader -> Host) ---

/// Slot status change notification (`RDR_to_PC_NotifySlotChange`).
pub const RDR_TO_PC_NOTIFY_SLOT_CHANGE: u8 = 0x50;
/// Hardware error notification (`RDR_to_PC_HardwareError`).
pub const RDR_TO_PC_HARDWARE_ERROR: u8 = 0x51;

// --- Status field masks and bits ---

/// Card status: card present and powered/active.
pub const CARD_STATUS_ACTIVE: u8 = 0;
/// Card status: card present but inactive/unpowered.
pub const CARD_STATUS_INACTIVE: u8 = 1;
/// Card status: no smart card present in slot.
pub const CARD_STATUS_NOT_PRESENT: u8 = 2;

/// Command status: command succeeded.
pub const COMMAND_STATUS_SUCCEEDED: u8 = 0;
/// Command status: command failed.
pub const COMMAND_STATUS_FAILED: u8 = 1;
/// Command status: time extension requested.
pub const COMMAND_STATUS_TIME_EXTENSION: u8 = 2;
/// Bit shift for command status in bStatus byte.
pub const COMMAND_STATUS_SHIFT: usize = 6;

/// Mask for reserved bits (bits 2..5) in bStatus byte.
pub const RESERVED_STATUS_MASK: u8 = 0x3C;
/// 2-bit field mask.
pub const FIELD_MASK: u8 = 0x03;

/// Voltage selection: automatic.
pub const AUTOMATIC_VOLTAGE_SELECTION: u8 = 0;
/// Voltage selection: 5.0V.
pub const VOLTAGE_5_0V: u8 = 1;
/// Voltage selection: 3.0V.
pub const VOLTAGE_3_0V: u8 = 2;
/// Voltage selection: 1.8V.
pub const VOLTAGE_1_8V: u8 = 3;

// Note: Per USB-IF CCID Rev 1.1 §6.2.1 (offset 9, Table 6-2), bChainParameter is formally defined
// for the Extended APDU exchange level. For Character, TPDU, and Short APDU levels, the specification
// states this field is RFU and =00h. The engine reassembles across all levels for maximum tolerance
// with real-world readers reporting non-zero chain parameters across exchange levels.

/// Chain parameter: complete message (USB-IF CCID Rev 1.1 §6.2.1 Table 6-2 value 00h).
pub const CHAIN_COMPLETE: u8 = 0;
/// Chain parameter: begin of message (USB-IF CCID Rev 1.1 §6.2.1 Table 6-2 value 01h).
pub const CHAIN_BEGIN: u8 = 1;
/// Chain parameter: end of message (USB-IF CCID Rev 1.1 §6.2.1 Table 6-2 value 02h).
pub const CHAIN_END: u8 = 2;
/// Chain parameter: continuation of message (USB-IF CCID Rev 1.1 §6.2.1 Table 6-2 value 03h).
pub const CHAIN_CONTINUE: u8 = 3;
/// Chain parameter: command continuation expected (USB-IF CCID Rev 1.1 §6.2.1 Table 6-2 value 10h).
///
/// An empty data block is returned by the reader; the host is expected to send another
/// `PC_to_RDR_XfrBlock` to continue the command (e.g. character/TPDU procedure continuation).
/// For APDU and TPDU exchanges without character continuation, the engine rejects this with
/// `CcidError::ProtocolDesync`.
pub const CHAIN_COMMAND_CONTINUATION_EXPECTED: u8 = 0x10;

/// Clock running.
pub const CLOCK_RUNNING: u8 = 0;
/// Clock stopped low.
pub const CLOCK_STOPPED_LOW: u8 = 1;
/// Clock stopped high.
pub const CLOCK_STOPPED_HIGH: u8 = 2;
/// Clock stopped unknown state.
pub const CLOCK_STOPPED_UNKNOWN: u8 = 3;

/// Default T=0 Fi/Di parameter (11h = 372 clock cycles/etu).
pub const DEFAULT_T0_FIDI: u8 = 0x11;
/// Default T=0 waiting integer (WI = 10).
pub const DEFAULT_T0_WAITING_INTEGER: u8 = 0x0A;
/// T=0 parameter block length (5 bytes).
pub const T0_PARAMETER_LENGTH: usize = 5;
/// Inverse convention bit in T=0 convention byte.
pub const T0_INVERSE_CONVENTION: u8 = 0x02;

/// USB-IF CCID Rev 1.1 §6.2.3, bProtocolNum for T=0.
pub const T0_PROTOCOL_NUMBER: u8 = 0;
/// USB-IF CCID Rev 1.1 §6.2.3, bProtocolNum for T=1.
pub const T1_PROTOCOL_NUMBER: u8 = 1;
