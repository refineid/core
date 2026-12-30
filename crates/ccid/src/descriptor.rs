// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! USB CCID Class Functional Descriptor parsing.
//!
//! Defined by USB-IF Smart Card CCID Specification Revision 1.1 §5.1.
//! Every CCID interface exposes a 54-byte functional descriptor specifying
//! its supported exchange level, message size limits, protocols, and feature flags.

use crate::codec::CCID_HEADER_SIZE;
use crate::error::{CcidDescriptorError, CcidError};

/// USB descriptor header length (bLength, bDescriptorType) (USB-IF CCID Rev 1.1 §5.1).
pub const USB_DESCRIPTOR_HEADER_LENGTH: usize = 2;
/// Descriptor type offset in USB descriptor header (USB-IF CCID Rev 1.1 §5.1).
pub const DESCRIPTOR_TYPE_OFFSET: usize = 1;

/// Standard USB Interface Descriptor Type (USB-IF CCID Rev 1.1 §4.3).
pub const USB_INTERFACE_DESCRIPTOR_TYPE: u8 = 0x04;
/// Standard USB Interface Descriptor Length (9 bytes) (USB-IF CCID Rev 1.1 §4.3).
pub const USB_INTERFACE_DESCRIPTOR_LENGTH: usize = 9;
/// Interface number offset within interface descriptor (USB-IF CCID Rev 1.1 §4.3).
pub const INTERFACE_NUMBER_OFFSET: usize = 2;
/// Alternate setting offset within interface descriptor (USB-IF CCID Rev 1.1 §4.3).
pub const ALTERNATE_SETTING_OFFSET: usize = 3;
/// Interface class offset within interface descriptor (USB-IF CCID Rev 1.1 §4.3).
pub const INTERFACE_CLASS_OFFSET: usize = 5;
/// USB Smart Card (CCID) Interface Class (USB-IF CCID Rev 1.1 §4.3).
pub const CCID_INTERFACE_CLASS: u8 = 0x0B;

/// CCID Functional Descriptor Type (USB-IF CCID Rev 1.1 §5.1).
pub const CCID_FUNCTIONAL_DESCRIPTOR_TYPE: u8 = 0x21;
/// CCID Functional Descriptor Length (54 bytes) (USB-IF CCID Rev 1.1 §5.1).
pub const CCID_FUNCTIONAL_DESCRIPTOR_LENGTH: usize = 54;

/// Byte offset of `dwProtocols` in CCID functional descriptor (USB-IF CCID Rev 1.1 §5.1).
pub const PROTOCOLS_OFFSET: usize = 6;
/// Byte offset of `dwFeatures` in CCID functional descriptor (USB-IF CCID Rev 1.1 §5.1).
pub const FEATURES_OFFSET: usize = 40;
/// Byte offset of `dwMaxCCIDMessageLength` in CCID functional descriptor (USB-IF CCID Rev 1.1 §5.1).
pub const MAXIMUM_MESSAGE_LENGTH_OFFSET: usize = 44;
/// Byte offset of `bMaxSlotIndex` in CCID functional descriptor (USB-IF CCID Rev 1.1 §5.1).
pub const MAX_SLOT_INDEX_OFFSET: usize = 4;
/// Byte offset of `bPINSupport` in CCID functional descriptor (USB-IF CCID Rev 1.1 §5.1).
pub const PIN_SUPPORT_OFFSET: usize = 52;
/// Byte offset of `bMaxCCIDBusySlots` in CCID functional descriptor (USB-IF CCID Rev 1.1 §5.1 Table 5-1).
pub const MAX_BUSY_SLOTS_OFFSET: usize = 53;

/// Protocol T=0 bit in `dwProtocols` (USB-IF CCID Rev 1.1 §5.1 Table 5-1).
pub const PROTOCOL_T0: u32 = 0x0000_0001;
/// Protocol T=1 bit in `dwProtocols` (USB-IF CCID Rev 1.1 §5.1 Table 5-1).
pub const PROTOCOL_T1: u32 = 0x0000_0002;

/// PIN verification supported bit in `bPINSupport` (USB-IF CCID Rev 1.1 §5.1 Table 5-1).
pub const PIN_SUPPORT_VERIFY: u8 = 0x01;
/// PIN modification supported bit in `bPINSupport` (USB-IF CCID Rev 1.1 §5.1 Table 5-1).
pub const PIN_SUPPORT_MODIFY: u8 = 0x02;

/// Feature flag: Automatic parameter configuration based on ATR (USB-IF CCID Rev 1.1 §5.1 Table 5-1 bit 1).
pub const AUTOMATIC_PARAMETER_CONFIGURATION: u32 = 0x0000_0002;
/// Feature flag: Automatic activation of ICC on connect (USB-IF CCID Rev 1.1 §5.1 Table 5-1 bit 2).
pub const AUTOMATIC_ACTIVATION: u32 = 0x0000_0004;
/// Feature flag: Automatic voltage selection (USB-IF CCID Rev 1.1 §5.1 Table 5-1 bit 3).
pub const AUTOMATIC_VOLTAGE_SELECTION: u32 = 0x0000_0008;
/// Feature flag: Automatic parameter negotiation (PPS) (USB-IF CCID Rev 1.1 §5.1 Table 5-1 bit 6).
pub const AUTOMATIC_PARAMETER_NEGOTIATION: u32 = 0x0000_0040;
/// Feature flag: Automatic PPS performed by reader (USB-IF CCID Rev 1.1 §5.1 Table 5-1 bit 7).
pub const AUTOMATIC_PPS: u32 = 0x0000_0080;

/// Mask for CCID exchange level bits in `dwFeatures` (USB-IF CCID Rev 1.1 §5.1 Table 5-1 bits 16..18).
pub const EXCHANGE_LEVEL_MASK: u32 = 0x0007_0000;
/// Character level exchange (USB-IF CCID Rev 1.1 §5.1 Table 5-1 value 00000000h).
pub const CHARACTER_EXCHANGE: u32 = 0x0000_0000;
/// TPDU level exchange (USB-IF CCID Rev 1.1 §5.1 Table 5-1 value 00010000h).
pub const TPDU_EXCHANGE: u32 = 0x0001_0000;
/// Short APDU level exchange (USB-IF CCID Rev 1.1 §5.1 Table 5-1 value 00020000h).
pub const SHORT_APDU_EXCHANGE: u32 = 0x0002_0000;
/// Short and extended APDU level exchange (USB-IF CCID Rev 1.1 §5.1 Table 5-1 value 00040000h).
pub const SHORT_AND_EXTENDED_APDU_EXCHANGE: u32 = 0x0004_0000;

/// Minimum message length for Character exchange (10-byte header + 1 byte minimum per USB-IF CCID Rev 1.1 §5.1).
pub const MINIMUM_CHARACTER_MESSAGE_LENGTH: usize = CCID_HEADER_SIZE + 1;
/// Maximum ISO 7816-3 T=0 TPDU command payload length (5-byte header + 255 data bytes).
pub const MAXIMUM_T0_TPDU_LENGTH: usize = 260;
/// Minimum message length for T=0 TPDU exchange (10-byte header + 260 bytes).
pub const MINIMUM_T0_TPDU_MESSAGE_LENGTH: usize = CCID_HEADER_SIZE + MAXIMUM_T0_TPDU_LENGTH;
/// Maximum ISO 7816-4 short APDU command payload length (4-byte header + 1 Lc + 255 data + 1 Le).
pub const MAXIMUM_SHORT_APDU_LENGTH: usize = 261;
/// Minimum message length for Short APDU exchange (10-byte header + 261 bytes).
pub const MINIMUM_SHORT_APDU_MESSAGE_LENGTH: usize = CCID_HEADER_SIZE + MAXIMUM_SHORT_APDU_LENGTH;
/// Maximum ISO 7816-4 extended APDU command payload length (65,544 bytes: 4 header + 1 prefix + 2 Lc + 65,535 data + 2 Le).
pub const MAXIMUM_CCID_COMMAND_PAYLOAD_LENGTH: usize = 65_544;
/// Absolute maximum CCID message length including 10-byte header (65,554 bytes).
pub const MAXIMUM_CCID_MESSAGE_LENGTH: usize =
    CCID_HEADER_SIZE + MAXIMUM_CCID_COMMAND_PAYLOAD_LENGTH;

/// CCID command / exchange level supported by the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcidExchangeLevel {
    /// Character level: reader accepts raw character streams (USB-IF CCID Rev 1.1 §5.1 Table 5-1 value 00000000h).
    /// Legacy mode where character-level smart card protocol bytes are exchanged directly with the reader.
    Character,
    /// TPDU level: reader expects raw T=0/T=1 TPDUs.
    Tpdu,
    /// Short APDU level: reader accepts APDUs up to 261 bytes and handles TPDU framing.
    ShortApdu,
    /// Short and Extended APDU level: reader accepts APDUs up to 65,544 bytes.
    ShortAndExtendedApdu,
}

/// Parsed, validated USB CCID functional descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcidFunctionalDescriptor {
    /// Supported APDU/TPDU exchange level.
    exchange_level: CcidExchangeLevel,
    /// Maximum CCID message length in bytes declared by reader.
    maximum_message_length: usize,
    /// Maximum slot index supported (slot count = max_slot_index + 1).
    max_slot_index: u8,
    /// Feature flags bitmask (`dwFeatures`).
    features: u32,
    /// Supported protocols bitmask (`dwProtocols`). Bit 0: T=0, Bit 1: T=1.
    protocols: u32,
    /// PIN support bitmask (`bPINSupport`).
    pin_support: u8,
}

impl CcidFunctionalDescriptor {
    /// Supported APDU/TPDU exchange level.
    #[must_use]
    pub const fn exchange_level(&self) -> CcidExchangeLevel {
        self.exchange_level
    }

    /// Maximum CCID message length in bytes declared by reader.
    #[must_use]
    pub const fn maximum_message_length(&self) -> usize {
        self.maximum_message_length
    }

    /// Maximum slot index supported (slot count = max_slot_index + 1).
    #[must_use]
    pub const fn max_slot_index(&self) -> u8 {
        self.max_slot_index
    }

    /// Feature flags bitmask (`dwFeatures`).
    #[must_use]
    pub const fn features(&self) -> u32 {
        self.features
    }

    /// Supported protocols bitmask (`dwProtocols`). Bit 0: T=0, Bit 1: T=1.
    #[must_use]
    pub const fn protocols(&self) -> u32 {
        self.protocols
    }

    /// PIN support bitmask (`bPINSupport`).
    #[must_use]
    pub const fn pin_support(&self) -> u8 {
        self.pin_support
    }

    /// Whether reader advertises PIN verification support on keypad.
    #[must_use]
    pub const fn supports_pin_verification(&self) -> bool {
        (self.pin_support & PIN_SUPPORT_VERIFY) != 0
    }

    /// Whether reader advertises PIN modification support on keypad.
    #[must_use]
    pub const fn supports_pin_modification(&self) -> bool {
        (self.pin_support & PIN_SUPPORT_MODIFY) != 0
    }

    /// Construct a functional descriptor from validated parts (internal test harnesses only).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn from_parts_unchecked(
        exchange_level: CcidExchangeLevel,
        maximum_message_length: usize,
        max_slot_index: u8,
        features: u32,
        protocols: u32,
    ) -> Self {
        Self {
            exchange_level,
            maximum_message_length,
            max_slot_index,
            features,
            protocols,
            pin_support: 0,
        }
    }

    /// Returns the maximum allowed payload length in bytes (excluding 10-byte CCID header).
    #[must_use]
    pub const fn maximum_payload_length(&self) -> usize {
        self.maximum_message_length.saturating_sub(CCID_HEADER_SIZE)
    }

    /// Returns the maximum transfer block length supported for APDU/TPDU packets.
    #[must_use]
    pub fn maximum_transfer_block_length(&self) -> usize {
        let max_payload = self.maximum_payload_length();
        match self.exchange_level {
            CcidExchangeLevel::Character | CcidExchangeLevel::Tpdu => {
                max_payload.min(MAXIMUM_T0_TPDU_LENGTH)
            }
            CcidExchangeLevel::ShortApdu => max_payload.min(MAXIMUM_SHORT_APDU_LENGTH),
            CcidExchangeLevel::ShortAndExtendedApdu => max_payload,
        }
    }

    /// Whether reader advertises T=0 support in `dwProtocols`.
    #[must_use]
    pub const fn supports_t0(&self) -> bool {
        (self.protocols & PROTOCOL_T0) != 0
    }

    /// Whether reader advertises T=1 support in `dwProtocols`.
    #[must_use]
    pub const fn supports_t1(&self) -> bool {
        (self.protocols & PROTOCOL_T1) != 0
    }

    /// Whether automatic parameter configuration is enabled in `dwFeatures`.
    #[must_use]
    pub const fn automatic_parameter_configuration(&self) -> bool {
        (self.features & AUTOMATIC_PARAMETER_CONFIGURATION) != 0
    }

    /// Parse a 54-byte CCID functional descriptor directly.
    ///
    /// # Errors
    pub fn parse_functional_descriptor(bytes: &[u8]) -> Result<Self, CcidError> {
        if bytes.len() < CCID_FUNCTIONAL_DESCRIPTOR_LENGTH {
            return Err(CcidError::CcidDescriptorTooShort);
        }
        let declared = usize::from(bytes[0]);
        if !(CCID_FUNCTIONAL_DESCRIPTOR_LENGTH..=bytes.len()).contains(&declared) {
            return Err(CcidError::InvalidDescriptorLength);
        }
        let dword = |offset: usize| {
            let field = bytes
                .get(offset..)
                .and_then(|tail| tail.first_chunk())
                .ok_or(CcidError::CcidDescriptorTooShort)?;
            Ok::<_, CcidError>(u32::from_le_bytes(*field))
        };
        if bytes[DESCRIPTOR_TYPE_OFFSET] != CCID_FUNCTIONAL_DESCRIPTOR_TYPE {
            return Err(CcidError::InvalidCcidDescriptor(
                CcidDescriptorError::InvalidFunctionalDescriptorType {
                    actual: bytes[DESCRIPTOR_TYPE_OFFSET],
                },
            ));
        }

        let max_slot_index = bytes[MAX_SLOT_INDEX_OFFSET];

        let protocols = dword(PROTOCOLS_OFFSET)?;

        if (protocols & (PROTOCOL_T0 | PROTOCOL_T1)) == 0 {
            return Err(CcidError::UnsupportedProtocol);
        }

        let features = dword(FEATURES_OFFSET)?;

        let exchange_level = match features & EXCHANGE_LEVEL_MASK {
            CHARACTER_EXCHANGE => CcidExchangeLevel::Character,
            TPDU_EXCHANGE => CcidExchangeLevel::Tpdu,
            SHORT_APDU_EXCHANGE => CcidExchangeLevel::ShortApdu,
            SHORT_AND_EXTENDED_APDU_EXCHANGE => CcidExchangeLevel::ShortAndExtendedApdu,
            _ => return Err(CcidError::InvalidExchangeLevel),
        };

        let automatic_negotiation = (features & AUTOMATIC_PARAMETER_NEGOTIATION) != 0;
        let automatic_pps = (features & AUTOMATIC_PPS) != 0;
        if automatic_negotiation && automatic_pps {
            return Err(CcidError::InvalidApduConfiguration);
        }
        // Some APDU readers omit automatic configuration. Accept that
        // omission but enforce the mutually exclusive negotiation and PPS
        // flags in USB-IF CCID Rev 1.1 table 5-1.

        let declared_message_length = usize::try_from(dword(MAXIMUM_MESSAGE_LENGTH_OFFSET)?)
            .map_err(|_| CcidError::MessageLengthOutOfRange)?;

        if declared_message_length > MAXIMUM_CCID_MESSAGE_LENGTH {
            return Err(CcidError::MessageLengthOutOfRange);
        }

        let minimum_message_length = match exchange_level {
            CcidExchangeLevel::Character => MINIMUM_CHARACTER_MESSAGE_LENGTH,
            CcidExchangeLevel::Tpdu => MINIMUM_T0_TPDU_MESSAGE_LENGTH,
            CcidExchangeLevel::ShortApdu | CcidExchangeLevel::ShortAndExtendedApdu => {
                MINIMUM_SHORT_APDU_MESSAGE_LENGTH
            }
        };

        if declared_message_length < minimum_message_length {
            return Err(CcidError::TransferMessageBoundTooSmall);
        }

        let pin_support = bytes[PIN_SUPPORT_OFFSET];

        Ok(Self {
            exchange_level,
            maximum_message_length: declared_message_length,
            max_slot_index,
            features,
            protocols,
            pin_support,
        })
    }

    /// Parse USB configuration descriptors to find the CCID functional descriptor
    /// matching the given target interface number and alternate setting.
    ///
    /// # Errors
    /// Returns `CcidError` if the descriptors are truncated or no matching CCID interface is found.
    pub fn parse_from_usb_descriptors(
        raw_descriptors: &[u8],
        interface_number: u8,
        alternate_setting: u8,
    ) -> Result<Self, CcidError> {
        let mut offset = 0;
        let mut is_target_interface = false;

        while offset < raw_descriptors.len() {
            let remaining = &raw_descriptors[offset..];
            if remaining.len() < USB_DESCRIPTOR_HEADER_LENGTH {
                return Err(CcidError::TruncatedDescriptorHeader);
            }

            let descriptor_length = remaining[0] as usize;
            if descriptor_length < USB_DESCRIPTOR_HEADER_LENGTH {
                return Err(CcidError::InvalidDescriptorLength);
            }
            if descriptor_length > remaining.len() {
                return Err(CcidError::TruncatedDescriptor);
            }

            let descriptor_type = remaining[DESCRIPTOR_TYPE_OFFSET];
            match descriptor_type {
                USB_INTERFACE_DESCRIPTOR_TYPE => {
                    if descriptor_length < USB_INTERFACE_DESCRIPTOR_LENGTH {
                        return Err(CcidError::InvalidInterfaceDescriptor);
                    }
                    let iface_num = remaining[INTERFACE_NUMBER_OFFSET];
                    let alt_setting = remaining[ALTERNATE_SETTING_OFFSET];
                    let iface_class = remaining[INTERFACE_CLASS_OFFSET];

                    is_target_interface = iface_num == interface_number
                        && alt_setting == alternate_setting
                        && iface_class == CCID_INTERFACE_CLASS;
                }
                CCID_FUNCTIONAL_DESCRIPTOR_TYPE if is_target_interface => {
                    return Self::parse_functional_descriptor(&remaining[..descriptor_length]);
                }
                _ => {}
            }

            offset += descriptor_length;
        }

        Err(CcidError::MissingCcidDescriptor)
    }
}

#[cfg(test)]
mod tests;
