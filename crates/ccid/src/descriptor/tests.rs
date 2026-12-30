// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AUTOMATIC_ACTIVATION, AUTOMATIC_PARAMETER_CONFIGURATION, AUTOMATIC_PARAMETER_NEGOTIATION,
    AUTOMATIC_PPS, AUTOMATIC_VOLTAGE_SELECTION, CCID_FUNCTIONAL_DESCRIPTOR_TYPE,
    CCID_INTERFACE_CLASS, CHARACTER_EXCHANGE, CcidError, CcidExchangeLevel,
    CcidFunctionalDescriptor, MAXIMUM_CCID_MESSAGE_LENGTH, SHORT_AND_EXTENDED_APDU_EXCHANGE,
    SHORT_APDU_EXCHANGE, TPDU_EXCHANGE,
};

const CCID_DESCRIPTOR_LEN: usize = 54;
const CCID_DESCRIPTOR_LEN_U8: u8 = 54;
const TRUNCATED_DESCRIPTOR_LEN: usize = 53;

const BCD_CCID_LOW_OFFSET: usize = 2;
const BCD_CCID_HIGH_OFFSET: usize = 3;
const MAX_SLOT_INDEX_OFFSET: usize = 4;
const VOLTAGE_SUPPORT_OFFSET: usize = 5;
const PROTOCOLS_START: usize = 6;
const PROTOCOLS_END: usize = 10;
const DEFAULT_CLOCK_START: usize = 10;
const DEFAULT_CLOCK_END: usize = 14;
const MAX_CLOCK_START: usize = 14;
const MAX_CLOCK_END: usize = 18;
const NUM_CLOCK_OFFSET: usize = 18;
const DATA_RATE_START: usize = 19;
const DATA_RATE_END: usize = 23;
const MAX_DATA_RATE_START: usize = 23;
const MAX_DATA_RATE_END: usize = 27;
const NUM_DATA_RATES_OFFSET: usize = 27;
const MAX_IFSD_START: usize = 28;
const MAX_IFSD_END: usize = 32;
const SYNCH_PROTOCOLS_START: usize = 32;
const SYNCH_PROTOCOLS_END: usize = 36;
const MECHANICAL_START: usize = 36;
const MECHANICAL_END: usize = 40;
const FEATURES_START: usize = 40;
const FEATURES_END: usize = 44;
const MAX_MSG_LEN_START: usize = 44;
const MAX_MSG_LEN_END: usize = 48;
const CLASS_GET_RESPONSE_OFFSET: usize = 48;
const CLASS_ENVELOPE_OFFSET: usize = 49;
const LCD_LAYOUT_START: usize = 50;
const LCD_LAYOUT_END: usize = 52;
const PIN_SUPPORT_OFFSET: usize = 52;
const MAX_BUSY_SLOTS_OFFSET: usize = 53;

const BCD_CCID_1_10_LOW: u8 = 0x10;
const BCD_CCID_1_10_HIGH: u8 = 0x01;
const ALL_VOLTAGES_MASK: u8 = 0x07;
const DEFAULT_CLOCK_KHZ: u32 = 4800;
const DEFAULT_DATA_RATE_BPS: u32 = 10752;
const MAX_DATA_RATE_BPS: u32 = 344_064;
const DEFAULT_MAX_IFSD: u32 = 254;

const PROTOCOL_T0_ONLY: u32 = 0x0000_0001;
const PROTOCOL_T1_ONLY: u32 = 0x0000_0002;
const PROTOCOLS_T0_AND_T1: u32 = 0x0000_0003;

const SHORT_APDU_MAX_MSG_LEN: usize = 271;
const SHORT_APDU_MAX_PAYLOAD_LEN: usize = 261;
const EXTENDED_APDU_MAX_MSG_LEN: usize = 65_544;
const EXTENDED_APDU_MAX_PAYLOAD_LEN: usize = 65_534;
const TPDU_MAX_MSG_LEN: usize = 270;
const TPDU_MAX_PAYLOAD_LEN: usize = 260;
const CHARACTER_MAX_MSG_LEN: usize = 300;
const CHARACTER_MAX_PAYLOAD_LEN: usize = 290;
const CHARACTER_MAX_TRANSFER_BLOCK_LEN: usize = 260;

const INTERFACE_ZERO: u8 = 0;
const INTERFACE_ONE: u8 = 1;
const INTERFACE_TWO: u8 = 2;
const INTERFACE_THREE: u8 = 3;

const USB_CONFIG_DESCRIPTOR_THREE_IFACES: &[u8] = &[9, 0x02, 0x00, 0x00, 3, 1, 0, 0x80, 50];
const USB_IFACE_0_CCID: &[u8] = &[
    9,
    0x04,
    0x00,
    0x00,
    3,
    CCID_INTERFACE_CLASS,
    0x00,
    0x00,
    0x00,
];
const USB_IFACE_1_CCID: &[u8] = &[
    9,
    0x04,
    0x01,
    0x00,
    3,
    CCID_INTERFACE_CLASS,
    0x00,
    0x00,
    0x00,
];
const USB_IFACE_2_CCID: &[u8] = &[
    9,
    0x04,
    0x02,
    0x00,
    3,
    CCID_INTERFACE_CLASS,
    0x00,
    0x00,
    0x00,
];

fn build_test_ccid_descriptor(
    exchange_level_bits: u32,
    max_message_len: usize,
    protocols: u32,
    features_extra: u32,
    max_slot: u8,
) -> [u8; CCID_DESCRIPTOR_LEN] {
    let mut d = [0_u8; CCID_DESCRIPTOR_LEN];
    d[0] = CCID_DESCRIPTOR_LEN_U8;
    d[1] = CCID_FUNCTIONAL_DESCRIPTOR_TYPE;
    d[BCD_CCID_LOW_OFFSET] = BCD_CCID_1_10_LOW;
    d[BCD_CCID_HIGH_OFFSET] = BCD_CCID_1_10_HIGH;
    d[MAX_SLOT_INDEX_OFFSET] = max_slot;
    d[VOLTAGE_SUPPORT_OFFSET] = ALL_VOLTAGES_MASK;
    d[PROTOCOLS_START..PROTOCOLS_END].copy_from_slice(&protocols.to_le_bytes());
    d[DEFAULT_CLOCK_START..DEFAULT_CLOCK_END].copy_from_slice(&DEFAULT_CLOCK_KHZ.to_le_bytes());
    d[MAX_CLOCK_START..MAX_CLOCK_END].copy_from_slice(&DEFAULT_CLOCK_KHZ.to_le_bytes());
    d[NUM_CLOCK_OFFSET] = 0;
    d[DATA_RATE_START..DATA_RATE_END].copy_from_slice(&DEFAULT_DATA_RATE_BPS.to_le_bytes());
    d[MAX_DATA_RATE_START..MAX_DATA_RATE_END].copy_from_slice(&MAX_DATA_RATE_BPS.to_le_bytes());
    d[NUM_DATA_RATES_OFFSET] = 0;
    d[MAX_IFSD_START..MAX_IFSD_END].copy_from_slice(&DEFAULT_MAX_IFSD.to_le_bytes());
    d[SYNCH_PROTOCOLS_START..SYNCH_PROTOCOLS_END].copy_from_slice(&0_u32.to_le_bytes());
    d[MECHANICAL_START..MECHANICAL_END].copy_from_slice(&0_u32.to_le_bytes());
    let features = exchange_level_bits | features_extra;
    d[FEATURES_START..FEATURES_END].copy_from_slice(&features.to_le_bytes());
    d[MAX_MSG_LEN_START..MAX_MSG_LEN_END].copy_from_slice(&(max_message_len as u32).to_le_bytes());
    d[CLASS_GET_RESPONSE_OFFSET] = 0;
    d[CLASS_ENVELOPE_OFFSET] = 0;
    d[LCD_LAYOUT_START..LCD_LAYOUT_END].copy_from_slice(&0_u16.to_le_bytes());
    d[PIN_SUPPORT_OFFSET] = 0;
    d[MAX_BUSY_SLOTS_OFFSET] = 1;
    d
}

#[test]
fn parse_short_apdu_descriptor_acr39u() {
    // Short APDU level, max message 271 bytes, T=0 and T=1
    let bytes = build_test_ccid_descriptor(
        SHORT_APDU_EXCHANGE,
        SHORT_APDU_MAX_MSG_LEN,
        PROTOCOLS_T0_AND_T1,
        AUTOMATIC_ACTIVATION | AUTOMATIC_VOLTAGE_SELECTION | AUTOMATIC_PPS,
        0,
    );
    let desc = CcidFunctionalDescriptor::parse_functional_descriptor(&bytes)
        .expect("valid short APDU descriptor");

    assert_eq!(desc.exchange_level, CcidExchangeLevel::ShortApdu);
    assert_eq!(desc.maximum_message_length, SHORT_APDU_MAX_MSG_LEN);
    assert_eq!(desc.maximum_payload_length(), SHORT_APDU_MAX_PAYLOAD_LEN);
    assert_eq!(
        desc.maximum_transfer_block_length(),
        SHORT_APDU_MAX_PAYLOAD_LEN
    );
    assert_eq!(desc.max_slot_index, 0);
    assert!(desc.supports_t0());
    assert!(desc.supports_t1());
}

#[test]
fn parse_extended_apdu_descriptor_trust_reader() {
    // Extended APDU level, max message 65544 bytes
    let bytes = build_test_ccid_descriptor(
        SHORT_AND_EXTENDED_APDU_EXCHANGE,
        EXTENDED_APDU_MAX_MSG_LEN,
        PROTOCOLS_T0_AND_T1,
        AUTOMATIC_PARAMETER_CONFIGURATION | AUTOMATIC_ACTIVATION,
        0,
    );
    let desc = CcidFunctionalDescriptor::parse_functional_descriptor(&bytes)
        .expect("valid extended APDU descriptor");

    assert_eq!(desc.exchange_level, CcidExchangeLevel::ShortAndExtendedApdu);
    assert_eq!(desc.maximum_message_length, EXTENDED_APDU_MAX_MSG_LEN);
    assert_eq!(desc.maximum_payload_length(), EXTENDED_APDU_MAX_PAYLOAD_LEN);
    assert_eq!(
        desc.maximum_transfer_block_length(),
        EXTENDED_APDU_MAX_PAYLOAD_LEN
    );
    assert!(desc.automatic_parameter_configuration());
}

#[test]
fn parse_tpdu_descriptor() {
    let bytes = build_test_ccid_descriptor(TPDU_EXCHANGE, TPDU_MAX_MSG_LEN, PROTOCOL_T0_ONLY, 0, 0);
    let desc = CcidFunctionalDescriptor::parse_functional_descriptor(&bytes)
        .expect("valid TPDU descriptor");

    assert_eq!(desc.exchange_level, CcidExchangeLevel::Tpdu);
    assert_eq!(desc.maximum_message_length, TPDU_MAX_MSG_LEN);
    assert_eq!(desc.maximum_payload_length(), TPDU_MAX_PAYLOAD_LEN);
    assert_eq!(desc.maximum_transfer_block_length(), TPDU_MAX_PAYLOAD_LEN);
    assert!(desc.supports_t0());
    assert!(!desc.supports_t1());
}

#[test]
fn reject_too_short_descriptor() {
    let short = [0_u8; TRUNCATED_DESCRIPTOR_LEN];
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&short),
        Err(CcidError::CcidDescriptorTooShort)
    );
}

#[test]
fn parse_character_exchange_level() {
    let bytes = build_test_ccid_descriptor(
        CHARACTER_EXCHANGE,
        CHARACTER_MAX_MSG_LEN,
        PROTOCOL_T0_ONLY,
        0,
        0,
    );
    let desc = CcidFunctionalDescriptor::parse_functional_descriptor(&bytes)
        .expect("valid character-level descriptor");
    assert_eq!(desc.exchange_level(), CcidExchangeLevel::Character);
    assert_eq!(desc.maximum_message_length(), CHARACTER_MAX_MSG_LEN);
    assert_eq!(desc.maximum_payload_length(), CHARACTER_MAX_PAYLOAD_LEN);
    assert_eq!(
        desc.maximum_transfer_block_length(),
        CHARACTER_MAX_TRANSFER_BLOCK_LEN
    );
}

#[test]
fn reject_descriptor_with_no_protocols() {
    let bytes = build_test_ccid_descriptor(SHORT_APDU_EXCHANGE, CHARACTER_MAX_MSG_LEN, 0, 0, 0);
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
        Err(CcidError::UnsupportedProtocol)
    );
}

#[test]
fn reject_invalid_exchange_level_multiple_bits() {
    let invalid = TPDU_EXCHANGE | SHORT_APDU_EXCHANGE;
    let bytes = build_test_ccid_descriptor(invalid, CHARACTER_MAX_MSG_LEN, PROTOCOL_T0_ONLY, 0, 0);
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
        Err(CcidError::InvalidExchangeLevel)
    );
}

#[test]
fn reject_conflicting_automatic_parameter_negotiation() {
    let conflict = AUTOMATIC_PARAMETER_NEGOTIATION | AUTOMATIC_PPS;
    let bytes = build_test_ccid_descriptor(
        SHORT_APDU_EXCHANGE,
        CHARACTER_MAX_MSG_LEN,
        PROTOCOL_T0_ONLY,
        conflict,
        0,
    );
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
        Err(CcidError::InvalidApduConfiguration)
    );
}

#[test]
fn reject_excessive_message_length() {
    let bytes = build_test_ccid_descriptor(
        SHORT_AND_EXTENDED_APDU_EXCHANGE,
        MAXIMUM_CCID_MESSAGE_LENGTH + 1,
        PROTOCOL_T0_ONLY,
        0,
        0,
    );
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
        Err(CcidError::MessageLengthOutOfRange)
    );
}

#[test]
fn reject_message_length_too_small_for_exchange_level() {
    let bytes = build_test_ccid_descriptor(
        SHORT_APDU_EXCHANGE,
        TPDU_MAX_MSG_LEN,
        PROTOCOL_T0_ONLY,
        0,
        0,
    );
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
        Err(CcidError::TransferMessageBoundTooSmall)
    );
}

#[test]
fn parse_acr1581u_composite_multi_interface_descriptors() {
    // ACR1581U-CF layout:
    // Interface 0: Contactless PICC (bSlot = 0)
    // Interface 1: Contact ICC (bSlot = 0)
    // Interface 2: SAM (bSlot = 0)
    let mut usb_config = Vec::new();

    // 9-byte Configuration Descriptor
    usb_config.extend_from_slice(USB_CONFIG_DESCRIPTOR_THREE_IFACES);

    // Interface 0: PICC
    usb_config.extend_from_slice(USB_IFACE_0_CCID);
    let ccid0 = build_test_ccid_descriptor(
        SHORT_APDU_EXCHANGE,
        SHORT_APDU_MAX_MSG_LEN,
        PROTOCOL_T1_ONLY,
        0,
        0,
    );
    usb_config.extend_from_slice(&ccid0);

    // Interface 1: Contact ICC
    usb_config.extend_from_slice(USB_IFACE_1_CCID);
    let ccid1 = build_test_ccid_descriptor(
        SHORT_AND_EXTENDED_APDU_EXCHANGE,
        EXTENDED_APDU_MAX_MSG_LEN,
        PROTOCOLS_T0_AND_T1,
        0,
        0,
    );
    usb_config.extend_from_slice(&ccid1);

    // Interface 2: SAM
    usb_config.extend_from_slice(USB_IFACE_2_CCID);
    let ccid2 = build_test_ccid_descriptor(TPDU_EXCHANGE, TPDU_MAX_MSG_LEN, PROTOCOL_T0_ONLY, 0, 0);
    usb_config.extend_from_slice(&ccid2);

    // Parse target interface 1 (Contact slot)
    let iface1 =
        CcidFunctionalDescriptor::parse_from_usb_descriptors(&usb_config, INTERFACE_ONE, 0)
            .expect("found interface 1 descriptor");
    assert_eq!(
        iface1.exchange_level,
        CcidExchangeLevel::ShortAndExtendedApdu
    );
    assert_eq!(iface1.maximum_message_length, EXTENDED_APDU_MAX_MSG_LEN);

    // Parse target interface 0 (Contactless PICC)
    let iface0 =
        CcidFunctionalDescriptor::parse_from_usb_descriptors(&usb_config, INTERFACE_ZERO, 0)
            .expect("found interface 0 descriptor");
    assert_eq!(iface0.exchange_level, CcidExchangeLevel::ShortApdu);

    // Parse target interface 2 (SAM)
    let iface2 =
        CcidFunctionalDescriptor::parse_from_usb_descriptors(&usb_config, INTERFACE_TWO, 0)
            .expect("found interface 2 descriptor");
    assert_eq!(iface2.exchange_level, CcidExchangeLevel::Tpdu);

    // Non-existent interface 3
    assert_eq!(
        CcidFunctionalDescriptor::parse_from_usb_descriptors(&usb_config, INTERFACE_THREE, 0),
        Err(CcidError::MissingCcidDescriptor)
    );
}

#[test]
fn functional_fields_must_fit_the_declared_descriptor() {
    let mut bytes = build_test_ccid_descriptor(
        SHORT_APDU_EXCHANGE,
        SHORT_APDU_MAX_MSG_LEN,
        PROTOCOLS_T0_AND_T1,
        0,
        0,
    );
    for length in [CCID_DESCRIPTOR_LEN_U8 - 1, CCID_DESCRIPTOR_LEN_U8 + 1] {
        bytes[0] = length;
        assert!(matches!(
            CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
            Err(CcidError::InvalidDescriptorLength)
        ));
    }
}
