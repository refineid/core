// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn build_test_ccid_descriptor(
    exchange_level_bits: u32,
    max_message_len: u32,
    protocols: u32,
    features_extra: u32,
    max_slot: u8,
) -> [u8; 54] {
    let mut d = [0_u8; 54];
    d[0] = 54; // bLength
    d[1] = CCID_FUNCTIONAL_DESCRIPTOR_TYPE; // 0x21
    d[2] = 0x10; // bcdCCID = 1.10
    d[3] = 0x01;
    d[4] = max_slot; // bMaxSlotIndex
    d[5] = 0x07; // bVoltageSupport (5V, 3V, 1.8V)
    d[6..10].copy_from_slice(&protocols.to_le_bytes()); // dwProtocols
    d[10..14].copy_from_slice(&4800_u32.to_le_bytes()); // dwDefaultClock
    d[14..18].copy_from_slice(&4800_u32.to_le_bytes()); // dwMaximumClock
    d[18] = 0; // bNumClockSupported
    d[19..23].copy_from_slice(&10752_u32.to_le_bytes()); // dwDataRate
    d[23..27].copy_from_slice(&344064_u32.to_le_bytes()); // dwMaxDataRate
    d[27] = 0; // bNumDataRatesSupported
    d[28..32].copy_from_slice(&254_u32.to_le_bytes()); // dwMaxIFSD
    d[32..36].copy_from_slice(&0_u32.to_le_bytes()); // dwSynchProtocols
    d[36..40].copy_from_slice(&0_u32.to_le_bytes()); // dwMechanical
    let features = exchange_level_bits | features_extra;
    d[40..44].copy_from_slice(&features.to_le_bytes()); // dwFeatures
    d[44..48].copy_from_slice(&max_message_len.to_le_bytes()); // dwMaxCCIDMessageLength
    d[48] = 0; // bClassGetResponse
    d[49] = 0; // bClassEnvelope
    d[50..52].copy_from_slice(&0_u16.to_le_bytes()); // wLcdLayout
    d[52] = 0; // bPINSupport
    d[53] = 1; // bMaxCCIDBusySlots
    d
}

#[test]
fn parse_short_apdu_descriptor_acr39u() {
    // Short APDU level (0x00020000), max message 271 bytes, T=0 and T=1
    let bytes = build_test_ccid_descriptor(
        SHORT_APDU_EXCHANGE,
        271,
        0x0000_0003,
        AUTOMATIC_ACTIVATION | AUTOMATIC_VOLTAGE_SELECTION | AUTOMATIC_PPS,
        0,
    );
    let desc = CcidFunctionalDescriptor::parse_functional_descriptor(&bytes)
        .expect("valid short APDU descriptor");

    assert_eq!(desc.exchange_level, CcidExchangeLevel::ShortApdu);
    assert_eq!(desc.maximum_message_length, 271);
    assert_eq!(desc.maximum_payload_length(), 261);
    assert_eq!(desc.maximum_transfer_block_length(), 261);
    assert_eq!(desc.max_slot_index, 0);
    assert!(desc.supports_t0());
    assert!(desc.supports_t1());
}

#[test]
fn parse_extended_apdu_descriptor_trust_reader() {
    // Extended APDU level (0x00040000), max message 65544 bytes
    let bytes = build_test_ccid_descriptor(
        SHORT_AND_EXTENDED_APDU_EXCHANGE,
        65544,
        0x0000_0003,
        AUTOMATIC_PARAMETER_CONFIGURATION | AUTOMATIC_ACTIVATION,
        0,
    );
    let desc = CcidFunctionalDescriptor::parse_functional_descriptor(&bytes)
        .expect("valid extended APDU descriptor");

    assert_eq!(desc.exchange_level, CcidExchangeLevel::ShortAndExtendedApdu);
    assert_eq!(desc.maximum_message_length, 65544);
    assert_eq!(desc.maximum_payload_length(), 65534);
    assert_eq!(desc.maximum_transfer_block_length(), 65534);
    assert!(desc.automatic_parameter_configuration());
}

#[test]
fn parse_tpdu_descriptor() {
    let bytes = build_test_ccid_descriptor(TPDU_EXCHANGE, 270, 0x0000_0001, 0, 0);
    let desc = CcidFunctionalDescriptor::parse_functional_descriptor(&bytes)
        .expect("valid TPDU descriptor");

    assert_eq!(desc.exchange_level, CcidExchangeLevel::Tpdu);
    assert_eq!(desc.maximum_message_length, 270);
    assert_eq!(desc.maximum_payload_length(), 260);
    assert_eq!(desc.maximum_transfer_block_length(), 260);
    assert!(desc.supports_t0());
    assert!(!desc.supports_t1());
}

#[test]
fn reject_too_short_descriptor() {
    let short = [0_u8; 53];
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&short),
        Err(CcidError::CcidDescriptorTooShort)
    );
}

#[test]
fn parse_character_exchange_level() {
    let bytes = build_test_ccid_descriptor(CHARACTER_EXCHANGE, 300, 1, 0, 0);
    let desc = CcidFunctionalDescriptor::parse_functional_descriptor(&bytes)
        .expect("valid character-level descriptor");
    assert_eq!(desc.exchange_level(), CcidExchangeLevel::Character);
    assert_eq!(desc.maximum_message_length(), 300);
    assert_eq!(desc.maximum_payload_length(), 290);
    assert_eq!(desc.maximum_transfer_block_length(), 260);
}

#[test]
fn reject_descriptor_with_no_protocols() {
    let bytes = build_test_ccid_descriptor(SHORT_APDU_EXCHANGE, 300, 0, 0, 0);
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
        Err(CcidError::UnsupportedProtocol)
    );
}

#[test]
fn reject_invalid_exchange_level_multiple_bits() {
    let invalid = TPDU_EXCHANGE | SHORT_APDU_EXCHANGE;
    let bytes = build_test_ccid_descriptor(invalid, 300, 1, 0, 0);
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
        Err(CcidError::InvalidExchangeLevel)
    );
}

#[test]
fn reject_conflicting_automatic_parameter_negotiation() {
    let conflict = AUTOMATIC_PARAMETER_NEGOTIATION | AUTOMATIC_PPS;
    let bytes = build_test_ccid_descriptor(SHORT_APDU_EXCHANGE, 300, 1, conflict, 0);
    assert_eq!(
        CcidFunctionalDescriptor::parse_functional_descriptor(&bytes),
        Err(CcidError::InvalidApduConfiguration)
    );
}

#[test]
fn reject_excessive_message_length() {
    let bytes = build_test_ccid_descriptor(
        SHORT_AND_EXTENDED_APDU_EXCHANGE,
        MAXIMUM_CCID_MESSAGE_LENGTH as u32 + 1,
        1,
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
    let bytes = build_test_ccid_descriptor(SHORT_APDU_EXCHANGE, 270, 1, 0, 0);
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
    usb_config.extend_from_slice(&[9, 0x02, 0x00, 0x00, 3, 1, 0, 0x80, 50]);

    // Interface 0: PICC
    usb_config.extend_from_slice(&[
        9,
        0x04,
        0x00,
        0x00,
        3,
        CCID_INTERFACE_CLASS,
        0x00,
        0x00,
        0x00,
    ]);
    let ccid0 = build_test_ccid_descriptor(SHORT_APDU_EXCHANGE, 271, 0x02, 0, 0);
    usb_config.extend_from_slice(&ccid0);

    // Interface 1: Contact ICC
    usb_config.extend_from_slice(&[
        9,
        0x04,
        0x01,
        0x00,
        3,
        CCID_INTERFACE_CLASS,
        0x00,
        0x00,
        0x00,
    ]);
    let ccid1 = build_test_ccid_descriptor(SHORT_AND_EXTENDED_APDU_EXCHANGE, 65544, 0x03, 0, 0);
    usb_config.extend_from_slice(&ccid1);

    // Interface 2: SAM
    usb_config.extend_from_slice(&[
        9,
        0x04,
        0x02,
        0x00,
        3,
        CCID_INTERFACE_CLASS,
        0x00,
        0x00,
        0x00,
    ]);
    let ccid2 = build_test_ccid_descriptor(TPDU_EXCHANGE, 270, 0x01, 0, 0);
    usb_config.extend_from_slice(&ccid2);

    // Parse target interface 1 (Contact slot)
    let iface1 = CcidFunctionalDescriptor::parse_from_usb_descriptors(&usb_config, 1, 0)
        .expect("found interface 1 descriptor");
    assert_eq!(
        iface1.exchange_level,
        CcidExchangeLevel::ShortAndExtendedApdu
    );
    assert_eq!(iface1.maximum_message_length, 65544);

    // Parse target interface 0 (Contactless PICC)
    let iface0 = CcidFunctionalDescriptor::parse_from_usb_descriptors(&usb_config, 0, 0)
        .expect("found interface 0 descriptor");
    assert_eq!(iface0.exchange_level, CcidExchangeLevel::ShortApdu);

    // Parse target interface 2 (SAM)
    let iface2 = CcidFunctionalDescriptor::parse_from_usb_descriptors(&usb_config, 2, 0)
        .expect("found interface 2 descriptor");
    assert_eq!(iface2.exchange_level, CcidExchangeLevel::Tpdu);

    // Non-existent interface 3
    assert_eq!(
        CcidFunctionalDescriptor::parse_from_usb_descriptors(&usb_config, 3, 0),
        Err(CcidError::MissingCcidDescriptor)
    );
}
