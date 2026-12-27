// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CardProtocol, CardTransport, CcidCardTransport, CcidError, CommandApdu, MockUsbHost, Operation,
    mock_data_block_response, mock_slot_status_response, test_descriptor, test_header,
    tpdu_descriptor,
};
use crate::codec::CCID_HEADER_SIZE;

const BULK_OUT_EP: u8 = 0x02;
const BULK_IN_EP: u8 = 0x82;
const SAMPLE_T0_ATR: &[u8] = &[0x3B, 0x80, 0x00];
const LE_EIGHT: u8 = 0x08;
const SEQ_TWO: u8 = 2;
const SEQ_THREE: u8 = 3;
const SEQ_FOUR: u8 = 4;
const TWO_BULK_OUT_RECORDS: usize = 2;
const EIGHT_BYTE_RAPDU: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x90, 0x00];
const EXPECTED_EIGHT_BYTE_BODY: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
// Synthetic ATRs with no historical bytes, ISO/IEC 7816-3:2006 section 8.2.
const T0_THEN_T1_ATR: &[u8] = &[0x3B, 0x80, 0x80, 0x01, 0x01];
const SPECIFIC_T1_ATR: &[u8] = &[0x3B, 0x80, 0x90, 0x01, 0x01, 0x10];
const T1_ONLY_ATR: &[u8] = &[0x3B, 0x80, 0x01, 0x81];

#[test]
fn tpdu_uses_first_offered_protocol_until_negotiated() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, T0_THEN_T1_ATR)));
    host.push_reply(Ok(mock_data_block_response(1, EIGHT_BYTE_RAPDU)));
    let desc = tpdu_descriptor();
    let mut card = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("T=0 first and T=1 optional");
    assert_eq!(card.protocol(), Some(CardProtocol::T0));
    let read = CommandApdu::case_2(test_header(), LE_EIGHT);
    let reply = card
        .transmit(&read)
        .expect("transfer")
        .into_response()
        .expect("response");
    assert_eq!(reply.body, EXPECTED_EIGHT_BYTE_BODY);
    assert_eq!(card.host().bulk_out_records.len(), TWO_BULK_OUT_RECORDS);
    assert_eq!(
        &card.host().bulk_out_records[1][CCID_HEADER_SIZE..],
        read.as_bytes()
    );
}

#[test]
fn tpdu_reset_rechecks_the_new_cards_protocol() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));
    host.push_reply(Ok(mock_slot_status_response(1)));
    host.push_reply(Ok(mock_data_block_response(SEQ_TWO, T0_THEN_T1_ATR)));
    host.push_reply(Ok(mock_slot_status_response(SEQ_THREE)));
    host.push_reply(Ok(mock_data_block_response(SEQ_FOUR, SPECIFIC_T1_ATR)));
    let desc = tpdu_descriptor();
    let mut card =
        CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP).expect("T=0");
    assert_eq!(card.reset().expect("T=0 first"), T0_THEN_T1_ATR);
    assert_eq!(card.protocol(), Some(CardProtocol::T0));
    assert_eq!(card.reset(), Err(CcidError::UnsupportedProtocol));
    assert!(!card.engine().is_activated());
    assert_eq!(card.protocol(), None);
    let writes = card.host().bulk_out_records.len();
    for op in [
        Operation::transfer(Vec::new()),
        Operation::secure(Vec::new()),
    ] {
        assert!(matches!(card.execute_op(op), Err(CcidError::CardInactive)));
    }
    assert_eq!(card.host().bulk_out_records.len(), writes);
}

#[test]
fn tpdu_requires_known_framing_and_reader_support() {
    use crate::descriptor::{
        AUTOMATIC_PARAMETER_NEGOTIATION, AUTOMATIC_PPS, CcidExchangeLevel,
        CcidFunctionalDescriptor, PROTOCOL_T0, PROTOCOL_T1,
    };
    let atr = refineid_atr::Atr::new(T0_THEN_T1_ATR).expect("two protocols");
    let base = tpdu_descriptor();
    let choose = |feature, protocols| {
        let reader = CcidFunctionalDescriptor::from_parts_unchecked(
            CcidExchangeLevel::Tpdu,
            base.maximum_message_length(),
            0,
            base.features() | feature,
            protocols,
        );
        CardProtocol::for_reader(&atr, &reader)
    };
    assert_eq!(choose(AUTOMATIC_PPS, PROTOCOL_T0), Ok(CardProtocol::T0));
    assert_eq!(
        choose(AUTOMATIC_PPS, PROTOCOL_T1),
        Err(CcidError::UnsupportedProtocol)
    );
    assert_eq!(
        choose(AUTOMATIC_PARAMETER_NEGOTIATION, PROTOCOL_T0 | PROTOCOL_T1),
        Err(CcidError::UnsupportedProtocol),
    );
    assert_eq!(
        CardProtocol::for_reader(&atr, &test_descriptor()),
        Ok(CardProtocol::T1)
    );
}

#[test]
fn tpdu_never_sends_plain_apdus_for_t1() {
    for atr in [SPECIFIC_T1_ATR, T1_ONLY_ATR] {
        let mut host = MockUsbHost::new();
        host.push_reply(Ok(mock_data_block_response(0, atr)));
        let desc = tpdu_descriptor();
        let result = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP);
        assert_eq!(result.err(), Some(CcidError::UnsupportedProtocol));
    }
}

// TA2 selects T=0. Bit 5 distinguishes explicit from implicit parameters.
const EXPLICIT_T0_ATR: &[u8] = &[0x3B, 0x80, 0x90, 0x00, 0x01, 0x11];
const IMPLICIT_T0_ATR: &[u8] = &[0x3B, 0x80, 0x90, 0x10, 0x01, 0x01];

fn manual_t0(
    atr: &[u8],
    status: u8,
    protocol: u8,
) -> Result<CcidCardTransport<MockUsbHost>, CcidError> {
    use crate::codec::{
        DEFAULT_T0_FIDI, DEFAULT_T0_WAITING_INTEGER, MESSAGE_TYPE_OFFSET, RDR_TO_PC_PARAMETERS,
        RESPONSE_PARAMETER_OFFSET, STATUS_OFFSET,
    };
    use crate::descriptor::{CcidExchangeLevel, CcidFunctionalDescriptor, TPDU_EXCHANGE};
    let base = tpdu_descriptor();
    let desc = CcidFunctionalDescriptor::from_parts_unchecked(
        CcidExchangeLevel::Tpdu,
        base.maximum_message_length(),
        0,
        TPDU_EXCHANGE,
        base.protocols(),
    );
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, atr)));
    let t0 = [DEFAULT_T0_FIDI, 0, 0, DEFAULT_T0_WAITING_INTEGER, 0];
    const T1_PARAMETERS: &[u8] = &[DEFAULT_T0_FIDI, 0x10, 0, 0x4D, 0, 0x20, 0];
    let mut reply = mock_data_block_response(1, if protocol == 0 { &t0 } else { T1_PARAMETERS });
    reply[MESSAGE_TYPE_OFFSET] = RDR_TO_PC_PARAMETERS;
    reply[STATUS_OFFSET] = status;
    reply[RESPONSE_PARAMETER_OFFSET] = protocol;
    host.push_reply(Ok(reply));
    CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
}

#[test]
fn manual_parameters_require_known_values_and_an_active_t0_reply() {
    use crate::codec::{CARD_STATUS_ACTIVE, CARD_STATUS_INACTIVE, CARD_STATUS_NOT_PRESENT};
    assert!(manual_t0(EXPLICIT_T0_ATR, CARD_STATUS_ACTIVE, 0).is_ok());
    assert_eq!(
        manual_t0(IMPLICIT_T0_ATR, CARD_STATUS_ACTIVE, 0).err(),
        Some(CcidError::UnsupportedProtocol)
    );
    assert_eq!(
        manual_t0(T0_THEN_T1_ATR, CARD_STATUS_ACTIVE, 1).err(),
        Some(CcidError::UnsupportedProtocol)
    );
    assert_eq!(
        manual_t0(T0_THEN_T1_ATR, CARD_STATUS_NOT_PRESENT, 0).err(),
        Some(CcidError::CardRemoved)
    );
    assert_eq!(
        manual_t0(T0_THEN_T1_ATR, CARD_STATUS_INACTIVE, 0).err(),
        Some(CcidError::CardInactive)
    );
}

#[test]
fn inactive_power_on_never_establishes_framing() {
    use crate::codec::{CARD_STATUS_INACTIVE, STATUS_OFFSET};
    let inactive = |seq| {
        let mut reply = mock_data_block_response(seq, T0_THEN_T1_ATR);
        reply[STATUS_OFFSET] = CARD_STATUS_INACTIVE;
        Ok(reply)
    };
    let desc = tpdu_descriptor();
    let mut host = MockUsbHost::new();
    host.push_reply(inactive(0));
    let attempt = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP);
    assert_eq!(attempt.err(), Some(CcidError::CardInactive));
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));
    host.push_reply(Ok(mock_slot_status_response(1)));
    host.push_reply(inactive(SEQ_TWO));
    let mut card =
        CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP).expect("T=0");
    assert_eq!(card.reset(), Err(CcidError::CardInactive));
    assert_eq!(card.protocol(), None);
    let writes = card.host().bulk_out_records.len();
    assert!(card.engine().is_card_present());
    let read = CommandApdu::case_2(test_header(), LE_EIGHT);
    assert_eq!(card.transmit(&read).err(), Some(CcidError::CardInactive));
    for op in [
        Operation::transfer(Vec::new()),
        Operation::secure(Vec::new()),
    ] {
        assert!(matches!(card.execute_op(op), Err(CcidError::CardInactive)));
    }
    assert_eq!(card.host().bulk_out_records.len(), writes);
}

const ICC_MUTE: u8 = 0xFE;
const HW_ERROR: u8 = 0xFB;

fn failed_data_block(seq: u8, status: u8, code: u8) -> Vec<u8> {
    use crate::codec::{COMMAND_STATUS_FAILED, COMMAND_STATUS_SHIFT, ERROR_OFFSET, STATUS_OFFSET};
    let mut reply = mock_data_block_response(seq, &[]);
    reply[STATUS_OFFSET] = (COMMAND_STATUS_FAILED << COMMAND_STATUS_SHIFT) | status;
    reply[ERROR_OFFSET] = code;
    reply
}

#[test]
fn power_on_distinguishes_empty_slot_from_unresponsive_card_or_reader_failure() {
    use crate::codec::{CARD_STATUS_ACTIVE, CARD_STATUS_INACTIVE, CARD_STATUS_NOT_PRESENT};
    let connect = |status, code| {
        let mut host = MockUsbHost::new();
        host.push_reply(Ok(failed_data_block(0, status, code)));
        CcidCardTransport::connect(host, &tpdu_descriptor(), 0, 0, BULK_OUT_EP, BULK_IN_EP).err()
    };
    assert_eq!(
        connect(CARD_STATUS_NOT_PRESENT, ICC_MUTE),
        Some(CcidError::CardRemoved)
    );
    for (status, code) in [
        (CARD_STATUS_INACTIVE, ICC_MUTE),
        (CARD_STATUS_ACTIVE, ICC_MUTE),
        (CARD_STATUS_NOT_PRESENT, HW_ERROR),
    ] {
        assert_eq!(
            connect(status, code),
            Some(CcidError::CommandFailed {
                error_code: code as i8
            })
        );
    }
}

#[test]
fn transfer_failure_cannot_be_reclassified_as_an_empty_power_on() {
    use crate::codec::CARD_STATUS_NOT_PRESENT;
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));
    host.push_reply(Ok(failed_data_block(1, CARD_STATUS_NOT_PRESENT, ICC_MUTE)));
    let mut card =
        CcidCardTransport::connect(host, &tpdu_descriptor(), 0, 0, BULK_OUT_EP, BULK_IN_EP)
            .expect("T=0");
    assert_eq!(
        card.execute_op(Operation::transfer(Vec::new())).err(),
        Some(CcidError::CommandFailed {
            error_code: ICC_MUTE as i8
        })
    );
    assert!(!card.engine().is_card_present());
    assert_eq!(
        card.execute_op(Operation::transfer(Vec::new())).err(),
        Some(CcidError::CardRemoved)
    );
    assert_eq!(card.host().bulk_out_records.len(), TWO_BULK_OUT_RECORDS);
}
