// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApduClass, CardProtocol, CardTransport, CcidCardTransport, CcidError, CcidIoError, CommandApdu,
    CredentialBody, CredentialCommand, GetResponse, MockUsbHost, Operation, PC_TO_RDR_ABORT,
    PC_TO_RDR_ICC_POWER_ON, PC_TO_RDR_XFR_BLOCK, TransportOutcome, UnvalidatedCredentialBlock,
    UsbHostTransport, mock_data_block_response, mock_slot_status_response, test_descriptor,
    test_header, tpdu_descriptor,
};

const BULK_OUT_EP: u8 = 0x02;
const BULK_IN_EP: u8 = 0x82;

const SAMPLE_T0_ATR: &[u8] = &[0x3B, 0x80, 0x00];
const FRESH_ATR: &[u8] = &[0x3B, 0x01, 0x42];
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW_OK: &[u8] = &[0x90, 0x00];

const LE_TWO: u8 = 0x02;
const LE_FIVE: u8 = 0x05;
const LE_EIGHT: u8 = 0x08;
const LE_SIXTEEN: u8 = 0x10;

const SEQ_TWO: u8 = 2;
const SEQ_THREE: u8 = 3;
const SEQ_FOUR: u8 = 4;

const RECORD_INDEX_SECOND_CMD: usize = 2;
const TWO_BULK_OUT_RECORDS: usize = 2;

const LENGTH_BYTE_1: usize = 1;
const LENGTH_BYTE_2: usize = 2;
const LENGTH_BYTE_3: usize = 3;
const LENGTH_BYTE_4: usize = 4;
const ABORT_SEQ_OFFSET: usize = 6;
const CCID_PAYLOAD_OFFSET: usize = 10;
const CONTROL_SEQ_SHIFT: u32 = 8;

const CONTROL_REQ_TYPE_CLASS_IFACE: u8 = 0x21;
const CONTROL_REQ_ABORT: u8 = 0x01;

const CASE4_DATA: &[u8] = &[0xAA, 0xBB];
const EXPECTED_CASE3_PAYLOAD_LEN: usize = 7;
const EXPECTED_CASE3_PAYLOAD: &[u8] = &[0x00, 0xEE, 0x01, 0x02, 0x02, 0xAA, 0xBB];

const EIGHT_BYTE_RAPDU: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x90, 0x00];
const EXPECTED_EIGHT_BYTE_BODY: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];

const CHAIN_REPLY_PART1: &[u8] = &[0x10, 0x20, 0x61, 0x03];
const CHAIN_REPLY_PART2: &[u8] = &[0x30, 0x40, 0x50, 0x90, 0x00];
const EXPECTED_CHAINED_BODY: &[u8] = &[0x10, 0x20, 0x30, 0x40, 0x50];
const EXPECTED_GET_RESPONSE_LE3: &[u8] = &[0x00, 0xC0, 0x00, 0x00, 0x03];

const WRONG_LE_04_RAPDU: &[u8] = &[0x6C, 0x04];
const FOUR_BYTE_RAPDU: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x90, 0x00];
const EXPECTED_FOUR_BYTE_BODY: &[u8] = &[1, 2, 3, 4];
const EXPECTED_GET_RESPONSE_LE4: &[u8] = &[0x00, 0xC0, 0x00, 0x00, 0x04];

const CREDENTIAL_OCTETS: &[u8] = &[0x01, 0x02, 0x03, 0x04];
const WRONG_LE_08_RAPDU: &[u8] = &[0x6C, 0x08];
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW1_WRONG_LE: u8 = 0x6C;
/// ISO/IEC 7816-4 response trailer, synthetic SW2 for this fixture.
const SW2_EIGHT: u8 = 0x08;

const MORE_BYTES_03_RAPDU: &[u8] = &[0x61, 0x03];
const WRONG_LE_03_RAPDU: &[u8] = &[0x6C, 0x03];

#[test]
fn connect_initializes_transport_with_atr() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    assert_eq!(transport.atr_bytes().as_slice(), SAMPLE_T0_ATR);
    assert_eq!(transport.protocol(), Some(CardProtocol::T0));
    assert_eq!(transport.host().bulk_out_records.len(), 1);
    assert_eq!(
        transport.host().bulk_out_records[0][0],
        PC_TO_RDR_ICC_POWER_ON
    );
}

#[test]
fn transmit_success() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    let cmd = CommandApdu::case_2(test_header(), LE_EIGHT);
    // Next seq for XfrBlock is 1
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, EIGHT_BYTE_RAPDU)));

    let outcome = transport.transmit(&cmd).expect("transmit succeeds");
    let resp = outcome.into_response().expect("real response");
    assert!(resp.is_ok());
    assert_eq!(resp.body, EXPECTED_EIGHT_BYTE_BODY);
}

#[test]
fn transmit_t0_case4_strips_trailing_le() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = tpdu_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    let cmd = CommandApdu::case_4(test_header(), CASE4_DATA, LE_SIXTEEN).expect("valid case 4");
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, SW_OK)));

    let outcome = transport.transmit(&cmd).expect("transmit succeeds");
    let resp = outcome.into_response().expect("real response");
    assert!(resp.is_ok());

    // Verify sent block payload: Case 3 format (header + Lc=2 + 2 data bytes = 7 bytes, no Le)
    let sent = &transport.host().bulk_out_records[1];
    assert_eq!(sent[0], PC_TO_RDR_XFR_BLOCK);
    let payload_len = u32::from_le_bytes([
        sent[LENGTH_BYTE_1],
        sent[LENGTH_BYTE_2],
        sent[LENGTH_BYTE_3],
        sent[LENGTH_BYTE_4],
    ]) as usize;
    assert_eq!(payload_len, EXPECTED_CASE3_PAYLOAD_LEN);
    assert_eq!(&sent[CCID_PAYLOAD_OFFSET..], EXPECTED_CASE3_PAYLOAD);
}

#[test]
fn transmit_handles_61xx_chaining() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    let cmd = CommandApdu::case_2(test_header(), LE_FIVE);
    // Reply 1: 2 bytes of body + 61 03 (3 more bytes available via GET RESPONSE)
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, CHAIN_REPLY_PART1)));
    // Reply 2: remaining 3 bytes + 90 00
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(SEQ_TWO, CHAIN_REPLY_PART2)));

    let outcome = transport.transmit(&cmd).expect("transmit succeeds");
    let resp = outcome.into_response().expect("real response");
    assert!(resp.is_ok());
    assert_eq!(resp.body, EXPECTED_CHAINED_BODY);

    // Verify that second command was GET RESPONSE with Le=3
    let sent2 = &transport.host().bulk_out_records[RECORD_INDEX_SECOND_CMD];
    assert_eq!(&sent2[CCID_PAYLOAD_OFFSET..], EXPECTED_GET_RESPONSE_LE3);
}

#[test]
fn transmit_handles_6cxx_wrong_le_single_retry() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    let cmd = GetResponse {
        class: ApduClass::Plain,
        le: LE_TWO,
    }
    .into_apdu();
    // Reply 1: 6C 04 (wrong Le, correct is 4)
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, WRONG_LE_04_RAPDU)));
    // Reply 2: 4 bytes + 90 00
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(SEQ_TWO, FOUR_BYTE_RAPDU)));

    let outcome = transport.transmit(&cmd).expect("transmit succeeds");
    let resp = outcome.into_response().expect("real response");
    assert!(resp.is_ok());
    assert_eq!(resp.body, EXPECTED_FOUR_BYTE_BODY);

    // Verify that retry command was issued with Le=4
    let sent2 = &transport.host().bulk_out_records[RECORD_INDEX_SECOND_CMD];
    assert_eq!(&sent2[CCID_PAYLOAD_OFFSET..], EXPECTED_GET_RESPONSE_LE4);
}

#[test]
fn transmit_credential_sends_once_without_retry() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    let mut block = UnvalidatedCredentialBlock::zeroed();
    block.buffer()[..CREDENTIAL_OCTETS.len()].copy_from_slice(CREDENTIAL_OCTETS);
    block.set_filled(CREDENTIAL_OCTETS.len());
    let body = CredentialBody::from_block(block).expect("valid block");
    let cmd = CredentialCommand::assemble(test_header(), body);

    // Even if card returns 6C 08, credential command must NOT retry!
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, WRONG_LE_08_RAPDU)));

    let outcome = transport
        .transmit_credential(cmd)
        .expect("credential transmit completed");
    let resp = outcome.into_response().expect("real response");
    assert_eq!(resp.sw1, SW1_WRONG_LE);
    assert_eq!(resp.sw2, SW2_EIGHT);

    // Only 1 transmit was made after connect
    assert_eq!(
        transport.host().bulk_out_records.len(),
        TWO_BULK_OUT_RECORDS
    );
}

#[test]
fn card_removed_maps_to_no_card_outcome() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    transport.host_mut().push_reply(Err(CcidError::CardRemoved));
    let cmd = CommandApdu::case_2(test_header(), LE_TWO);
    let outcome = transport.transmit(&cmd).expect("handled card removal");
    assert_eq!(outcome, TransportOutcome::NoCard);
}

#[test]
fn timeout_maps_to_timeout_unknown_state() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    transport.host_mut().push_reply(Err(CcidError::Timeout));
    let cmd = CommandApdu::case_2(test_header(), LE_TWO);
    let outcome = transport.transmit(&cmd).expect("handled timeout");
    assert_eq!(outcome, TransportOutcome::TimeoutUnknownState);
}

#[test]
fn abort_executes_control_and_bulk_abort() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    transport
        .host_mut()
        .push_reply(Ok(mock_slot_status_response(1)));
    transport.abort().expect("abort succeeds");

    assert_eq!(transport.host().control_transfers.len(), 1);
    assert_eq!(
        transport.host().control_transfers[0].0,
        CONTROL_REQ_TYPE_CLASS_IFACE
    );
    assert_eq!(transport.host().control_transfers[0].1, CONTROL_REQ_ABORT);
    let control_seq = (transport.host().control_transfers[0].2 >> CONTROL_SEQ_SHIFT) as u8;
    let last_out = transport
        .host()
        .bulk_out_records
        .last()
        .expect("has bulk out record");
    assert_eq!(last_out[0], PC_TO_RDR_ABORT);
    assert_eq!(last_out[ABORT_SEQ_OFFSET], control_seq);
}

#[test]
fn reset_power_cycles_card() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    // PowerOff returns SlotStatus (seq 1), PowerOn returns DataBlock (seq 2)
    transport
        .host_mut()
        .push_reply(Ok(mock_slot_status_response(1)));
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(SEQ_TWO, FRESH_ATR)));

    let new_atr = transport.reset().expect("reset succeeds");
    assert_eq!(new_atr, FRESH_ATR);
    assert_eq!(transport.atr_bytes().as_slice(), FRESH_ATR);
}

#[test]
fn transmit_61xx_repeated_6cxx_trips_cap() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    let cmd = CommandApdu::case_2(test_header(), LE_FIVE);
    // Reply 1: 61 03 (3 more bytes available via GET RESPONSE)
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, MORE_BYTES_03_RAPDU)));
    // Next 3 replies: all return 6C 03 (repeated wrong Le without progress)
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(SEQ_TWO, WRONG_LE_03_RAPDU)));
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(SEQ_THREE, WRONG_LE_03_RAPDU)));
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(SEQ_FOUR, WRONG_LE_03_RAPDU)));

    let err = transport.transmit(&cmd).expect_err("6Cxx cap should trip");
    assert!(matches!(err, CcidError::ProtocolDesync(_)));
}

#[test]
fn cancel_transfers_preserves_complete_action() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    // Inject timeout failure on next bulk_in
    transport.host_mut().push_reply(Err(CcidError::Timeout));

    let res = transport.execute_op(Operation::GetSlotStatus);
    // Must return CcidError::Timeout, NOT "CCID engine terminated operation without completion"
    assert_eq!(res, Err(CcidError::Timeout));
}

#[test]
fn reset_after_timeout_issues_abort_first() {
    let mut host = MockUsbHost::new();
    host.push_reply(Ok(mock_data_block_response(0, SAMPLE_T0_ATR)));

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(host, &desc, 0, 0, BULK_OUT_EP, BULK_IN_EP)
        .expect("connect succeeds");

    // Inject timeout failure
    transport.host_mut().push_reply(Err(CcidError::Timeout));
    let res = transport.execute_op(Operation::GetSlotStatus);
    assert_eq!(res, Err(CcidError::Timeout));
    assert!(transport.engine().needs_recovery());

    // Subsequent reset should issue control abort, bulk abort, then PowerOff and PowerOn
    transport
        .host_mut()
        .push_reply(Ok(mock_slot_status_response(SEQ_TWO)));
    transport
        .host_mut()
        .push_reply(Ok(mock_slot_status_response(SEQ_THREE)));
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(SEQ_FOUR, FRESH_ATR)));

    let new_atr = transport.reset().expect("reset succeeds with auto-abort");
    assert_eq!(new_atr, FRESH_ATR);
    assert!(!transport.engine().needs_recovery());
}

#[test]
fn bulk_in_length_exceeding_buffer_is_rejected_as_io_error() {
    struct OverflowHost {
        connect_done: bool,
    }

    impl UsbHostTransport for OverflowHost {
        fn bulk_out(
            &mut self,
            _endpoint: u8,
            data: &[u8],
            _timeout_ms: u32,
        ) -> Result<usize, CcidError> {
            Ok(data.len())
        }

        fn bulk_in(
            &mut self,
            _endpoint: u8,
            buffer: &mut [u8],
            _timeout_ms: u32,
        ) -> Result<usize, CcidError> {
            if !self.connect_done {
                self.connect_done = true;
                let reply = mock_data_block_response(0, SAMPLE_T0_ATR);
                buffer[..reply.len()].copy_from_slice(&reply);
                return Ok(reply.len());
            }
            Ok(buffer.len() + 1)
        }

        fn control_transfer(
            &mut self,
            _request_type: u8,
            _request: u8,
            _value: u16,
            _index: u16,
            _data: &mut [u8],
            _timeout_ms: u32,
        ) -> Result<usize, CcidError> {
            Ok(0)
        }
    }

    let desc = test_descriptor();
    let mut transport = CcidCardTransport::connect(
        OverflowHost {
            connect_done: false,
        },
        &desc,
        0,
        0,
        BULK_OUT_EP,
        BULK_IN_EP,
    )
    .expect("connect succeeds");
    let err = transport
        .execute_op(Operation::GetSlotStatus)
        .expect_err("overflow bulk_in length must fail");
    assert!(matches!(
        err,
        CcidError::Io(CcidIoError::BulkInOverflow { .. })
    ));
}
