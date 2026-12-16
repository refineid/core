// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn connect_initializes_transport_with_atr() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00]; // T=0 ATR
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    assert_eq!(transport.atr_bytes().as_slice(), &atr);
    assert_eq!(transport.protocol(), CardProtocol::T0);
    assert_eq!(transport.host().bulk_out_records.len(), 1);
    assert_eq!(
        transport.host().bulk_out_records[0][0],
        PC_TO_RDR_ICC_POWER_ON
    );
}

#[test]
fn transmit_success() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    let cmd = CommandApdu::case_2(test_header(), 0x08);
    let rapdu = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x90, 0x00];
    // Next seq for XfrBlock is 1
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, &rapdu)));

    let outcome = transport.transmit(&cmd).expect("transmit succeeds");
    let resp = outcome.into_response().expect("real response");
    assert!(resp.is_ok());
    assert_eq!(resp.body, &[1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn transmit_t0_case4_strips_trailing_le() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = tpdu_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    let data = [0xAA, 0xBB];
    let cmd = CommandApdu::case_4(test_header(), &data, 0x10).expect("valid case 4");
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, &[0x90, 0x00])));

    let outcome = transport.transmit(&cmd).expect("transmit succeeds");
    let resp = outcome.into_response().expect("real response");
    assert!(resp.is_ok());

    // Verify sent block payload: Case 3 format (header + Lc=2 + 2 data bytes = 7 bytes, no Le)
    let sent = &transport.host().bulk_out_records[1];
    assert_eq!(sent[0], PC_TO_RDR_XFR_BLOCK);
    let payload_len = u32::from_le_bytes([sent[1], sent[2], sent[3], sent[4]]) as usize;
    assert_eq!(payload_len, 7);
    assert_eq!(&sent[10..], &[0x00, 0xEE, 0x01, 0x02, 0x02, 0xAA, 0xBB]);
}

#[test]
fn transmit_handles_61xx_chaining() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    let cmd = CommandApdu::case_2(test_header(), 0x05);
    // Reply 1: 2 bytes of body + 61 03 (3 more bytes available via GET RESPONSE)
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, &[0x10, 0x20, 0x61, 0x03])));
    // Reply 2: remaining 3 bytes + 90 00
    transport.host_mut().push_reply(Ok(mock_data_block_response(
        2,
        &[0x30, 0x40, 0x50, 0x90, 0x00],
    )));

    let outcome = transport.transmit(&cmd).expect("transmit succeeds");
    let resp = outcome.into_response().expect("real response");
    assert!(resp.is_ok());
    assert_eq!(resp.body, &[0x10, 0x20, 0x30, 0x40, 0x50]);

    // Verify that second command was GET RESPONSE with Le=3: [0x00, 0xC0, 0x00, 0x00, 0x03]
    let sent2 = &transport.host().bulk_out_records[2];
    assert_eq!(&sent2[10..], &[0x00, 0xC0, 0x00, 0x00, 0x03]);
}

#[test]
fn transmit_handles_6cxx_wrong_le_single_retry() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    let cmd = GetResponse {
        class: ApduClass::Plain,
        le: 0x02,
    }
    .into_apdu();
    // Reply 1: 6C 04 (wrong Le, correct is 4)
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, &[0x6C, 0x04])));
    // Reply 2: 4 bytes + 90 00
    transport.host_mut().push_reply(Ok(mock_data_block_response(
        2,
        &[0x01, 0x02, 0x03, 0x04, 0x90, 0x00],
    )));

    let outcome = transport.transmit(&cmd).expect("transmit succeeds");
    let resp = outcome.into_response().expect("real response");
    assert!(resp.is_ok());
    assert_eq!(resp.body, &[1, 2, 3, 4]);

    // Verify that retry command was issued with Le=4
    let sent2 = &transport.host().bulk_out_records[2];
    assert_eq!(&sent2[10..], &[0x00, 0xC0, 0x00, 0x00, 0x04]);
}

#[test]
fn transmit_credential_sends_once_without_retry() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    let octets = [0x01, 0x02, 0x03, 0x04];
    let mut block = UnvalidatedCredentialBlock::zeroed();
    block.buffer()[..octets.len()].copy_from_slice(&octets);
    block.set_filled(octets.len());
    let body = CredentialBody::from_block(block).expect("valid block");
    let cmd = CredentialCommand::assemble(test_header(), body);

    // Even if card returns 6C 08, credential command must NOT retry!
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, &[0x6C, 0x08])));

    let outcome = transport
        .transmit_credential(cmd)
        .expect("credential transmit completed");
    let resp = outcome.into_response().expect("real response");
    assert_eq!(resp.sw1, 0x6C);
    assert_eq!(resp.sw2, 0x08);

    // Only 1 transmit was made after connect
    assert_eq!(transport.host().bulk_out_records.len(), 2);
}

#[test]
fn card_removed_maps_to_no_card_outcome() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    transport.host_mut().push_reply(Err(CcidError::CardRemoved));
    let cmd = CommandApdu::case_2(test_header(), 0x02);
    let outcome = transport.transmit(&cmd).expect("handled card removal");
    assert_eq!(outcome, TransportOutcome::NoCard);
}

#[test]
fn timeout_maps_to_timeout_unknown_state() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    transport.host_mut().push_reply(Err(CcidError::Timeout));
    let cmd = CommandApdu::case_2(test_header(), 0x02);
    let outcome = transport.transmit(&cmd).expect("handled timeout");
    assert_eq!(outcome, TransportOutcome::TimeoutUnknownState);
}

#[test]
fn abort_executes_control_and_bulk_abort() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    transport
        .host_mut()
        .push_reply(Ok(mock_slot_status_response(1)));
    transport.abort().expect("abort succeeds");

    assert_eq!(transport.host().control_transfers.len(), 1);
    assert_eq!(transport.host().control_transfers[0].0, 0x21); // CLASS | INTERFACE
    assert_eq!(transport.host().control_transfers[0].1, 0x01); // ABORT
    let control_seq = (transport.host().control_transfers[0].2 >> 8) as u8;
    let last_out = transport
        .host()
        .bulk_out_records
        .last()
        .expect("has bulk out record");
    assert_eq!(last_out[0], PC_TO_RDR_ABORT);
    assert_eq!(last_out[6], control_seq); // wValue.seq == bulkAbort.bSeq per CCID §5.3.1
}

#[test]
fn reset_power_cycles_card() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    // PowerOff returns SlotStatus (seq 1), PowerOn returns DataBlock (seq 2)
    let fresh_atr = [0x3B, 0x01, 0x42];
    transport
        .host_mut()
        .push_reply(Ok(mock_slot_status_response(1)));
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(2, &fresh_atr)));

    let new_atr = transport.reset().expect("reset succeeds");
    assert_eq!(new_atr, fresh_atr);
    assert_eq!(transport.atr_bytes().as_slice(), &fresh_atr);
}

#[test]
fn transmit_61xx_repeated_6cxx_trips_cap() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    let cmd = CommandApdu::case_2(test_header(), 0x05);
    // Reply 1: 61 03 (3 more bytes available via GET RESPONSE)
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(1, &[0x61, 0x03])));
    // Next 3 replies: all return 6C 03 (repeated wrong Le without progress)
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(2, &[0x6C, 0x03])));
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(3, &[0x6C, 0x03])));
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(4, &[0x6C, 0x03])));

    let err = transport.transmit(&cmd).expect_err("6Cxx cap should trip");
    assert!(matches!(err, CcidError::ProtocolDesync(_)));
}

#[test]
fn cancel_transfers_preserves_complete_action() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    // Inject timeout failure on next bulk_in
    transport.host_mut().push_reply(Err(CcidError::Timeout));

    let res = transport.execute_op(Operation::GetSlotStatus);
    // Must return CcidError::Timeout, NOT "CCID engine terminated operation without completion"
    assert_eq!(res, Err(CcidError::Timeout));
}

#[test]
fn reset_after_timeout_issues_abort_first() {
    let mut host = MockUsbHost::new();
    let atr = [0x3B, 0x80, 0x00];
    host.push_reply(Ok(mock_data_block_response(0, &atr)));

    let desc = test_descriptor();
    let mut transport =
        CcidCardTransport::connect(host, &desc, 0, 0, 0x02, 0x82).expect("connect succeeds");

    // Inject timeout failure
    transport.host_mut().push_reply(Err(CcidError::Timeout));
    let res = transport.execute_op(Operation::GetSlotStatus);
    assert_eq!(res, Err(CcidError::Timeout));
    assert!(transport.engine().needs_recovery());

    // Subsequent reset should issue control abort, bulk abort, then PowerOff and PowerOn
    let fresh_atr = [0x3B, 0x01, 0x42];
    transport
        .host_mut()
        .push_reply(Ok(mock_slot_status_response(2)));
    transport
        .host_mut()
        .push_reply(Ok(mock_slot_status_response(3)));
    transport
        .host_mut()
        .push_reply(Ok(mock_data_block_response(4, &fresh_atr)));

    let new_atr = transport.reset().expect("reset succeeds with auto-abort");
    assert_eq!(new_atr, fresh_atr);
    assert!(!transport.engine().needs_recovery());
}

#[test]
fn bulk_in_length_exceeding_buffer_is_rejected_as_io_error() {
    const SAMPLE_ATR: [u8; 3] = [0x3B, 0x80, 0x00];
    const BULK_OUT_EP: u8 = 0x02;
    const BULK_IN_EP: u8 = 0x82;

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
                let reply = mock_data_block_response(0, &SAMPLE_ATR);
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
        CcidError::Io(crate::error::CcidIoError::BulkInOverflow { .. })
    ));
}
