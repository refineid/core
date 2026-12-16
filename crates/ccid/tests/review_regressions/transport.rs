// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::common::{
    ABORT_REQUEST, ABORT_SEQ_OFFSET, ATR2_GLOBAL_INTERFACE_BYTES, BULK_IN, BULK_OUT,
    CLASS_INTERFACE_OUT, CONTROL_SEQ_SHIFT, Host, ONE, SW_MORE, SW_OK, SW_WRONG_LE, SharedHost,
    TD_FOLLOWS, TEST_LE, TS_DIRECT, TWO, ZERO, data_frame, descriptor, frame, header, transport,
};
use refineid_apdu::{ApduClass, CardTransport, CommandApdu};
use refineid_ccid::codec::{
    CARD_STATUS_ACTIVE, CCID_HEADER_SIZE, CLOCK_RUNNING, PC_TO_RDR_ICC_POWER_OFF,
    RDR_TO_PC_SLOT_STATUS,
};
use refineid_ccid::descriptor::CcidExchangeLevel;
use refineid_ccid::{CardProtocol, CcidCardTransport, CcidError, Operation};
use std::collections::VecDeque;

#[test]
fn abort_uses_abort_request_number() {
    let mut h = Host::default();
    h.replies.push_back(Ok(frame(
        RDR_TO_PC_SLOT_STATUS,
        ZERO,
        CARD_STATUS_ACTIVE,
        CLOCK_RUNNING,
        &[],
    )));
    let mut t = transport(h, CcidExchangeLevel::ShortApdu, CardProtocol::T0);
    t.abort().expect("scripted abort");
    let control = t
        .host()
        .controls
        .first()
        .expect("recorded control transfer");
    assert_eq!(control.0, CLASS_INTERFACE_OUT);
    assert_eq!(control.1, ABORT_REQUEST);
    let control_seq = (control.2 >> CONTROL_SEQ_SHIFT) as u8;
    let bulk_abort = t.host().writes.first().expect("recorded bulk abort");
    assert_eq!(bulk_abort[0], refineid_ccid::codec::PC_TO_RDR_ABORT);
    assert_eq!(bulk_abort[ABORT_SEQ_OFFSET], control_seq); // Exact pairing test: wValue.seq == bulkAbort.bSeq per CCID §5.3.1
}

#[test]
fn abort_propagates_control_failure() {
    let mut h = Host {
        reject_control: true,
        ..Host::default()
    };
    h.replies.push_back(Ok(frame(
        RDR_TO_PC_SLOT_STATUS,
        ZERO,
        CARD_STATUS_ACTIVE,
        CLOCK_RUNNING,
        &[],
    )));
    let mut t = transport(h, CcidExchangeLevel::ShortApdu, CardProtocol::T0);
    assert!(t.abort().is_err());
}

#[test]
fn failed_write_does_not_issue_queued_read() {
    let h = Host {
        reject_write: true,
        ..Host::default()
    };
    let mut t = transport(h, CcidExchangeLevel::ShortApdu, CardProtocol::T0);
    let _ = t.execute_op(Operation::GetSlotStatus);
    assert_eq!(t.host().reads, usize::from(ZERO));
}

#[test]
fn malformed_atr_prevents_connection() {
    let mut h = Host::default();
    h.replies
        .push_back(Ok(data_frame(ZERO, &[TS_DIRECT, TD_FOLLOWS, ONE])));
    assert!(
        CcidCardTransport::connect(
            h,
            &descriptor(CcidExchangeLevel::ShortApdu),
            ZERO,
            ZERO,
            BULK_OUT,
            BULK_IN
        )
        .is_err()
    );
}

#[test]
fn malformed_atr_on_reset_fails_and_revokes_activation() {
    let mut h = Host::default();
    h.replies.push_back(Ok(frame(
        RDR_TO_PC_SLOT_STATUS,
        ZERO,
        CARD_STATUS_ACTIVE,
        CLOCK_RUNNING,
        &[],
    )));
    h.replies
        .push_back(Ok(data_frame(ONE, &[TS_DIRECT, TD_FOLLOWS, ONE])));
    let mut t = transport(h, CcidExchangeLevel::ShortApdu, CardProtocol::T0);
    assert!(t.reset().is_err());
    assert!(!t.engine().is_activated());
}

#[test]
fn t0_apdu_reader_receives_complete_case_four() {
    let mut h = Host::default();
    h.replies.push_back(Ok(data_frame(ZERO, &[SW_OK, ZERO])));
    let mut t = transport(h, CcidExchangeLevel::ShortApdu, CardProtocol::T0);
    let command =
        CommandApdu::case_4(header(), b"synthetic", TEST_LE).expect("synthetic case four");
    t.transmit(&command).expect("scripted response");
    let sent = t
        .host()
        .writes
        .first()
        .expect("write")
        .get(CCID_HEADER_SIZE..)
        .expect("payload");
    assert!(sent == command.as_bytes());
}

#[test]
fn t0_tpdu_case_one_stays_four_bytes_at_ccid_boundary() {
    let mut h = Host::default();
    h.replies.push_back(Ok(data_frame(ZERO, &[SW_OK, ZERO])));
    let mut t = transport(h, CcidExchangeLevel::Tpdu, CardProtocol::T0);
    let command = CommandApdu::case_1(header());
    t.transmit(&command).expect("scripted response");
    let sent = t
        .host()
        .writes
        .first()
        .expect("write")
        .get(CCID_HEADER_SIZE..)
        .expect("payload");
    assert!(sent == command.as_bytes());
}

#[test]
fn wrong_le_for_followup_does_not_replay_original_read_binary() {
    use refineid_apdu::iso7816::{DirectOffset15, GetResponse, ReadBinary, ReadBinaryOffset};
    let command = ReadBinary {
        class: ApduClass::Plain,
        offset: ReadBinaryOffset::Direct(DirectOffset15::try_new(u16::from(ZERO)).expect("offset")),
        le: TEST_LE,
    }
    .into_apdu();
    let mut h = Host::default();
    h.replies
        .push_back(Ok(data_frame(ZERO, &[ONE, SW_MORE, TWO])));
    h.replies
        .push_back(Ok(data_frame(ONE, &[SW_WRONG_LE, ONE])));
    h.replies
        .push_back(Ok(data_frame(TWO, &[TWO, SW_OK, ZERO])));
    let mut t = transport(h, CcidExchangeLevel::ShortApdu, CardProtocol::T0);
    let _ = t.transmit(&command);
    let sent = t
        .host()
        .writes
        .last()
        .expect("write")
        .get(CCID_HEADER_SIZE..)
        .expect("payload");
    let expected = GetResponse {
        class: ApduClass::Plain,
        le: ONE,
    }
    .into_apdu();
    assert!(sent == expected.as_bytes());
}

#[test]
fn t1_tpdu_requires_lowering_or_explicit_rejection() {
    let mut h = Host::default();
    h.replies.push_back(Ok(data_frame(ZERO, &[SW_OK, ZERO])));
    let mut t = transport(h, CcidExchangeLevel::Tpdu, CardProtocol::T1);
    let command = CommandApdu::case_2(header(), TEST_LE);
    let result = t.transmit(&command);
    if let Some(sent) = t.host().writes.first() {
        let payload = sent.get(CCID_HEADER_SIZE..).expect("payload");
        assert!(payload != command.as_bytes());
    } else {
        assert!(result.is_err());
    }
}

#[test]
fn atr2_classified_as_t0_despite_global_interface_bytes() {
    if let Ok(parsed) = refineid_atr::Atr::new(ATR2_GLOBAL_INTERFACE_BYTES) {
        assert_eq!(CardProtocol::from_atr(&parsed), CardProtocol::T0);
    }
}

#[test]
fn connect_rejects_out_of_range_slot() {
    let desc = descriptor(CcidExchangeLevel::ShortApdu);
    let h = Host::default();
    let err = CcidCardTransport::connect(h, &desc, ZERO, ONE, BULK_OUT, BULK_IN).err();
    assert_eq!(
        err,
        Some(CcidError::UnexpectedSlot {
            expected: ZERO,
            actual: ONE,
        })
    );
}

#[test]
fn character_exchange_level_support() {
    let desc = descriptor(CcidExchangeLevel::Character);
    assert_eq!(desc.exchange_level(), CcidExchangeLevel::Character);

    let mut h = Host::default();
    h.replies.push_back(Ok(data_frame(ZERO, &[SW_OK, ZERO])));
    let mut t = transport(h, CcidExchangeLevel::Character, CardProtocol::T0);
    let command = CommandApdu::case_4(header(), &[ONE, TWO], TEST_LE).expect("case 4");
    let res = t.transmit(&command);
    assert!(res.is_ok());

    let h2 = Host::default();
    let mut t2 = transport(h2, CcidExchangeLevel::Character, CardProtocol::T1);
    let res2 = t2.transmit(&command);
    assert_eq!(res2.err(), Some(CcidError::UnsupportedProtocol));
}

#[test]
fn transport_disconnect_and_drop_lifecycle() {
    let mut h = Host::default();
    h.replies
        .push_back(Ok(data_frame(ZERO, &[TS_DIRECT, ZERO])));
    h.replies
        .push_back(Ok(frame(RDR_TO_PC_SLOT_STATUS, ONE, ZERO, ZERO, &[])));
    let desc = descriptor(CcidExchangeLevel::ShortApdu);
    let mut t =
        CcidCardTransport::connect(h, &desc, ZERO, ZERO, BULK_OUT, BULK_IN).expect("connect");
    assert!(t.engine().is_activated());

    t.disconnect().expect("disconnect");
    assert!(!t.engine().is_activated());
}

#[test]
fn transport_drop_while_activated_powers_off_card() {
    let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let replies = std::sync::Arc::new(std::sync::Mutex::new(VecDeque::new()));
    replies
        .lock()
        .expect("replies lock")
        .push_back(Ok(data_frame(ZERO, &[TS_DIRECT, ZERO])));
    replies.lock().expect("replies lock").push_back(Ok(frame(
        RDR_TO_PC_SLOT_STATUS,
        ONE,
        ZERO,
        ZERO,
        &[],
    )));

    let host = SharedHost {
        writes: writes.clone(),
        replies,
    };
    let desc = descriptor(CcidExchangeLevel::ShortApdu);
    {
        let t = CcidCardTransport::connect(host, &desc, ZERO, ZERO, BULK_OUT, BULK_IN)
            .expect("connect");
        assert!(t.engine().is_activated());
    }

    let recorded = writes.lock().expect("writes lock");
    let last_write = recorded.last().expect("recorded power-off write on drop");
    assert_eq!(last_write.first().copied(), Some(PC_TO_RDR_ICC_POWER_OFF));
}
