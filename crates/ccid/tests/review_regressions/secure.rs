// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::common::{
    BULK_IN, BULK_OUT, BYTE_STEP, Host, NOW, ONE, PIN_VERIFY_INS, REDACTED_PAYLOAD_LEN, SW_OK,
    SYNTHETIC_ERROR_CODE, TS_DIRECT, ZERO, data_frame, descriptor_with_pin_support, engine, frame,
    start, transport,
};
use refineid_ccid::codec::{PC_TO_RDR_SECURE, RDR_TO_PC_DATA_BLOCK};
use refineid_ccid::descriptor::{CcidExchangeLevel, PIN_SUPPORT_VERIFY};
use refineid_ccid::{
    Action, CardProtocol, CcidCardTransport, CcidEngine, CcidError, ConnectionGen, InputEvent,
    IoCompletion, Operation, OperationResult, SlotIndex, UsbInterface,
};

#[test]
fn pso_decipher_response_debug_redacted() {
    let result = OperationResult::TransferBlock(vec![SYNTHETIC_ERROR_CODE; REDACTED_PAYLOAD_LEN]);
    let debug_str = format!("{result:?}");
    assert!(debug_str.contains("[redacted]"));
    assert!(!debug_str.contains(&format!("{SYNTHETIC_ERROR_CODE:x}")));

    let io = IoCompletion::BulkIn(vec![SYNTHETIC_ERROR_CODE; REDACTED_PAYLOAD_LEN]);
    let io_debug = format!("{io:?}");
    assert!(io_debug.contains("[redacted]"));
    assert!(!io_debug.contains(&format!("{SYNTHETIC_ERROR_CODE:x}")));
}

#[test]
fn secure_pin_operation_and_debug_redaction() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let pin_template = vec![ZERO, PIN_VERIFY_INS, ZERO, ONE, ZERO];
    let op = Operation::secure(pin_template);
    let op_debug = format!("{op:?}");
    assert!(op_debug.contains("[redacted]"));
    assert!(!op_debug.contains(&format!("{PIN_VERIFY_INS}")));

    let t = start(&mut e, op);
    let (seq, bulk_out) = t
        .actions
        .iter()
        .find_map(|a| match a {
            Action::SubmitBulkOut { seq, data } => Some((*seq, data.clone())),
            _ => None,
        })
        .expect("bulk out");
    assert_eq!(bulk_out.first().copied(), Some(PC_TO_RDR_SECURE));

    let _ = e.step(
        NOW,
        InputEvent::IoCompleted(IoCompletion::BulkOut {
            transferred: bulk_out.len(),
        }),
    );
    let resp = frame(RDR_TO_PC_DATA_BLOCK, seq, ZERO, ZERO, &[SW_OK, ZERO]);
    let t_complete = e.step(NOW, InputEvent::IoCompleted(IoCompletion::BulkIn(resp)));

    let completed_op = t_complete
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Complete {
                result: Ok(res), ..
            } => Some(res.clone()),
            _ => None,
        })
        .expect("complete");
    let res_debug = format!("{completed_op:?}");
    assert!(res_debug.contains("[redacted]"));
    assert!(matches!(completed_op, OperationResult::Secure(_)));
}

#[test]
fn secure_direct_requires_pin_support_capability() {
    let h = Host::default();
    let mut t = transport(h, CcidExchangeLevel::ShortApdu, CardProtocol::T0);
    let pin_template = [ZERO, PIN_VERIFY_INS, ZERO, ONE, ZERO];
    let err = t.secure_direct(&pin_template).err();
    assert_eq!(err, Some(CcidError::UnsupportedProtocol));
}

#[test]
fn secure_direct_succeeds_with_pin_support() {
    let mut h = Host::default();
    h.replies.push_back(Ok(data_frame(ZERO, &[SW_OK, ZERO])));
    let desc = descriptor_with_pin_support(CcidExchangeLevel::ShortApdu, PIN_SUPPORT_VERIFY);
    let mut e = CcidEngine::new(
        UsbInterface::new(ZERO),
        SlotIndex::PRIMARY,
        ConnectionGen::INITIAL,
        &desc,
    );
    e.set_activated(true);
    let atr = refineid_atr::Atr::new([TS_DIRECT, ZERO]).expect("valid test atr");
    let mut t =
        CcidCardTransport::from_existing(h, e, desc, BULK_OUT, BULK_IN, atr, CardProtocol::T0);
    let pin_template = [ZERO, PIN_VERIFY_INS, ZERO, ONE, ZERO];
    let res = t
        .secure_direct(&pin_template)
        .expect("secure direct response");
    assert_eq!(res.sw1, SW_OK);
    assert_eq!(res.sw2, ZERO);
    assert!(res.body.is_empty());
}

#[test]
fn oversized_secure_operation_rejected() {
    let mut e = engine(CcidExchangeLevel::ShortApdu);
    let oversized_data = vec![ZERO; e.max_payload_length() + BYTE_STEP];
    let op = Operation::secure(oversized_data);
    let t = start(&mut e, op);
    assert!(t.actions.iter().any(|a| matches!(
        a,
        Action::Complete {
            result: Err(CcidError::ApduTooLong),
            ..
        }
    )));
}
