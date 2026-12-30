// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CardProtocol, CardTransport, CcidCardTransport, CcidError, CcidExchangeLevel,
    CcidFunctionalDescriptor, GetResponse, Operation, TransportOutcome, UsbHostTransport, VecDeque,
};
use crate::codec::{
    CARD_STATUS_ACTIVE, CHAIN_COMPLETE, PC_TO_RDR_ABORT, PC_TO_RDR_ICC_POWER_ON,
    PC_TO_RDR_XFR_BLOCK, RDR_TO_PC_DATA_BLOCK, RDR_TO_PC_SLOT_STATUS,
};
use crate::descriptor::{
    AUTOMATIC_ACTIVATION, AUTOMATIC_PARAMETER_CONFIGURATION, SHORT_APDU_EXCHANGE, TPDU_EXCHANGE,
};
use crate::error::CcidIoError;
use refineid_apdu::command::{
    ApduClass, CommandApdu, CommandHeader, CredentialBody, CredentialCommand,
    UnvalidatedCredentialBlock,
};

mod part_1;
mod protocol;

const TEST_MAX_MSG_LEN: usize = 271;
const TEST_PROTOCOLS_T0_AND_T1: u32 = 3;
/// ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_HEADER_INS: u8 = 0xEE;
/// ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_HEADER_P1: u8 = 0x01;
/// ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_HEADER_P2: u8 = 0x02;

pub(super) struct MockUsbHost {
    pub(super) bulk_out_records: Vec<Vec<u8>>,
    pub(super) bulk_in_replies: VecDeque<Result<Vec<u8>, CcidError>>,
    pub(super) control_transfers: Vec<(u8, u8, u16, u16)>,
}

impl MockUsbHost {
    pub(super) fn new() -> Self {
        Self {
            bulk_out_records: Vec::new(),
            bulk_in_replies: VecDeque::new(),
            control_transfers: Vec::new(),
        }
    }

    pub(super) fn push_reply(&mut self, reply: Result<Vec<u8>, CcidError>) {
        self.bulk_in_replies.push_back(reply);
    }
}

impl UsbHostTransport for MockUsbHost {
    fn bulk_out(
        &mut self,
        _endpoint: u8,
        data: &[u8],
        _timeout_ms: u32,
    ) -> Result<usize, CcidError> {
        self.bulk_out_records.push(data.to_vec());
        Ok(data.len())
    }

    fn bulk_in(
        &mut self,
        _endpoint: u8,
        buffer: &mut [u8],
        _timeout_ms: u32,
    ) -> Result<usize, CcidError> {
        match self.bulk_in_replies.pop_front() {
            Some(Ok(reply)) => {
                let len = reply.len().min(buffer.len());
                buffer[..len].copy_from_slice(&reply[..len]);
                Ok(len)
            }
            Some(Err(e)) => Err(e),
            None => Err(CcidError::Io(CcidIoError::BulkInUnderflow)),
        }
    }

    fn control_transfer(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        _data: &mut [u8],
        _timeout_ms: u32,
    ) -> Result<usize, CcidError> {
        self.control_transfers
            .push((request_type, request, value, index));
        Ok(0)
    }
}

pub(super) fn test_descriptor() -> CcidFunctionalDescriptor {
    CcidFunctionalDescriptor::from_parts_unchecked(
        CcidExchangeLevel::ShortApdu,
        TEST_MAX_MSG_LEN,
        0,
        SHORT_APDU_EXCHANGE | AUTOMATIC_ACTIVATION | AUTOMATIC_PARAMETER_CONFIGURATION,
        TEST_PROTOCOLS_T0_AND_T1,
    )
}

pub(super) fn tpdu_descriptor() -> CcidFunctionalDescriptor {
    CcidFunctionalDescriptor::from_parts_unchecked(
        CcidExchangeLevel::Tpdu,
        TEST_MAX_MSG_LEN,
        0,
        TPDU_EXCHANGE | AUTOMATIC_ACTIVATION | AUTOMATIC_PARAMETER_CONFIGURATION,
        TEST_PROTOCOLS_T0_AND_T1,
    )
}

pub(super) fn mock_data_block_response(seq: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.push(RDR_TO_PC_DATA_BLOCK);
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.push(0); // slot
    f.push(seq);
    f.push(CARD_STATUS_ACTIVE);
    f.push(0); // error
    f.push(CHAIN_COMPLETE);
    f.extend_from_slice(payload);
    f
}

pub(super) fn mock_slot_status_response(seq: u8) -> Vec<u8> {
    let mut f = Vec::new();
    f.push(RDR_TO_PC_SLOT_STATUS);
    f.extend_from_slice(&0_u32.to_le_bytes());
    f.push(0); // slot
    f.push(seq);
    f.push(CARD_STATUS_ACTIVE);
    f.push(0); // error
    f.push(0); // clock running
    f
}

pub(super) fn test_header() -> CommandHeader {
    CommandHeader {
        class: ApduClass::Plain,
        instruction: TEST_HEADER_INS,
        p1: TEST_HEADER_P1,
        p2: TEST_HEADER_P2,
    }
}
