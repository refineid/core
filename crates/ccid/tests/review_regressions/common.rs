// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::{ApduClass, CommandHeader};
use refineid_ccid::codec::{CARD_STATUS_ACTIVE, CHAIN_COMPLETE, RDR_TO_PC_DATA_BLOCK};
use refineid_ccid::descriptor::{
    AUTOMATIC_PARAMETER_CONFIGURATION, AUTOMATIC_PPS, CCID_FUNCTIONAL_DESCRIPTOR_LENGTH,
    CcidExchangeLevel, CcidFunctionalDescriptor, FEATURES_OFFSET, MAX_BUSY_SLOTS_OFFSET,
    MAXIMUM_MESSAGE_LENGTH_OFFSET, MINIMUM_SHORT_APDU_MESSAGE_LENGTH, PIN_SUPPORT_OFFSET,
};
use refineid_ccid::{
    Action, CardProtocol, CcidCardTransport, CcidEngine, CcidError, CcidIoError, ConnectionGen,
    DurationMs, InputEvent, MonotonicTime, Operation, OperationId, SlotIndex, Transition,
    UsbHostTransport, UsbInterface,
};
use std::collections::VecDeque;

pub const ZERO: u8 = 0;
pub const ONE: u8 = 1;
pub const TWO: u8 = 2;
pub const DWORD_SIZE: usize = 4;
pub const OP_A: OperationId = OperationId::FIRST;
pub const OP_B: OperationId = OP_A.next();
pub const STEP_TICK: DurationMs = DurationMs::from_millis(1);
pub const NOW: MonotonicTime = MonotonicTime::ZERO;
pub const LATER: MonotonicTime = NOW.saturating_add(STEP_TICK);
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
pub const SW_OK: u8 = 0x90;
/// ISO/IEC 7816-4 command header, synthetic fixture field.
pub const SYNTHETIC_INS: u8 = 0xEE;
pub const TEST_LE: u8 = 8;
pub const CHANGED_PRESENT: u8 = 3;
pub const CLASS_INTERFACE_OUT: u8 = 0x21;
pub const ABORT_REQUEST: u8 = 0x01;
pub const BULK_OUT: u8 = 0x02;
pub const BULK_IN: u8 = 0x82;
pub const TS_DIRECT: u8 = 0x3B;
pub const TD_FOLLOWS: u8 = 0x80;
pub const UNKNOWN_PROTOCOL: u8 = 0x7F;
pub const BYTE_STEP: usize = 1;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
pub const SW_MORE: u8 = 0x61;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
pub const SW_WRONG_LE: u8 = 0x6C;
pub const EXTENDED_PAYLOAD_LEN: usize = 300;
pub const SYNTHETIC_ERROR_CODE: u8 = 0x42;
pub const DUMMY_VID: u16 = 0xFFFF;
pub const DUMMY_PID: u16 = 0x0001;
pub const INSERTION_BITS: u8 = 0x03;
pub const REMOVAL_BITS: u8 = 0x02;
pub const CONTINUATION_EXPECTED: u8 = 0x10;
pub const W_LEVEL_OFFSET_START: usize = 8;
pub const W_LEVEL_OFFSET_END: usize = 10;
pub const W_LEVEL_SIZE: usize = 2;
/// ISO/IEC 7816-4 VERIFY.
pub const PIN_VERIFY_INS: u8 = 0x20;
pub const TEST_POLL_TIMEOUT_MS: u32 = 100;
pub const CONTROL_SEQ_SHIFT: u32 = 8;
pub const ABORT_SEQ_OFFSET: usize = 6;
pub const TRUNCATED_BULK_IN_LEN: usize = 5;
pub const REDACTED_PAYLOAD_LEN: usize = 32;
pub const ATR2_GLOBAL_INTERFACE_BYTES: &[u8] =
    &[0x3B, 0x75, 0x13, 0x00, 0x00, 0x9C, 0x02, 0x02, 0x01, 0x02];
pub const EXPECTED_INVALID_DESCRIPTOR_MSG: &str =
    "Invalid CCID descriptor: invalid CCID functional descriptor type: expected 0x21, got 0x42";
const BASE_CCID_DESCRIPTOR: [u8; CCID_FUNCTIONAL_DESCRIPTOR_LENGTH] = [
    54, 0x21, 0x10, 0x01, 0, 0x07, 3, 0, 0, 0, 0xC0, 0x12, 0, 0, 0xC0, 0x12, 0, 0, 0, 0x00, 0x2A,
    0, 0, 0x00, 0x40, 0x05, 0, 0, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 1,
];

pub fn descriptor(level: CcidExchangeLevel) -> CcidFunctionalDescriptor {
    descriptor_with_pin_support(level, ZERO)
}

pub fn descriptor_with_pin_support(
    level: CcidExchangeLevel,
    pin_support: u8,
) -> CcidFunctionalDescriptor {
    let level_bits = match level {
        CcidExchangeLevel::Character => refineid_ccid::descriptor::CHARACTER_EXCHANGE,
        CcidExchangeLevel::Tpdu => refineid_ccid::descriptor::TPDU_EXCHANGE,
        CcidExchangeLevel::ShortApdu => refineid_ccid::descriptor::SHORT_APDU_EXCHANGE,
        CcidExchangeLevel::ShortAndExtendedApdu => {
            refineid_ccid::descriptor::SHORT_AND_EXTENDED_APDU_EXCHANGE
        }
    };
    let mut d = BASE_CCID_DESCRIPTOR;
    let features = level_bits | AUTOMATIC_PARAMETER_CONFIGURATION | AUTOMATIC_PPS;
    d[FEATURES_OFFSET..FEATURES_OFFSET + DWORD_SIZE].copy_from_slice(&features.to_le_bytes());
    let max_len = MINIMUM_SHORT_APDU_MESSAGE_LENGTH as u32;
    d[MAXIMUM_MESSAGE_LENGTH_OFFSET..MAXIMUM_MESSAGE_LENGTH_OFFSET + DWORD_SIZE]
        .copy_from_slice(&max_len.to_le_bytes());
    d[PIN_SUPPORT_OFFSET] = pin_support;
    d[MAX_BUSY_SLOTS_OFFSET] = ONE;
    CcidFunctionalDescriptor::parse_functional_descriptor(&d).expect("valid test descriptor")
}

pub fn engine(level: CcidExchangeLevel) -> CcidEngine {
    let mut e = CcidEngine::new(
        UsbInterface::new(ZERO),
        SlotIndex::PRIMARY,
        ConnectionGen::INITIAL,
        &descriptor(level),
    );
    e.set_activated(true);
    e
}

pub fn start(e: &mut CcidEngine, op: Operation) -> Transition {
    e.step(NOW, InputEvent::Start { id: OP_A, op })
}

pub fn frame(kind: u8, seq: u8, status: u8, parameter: u8, data: &[u8]) -> Vec<u8> {
    let mut f = vec![kind];
    let length = u32::try_from(data.len()).expect("synthetic frame length");
    f.extend_from_slice(&length.to_le_bytes());
    f.extend_from_slice(&[ZERO, seq, status, ZERO, parameter]);
    f.extend_from_slice(data);
    f
}

pub fn data_frame(seq: u8, data: &[u8]) -> Vec<u8> {
    frame(
        RDR_TO_PC_DATA_BLOCK,
        seq,
        CARD_STATUS_ACTIVE,
        CHAIN_COMPLETE,
        data,
    )
}

pub fn completed_ok(t: &Transition) -> bool {
    t.actions
        .iter()
        .any(|a| matches!(a, Action::Complete { result: Ok(_), .. }))
}

#[derive(Default)]
pub struct Host {
    pub writes: Vec<Vec<u8>>,
    pub replies: VecDeque<Result<Vec<u8>, CcidError>>,
    pub controls: Vec<(u8, u8, u16, u16)>,
    pub reject_control: bool,
    pub reject_write: bool,
    pub reads: usize,
}

impl UsbHostTransport for Host {
    fn bulk_out(&mut self, _: u8, data: &[u8], _: u32) -> Result<usize, CcidError> {
        if self.reject_write {
            return Err(CcidError::Io(CcidIoError::SyntheticFailure));
        }
        self.writes.push(data.to_vec());
        Ok(data.len())
    }
    fn bulk_in(&mut self, _: u8, buffer: &mut [u8], _: u32) -> Result<usize, CcidError> {
        self.reads += BYTE_STEP;
        let f = self
            .replies
            .pop_front()
            .ok_or(CcidError::Io(CcidIoError::SyntheticFailure))??;
        let dest = buffer.get_mut(..f.len()).ok_or(CcidError::LengthMismatch)?;
        dest.copy_from_slice(&f);
        Ok(f.len())
    }
    fn control_transfer(
        &mut self,
        kind: u8,
        request: u8,
        value: u16,
        index: u16,
        _: &mut [u8],
        _: u32,
    ) -> Result<usize, CcidError> {
        self.controls.push((kind, request, value, index));
        if self.reject_control {
            Err(CcidError::Io(CcidIoError::SyntheticFailure))
        } else {
            Ok(usize::from(ZERO))
        }
    }
}

pub type SharedWrites = std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>;
pub type SharedReplies = std::sync::Arc<std::sync::Mutex<VecDeque<Result<Vec<u8>, CcidError>>>>;

#[derive(Clone, Default)]
pub struct SharedHost {
    pub writes: SharedWrites,
    pub replies: SharedReplies,
}

impl UsbHostTransport for SharedHost {
    fn bulk_out(&mut self, _: u8, data: &[u8], _: u32) -> Result<usize, CcidError> {
        let mut guard = self.writes.lock().expect("writes mutex lock");
        guard.push(data.to_vec());
        Ok(data.len())
    }
    fn bulk_in(&mut self, _: u8, buffer: &mut [u8], _: u32) -> Result<usize, CcidError> {
        let mut guard = self.replies.lock().expect("replies mutex lock");
        let f = guard
            .pop_front()
            .ok_or(CcidError::Io(CcidIoError::SyntheticFailure))??;
        let dest = buffer.get_mut(..f.len()).ok_or(CcidError::LengthMismatch)?;
        dest.copy_from_slice(&f);
        Ok(f.len())
    }
    fn control_transfer(
        &mut self,
        _: u8,
        _: u8,
        _: u16,
        _: u16,
        _: &mut [u8],
        _: u32,
    ) -> Result<usize, CcidError> {
        Ok(usize::from(ZERO))
    }
}

pub fn transport(
    host: Host,
    level: CcidExchangeLevel,
    protocol: CardProtocol,
) -> CcidCardTransport<Host> {
    let desc = descriptor(level);
    let atr = refineid_atr::Atr::new([TS_DIRECT, ZERO]).expect("valid test atr");
    CcidCardTransport::from_existing(host, engine(level), desc, BULK_OUT, BULK_IN, atr, protocol)
}

pub fn header() -> CommandHeader {
    CommandHeader {
        class: ApduClass::Plain,
        instruction: SYNTHETIC_INS,
        p1: ZERO,
        p2: ZERO,
    }
}
