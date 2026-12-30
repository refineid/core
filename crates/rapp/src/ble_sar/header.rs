// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::num::NonZeroU16;

use super::error::BleSarError;

/// Bytes in one fragment header.
pub const BLE_SAR_HEADER_SIZE: usize = 6;
/// The smallest negotiated ATT MTU the profile accepts.
pub const BLE_MINIMUM_ATT_MTU: usize = 512;
/// The fewest payload bytes a FIRST or CONT fragment may carry.
pub const BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD: usize = 64;
/// The first chunk sequence that is out of bounds.
pub const BLE_SAR_SEQUENCE_LIMIT: usize = 1_024;
/// The longest message the 16-bit total length expresses.
pub const BLE_SAR_MAXIMUM_MESSAGE: usize = u16::MAX as usize;
/// How long a frame may take to reassemble after its FIRST fragment.
pub const BLE_SAR_REASSEMBLY_TIMEOUT_MS: u64 = 5_000;

/// The hard cap on any attribute value (Bluetooth Core v5.4, Vol 3, Part F,
/// §3.2.9).
const ATTRIBUTE_VALUE_LIMIT: usize = 512;
/// Bytes the ATT PDU header takes from the MTU.
const ATT_HEADER_SIZE: usize = 3;
/// Largest payload any single BLE SAR fragment can carry.
const BLE_SAR_MAXIMUM_PAYLOAD: usize = ATTRIBUTE_VALUE_LIMIT - BLE_SAR_HEADER_SIZE;
/// Required value of the reserved header byte.
const RESERVED_BYTE_ZERO: u8 = 0;

const OFFSET_TOTAL: usize = 0;
const OFFSET_SEQUENCE: usize = 2;
const OFFSET_FLAGS: usize = 4;
const OFFSET_RESERVED: usize = 5;

const FLAG_FIRST: u8 = 1 << 0;
const FLAG_CONT: u8 = 1 << 1;
const FLAG_LAST: u8 = 1 << 2;
const FLAG_SINGLE: u8 = FLAG_FIRST | FLAG_LAST;
/// Bits 0 to 2; bits 3 to 7 are reserved.
const FLAGS_DEFINED: u8 = FLAG_FIRST | FLAG_CONT | FLAG_LAST;

/// Validated fragment payload capacity in `BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD..=BLE_SAR_MAXIMUM_PAYLOAD`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PayloadCapacity(usize);

impl PayloadCapacity {
    pub(super) fn from_att_mtu(
        negotiated_att_mtu: usize,
        platform_value_limit: Option<usize>,
    ) -> Result<Self, BleSarError> {
        if negotiated_att_mtu < BLE_MINIMUM_ATT_MTU {
            return Err(BleSarError::AttMtuTooSmall);
        }
        let mut value_limit = (negotiated_att_mtu - ATT_HEADER_SIZE).min(ATTRIBUTE_VALUE_LIMIT);
        if let Some(limit) = platform_value_limit {
            value_limit = value_limit.min(limit);
        }
        let capacity = value_limit
            .checked_sub(BLE_SAR_HEADER_SIZE)
            .ok_or(BleSarError::InvalidCapacity)?;
        Self::try_from_bytes(capacity)
    }

    pub(super) const fn try_from_bytes(bytes: usize) -> Result<Self, BleSarError> {
        if bytes < BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD || bytes > BLE_SAR_MAXIMUM_PAYLOAD {
            return Err(BleSarError::InvalidCapacity);
        }
        Ok(Self(bytes))
    }

    pub(super) const fn get(self) -> usize {
        self.0
    }
}

/// Validated non-zero 16-bit SAR message length (`1..=BLE_SAR_MAXIMUM_MESSAGE`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct MessageLength(NonZeroU16);

impl MessageLength {
    pub(super) fn try_from_len(len: usize) -> Result<Self, BleSarError> {
        let raw = u16::try_from(len).map_err(|_| BleSarError::InvalidMessageLength)?;
        NonZeroU16::new(raw)
            .map(Self)
            .ok_or(BleSarError::InvalidMessageLength)
    }

    fn from_wire(raw: u16) -> Result<Self, BleSarError> {
        NonZeroU16::new(raw)
            .map(Self)
            .ok_or(BleSarError::ZeroTotalLength)
    }

    pub(super) const fn as_usize(self) -> usize {
        self.0.get() as usize
    }

    const fn to_be_bytes(self) -> [u8; size_of::<u16>()] {
        self.0.get().to_be_bytes()
    }
}

/// Validated fragment sequence number (`0..BLE_SAR_SEQUENCE_LIMIT`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct FragmentSequence(u16);

impl FragmentSequence {
    pub(super) const INITIAL: Self = Self(0);

    pub(super) fn try_from_index(index: usize) -> Result<Self, BleSarError> {
        if index >= BLE_SAR_SEQUENCE_LIMIT {
            return Err(BleSarError::SequenceOutOfBounds);
        }
        let raw = u16::try_from(index).map_err(|_| BleSarError::SequenceOutOfBounds)?;
        Ok(Self(raw))
    }

    pub(super) const fn is_initial(self) -> bool {
        self.0 == Self::INITIAL.0
    }

    pub(super) fn next(self) -> Result<Self, BleSarError> {
        Self::try_from_index(usize::from(self.0) + 1)
    }

    const fn to_be_bytes(self) -> [u8; size_of::<u16>()] {
        self.0.to_be_bytes()
    }
}

/// Validated fragment role encoded in the SAR flags byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FragmentFlags {
    First,
    Cont,
    Last,
    Single,
}

impl FragmentFlags {
    const fn parse(byte: u8) -> Result<Self, BleSarError> {
        match byte {
            FLAG_FIRST => Ok(Self::First),
            FLAG_CONT => Ok(Self::Cont),
            FLAG_LAST => Ok(Self::Last),
            FLAG_SINGLE => Ok(Self::Single),
            _ if byte & !FLAGS_DEFINED == 0 => Err(BleSarError::IllegalFlags),
            _ => Err(BleSarError::ReservedBitsSet),
        }
    }

    const fn to_wire(self) -> u8 {
        match self {
            Self::First => FLAG_FIRST,
            Self::Cont => FLAG_CONT,
            Self::Last => FLAG_LAST,
            Self::Single => FLAG_SINGLE,
        }
    }
}

/// Decoded 6-byte BLE SAR fragment header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct FragmentHeader {
    pub(super) total: MessageLength,
    pub(super) sequence: FragmentSequence,
    pub(super) flags: FragmentFlags,
}

impl FragmentHeader {
    pub(super) fn encode(self, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(BLE_SAR_HEADER_SIZE + payload.len());
        bytes.extend_from_slice(&self.total.to_be_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.push(self.flags.to_wire());
        bytes.push(RESERVED_BYTE_ZERO);
        bytes.extend_from_slice(payload);
        bytes
    }
}

/// Validated incoming BLE SAR fragment split into header and non-empty payload.
pub(super) struct ParsedFragment<'a> {
    pub(super) header: FragmentHeader,
    pub(super) payload: &'a [u8],
}

impl<'a> ParsedFragment<'a> {
    pub(super) fn parse(fragment: &'a [u8], capacity: usize) -> Result<Self, BleSarError> {
        if fragment.len() < BLE_SAR_HEADER_SIZE {
            return Err(BleSarError::HeaderTruncated);
        }
        if fragment[OFFSET_RESERVED] != RESERVED_BYTE_ZERO {
            return Err(BleSarError::ReservedBitsSet);
        }
        let flags = FragmentFlags::parse(fragment[OFFSET_FLAGS])?;
        let payload = &fragment[BLE_SAR_HEADER_SIZE..];
        if payload.is_empty() {
            return Err(BleSarError::EmptyFragment);
        }
        if payload.len() > capacity {
            return Err(BleSarError::FragmentOverCapacity);
        }
        let sequence =
            FragmentSequence::try_from_index(usize::from(read_u16_be(fragment, OFFSET_SEQUENCE)))?;
        let total = MessageLength::from_wire(read_u16_be(fragment, OFFSET_TOTAL))?;
        Ok(Self {
            header: FragmentHeader {
                total,
                sequence,
                flags,
            },
            payload,
        })
    }
}

fn read_u16_be(fragment: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([fragment[offset], fragment[offset + 1]])
}
