// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The RAPP BLE segmentation and reassembly framing (RAPP v26.11.8 §5.3).
//!
//! Every message on the Channel Characteristic travels as one or more
//! fragments, each a 6-byte header (total length, chunk sequence, flags,
//! reserved) followed by payload. [`segment`] sends; [`BleSarReassembler`]
//! receives. Neither touches a radio.

use core::fmt;
use core::num::NonZeroU16;

use zeroize::Zeroize;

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

/// A fragment or message the SAR layer refuses.
///
/// Every receive failure is unrecoverable: the reassembly buffer is
/// zeroized and the connection must be dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BleSarError {
    /// The negotiated ATT MTU is below the profile minimum of 512 bytes.
    AttMtuTooSmall,
    /// A fragment carries no payload.
    EmptyFragment,
    /// A FIRST fragment already carries the whole declared total.
    FirstFragmentNotShorterThanTotal,
    /// A FIRST fragment carries fewer than 64 bytes.
    FirstFragmentTooShort,
    /// A fragment carries more payload than the capacity allows.
    FragmentOverCapacity,
    /// Fewer bytes than one SAR header.
    HeaderTruncated,
    /// The flags are not FIRST, CONT, LAST, or SINGLE.
    IllegalFlags,
    /// FIRST or SINGLE arrived while a frame was being reassembled.
    IllegalTransition,
    /// LAST arrived before the declared total was reached.
    IncompleteAtLast,
    /// The payload capacity cannot carry a non-final fragment.
    InvalidCapacity,
    /// The message is empty or longer than the 16-bit total length allows.
    InvalidMessageLength,
    /// A CONT fragment carries fewer than 64 bytes.
    NonFinalFragmentTooShort,
    /// The fragment would take the frame past its declared total.
    Overflow,
    /// The frame did not complete within 5.0 seconds of its FIRST fragment.
    ReassemblyTimeout,
    /// The reserved byte or reserved flag bits are not zero.
    ReservedBitsSet,
    /// The chunk sequence is not the next expected one.
    SequenceMismatch,
    /// The chunk sequence is 1024 or above.
    SequenceOutOfBounds,
    /// A SINGLE fragment's payload differs from its declared total.
    SingleLengthMismatch,
    /// The declared total differs from the one the frame latched.
    TotalLengthChanged,
    /// A frame does not begin with FIRST or SINGLE at sequence zero.
    UnexpectedInitialFragment,
    /// The declared total frame length is zero.
    ZeroTotalLength,
}

impl fmt::Display for BleSarError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl core::error::Error for BleSarError {}

/// Validated fragment payload capacity in `BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD..=BLE_SAR_MAXIMUM_PAYLOAD`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PayloadCapacity(usize);

impl PayloadCapacity {
    fn from_att_mtu(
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

    const fn try_from_bytes(bytes: usize) -> Result<Self, BleSarError> {
        if bytes < BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD || bytes > BLE_SAR_MAXIMUM_PAYLOAD {
            return Err(BleSarError::InvalidCapacity);
        }
        Ok(Self(bytes))
    }

    const fn get(self) -> usize {
        self.0
    }
}

/// Validated non-zero 16-bit SAR message length (`1..=BLE_SAR_MAXIMUM_MESSAGE`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MessageLength(NonZeroU16);

impl MessageLength {
    fn try_from_len(len: usize) -> Result<Self, BleSarError> {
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

    const fn as_usize(self) -> usize {
        self.0.get() as usize
    }

    const fn to_be_bytes(self) -> [u8; 2] {
        self.0.get().to_be_bytes()
    }
}

/// Validated fragment sequence number (`0..BLE_SAR_SEQUENCE_LIMIT`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct FragmentSequence(u16);

impl FragmentSequence {
    const INITIAL: Self = Self(0);

    fn try_from_index(index: usize) -> Result<Self, BleSarError> {
        if index >= BLE_SAR_SEQUENCE_LIMIT {
            return Err(BleSarError::SequenceOutOfBounds);
        }
        let raw = u16::try_from(index).map_err(|_| BleSarError::SequenceOutOfBounds)?;
        Ok(Self(raw))
    }

    const fn is_initial(self) -> bool {
        self.0 == Self::INITIAL.0
    }

    fn next(self) -> Result<Self, BleSarError> {
        Self::try_from_index(usize::from(self.0) + 1)
    }

    const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}

/// Validated fragment role encoded in the SAR flags byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FragmentFlags {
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
struct FragmentHeader {
    total: MessageLength,
    sequence: FragmentSequence,
    flags: FragmentFlags,
}

impl FragmentHeader {
    fn encode(self, payload: &[u8]) -> Vec<u8> {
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
struct ParsedFragment<'a> {
    header: FragmentHeader,
    payload: &'a [u8],
}

impl<'a> ParsedFragment<'a> {
    fn parse(fragment: &'a [u8], capacity: usize) -> Result<Self, BleSarError> {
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

/// The uniform fragment payload capacity,
/// `min(negotiated_att_mtu - 3, 512) - 6`, also bounded by any smaller value
/// limit the platform reports.
///
/// # Errors
/// [`BleSarError::AttMtuTooSmall`] below an MTU of 512, and
/// [`BleSarError::InvalidCapacity`] when the platform limit leaves no room
/// for a non-final fragment.
pub fn payload_capacity(
    negotiated_att_mtu: usize,
    platform_value_limit: Option<usize>,
) -> Result<usize, BleSarError> {
    PayloadCapacity::from_att_mtu(negotiated_att_mtu, platform_value_limit)
        .map(PayloadCapacity::get)
}

/// Split one message into the fragments that carry it, in order.
///
/// A message that fits one fragment travels as SINGLE; a longer one as
/// FIRST, CONT ... and LAST, each non-final fragment filled to capacity.
///
/// # Errors
/// [`BleSarError::InvalidCapacity`] for a capacity outside the profile's
/// range, and [`BleSarError::InvalidMessageLength`] for an empty message or
/// one longer than 65,535 bytes.
pub fn segment(message: &[u8], capacity: usize) -> Result<Vec<Vec<u8>>, BleSarError> {
    let capacity = PayloadCapacity::try_from_bytes(capacity)?;
    let total = MessageLength::try_from_len(message.len())?;
    if message.len() <= capacity.get() {
        let header = FragmentHeader {
            total,
            sequence: FragmentSequence::INITIAL,
            flags: FragmentFlags::Single,
        };
        return Ok(vec![header.encode(message)]);
    }
    let chunks: Vec<&[u8]> = message.chunks(capacity.get()).collect();
    let last_index = chunks.len() - 1;
    let mut fragments = Vec::with_capacity(chunks.len());
    for (index, payload) in chunks.into_iter().enumerate() {
        let flags = match index {
            0 => FragmentFlags::First,
            i if i == last_index => FragmentFlags::Last,
            _ => FragmentFlags::Cont,
        };
        let header = FragmentHeader {
            total,
            sequence: FragmentSequence::try_from_index(index)?,
            flags,
        };
        fragments.push(header.encode(payload));
    }
    Ok(fragments)
}

/// The normative SAR receive state machine for one connection and one
/// direction.
///
/// Fragments must be handed over in arrival order. Any refused fragment
/// zeroizes the buffer and returns the machine to idle; the caller then
/// drops the connection. The clock is the caller's monotonic milliseconds.
#[derive(Default)]
pub struct BleSarReassembler {
    expected_sequence: FragmentSequence,
    expected_total: Option<MessageLength>,
    buffer: Vec<u8>,
    deadline: Option<u64>,
}

impl fmt::Debug for BleSarReassembler {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BleSarReassembler")
            .field("expected_sequence", &self.expected_sequence)
            .field("expected_total", &self.expected_total)
            .finish_non_exhaustive()
    }
}

impl Drop for BleSarReassembler {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

impl BleSarReassembler {
    /// A machine waiting for the first fragment of a frame.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether no frame is being reassembled.
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        self.expected_total.is_none() && self.buffer.is_empty()
    }

    /// Consume one fragment.
    ///
    /// Returns the complete message once its last fragment arrives, or
    /// `None` while more fragments are expected.
    ///
    /// # Errors
    /// [`BleSarError`] for any fragment the specification refuses; the
    /// machine is then idle and zeroized.
    pub fn receive(
        &mut self,
        fragment: &[u8],
        capacity: usize,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, BleSarError> {
        let outcome = self.accept(fragment, capacity, now_ms);
        if outcome.is_err() {
            self.reset();
        }
        outcome
    }

    /// Refuse a frame whose 5.0-second reassembly timer has run out.
    ///
    /// # Errors
    /// [`BleSarError::ReassemblyTimeout`] when a frame is in progress and
    /// its deadline has passed; the machine is then idle.
    pub fn check_timer(&mut self, now_ms: u64) -> Result<(), BleSarError> {
        match self.deadline {
            Some(deadline) if now_ms >= deadline => {
                self.reset();
                Err(BleSarError::ReassemblyTimeout)
            }
            _ => Ok(()),
        }
    }

    /// Zeroize any partial frame and return to idle.
    pub fn reset(&mut self) {
        self.buffer.zeroize();
        self.buffer.clear();
        self.expected_sequence = FragmentSequence::INITIAL;
        self.expected_total = None;
        self.deadline = None;
    }

    fn accept(
        &mut self,
        fragment: &[u8],
        capacity: usize,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, BleSarError> {
        self.check_timer(now_ms)?;
        let parsed = ParsedFragment::parse(fragment, capacity)?;
        if self.is_idle() {
            self.begin(&parsed, now_ms)
        } else {
            self.continue_frame(&parsed)
        }
    }

    fn begin(
        &mut self,
        parsed: &ParsedFragment<'_>,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, BleSarError> {
        if !parsed.header.sequence.is_initial() {
            return Err(BleSarError::UnexpectedInitialFragment);
        }
        match parsed.header.flags {
            FragmentFlags::Single => {
                if parsed.header.total.as_usize() != parsed.payload.len() {
                    return Err(BleSarError::SingleLengthMismatch);
                }
                Ok(Some(parsed.payload.to_vec()))
            }
            FragmentFlags::First => {
                if parsed.payload.len() < BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD {
                    return Err(BleSarError::FirstFragmentTooShort);
                }
                if parsed.payload.len() >= parsed.header.total.as_usize() {
                    return Err(BleSarError::FirstFragmentNotShorterThanTotal);
                }
                self.expected_total = Some(parsed.header.total);
                self.buffer.reserve(parsed.header.total.as_usize());
                self.buffer.extend_from_slice(parsed.payload);
                self.expected_sequence = FragmentSequence::INITIAL.next()?;
                self.deadline = Some(now_ms.saturating_add(BLE_SAR_REASSEMBLY_TIMEOUT_MS));
                Ok(None)
            }
            FragmentFlags::Cont | FragmentFlags::Last => {
                Err(BleSarError::UnexpectedInitialFragment)
            }
        }
    }

    fn continue_frame(
        &mut self,
        parsed: &ParsedFragment<'_>,
    ) -> Result<Option<Vec<u8>>, BleSarError> {
        let is_last = match parsed.header.flags {
            FragmentFlags::Last => true,
            FragmentFlags::Cont => false,
            FragmentFlags::First | FragmentFlags::Single => {
                return Err(BleSarError::IllegalTransition);
            }
        };
        let expected_total = self.expected_total.ok_or(BleSarError::IllegalTransition)?;
        if parsed.header.total != expected_total {
            return Err(BleSarError::TotalLengthChanged);
        }
        if parsed.header.sequence != self.expected_sequence {
            return Err(BleSarError::SequenceMismatch);
        }
        if !is_last && parsed.payload.len() < BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD {
            return Err(BleSarError::NonFinalFragmentTooShort);
        }
        if self.buffer.len() + parsed.payload.len() > expected_total.as_usize() {
            return Err(BleSarError::Overflow);
        }
        self.buffer.extend_from_slice(parsed.payload);
        if !is_last {
            self.expected_sequence = self.expected_sequence.next()?;
            return Ok(None);
        }
        if self.buffer.len() != expected_total.as_usize() {
            return Err(BleSarError::IncompleteAtLast);
        }
        let message = self.buffer.clone();
        self.reset();
        Ok(Some(message))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BLE_MINIMUM_ATT_MTU, BleSarError, BleSarReassembler, FragmentFlags, FragmentHeader,
        FragmentSequence, MessageLength, payload_capacity, segment,
    };

    const BLE_5_MAXIMUM_ATT_MTU: usize = 517;
    const MULTI_FRAGMENT_MESSAGE_LEN: u16 = 1_500;
    const INITIAL_CLOCK_MS: u64 = 0;
    const SAMPLE_SINGLE_BYTE_LEN: usize = 1;
    const SAMPLE_PAYLOAD_BYTE: u8 = 0x09;

    #[test]
    fn segmenting_then_reassembling_returns_the_message() {
        let capacity = payload_capacity(BLE_5_MAXIMUM_ATT_MTU, None).expect("capacity");
        let message: Vec<u8> = (0..MULTI_FRAGMENT_MESSAGE_LEN)
            .map(|value| value.to_le_bytes()[0])
            .collect();
        let mut reassembler = BleSarReassembler::new();
        let mut delivered = None;
        for fragment in segment(&message, capacity).expect("segment") {
            delivered = reassembler
                .receive(&fragment, capacity, INITIAL_CLOCK_MS)
                .expect("fragment accepted");
        }
        assert_eq!(delivered, Some(message));
        assert!(reassembler.is_idle());
    }

    #[test]
    fn a_refused_fragment_leaves_the_machine_idle() {
        let capacity = payload_capacity(BLE_MINIMUM_ATT_MTU, None).expect("capacity");
        let unexpected_cont = FragmentHeader {
            total: MessageLength::try_from_len(SAMPLE_SINGLE_BYTE_LEN).expect("non-zero length"),
            sequence: FragmentSequence::INITIAL,
            flags: FragmentFlags::Cont,
        }
        .encode(&[SAMPLE_PAYLOAD_BYTE]);
        let mut reassembler = BleSarReassembler::new();
        assert_eq!(
            reassembler.receive(&unexpected_cont, capacity, INITIAL_CLOCK_MS),
            Err(BleSarError::UnexpectedInitialFragment)
        );
        assert!(reassembler.is_idle());
    }
}
