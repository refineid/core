// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

use zeroize::Zeroize;

use super::error::BleSarError;
use super::header::{
    BLE_SAR_MINIMUM_NON_FINAL_PAYLOAD, BLE_SAR_REASSEMBLY_TIMEOUT_MS, FragmentFlags,
    FragmentSequence, MessageLength, ParsedFragment,
};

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
        let message = core::mem::take(&mut self.buffer);
        self.reset();
        Ok(Some(message))
    }
}
