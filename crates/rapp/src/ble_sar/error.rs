// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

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
