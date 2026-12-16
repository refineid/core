// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Error types returned while parsing an ATR or decoding its
//! compact-TLV historical bytes.

use core::fmt;

#[cfg(doc)]
use crate::Atr;
use crate::{ATR_MAX_LEN, ATR_MIN_LEN};

/// Error decoding ISO 7816-4 compact-TLV historical bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactTlvError {
    /// A compact-TLV entry declared more value octets than remain.
    Truncated {
        /// Byte offset of the truncated entry header within the historical bytes.
        offset: usize,
        /// Value length declared in the low nibble of the header.
        declared_len: usize,
        /// Remaining octets available after the header.
        remaining: usize,
    },
}

impl fmt::Display for CompactTlvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated {
                offset,
                declared_len,
                remaining,
            } => write!(
                f,
                "ATR compact-TLV truncated at offset {offset}: declared {declared_len} bytes, only {remaining} remain"
            ),
        }
    }
}

impl core::error::Error for CompactTlvError {}

/// Errors returned by [`Atr::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtrError {
    /// Input was shorter than [`ATR_MIN_LEN`] (TS + T0 = 2).
    TooShort {
        /// Length of the rejected input in bytes.
        got: usize,
    },
    /// Input was longer than [`ATR_MAX_LEN`] (33 bytes).
    TooLong {
        /// Length of the rejected input in bytes.
        got: usize,
    },
    /// TS byte wasn't `3Bh` direct or `3Fh` inverse.
    InvalidConvention {
        /// The offending TS byte.
        got: u8,
    },
    /// Interface byte chain referenced bytes past the end of
    /// the buffer.
    TruncatedAtInterfaceBytes,
    /// K historical bytes referenced past the end of the
    /// buffer.
    TruncatedAtHistoricalBytes,
    /// TCK was required (a non-T=0 protocol indicator was seen)
    /// but the buffer ended before TCK.
    MissingTck,
    /// The TCK check character did not match the XOR of T0 through
    /// the last historical byte (ISO 7816-3 §8.2.5): the ATR is
    /// corrupt.
    TckMismatch {
        /// The check character the bytes imply.
        expected: u8,
        /// The check character the buffer carried.
        got: u8,
    },
    /// The buffer carried extra bytes after TCK / the last
    /// historical byte.
    TrailingBytes {
        /// Byte position where the parse expected the ATR to
        /// end.
        expected_end: usize,
        /// Actual buffer length.
        got: usize,
    },
}

impl fmt::Display for AtrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { got } => write!(
                f,
                "ATR too short: got {got} bytes, ISO 7816-3 §8.1 requires at least {ATR_MIN_LEN}"
            ),
            Self::TooLong { got } => write!(
                f,
                "ATR too long: got {got} bytes, ISO 7816-3 §8.1 caps at {ATR_MAX_LEN}"
            ),
            Self::InvalidConvention { got } => write!(
                f,
                "ATR TS byte {got:#04X} is neither 3Bh (direct) nor 3Fh (inverse)"
            ),
            Self::TruncatedAtInterfaceBytes => {
                write!(f, "ATR truncated: interface byte chain extends past buffer")
            }
            Self::TruncatedAtHistoricalBytes => {
                write!(f, "ATR truncated: K historical bytes extend past buffer")
            }
            Self::MissingTck => write!(
                f,
                "ATR missing TCK: a non-T=0 protocol was indicated but TCK byte is absent"
            ),
            Self::TckMismatch { expected, got } => write!(
                f,
                "ATR TCK mismatch: check character is {got:#04X}, bytes imply {expected:#04X}"
            ),
            Self::TrailingBytes { expected_end, got } => {
                write!(
                    f,
                    "ATR has trailing bytes: expected to end at byte {expected_end}, buffer is {got} bytes"
                )
            }
        }
    }
}

impl core::error::Error for AtrError {}
