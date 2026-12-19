// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO/IEC 14443-4 Answer-To-Select (`ATS`) wrapper type.

use core::fmt;

/// Maximum ATS length per ISO 14443-4.
pub const ATS_MAX_LEN: usize = 254;

/// Answer-To-Select bytes from a contactless (ISO 14443-4) session.
///
/// ATS is not bounded by the ATR length window; ISO 14443-4 allows up
/// to [`ATS_MAX_LEN`] bytes. We still enforce a minimum so an empty
/// value cannot masquerade as a successful ATS read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ats(Vec<u8>);

/// Error returned by [`Ats::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtsError {
    /// Input was zero bytes (ISO 14443-4 requires at least one byte).
    Empty,
    /// Input exceeded the ISO 14443-4 cap ([`ATS_MAX_LEN`] bytes).
    TooLong {
        /// Length of the rejected input in bytes.
        got: usize,
    },
    /// The leading length byte (`TL`, ISO/IEC 14443-4 section 5.2.2) did
    /// not match the total ATS length.
    LengthMismatch {
        /// Value declared by `TL`.
        declared: u8,
        /// Actual byte length received.
        got: usize,
    },
}

impl fmt::Display for AtsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("ATS cannot be empty"),
            Self::TooLong { got } => write!(
                f,
                "ATS too long: got {got} bytes, ISO 14443-4 caps at {ATS_MAX_LEN}"
            ),
            Self::LengthMismatch { declared, got } => {
                write!(f, "ATS TL byte declares {declared} bytes, got {got}")
            }
        }
    }
}

impl core::error::Error for AtsError {}

impl Ats {
    /// Wrap a byte sequence as an ISO/IEC 14443-4 ATS, validating that
    /// `TL` (the first byte) equals the total byte length.
    ///
    /// # Errors
    /// Returns [`AtsError::Empty`] for zero-length input,
    /// [`AtsError::TooLong`] for more than [`ATS_MAX_LEN`] bytes, or
    /// [`AtsError::LengthMismatch`] when `TL` does not match `bytes.len()`.
    pub fn new(bytes: &[u8]) -> Result<Self, AtsError> {
        let Some(&tl) = bytes.first() else {
            return Err(AtsError::Empty);
        };
        if bytes.len() > ATS_MAX_LEN {
            return Err(AtsError::TooLong { got: bytes.len() });
        }
        if usize::from(tl) != bytes.len() {
            return Err(AtsError::LengthMismatch {
                declared: tl,
                got: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Borrow the underlying ATS byte sequence (TL + per-protocol
    /// interface bytes + historical bytes).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Ats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}
