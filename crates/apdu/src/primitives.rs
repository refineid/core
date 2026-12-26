// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared APDU primitives used across protocol crates.
//!
//! Every byte sequence crossing the card boundary gets a typed container
//! that names its role and validates its constraints at construction.
//! Encoding into the wire byte stream happens at each typed command's
//! serialisation boundary; this module is the type layer, not the encoder.

use core::fmt;

/// ISO 7816-4 application identifier.
///
/// Per ISO 7816-5 an AID is five to sixteen bytes. SELECT-by-AID commands
/// pass the AID in the data field; this type captures the length
/// constraint at construction so a malformed AID never reaches the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aid {
    /// AID bytes; the constructor guarantees the ISO 7816-5 length range.
    bytes: Vec<u8>,
}

/// Error returned by [`Aid::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AidError {
    /// The candidate length is outside the ISO 7816-5 range.
    LengthOutOfRange {
        /// Length of the rejected input in bytes.
        got: usize,
    },
}

impl Aid {
    /// Minimum AID length in bytes, per ISO 7816-5.
    pub const MIN_LENGTH: usize = 5;
    /// Maximum AID length in bytes, per ISO 7816-5.
    pub const MAX_LENGTH: usize = 16;

    /// Construct from a byte vector, validating the ISO 7816-5 length
    /// range.
    ///
    /// # Errors
    ///
    /// [`AidError::LengthOutOfRange`] when the length is outside
    /// [`Aid::MIN_LENGTH`] through [`Aid::MAX_LENGTH`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, AidError> {
        if bytes.len() < Self::MIN_LENGTH || bytes.len() > Self::MAX_LENGTH {
            return Err(AidError::LengthOutOfRange { got: bytes.len() });
        }
        Ok(Self { bytes })
    }

    /// Construct from a borrowed slice; copies into an owned buffer.
    ///
    /// # Errors
    ///
    /// See [`Aid::new`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self, AidError> {
        Self::new(bytes.to_vec())
    }

    /// Borrow the underlying AID bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Length of the AID in bytes; within the ISO 7816-5 range by
    /// constructor invariant.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `false` by constructor invariant; retained for idiomatic pairing
    /// with [`Aid::len`].
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Display for Aid {
    /// Render as colon-grouped uppercase hexadecimal for diagnostics.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for byte in &self.bytes {
            if first {
                first = false;
            } else {
                f.write_str(":")?;
            }
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Display for AidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthOutOfRange { got } => write!(
                f,
                "AID length {got} outside the ISO 7816-5 range of {min} to {max} bytes",
                min = Aid::MIN_LENGTH,
                max = Aid::MAX_LENGTH,
            ),
        }
    }
}

impl core::error::Error for AidError {}

/// ISO 7816-4 short file identifier.
///
/// A five-bit value from one to thirty, encoded into P1 of the SFI-form
/// READ BINARY with the selection flag set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sfi(u8);

/// Error returned by [`Sfi::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfiError {
    /// The value was zero or above [`Sfi::MAX`].
    OutOfRange {
        /// The rejected value.
        got: u8,
    },
}

impl Sfi {
    /// Largest short file identifier, per ISO 7816-4 section 5.3.1.1.
    pub const MAX: u8 = 30;
    /// P1 flag bit selecting SFI-form addressing in READ BINARY, per the
    /// FINEID S1 v4.2 section 3.4.2 coding table.
    const SHORT_FORM_FLAG: u8 = 0x80;

    /// Construct a validated short file identifier.
    ///
    /// # Errors
    ///
    /// [`SfiError::OutOfRange`] when the value is zero or above
    /// [`Sfi::MAX`].
    pub const fn new(value: u8) -> Result<Self, SfiError> {
        if value == 0 || value > Self::MAX {
            return Err(SfiError::OutOfRange { got: value });
        }
        Ok(Self(value))
    }

    /// Construct a validated short file identifier in constant context,
    /// failing compilation (or panicking at runtime) if outside
    /// `1..=Sfi::MAX` (ISO/IEC 7816-4 section 5.3.1.1).
    ///
    /// Prefer [`Sfi::new`] for runtime values.
    #[must_use]
    pub const fn const_new(value: u8) -> Self {
        assert!(value >= 1 && value <= Self::MAX);
        Self(value)
    }

    /// Encode as the P1 byte of an SFI-form READ BINARY: the selection
    /// flag with the identifier in the low bits.
    #[must_use]
    pub const fn as_p1_short_form(self) -> u8 {
        Self::SHORT_FORM_FLAG | self.0
    }

    /// The raw identifier value; within range by constructor invariant.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl fmt::Display for Sfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SFI {}", self.0)
    }
}

impl fmt::Display for SfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { got } => {
                write!(
                    f,
                    "SFI {got} outside the ISO 7816-4 range of 1 to {}",
                    Sfi::MAX
                )
            }
        }
    }
}

impl core::error::Error for SfiError {}

/// Two-byte ISO 7816-4 section 5.3.1.1 file identifier.
///
/// EF, DF, and MF identifiers are exactly two bytes on the wire; the
/// owned array carries the length contract at the type level. Well-known
/// identifiers belong to the protocol crate that reads the file; only the
/// Master File identifier is universal enough to live here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId([u8; FileId::LENGTH]);

impl FileId {
    /// Wire length of every file identifier, in bytes.
    pub const LENGTH: usize = 2;

    /// File identifier of the Master File, reserved by ISO 7816-4
    /// section 8.2.1.1.
    pub const MF: Self = Self::from_u16(0x3F00);

    /// EF.CardAccess under the master file (BSI TR-03110-3 table 2).
    pub const CARD_ACCESS: Self = Self::from_u16(0x011C);

    /// Wrap the two wire bytes.
    #[must_use]
    pub const fn new(bytes: [u8; Self::LENGTH]) -> Self {
        Self(bytes)
    }

    /// Build a file identifier from the single 16-bit value it names, so a
    /// well-known identifier reads as the number the specification prints
    /// (for example the EF.4331 certificate file) rather than a pair of
    /// wire bytes. The value is stored big-endian, as it travels on the
    /// wire.
    #[must_use]
    pub const fn from_u16(id: u16) -> Self {
        Self(id.to_be_bytes())
    }

    /// Borrow the two wire bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LENGTH] {
        &self.0
    }
}

#[cfg(test)]
mod tests;
