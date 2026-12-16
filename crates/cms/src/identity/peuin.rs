// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Finnish PEUIN (`SATU` / `FINUID`) certificate serial number type.

use core::fmt;
use core::ops::Deref;

/// Total ASCII length of a Finnish PEUIN / SATU identifier (8 digits + 1
/// checksum).
pub const PEUIN_LEN: usize = 9;
/// Number of leading ASCII digit positions in a PEUIN.
const PEUIN_DIGITS_LEN: usize = 8;
/// Zero-based index of the alphanumeric checksum character in a PEUIN.
const PEUIN_CHECKSUM_INDEX: usize = 8;

/// Personal Electronic Unique Identification Number (DVV `SATU` / `FINUID`)
/// from a certificate's `serialNumber` DN attribute (OID `2.5.4.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Peuin([u8; PEUIN_LEN]);

/// Construction errors emitted by [`Peuin::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeuinError {
    /// Input was not exactly [`PEUIN_LEN`] bytes (8 ASCII digits + 1 checksum).
    WrongLength {
        /// Number of bytes given.
        got: usize,
    },
    /// One of the leading digit positions was not an ASCII digit.
    NonDigit {
        /// Zero-based byte offset where the non-digit was encountered.
        at: usize,
        /// The offending byte value.
        byte: u8,
    },
    /// The checksum character at the final position was not ASCII alphanumeric.
    BadChecksum {
        /// The offending byte value at the checksum position.
        byte: u8,
    },
}

impl fmt::Display for PeuinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength { got } => write!(
                f,
                "PEUIN must be exactly {PEUIN_LEN} characters ({PEUIN_DIGITS_LEN} digits + 1 checksum), got {got}"
            ),
            Self::NonDigit { at, byte } => write!(
                f,
                "PEUIN positions 0..{PEUIN_DIGITS_LEN} must be ASCII digits; non-digit at offset {at}: {byte:#04x}"
            ),
            Self::BadChecksum { byte } => write!(
                f,
                "PEUIN checksum (position {PEUIN_CHECKSUM_INDEX}) must be ASCII alphanumeric; got {byte:#04x}"
            ),
        }
    }
}

impl core::error::Error for PeuinError {}

impl Peuin {
    /// Parse `s` as a PEUIN: 9 ASCII bytes (8 digits followed by 1
    /// alphanumeric checksum character).
    ///
    /// Only the structural shape is enforced; the check character is not
    /// recomputed against the 8-digit body because the issuing certificate
    /// authority is authoritative for the identifier value.
    ///
    /// # Errors
    /// [`PeuinError`] for wrong length, non-digit body character, or
    /// non-alphanumeric checksum character.
    pub fn new(s: &str) -> Result<Self, PeuinError> {
        let bytes = s.as_bytes();
        if bytes.len() != PEUIN_LEN {
            return Err(PeuinError::WrongLength { got: bytes.len() });
        }
        let mut buf = [0_u8; PEUIN_LEN];
        buf.copy_from_slice(bytes);
        for (i, &b) in buf.iter().take(PEUIN_DIGITS_LEN).enumerate() {
            if !b.is_ascii_digit() {
                return Err(PeuinError::NonDigit { at: i, byte: b });
            }
        }
        let checksum_byte = buf[PEUIN_CHECKSUM_INDEX];
        if !checksum_byte.is_ascii_alphanumeric() {
            return Err(PeuinError::BadChecksum {
                byte: checksum_byte,
            });
        }
        Ok(Self(buf))
    }

    /// String view of the PEUIN. Always valid UTF-8.
    ///
    /// # Panics
    /// Never under valid construction.
    #[must_use]
    pub fn as_str(&self) -> &str {
        #[expect(
            clippy::expect_used,
            reason = "Peuin::parse validates every byte is ASCII digits/uppercase/hyphen at construction"
        )]
        core::str::from_utf8(&self.0).expect("Peuin bytes are ASCII by construction")
    }

    /// Borrow the underlying 9-byte array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PEUIN_LEN] {
        &self.0
    }
}

impl Deref for Peuin {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Peuin {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Peuin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<str> for Peuin {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Peuin {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
