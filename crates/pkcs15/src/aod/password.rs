// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Password object domain types: `PasswordFlags`, `PasswordLengthRange`,
//! and `PasswordObject`.

use crate::directory::{ObjectIdentifier, bit_string_flag, validate_bit_string};

/// Bit positions in ISO/IEC 7816-15 / PKCS#15 v1.1 section 6.8.1
/// `PasswordFlags`.
const PWD_FLAG_CASE_SENSITIVE_BIT: usize = 0;
const PWD_FLAG_LOCAL_BIT: usize = 1;
const PWD_FLAG_INITIALIZED_BIT: usize = 4;
const PWD_FLAG_NEEDS_PADDING_BIT: usize = 5;
const PWD_FLAG_UNBLOCKING_PASSWORD_BIT: usize = 6;
const PWD_FLAG_EXCHANGE_REF_DATA_BIT: usize = 11;

/// Decoded flags from `PasswordAttributes.pwdFlags` (PKCS#15 v1.1
/// section 6.8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordFlags {
    case_sensitive: bool,
    local: bool,
    initialized: bool,
    needs_padding: bool,
    unblocking_password: bool,
    exchange_ref_data: bool,
}

impl PasswordFlags {
    pub(super) fn parse_bit_string(content: &[u8]) -> Option<Self> {
        let (unused, octets) = validate_bit_string(content)?;
        Some(Self {
            case_sensitive: bit_string_flag(unused, octets, PWD_FLAG_CASE_SENSITIVE_BIT),
            local: bit_string_flag(unused, octets, PWD_FLAG_LOCAL_BIT),
            initialized: bit_string_flag(unused, octets, PWD_FLAG_INITIALIZED_BIT),
            needs_padding: bit_string_flag(unused, octets, PWD_FLAG_NEEDS_PADDING_BIT),
            unblocking_password: bit_string_flag(unused, octets, PWD_FLAG_UNBLOCKING_PASSWORD_BIT),
            exchange_ref_data: bit_string_flag(unused, octets, PWD_FLAG_EXCHANGE_REF_DATA_BIT),
        })
    }

    /// Bit 0 (`case-sensitive`).
    #[must_use]
    pub const fn case_sensitive(self) -> bool {
        self.case_sensitive
    }

    /// Bit 1 (`local`).
    #[must_use]
    pub const fn local(self) -> bool {
        self.local
    }

    /// Bit 4 (`initialized`).
    #[must_use]
    pub const fn initialized(self) -> bool {
        self.initialized
    }

    /// Bit 5 (`needs-padding`): the card expects credentials to be
    /// right-padded to `storedLength` with `padChar`.
    #[must_use]
    pub const fn needs_padding(self) -> bool {
        self.needs_padding
    }

    /// Bit 6 (`unblockingPassword`): distinguishes a PUK from a PIN.
    #[must_use]
    pub const fn unblocking_password(self) -> bool {
        self.unblocking_password
    }

    /// Bit 11 (`exchangeRefData`).
    #[must_use]
    pub const fn exchange_ref_data(self) -> bool {
        self.exchange_ref_data
    }
}

/// The shortest and longest value a credential accepts, in digits.
///
/// The predicate is `1 <= min <= max`: an empty credential has no
/// meaning and a range whose minimum exceeds its maximum admits nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordLengthRange {
    min: u8,
    max: u8,
}

impl PasswordLengthRange {
    /// A range from `min` to `max` digits, or `None` unless
    /// `1 <= min <= max`.
    #[must_use]
    pub const fn new(min: u8, max: u8) -> Option<Self> {
        if min == 0 || min > max {
            return None;
        }
        Some(Self { min, max })
    }

    /// Shortest accepted value, in digits.
    #[must_use]
    pub const fn min(self) -> usize {
        self.min as usize
    }

    /// Longest accepted value, in digits.
    #[must_use]
    pub const fn max(self) -> usize {
        self.max as usize
    }

    /// Whether a value of `digit_count` digits lies in the range.
    #[must_use]
    pub const fn contains(self, digit_count: usize) -> bool {
        digit_count >= self.min() && digit_count <= self.max()
    }

    /// The digit counts both ranges accept, or `None` when they share
    /// none.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Option<Self> {
        let min = if self.min > other.min {
            self.min
        } else {
            other.min
        };
        let max = if self.max < other.max {
            self.max
        } else {
            other.max
        };
        Self::new(min, max)
    }
}

/// One password object from EF.AOD: its `authId` links, flags, wire
/// reference, accepted digit-length range, stored length, and optional
/// pad octet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordObject {
    pub(super) auth_id: Option<ObjectIdentifier>,
    pub(super) protecting_auth_id: Option<ObjectIdentifier>,
    pub(super) flags: PasswordFlags,
    pub(super) reference: u8,
    pub(super) lengths: PasswordLengthRange,
    pub(super) stored_length: u8,
    pub(super) pad_char: Option<u8>,
}

impl PasswordObject {
    /// `CommonAuthenticationObjectAttributes.authId`, when present:
    /// the identifier that private keys in EF.PrKDF reference in their
    /// `CommonObjectAttributes.authId`.
    #[must_use]
    pub const fn auth_id(&self) -> Option<&ObjectIdentifier> {
        self.auth_id.as_ref()
    }

    /// `CommonObjectAttributes.authId`, when present: the identifier of
    /// the authentication object (typically the PUK) that unblocks this
    /// password object.
    #[must_use]
    pub const fn protecting_auth_id(&self) -> Option<&ObjectIdentifier> {
        self.protecting_auth_id.as_ref()
    }

    /// Decoded `PasswordFlags` (`pwdFlags`).
    #[must_use]
    pub const fn flags(&self) -> PasswordFlags {
        self.flags
    }

    /// `pwdReference` as the card lists it.
    #[must_use]
    pub const fn reference(&self) -> u8 {
        self.reference
    }

    /// The accepted length range: `minLength` to `maxLength`, or to
    /// `storedLength` when `maxLength` is absent.
    #[must_use]
    pub const fn lengths(&self) -> PasswordLengthRange {
        self.lengths
    }

    /// `storedLength`: the block width a padded card compares.
    #[must_use]
    pub const fn stored_length(&self) -> u8 {
        self.stored_length
    }

    /// `padChar`: the single padding octet published by the card, when
    /// present.
    #[must_use]
    pub const fn pad_char(&self) -> Option<u8> {
        self.pad_char
    }
}
