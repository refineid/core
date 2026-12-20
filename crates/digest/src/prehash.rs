// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! External unvalidated digest border and validated unnamed prehashes.
//!
//! - [`UnvalidatedDigest`]: external precomputed digest octets at an FFI,
//!   PKCS#11, ASN.1, or wire-decoding boundary.
//! - [`UnnamedDigest`]: a precomputed digest of a registered SHA-2 byte
//!   length whose hash algorithm was not named by the caller.
//! - [`EcdsaPrehash`]: a borrowed, validated non-empty, non-degenerate
//!   precomputed digest of unnamed hash algorithm, ready for curve-specific
//!   ECDSA signing conversion (NIST FIPS 186-5 section 6.4 step 3) without
//!   copying or heap-allocating arbitrarily long caller inputs.
//! - [`EcdsaVerifyPrehash`]: a borrowed, validated non-empty precomputed
//!   digest of unnamed hash algorithm for ECDSA signature verification
//!   (NIST FIPS 186-5 section 6.4.2), without signing-only sentinel refusal.

use crate::sha2_digest::{DigestLength, UnsupportedDigestLength};
use crate::{SHA224_LEN, SHA256_LEN, SHA384_LEN, SHA512_LEN};

/// Byte value of the all-zero degenerate sentinel (uninitialized / zeroed buffer).
const SENTINEL_ZERO_BYTE: u8 = 0x00;
/// Byte value of the unit degenerate sentinel (big-endian or little-endian integer 1).
const SENTINEL_ONE_BYTE: u8 = 0x01;
/// Byte value of the all-ones degenerate sentinel (erased-flash / two's-complement -1 fill).
const SENTINEL_ALL_ONES_BYTE: u8 = 0xFF;

/// External precomputed digest octets that have not yet been validated
/// against a named algorithm, a registered length, or degeneracy rules.
///
/// Use this type at FFI, PKCS#11, ASN.1, and wire-decoding boundaries so
/// raw byte slices do not enter domain constructors anonymously.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnvalidatedDigest<'a>(&'a [u8]);

impl<'a> UnvalidatedDigest<'a> {
    /// Wrap unvalidated precomputed digest octets arriving from an
    /// external boundary.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Borrow the unvalidated octets.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Length of the unvalidated octets in bytes.
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.len()
    }

    /// Whether the unvalidated input is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// Whether the octets equal a degenerate sentinel (all-zero, all-ones,
    /// big-endian 1, or little-endian 1).
    ///
    /// Empty slices are not classified as degenerate by this predicate;
    /// callers that reject empty inputs check [`Self::is_empty`] separately.
    #[must_use]
    pub fn is_degenerate(self) -> bool {
        is_degenerate_octets(self.0)
    }
}

/// Returns `true` when `octets` is non-empty and equals one of the
/// degenerate integer sentinels rejected by RefineID signing policy:
/// 0 (all-zero), -1 (all-ones), big-endian 1, or little-endian 1.
///
/// These values are exceptionally unlikely outputs of a real cryptographic
/// hash, whereas a zeroed buffer, erased-flash fill, or off-by-one bug
/// produces them directly.
pub(crate) fn is_degenerate_octets(octets: &[u8]) -> bool {
    if octets.is_empty() {
        return false;
    }
    let all_zero = octets.iter().all(|&byte| byte == SENTINEL_ZERO_BYTE);
    let all_ones = octets.iter().all(|&byte| byte == SENTINEL_ALL_ONES_BYTE);
    let zeros_except_last = octets.split_last().is_some_and(|(&last, head)| {
        last == SENTINEL_ONE_BYTE && head.iter().all(|&byte| byte == SENTINEL_ZERO_BYTE)
    });
    let zeros_except_first = octets.split_first().is_some_and(|(&first, tail)| {
        first == SENTINEL_ONE_BYTE && tail.iter().all(|&byte| byte == SENTINEL_ZERO_BYTE)
    });
    all_zero || all_ones || zeros_except_last || zeros_except_first
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnnamedDigestBytes {
    Bytes28([u8; SHA224_LEN]),
    Bytes32([u8; SHA256_LEN]),
    Bytes48([u8; SHA384_LEN]),
    Bytes64([u8; SHA512_LEN]),
}

/// A precomputed digest whose byte length is registered ([`DigestLength`]),
/// but whose hash algorithm was not named by the caller.
///
/// This type intentionally provides no conversion to [`crate::Sha224`],
/// [`crate::Sha256`], [`crate::Sha384`], [`crate::Sha512`], or
/// [`crate::Sha2Digest`]: byte length alone does not identify a hash
/// algorithm or an elliptic curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnnamedDigest(UnnamedDigestBytes);

impl UnnamedDigest {
    /// Validate that unvalidated digest octets have one of the registered
    /// [`DigestLength`] widths (28, 32, 48, or 64 bytes).
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedDigestLength`] when `input.len()` is not a
    /// registered length.
    pub fn from_unvalidated(input: UnvalidatedDigest<'_>) -> Result<Self, UnsupportedDigestLength> {
        let bytes = input.as_bytes();
        let inner = match DigestLength::from_len(bytes.len())? {
            DigestLength::Bytes28 => {
                let mut out = [0_u8; SHA224_LEN];
                out.copy_from_slice(bytes);
                UnnamedDigestBytes::Bytes28(out)
            }
            DigestLength::Bytes32 => {
                let mut out = [0_u8; SHA256_LEN];
                out.copy_from_slice(bytes);
                UnnamedDigestBytes::Bytes32(out)
            }
            DigestLength::Bytes48 => {
                let mut out = [0_u8; SHA384_LEN];
                out.copy_from_slice(bytes);
                UnnamedDigestBytes::Bytes48(out)
            }
            DigestLength::Bytes64 => {
                let mut out = [0_u8; SHA512_LEN];
                out.copy_from_slice(bytes);
                UnnamedDigestBytes::Bytes64(out)
            }
        };
        Ok(Self(inner))
    }

    /// Return the registered byte length.
    #[must_use]
    pub const fn length(&self) -> DigestLength {
        match self.0 {
            UnnamedDigestBytes::Bytes28(_) => DigestLength::Bytes28,
            UnnamedDigestBytes::Bytes32(_) => DigestLength::Bytes32,
            UnnamedDigestBytes::Bytes48(_) => DigestLength::Bytes48,
            UnnamedDigestBytes::Bytes64(_) => DigestLength::Bytes64,
        }
    }

    /// Borrow the digest octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            UnnamedDigestBytes::Bytes28(bytes) => bytes,
            UnnamedDigestBytes::Bytes32(bytes) => bytes,
            UnnamedDigestBytes::Bytes48(bytes) => bytes,
            UnnamedDigestBytes::Bytes64(bytes) => bytes,
        }
    }

    /// Whether the digest equals a degenerate sentinel (all-zero, all-ones,
    /// big-endian 1, or little-endian 1).
    #[must_use]
    pub fn is_degenerate(self) -> bool {
        is_degenerate_octets(self.as_bytes())
    }
}

/// Error constructing an [`EcdsaPrehash`] from external digest octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaPrehashError {
    /// The input was empty.
    Empty,
    /// The input equaled a degenerate sentinel (all-zero, all-ones,
    /// big-endian 1, or little-endian 1).
    Degenerate,
}

impl core::fmt::Display for EcdsaPrehashError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("ECDSA prehash must not be empty"),
            Self::Degenerate => f.write_str("ECDSA prehash is a degenerate sentinel value"),
        }
    }
}

impl core::error::Error for EcdsaPrehashError {}

/// A borrowed, validated non-empty, non-degenerate precomputed digest whose
/// hash algorithm was not named by the caller (for example PKCS#11
/// `CKM_ECDSA`, PKCS#11 v3.2 section 6.3.6).
///
/// Borrowing avoids unbounded heap allocations on large caller-provided
/// digests prior to curve-specific ECDSA integer conversion (NIST FIPS
/// 186-5 section 6.4 step 3). This type never names a hash algorithm and
/// never implies an elliptic curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaPrehash<'a>(&'a [u8]);

impl<'a> EcdsaPrehash<'a> {
    /// Validate unvalidated precomputed digest octets as a non-empty,
    /// non-degenerate ECDSA prehash.
    ///
    /// # Errors
    ///
    /// Returns [`EcdsaPrehashError::Empty`] if `input` is empty, or
    /// [`EcdsaPrehashError::Degenerate`] if `input` is a degenerate
    /// sentinel (all-zero, all-ones, big-endian 1, or little-endian 1).
    pub fn from_unvalidated(input: UnvalidatedDigest<'a>) -> Result<Self, EcdsaPrehashError> {
        if input.is_empty() {
            return Err(EcdsaPrehashError::Empty);
        }
        if input.is_degenerate() {
            return Err(EcdsaPrehashError::Degenerate);
        }
        Ok(Self(input.as_bytes()))
    }

    /// Validate a length-checked [`UnnamedDigest`] against the degenerate
    /// sentinel rules for ECDSA prehash signing.
    ///
    /// # Errors
    ///
    /// Returns [`EcdsaPrehashError::Degenerate`] if `digest` is a degenerate
    /// sentinel.
    pub fn from_unnamed(digest: &'a UnnamedDigest) -> Result<Self, EcdsaPrehashError> {
        if digest.is_degenerate() {
            return Err(EcdsaPrehashError::Degenerate);
        }
        Ok(Self(digest.as_bytes()))
    }

    /// Borrow the validated prehash octets.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Length of the prehash in bytes (always non-zero).
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.len()
    }

    /// Always `false`: [`EcdsaPrehash`] is guaranteed non-empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

/// Error constructing an [`EcdsaVerifyPrehash`] from an empty input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmptyPrehash;

impl core::fmt::Display for EmptyPrehash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ECDSA verification prehash must not be empty")
    }
}

impl core::error::Error for EmptyPrehash {}

/// A borrowed, validated non-empty precomputed digest of unnamed hash
/// algorithm for ECDSA signature verification (NIST FIPS 186-5 section
/// 6.4.2).
///
/// Unlike [`EcdsaPrehash`], this type does not impose signing-only
/// degenerate-sentinel refusal: refusing to *create* a new signature over a
/// sentinel value and *verifying* an existing signature over that digest are
/// distinct policies. This type never names a hash algorithm and never
/// implies an elliptic curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaVerifyPrehash<'a>(&'a [u8]);

impl<'a> EcdsaVerifyPrehash<'a> {
    /// Validate unvalidated precomputed digest octets as a non-empty ECDSA
    /// verification prehash.
    ///
    /// # Errors
    ///
    /// Returns [`EmptyPrehash`] if `input` is empty.
    pub const fn from_unvalidated(input: UnvalidatedDigest<'a>) -> Result<Self, EmptyPrehash> {
        if input.is_empty() {
            return Err(EmptyPrehash);
        }
        Ok(Self(input.as_bytes()))
    }

    /// Borrow the validated prehash octets.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Length of the prehash in bytes (always non-zero).
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.len()
    }

    /// Always `false`: [`EcdsaVerifyPrehash`] is guaranteed non-empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> From<EcdsaPrehash<'a>> for EcdsaVerifyPrehash<'a> {
    fn from(prehash: EcdsaPrehash<'a>) -> Self {
        Self(prehash.as_bytes())
    }
}

#[cfg(test)]
mod tests;
