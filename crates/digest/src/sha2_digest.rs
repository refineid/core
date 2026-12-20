// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed SHA-2 algorithm/digest enums and registered digest lengths.
//!
//! [`Sha2Alg`] and [`Sha2Digest`] represent digests whose hash algorithm was
//! explicitly named or computed. [`DigestLength`] represents a registered
//! SHA-2 byte length alone, without inferring either a hash algorithm or an
//! elliptic curve.

use crate::prehash::{UnvalidatedDigest, is_degenerate_octets};
use crate::{SHA224_LEN, SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha224, Sha256, Sha384, Sha512};

/// A precomputed digest byte slice did not match the expected algorithm
/// length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestLengthMismatch {
    expected: usize,
    got: usize,
}

impl DigestLengthMismatch {
    pub(crate) const fn new(expected: usize, got: usize) -> Self {
        Self { expected, got }
    }

    /// Expected length in bytes.
    #[must_use]
    pub const fn expected(self) -> usize {
        self.expected
    }

    /// Actual length received in bytes.
    #[must_use]
    pub const fn got(self) -> usize {
        self.got
    }
}

impl core::fmt::Display for DigestLengthMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "digest length mismatch: expected {} bytes, got {}",
            self.expected, self.got
        )
    }
}

impl core::error::Error for DigestLengthMismatch {}

/// A precomputed digest length is not one of the registered [`DigestLength`]
/// widths (28, 32, 48, or 64 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedDigestLength {
    got: usize,
}

impl UnsupportedDigestLength {
    pub(crate) const fn new(got: usize) -> Self {
        Self { got }
    }

    /// Actual length received in bytes.
    #[must_use]
    pub const fn got(self) -> usize {
        self.got
    }
}

impl core::fmt::Display for UnsupportedDigestLength {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "unsupported digest length: {} bytes", self.got)
    }
}

impl core::error::Error for UnsupportedDigestLength {}

/// Registered byte length of a precomputed digest whose hash algorithm was
/// not named by the caller (for example PKCS#11 `CKM_ECDSA`).
///
/// Carries a byte length only, never an inferred hash function and never an
/// elliptic curve: a 48-byte digest may be signed by a P-256 key as well as
/// a P-384 key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestLength {
    /// 28 bytes (FIPS 180-4 SHA-224 output width).
    Bytes28,
    /// 32 bytes (FIPS 180-4 SHA-256 output width).
    Bytes32,
    /// 48 bytes (FIPS 180-4 SHA-384 output width).
    Bytes48,
    /// 64 bytes (FIPS 180-4 SHA-512 output width).
    Bytes64,
}

impl DigestLength {
    /// Classify a raw digest length in bytes.
    ///
    /// # Errors
    ///
    /// Returns [`UnsupportedDigestLength`] when `len` is not one of the
    /// registered digest widths (28, 32, 48, or 64 bytes).
    pub const fn from_len(len: usize) -> Result<Self, UnsupportedDigestLength> {
        match len {
            SHA224_LEN => Ok(Self::Bytes28),
            SHA256_LEN => Ok(Self::Bytes32),
            SHA384_LEN => Ok(Self::Bytes48),
            SHA512_LEN => Ok(Self::Bytes64),
            got => Err(UnsupportedDigestLength::new(got)),
        }
    }

    /// The length in bytes.
    #[must_use]
    pub const fn as_bytes(self) -> usize {
        match self {
            Self::Bytes28 => SHA224_LEN,
            Self::Bytes32 => SHA256_LEN,
            Self::Bytes48 => SHA384_LEN,
            Self::Bytes64 => SHA512_LEN,
        }
    }
}

/// Explicitly named SHA-2 hash algorithm (FIPS 180-4 section 1).
///
/// Names a hash function alone, never a key profile, modulus size, or
/// elliptic curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha2Alg {
    /// SHA-224 (28-byte digest).
    Sha224,
    /// SHA-256 (32-byte digest).
    Sha256,
    /// SHA-384 (48-byte digest).
    Sha384,
    /// SHA-512 (64-byte digest).
    Sha512,
}

impl Sha2Alg {
    /// Exact digest output length in bytes for this algorithm.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha224 => SHA224_LEN,
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
            Self::Sha512 => SHA512_LEN,
        }
    }

    /// Exact digest output length as a [`DigestLength`].
    #[must_use]
    pub const fn digest_length(self) -> DigestLength {
        match self {
            Self::Sha224 => DigestLength::Bytes28,
            Self::Sha256 => DigestLength::Bytes32,
            Self::Sha384 => DigestLength::Bytes48,
            Self::Sha512 => DigestLength::Bytes64,
        }
    }

    /// Compute the typed [`Sha2Digest`] of `data` using this algorithm.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Sha2Digest {
        match self {
            Self::Sha224 => Sha2Digest::Sha224(Sha224::of(data)),
            Self::Sha256 => Sha2Digest::Sha256(Sha256::of(data)),
            Self::Sha384 => Sha2Digest::Sha384(Sha384::of(data)),
            Self::Sha512 => Sha2Digest::Sha512(Sha512::of(data)),
        }
    }
}

/// A SHA-2 digest paired with the [`Sha2Alg`] that the caller explicitly
/// identified (or that [`Sha2Alg::digest`] computed).
///
/// Each variant carries its fixed-width nominal digest type, so an
/// algorithm cannot be paired with a mismatched byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha2Digest {
    /// A SHA-224 digest value.
    Sha224(Sha224),
    /// A SHA-256 digest value.
    Sha256(Sha256),
    /// A SHA-384 digest value.
    Sha384(Sha384),
    /// A SHA-512 digest value.
    Sha512(Sha512),
}

impl Sha2Digest {
    /// Validate unvalidated digest octets against an explicitly named
    /// [`Sha2Alg`].
    ///
    /// The caller asserts that the bytes were produced by `alg`; this
    /// constructor validates only the exact byte length and cannot verify
    /// digest provenance without the original message.
    ///
    /// # Errors
    ///
    /// Returns [`DigestLengthMismatch`] when `input.len()` does not equal
    /// `alg.digest_len()`.
    pub fn from_unvalidated(
        alg: Sha2Alg,
        input: UnvalidatedDigest<'_>,
    ) -> Result<Self, DigestLengthMismatch> {
        let expected = alg.digest_len();
        match alg {
            Sha2Alg::Sha224 => <[u8; SHA224_LEN]>::try_from(input.as_bytes())
                .map(|bytes| Self::Sha224(Sha224::from_bytes(bytes))),
            Sha2Alg::Sha256 => <[u8; SHA256_LEN]>::try_from(input.as_bytes())
                .map(|bytes| Self::Sha256(Sha256::from_bytes(bytes))),
            Sha2Alg::Sha384 => <[u8; SHA384_LEN]>::try_from(input.as_bytes())
                .map(|bytes| Self::Sha384(Sha384::from_bytes(bytes))),
            Sha2Alg::Sha512 => <[u8; SHA512_LEN]>::try_from(input.as_bytes())
                .map(|bytes| Self::Sha512(Sha512::from_bytes(bytes))),
        }
        .map_err(|_| DigestLengthMismatch::new(expected, input.len()))
    }

    /// Return the explicitly named hash algorithm.
    #[must_use]
    pub const fn alg(self) -> Sha2Alg {
        match self {
            Self::Sha224(_) => Sha2Alg::Sha224,
            Self::Sha256(_) => Sha2Alg::Sha256,
            Self::Sha384(_) => Sha2Alg::Sha384,
            Self::Sha512(_) => Sha2Alg::Sha512,
        }
    }

    /// Return the digest's [`DigestLength`].
    #[must_use]
    pub const fn digest_length(self) -> DigestLength {
        self.alg().digest_length()
    }

    /// Borrow the digest octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha224(value) => value.as_bytes(),
            Self::Sha256(value) => value.as_bytes(),
            Self::Sha384(value) => value.as_bytes(),
            Self::Sha512(value) => value.as_bytes(),
        }
    }

    /// Whether the digest equals a degenerate sentinel (all-zero, all-ones,
    /// big-endian 1, or little-endian 1).
    #[must_use]
    pub fn is_degenerate(self) -> bool {
        is_degenerate_octets(self.as_bytes())
    }
}

impl From<Sha224> for Sha2Digest {
    fn from(value: Sha224) -> Self {
        Self::Sha224(value)
    }
}

impl From<Sha256> for Sha2Digest {
    fn from(value: Sha256) -> Self {
        Self::Sha256(value)
    }
}

impl From<Sha384> for Sha2Digest {
    fn from(value: Sha384) -> Self {
        Self::Sha384(value)
    }
}

impl From<Sha512> for Sha2Digest {
    fn from(value: Sha512) -> Self {
        Self::Sha512(value)
    }
}

impl core::fmt::Display for Sha2Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Sha224(value) => core::fmt::Display::fmt(value, f),
            Self::Sha256(value) => core::fmt::Display::fmt(value, f),
            Self::Sha384(value) => core::fmt::Display::fmt(value, f),
            Self::Sha512(value) => core::fmt::Display::fmt(value, f),
        }
    }
}
