// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed SHA-2 digest values and hash-algorithm identifiers.
//!
//! A host that computes a digest and ships it to a card needs three small
//! things from a shared crate rather than a vendored copy: a value type
//! that names the algorithm it carries, a hash-algorithm identifier it can
//! parse from a platform-supplied string, and the digest lengths as named
//! constants. This crate provides exactly that and nothing more -- it holds
//! no key and performs no card I/O.
//!
//! [`Sha256`], [`Sha384`], and [`Sha512`] are fixed-length newtypes over the `sha2`
//! crate's one-shot digest. Carrying the algorithm in the type keeps a raw
//! byte array from standing in for a computed digest, and keeps a SHA-256
//! value from being handed where a SHA-384 value is expected. [`HashAlg`]
//! names the SHA-1/SHA-2 family for callers that receive the algorithm as a
//! string and need its digest length. The digest bytes themselves are not
//! hand-rolled: `of` delegates to the `sha2` crate; the wrapper adds only
//! the name and the length contract. [`Sha1`] and [`Md5`] exist for
//! legacy verification and for lookup keys other software fixes, never
//! for a decision this software takes.

mod prehash;
mod sha2_digest;

pub use prehash::{
    EcdsaPrehash, EcdsaPrehashError, EcdsaVerifyPrehash, EmptyPrehash, UnnamedDigest,
    UnvalidatedDigest,
};
pub use sha2_digest::{
    DigestLength, DigestLengthMismatch, Sha2Alg, Sha2Digest, UnsupportedDigestLength,
};

use sha2::Digest as _;

/// SHA-1 digest length in bytes (FIPS 180-4 section 1: a 160-bit digest).
pub const SHA1_LEN: usize = 20;
/// SHA-224 digest length in bytes (FIPS 180-4 section 1: a 224-bit digest).
pub const SHA224_LEN: usize = 28;
/// SHA-256 digest length in bytes (FIPS 180-4 section 1: a 256-bit digest).
pub const SHA256_LEN: usize = 32;
/// SHA-384 digest length in bytes (FIPS 180-4 section 1: a 384-bit digest).
pub const SHA384_LEN: usize = 48;
/// SHA-512 digest length in bytes (FIPS 180-4 section 1: a 512-bit digest).
pub const SHA512_LEN: usize = 64;
/// MD5 digest length in bytes (RFC 1321 section 3.5: a 128-bit digest).
pub const MD5_LEN: usize = 16;

/// A SHA-1 digest value.
///
/// Exactly [`SHA1_LEN`] bytes, bound to the algorithm by its type. SHA-1
/// exists for verification of legacy signatures only (older CSCA
/// self-signatures); nothing here signs or pins with it. The field is
/// private: a value exists only through [`Sha1::of`] (a live digest) or
/// [`Sha1::from_bytes`] (a caller-asserted precomputed digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha1([u8; SHA1_LEN]);

impl Sha1 {
    /// Compute the SHA-1 digest of `data` with the `sha1` crate.
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        // codeql[rust/weak-sensitive-data-hashing]: Legacy CSCA verification and public-certificate lookup hash only.
        let out = sha1::Sha1::digest(data);
        let mut bytes = [0_u8; SHA1_LEN];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Wrap a precomputed SHA-1 digest.
    ///
    /// The caller asserts the bytes are a SHA-1 digest; the constructor
    /// cannot verify that without the original message.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA1_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA1_LEN] {
        &self.0
    }

    /// Consume the value and return the owned digest bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; SHA1_LEN] {
        self.0
    }
}

/// An MD5 digest value.
///
/// Exactly [`MD5_LEN`] bytes, bound to the algorithm by its type. MD5 is
/// broken as a cryptographic hash and exists here for one lookup key
/// only: the `CKA_NSS_CERT_MD5_HASH` attribute NSS reads from and writes
/// on every trust object (NSS `lib/dev/devutil.c` and `devtoken.c`).
/// Nothing here signs, verifies, pins or decides trust with it. The
/// field is private: a value exists only through [`Md5::of`] (a live
/// digest) or [`Md5::from_bytes`] (a caller-asserted precomputed
/// digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Md5([u8; MD5_LEN]);

impl Md5 {
    /// Compute the MD5 digest of `data` with the `md-5` crate.
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        // codeql[rust/weak-sensitive-data-hashing]: NSS CKA_NSS_CERT_MD5_HASH public-certificate lookup attribute only.
        let out = md5::Md5::digest(data);
        let mut bytes = [0_u8; MD5_LEN];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Wrap a precomputed MD5 digest.
    ///
    /// The caller asserts the bytes are an MD5 digest; the constructor
    /// cannot verify that without the original message.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; MD5_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MD5_LEN] {
        &self.0
    }

    /// Consume the value and return the owned digest bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; MD5_LEN] {
        self.0
    }
}

/// A SHA-224 digest value.
///
/// Exactly [`SHA224_LEN`] bytes, bound to the algorithm by its type so it
/// cannot be confused with the 32-byte SHA-256 or 48-byte SHA-384 values.
/// Some trust-service profiles accept SHA-224 alongside SHA-256 for ECDSA
/// shapes. The field is private: a value exists only through
/// [`Sha224::of`] (a live digest) or [`Sha224::from_bytes`] (a
/// caller-asserted precomputed digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha224([u8; SHA224_LEN]);

impl Sha224 {
    /// Compute the SHA-224 digest of `data` with the `sha2` crate.
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        let out = sha2::Sha224::digest(data);
        let mut bytes = [0_u8; SHA224_LEN];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Wrap a precomputed SHA-224 digest.
    ///
    /// The caller asserts the bytes are a SHA-224 digest; the constructor
    /// cannot verify that without the original message.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA224_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA224_LEN] {
        &self.0
    }

    /// Consume the value and return the owned digest bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; SHA224_LEN] {
        self.0
    }
}

/// A SHA-256 digest value.
///
/// Exactly [`SHA256_LEN`] bytes, bound to the algorithm by its type so it
/// cannot be confused with a raw array or with a SHA-384 value. The field
/// is private: a value exists only through [`Sha256::of`] (a live digest)
/// or [`Sha256::from_bytes`] (a caller-asserted precomputed digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha256([u8; SHA256_LEN]);

impl Sha256 {
    /// Compute the SHA-256 digest of `data` with the `sha2` crate.
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        let out = sha2::Sha256::digest(data);
        let mut bytes = [0_u8; SHA256_LEN];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Wrap a precomputed SHA-256 digest.
    ///
    /// The caller asserts the bytes are a SHA-256 digest; the constructor
    /// cannot verify that without the original message.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA256_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA256_LEN] {
        &self.0
    }

    /// Consume the value and return the owned digest bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; SHA256_LEN] {
        self.0
    }
}

/// A SHA-384 digest value.
///
/// Exactly [`SHA384_LEN`] bytes, bound to the algorithm by its type so it
/// cannot be confused with a raw array or with a SHA-256 value. The field
/// is private: a value exists only through [`Sha384::of`] (a live digest)
/// or [`Sha384::from_bytes`] (a caller-asserted precomputed digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha384([u8; SHA384_LEN]);

impl Sha384 {
    /// Compute the SHA-384 digest of `data` with the `sha2` crate.
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        let out = sha2::Sha384::digest(data);
        let mut bytes = [0_u8; SHA384_LEN];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Wrap a precomputed SHA-384 digest.
    ///
    /// The caller asserts the bytes are a SHA-384 digest; the constructor
    /// cannot verify that without the original message.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA384_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA384_LEN] {
        &self.0
    }

    /// Consume the value and return the owned digest bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; SHA384_LEN] {
        self.0
    }
}

/// A SHA-512 digest value.
///
/// Exactly [`SHA512_LEN`] bytes, bound to the algorithm by its type so it
/// cannot be confused with a raw array or with a shorter SHA-2 value. The
/// field is private: a value exists only through [`Sha512::of`] (a live
/// digest) or [`Sha512::from_bytes`] (a caller-asserted precomputed digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha512([u8; SHA512_LEN]);

impl Sha512 {
    /// Compute the SHA-512 digest of `data` with the `sha2` crate.
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        let out = sha2::Sha512::digest(data);
        let mut bytes = [0_u8; SHA512_LEN];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Wrap a precomputed SHA-512 digest.
    ///
    /// The caller asserts the bytes are a SHA-512 digest; the constructor
    /// cannot verify that without the original message.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SHA512_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA512_LEN] {
        &self.0
    }

    /// Consume the value and return the owned digest bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; SHA512_LEN] {
        self.0
    }
}

impl core::fmt::Display for Sha1 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Md5 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Sha224 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Sha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Sha384 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Sha512 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// A typed digest output paired with the [`HashAlg`] that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    /// A SHA-1 digest value.
    Sha1(Sha1),
    /// A SHA-256 digest value.
    Sha256(Sha256),
    /// A SHA-384 digest value.
    Sha384(Sha384),
    /// A SHA-512 digest value.
    Sha512(Sha512),
}

impl Digest {
    /// Return the algorithm that produced this digest.
    #[must_use]
    pub const fn alg(self) -> HashAlg {
        match self {
            Self::Sha1(_) => HashAlg::Sha1,
            Self::Sha256(_) => HashAlg::Sha256,
            Self::Sha384(_) => HashAlg::Sha384,
            Self::Sha512(_) => HashAlg::Sha512,
        }
    }

    /// Borrow the digest octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(value) => value.as_bytes(),
            Self::Sha256(value) => value.as_bytes(),
            Self::Sha384(value) => value.as_bytes(),
            Self::Sha512(value) => value.as_bytes(),
        }
    }
}

impl core::fmt::Display for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Sha1(value) => core::fmt::Display::fmt(value, f),
            Self::Sha256(value) => core::fmt::Display::fmt(value, f),
            Self::Sha384(value) => core::fmt::Display::fmt(value, f),
            Self::Sha512(value) => core::fmt::Display::fmt(value, f),
        }
    }
}

/// A SHA-1/SHA-2 hash-algorithm identifier.
///
/// Parsed from a platform-supplied name and used to size or select a
/// digest. The variant set matches the SHA-1/SHA-2 family named across the
/// FINEID signing profiles (FINEID S1 v4.2 section 3.7, FINEID S4-1 v4.2)
/// for host-computed digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    /// SHA-1 (FIPS 180-4 section 1).
    Sha1,
    /// SHA-256 (FIPS 180-4 section 1).
    Sha256,
    /// SHA-384 (FIPS 180-4 section 1).
    Sha384,
    /// SHA-512 (FIPS 180-4 section 1).
    Sha512,
}

impl HashAlg {
    /// The digest output length in bytes for this algorithm.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => SHA1_LEN,
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
            Self::Sha512 => SHA512_LEN,
        }
    }

    /// Compute the typed [`Digest`] of `data` using this algorithm.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Digest {
        match self {
            Self::Sha1 => Digest::Sha1(Sha1::of(data)),
            Self::Sha256 => Digest::Sha256(Sha256::of(data)),
            Self::Sha384 => Digest::Sha384(Sha384::of(data)),
            Self::Sha512 => Digest::Sha512(Sha512::of(data)),
        }
    }
}

/// A hash-algorithm name that [`HashAlg`] does not recognize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownHashAlg;

impl core::fmt::Display for UnknownHashAlg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unknown hash algorithm name")
    }
}

impl core::error::Error for UnknownHashAlg {}

impl TryFrom<&str> for HashAlg {
    type Error = UnknownHashAlg;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        name.parse()
    }
}

impl core::str::FromStr for HashAlg {
    type Err = UnknownHashAlg;

    /// Parse a hash-algorithm name.
    ///
    /// Accepts `SHA1`, `SHA256`, `SHA384`, and `SHA512` in any letter case.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownHashAlg`] when `name` is not one of the recognized
    /// algorithms.
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        if name.eq_ignore_ascii_case("SHA1") {
            Ok(Self::Sha1)
        } else if name.eq_ignore_ascii_case("SHA256") {
            Ok(Self::Sha256)
        } else if name.eq_ignore_ascii_case("SHA384") {
            Ok(Self::Sha384)
        } else if name.eq_ignore_ascii_case("SHA512") {
            Ok(Self::Sha512)
        } else {
            Err(UnknownHashAlg)
        }
    }
}

#[cfg(test)]
mod tests;
