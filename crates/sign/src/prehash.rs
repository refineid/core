// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Curve-specific ECDSA prehash integer conversion (NIST FIPS 186-5 section 6.4).
//!
//! Converting an unnamed precomputed digest ([`EcdsaPrehash`]) to the integer
//! width a card's ECDSA signing operation expects belongs to the signing
//! domain, not to PKCS#11 or digest construction. This module owns the
//! P-384 conversion and keeps the fitted representation opaque so callers
//! outside `refineid-sign` cannot forge already-fitted raw bytes.

use refineid_digest::{EcdsaPrehash, UnvalidatedDigest};

/// NIST P-384 (secp384r1) subgroup order width in bytes: `ceil(log2(n)) / 8`
/// for the 384-bit subgroup order `n` (NIST SP 800-186 section 3.2.1.4).
///
/// Distinct from [`crate::commands::SHA384_LEN`] even though both equal 48
/// bytes: this constant is the curve's ECDSA integer width (NIST FIPS 186-5
/// section 6.4 step 3), not a hash algorithm output length.
pub const P384_ORDER_BYTES: usize = 48;

/// An [`EcdsaPrehash`] reduced to the P-384 subgroup order width produced a
/// degenerate sentinel value (all-zero, all-ones, big-endian 1, or
/// little-endian 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DegeneratePrehash;

impl core::fmt::Display for DegeneratePrehash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ECDSA prehash reduces to a degenerate P-384 integer sentinel")
    }
}

impl core::error::Error for DegeneratePrehash {}

/// An unnamed ECDSA prehash converted once to the 48-byte big-endian integer
/// width of NIST P-384 per NIST FIPS 186-5 section 6.4 step 3.
///
/// This type intentionally has no constructor from raw bytes or fixed arrays:
/// values exist only through [`Self::from_ecdsa_prehash`], which applies the
/// FIPS 186-5 conversion rules to a validated [`EcdsaPrehash`] and rejects
/// degenerate truncated integers. Callers can prepare this value before
/// spending a PIN verification and pass the resulting proof directly to
/// [`SigningKey::sign_prehashed_ecdsa_p384`](crate::SigningKey::sign_prehashed_ecdsa_p384)
/// without repeating conversion or validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P384PrehashInt([u8; P384_ORDER_BYTES]);

impl P384PrehashInt {
    /// Convert a validated [`EcdsaPrehash`] to the 48-byte big-endian P-384
    /// ECDSA integer input (NIST FIPS 186-5 section 6.4 step 3):
    ///
    /// - Shorter than 48 bytes: left-padded with zero octets (preserving the
    ///   big-endian integer value).
    /// - Equal to 48 bytes: copied unchanged.
    /// - Longer than 48 bytes: truncated to the leftmost 48 bytes (the
    ///   leftmost `ceil(log2(n)) = 384` bits).
    ///
    /// # Errors
    ///
    /// Returns [`DegeneratePrehash`] when the resulting 48-byte integer is a
    /// degenerate sentinel (for example a 64-byte input whose leftmost 48
    /// bytes are all zero).
    pub fn from_ecdsa_prehash(prehash: EcdsaPrehash<'_>) -> Result<Self, DegeneratePrehash> {
        let input = prehash.as_bytes();
        let take = input.len().min(P384_ORDER_BYTES);
        let src = &input[..take];
        let mut fitted = [0_u8; P384_ORDER_BYTES];
        let offset = P384_ORDER_BYTES.saturating_sub(take);
        fitted[offset..].copy_from_slice(src);
        // `EcdsaPrehash` already proved `input` is non-empty and
        // non-degenerate. Equal-width inputs are unchanged, and left-padding a
        // shorter non-degenerate input with leading zeros cannot produce
        // all-zero, all-ones, little-endian 1 (first byte is 0), or big-endian
        // 1 (which would have required `input` itself to be big-endian 1).
        // Only truncation of a wider input creates a genuinely new value that
        // can reduce to a degenerate sentinel.
        if input.len() > P384_ORDER_BYTES && UnvalidatedDigest::new(&fitted).is_degenerate() {
            return Err(DegeneratePrehash);
        }
        Ok(Self(fitted))
    }

    /// Borrow the 48-byte big-endian P-384 integer octets for card wire
    /// serialization.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; P384_ORDER_BYTES] {
        &self.0
    }
}

#[cfg(test)]
mod tests;
