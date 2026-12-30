// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Hex encode helpers.
//!
//! Tiny in-tree implementation; no runtime crate dep. Used
//! where bytes need to be printed for operator-facing output
//! (serial numbers, fingerprints, raw error context).

/// Hex encode/decode namespace.
///
/// All entry points are associated functions on this unit
/// struct so callers read as `Hex::encode(bytes)`. The unit
/// struct exists only to host the methods inside an `impl`
/// block (typing-discipline: no free fns with borrowed
/// parameters; see `Documentation/policy/refinement-types.md`).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Hex;

impl Hex {
    /// Encode bytes as lowercase ASCII hex with no separator.
    ///
    /// Output capacity uses `saturating_mul` -- on a hypothetical
    /// `usize::MAX/2`-byte input the capacity hint saturates
    /// rather than overflowing; the actual `write!` calls grow
    /// the buffer as needed.
    #[inline]
    #[must_use]
    pub fn encode(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        // RFC 4648 section 8 encodes one octet as a pair of hex digits.
        const DIGITS_PER_OCTET: usize = 2;
        let mut out = String::with_capacity(bytes.len().saturating_mul(DIGITS_PER_OCTET));
        for byte in bytes {
            // write! to String is infallible.
            if write!(out, "{byte:02x}").is_err() {
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
