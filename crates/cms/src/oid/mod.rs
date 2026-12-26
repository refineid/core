// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `Oid<'der>` -- typed wrapper around ASN.1 OBJECT IDENTIFIER
//! bytes.
//!
//! An OID at the wire is a single TLV value: the OBJECT IDENTIFIER
//! tag, length, content bytes. Content bytes encode arcs in the
//! base-128 scheme of X.690 §8.19. Refineid handles a small
//! finite set of OIDs (signature algorithms, public-key
//! algorithms, named curves, X.500 DN attributes, X.509
//! extensions, ETSI QC statements, ICAO PKD identifiers), each
//! a constant lifted directly from the relevant RFC / spec.
//!
//! Strong-typing rationale: at every parser entry point we
//! already check the tag is OBJECT IDENTIFIER, but the resulting OID
//! bytes flow through the code as bare `&[u8]` -- the same
//! shape as any other byte slice. That permits a class of
//! mistakes the compiler should reject:
//!
//! - Comparing an OID against a signature value or a DN
//!   attribute *value* by accident.
//! - Passing arbitrary bytes where an OID is expected.
//! - Re-validating "is this an OID" downstream.
//!
//! `Oid<'der>` is a borrow over OID content bytes (the value
//! field of an OBJECT IDENTIFIER TLV, **not** including the
//! tag/length prefix). Construction does not reparse; it
//! tags an already-parsed byte slice as semantically an OID.
//! See [`Documentation/policy/refinement-types.md`][doc].
//!
//! [doc]: ../../../../Documentation/policy/refinement-types.md

use core::error::Error as CoreError;
use core::fmt;

pub mod known;

#[cfg(test)]
mod tests;

/// High bit of a base-128 arc byte marks "another byte follows"
/// (X.690 §8.19.2); the final content byte must have it clear.
const ARC_CONTINUATION_BIT: u8 = 0x80;

/// Borrowed OID content bytes. Constructor-tagged; downstream
/// `&Oid` consumers can rely on the value being an OID by
/// construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Oid<'der>(&'der [u8]);

impl<'der> Oid<'der> {
    /// Borrow an identifier already decoded by the DER library.
    pub(crate) fn from_decoded(oid: &'der ::spki::der::asn1::ObjectIdentifier) -> Self {
        Self(oid.as_bytes())
    }
}

/// Error returned by [`Oid::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidError {
    /// Zero-length OID content. BER forbids this -- every OID
    /// has at least two arcs, encoded in at least one byte.
    Empty,
    /// Final byte has the high bit set, meaning the base-128
    /// arc is unterminated. Malformed per X.690 §8.19.
    UnterminatedArc,
    /// A base-128 subidentifier begins with a redundant leading zero
    /// continuation octet, violating the minimal-encoding rule of
    /// X.690 §8.19.2.
    NonMinimalArc,
}

impl<'der> Oid<'der> {
    /// The raw OID content bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'der [u8] {
        self.0
    }

    /// Validate `bytes` as an OID in constant context, failing
    /// compilation (or panicking at runtime) if empty, unterminated, or
    /// carrying a non-minimal base-128 arc (ITU-T X.690 section 8.19).
    ///
    /// Prefer [`Oid::new`] for runtime inputs.
    #[must_use]
    pub const fn const_new(bytes: &'der [u8]) -> Self {
        assert!(Self::new(bytes).is_ok());
        Self(bytes)
    }

    /// Wrap `bytes` as an OID after a structural check.
    ///
    /// `bytes` must be the **content** of an OBJECT IDENTIFIER
    /// TLV -- i.e. the value field, not the tag/length-prefixed
    /// encoding.
    ///
    /// # Errors
    /// - [`OidError::Empty`] on zero-length input.
    /// - [`OidError::UnterminatedArc`] when the final byte's
    ///   high bit is set (X.690 §8.19 forbids).
    /// - [`OidError::NonMinimalArc`] when a subidentifier begins
    ///   with a redundant leading zero continuation octet (X.690 §8.19.2
    ///   forbids non-minimal base-128 arcs).
    pub const fn new(bytes: &'der [u8]) -> Result<Self, OidError> {
        // `split_last` returns `None` on empty input and yields a
        // direct reference to the final byte otherwise -- avoids
        // both the `bytes.len() - 1` underflow concern and the
        // `bytes[...]` panic-on-OOB in a `const fn` context where
        // `?` and `.get(...).copied().ok_or(...)` aren't available.
        let Some((last, _)) = bytes.split_last() else {
            return Err(OidError::Empty);
        };
        if *last & ARC_CONTINUATION_BIT != 0 {
            return Err(OidError::UnterminatedArc);
        }
        let mut at_arc_start = true;
        let mut i = 0;
        while i < bytes.len() {
            let byte = bytes[i];
            if at_arc_start && byte == ARC_CONTINUATION_BIT {
                return Err(OidError::NonMinimalArc);
            }
            at_arc_start = byte & ARC_CONTINUATION_BIT == 0;
            i += 1;
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for Oid<'_> {
    /// Dotted-decimal X.660 representation, e.g.
    /// `1.2.840.113549.1.1.13`. Always rejects-or-renders
    /// based on the byte content; never panics, because
    /// well-formed OIDs always have at least one byte and
    /// our constructor enforces that.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// First-byte arc divisor: arc1 = first / 40 (X.690 §8.19.4).
        const ARC_BASE: u8 = 40_u8;
        /// arc1 is clamped to {0, 1, 2}.
        const ARC1_CLAMP: u8 = 2_u8;
        /// When arc1 == 2 the first-byte bias is 80 = 2 * 40.
        const ARC2_BIAS: u8 = 80_u8;
        /// Base-128 shift per continuation byte.
        const ARC_SHIFT: u32 = 7_u32;
        /// Low-seven-bit mask for the arc value within a continuation byte.
        const CONT_MASK: u8 = 0x7F_u8;
        /// High bit marks "another byte follows" in the base-128 form.
        const END_MASK: u8 = 0x80_u8;
        // First byte encodes the first two arcs: `arc1 * 40 + arc2`.
        // `split_first` lets us peel `first` off and walk the
        // remaining bytes without indexing or sub-slicing the input.
        let Some((&first, rest)) = self.0.split_first() else {
            // Defensive: const_new could in principle produce
            // an empty Oid. Render as the literal empty form
            // rather than panicking.
            return f.write_str("(empty-oid)");
        };
        // X.690 §8.19.4: arc1 is in {0, 1, 2}; first-byte values
        // < 80 mean `arc1 in {0, 1}` (via `first / 40`), values
        // >= 80 mean `arc1 == 2` with the overflow rolled into
        // arc2 (`first - 80`). `u8::div_euclid(40)` / `rem_euclid`
        // make the truncation explicit; the `saturating_sub(80)`
        // can never saturate because we only enter the branch
        // when `first / 40 > 2` i.e. `first >= 80`.
        let arc1_raw = first.div_euclid(ARC_BASE);
        let arc2_raw = first.rem_euclid(ARC_BASE);
        let (arc1, arc2) = if arc1_raw > ARC1_CLAMP {
            (ARC1_CLAMP, first.saturating_sub(ARC2_BIAS))
        } else {
            (arc1_raw, arc2_raw)
        };
        write!(f, "{arc1}.{arc2}")?;
        // Subsequent arcs: base-128 with high-bit continuation.
        // The `<< 7` shift can technically overflow u128 for a
        // pathologically long arc (>18 continuation bytes); the
        // wire form caps every arc at ~127 bits in practice, but
        // wrapping is the documented protocol-defensive choice.
        let mut acc = 0_u128;
        for &byte in rest {
            acc = (acc.wrapping_shl(ARC_SHIFT)) | u128::from(byte & CONT_MASK);
            if byte & END_MASK == 0 {
                write!(f, ".{acc}")?;
                acc = 0_u128;
            }
        }
        Ok(())
    }
}

impl fmt::Display for OidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Empty => f.write_str("OID content cannot be empty"),
            Self::UnterminatedArc => {
                f.write_str("OID's final byte has the high bit set (arc unterminated)")
            }
            Self::NonMinimalArc => f.write_str(
                "OID subidentifier begins with a redundant leading zero continuation octet (not minimally encoded)",
            ),
        }
    }
}

impl CoreError for OidError {}

impl PartialEq<&[u8]> for Oid<'_> {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0 == *other
    }
}

impl<'der> PartialEq<Oid<'der>> for &[u8] {
    fn eq(&self, other: &Oid<'der>) -> bool {
        *self == other.0
    }
}

/// Owned counterpart of [`Oid<'_>`]: validated OID content bytes without the
/// tag or length prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OwnedOid(Vec<u8>);

impl OwnedOid {
    /// Validate `bytes` as BER OID content octets (X.690 §8.19) and take an
    /// owned copy.
    ///
    /// # Errors
    /// - [`OidError::Empty`] on zero-length input.
    /// - [`OidError::UnterminatedArc`] when the final byte has its high bit set.
    /// - [`OidError::NonMinimalArc`] when a subidentifier begins with a
    ///   redundant leading zero continuation octet.
    pub fn new(bytes: &[u8]) -> Result<Self, OidError> {
        Oid::new(bytes)?;
        Ok(Self(bytes.to_vec()))
    }

    /// Borrow as an [`Oid`].
    #[must_use]
    pub const fn as_oid(&self) -> Oid<'_> {
        Oid::const_new(self.0.as_slice())
    }

    /// Borrow the raw OID content bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for OwnedOid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.as_oid(), f)
    }
}

impl PartialEq<Oid<'_>> for OwnedOid {
    fn eq(&self, other: &Oid<'_>) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq<OwnedOid> for Oid<'_> {
    fn eq(&self, other: &OwnedOid) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq<&[u8]> for OwnedOid {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_bytes() == *other
    }
}

impl PartialEq<OwnedOid> for &[u8] {
    fn eq(&self, other: &OwnedOid) -> bool {
        *self == other.as_bytes()
    }
}
