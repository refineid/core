// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Minimal BER-TLV encoder and decoder for card protocol structures.
//!
//! Scope, per ISO 7816-4 section 5.2 and ITU-T X.690:
//!
//! - single-byte tags, plus two-byte tags for the template class PACE
//!   uses;
//! - lengths in short form or the one- through four-byte long forms; the
//!   indefinite-length marker and longer forms are rejected because the
//!   parsed length would not fit a 32-bit `usize` and no card artifact
//!   reaches them;
//! - zero-copy value slices on read, owned buffers on write.
//!
//! The typed layer ([`BerTlv`]) verifies a TLV's tag once at the parse
//! boundary and carries the identity at the type level.

mod decode;
mod encode;

pub use decode::{
    BerError, BerTag, BerTlv, BerTlvAny, BerTlvIter, BitString, Boolean, Integer, OctetString, Oid,
    PrintableString, Sequence, Set, Utf8String,
};
pub use encode::{BerEncodeError, BerEncoder, tlv, tlv2};

/// Smallest length that no longer fits the short form's seven bits.
pub(crate) const SHORT_FORM_CEILING: usize = 0x80;
/// Long-form marker: the length value occupies the next byte.
pub(crate) const LONG_FORM_1B: u8 = 0x81;
/// Long-form marker: the length value occupies the next two bytes.
pub(crate) const LONG_FORM_2B: u8 = 0x82;
/// Long-form marker: the length value occupies the next three bytes.
pub(crate) const LONG_FORM_3B: u8 = 0x83;
/// Long-form marker: the length value occupies the next four bytes.
pub(crate) const LONG_FORM_4B: u8 = 0x84;
/// Largest length encodable in the three-byte long form.
pub(crate) const U24_MAX: usize = (1 << 24) - 1;

/// The five low bits of a tag's leading byte carry the tag number; when they
/// are all set the byte is a multi-byte-tag leader whose number continues in
/// the following octets (X.690 section 8.1.2), so no one-byte tag may take
/// that form.
pub(crate) const MULTI_BYTE_TAG_MASK: u8 = 0x1F;
/// The high bit of a multi-byte tag's continuation octet: set means another
/// octet follows. This crate supports a single continuation octet, so a
/// two-byte tag's low octet must leave it clear.
pub(crate) const TAG_MORE_OCTETS: u8 = 0x80;

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests;
