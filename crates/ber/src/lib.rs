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

/// Smallest length that no longer fits the short form's seven bits
/// (ITU-T X.690 section 8.1.3.4).
pub(crate) const SHORT_FORM_CEILING: usize = 0x80;
/// Long-form marker: the length value occupies the next byte
/// (ITU-T X.690 section 8.1.3.5).
pub(crate) const LONG_FORM_1B: u8 = 0x81;
/// Long-form marker: the length value occupies the next two bytes
/// (ITU-T X.690 section 8.1.3.5).
pub(crate) const LONG_FORM_2B: u8 = 0x82;
/// Long-form marker: the length value occupies the next three bytes
/// (ITU-T X.690 section 8.1.3.5).
pub(crate) const LONG_FORM_3B: u8 = 0x83;
/// Long-form marker: the length value occupies the next four bytes
/// (ITU-T X.690 section 8.1.3.5).
pub(crate) const LONG_FORM_4B: u8 = 0x84;
/// Largest length encodable in the three-byte long form
/// (ITU-T X.690 section 8.1.3.5).
pub(crate) const U24_MAX: usize = (1 << 24) - 1;

/// The five low bits of a tag's leading byte carry the tag number; when they
/// are all set the byte is a multi-byte-tag leader whose number continues in
/// the following octets (ITU-T X.690 section 8.1.2.4.2), so no one-byte tag
/// may take that form.
pub(crate) const MULTI_BYTE_TAG_MASK: u8 = 0x1F;
/// The high bit of a multi-byte tag's continuation octet: set means another
/// octet follows (ITU-T X.690 section 8.1.2.4.2 c). This crate supports a
/// single continuation octet, so a two-byte tag's low octet must leave it
/// clear and must not have bits 7 through 1 all zero.
pub(crate) const TAG_MORE_OCTETS: u8 = 0x80;
/// Maximum tag length supported by this crate (two octets per
/// ISO/IEC 7816-4 section 5.2.2.1).
pub(crate) const MAX_TAG_BYTES: usize = 2;
/// Maximum length field size supported by this crate: one long-form marker
/// octet plus four length octets (ITU-T X.690 section 8.1.3.5).
pub(crate) const MAX_LENGTH_BYTES: usize = 5;
/// Low bits of a long-form length marker carrying the count of following
/// length octets (ITU-T X.690 section 8.1.3.5 b).
pub(crate) const LENGTH_OCTET_COUNT_MASK: u8 = 0x0F;

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests;
