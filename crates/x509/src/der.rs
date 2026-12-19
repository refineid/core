// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed DER encoding and structural decoding helpers built on [`refineid_ber`].

use const_oid::ObjectIdentifier;
use refineid_ber::{BerError, BerTag, BerTlv, BerTlvAny, BitString, Integer, Oid, Sequence};

use crate::X509Error;

/// ASN.1 universal `NULL` tag (ITU-T X.680 table 1, X.690 section 8.8):
/// the `rsaEncryption` parameters value.
pub(crate) struct NullTag;
impl BerTag for NullTag {
    const TAG: u16 = 0x05;
}

/// ASN.1 context-specific `[0]` constructed tag: the explicit TBS version
/// wrapper (RFC 5280 section 4.1.2.1, ITU-T X.690 section 8.1.2.2).
pub(crate) struct ExplicitVersionTag;
impl BerTag for ExplicitVersionTag {
    const TAG: u16 = 0xA0;
}

/// The high bit of a DER INTEGER's leading byte: set, it would read as a
/// sign, so the canonical encoding pads a positive integer with one zero
/// byte (ITU-T X.690 section 8.3.2).
const INTEGER_HIGH_BIT: u8 = 0x80;
/// Largest legal unused-bits count in a DER `BIT STRING` (ITU-T X.690
/// section 8.6.2.2).
#[cfg(test)]
const MAX_UNUSED_BITS: u8 = 7;

/// Leading unused-bits count octet opening an ASN.1 DER `BIT STRING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnusedBits(u8);

impl UnusedBits {
    /// Byte-aligned bit string with zero unused trailing bits.
    pub(crate) const ZERO: Self = Self(0);

    /// Construct a custom unused-bits count (used in malformed-input tests).
    #[cfg(test)]
    pub(crate) const fn new(bits: u8) -> Self {
        assert!(bits <= MAX_UNUSED_BITS);
        Self(bits)
    }

    /// Wire byte value.
    pub(crate) const fn as_u8(self) -> u8 {
        self.0
    }
}

/// One complete, tag-encoded DER TLV element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DerElement(Vec<u8>);

impl DerElement {
    /// Encode one TLV carrying the compile-time tag `T::TAG`.
    pub(crate) fn encode<T: BerTag>(value: &[u8]) -> Result<Self, X509Error> {
        let tag =
            u8::try_from(T::TAG).map_err(|_error| X509Error::Malformed("tag exceeds one byte"))?;
        let bytes = refineid_ber::tlv(tag, value)
            .map_err(|_too_large| X509Error::Malformed("value exceeds the encoder length"))?;
        Ok(Self(bytes))
    }

    /// Encode a `SEQUENCE` containing `children` in order.
    pub(crate) fn sequence(children: &[&Self]) -> Result<Self, X509Error> {
        let total = children.iter().map(|child| child.0.len()).sum();
        let mut body = Vec::with_capacity(total);
        for child in children {
            body.extend_from_slice(&child.0);
        }
        Self::encode::<Sequence>(&body)
    }

    /// Encode an `OBJECT IDENTIFIER` from a typed [`ObjectIdentifier`].
    pub(crate) fn oid(oid: &ObjectIdentifier) -> Result<Self, X509Error> {
        Self::encode::<Oid>(oid.as_bytes())
    }

    /// Encode an ASN.1 `NULL`.
    pub(crate) fn null() -> Result<Self, X509Error> {
        Self::encode::<NullTag>(&[])
    }

    /// Encode a `BIT STRING` with an explicit [`UnusedBits`] leading octet.
    pub(crate) fn bit_string(unused_bits: UnusedBits, content: &[u8]) -> Result<Self, X509Error> {
        let mut value = Vec::with_capacity(content.len() + 1);
        value.push(unused_bits.as_u8());
        value.extend_from_slice(content);
        Self::encode::<BitString>(&value)
    }

    /// Encode a positive big-endian magnitude as a canonical DER `INTEGER`,
    /// inserting the sign-pad byte when the leading byte's high bit is set.
    pub(crate) fn positive_integer(magnitude: &[u8]) -> Result<Self, X509Error> {
        let mut value = Vec::with_capacity(magnitude.len() + 1);
        if magnitude
            .first()
            .is_some_and(|&top| top & INTEGER_HIGH_BIT != 0)
        {
            value.push(0);
        }
        value.extend_from_slice(magnitude);
        Self::encode::<Integer>(&value)
    }

    /// Construct a `DerElement` from already-encoded DER bytes (such as
    /// preserved `RSASSA-PSS-params` captured verbatim from a validated TLV).
    pub(crate) const fn from_validated_der(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the complete encoded TLV bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume this element and return its encoded DER bytes.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// The big-endian magnitude of a DER `INTEGER` that must be a positive,
/// canonically encoded value -- as every RSA key component is.
///
/// X.690 section 8.3 admits a leading zero byte only as a sign pad before a
/// byte whose high bit is set; a redundant pad is non-minimal, and a high
/// bit without the pad is a negative two's-complement value, not an RSA
/// key component. Any of those is rejected rather than reinterpreted, so
/// the returned magnitude is minimal and its leading byte is non-zero.
pub(crate) fn positive_integer_magnitude(integer_value: &[u8]) -> Result<&[u8], X509Error> {
    match integer_value {
        [] => Err(X509Error::InvalidKey("empty RSA integer")),
        [0] => Err(X509Error::InvalidKey("zero RSA integer")),
        [0, rest @ ..]
            if rest
                .first()
                .is_some_and(|&byte| byte & INTEGER_HIGH_BIT != 0) =>
        {
            Ok(rest)
        }
        [0, ..] => Err(X509Error::InvalidKey("non-minimal RSA integer")),
        [first, ..] if first & INTEGER_HIGH_BIT != 0 => {
            Err(X509Error::InvalidKey("negative RSA integer"))
        }
        _ => Ok(integer_value),
    }
}

/// Parse `bytes` as a single typed definite-length TLV consuming all of `bytes`.
pub(crate) fn parse_exact_typed<T: BerTag>(bytes: &[u8]) -> Result<BerTlv<'_, T>, X509Error> {
    BerTlv::<T>::parse_exact(bytes).map_err(|error| match error {
        BerError::TrailingBytes => X509Error::Malformed("trailing bytes after value"),
        BerError::UnexpectedTag { .. } => X509Error::Malformed("unexpected tag"),
        other => X509Error::Ber(other),
    })
}

/// Require a constructed value to hold exactly `count` children and nothing
/// else -- no missing child, no extra child, no trailing bytes.
pub(crate) fn expect_children(value: &[u8], count: usize) -> Result<(), X509Error> {
    let mut cursor = 0;
    for _ in 0..count {
        let rest = value.get(cursor..).ok_or(X509Error::Malformed(
            "fewer children than the structure requires",
        ))?;
        let field = BerTlvAny::parse(rest).map_err(X509Error::Ber)?;
        cursor = cursor
            .checked_add(field.size())
            .ok_or(X509Error::Malformed("length overflow"))?;
    }
    if cursor != value.len() {
        return Err(X509Error::Malformed("extra children after the structure"));
    }
    Ok(())
}

/// The full byte span of the first child of a constructed value.
pub(crate) fn first_child_bytes(value: &[u8]) -> Result<&[u8], X509Error> {
    let (_, bytes) = child_any_with_bytes(value, 0)?;
    Ok(bytes)
}

/// The `index`-th child TLV of a constructed value, promoted to tag `T`.
pub(crate) fn child_typed<T: BerTag>(
    value: &[u8],
    index: usize,
) -> Result<BerTlv<'_, T>, X509Error> {
    let (tlv, _) = child_any_with_bytes(value, index)?;
    tlv.expect::<T>()
        .map_err(|_mismatch| X509Error::Malformed("unexpected tag"))
}

/// The `index`-th child TLV of a constructed value, together with its full
/// encoded byte span.
pub(crate) fn child_any_with_bytes(
    value: &[u8],
    index: usize,
) -> Result<(BerTlvAny<'_>, &[u8]), X509Error> {
    let mut cursor = 0;
    for _ in 0..index {
        let rest = value
            .get(cursor..)
            .ok_or(X509Error::Malformed("child index past end"))?;
        let field = BerTlvAny::parse(rest).map_err(X509Error::Ber)?;
        cursor = cursor
            .checked_add(field.size())
            .ok_or(X509Error::Malformed("length overflow"))?;
    }
    let rest = value
        .get(cursor..)
        .ok_or(X509Error::Malformed("child index past end"))?;
    let field = BerTlvAny::parse(rest).map_err(X509Error::Ber)?;
    let bytes = rest
        .get(..field.size())
        .ok_or(X509Error::Malformed("child length past end"))?;
    Ok((field, bytes))
}
