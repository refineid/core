// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Core X.509 error, tag, serial-number, and signature-octet types.

use refineid_ber::{BerError, BerTag};

// Module-local context-specific markers. The universal-class
// tags come from `ber`; these are the X.509-specific [n]
// wrappers RFC 5280 mandates.

/// `[0] EXPLICIT` -- the context-specific constructed tag with
/// number 0; the tag octet's value lives in the `TAG` constant.
/// RFC 5280 uses this for the TBS `Version` field and for the
/// `OtherName` `GeneralName` variant inside SAN extensions.
#[derive(Debug, Clone, Copy)]
pub struct X509ContextExplicit0;
impl BerTag for X509ContextExplicit0 {
    const TAG: u16 = 0xA0;
}

/// `[3] EXPLICIT` -- the context-specific constructed tag with
/// number 3; the tag octet's value lives in the `TAG` constant.
/// RFC 5280 §4.1's TBS Extensions wrapper.
#[derive(Debug, Clone, Copy)]
pub struct X509ContextExplicit3;
impl BerTag for X509ContextExplicit3 {
    const TAG: u16 = 0xA3;
}

/// Parse errors from the X.509 decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Error {
    /// BER / DER-level decode failure inside the cert body
    /// (mismatched tag, truncated length, etc.). The wrapped
    /// `BerError` carries the specific failure mode.
    Ber(BerError),
    /// Top-level shape doesn't match `Certificate ::= SEQUENCE {
    /// TBSCertificate, AlgorithmIdentifier, BIT STRING }`. The
    /// `&'static str` payload names the substructure that
    /// failed to match (e.g. `"tbsCertificate"`).
    UnexpectedStructure(&'static str),
    /// `UTCTime` / `GeneralizedTime` body didn't parse.
    InvalidTime,
    /// String body wasn't valid UTF-8 / printable ASCII.
    InvalidString,
    /// BER-level decode failure at a known structural position.
    /// The `&'static str` names the substructure (as for
    /// [`X509Error::UnexpectedStructure`]); the wrapped
    /// `BerError` carries the specific BER-layer failure mode
    /// (truncated, unexpected tag, ...).
    BerInContext(BerError, &'static str),
}

impl From<BerError> for X509Error {
    fn from(e: BerError) -> Self {
        Self::Ber(e)
    }
}

impl core::fmt::Display for X509Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ber(e) => write!(f, "X.509 BER: {e}"),
            Self::UnexpectedStructure(s) => write!(f, "X.509: unexpected structure ({s})"),
            Self::InvalidTime => write!(f, "X.509: invalid time encoding"),
            Self::InvalidString => write!(f, "X.509: invalid string encoding"),
            Self::BerInContext(e, s) => write!(f, "X.509: BER decode at {s}: {e}"),
        }
    }
}

impl core::error::Error for X509Error {}

/// The unused-bits octet a DER signature BIT STRING carries: a
/// signature is whole octets, so none of its bits are unused
/// (X.690 sec.8.6.2.2).
pub const SIGNATURE_BIT_STRING_UNUSED_BITS: u8 = 0;

/// The signature octets of a signed structure, as its signature BIT
/// STRING carried them: never empty, and taken from a value whose
/// unused-bits octet was [`SIGNATURE_BIT_STRING_UNUSED_BITS`]. A
/// value exists only through [`Self::parse`], so every holder of one
/// holds a well-formed signature, whatever path built it.
///
/// Shared by every signed structure the workspace reads -- the
/// certificate (RFC 5280 sec.4.1.1.3), the CRL (sec.5.1.1.3) and the
/// `BasicOCSPResponse` (RFC 6960 sec.4.2.1). RSA signatures are `k`
/// octets (the modulus length); ECDSA signatures are a DER
/// `SEQUENCE { r, s }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureOctets<'a> {
    /// The octets after the unused-bits octet.
    pub(super) octets: &'a [u8],
}

impl<'a> SignatureOctets<'a> {
    /// The signature octets of a signature BIT STRING's value. `what`
    /// names the field in the error.
    ///
    /// # Errors
    /// [`X509Error::UnexpectedStructure`] carrying `what` when the
    /// unused-bits octet is not zero or no signature octet follows it.
    pub const fn parse(bit_string_value: &'a [u8], what: &'static str) -> Result<Self, X509Error> {
        match bit_string_value {
            [SIGNATURE_BIT_STRING_UNUSED_BITS, octets @ ..] if !octets.is_empty() => {
                Ok(Self { octets })
            }
            _ => Err(X509Error::UnexpectedStructure(what)),
        }
    }

    /// The signature octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.octets
    }
}

/// Borrowed message octets covered by a cryptographic signature (for example
/// DER-encoded CMS signed attributes, canonicalized XML `ds:SignedInfo`, or
/// a JWS signing input).
///
/// Distinct from [`UnvalidatedSignature`] (the signature octets themselves)
/// and from arbitrary raw buffers (such as an uncanonicalized source
/// document), so signed-message and signature arguments cannot be swapped or
/// silently confused at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedMessage<'a>(&'a [u8]);

impl<'a> SignedMessage<'a> {
    /// Wrap borrowed message octets destined for signing or signature
    /// verification.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Borrow the message octets.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Length of the message in octets.
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.len()
    }

    /// Whether the message is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

/// External unvalidated signature octets entering host-side cryptographic
/// verification (such as an RSA signature block or fixed-width `r || s`
/// ECDSA output from a card, phone, XMLDSig, or JWS).
///
/// Distinct from [`SignatureOctets`], which proves the octets came from a
/// DER BIT STRING with zero unused bits, and from
/// [`crate::container::Signature`], which carries an algorithm marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnvalidatedSignature<'a>(&'a [u8]);

impl<'a> UnvalidatedSignature<'a> {
    /// Wrap unvalidated signature octets at an external verification boundary.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Borrow the unvalidated signature octets.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Length of the signature in octets.
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.len()
    }

    /// Whether the signature octets are empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

/// A certificate's `serialNumber`, the value octets of its INTEGER
/// (RFC 5280 sec.4.1.2.2): no tag, no length, the leading sign octet
/// kept as encoded, so OCSP and CRL comparisons see what the issuer
/// wrote. A value exists only through [`Self::parse`], which checked
/// the INTEGER tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerialNumber<'a> {
    /// The INTEGER value octets.
    pub(super) octets: &'a [u8],
}

impl<'a> SerialNumber<'a> {
    /// The serial number held in `element`, which must be an INTEGER.
    ///
    /// # Errors
    /// [`X509Error::UnexpectedStructure`] when `element` is not an
    /// INTEGER.
    pub fn parse(element: ::spki::der::asn1::AnyRef<'a>) -> Result<Self, X509Error> {
        use ::spki::der::{Tag, Tagged as _};
        if element.tag() != Tag::Integer {
            return Err(X509Error::UnexpectedStructure("serialNumber not INTEGER"));
        }
        Ok(Self {
            octets: element.value(),
        })
    }

    /// The INTEGER value octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.octets
    }
}
