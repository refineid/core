// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Minimal X.509 v3 certificate parser, scoped to what
//! card-status needs.
//!
//! Extracts: serial number, issuer DN bytes, subject DN bytes,
//! the subject's common name, the validity window, the CRL
//! distribution-point URLs, and the OCSP responder URLs carried
//! in v3 extensions.
//!
//! Layered on `ber`; no full ASN.1 stack pulled in. The
//! parser is deliberately narrow: it does **not** verify
//! signatures, does **not** parse public-key parameters (that
//! lives in `crypto::*` once the PIN-protected paths port), and
//! does **not** interpret name attributes beyond the subject CN.
//! Fields hold references into the input DER -- the caller owns
//! the backing buffer.

use crate::container::{
    EcdsaDer, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, RsaPssSha256, Signature,
};
use crate::ecdsa::{EcdsaError, Sec1UncompressedPoint, extract_ec_pubkey, verify_prehashed};
use crate::identity::{
    CommonName, GivenNamesText, OrganizationName, Peuin, SplitGivenNames, SubjectIdentity, Surname,
};
use crate::oid::{Oid, known};
use crate::rsa::{
    RsaModulus, RsaPublicExponent, RsaPublicKey, RsaVerifyError, verify_pkcs1v15_sha384,
    verify_pkcs1v15_sha512,
};
use refineid_ber::Oid as BerOid;
use refineid_ber::{
    BerError, BerTag, BerTlv, BerTlvAny, BerTlvIter, BitString, Boolean, Integer, OctetString,
    Sequence,
};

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

/// Universal ASN.1 NULL tag used by the OCSP no-check extension.
const TAG_NULL: u16 = 0x05;
/// Context-specific primitive `[0]` (`keyIdentifier` inside
/// `AuthorityKeyIdentifier`, RFC 5280 §4.2.1.1).
const TAG_AKI_KEY_IDENTIFIER: u16 = 0x80;

// ----- OIDs -----
//
// Aliases of the canonical `crate::oid::known` constants
// (typed `Oid<'static>`), kept under their familiar short
// local names so call sites read naturally. One source of
// truth for the byte sequences is in `crate::oid`; if you
// need a new OID, add it there and re-alias here.

/// `OID_KEY_USAGE` constant.
const OID_KEY_USAGE: Oid<'static> = known::KEY_USAGE;
/// `OID_BASIC_CONSTRAINTS` constant.
const OID_BASIC_CONSTRAINTS: Oid<'static> = known::BASIC_CONSTRAINTS;
/// `OID_EXT_KEY_USAGE` constant.
const OID_EXT_KEY_USAGE: Oid<'static> = known::EXT_KEY_USAGE;
/// `OID_SUBJECT_KEY_IDENTIFIER` constant.
const OID_SUBJECT_KEY_IDENTIFIER: Oid<'static> = known::SUBJECT_KEY_IDENTIFIER;
/// `OID_AUTHORITY_KEY_IDENTIFIER` constant.
const OID_AUTHORITY_KEY_IDENTIFIER: Oid<'static> = known::AUTHORITY_KEY_IDENTIFIER;

/// `OID_RSA_ENCRYPTION` constant.
const OID_RSA_ENCRYPTION: Oid<'static> = known::RSA_ENCRYPTION;
/// `OID_EC_PUBLIC_KEY` constant.
const OID_EC_PUBLIC_KEY: Oid<'static> = known::EC_PUBLIC_KEY;

/// `OID_SECP384R1` constant.
const OID_SECP384R1: Oid<'static> = known::SECP384R1;
/// `OID_SECP256R1` constant.
const OID_SECP256R1: Oid<'static> = known::SECP256R1;
/// `OID_BRAINPOOL_P384R1` constant.
const OID_BRAINPOOL_P384R1: Oid<'static> = known::BRAINPOOL_P384R1;
/// `OID_BRAINPOOL_P256R1` constant.
const OID_BRAINPOOL_P256R1: Oid<'static> = known::BRAINPOOL_P256R1;

/// `OID_KP_SERVER_AUTH` constant.
const OID_KP_SERVER_AUTH: Oid<'static> = known::KP_SERVER_AUTH;
/// `OID_KP_CLIENT_AUTH` constant.
const OID_KP_CLIENT_AUTH: Oid<'static> = known::KP_CLIENT_AUTH;
/// `OID_KP_CODE_SIGNING` constant.
const OID_KP_CODE_SIGNING: Oid<'static> = known::KP_CODE_SIGNING;
/// `OID_KP_EMAIL_PROTECTION` constant.
const OID_KP_EMAIL_PROTECTION: Oid<'static> = known::KP_EMAIL_PROTECTION;
/// `OID_KP_TIME_STAMPING` constant.
const OID_KP_TIME_STAMPING: Oid<'static> = known::KP_TIME_STAMPING;
/// `OID_KP_OCSP_SIGNING` constant.
const OID_KP_OCSP_SIGNING: Oid<'static> = known::KP_OCSP_SIGNING;
/// `OID_ANY_EXTENDED_KEY_USAGE` constant.
const OID_ANY_EXTENDED_KEY_USAGE: Oid<'static> = known::ANY_EXTENDED_KEY_USAGE;
/// `OID_KP_DOCUMENT_SIGNING` constant.
const OID_KP_DOCUMENT_SIGNING: Oid<'static> = known::KP_DOCUMENT_SIGNING;
/// `OID_KP_ADOBE_AUTHENTIC_DOCUMENTS` constant.
const OID_KP_ADOBE_AUTHENTIC_DOCUMENTS: Oid<'static> = known::KP_ADOBE_AUTHENTIC_DOCUMENTS;

// ----- Errors -----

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
    octets: &'a [u8],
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

/// A certificate's `serialNumber`, the value octets of its INTEGER
/// (RFC 5280 sec.4.1.2.2): no tag, no length, the leading sign octet
/// kept as encoded, so OCSP and CRL comparisons see what the issuer
/// wrote. A value exists only through [`Self::parse`], which checked
/// the INTEGER tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerialNumber<'a> {
    /// The INTEGER value octets.
    octets: &'a [u8],
}

impl<'a> SerialNumber<'a> {
    /// The serial number held in `element`, which must be an INTEGER.
    ///
    /// # Errors
    /// [`X509Error::UnexpectedStructure`] when `element` is not an
    /// INTEGER.
    pub fn parse(element: spki::der::asn1::AnyRef<'a>) -> Result<Self, X509Error> {
        use spki::der::{Tag, Tagged as _};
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

// ----- Types -----

/// X.509 v3 certificate, parsed for card-status purposes.
///
/// `Copy` since every field is either an `&'a [u8]` borrow or a
/// `Copy` typed wrapper -- the struct is just a bundle of views
/// over the same input buffer. Cheap to pass by value.
#[derive(Debug, Clone, Copy)]
pub struct Certificate<'a> {
    /// Whole certificate DER as handed in.
    pub raw_der: &'a [u8],
    /// `tbsCertificate` SEQUENCE bytes including its outer tag +
    /// length -- exactly the bytes covered by the signature.
    pub tbs_der: &'a [u8],
    /// `serialNumber` ([`SerialNumber`]).
    pub serial_der: SerialNumber<'a>,
    /// `issuer` Distinguished Name (the whole `Name` SEQUENCE,
    /// outer tag/length included). Typed [`Name`] so attribute
    /// lookups are methods and the DN bytes -- needed for an OCSP
    /// `IssuerNameHash` -- come out via [`Name::as_der`].
    pub issuer: Name<'a>,
    /// `subject` Distinguished Name as a typed [`Name`] view.
    pub subject: Name<'a>,
    /// `notBefore` from the cert's validity window (RFC 5280
    /// §4.1.2.5). Decoded from `UTCTime` / `GeneralizedTime` by
    /// x509-cert -- the `UTCTime` year is normalised to 4 digits
    /// per RFC 5280 §4.1.2.5.1.
    pub not_before: DateTime,
    /// `notAfter` from the cert's validity window. See
    /// [`Certificate::not_before`] for the encoding rules; the
    /// pair `(not_before, not_after)` defines the cert's
    /// temporal validity per RFC 5280 §4.1.2.5.
    pub not_after: DateTime,
    /// `subjectPublicKeyInfo`, parse-validated at cert-parse
    /// time. Access the DER bytes via [`SpkiDer::as_der`] and
    /// the algorithm summary via [`SpkiDer::algorithm`].
    pub spki: SpkiDer<'a>,
    /// `extensions` SEQUENCE value bytes (inside the `[3]` EXPLICIT
    /// wrapper) -- a sequence of Extension SEQUENCEs, ready for
    /// per-OID lookup. `None` for cert v1.
    pub extensions: Option<&'a [u8]>,
    /// Signature algorithm OID body (the value of the `06 LL`
    /// TLV inside `signatureAlgorithm`). E.g.
    /// `1.2.840.113549.1.1.11` for sha256WithRSAEncryption.
    /// Typed via [`crate::oid::Oid`] -- the parser validates the
    /// OID structure at the cert-parse trust boundary.
    pub signature_alg_oid: Oid<'a>,
    /// The `signature` octets ([`SignatureOctets`]).
    pub signature_bits: SignatureOctets<'a>,
}

impl<'a> Certificate<'a> {
    /// Verify that this certificate was signed by `issuer`. Looks
    /// up the signature algorithm from `self` and pulls the
    /// issuer's public key from the issuer cert's SPKI.
    ///
    /// `issuer` is taken by value (`Certificate<'_>` is a small
    /// `Copy`-friendly view of borrowed fields, so this is no
    /// more expensive than passing a reference).
    ///
    /// # Errors
    /// [`VerifyError`] as for the inner signature-verification
    /// helpers (unsupported algorithm, RSA verify failure, etc.).
    pub fn verify_signed_by(&self, issuer: Certificate<'_>) -> Result<(), VerifyError> {
        verify_tbs_signature(TbsSignature {
            tbs_der: self.tbs_der,
            signature_alg_oid: self.signature_alg_oid,
            signature_bits: self.signature_bits,
            issuer_spki: issuer.spki,
        })
    }

    /// Return the Subject Key Identifier (`2.5.29.14`, RFC 5280
    /// §4.2.1.2) key-identifier octets when present and well formed.
    ///
    /// Returns `None` when the extension is absent, empty, or malformed.
    #[must_use]
    pub fn subject_key_identifier(&self) -> Option<&'a [u8]> {
        self.extensions
            .and_then(X509Helpers::extract_subject_key_identifier)
    }

    /// Return the `keyIdentifier` field (`[0] IMPLICIT OCTET STRING`)
    /// of the Authority Key Identifier extension (`2.5.29.35`, RFC 5280
    /// §4.2.1.1) when present and well formed.
    ///
    /// Returns `None` when the extension or its `keyIdentifier` field is
    /// absent, empty, duplicated, or malformed.
    #[must_use]
    pub fn authority_key_identifier_key_id(&self) -> Option<&'a [u8]> {
        self.extensions
            .and_then(X509Helpers::extract_authority_key_identifier_key_id)
    }
}

/// A typed X.509 `Name` (Distinguished Name) view.
///
/// Wraps the DER bytes of a `RDNSequence` so callers pass a `Name`,
/// never a raw `&[u8]` DN blob. A `Name` is one DER TLV; the
/// `RelativeDistinguishedName`s inside it are not walked at
/// construction. [`Name::try_from`] is the boundary that mints one
/// from raw bytes.
///
/// `PartialEq`/`Eq` compare the underlying DN DER byte-for-byte --
/// the exact-match test for OCSP `IssuerNameHash` and byte-identical
/// comparisons. Use [`Name::semantically_eq`] for RFC 5280 §7.1
/// Distinguished Name matching across re-encoded string types,
/// case/whitespace differences, and unordered multi-valued RDNs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name<'a> {
    /// DER bytes of the `RDNSequence` (the whole `Name` SEQUENCE).
    dn_der: &'a [u8],
}

impl<'a> Name<'a> {
    /// The DN's DER bytes (e.g. for an OCSP `IssuerNameHash`).
    #[must_use]
    pub const fn as_der(&self) -> &'a [u8] {
        self.dn_der
    }

    /// Return the last matching `DirectoryString` (or `IA5String`) DN
    /// attribute whose type OID matches `oid_body`.
    ///
    /// Fails closed (`None`) when this `Name` is malformed or carries no
    /// matching decodable attribute.
    #[must_use]
    pub fn dn_attribute(&self, oid_body: Oid<'_>) -> Option<String> {
        let rdns = X509Helpers::decode_name_rdns(self.dn_der)?;
        let mut found: Option<String> = None;
        for rdn in rdns {
            for (oid, value) in rdn {
                if oid == oid_body
                    && let Some(text) = X509Helpers::decode_directory_string(value)
                {
                    found = Some(text);
                }
            }
        }
        found
    }

    /// `commonName` (X.520 `cn`, OID `2.5.4.3`).
    #[must_use]
    pub fn common_name(&self) -> Option<CommonName> {
        CommonName::new(self.dn_attribute(known::COMMON_NAME)?).ok()
    }

    /// `surName` (X.520 `sn`, OID `2.5.4.4`).
    #[must_use]
    pub fn surname(&self) -> Option<Surname> {
        Surname::new(self.dn_attribute(known::SURNAME)?).ok()
    }

    /// `givenName` (X.520 `gn`, OID `2.5.4.42`), split into typed slots.
    #[must_use]
    pub fn given_names(&self) -> SplitGivenNames {
        self.dn_attribute(known::GIVEN_NAME)
            .map_or_else(SplitGivenNames::default, |raw| {
                GivenNamesText::new(raw)
                    .map_or_else(|_err| SplitGivenNames::default(), |text| text.split())
            })
    }

    /// `organizationName` (X.520 `o`, OID `2.5.4.10`), verbatim. Present
    /// on an organization card's certificate, absent on a citizen's.
    #[must_use]
    pub fn organization_name(&self) -> Option<OrganizationName> {
        OrganizationName::new(self.dn_attribute(known::ORGANIZATION_NAME)?).ok()
    }

    /// PEUIN / SATU from the `serialNumber` DN attribute (OID `2.5.4.5`).
    #[must_use]
    pub fn peuin(&self) -> Option<Peuin> {
        Peuin::new(&self.dn_attribute(known::SERIAL_NUMBER)?).ok()
    }

    /// Extract all typed subject identity attributes into a
    /// [`SubjectIdentity`].
    #[must_use]
    pub fn subject_identity(&self) -> SubjectIdentity {
        SubjectIdentity::from_name(*self)
    }

    /// Compare two Distinguished Names for semantic equality per
    /// RFC 5280 §7.1 and RFC 4518:
    ///
    /// - `RDNSequence` order is significant;
    /// - within each `RelativeDistinguishedName` (`SET OF`), attribute
    ///   order is insignificant and matched one-to-one;
    /// - attribute type OIDs must match;
    /// - `DirectoryString` values (`UTF8String`, `PrintableString`,
    ///   `TeletexString`, `BMPString`, `UniversalString`) compare equal
    ///   across encodings after case folding and whitespace collapsing;
    /// - `IA5String` values compare case-insensitively with whitespace
    ///   collapsing against other `IA5String` values;
    /// - all other attribute value types require identical tag and bytes.
    ///
    /// Fails closed (`false`) if either `Name` is malformed.
    #[must_use]
    pub fn semantically_eq(&self, other: Name<'_>) -> bool {
        let Some(lhs_rdns) = X509Helpers::decode_name_rdns(self.dn_der) else {
            return false;
        };
        let Some(rhs_rdns) = X509Helpers::decode_name_rdns(other.dn_der) else {
            return false;
        };
        if lhs_rdns.len() != rhs_rdns.len() {
            return false;
        }
        lhs_rdns.iter().zip(rhs_rdns.iter()).all(|(lhs, rhs)| {
            if lhs.len() != rhs.len() {
                return false;
            }
            let mut matched = vec![false; rhs.len()];
            lhs.iter().all(|lhs_atv| {
                for (index, rhs_atv) in rhs.iter().enumerate() {
                    if let Some(slot) = matched.get_mut(index)
                        && !*slot
                        && X509Helpers::atvs_semantically_eq(*lhs_atv, *rhs_atv)
                    {
                        *slot = true;
                        return true;
                    }
                }
                false
            })
        })
    }
}

/// Boundary parser: mint a [`Name`] from raw DN DER. Checks that the
/// bytes are exactly one DER TLV with the SEQUENCE tag; the
/// `RelativeDistinguishedName`s inside are not walked (see [`Name`]).
impl<'a> TryFrom<&'a [u8]> for Name<'a> {
    type Error = X509Error;
    fn try_from(dn_der: &'a [u8]) -> Result<Self, X509Error> {
        use spki::der::asn1::AnyRef;
        use spki::der::{Decode as _, Tag, Tagged as _};
        let any = AnyRef::from_der(dn_der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("Name not a TLV"))?;
        if any.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("Name not SEQUENCE"));
        }
        Ok(Self { dn_der })
    }
}

/// Owning wrapper around a parsed X.509 certificate.
///
/// Holds the cert's DER bytes plus a re-parseable view. Public
/// entry point under typing-discipline rule D: free
/// `parse_certificate` returns `Certificate<'_>` (a borrowed
/// view tied to the input) so the rule-D-clean form is to wrap
/// the bytes in an [`OwnedCert`] and call [`OwnedCert::view`]
/// when a borrowed view is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedCert {
    /// `der` field.
    der: Vec<u8>,
}

impl OwnedCert {
    /// Parse `der` as an X.509 certificate, allocating an owned
    /// copy of the bytes so the wrapper is independent of the
    /// input borrow.
    ///
    /// # Errors
    /// [`X509Error`] from the cert parser.
    pub fn from_der(der: &[u8]) -> Result<Self, X509Error> {
        let bytes = der.as_ref().to_vec();
        Certificate::from_der(&bytes)?;
        Ok(Self { der: bytes })
    }

    /// Re-parse the owned DER and hand back the borrowed view.
    ///
    /// # Performance
    /// Parses the DER on **every call** (O(n) in the DER length). For
    /// repeated field access bind the view once (`let cert = owned.view();`)
    /// and reuse it, rather than calling `view()` per field.
    ///
    /// # Panics
    /// Never -- [`from_der`] validated at construction.
    ///
    /// [`from_der`]: Self::from_der.
    // Invariant: OwnedCert::from_der ran the certificate parser
    // over the same byte buffer; re-parse of identical bytes
    // cannot fail.
    #[must_use]
    pub fn view(&self) -> Certificate<'_> {
        #[expect(
            clippy::expect_used,
            reason = "OwnedCert::from_der validated the exact DER bytes at construction"
        )]
        Certificate::from_der(&self.der).expect("invariant: from_der validated DER at construction")
    }

    /// Raw DER bytes the wrapper owns.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Consume the wrapper and return the owned DER bytes.
    #[must_use]
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }
}

/// X.509 validity / revocation instants are surfaced as the `der`
/// crate's [`DateTime`] (`der::DateTime`), re-exported here so the
/// whole workspace shares one canonical time type. Both `UTCTime`
/// (`17`) and `GeneralizedTime` (`18`) decode into it; the x509-cert
/// decoders normalise a `UTCTime` `YY` per RFC 5280 §4.1.2.5.1
/// (`YY < 50 -> 20YY`, else `19YY`).
///
/// `der::DateTime` is anchored to the Unix epoch, so its floor is
/// 1970-01-01 and it carries `Ord` / `unix_duration` directly. X.509
/// postdates 1970, so the floor never excludes a real certificate
/// instant.
pub use spki::der::DateTime;

// ----- Public parsing entrypoint -----

/// Parse a complete X.509 v3 certificate DER blob.
///
/// # Errors
/// Any BER-level decode failure, or a top-level shape that
/// doesn't look like `Certificate ::= SEQUENCE { TBSCertificate,
/// AlgorithmIdentifier, BIT STRING }`.
impl<'a> Certificate<'a> {
    /// Parse a complete X.509 v3 certificate DER blob.
    ///
    /// # Errors
    /// Any BER-level decode failure, or a top-level shape that does not
    /// look like `Certificate ::= SEQUENCE { TBSCertificate,
    /// AlgorithmIdentifier, BIT STRING }`.
    pub fn from_der(der: &'a [u8]) -> Result<Self, X509Error> {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
        // signature }. Walk the three children with the vetted `der`
        // reader, capturing each as its exact input-borrowed TLV slice
        // (Reader::tlv_bytes) -- tbsCertificate therefore stays the
        // precise signed bytes (no re-encode), with no hand-rolled walk.
        use spki::der::asn1::AnyRef;
        use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

        let cert = AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("Certificate not a TLV"))?;
        if cert.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("Certificate not SEQUENCE"));
        }
        let mut reader = SliceReader::new(cert.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("Certificate body"))?;
        // tbsCertificate -- the exact bytes the issuer signed.
        let tbs_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertificate"))?;
        let sig_alg_tlv = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("signatureAlgorithm"))?;
        let sig_tlv = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("signature"))?;
        if !reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(
                "Certificate trailing fields",
            ));
        }

        // signatureAlgorithm SEQUENCE { OID, params? } -- enforce RFC
        // parameter rules and exact arity.
        let signature_alg_oid =
            parse_signature_algorithm_identifier(sig_alg_tlv, "signatureAlgorithm")?;

        // signature BIT STRING (RFC 5280 sec.4.1.1.3) -- whole octets
        // behind a zero unused-bits octet.
        let sig_any = AnyRef::from_der(sig_tlv)
            .map_err(|_ignored| X509Error::UnexpectedStructure("signature not a TLV"))?;
        if sig_any.tag() != Tag::BitString {
            return Err(X509Error::UnexpectedStructure("signature not BIT STRING"));
        }
        let signature_bits = SignatureOctets::parse(sig_any.value(), "signature BIT STRING")?;

        let certificate = parse_tbs(tbs_der, der, signature_alg_oid, signature_bits)?;
        // RFC 5280 sec.4.1.1.2: signatureAlgorithm MUST contain the
        // same algorithm identifier as tbsCertificate.signature.
        if certificate.tbs_signature_algorithm_der != sig_alg_tlv {
            return Err(X509Error::UnexpectedStructure(
                "signatureAlgorithm differs from tbsCertificate.signature",
            ));
        }
        Ok(certificate.certificate)
    }
}

/// A parsed `TBSCertificate` and the exact `signature`
/// `AlgorithmIdentifier` it carries, for the RFC 5280 sec.4.1.1.2
/// comparison against the outer `signatureAlgorithm`.
struct ParsedTbs<'a> {
    /// The certificate view.
    certificate: Certificate<'a>,
    /// `tbsCertificate.signature`, tag and length included.
    tbs_signature_algorithm_der: &'a [u8],
}

/// Decode a `TBSCertificate` SEQUENCE into a borrowing
/// [`Certificate`].
///
/// RFC 5280 §4.1.2 -- `TBSCertificate` carries every field
/// covered by the issuer's signature. `tbs_der` is the whole
/// `TBSCertificate` `SEQUENCE` TLV (tag, length, and value);
/// `raw` is the full certificate DER; `signature_alg_oid`
/// and `signature_bits` come from the outer wrapper. Caller
/// compares the returned inner `signature` field with the wrapper's
/// `signatureAlgorithm`.
fn parse_tbs<'a>(
    tbs_der: &'a [u8],
    raw: &'a [u8],
    signature_alg_oid: Oid<'a>,
    signature_bits: SignatureOctets<'a>,
) -> Result<ParsedTbs<'a>, X509Error> {
    // tbsCertificate ::= SEQUENCE {
    //     version         [0] EXPLICIT Version DEFAULT v1,
    //     serialNumber    INTEGER,
    //     signature       AlgorithmIdentifier,
    //     issuer          Name,
    //     validity        SEQUENCE { notBefore Time, notAfter Time },
    //     subject         Name,
    //     subjectPublicKeyInfo SubjectPublicKeyInfo,
    //     issuerUniqueID  [1] IMPLICIT UniqueIdentifier OPTIONAL,
    //     subjectUniqueID [2] IMPLICIT UniqueIdentifier OPTIONAL,
    //     extensions      [3] EXPLICIT Extensions OPTIONAL
    // }
    use spki::der::asn1::{AnyRef, UintRef};
    use spki::der::{Decode as _, Reader as _, SliceReader, Tag, TagNumber, Tagged as _};

    /// X.509 `TBSCertificate` `Version` values (RFC 5280 §4.1.2.1).
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TbsVersion {
        /// `v1(0)` -- default when `[0]` is absent.
        V1,
        /// `v2(1)` -- permits `issuerUniqueID` and `subjectUniqueID`.
        V2,
        /// `v3(2)` -- permits `issuerUniqueID`, `subjectUniqueID`, and `extensions`.
        V3,
    }

    /// Progression through the optional trailing fields of `TBSCertificate`
    /// (`issuerUniqueID [1]`, `subjectUniqueID [2]`, `extensions [3]`) per
    /// RFC 5280 §4.1.2.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TrailingStage {
        /// Before any optional trailing field.
        BeforeIssuerUniqueId,
        /// After `issuerUniqueID [1]`.
        AfterIssuerUniqueId,
        /// After `subjectUniqueID [2]`.
        AfterSubjectUniqueId,
        /// After `extensions [3]`; no further fields may follow.
        AfterExtensions,
    }

    /// `Version` `v1(0)` (RFC 5280 §4.1).
    const X509_VERSION_V1: u8 = 0;
    /// `Version` `v2(1)` (RFC 5280 §4.1).
    const X509_VERSION_V2: u8 = 1;
    /// `Version` `v3(2)` (RFC 5280 §4.1).
    const X509_VERSION_V3: u8 = 2;

    // [0] EXPLICIT version wrapper / [1], [2] IMPLICIT UniqueIdentifier /
    // [3] EXPLICIT extensions wrapper context tags.
    const VERSION_TAG: Tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(0),
    };
    const ISSUER_UNIQUE_ID_TAG: Tag = Tag::ContextSpecific {
        constructed: false,
        number: TagNumber(1),
    };
    const SUBJECT_UNIQUE_ID_TAG: Tag = Tag::ContextSpecific {
        constructed: false,
        number: TagNumber(2),
    };
    const EXTENSIONS_TAG: Tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(3),
    };

    let tbs = AnyRef::from_der(tbs_der)
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertificate not a TLV"))?;
    if tbs.tag() != Tag::Sequence {
        return Err(X509Error::UnexpectedStructure(
            "tbsCertificate not SEQUENCE",
        ));
    }
    let mut reader = SliceReader::new(tbs.value())
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertificate body"))?;

    // version [0] EXPLICIT (optional) then serialNumber INTEGER. Read
    // the first child; if it is the [0] wrapper, validate its inner
    // RFC 5280 Version (0..=2) and read the serial next.
    let first = AnyRef::from_der(
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("TBS first field"))?,
    )
    .map_err(|_ignored| X509Error::UnexpectedStructure("TBS first field"))?;
    let (tbs_version, serial_any) = if first.tag() == VERSION_TAG {
        let version_uint = UintRef::from_der(first.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("TBS version"))?;
        let parsed_version = match version_uint.as_bytes() {
            [] | [X509_VERSION_V1] => TbsVersion::V1,
            [X509_VERSION_V2] => TbsVersion::V2,
            [X509_VERSION_V3] => TbsVersion::V3,
            _ => return Err(X509Error::UnexpectedStructure("TBS version")),
        };
        let next = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("serialNumber"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("serialNumber"))?;
        (parsed_version, next)
    } else {
        (TbsVersion::V1, first)
    };
    let serial_der = SerialNumber::parse(serial_any)?;

    // signature AlgorithmIdentifier -- kept whole for the comparison
    // with the outer signatureAlgorithm.
    let tbs_signature_algorithm_der = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("TBS signature alg"))?;

    // issuer Name -- validated as a single SEQUENCE TLV via Name::try_from.
    let issuer = Name::try_from(
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("issuer"))?,
    )?;

    // validity SEQUENCE { notBefore, notAfter } -- decoded by
    // x509-cert from the whole TLV bytes.
    let validity_tlv = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("validity"))?;
    let validity =
        x509_cert::time::Validity::<x509_cert::certificate::Rfc5280>::from_der(validity_tlv)
            .map_err(|_ignored| X509Error::InvalidTime)?;
    let (not_before, not_after) = (
        validity.not_before.to_date_time(),
        validity.not_after.to_date_time(),
    );

    // subject Name -- validated as a single SEQUENCE TLV via Name::try_from.
    let subject = Name::try_from(
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("subject"))?,
    )?;

    // subjectPublicKeyInfo -- whole SEQUENCE bytes, parse-validated
    // via SpkiDer.
    let spki_der_bytes = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("subjectPublicKeyInfo"))?;
    let spki: SpkiDer<'_> = spki_der_bytes.try_into()?;

    // Remaining optional children: issuerUniqueID [1] IMPLICIT BIT STRING,
    // subjectUniqueID [2] IMPLICIT BIT STRING, and extensions [3] EXPLICIT
    // Extensions, in strictly ascending tag order without duplicates.
    let mut stage = TrailingStage::BeforeIssuerUniqueId;
    let mut extensions: Option<&[u8]> = None;
    while !reader.is_finished() {
        let child = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("TBS trailing field"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("TBS trailing field"))?;
        if child.tag() == ISSUER_UNIQUE_ID_TAG
            && matches!(tbs_version, TbsVersion::V2 | TbsVersion::V3)
            && matches!(stage, TrailingStage::BeforeIssuerUniqueId)
        {
            X509Helpers::validate_implicit_bit_string(child.value(), "issuerUniqueID")?;
            stage = TrailingStage::AfterIssuerUniqueId;
        } else if child.tag() == SUBJECT_UNIQUE_ID_TAG
            && matches!(tbs_version, TbsVersion::V2 | TbsVersion::V3)
            && matches!(
                stage,
                TrailingStage::BeforeIssuerUniqueId | TrailingStage::AfterIssuerUniqueId
            )
        {
            X509Helpers::validate_implicit_bit_string(child.value(), "subjectUniqueID")?;
            stage = TrailingStage::AfterSubjectUniqueId;
        } else if child.tag() == EXTENSIONS_TAG
            && matches!(tbs_version, TbsVersion::V3)
            && !matches!(stage, TrailingStage::AfterExtensions)
        {
            // [3] EXPLICIT wraps a non-empty SEQUENCE OF Extension (RFC 5280
            // §4.1.2.9, §4.2); carry that inner SEQUENCE's value bytes.
            let inner_seq = AnyRef::from_der(child.value())
                .map_err(|_ignored| X509Error::UnexpectedStructure("extensions not a TLV"))?;
            if inner_seq.tag() != Tag::Sequence {
                return Err(X509Error::UnexpectedStructure("extensions not SEQUENCE"));
            }
            if inner_seq.value().is_empty() {
                return Err(X509Error::UnexpectedStructure("empty extensions"));
            }
            extensions = Some(inner_seq.value());
            stage = TrailingStage::AfterExtensions;
        } else {
            return Err(X509Error::UnexpectedStructure("TBS trailing field"));
        }
    }

    Ok(ParsedTbs {
        certificate: Certificate {
            raw_der: raw,
            tbs_der,
            serial_der,
            issuer,
            subject,
            not_before,
            not_after,
            spki,
            extensions,
            signature_alg_oid,
            signature_bits,
        },
        tbs_signature_algorithm_der,
    })
}

/// Helpers hosted on a unit struct (typing-discipline: no
/// free fns with borrowed parameters; see
/// `Documentation/policy/refinement-types.md`).
struct X509Helpers;

impl X509Helpers {
    /// Validate the value bytes of an `IMPLICIT BIT STRING` field under DER
    /// rules (X.690 §8.6, §11.2.1): leading unused-bits count `0..=7`, zero
    /// when no content octets follow, and unused low bits cleared.
    fn validate_implicit_bit_string(value: &[u8], what: &'static str) -> Result<(), X509Error> {
        let &[unused_bits, ref octets @ ..] = value else {
            return Err(X509Error::UnexpectedStructure(what));
        };
        spki::der::asn1::BitStringRef::new(unused_bits, octets)
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        if unused_bits > 0
            && octets
                .last()
                .is_some_and(|&last| last & ((1_u8 << unused_bits) - 1) != 0)
        {
            return Err(X509Error::UnexpectedStructure(what));
        }
        Ok(())
    }

    /// Find the first extension whose OID matches `oid_value`
    /// and return the wrapped `extnValue` OCTET STRING contents
    /// (the inner DER). The extension SEQUENCE is `{ OID,
    /// BOOLEAN critical OPTIONAL, OCTET STRING extnValue }`.
    fn find_extension<'a>(extensions: &'a [u8], oid_value: Oid<'_>) -> Option<&'a [u8]> {
        find_extension_with_meta(extensions, oid_value).map(|m| m.value)
    }

    /// Decode `SubjectKeyIdentifier ::= OCTET STRING` (RFC 5280 §4.2.1.2).
    fn extract_subject_key_identifier(extensions: &[u8]) -> Option<&[u8]> {
        let extn_value = Self::find_extension(extensions, OID_SUBJECT_KEY_IDENTIFIER)?;
        let octet = BerTlv::<OctetString>::parse(extn_value).ok()?;
        if octet.size() != extn_value.len() || octet.value().is_empty() {
            return None;
        }
        Some(octet.value())
    }

    /// Decode `AuthorityKeyIdentifier.keyIdentifier` (`[0] IMPLICIT
    /// OCTET STRING`, RFC 5280 §4.2.1.1).
    fn extract_authority_key_identifier_key_id(extensions: &[u8]) -> Option<&[u8]> {
        let extn_value = Self::find_extension(extensions, OID_AUTHORITY_KEY_IDENTIFIER)?;
        let seq = BerTlv::<Sequence>::parse(extn_value).ok()?;
        if seq.size() != extn_value.len() {
            return None;
        }
        let mut key_id: Option<&[u8]> = None;
        for child in BerTlvIter::new(seq.value()) {
            let child = child.ok()?;
            if child.tag() == TAG_AKI_KEY_IDENTIFIER {
                if key_id.is_some() || child.value().is_empty() {
                    return None;
                }
                key_id = Some(child.value());
            }
        }
        key_id
    }

    /// Decode an X.509 `Name` (`RDNSequence`) into its list of RDNs, each
    /// containing `(AttributeType, AttributeValue)` pairs.
    fn decode_name_rdns<'a>(
        dn_der: &'a [u8],
    ) -> Option<Vec<Vec<(Oid<'a>, spki::der::asn1::AnyRef<'a>)>>> {
        use spki::der::asn1::AnyRef;
        use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

        let outer = AnyRef::from_der(dn_der).ok()?;
        if outer.tag() != Tag::Sequence {
            return None;
        }
        let mut rdn_reader = SliceReader::new(outer.value()).ok()?;
        let mut rdns = Vec::new();
        while !rdn_reader.is_finished() {
            let rdn = AnyRef::from_der(rdn_reader.tlv_bytes().ok()?).ok()?;
            if rdn.tag() != Tag::Set {
                return None;
            }
            let mut atv_reader = SliceReader::new(rdn.value()).ok()?;
            let mut atvs = Vec::new();
            while !atv_reader.is_finished() {
                let atv = AnyRef::from_der(atv_reader.tlv_bytes().ok()?).ok()?;
                if atv.tag() != Tag::Sequence {
                    return None;
                }
                let mut fields = SliceReader::new(atv.value()).ok()?;
                let oid_any = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
                if oid_any.tag() != Tag::ObjectIdentifier {
                    return None;
                }
                let oid = Oid::new(oid_any.value()).ok()?;
                let value = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
                if !fields.is_finished() {
                    return None;
                }
                atvs.push((oid, value));
            }
            if atvs.is_empty() {
                return None;
            }
            rdns.push(atvs);
        }
        Some(rdns)
    }

    /// Compare two `AttributeTypeAndValue` entries per RFC 5280 §7.1.
    fn atvs_semantically_eq(
        lhs: (Oid<'_>, spki::der::asn1::AnyRef<'_>),
        rhs: (Oid<'_>, spki::der::asn1::AnyRef<'_>),
    ) -> bool {
        use spki::der::{Tag, Tagged as _};

        if lhs.0 != rhs.0 {
            return false;
        }
        let lhs_tag = lhs.1.tag();
        let rhs_tag = rhs.1.tag();
        if Self::is_directory_string_tag(lhs_tag) && Self::is_directory_string_tag(rhs_tag) {
            let Some(lhs_text) = Self::decode_asn1_string(lhs.1) else {
                return false;
            };
            let Some(rhs_text) = Self::decode_asn1_string(rhs.1) else {
                return false;
            };
            return Self::normalize_dn_string(&lhs_text) == Self::normalize_dn_string(&rhs_text);
        }
        if lhs_tag == Tag::Ia5String && rhs_tag == Tag::Ia5String {
            let Some(lhs_text) = Self::decode_asn1_string(lhs.1) else {
                return false;
            };
            let Some(rhs_text) = Self::decode_asn1_string(rhs.1) else {
                return false;
            };
            return Self::normalize_dn_string(&lhs_text) == Self::normalize_dn_string(&rhs_text);
        }
        lhs_tag == rhs_tag && lhs.1.value() == rhs.1.value()
    }

    /// Whether `tag` belongs to ASN.1 `DirectoryString` (RFC 5280 §4.1.2.4).
    const fn is_directory_string_tag(tag: spki::der::Tag) -> bool {
        use spki::der::Tag;
        matches!(
            tag,
            Tag::Utf8String | Tag::PrintableString | Tag::TeletexString | Tag::BmpString
        )
    }

    /// Decode a `DirectoryString` or `IA5String` value to UTF-8 text for
    /// DN attribute extraction (printable ASCII without control characters
    /// for `PrintableString`, `IA5String`, and `TeletexString`; UCS-2
    /// non-surrogate code units for `BMPString`).
    fn decode_directory_string(any: spki::der::asn1::AnyRef<'_>) -> Option<String> {
        use spki::der::{Tag, Tagged as _};
        /// Octets per UCS-2 code unit in ASN.1 `BMPString` (X.690 §8.23.8).
        const BMP_UNIT_BYTES: usize = 2;

        let bytes = any.value();
        match any.tag() {
            Tag::Utf8String => core::str::from_utf8(bytes).ok().map(str::to_owned),
            Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => {
                if !bytes
                    .iter()
                    .all(|&byte| byte.is_ascii() && !byte.is_ascii_control())
                {
                    return None;
                }
                core::str::from_utf8(bytes).ok().map(str::to_owned)
            }
            Tag::BmpString => {
                let (chunks, remainder) = bytes.as_chunks::<BMP_UNIT_BYTES>();
                if !remainder.is_empty() {
                    return None;
                }
                let mut out = String::with_capacity(chunks.len());
                for &[hi, lo] in chunks {
                    // BMPString is UCS-2 (Basic Multilingual Plane only):
                    // `char::from_u32` rejects UTF-16 surrogate code units.
                    let code = u32::from(u16::from_be_bytes([hi, lo]));
                    out.push(char::from_u32(code)?);
                }
                Some(out)
            }
            _ => None,
        }
    }

    /// Decode a `DirectoryString` or `IA5String` value to UTF-8 text.
    fn decode_asn1_string(any: spki::der::asn1::AnyRef<'_>) -> Option<String> {
        use spki::der::{Tag, Tagged as _};
        /// Octets per UTF-16 code unit in ASN.1 `BMPString` (X.690 §8.23.8).
        const BMP_UNIT_BYTES: usize = 2;

        let bytes = any.value();
        match any.tag() {
            Tag::Utf8String => core::str::from_utf8(bytes).ok().map(str::to_owned),
            Tag::PrintableString | Tag::Ia5String => {
                if !bytes.is_ascii() {
                    return None;
                }
                core::str::from_utf8(bytes).ok().map(str::to_owned)
            }
            Tag::TeletexString => Some(bytes.iter().map(|&byte| char::from(byte)).collect()),
            Tag::BmpString => {
                let (chunks, remainder) = bytes.as_chunks::<BMP_UNIT_BYTES>();
                if !remainder.is_empty() {
                    return None;
                }
                let units: Vec<u16> = chunks.iter().copied().map(u16::from_be_bytes).collect();
                String::from_utf16(&units).ok()
            }
            _ => None,
        }
    }

    /// RFC 5280 §7.1 / RFC 4518 string preparation for DN matching:
    /// collapse whitespace runs to a single ASCII space, trim leading and
    /// trailing whitespace (preserving an all-whitespace non-empty string
    /// as a single space), and apply Unicode case folding.
    fn normalize_dn_string(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut has_word = false;
        for word in text.split_whitespace() {
            if has_word {
                out.push(' ');
            }
            for ch in word.chars().flat_map(char::to_lowercase) {
                out.push(ch);
            }
            has_word = true;
        }
        if !has_word && !text.is_empty() {
            out.push(' ');
        }
        out
    }
}

/// Same as `find_extension` but also reports whether the
/// extension carried `critical = TRUE`. Per RFC 5280 the
/// `critical` BOOLEAN defaults to FALSE when absent.
/// DER-encoded `BOOLEAN FALSE` content octet (X.690 sec.11.1).
const DER_BOOLEAN_FALSE: u8 = 0x00;
/// DER-encoded `BOOLEAN TRUE` content octet (X.690 sec.11.1).
const DER_BOOLEAN_TRUE: u8 = 0xFF;

#[must_use]
pub(crate) fn find_extension_with_meta<'a>(
    extensions: &'a [u8],
    oid_value: Oid<'_>,
) -> Option<ExtensionMeta<'a>> {
    use spki::der::asn1::AnyRef;
    use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    // Walk the SEQUENCE OF Extension with the vetted der reader.
    let mut reader = SliceReader::new(extensions).ok()?;
    while !reader.is_finished() {
        let Ok(ext_bytes) = reader.tlv_bytes() else {
            break;
        };
        let Ok(ext) = AnyRef::from_der(ext_bytes) else {
            continue;
        };
        if ext.tag() != Tag::Sequence {
            continue;
        }
        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN
        // DEFAULT FALSE, extnValue OCTET STRING }.
        let Ok(mut fields) = SliceReader::new(ext.value()) else {
            continue;
        };
        let Ok(oid_bytes) = fields.tlv_bytes() else {
            continue;
        };
        let Ok(oid) = AnyRef::from_der(oid_bytes) else {
            continue;
        };
        if oid.tag() != Tag::ObjectIdentifier || oid.value() != oid_value.as_bytes() {
            continue;
        }
        // Optional `critical BOOLEAN` -- absent encodes FALSE; when
        // present, X.690 sec.11.1 fixes DER encoding to
        // `DER_BOOLEAN_FALSE` or `DER_BOOLEAN_TRUE`.
        let Ok(mut next) = fields.tlv_bytes().and_then(AnyRef::from_der) else {
            return None;
        };
        let mut critical = false;
        if next.tag() == Tag::Boolean {
            critical = match next.value() {
                [DER_BOOLEAN_FALSE] => false,
                [DER_BOOLEAN_TRUE] => true,
                _ => return None,
            };
            let Ok(val) = fields.tlv_bytes().and_then(AnyRef::from_der) else {
                return None;
            };
            next = val;
        }
        if next.tag() != Tag::OctetString || !fields.is_finished() {
            return None;
        }
        return Some(ExtensionMeta {
            value: next.value(),
            critical,
        });
    }
    None
}

/// Per-extension metadata returned by `find_extension_with_meta`.
#[derive(Debug, Clone, Copy)]
pub struct ExtensionMeta<'a> {
    /// The `extnValue` OCTET STRING contents (the inner DER).
    pub value: &'a [u8],
    /// `true` when the extension carried `critical = TRUE`. RFC
    /// 5280 defaults absent to FALSE.
    pub critical: bool,
}

// ----- Signature algorithm + verification -----

/// `OID_SHA256_WITH_RSA` constant.
const OID_SHA256_WITH_RSA: Oid<'static> = known::SHA256_WITH_RSA;
/// `OID_SHA384_WITH_RSA` constant.
const OID_SHA384_WITH_RSA: Oid<'static> = known::SHA384_WITH_RSA;
/// `OID_SHA512_WITH_RSA` constant.
const OID_SHA512_WITH_RSA: Oid<'static> = known::SHA512_WITH_RSA;
/// `OID_ECDSA_SHA256` constant.
const OID_ECDSA_SHA256: Oid<'static> = known::ECDSA_WITH_SHA256;
/// `OID_ECDSA_SHA384` constant.
const OID_ECDSA_SHA384: Oid<'static> = known::ECDSA_WITH_SHA384;
/// `OID_ECDSA_SHA512` constant.
const OID_ECDSA_SHA512: Oid<'static> = known::ECDSA_WITH_SHA512;

/// Subset of `signatureAlgorithm` OIDs we know how to verify.
///
/// Constructed from a parsed OID via
/// [`SignatureAlgorithm::from_oid`]. Each named variant maps to
/// a single OID; unrecognised algorithms collapse to
/// [`SignatureAlgorithm::Other`] so the cert chain can still
/// report a meaningful error rather than panicking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// `sha256WithRSAEncryption` -- RSASSA-PKCS1-v1_5 over
    /// SHA-256 (OID `1.2.840.113549.1.1.11`). The DVV G3 / G4R
    /// chains use this.
    Sha256WithRsa,
    /// `sha384WithRSAEncryption` -- RSASSA-PKCS1-v1_5 over
    /// SHA-384 (OID `1.2.840.113549.1.1.12`).
    Sha384WithRsa,
    /// `sha512WithRSAEncryption` -- RSASSA-PKCS1-v1_5 over
    /// SHA-512 (OID `1.2.840.113549.1.1.13`).
    Sha512WithRsa,
    /// `ecdsa-with-SHA256` (OID `1.2.840.10045.4.3.2`).
    EcdsaWithSha256,
    /// `ecdsa-with-SHA384` (OID `1.2.840.10045.4.3.3`). FINEID
    /// G4E chains use this.
    EcdsaWithSha384,
    /// `ecdsa-with-SHA512` (OID `1.2.840.10045.4.3.4`).
    EcdsaWithSha512,
    /// Any OID this matcher doesn't recognise. Verification
    /// callers surface this as an "unsupported algorithm"
    /// error rather than attempting to verify.
    Other,
}

impl SignatureAlgorithm {
    /// Resolve a `signatureAlgorithm` OID body to its named
    /// variant. Returns [`SignatureAlgorithm::Other`] for any
    /// OID this matcher doesn't recognise.
    #[must_use]
    pub fn from_oid(oid: Oid<'_>) -> Self {
        match oid.as_bytes() {
            v if v == OID_SHA256_WITH_RSA => Self::Sha256WithRsa,
            v if v == OID_SHA384_WITH_RSA => Self::Sha384WithRsa,
            v if v == OID_SHA512_WITH_RSA => Self::Sha512WithRsa,
            v if v == OID_ECDSA_SHA256 => Self::EcdsaWithSha256,
            v if v == OID_ECDSA_SHA384 => Self::EcdsaWithSha384,
            v if v == OID_ECDSA_SHA512 => Self::EcdsaWithSha512,
            _ => Self::Other,
        }
    }

    /// Short human-readable label for the algorithm (e.g.
    /// `"sha256WithRSAEncryption"`). Used by diagnostic output
    /// in `card check` / `cert show`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sha256WithRsa => "sha256WithRSAEncryption",
            Self::Sha384WithRsa => "sha384WithRSAEncryption",
            Self::Sha512WithRsa => "sha512WithRSAEncryption",
            Self::EcdsaWithSha256 => "ecdsa-with-SHA256",
            Self::EcdsaWithSha384 => "ecdsa-with-SHA384",
            Self::EcdsaWithSha512 => "ecdsa-with-SHA512",
            Self::Other => "unrecognised",
        }
    }
}

/// Outcome of a signature verification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Algorithm OID isn't one this codec implements.
    /// Supported: RSA-PKCS1v15 SHA-256/384/512 and ECDSA over the
    /// named curves P-256 and P-384 with SHA-256 / SHA-384 /
    /// SHA-512.
    Unsupported(SignatureAlgorithm),
    /// Issuer's SPKI didn't parse as the expected key type for
    /// the chosen signature algorithm (RSA SPKI when the sig
    /// alg is RSA-*, EC SPKI when the sig alg is ECDSA-*).
    BadIssuerKey,
    /// Underlying RSA verifier rejected the signature.
    Rsa(RsaVerifyError),
    /// Underlying ECDSA verifier rejected the signature.
    Ecdsa(EcdsaError),
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported(a) => write!(f, "unsupported signature algorithm: {}", a.label()),
            Self::BadIssuerKey => write!(f, "issuer SPKI shape doesn't match the signature alg"),
            Self::Rsa(e) => write!(f, "RSA verify: {e}"),
            Self::Ecdsa(e) => write!(f, "ECDSA verify: {e}"),
        }
    }
}

impl core::error::Error for VerifyError {}

/// Why [`SpkiDer::verify_digest_signature`] accepted no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestCheckError {
    /// The check cannot run: the key is not of the algorithm's kind or
    /// does not decode, or the digest is not the hash's length.
    Refused,
    /// The signature is not one the key made over the digest.
    DoesNotVerify,
}

impl core::fmt::Display for DigestCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refused => write!(f, "digest signature check refused"),
            Self::DoesNotVerify => write!(f, "digest signature does not verify"),
        }
    }
}

impl core::error::Error for DigestCheckError {}

/// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent
/// INTEGER }` (RFC 8017 A.1.1) as the two canonical big-endian
/// magnitudes.
///
/// Written out rather than delegated to `pkcs1`, whose only released
/// version speaks the previous `der`. It is two INTEGERs, and the one
/// subtlety is theirs rather than ours: DER prepends a zero octet
/// when the top bit of the magnitude would otherwise read as a sign,
/// and PKCS#1 magnitudes carry no such octet. Stripping it here means
/// callers get what `try_from_pkcs1` expects.
fn rsa_public_key_parts(der: &[u8]) -> Option<(&[u8], &[u8])> {
    use spki::der::asn1::AnyRef;
    use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    /// One INTEGER, as its magnitude.
    fn magnitude<'a>(reader: &mut SliceReader<'a>) -> Option<&'a [u8]> {
        const INTEGER_SIGN_OCTET: u8 = 0;
        const INTEGER_SIGN_BIT: u8 = 1 << (u8::BITS - 1);

        let any = AnyRef::from_der(reader.tlv_bytes().ok()?).ok()?;
        if any.tag() != Tag::Integer {
            return None;
        }
        match any.value() {
            // A positive DER INTEGER needs one sign octet exactly when
            // the magnitude starts with its sign bit set. Reject a
            // redundant sign octet instead of normalizing non-DER input.
            [INTEGER_SIGN_OCTET, first, rest @ ..] if first & INTEGER_SIGN_BIT != 0 => {
                let magnitude_len = rest.len().checked_add(1)?;
                any.value().get(1..=magnitude_len)
            }
            // No sign octet is valid only when the first magnitude bit
            // is clear. Empty, zero and negative INTEGERs are not RSA
            // public-key components.
            [first, ..] if *first != INTEGER_SIGN_OCTET && first & INTEGER_SIGN_BIT == 0 => {
                Some(any.value())
            }
            _ => None,
        }
    }

    let sequence = AnyRef::from_der(der).ok()?;
    if sequence.tag() != Tag::Sequence {
        return None;
    }
    let mut reader = SliceReader::new(sequence.value()).ok()?;
    let modulus = magnitude(&mut reader)?;
    let exponent = magnitude(&mut reader)?;
    reader.is_finished().then_some((modulus, exponent))
}

/// Parse an X.509/CRL/OCSP signature `AlgorithmIdentifier` (`SEQUENCE {
/// algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }`), enforcing
/// RFC parameter rules for every supported signature algorithm:
///
/// - RSASSA-PKCS1-v1_5 (`sha256/384/512WithRSAEncryption`): parameters
///   must be `NULL` or absent (RFC 4055 / RFC 8017).
/// - ECDSA (`ecdsa-with-SHA256/384/512`): parameters must be absent
///   (RFC 5758 sec.3.2).
/// - Unrecognised OIDs: at most one well-formed parameter TLV, no
///   trailing fields.
///
/// # Errors
/// [`X509Error::UnexpectedStructure`] on wrong tag, malformed OID,
/// disallowed parameters, or trailing fields.
pub fn parse_signature_algorithm_identifier<'a>(
    der: &'a [u8],
    what: &'static str,
) -> Result<Oid<'a>, X509Error> {
    use spki::der::asn1::AnyRef;
    use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    let sig_alg = AnyRef::from_der(der).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if sig_alg.tag() != Tag::Sequence {
        return Err(X509Error::UnexpectedStructure(
            "signatureAlgorithm not SEQUENCE",
        ));
    }
    let mut alg_reader = SliceReader::new(sig_alg.value())
        .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    let oid_tlv = alg_reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    let oid_any =
        AnyRef::from_der(oid_tlv).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if oid_any.tag() != Tag::ObjectIdentifier {
        return Err(X509Error::UnexpectedStructure(
            "signatureAlgorithm OID not OBJECT IDENTIFIER",
        ));
    }
    let oid = Oid::new(oid_any.value()).or(Err(X509Error::UnexpectedStructure(what)))?;
    let parameters = if alg_reader.is_finished() {
        None
    } else {
        let param_tlv = alg_reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        let param =
            AnyRef::from_der(param_tlv).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        if !alg_reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(
                "signatureAlgorithm trailing fields",
            ));
        }
        Some(param)
    };

    match SignatureAlgorithm::from_oid(oid) {
        SignatureAlgorithm::Sha256WithRsa
        | SignatureAlgorithm::Sha384WithRsa
        | SignatureAlgorithm::Sha512WithRsa => {
            if !is_null_or_absent_param(parameters) {
                return Err(X509Error::UnexpectedStructure(what));
            }
        }
        SignatureAlgorithm::EcdsaWithSha256
        | SignatureAlgorithm::EcdsaWithSha384
        | SignatureAlgorithm::EcdsaWithSha512 => {
            if parameters.is_some() {
                return Err(X509Error::UnexpectedStructure(what));
            }
        }
        SignatureAlgorithm::Other => {}
    }

    Ok(oid)
}

/// Parse a digest `AlgorithmIdentifier` (`SEQUENCE { algorithm OID,
/// parameters ANY OPTIONAL }`), requiring `NULL` or absent parameters
/// for SHA-1 and the SHA-2 family (RFC 5754 sec.2) and rejecting
/// trailing fields.
///
/// # Errors
/// [`X509Error::UnexpectedStructure`] on wrong tag, malformed OID,
/// disallowed parameters, or trailing fields.
pub fn parse_hash_algorithm_identifier<'a>(
    der: &'a [u8],
    what: &'static str,
) -> Result<Oid<'a>, X509Error> {
    use spki::der::asn1::AnyRef;
    use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    let alg = AnyRef::from_der(der).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if alg.tag() != Tag::Sequence {
        return Err(X509Error::UnexpectedStructure(what));
    }
    let mut alg_reader =
        SliceReader::new(alg.value()).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    let oid_tlv = alg_reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    let oid_any =
        AnyRef::from_der(oid_tlv).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if oid_any.tag() != Tag::ObjectIdentifier {
        return Err(X509Error::UnexpectedStructure(what));
    }
    let oid = Oid::new(oid_any.value()).or(Err(X509Error::UnexpectedStructure(what)))?;
    let parameters = if alg_reader.is_finished() {
        None
    } else {
        let param_tlv = alg_reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        let param =
            AnyRef::from_der(param_tlv).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        if !alg_reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(what));
        }
        Some(param)
    };
    if (oid == known::SHA1 || oid == known::SHA256 || oid == known::SHA384 || oid == known::SHA512)
        && !is_null_or_absent_param(parameters)
    {
        return Err(X509Error::UnexpectedStructure(what));
    }
    Ok(oid)
}

/// Whether an optional `AlgorithmIdentifier.parameters` field is absent
/// or an explicit DER `NULL` (`05 00`).
fn is_null_or_absent_param(parameters: Option<spki::der::asn1::AnyRef<'_>>) -> bool {
    use spki::der::{Tag, Tagged as _};
    match parameters {
        None => true,
        Some(param) => param.tag() == Tag::Null && param.value().is_empty(),
    }
}

/// Parse an RSA public key out of a `SubjectPublicKeyInfo` DER
/// blob. Returns `None` if the SPKI is not an RSA key or the
/// structure is malformed.
#[must_use]
pub fn extract_rsa_public_key(spki_der: &[u8]) -> Option<RsaPublicKey> {
    use spki::SubjectPublicKeyInfoRef;
    use spki::der::Decode as _;

    // Standards-based decode: `spki` for the envelope, the typed
    // The `SEQUENCE { modulus, exponent }`
    // inside the BIT STRING -- no hand-rolled BerTlv walk.
    let info = SubjectPublicKeyInfoRef::from_der(spki_der).ok()?;
    if info.algorithm.oid.as_bytes() != OID_RSA_ENCRYPTION
        || !is_null_or_absent_param(info.algorithm.parameters)
    {
        return None;
    }
    rsa_key_from_subject_public_key(info.subject_public_key)
}

/// Parse the narrowly restricted `id-RSASSA-PSS` SPKI currently used
/// by Germany's trusted-list signer.
///
/// An absent parameter field does not describe a reusable RSA-PSS
/// profile. The caller therefore exposes this key only for the fixed
/// SHA-256/MGF1-SHA-256/salt-32 XML method; ordinary RSA extraction
/// deliberately refuses it.
fn extract_rsa_pss_public_key_with_absent_parameters(spki_der: &[u8]) -> Option<RsaPublicKey> {
    use spki::SubjectPublicKeyInfoRef;
    use spki::der::Decode as _;

    let info = SubjectPublicKeyInfoRef::from_der(spki_der).ok()?;
    if info.algorithm.oid.as_bytes() != known::RSASSA_PSS || info.algorithm.parameters.is_some() {
        return None;
    }
    rsa_key_from_subject_public_key(info.subject_public_key)
}

fn rsa_key_from_subject_public_key(
    subject_public_key: spki::der::asn1::BitStringRef<'_>,
) -> Option<RsaPublicKey> {
    // RSA's DER RSAPublicKey is octet-aligned. `as_bytes`, unlike
    // `raw_bytes`, refuses a BIT STRING with declared unused bits.
    let (modulus_bytes, exponent_bytes) = rsa_public_key_parts(subject_public_key.as_bytes()?)?;
    let modulus = RsaModulus::try_from_pkcs1(modulus_bytes).ok()?;
    let exponent = RsaPublicExponent::try_from_pkcs1(exponent_bytes).ok()?;
    Some(RsaPublicKey { modulus, exponent })
}

/// Message-signature profiles used outside an X.509
/// `signatureAlgorithm` field.
///
/// `XMLDSig` identifies algorithms with URI strings rather than OIDs;
/// callers map a strictly allowed URI and parameter set to this enum
/// before asking a typed SPKI to verify the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageSignatureAlgorithm {
    /// RSA PKCS#1 v1.5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSA PKCS#1 v1.5 with SHA-384.
    RsaPkcs1Sha384,
    /// RSA PKCS#1 v1.5 with SHA-512.
    RsaPkcs1Sha512,
    /// RSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt.
    RsaPssSha256,
    /// Raw-concatenation ECDSA with SHA-256.
    EcdsaSha256Raw,
    /// Raw-concatenation ECDSA with SHA-384.
    EcdsaSha384Raw,
    /// Raw-concatenation ECDSA with SHA-512.
    EcdsaSha512Raw,
}

/// Inputs needed to verify one TBS signature.
pub struct TbsSignature<'a> {
    /// DER bytes covered by the signature.
    pub tbs_der: &'a [u8],
    /// Signature algorithm OID.
    pub signature_alg_oid: Oid<'a>,
    /// The signature octets.
    pub signature_bits: SignatureOctets<'a>,
    /// Issuer `SubjectPublicKeyInfo`.
    pub issuer_spki: SpkiDer<'a>,
}

/// Verify a signature against a TBS body.
///
/// `signature_bits` is the raw signature, `signature_alg_oid`
/// picks the verifier, and the issuer's `issuer_spki` gives the
/// public key. Used for cert chain, CRL,
/// and basic-OCSP-response verification.
///
/// # Errors
/// [`VerifyError`] variants as listed; implements RSASSA-PKCS1-v1_5 and
/// ECDSA over SHA-256, SHA-384, and SHA-512.
pub fn verify_tbs_signature(
    TbsSignature {
        tbs_der,
        signature_alg_oid,
        signature_bits,
        issuer_spki,
    }: TbsSignature<'_>,
) -> Result<(), VerifyError> {
    use crate::container::{RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, Signature};
    use sha2::{Digest as _, Sha256, Sha384, Sha512};
    let alg = SignatureAlgorithm::from_oid(signature_alg_oid);
    match alg {
        SignatureAlgorithm::Sha256WithRsa => {
            let k =
                extract_rsa_public_key(issuer_spki.as_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = Signature::<RsaPkcs1Sha256>::new(signature_bits.as_bytes().to_vec());
            k.verify_pkcs1v15_sha256(tbs_der, &sig)
                .map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::Sha384WithRsa => {
            let k =
                extract_rsa_public_key(issuer_spki.as_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = Signature::<RsaPkcs1Sha384>::new(signature_bits.as_bytes().to_vec());
            verify_pkcs1v15_sha384(&k, tbs_der, &sig).map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::Sha512WithRsa => {
            let k =
                extract_rsa_public_key(issuer_spki.as_der()).ok_or(VerifyError::BadIssuerKey)?;
            let sig = Signature::<RsaPkcs1Sha512>::new(signature_bits.as_bytes().to_vec());
            verify_pkcs1v15_sha512(&k, tbs_der, &sig).map_err(VerifyError::Rsa)
        }
        SignatureAlgorithm::EcdsaWithSha256
        | SignatureAlgorithm::EcdsaWithSha384
        | SignatureAlgorithm::EcdsaWithSha512 => {
            let (curve, pubkey) =
                extract_ec_pubkey(issuer_spki.as_der()).ok_or(VerifyError::BadIssuerKey)?;
            // Caller picks the hash via the signature-alg OID;
            // we feed `verify_prehashed` the digest of the TBS
            // bytes under that hash. Only the three ECDSA
            // variants reach this arm, so the hash choice needs
            // no RSA cases.
            let digest: Vec<u8> = if alg == SignatureAlgorithm::EcdsaWithSha256 {
                Sha256::digest(tbs_der).to_vec()
            } else if alg == SignatureAlgorithm::EcdsaWithSha384 {
                Sha384::digest(tbs_der).to_vec()
            } else {
                Sha512::digest(tbs_der).to_vec()
            };
            let sig = Signature::<EcdsaDer>::new(signature_bits.as_bytes().to_vec());
            verify_prehashed(curve, &pubkey, &sig, &digest).map_err(VerifyError::Ecdsa)
        }
        SignatureAlgorithm::Other => Err(VerifyError::Unsupported(alg)),
    }
}

// `verify_certificate_signed_by` is a method on Certificate; see
// `Certificate::verify_signed_by` below.

// ----- SubjectPublicKeyInfo -----

/// `SubjectPublicKeyInfo` DER bytes, parse-validated at the
/// trust boundary.
///
/// Constructor `SpkiDer::try_from_der` runs
/// [`parse_subject_public_key_info`] to confirm the SEQUENCE-of-
/// AlgorithmIdentifier-plus-BIT-STRING shape per RFC 5280 §4.1
/// and pins the parsed algorithm summary into the value. The
/// borrowed bytes stored inside are guaranteed to be a valid
/// SPKI DER blob; downstream code reads the algorithm without
/// re-checking, and re-emits the DER bytes via
/// [`SpkiDer::as_der`].
///
/// `Copy` because the value is a borrow + a tiny algorithm
/// summary; passing it by value is no more expensive than
/// passing a reference.
#[derive(Debug, Clone, Copy)]
pub struct SpkiDer<'a> {
    /// Validated SPKI DER bytes (SEQUENCE { `AlgorithmIdentifier`,
    /// BIT STRING }, including the outer SEQUENCE tag + length).
    der: &'a [u8],
    /// Parsed algorithm summary -- the result of
    /// [`parse_subject_public_key_info`], pinned at construction
    /// so callers don't pay the parse cost twice.
    algorithm: PublicKeyAlgorithm,
    /// `subjectPublicKey` BIT STRING value (unused-bits octet
    /// stripped), captured at construction so key-material
    /// operations are total -- no re-parse, no `Option`.
    subject_public_key: &'a [u8],
}

impl<'a> SpkiDer<'a> {
    /// Validated DER bytes for wire re-emission (OCSP request,
    /// PEM body, ...).
    #[must_use]
    pub const fn as_der(&self) -> &'a [u8] {
        self.der
    }

    /// Raw `subjectPublicKey` BIT STRING value (unused-bits octet stripped).
    /// Used e.g. for OCSP IssuerKeyHash calculation.
    #[must_use]
    pub const fn subject_public_key_bits(&self) -> &'a [u8] {
        self.subject_public_key
    }

    /// Parsed algorithm summary from the `AlgorithmIdentifier`
    /// section.
    #[must_use]
    pub const fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }

    /// Extract the EC public point as a typed
    /// [`Sec1UncompressedPoint`].
    ///
    /// Returns `None` when the SPKI is RSA, holds a compressed
    /// / hybrid SEC1 point (refineid only accepts uncompressed),
    /// or the BIT STRING is malformed. SEC1 §2.3.3 uncompressed
    /// form is the point-format octet with value 4, followed by
    /// `X || Y`.
    #[must_use]
    pub fn ec_public_key_point(&self) -> Option<Sec1UncompressedPoint> {
        Sec1UncompressedPoint::from_bytes(self.subject_public_key.to_vec()).ok()
    }

    /// Verify a signature made over an already-computed `digest` under a
    /// strictly selected external signature profile.
    ///
    /// Used when a remote signer (such as a card or phone) signs a
    /// precomputed digest on behalf of the host and the host checks the
    /// returned signature against the signer's cached certificate before
    /// handing it on.
    ///
    /// # Errors
    /// [`DigestCheckError::Refused`] when the check cannot run (key kind
    /// mismatch, undecodable key, or digest width mismatch).
    /// [`DigestCheckError::DoesNotVerify`] when the signature was not made
    /// by this key over `digest`.
    pub fn verify_digest_signature(
        self,
        algorithm: MessageSignatureAlgorithm,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), DigestCheckError> {
        use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};

        let digest_len = match algorithm {
            MessageSignatureAlgorithm::RsaPkcs1Sha256
            | MessageSignatureAlgorithm::RsaPssSha256
            | MessageSignatureAlgorithm::EcdsaSha256Raw => SHA256_LEN,
            MessageSignatureAlgorithm::RsaPkcs1Sha384
            | MessageSignatureAlgorithm::EcdsaSha384Raw => SHA384_LEN,
            MessageSignatureAlgorithm::RsaPkcs1Sha512
            | MessageSignatureAlgorithm::EcdsaSha512Raw => SHA512_LEN,
        };
        if digest.len() != digest_len {
            return Err(DigestCheckError::Refused);
        }
        let rsa_key = || extract_rsa_public_key(self.der).ok_or(DigestCheckError::Refused);
        let rsa_outcome = |result: Result<(), RsaVerifyError>| {
            result.map_err(|error| match error {
                RsaVerifyError::BadModulus => DigestCheckError::Refused,
                RsaVerifyError::BadDigest
                | RsaVerifyError::BadDigestInfo
                | RsaVerifyError::BadPadding
                | RsaVerifyError::SignatureOutOfRange => DigestCheckError::DoesNotVerify,
            })
        };
        match algorithm {
            MessageSignatureAlgorithm::RsaPkcs1Sha256 => {
                let digest: &[u8; SHA256_LEN] =
                    digest.try_into().map_err(|_| DigestCheckError::Refused)?;
                rsa_outcome(rsa_key()?.verify_pkcs1v15_sha256_digest(
                    digest,
                    &Signature::<RsaPkcs1Sha256>::new(signature.to_vec()),
                ))
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha384 => {
                let digest: &[u8; SHA384_LEN] =
                    digest.try_into().map_err(|_| DigestCheckError::Refused)?;
                rsa_outcome(rsa_key()?.verify_pkcs1v15_sha384_digest(
                    digest,
                    &Signature::<RsaPkcs1Sha384>::new(signature.to_vec()),
                ))
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha512 => {
                let digest: &[u8; SHA512_LEN] =
                    digest.try_into().map_err(|_| DigestCheckError::Refused)?;
                rsa_outcome(rsa_key()?.verify_pkcs1v15_sha512_digest(
                    digest,
                    &Signature::<RsaPkcs1Sha512>::new(signature.to_vec()),
                ))
            }
            MessageSignatureAlgorithm::RsaPssSha256 => {
                let key = extract_rsa_public_key(self.der)
                    .or_else(|| extract_rsa_pss_public_key_with_absent_parameters(self.der))
                    .ok_or(DigestCheckError::Refused)?;
                rsa_outcome(key.verify_pss_sha256_digest(
                    digest,
                    &Signature::<RsaPssSha256>::new(signature.to_vec()),
                ))
            }
            MessageSignatureAlgorithm::EcdsaSha256Raw
            | MessageSignatureAlgorithm::EcdsaSha384Raw
            | MessageSignatureAlgorithm::EcdsaSha512Raw => {
                self.verify_ecdsa_digest_signature(digest, signature)
            }
        }
    }

    /// Verify a raw-concatenation (`r || s`) ECDSA signature over an
    /// already-computed digest against this SPKI's elliptic-curve public key.
    ///
    /// Takes no hash algorithm and names no curve: the curve comes solely
    /// from the SPKI itself, and `digest` is verified at its byte length
    /// (any registered SHA-2 digest length: 28, 32, 48, or 64 bytes — for
    /// example a 48-byte digest signed by a P-256 key, or a 32-byte digest
    /// signed by a P-384 key).
    ///
    /// # Errors
    /// [`DigestCheckError::Refused`] when the SPKI is not a supported EC
    /// public key or `digest` does not have a supported digest length.
    /// [`DigestCheckError::DoesNotVerify`] when `signature` does not verify
    /// under this key over `digest`.
    pub fn verify_ecdsa_digest_signature(
        self,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), DigestCheckError> {
        use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};
        const SHA224_LEN: usize = 28;

        if !matches!(
            digest.len(),
            SHA224_LEN | SHA256_LEN | SHA384_LEN | SHA512_LEN
        ) {
            return Err(DigestCheckError::Refused);
        }
        let (curve, public_key) = extract_ec_pubkey(self.der).ok_or(DigestCheckError::Refused)?;
        if signature.len() != curve.raw_signature_len() {
            return Err(DigestCheckError::DoesNotVerify);
        }
        let signature = Signature::<EcdsaDer>::from_raw_concatenation(signature)
            .map_err(|_| DigestCheckError::DoesNotVerify)?;
        verify_prehashed(curve, &public_key, &signature, digest).map_err(|error| match error {
            EcdsaError::BadModulus | EcdsaError::BadPublicKey => DigestCheckError::Refused,
            EcdsaError::BadSignature
            | EcdsaError::NotInvertible
            | EcdsaError::SigOutOfRange
            | EcdsaError::VerifyFailed => DigestCheckError::DoesNotVerify,
        })
    }

    /// Verify a message signature under a strictly selected external
    /// signature profile.
    ///
    /// RSA signatures use their native byte representation. ECDSA
    /// signatures use `XMLDSig`'s fixed-width `r || s` form and are
    /// converted to DER internally before verification.
    ///
    /// # Errors
    /// [`VerifyError`] when the key does not match the selected profile,
    /// the signature encoding is malformed, or verification fails.
    pub fn verify_message_signature(
        self,
        algorithm: MessageSignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        use sha2::{Digest as _, Sha256, Sha384, Sha512};

        match algorithm {
            MessageSignatureAlgorithm::RsaPkcs1Sha256 => {
                let key = extract_rsa_public_key(self.der).ok_or(VerifyError::BadIssuerKey)?;
                key.verify_pkcs1v15_sha256(
                    message,
                    &Signature::<RsaPkcs1Sha256>::new(signature.to_vec()),
                )
                .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha384 => {
                let key = extract_rsa_public_key(self.der).ok_or(VerifyError::BadIssuerKey)?;
                key.verify_pkcs1v15_sha384(
                    message,
                    &Signature::<RsaPkcs1Sha384>::new(signature.to_vec()),
                )
                .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPkcs1Sha512 => {
                let key = extract_rsa_public_key(self.der).ok_or(VerifyError::BadIssuerKey)?;
                key.verify_pkcs1v15_sha512(
                    message,
                    &Signature::<RsaPkcs1Sha512>::new(signature.to_vec()),
                )
                .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::RsaPssSha256 => {
                let key = extract_rsa_public_key(self.der)
                    .or_else(|| extract_rsa_pss_public_key_with_absent_parameters(self.der))
                    .ok_or(VerifyError::BadIssuerKey)?;
                key.verify_pss_sha256(message, &Signature::<RsaPssSha256>::new(signature.to_vec()))
                    .map_err(VerifyError::Rsa)
            }
            MessageSignatureAlgorithm::EcdsaSha256Raw
            | MessageSignatureAlgorithm::EcdsaSha384Raw
            | MessageSignatureAlgorithm::EcdsaSha512Raw => {
                let (curve, public_key) =
                    extract_ec_pubkey(self.der).ok_or(VerifyError::BadIssuerKey)?;
                let expected_raw_len = public_key
                    .len()
                    .checked_sub(1)
                    .ok_or(VerifyError::BadIssuerKey)?;
                if signature.len() != expected_raw_len {
                    return Err(VerifyError::Ecdsa(EcdsaError::BadSignature));
                }
                // Only the three raw-ECDSA profiles reach this
                // arm, so the hash choice needs no RSA cases.
                let digest = if algorithm == MessageSignatureAlgorithm::EcdsaSha256Raw {
                    Sha256::digest(message).to_vec()
                } else if algorithm == MessageSignatureAlgorithm::EcdsaSha384Raw {
                    Sha384::digest(message).to_vec()
                } else {
                    Sha512::digest(message).to_vec()
                };
                let signature = Signature::<EcdsaDer>::from_raw_concatenation(signature)
                    .map_err(VerifyError::Ecdsa)?;
                verify_prehashed(curve, &public_key, &signature, &digest)
                    .map_err(VerifyError::Ecdsa)
            }
        }
    }
}

/// Boundary parser: build [`SpkiDer`] from raw
/// `SubjectPublicKeyInfo` DER bytes. The conversion fails
/// when the bytes don't parse as
/// `SEQUENCE { AlgorithmIdentifier, BIT STRING }`.
impl<'a> TryFrom<&'a [u8]> for SpkiDer<'a> {
    type Error = X509Error;
    fn try_from(der: &'a [u8]) -> Result<Self, X509Error> {
        use spki::SubjectPublicKeyInfoRef;
        use spki::der::Decode as _;
        // Decode the envelope once here (the sole fallible boundary);
        // pin both the algorithm summary and the key bits so every
        // later operation on this value is total.
        let info = SubjectPublicKeyInfoRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("malformed SubjectPublicKeyInfo"))?;
        let subject_public_key =
            info.subject_public_key
                .as_bytes()
                .ok_or(X509Error::UnexpectedStructure(
                    "non-octet-aligned SubjectPublicKeyInfo",
                ))?;
        let algorithm = PublicKeyAlgorithm::from_spki(&info).ok_or(
            X509Error::UnexpectedStructure("malformed SubjectPublicKeyInfo"),
        )?;
        Ok(Self {
            der,
            algorithm,
            subject_public_key,
        })
    }
}

/// Public-key algorithm + identifying details surfaced by
/// [`parse_subject_public_key_info`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyAlgorithm {
    /// RSA key, identified by the `rsaEncryption` OID
    /// (`1.2.840.113549.1.1.1`) in the SPKI `AlgorithmIdentifier`.
    Rsa {
        /// Bit length of the public modulus -- 2048 / 3072 /
        /// 4096 in practice. Computed from the parsed
        /// [`RsaModulus`] at parse time;
        /// `usize` is the natural fit.
        modulus_bits: usize,
    },
    /// EC key on a known named curve, identified by the
    /// `id-ecPublicKey` OID + a named-curve OID. The wrapped
    /// [`EcCurve`] carries the specific curve.
    Ec(EcCurve),
    /// Unrecognised algorithm OID. The caller still gets the
    /// raw OID bytes for diagnostics.
    Other,
}

/// Subset of EC curves the FINEID stack is expected to see.
///
/// Constructed at the SPKI parse boundary from the
/// `AlgorithmIdentifier`'s named-curve OID; unrecognised curves
/// collapse to [`EcCurve::Other`] so downstream code can
/// surface a meaningful error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    /// NIST P-256 / secp256r1 (`1.2.840.10045.3.1.7`).
    Secp256r1,
    /// NIST P-384 / secp384r1 (`1.3.132.0.34`). FINEID G4E
    /// chains use this.
    Secp384r1,
    /// Brainpool P-256r1 (`1.3.36.3.3.2.8.1.1.7`).
    BrainpoolP256r1,
    /// Brainpool P-384r1 (`1.3.36.3.3.2.8.1.1.11`). FINEID
    /// PACE uses this.
    BrainpoolP384r1,
    /// Unrecognised curve OID.
    Other,
}

impl EcCurve {
    /// Short human-readable label for the curve (e.g.
    /// `"secp256r1 (P-256)"`). Used by diagnostic output in
    /// `card check` / `cert show`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Secp256r1 => "secp256r1 (P-256)",
            Self::Secp384r1 => "secp384r1 (P-384)",
            Self::BrainpoolP256r1 => "brainpoolP256r1",
            Self::BrainpoolP384r1 => "brainpoolP384r1",
            Self::Other => "unrecognised curve",
        }
    }

    /// Bit length of the field prime for the curve (256 for
    /// secp256r1 / brainpoolP256r1, 384 for secp384r1 /
    /// brainpoolP384r1). [`EcCurve::Other`] returns 0 so the
    /// caller can pattern-match on "unknown size".
    #[must_use]
    pub const fn bits(self) -> usize {
        /// Field-prime bit width shared by the 256-bit curve
        /// family: secp256r1 (SEC 2 / RFC 5480) and
        /// brainpoolP256r1 (RFC 5639).
        const P256_FIELD_BITS: usize = 256;
        /// Field-prime bit width shared by the 384-bit curve
        /// family: secp384r1 (SEC 2 / RFC 5480) and
        /// brainpoolP384r1 (RFC 5639).
        const P384_FIELD_BITS: usize = 384;
        match self {
            Self::Secp256r1 | Self::BrainpoolP256r1 => P256_FIELD_BITS,
            Self::Secp384r1 | Self::BrainpoolP384r1 => P384_FIELD_BITS,
            Self::Other => 0,
        }
    }
}

impl PublicKeyAlgorithm {
    /// Short human-readable label for the algorithm
    /// (e.g. `"RSA, 2048-bit modulus"`). Used by diagnostic
    /// output in `card check` / `cert show`.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Rsa { modulus_bits } => format!("RSA, {modulus_bits}-bit modulus"),
            Self::Ec(curve) => format!("EC on {}", curve.label()),
            Self::Other => "unrecognised algorithm".to_owned(),
        }
    }
}

/// Bits in one octet. DER value fields are octet-aligned
/// (X.690 sec. 8.1), so a magnitude's bit width derives as its
/// octet count times this constant, minus the leading zero bits.
const BITS_PER_OCTET: usize = 8;

impl PublicKeyAlgorithm {
    /// Classify an already-decoded `SubjectPublicKeyInfoRef` into its
    /// [`PublicKeyAlgorithm`] summary -- a smart constructor on the
    /// type it yields. Shared by the byte-entry
    /// [`parse_subject_public_key_info`] and `SpkiDer::try_from`, so a
    /// constructed `SpkiDer` decodes the envelope exactly once.
    fn from_spki(info: &spki::SubjectPublicKeyInfoRef<'_>) -> Option<Self> {
        use spki::der::asn1::ObjectIdentifier;

        let alg_oid = info.algorithm.oid;
        if alg_oid.as_bytes() == OID_RSA_ENCRYPTION {
            if !is_null_or_absent_param(info.algorithm.parameters) {
                return None;
            }
            // The subjectPublicKey BIT STRING wraps
            // `RSAPublicKey ::= SEQUENCE { modulus, publicExponent }`.
            let (magnitude, _exponent) = rsa_public_key_parts(info.subject_public_key.raw_bytes())?;
            let first = *magnitude.first()?;
            // `u8::leading_zeros` is in 0..=8; widens to usize losslessly.
            let leading_zeros = usize::try_from(first.leading_zeros()).ok()?;
            let total_bits = magnitude.len().checked_mul(BITS_PER_OCTET)?;
            let modulus_bits = total_bits.checked_sub(leading_zeros)?;
            Some(Self::Rsa { modulus_bits })
        } else if alg_oid.as_bytes() == OID_EC_PUBLIC_KEY {
            // EC: AlgorithmIdentifier.parameters is the namedCurve OID
            // (RFC 5480 sec.2.1.1). Explicit `ECParameters` and
            // `implicitCurve` are not used in PKIX and are refused.
            let curve_oid = info
                .algorithm
                .parameters?
                .decode_as::<ObjectIdentifier>()
                .ok()?;
            let curve = match curve_oid.as_bytes() {
                v if v == OID_SECP256R1 => EcCurve::Secp256r1,
                v if v == OID_SECP384R1 => EcCurve::Secp384r1,
                v if v == OID_BRAINPOOL_P256R1 => EcCurve::BrainpoolP256r1,
                v if v == OID_BRAINPOOL_P384R1 => EcCurve::BrainpoolP384r1,
                _ => EcCurve::Other,
            };
            Some(Self::Ec(curve))
        } else {
            Some(Self::Other)
        }
    }
}

/// Decode an SPKI's `AlgorithmIdentifier` and surface the
/// [`PublicKeyAlgorithm`] summary.
///
/// Returns `None` if the SPKI envelope is malformed (caller is
/// expected to pass the `spki_der` field of a [`Certificate`]).
#[must_use]
pub fn parse_subject_public_key_info(spki_der: &[u8]) -> Option<PublicKeyAlgorithm> {
    use spki::SubjectPublicKeyInfoRef;
    use spki::der::Decode as _;
    let info = SubjectPublicKeyInfoRef::from_der(spki_der).ok()?;
    PublicKeyAlgorithm::from_spki(&info)
}

// ----- Key Usage + Extended Key Usage -----

// Key Usage named-bit masks, RFC 5280 sec.4.2.1.3. BIT STRING
// bits are numbered from the MSB, so named bit 0 is the top bit
// of the first octet and named bit 8 the top bit of the second.

/// First Key Usage octet: digitalSignature (named bit 0).
const DIGITAL_SIGNATURE: u8 = 1_u8 << 7_u32;
/// First Key Usage octet: contentCommitment, historically
/// nonRepudiation (named bit 1).
const CONTENT_COMMITMENT: u8 = 1_u8 << 6_u32;
/// First Key Usage octet: keyEncipherment (named bit 2).
const KEY_ENCIPHERMENT: u8 = 1_u8 << 5_u32;
/// First Key Usage octet: dataEncipherment (named bit 3).
const DATA_ENCIPHERMENT: u8 = 1_u8 << 4_u32;
/// First Key Usage octet: keyAgreement (named bit 4).
const KEY_AGREEMENT: u8 = 1_u8 << 3_u32;
/// First Key Usage octet: keyCertSign (named bit 5).
const KEY_CERT_SIGN: u8 = 1_u8 << 2_u32;
/// First Key Usage octet: cRLSign (named bit 6).
const CRL_SIGN: u8 = 1_u8 << 1_u32;
/// First Key Usage octet: encipherOnly (named bit 7).
const ENCIPHER_ONLY: u8 = 1;
/// Second Key Usage octet: decipherOnly (named bit 8).
const DECIPHER_ONLY: u8 = 1_u8 << 7_u32;

/// Key usage bits per RFC 5280 sec.4.2.1.3.
///
/// Bit indices match the ASN.1 BIT STRING bit positions; higher
/// bits map to lower indices (`digitalSignature` is bit 0 of
/// the leftmost byte).
///
/// Nine flag-bits genuinely live here, one per RFC 5280 named
/// usage; refactoring to enums would just hide the spec mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUsage {
    /// RFC 5280 §4.2.1.3 bit 0: signing for entity
    /// authentication or to provide a data-origin
    /// authentication service. FINEID auth-slot cert.
    pub digital_signature: bool,
    /// Bit 1: non-repudiation (a.k.a. content commitment in
    /// RFC 5280 §4.2.1.3). MUST NOT combine with any other
    /// usage bit per §4.2.1.3. FINEID signature-slot cert.
    pub non_repudiation: bool,
    /// Bit 2: key transport (RSA key encryption).
    pub key_encipherment: bool,
    /// Bit 3: direct encryption of user data (not a session
    /// key). Rare in practice.
    pub data_encipherment: bool,
    /// Bit 4: key-agreement (e.g. ECDH).
    pub key_agreement: bool,
    /// Bit 5: signing of other certificates. CA / issuer cert.
    pub key_cert_sign: bool,
    /// Bit 6: signing of CRLs. CA / issuer cert.
    pub crl_sign: bool,
    /// Bit 7: key-agreement that may only be used to
    /// encipher data (paired with `key_agreement`).
    pub encipher_only: bool,
    /// Bit 8: key-agreement that may only be used to
    /// decipher data (paired with `key_agreement`).
    pub decipher_only: bool,
}

impl core::fmt::Display for KeyUsage {
    /// Renders the same RFC 5280 §4.2.1.3 flag-name list as
    /// [`KeyUsage::label`], so error-message format strings that
    /// embed `{key_usage}` produce a human-readable spec-named
    /// flag list (`digitalSignature, nonRepudiation`) rather than
    /// the struct's debug shape.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.label())
    }
}

impl KeyUsage {
    /// Render as a comma-separated list of the bits that are set.
    /// Empty string if no bits are set (which a real cert never
    /// emits; the extension would be absent).
    #[must_use]
    pub fn label(self) -> String {
        let mut parts: Vec<&'static str> = Vec::new();
        if self.digital_signature {
            parts.push("digitalSignature");
        }
        if self.non_repudiation {
            parts.push("nonRepudiation");
        }
        if self.key_encipherment {
            parts.push("keyEncipherment");
        }
        if self.data_encipherment {
            parts.push("dataEncipherment");
        }
        if self.key_agreement {
            parts.push("keyAgreement");
        }
        if self.key_cert_sign {
            parts.push("keyCertSign");
        }
        if self.crl_sign {
            parts.push("cRLSign");
        }
        if self.encipher_only {
            parts.push("encipherOnly");
        }
        if self.decipher_only {
            parts.push("decipherOnly");
        }
        parts.join(", ")
    }
}

/// Extract the `KeyUsage` BIT STRING from a parsed extensions
/// block. Returns `None` when the extension is absent or
/// malformed.
#[must_use]
pub fn extract_key_usage(extensions: &[u8]) -> Option<KeyUsage> {
    let extn_value = X509Helpers::find_extension(extensions, OID_KEY_USAGE)?;
    let bit_string = BerTlv::<BitString>::parse(extn_value).ok()?;
    if bit_string.size() != extn_value.len() {
        return None;
    }
    // First byte = unused-bits count; we don't need it. `.get(1..)?`
    // is `None` exactly when the BIT STRING value is empty.
    let bytes = bit_string.value().get(1..)?;
    let b0 = bytes.first().copied().unwrap_or(0);
    let b1 = bytes.get(1).copied().unwrap_or(0);
    // BIT STRING bits are numbered from MSB (named bit 0 = bit 7 of
    // the first byte).
    Some(KeyUsage {
        digital_signature: b0 & DIGITAL_SIGNATURE != 0,
        non_repudiation: b0 & CONTENT_COMMITMENT != 0,
        key_encipherment: b0 & KEY_ENCIPHERMENT != 0,
        data_encipherment: b0 & DATA_ENCIPHERMENT != 0,
        key_agreement: b0 & KEY_AGREEMENT != 0,
        key_cert_sign: b0 & KEY_CERT_SIGN != 0,
        crl_sign: b0 & CRL_SIGN != 0,
        encipher_only: b0 & ENCIPHER_ONLY != 0,
        decipher_only: b1 & DECIPHER_ONLY != 0,
    })
}

/// Extract Extended Key Usage (RFC 5280 sec.4.2.1.12).
///
/// Returns a list of human-readable strings -- recognised OIDs
/// get a friendly label, others fall through to
/// `"oid:1.2.3.4..."`. Empty when the extension is absent.
#[must_use]
pub fn extract_extended_key_usage(extensions: &[u8]) -> Vec<String> {
    let Some(extn_value) = X509Helpers::find_extension(extensions, OID_EXT_KEY_USAGE) else {
        return Vec::new();
    };
    let Ok(outer) = BerTlv::<Sequence>::parse(extn_value) else {
        return Vec::new();
    };
    if outer.size() != extn_value.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in BerTlvIter::new(outer.value()) {
        let Ok(entry) = entry else {
            return Vec::new();
        };
        if entry.tag() != <BerOid as BerTag>::TAG {
            return Vec::new();
        }
        let Ok(oid) = Oid::new(entry.value()) else {
            return Vec::new();
        };
        out.push(X509Helpers::eku_label(oid));
    }
    out
}

/// Parsed Extended Key Usage extension with raw OID bytes.
///
/// Carries the OID values plus the critical-flag, for callers
/// that need exact-OID comparison (e.g. ICAO Doc 9303 §12
/// mandates EKU `id-icao-mlSigner` critical on every Master
/// List Signer cert).
#[derive(Debug, Clone)]
pub struct ExtendedKeyUsage<'a> {
    /// EKU OID values from the `KeyPurposeId` SEQUENCE (RFC
    /// 5280 §4.2.1.12). Each `Oid<'a>` is borrow-validated at
    /// the BER trust boundary; consumers compare against
    /// constants from [`crate::oid::known`] without re-parsing.
    pub oids: Vec<Oid<'a>>,
    /// The extension's `critical` flag (RFC 5280 §4.2). When
    /// set, a relying party that doesn't recognise every OID
    /// in `oids` must reject the cert.
    pub critical: bool,
}

/// Owned counterpart of [`ExtendedKeyUsage<'_>`]. Used at trust-
/// boundary returns where the result can't borrow from the input
/// extensions buffer (rule-D-clean signature).
#[derive(Debug, Clone)]
pub struct ExtendedKeyUsageOwned {
    /// Raw OID body bytes per entry. Compare with [`Oid::as_bytes`]
    /// against a `pub const Oid<'static>` constant. The owned
    /// `Vec<Vec<u8>>` is a Tier 0 anti-shape (bytes inside bytes,
    /// no validation that each inner Vec is a well-formed OID
    /// body); the bytes ARE validated at parse, but the field
    /// type doesn't carry the invariant. Tighter form is
    /// `Vec<OwnedOid>` once `OwnedOid` lands.
    pub oids: Vec<Vec<u8>>,
    /// The extension's `critical` flag (RFC 5280 §4.2).
    pub critical: bool,
}

impl ExtendedKeyUsageOwned {
    /// `true` if any OID matches `target`'s body bytes.
    #[must_use]
    pub fn contains(&self, target: Oid<'_>) -> bool {
        self.oids.iter().any(|o| o.as_slice() == target.as_bytes())
    }
}

/// Extract Extended Key Usage with criticality + raw OID bytes.
/// Returns `None` when the extension is absent.
#[must_use]
pub fn extract_extended_key_usage_meta(extensions: &[u8]) -> Option<ExtendedKeyUsageOwned> {
    let meta = find_extension_with_meta(extensions, OID_EXT_KEY_USAGE)?;
    let outer = BerTlv::<Sequence>::parse(meta.value).ok()?;
    if outer.size() != meta.value.len() {
        return None;
    }
    let mut oids: Vec<Vec<u8>> = Vec::new();
    for entry in BerTlvIter::new(outer.value()) {
        let entry = entry.ok()?;
        if entry.tag() != <BerOid as BerTag>::TAG {
            return None;
        }
        let oid = Oid::new(entry.value()).ok()?;
        oids.push(oid.as_bytes().to_vec());
    }
    Some(ExtendedKeyUsageOwned {
        oids,
        critical: meta.critical,
    })
}

/// Parsed Key Usage extension with criticality.
///
/// Carries the `KeyUsage` flags and the critical-flag.
#[derive(Debug, Clone, Copy)]
pub struct KeyUsageMeta {
    /// The parsed Key Usage flags. See [`KeyUsage`] for the
    /// nine bit semantics.
    pub key_usage: KeyUsage,
    /// The extension's `critical` flag (RFC 5280 §4.2).
    pub critical: bool,
}

/// Extract Key Usage with criticality. Returns `None` when the
/// extension is absent or malformed.
#[must_use]
pub fn extract_key_usage_meta(extensions: &[u8]) -> Option<KeyUsageMeta> {
    let meta = find_extension_with_meta(extensions, OID_KEY_USAGE)?;
    let bit_string = BerTlv::<BitString>::parse(meta.value).ok()?;
    if bit_string.size() != meta.value.len() {
        return None;
    }
    // First byte = unused-bits count; we don't need it. `.get(1..)?`
    // is `None` exactly when the BIT STRING value is empty.
    let bytes = bit_string.value().get(1..)?;
    let b0 = bytes.first().copied().unwrap_or(0);
    let b1 = bytes.get(1).copied().unwrap_or(0);
    Some(KeyUsageMeta {
        key_usage: KeyUsage {
            digital_signature: b0 & DIGITAL_SIGNATURE != 0,
            non_repudiation: b0 & CONTENT_COMMITMENT != 0,
            key_encipherment: b0 & KEY_ENCIPHERMENT != 0,
            data_encipherment: b0 & DATA_ENCIPHERMENT != 0,
            key_agreement: b0 & KEY_AGREEMENT != 0,
            key_cert_sign: b0 & KEY_CERT_SIGN != 0,
            crl_sign: b0 & CRL_SIGN != 0,
            encipher_only: b0 & ENCIPHER_ONLY != 0,
            decipher_only: b1 & DECIPHER_ONLY != 0,
        },
        critical: meta.critical,
    })
}

/// Parsed Basic Constraints (RFC 5280 sec.4.2.1.9). The
/// `cA` flag indicates whether the subject is a CA; `path_len`
/// (when present) caps the length of subsequent issued
/// intermediate certs.
#[derive(Debug, Clone, Copy)]
pub struct BasicConstraints {
    /// Subject is a CA when `true`. Per RFC 5280 §4.2.1.9, the
    /// CA flag identifies whether the subject can issue
    /// further certificates.
    pub ca: bool,
    /// When `Some(n)`, the cert can issue intermediates `n`
    /// levels deep. `None` means no path-length constraint
    /// applies (the field is OPTIONAL in the extension).
    pub path_len: Option<u32>,
    /// The extension's `critical` flag (RFC 5280 §4.2). RFC
    /// 5280 §4.2.1.9 mandates that a CA cert MUST mark
    /// `BasicConstraints` critical; end-entity certs typically
    /// omit the extension entirely.
    pub critical: bool,
    /// `true` when the extension was present at all. `false`
    /// means the cert had no Basic Constraints extension, which
    /// per RFC 5280 means "not a CA"; a non-CA leaf cert may
    /// legitimately omit it.
    pub present: bool,
}

/// Strictly parsed Extended Key Usage purpose profile (RFC 5280 §4.2.1.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedKeyUsageMeta {
    /// Whether the extension was marked critical.
    pub critical: bool,
    /// Whether `anyExtendedKeyUsage` (2.5.29.37.0) is present.
    pub any: bool,
    /// Whether `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1) is present.
    pub server_auth: bool,
    /// Whether `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2) is present.
    pub client_auth: bool,
    /// Whether `id-kp-codeSigning` (1.3.6.1.5.5.7.3.3) is present.
    pub code_signing: bool,
    /// Whether `id-kp-emailProtection` (1.3.6.1.5.5.7.3.4) is present.
    pub email_protection: bool,
    /// Whether `id-kp-timeStamping` (1.3.6.1.5.5.7.3.8) is present.
    pub time_stamping: bool,
    /// Whether `id-kp-OCSPSigning` (1.3.6.1.5.5.7.3.9) is present.
    pub ocsp_signing: bool,
    /// Whether Microsoft Document Signing (1.3.6.1.4.1.311.10.3.12) or Adobe Document Vault (1.2.840.113583.1.1.5) is present.
    pub document_signing: bool,
    /// Whether at least one other (unrecognized) purpose OID is present.
    pub other_purposes_present: bool,
}

impl ExtendedKeyUsageMeta {
    /// Whether this Extended Key Usage explicitly permits document signing:
    /// `anyExtendedKeyUsage`, Microsoft Document Signing, Adobe Document Vault,
    /// RFC 9336 Document Signing, or `id-kp-emailProtection` (CMS / S/MIME).
    #[must_use]
    pub fn permits_document_signing(&self) -> bool {
        self.any || self.document_signing || self.email_protection
    }

    /// Whether this Extended Key Usage permits time stamping:
    /// `anyExtendedKeyUsage` or `id-kp-timeStamping`.
    #[must_use]
    pub fn permits_time_stamping(&self) -> bool {
        self.any || self.time_stamping
    }

    /// Whether this Extended Key Usage satisfies document signing policy:
    /// When ExtendedKeyUsage is present, at least one recognized document-signing
    /// purpose must be asserted (RFC 5280 §4.2.1.12, EN 319 412-2 §4.3.1).
    #[must_use]
    pub fn fit_for_document_signing(&self) -> bool {
        self.permits_document_signing()
    }
}

/// Strictly parsed certificate-extension facts needed by path construction.
///
/// This is intentionally narrower than a general X.509 extension model. It
/// exposes only constraints that the path builder can either enforce or reject
/// explicitly; unknown non-critical extensions remain ignorable as RFC 5280
/// permits.
// This strict parsed profile records independent presence and
// policy facts, so several booleans genuinely live here.
#[derive(Debug, Clone, Copy)]
pub struct PathExtensionProfile {
    /// Basic Constraints, or `present = false` when the extension is absent.
    pub basic_constraints: BasicConstraints,
    /// Key Usage with its critical flag, when present.
    pub key_usage: Option<KeyUsageMeta>,
    /// Whether an Extended Key Usage extension is present and well formed.
    pub extended_key_usage_present: bool,
    /// Whether the strict Extended Key Usage contains `id-kp-OCSPSigning`.
    pub ocsp_signing_extended_key_usage: bool,
    /// Extended Key Usage metadata with its critical flag and parsed purposes, when present.
    pub extended_key_usage: Option<ExtendedKeyUsageMeta>,
    /// Whether an exact, non-critical `id-pkix-ocsp-nocheck` is present.
    pub ocsp_no_check_present: bool,
    /// Whether Name Constraints is present. The path builder currently rejects
    /// this rather than silently ignoring constraints it cannot enforce.
    pub name_constraints_present: bool,
}

/// Failure while decoding the certificate extensions used for path policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathExtensionError {
    /// An Extension or a supported extension value is not strict DER.
    Malformed(&'static str),
    /// Two extensions carry the same OID.
    Duplicate,
    /// A critical extension is outside the small set the path builder handles.
    UnsupportedCritical,
    /// `id-pkix-ocsp-nocheck` was critical or did not contain exactly DER NULL.
    InvalidOcspNoCheck,
}

impl core::fmt::Display for PathExtensionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(detail) => write!(f, "malformed certificate extension: {detail}"),
            Self::Duplicate => f.write_str("duplicate certificate extension"),
            Self::UnsupportedCritical => f.write_str("unsupported critical certificate extension"),
            Self::InvalidOcspNoCheck => f.write_str("malformed id-pkix-ocsp-nocheck extension"),
        }
    }
}

impl core::error::Error for PathExtensionError {}

/// Strictly parse path-relevant certificate extensions.
///
/// Basic Constraints, Key Usage, and Extended Key Usage are decoded rather
/// than merely recognized. Name Constraints is reported to the path builder,
/// which must either enforce or reject it. Any other critical extension fails
/// closed; unknown non-critical extensions are retained as ignorable input.
///
/// # Errors
/// [`PathExtensionError`] for malformed, duplicate, or unsupported critical
/// extensions.
pub fn path_extension_profile(
    extensions: &[u8],
) -> Result<PathExtensionProfile, PathExtensionError> {
    let absent_constraints = BasicConstraints {
        ca: false,
        path_len: None,
        critical: false,
        present: false,
    };
    let mut profile = PathExtensionProfile {
        basic_constraints: absent_constraints,
        key_usage: None,
        extended_key_usage_present: false,
        ocsp_signing_extended_key_usage: false,
        extended_key_usage: None,
        ocsp_no_check_present: false,
        name_constraints_present: false,
    };
    let mut seen = Vec::new();

    for extension in BerTlvIter::new(extensions) {
        let extension = extension
            .map_err(|_ignored| PathExtensionError::Malformed("Extension encoding"))?
            .expect::<Sequence>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extension is not a SEQUENCE"))?;
        let mut fields = extension.iter_children();
        let oid = fields
            .next()
            .ok_or(PathExtensionError::Malformed("Extension has no OID"))?
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID encoding"))?
            .expect::<BerOid>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID tag"))?;
        let oid = Oid::new(oid.value())
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID value"))?;
        if seen.contains(&oid) {
            return if oid == known::OCSP_NO_CHECK {
                Err(PathExtensionError::InvalidOcspNoCheck)
            } else {
                Err(PathExtensionError::Duplicate)
            };
        }
        seen.push(oid);

        let next = fields
            .next()
            .ok_or(PathExtensionError::Malformed("Extension has no value"))?
            .map_err(|_ignored| PathExtensionError::Malformed("Extension value encoding"))?;
        let (critical, value) = if next.tag() == <Boolean as BerTag>::TAG {
            if next.value() != [u8::MAX] {
                return Err(PathExtensionError::Malformed(
                    "critical BOOLEAN is not canonical TRUE",
                ));
            }
            let value = fields
                .next()
                .ok_or(PathExtensionError::Malformed("Extension has no value"))?
                .map_err(|_ignored| PathExtensionError::Malformed("Extension value encoding"))?
                .expect::<OctetString>()
                .map_err(|_ignored| PathExtensionError::Malformed("extnValue tag"))?;
            (true, value)
        } else {
            let value = next
                .expect::<OctetString>()
                .map_err(|_ignored| PathExtensionError::Malformed("extnValue tag"))?;
            (false, value)
        };
        if fields.next().is_some() {
            return Err(PathExtensionError::Malformed(
                "Extension has trailing fields",
            ));
        }

        if oid == known::BASIC_CONSTRAINTS {
            profile.basic_constraints = parse_path_basic_constraints(value.value(), critical)?;
        } else if oid == known::KEY_USAGE {
            profile.key_usage = Some(parse_path_key_usage(value.value(), critical)?);
        } else if oid == known::EXT_KEY_USAGE {
            let eku = parse_path_extended_key_usage(value.value(), critical)?;
            profile.ocsp_signing_extended_key_usage = eku.ocsp_signing;
            profile.extended_key_usage_present = true;
            profile.extended_key_usage = Some(eku);
        } else if oid == known::NAME_CONSTRAINTS {
            profile.name_constraints_present = true;
        } else if oid == known::OCSP_NO_CHECK {
            parse_path_ocsp_no_check(value.value(), critical)?;
            profile.ocsp_no_check_present = true;
        } else if critical {
            return Err(PathExtensionError::UnsupportedCritical);
        }
    }

    Ok(profile)
}

fn parse_path_basic_constraints(
    value: &[u8],
    critical: bool,
) -> Result<BasicConstraints, PathExtensionError> {
    let outer = exact_path_extension_tlv::<Sequence>(value, "Basic Constraints")?;
    let mut fields = outer.iter_children();
    let mut ca = false;
    let mut next = fields
        .next()
        .transpose()
        .map_err(|_ignored| PathExtensionError::Malformed("Basic Constraints child encoding"))?;
    if next.is_some_and(|field| field.tag() == <Boolean as BerTag>::TAG) {
        let flag = next.ok_or(PathExtensionError::Malformed(
            "Basic Constraints cA is absent",
        ))?;
        match flag.value() {
            [0] => {
                // DVV cardholder certificates explicitly encode the DEFAULT
                // FALSE value. DER would omit it, but accepting the exact
                // canonical FALSE value is safe: it cannot grant CA status.
            }
            [u8::MAX] => ca = true,
            _ => {
                return Err(PathExtensionError::Malformed(
                    "Basic Constraints cA is not a canonical DER BOOLEAN",
                ));
            }
        }
        next = fields.next().transpose().map_err(|_ignored| {
            PathExtensionError::Malformed("Basic Constraints pathLen encoding")
        })?;
    }
    let path_len = if let Some(path_len) = next {
        let path_len = path_len
            .expect::<Integer>()
            .map_err(|_ignored| PathExtensionError::Malformed("Basic Constraints pathLen tag"))?;
        if !ca {
            return Err(PathExtensionError::Malformed(
                "Basic Constraints pathLen without cA",
            ));
        }
        Some(parse_path_length(path_len.value())?)
    } else {
        None
    };
    if fields.next().is_some() {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints has trailing fields",
        ));
    }
    Ok(BasicConstraints {
        ca,
        path_len,
        critical,
        present: true,
    })
}

fn parse_path_length(value: &[u8]) -> Result<u32, PathExtensionError> {
    const INTEGER_SIGN_BIT: u8 = 1_u8 << 7_u32;
    /// Maximum number of value octets representable by the public `u32` field.
    const MAX_PATH_LENGTH_OCTETS: usize = 4;
    let Some((&first, rest)) = value.split_first() else {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is empty",
        ));
    };
    if first & INTEGER_SIGN_BIT != 0 {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is negative",
        ));
    }
    let magnitude = if first == 0 {
        let Some(&second) = rest.first() else {
            return Ok(0);
        };
        if second & INTEGER_SIGN_BIT == 0 {
            return Err(PathExtensionError::Malformed(
                "Basic Constraints pathLen is not DER-minimal",
            ));
        }
        rest
    } else {
        value
    };
    if magnitude.len() > MAX_PATH_LENGTH_OCTETS {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is too large",
        ));
    }
    Ok(magnitude.iter().fold(0_u32, |length, byte| {
        (length << u8::BITS) | u32::from(*byte)
    }))
}

fn parse_path_key_usage(value: &[u8], critical: bool) -> Result<KeyUsageMeta, PathExtensionError> {
    /// Maximum DER BIT STRING count of unused bits in its final octet.
    const MAX_UNUSED_BITS: u8 = 7;
    /// RFC 5280 sec.4.2.1.3 names nine Key Usage bits, so a DER
    /// named bit list carries at most two content octets.
    const MAX_KEY_USAGE_OCTETS: usize = 2;

    let bit_string = exact_path_extension_tlv::<BitString>(value, "Key Usage")?;
    let Some((&unused, bits)) = bit_string.value().split_first() else {
        return Err(PathExtensionError::Malformed("Key Usage is empty"));
    };
    if unused > MAX_UNUSED_BITS || bits.is_empty() || bits.len() > MAX_KEY_USAGE_OCTETS {
        return Err(PathExtensionError::Malformed("Key Usage width"));
    }
    let last = bits
        .last()
        .copied()
        .ok_or(PathExtensionError::Malformed("Key Usage bits are empty"))?;
    let unused_mask = if unused == 0 {
        0
    } else {
        u8::MAX >> u8::BITS.saturating_sub(u32::from(unused))
    };
    if last & unused_mask != 0 || last == 0 || last.trailing_zeros() != u32::from(unused) {
        return Err(PathExtensionError::Malformed(
            "Key Usage is not a DER named bit list",
        ));
    }
    let first = bits.first().copied().unwrap_or(0);
    let second = bits.get(1).copied().unwrap_or(0);
    if second & !DECIPHER_ONLY != 0 {
        return Err(PathExtensionError::Malformed("Key Usage has unknown bits"));
    }
    Ok(KeyUsageMeta {
        key_usage: KeyUsage {
            digital_signature: first & DIGITAL_SIGNATURE != 0,
            non_repudiation: first & CONTENT_COMMITMENT != 0,
            key_encipherment: first & KEY_ENCIPHERMENT != 0,
            data_encipherment: first & DATA_ENCIPHERMENT != 0,
            key_agreement: first & KEY_AGREEMENT != 0,
            key_cert_sign: first & KEY_CERT_SIGN != 0,
            crl_sign: first & CRL_SIGN != 0,
            encipher_only: first & ENCIPHER_ONLY != 0,
            decipher_only: second & DECIPHER_ONLY != 0,
        },
        critical,
    })
}

fn parse_path_extended_key_usage(
    value: &[u8],
    critical: bool,
) -> Result<ExtendedKeyUsageMeta, PathExtensionError> {
    let outer = exact_path_extension_tlv::<Sequence>(value, "Extended Key Usage")?;
    let mut seen = Vec::new();
    let mut meta = ExtendedKeyUsageMeta {
        critical,
        any: false,
        server_auth: false,
        client_auth: false,
        code_signing: false,
        email_protection: false,
        time_stamping: false,
        ocsp_signing: false,
        document_signing: false,
        other_purposes_present: false,
    };
    for purpose in outer.iter_children() {
        let purpose = purpose
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage entry"))?
            .expect::<BerOid>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage entry tag"))?;
        let purpose = Oid::new(purpose.value())
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage OID"))?;
        if seen.contains(&purpose) {
            return Err(PathExtensionError::Malformed(
                "duplicate Extended Key Usage purpose",
            ));
        }
        seen.push(purpose);
        if purpose == known::ANY_EXTENDED_KEY_USAGE {
            meta.any = true;
        } else if purpose == known::KP_SERVER_AUTH {
            meta.server_auth = true;
        } else if purpose == known::KP_CLIENT_AUTH {
            meta.client_auth = true;
        } else if purpose == known::KP_CODE_SIGNING {
            meta.code_signing = true;
        } else if purpose == known::KP_EMAIL_PROTECTION {
            meta.email_protection = true;
        } else if purpose == known::KP_TIME_STAMPING {
            meta.time_stamping = true;
        } else if purpose == known::KP_OCSP_SIGNING {
            meta.ocsp_signing = true;
        } else if purpose == known::KP_DOCUMENT_SIGNING
            || purpose == known::KP_ADOBE_AUTHENTIC_DOCUMENTS
            || purpose == known::KP_RFC9336_DOCUMENT_SIGNING
        {
            meta.document_signing = true;
        } else {
            meta.other_purposes_present = true;
        }
    }
    if seen.is_empty() {
        return Err(PathExtensionError::Malformed("Extended Key Usage is empty"));
    }
    Ok(meta)
}

fn parse_path_ocsp_no_check(value: &[u8], critical: bool) -> Result<(), PathExtensionError> {
    if critical {
        return Err(PathExtensionError::InvalidOcspNoCheck);
    }
    let null =
        BerTlvAny::parse(value).map_err(|_ignored| PathExtensionError::InvalidOcspNoCheck)?;
    if null.tag() != TAG_NULL || !null.value().is_empty() || null.size() != value.len() {
        return Err(PathExtensionError::InvalidOcspNoCheck);
    }
    Ok(())
}

fn exact_path_extension_tlv<'a, T: BerTag>(
    value: &'a [u8],
    label: &'static str,
) -> Result<BerTlv<'a, T>, PathExtensionError> {
    let parsed =
        BerTlv::<T>::parse(value).map_err(|_ignored| PathExtensionError::Malformed(label))?;
    if parsed.size() != value.len() {
        return Err(PathExtensionError::Malformed(
            "extension value has trailing bytes",
        ));
    }
    Ok(parsed)
}

/// Extract Basic Constraints. Returns a `BasicConstraints`
/// whose `present` flag distinguishes "extension present and
/// parsed" from "extension absent" -- both are valid states
/// for a non-CA cert.
#[must_use]
pub fn extract_basic_constraints(extensions: &[u8]) -> BasicConstraints {
    let absent = BasicConstraints {
        ca: false,
        path_len: None,
        critical: false,
        present: false,
    };
    let Some(meta) = find_extension_with_meta(extensions, OID_BASIC_CONSTRAINTS) else {
        return absent;
    };
    let Ok(outer) = BerTlv::<Sequence>::parse(meta.value) else {
        return absent;
    };
    if outer.size() != meta.value.len() {
        return absent;
    }
    let mut ca = false;
    let mut saw_ca = false;
    let mut path_len: Option<u32> = None;
    for child in BerTlvIter::new(outer.value()) {
        let Ok(child) = child else { return absent };
        match child.tag() {
            <Boolean as BerTag>::TAG if !saw_ca && path_len.is_none() => {
                saw_ca = true;
                let Ok(flag) = child.expect::<Boolean>() else {
                    return absent;
                };
                if flag.value().len() != 1 {
                    return absent;
                }
                ca = flag.value()[0] != 0;
            }
            <Integer as BerTag>::TAG if path_len.is_none() => {
                const DER_INTEGER_SIGN_BIT: u8 = 0x80;
                let bytes = child.value();
                if bytes.is_empty() || bytes[0] & DER_INTEGER_SIGN_BIT != 0 {
                    return absent;
                }
                let trimmed = if bytes.len() > 1 && bytes[0] == 0 {
                    &bytes[1..]
                } else {
                    bytes
                };
                if trimmed.len() > core::mem::size_of::<u32>() {
                    return absent;
                }
                let mut acc: u32 = 0;
                for &b in trimmed {
                    acc = (acc << u8::BITS) | u32::from(b);
                }
                path_len = Some(acc);
            }
            _ => return absent,
        }
    }
    BasicConstraints {
        ca,
        path_len,
        critical: meta.critical,
        present: true,
    }
}

impl X509Helpers {
    /// `eku_label` associated function.
    fn eku_label(oid: Oid<'_>) -> String {
        let oid_bytes = oid.as_bytes();
        let name = match oid_bytes {
            v if v == OID_KP_SERVER_AUTH => "serverAuth",
            v if v == OID_KP_CLIENT_AUTH => "clientAuth",
            v if v == OID_KP_CODE_SIGNING => "codeSigning",
            v if v == OID_KP_EMAIL_PROTECTION => "emailProtection",
            v if v == OID_KP_TIME_STAMPING => "timeStamping",
            v if v == OID_KP_OCSP_SIGNING => "ocspSigning",
            v if v == OID_ANY_EXTENDED_KEY_USAGE => "anyExtendedKeyUsage",
            v if v == OID_KP_DOCUMENT_SIGNING => "documentSigning",
            v if v == OID_KP_ADOBE_AUTHENTIC_DOCUMENTS => "adobeAuthenticDocuments",
            _ => "",
        };
        if name.is_empty() {
            format!("oid:{}", Self::oid_dot_notation(oid))
        } else {
            name.to_owned()
        }
    }

    /// Render a DER-encoded OID body (without the `06 LL`
    /// header) as dotted decimal -- e.g. the six body bytes
    /// `[42, 134, 72, 134, 247, 13]` -> `"1.2.840.113549"`.
    fn oid_dot_notation(oid: Oid<'_>) -> String {
        use core::fmt::Write as _;

        /// X.690 sec.8.19.4 packs the first two arcs into one
        /// octet as `first_arc * 40 + second_arc`, the first
        /// arc lying in 0..=2.
        const FIRST_TWO_ARCS_RADIX: u8 = 40;
        /// Payload bits per subsequent-arc octet: X.690
        /// sec.8.19.2 encodes each later arc base 128, seven
        /// bits per octet.
        const ARC_PAYLOAD_BITS: u32 = 7;
        /// Mask selecting the seven payload bits of an arc octet.
        const ARC_PAYLOAD_MASK: u8 = 0x7F;
        /// Continuation flag of an arc octet -- set on every
        /// octet of an arc except its last (X.690 sec.8.19.2).
        const ARC_CONTINUATION_BIT: u8 = 0x80;

        let bytes = oid.as_bytes();
        let mut out = String::new();
        if let Some(&first) = bytes.first() {
            // X.690 §8.19 packs the first two arcs as one octet,
            // with the first arc in 0..=2. The divisor is the
            // non-zero first-two-arcs radix; integer division and
            // modulo are exact.
            let x = u32::from(first.div_euclid(FIRST_TWO_ARCS_RADIX));
            let y = u32::from(first.rem_euclid(FIRST_TWO_ARCS_RADIX));
            let _fmt: core::fmt::Result = write!(out, "{x}.{y}");
            let mut acc: u32 = 0;
            // `bytes` is non-empty (first() succeeded), so `bytes.get(1..)`
            // never returns None.
            let tail = bytes.get(1..).unwrap_or(&[]);
            for &b in tail {
                // Subsequent arc bytes pack 7 bits per byte, top bit
                // = "more bytes". A 32-bit accumulator overflows on
                // arcs longer than ~4.6 bytes; FINEID OIDs stay well
                // under that, so wrapping is the chosen failure mode
                // (a 32-bit arc would already be a malformed input).
                acc = acc.wrapping_shl(ARC_PAYLOAD_BITS) | u32::from(b & ARC_PAYLOAD_MASK);
                if b & ARC_CONTINUATION_BIT == 0 {
                    let _fmt: core::fmt::Result = write!(out, ".{acc}");
                    acc = 0;
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
