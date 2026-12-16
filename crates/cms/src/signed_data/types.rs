// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public and internal data model types for CMS `SignedData`.

use super::algorithm::{HashAlgorithm, SignatureScheme};
use super::error::CmsError;

/// Parsed subset of a CMS `SignedData` value sufficient for
/// one-signer verification.
#[derive(Debug, Clone)]
pub struct SignedData<'a> {
    /// Inner `EncapsulatedContentInfo.eContentType` OID.
    /// Typed via [`crate::oid::Oid`] -- the BER parser validates
    /// the OID structure at the trust boundary, so consumers
    /// never compare against arbitrary `&[u8]`.
    pub(super) econtent_type_oid: crate::oid::Oid<'a>,
    /// The complete `eContentType` TLV as encoded, the first octets an
    /// archive-time-stamp-v3 imprints (ETSI EN 319 122-1 clause 5.5.3).
    pub(super) econtent_type_der: EncodedTlv<'a>,
    /// Inner `eContent` OCTET STRING value bytes, `None` for a
    /// detached `SignedData` (RFC 5652 sec.5.2: `eContent` is
    /// OPTIONAL).
    pub(super) econtent_der: Option<&'a [u8]>,
    /// Embedded certificates (typically the signer certificate
    /// and its issuers). Each entry is the raw DER of one cert
    /// SEQUENCE.
    pub(super) certificates_der: Vec<&'a [u8]>,
    /// The `crls` field's `RevocationInfoChoice` entries, in
    /// encoded order (RFC 5652 sec.10.2.1). Empty when absent.
    pub(super) revocation_info: Vec<RevocationInfo<'a>>,
    /// The sole signerInfo's fields.
    pub(super) signer: SignerInfo<'a>,
}

/// CMS `SignerIdentifier` (RFC 5652 sec.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerIdentifier<'a> {
    /// Issuer `Name` DER and certificate serial-number INTEGER body.
    IssuerAndSerialNumber {
        /// Full DER encoding of the issuer `Name`.
        issuer_der: &'a [u8],
        /// INTEGER value bytes of the certificate serial number.
        serial_number: &'a [u8],
    },
    /// Subject-key-identifier extension value.
    SubjectKeyIdentifier(&'a [u8]),
}

/// One complete TLV exactly as the structure encodes it: tag, length
/// and value octets, never re-encoded. An `ats-hash-index-v3` hashes
/// these octets and an `archive-time-stamp-v3` imprints them (ETSI EN
/// 319 122-1 clauses 5.5.2 and 5.5.3), so a value without its tag and
/// length is a different type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedTlv<'a>(pub(super) &'a [u8]);

impl<'a> EncodedTlv<'a> {
    /// The tag, length and value octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// The `SignerInfo` fields `version`, `sid`, `digestAlgorithm`,
/// `signedAttrs`, `signatureAlgorithm` and `signature`, each a complete
/// TLV exactly as encoded, in their order of appearance: what an
/// `archive-time-stamp-v3` imprints after the signed data hash (ETSI
/// EN 319 122-1 clause 5.5.3 item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerInfoFields<'a>(pub(super) &'a [u8]);

impl<'a> SignerInfoFields<'a> {
    /// The concatenated TLVs.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// One entry of a `SignedData.crls` field: what it says, and its
/// complete TLV as encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationInfo<'a> {
    /// The parsed choice.
    pub(super) choice: RevocationInfoChoice<'a>,
    /// The `RevocationInfoChoice` TLV.
    pub(super) encoded: EncodedTlv<'a>,
}

impl<'a> RevocationInfo<'a> {
    /// The parsed choice.
    #[must_use]
    pub const fn choice(&self) -> RevocationInfoChoice<'a> {
        self.choice
    }

    /// The complete `RevocationInfoChoice` TLV as encoded.
    #[must_use]
    pub const fn encoded(&self) -> EncodedTlv<'a> {
        self.encoded
    }
}

/// One `RevocationInfoChoice` of a `SignedData.crls` field
/// (RFC 5652 sec.10.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationInfoChoice<'a> {
    /// `crl CertificateList`: the complete CRL DER.
    Crl(&'a [u8]),
    /// `other [1] IMPLICIT OtherRevocationInfoFormat` of the format
    /// `id-ri-ocsp-response` (RFC 5940 sec.4.1): the complete
    /// `OCSPResponse` DER.
    OcspResponse(&'a [u8]),
    /// `other [1] IMPLICIT OtherRevocationInfoFormat` of any other
    /// format.
    Other {
        /// `otherRevInfoFormat`.
        format: crate::oid::Oid<'a>,
        /// `otherRevInfo`: the complete DER of the one value that
        /// follows the format OID.
        info_der: &'a [u8],
    },
}

/// A structurally validated CMS attribute (RFC 5652 sec.5.3), signed
/// or unsigned, retained for profile-specific consumers such as
/// RFC 3161 ESS certificate binding and `CAdES` timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmsAttribute<'a> {
    /// Attribute type OID.
    pub oid: crate::oid::Oid<'a>,
    /// The complete `attrType` TLV as encoded, which an
    /// ats-hash-index-v3 hashes with each value (ETSI EN 319 122-1
    /// clause 5.5.2).
    pub type_der: EncodedTlv<'a>,
    /// Contents of the attribute's `SET OF AttributeValue`.
    pub values_der: &'a [u8],
}

/// Parsed subset of CMS `SignerInfo` (RFC 5652 §5.3) required
/// to verify a signature against the embedded signer cert.
#[derive(Debug, Clone)]
pub struct SignerInfo<'a> {
    /// Certificate identifier carried by the signerInfo.
    pub(super) signer_identifier: SignerIdentifier<'a>,
    /// `digestAlgorithm`, a SHA-2 algorithm with NULL or absent
    /// parameters.
    pub(super) digest_algorithm: HashAlgorithm,
    /// `signatureAlgorithm`, whose hash is [`Self::digest_algorithm`].
    pub(super) signature_scheme: SignatureScheme,
    /// Signature value bytes (raw, no OCTET STRING wrapper).
    pub(super) signature: &'a [u8],
    /// The fields `version` through `signature`, as encoded.
    pub(super) archive_fields: SignerInfoFields<'a>,
    /// What the signature covers.
    pub(super) signed: SignedOver<'a>,
    /// Unsigned attributes, in their encoded order. Empty when the
    /// signerInfo has no `unsignedAttrs`.
    pub(super) unsigned_attributes: Vec<CmsAttribute<'a>>,
}

/// What a `SignerInfo` signature covers (RFC 5652 sec.5.4).
#[derive(Debug, Clone)]
pub(super) enum SignedOver<'a> {
    /// No `signedAttrs`: the signature covers the content directly.
    Content,
    /// `signedAttrs`, which then carry the mandatory `messageDigest`.
    Attributes {
        /// The DER of the attributes re-tagged as `SET OF Attribute`:
        /// exactly the octets the signature covers.
        der: Vec<u8>,
        /// The attributes, in their encoded order.
        attributes: Vec<CmsAttribute<'a>>,
        /// The `messageDigest` value, the digest algorithm's length.
        message_digest: &'a [u8],
    },
}

/// Owning wrapper around a parsed CMS `SignedData`.
///
/// Same pattern as [`crate::x509::OwnedCert`]: holds the input DER
/// plus a re-parseable view. Public entry point under
/// typing-discipline rule D; free `parse_signed_data` is
/// `pub(crate)` because it returns a borrowed view tied to the
/// input.
#[derive(Debug, Clone)]
pub struct OwnedSignedData {
    /// `der` field.
    der: Vec<u8>,
}

impl OwnedSignedData {
    /// Parse `der` as a CMS `SignedData` (accepting the
    /// bare-SEQUENCE and ContentInfo-wrapped forms), allocating an
    /// owned copy.
    ///
    /// # Errors
    /// [`CmsError`] from the CMS parser.
    pub fn from_der(der: &[u8]) -> Result<Self, CmsError> {
        let bytes = der.as_ref().to_vec();
        // Validate-only parse: the borrowed `SignedData` is
        // discarded immediately; we'll re-parse on every `view()`
        // call so the borrowed shape stays tied to `self.der`.
        // Explicit `drop` (instead of `let _ =`) names what's
        // happening to the value owning the certificate-slice
        // `Vec` and the SignerInfo allocations.
        drop(SignedData::parse(&bytes)?);
        Ok(Self { der: bytes })
    }

    /// Re-parse the owned DER and hand back the borrowed view.
    ///
    /// # Performance
    /// Parses the DER on **every call** (O(n) in the DER length). For
    /// repeated field access bind the view once (`let sd = owned.view();`)
    /// and reuse it, rather than calling `view()` per field.
    ///
    /// # Panics
    /// Never -- [`from_der`] validated at construction.
    ///
    /// [`from_der`]: Self::from_der.
    #[must_use]
    pub fn view(&self) -> SignedData<'_> {
        #[expect(
            clippy::expect_used,
            reason = "OwnedSignedData::from_der validated the exact DER bytes at construction"
        )]
        SignedData::parse(&self.der)
            .expect("OwnedSignedData: from_der validated DER at construction")
    }

    /// Raw DER bytes.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }
}

impl<'a> SignedData<'a> {
    /// `EncapsulatedContentInfo.eContentType`.
    #[must_use]
    pub const fn econtent_type(&self) -> crate::oid::Oid<'a> {
        self.econtent_type_oid
    }

    /// The `eContent` OCTET STRING value, `None` for a detached
    /// `SignedData` (RFC 5652 sec.5.2).
    #[must_use]
    pub const fn econtent(&self) -> Option<&'a [u8]> {
        self.econtent_der
    }

    /// `SignedData.certificates`, each the complete DER of one
    /// certificate, in encoded order; empty when absent.
    #[must_use]
    pub fn certificates(&self) -> &[&'a [u8]] {
        &self.certificates_der
    }

    /// `SignedData.crls`, in encoded order, each entry with its
    /// complete TLV; empty when absent.
    #[must_use]
    pub fn revocation_info(&self) -> &[RevocationInfo<'a>] {
        &self.revocation_info
    }

    /// The complete `eContentType` TLV as encoded: the first octets an
    /// archive-time-stamp-v3 imprints (ETSI EN 319 122-1 clause 5.5.3
    /// item 1).
    #[must_use]
    pub const fn econtent_type_der(&self) -> EncodedTlv<'a> {
        self.econtent_type_der
    }

    /// The sole signerInfo.
    #[must_use]
    pub const fn signer(&self) -> &SignerInfo<'a> {
        &self.signer
    }
}

impl<'a> SignerInfo<'a> {
    /// `SignerInfo.sid`.
    #[must_use]
    pub const fn signer_identifier(&self) -> SignerIdentifier<'a> {
        self.signer_identifier
    }

    /// `digestAlgorithm`, a SHA-2 algorithm with NULL or absent
    /// parameters.
    #[must_use]
    pub const fn digest_algorithm(&self) -> HashAlgorithm {
        self.digest_algorithm
    }

    /// `signatureAlgorithm`, whose hash is [`Self::digest_algorithm`].
    #[must_use]
    pub const fn signature_scheme(&self) -> SignatureScheme {
        self.signature_scheme
    }

    /// The `signature` OCTET STRING value: the octets a
    /// signature-time-stamp imprints (ETSI EN 319 122-1 sec.5.3).
    #[must_use]
    pub const fn signature(&self) -> &'a [u8] {
        self.signature
    }

    /// The fields `version` through `signature`, spanned from their
    /// parsed TLVs: what an archive-time-stamp-v3 imprints after the
    /// signed data hash (ETSI EN 319 122-1 clause 5.5.3 item 3).
    #[must_use]
    pub const fn archive_fields(&self) -> SignerInfoFields<'a> {
        self.archive_fields
    }

    /// The DER `SET OF Attribute` the signature covers, re-tagged
    /// from `[0] IMPLICIT` (RFC 5652 sec.5.4); `None` when the
    /// signerInfo has no signed attributes.
    #[must_use]
    pub fn signed_attributes_der(&self) -> Option<&[u8]> {
        match &self.signed {
            SignedOver::Content => None,
            SignedOver::Attributes { der, .. } => Some(der),
        }
    }

    /// Signed attributes, in encoded order; empty when absent.
    #[must_use]
    pub fn signed_attributes(&self) -> &[CmsAttribute<'a>] {
        match &self.signed {
            SignedOver::Content => &[],
            SignedOver::Attributes { attributes, .. } => attributes,
        }
    }

    /// Unsigned attributes, in encoded order; empty when absent.
    #[must_use]
    pub fn unsigned_attributes(&self) -> &[CmsAttribute<'a>] {
        &self.unsigned_attributes
    }

    /// The `messageDigest` attribute value when signed attributes are
    /// present; its length is the digest algorithm's output length.
    #[must_use]
    pub const fn message_digest(&self) -> Option<&'a [u8]> {
        match self.signed {
            SignedOver::Content => None,
            SignedOver::Attributes { message_digest, .. } => Some(message_digest),
        }
    }
}

/// Helpers hosted on a unit struct (typing-discipline: no
/// free fns with borrowed parameters; see
/// `Documentation/policy/refinement-types.md`).
pub(super) struct CmsHelpers;
