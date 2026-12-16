// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CMS `SignedData` parser (RFC 5652), scoped to one-signer
//! verification.
//!
//! Surface:
//!
//! - [`SignedData::parse`] -- accepts either the bare
//!   `SignedData` SEQUENCE or the outer `ContentInfo`-wrapped
//!   form.
//! - [`SignedData`] holds the encapsulated content when it is
//!   attached, the embedded certificates and revocation information,
//!   and the sole signerInfo with its signed and unsigned attributes.
//! - [`SignedData::verify`] verifies the signature and the
//!   `messageDigest` binding against attached content;
//!   [`SignedData::verify_detached`] does the same against content
//!   the caller supplies; [`SignedData::judge`] reports the content
//!   binding and the signature as two separate facts.
//!
//! The signerInfo's algorithms are refined at the border: the digest
//! algorithm is a SHA-2 [`HashAlgorithm`], the signature algorithm is
//! a [`SignatureScheme`] whose hash is the digest algorithm, and every
//! `AlgorithmIdentifier` carries exactly the parameters its RFC fixes.
//!
//! Not in scope: countersignatures and non-X.509 certificate
//! choices. Multiple signerInfos are rejected because every
//! caller in this crate verifies one unambiguous signer.

use refineid_ber::{
    BerTag, BerTlv, BerTlvAny, BerTlvIter, Integer, OctetString, Oid, Sequence, Set,
};
use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};

/// `[0] EXPLICIT` (the constructed context-class tag, number 0).
///
/// The CMS context-specific wrapper used in
/// `ContentInfo.content`, `SignedData.certificates`, and
/// `SignerInfo.signedAttrs` (RFC 5652 §3 / §5). The byte is
/// the same in all three contexts; the parent structure
/// decides the semantic.
#[derive(Debug, Clone, Copy)]
pub struct Asn1ContentExplicit0;
impl BerTag for Asn1ContentExplicit0 {
    const TAG: u16 = 0xA0;
}

/// `[1] IMPLICIT` (the constructed context-class tag, number 1):
/// `SignedData.crls`, `SignerInfo.unsignedAttrs`, and the `other`
/// alternative of `RevocationInfoChoice` (RFC 5652 sec.10.2.1).
#[derive(Debug, Clone, Copy)]
pub struct Asn1ContentImplicit1;
impl BerTag for Asn1ContentImplicit1 {
    const TAG: u16 = 0xA1;
}

/// `SignerIdentifier.subjectKeyIdentifier [0] IMPLICIT OCTET STRING`.
#[derive(Debug, Clone, Copy)]
struct SignerSubjectKeyIdentifier;
impl BerTag for SignerSubjectKeyIdentifier {
    const TAG: u16 = 0x80;
}

/// ASN.1 universal `NULL` (X.690 sec.8.8), the only parameter form an
/// RSA `AlgorithmIdentifier` may carry.
#[derive(Debug, Clone, Copy)]
struct Asn1Null;
impl BerTag for Asn1Null {
    const TAG: u16 = 0x05;
}

use crate::container::{EcdsaDer, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, Signature};
use crate::ecdsa::{self, EcdsaError};
use crate::oid::known;
use crate::rsa::{RsaPublicKey, RsaVerifyError, verify_pkcs1v15_sha384, verify_pkcs1v15_sha512};
use crate::x509::{EcCurve, PublicKeyAlgorithm, SpkiDer, X509Error, extract_rsa_public_key};
use sha2::{Digest as _, Sha256, Sha384, Sha512};

// OID values are the typed `oid::known` constants (single source of
// truth); CMS compares them at the byte level via `.as_bytes()`.

// ----- Hash algorithm dispatch -----

/// Hash algorithm dispatch for CMS signer verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-256 (OID `2.16.840.1.101.3.4.2.1`).
    Sha256,
    /// SHA-384 (OID `2.16.840.1.101.3.4.2.2`).
    Sha384,
    /// SHA-512 (OID `2.16.840.1.101.3.4.2.3`).
    Sha512,
}

impl HashAlgorithm {
    /// Decode an OID body into the typed enum. `None` for any
    /// OID that isn't one of the three SHA-2 variants refineid
    /// supports.
    #[must_use]
    pub fn from_oid(oid: crate::oid::Oid<'_>) -> Option<Self> {
        match oid.as_bytes() {
            v if v == known::SHA256.as_bytes() => Some(Self::Sha256),
            v if v == known::SHA384.as_bytes() => Some(Self::Sha384),
            v if v == known::SHA512.as_bytes() => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The OID naming this algorithm.
    #[must_use]
    pub const fn oid(self) -> crate::oid::Oid<'static> {
        match self {
            Self::Sha256 => known::SHA256,
            Self::Sha384 => known::SHA384,
            Self::Sha512 => known::SHA512,
        }
    }

    /// Compute the digest of `data` under this algorithm.
    /// Returns the raw output bytes ([`Self::digest_len`] of them).
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let bytes = data;
        match self {
            Self::Sha256 => {
                let mut h = Sha256::new();
                h.update(bytes);
                h.finalize().to_vec()
            }
            Self::Sha384 => {
                let mut h = Sha384::new();
                h.update(bytes);
                h.finalize().to_vec()
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                h.update(bytes);
                h.finalize().to_vec()
            }
        }
    }

    /// Output length in octets (FIPS 180-4 sec.1).
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
            Self::Sha512 => SHA512_LEN,
        }
    }

    /// Human-readable label ("SHA-256" / "SHA-384" / "SHA-512")
    /// used for diagnostic output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }
}

/// The signature scheme of a `SignerInfo`, whose hash is always the
/// signerInfo's digest algorithm.
///
/// RFC 5754 sec.3.2 names `sha{256,384,512}WithRSAEncryption`, RFC
/// 5758 sec.3.2 `ecdsa-with-SHA{256,384,512}`; a scheme whose hash
/// differs from `digestAlgorithm` is refused at the border. The bare
/// key identifiers `rsaEncryption` (RFC 3370 sec.3.2) and
/// `id-ecPublicKey` (RFC 5480 sec.2.1.1) take their hash from
/// `digestAlgorithm` and map to the same two schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    /// RSASSA-PKCS1-v1_5 (RFC 8017 sec.8.2).
    RsaPkcs1,
    /// ECDSA over P-256 or P-384 (FIPS 186-4 sec.6), the signature a
    /// DER `Ecdsa-Sig-Value` (RFC 3279 sec.2.2.3).
    Ecdsa,
}

/// How a known signature `AlgorithmIdentifier` may carry parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParameterRule {
    /// NULL or absent: SHA-2 digests (RFC 5754 sec.2) and the RSA
    /// signature identifiers (RFC 5754 sec.3.2, RFC 4055 sec.5).
    NullOrAbsent,
    /// Absent: the ECDSA signature identifiers (RFC 5758 sec.3.2).
    Absent,
}

// ----- SignedData public surface -----

/// Error returned from the CMS parser / verifier.
///
/// Variant sizes differ deliberately: `UnexpectedStructure` carries
/// a 16-byte `&'static str` fat pointer while the other payload
/// variants stay near pointer size. Boxing the static-str pointer
/// would add an indirection without meaningfully shrinking the
/// type's stack footprint, and the message-naming-the-shape pattern
/// is consistent with `X509Error` / `EmrtdError` elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsError {
    /// BER / TLV decode failure during structural parse.
    Ber(refineid_ber::BerError),
    /// Structural shape mismatch (wrong tag, wrong nesting,
    /// missing required field). Tier 0 `&'static str` from a
    /// fixed compile-time set naming the unexpected sub-shape.
    UnexpectedStructure(&'static str),
    /// `digestAlgorithm` OID didn't match the SHA-2 variants
    /// refineid supports ([`HashAlgorithm`]).
    UnsupportedDigestAlgorithm,
    /// `signatureAlgorithm` OID didn't match the RSA / ECDSA
    /// variants refineid supports.
    UnsupportedSignatureAlgorithm,
    /// The signature algorithm names a hash other than the
    /// signerInfo's `digestAlgorithm`.
    AlgorithmMismatch,
    /// An `AlgorithmIdentifier` carries parameters its algorithm does
    /// not define: anything but NULL or absent for SHA-2 and RSA,
    /// anything at all for ECDSA.
    AlgorithmParameters,
    /// The `messageDigest` attribute's length is not the digest
    /// algorithm's output length.
    MessageDigestLength,
    /// The `SignedData` is detached -- it carries no `eContent` --
    /// where the operation needs the content attached.
    DetachedContent,
    /// The `SignedData` carries `eContent` where the caller supplies
    /// the content as detached.
    AttachedContent,
    /// Signer cert exists but its SPKI didn't parse into a
    /// supported RSA key or P-256 / P-384 EC key.
    BadSignerKey,
    /// The signer's key is RSA where the scheme is ECDSA, or EC where
    /// the scheme is RSA.
    SignatureKeyMismatch,
    /// The signature value does not have the shape the key fixes: an
    /// RSA value of another length than the modulus, or an ECDSA
    /// value that is not one canonical DER pair within the curve
    /// order.
    SignatureShape,
    /// `messageDigest` signed attribute didn't equal
    /// `Hash(eContent)`. Signature wasn't verified after this
    /// check failed (one of two PA preconditions per RFC 5652).
    SignerHashMismatch,
    /// RSA signature verification (against the signer's
    /// PKCS#1 v1.5 key) failed.
    Rsa(RsaVerifyError),
    /// ECDSA signature verification (against the signer's
    /// SEC1 uncompressed point) failed.
    Ecdsa(EcdsaError),
}

impl From<refineid_ber::BerError> for CmsError {
    fn from(e: refineid_ber::BerError) -> Self {
        Self::Ber(e)
    }
}

impl From<X509Error> for CmsError {
    fn from(_e: X509Error) -> Self {
        Self::UnexpectedStructure("x509 sub-parse failed")
    }
}

impl core::fmt::Display for CmsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ber(e) => write!(f, "CMS BER: {e}"),
            Self::UnexpectedStructure(s) => write!(f, "CMS: {s}"),
            Self::UnsupportedDigestAlgorithm => write!(f, "CMS: unsupported digest algorithm"),
            Self::UnsupportedSignatureAlgorithm => {
                write!(f, "CMS: unsupported signature algorithm")
            }
            Self::AlgorithmMismatch => {
                write!(
                    f,
                    "CMS: signature algorithm hash differs from digestAlgorithm"
                )
            }
            Self::AlgorithmParameters => {
                write!(f, "CMS: AlgorithmIdentifier parameters not allowed")
            }
            Self::MessageDigestLength => {
                write!(
                    f,
                    "CMS: messageDigest length differs from the digest length"
                )
            }
            Self::DetachedContent => write!(f, "CMS: detached SignedData carries no eContent"),
            Self::AttachedContent => {
                write!(f, "CMS: SignedData carries eContent, not detached content")
            }
            Self::BadSignerKey => write!(f, "CMS: signer key is not a supported RSA or EC key"),
            Self::SignatureKeyMismatch => {
                write!(f, "CMS: signature scheme does not fit the signer key")
            }
            Self::SignatureShape => write!(f, "CMS: signature value does not fit the signer key"),
            Self::SignerHashMismatch => write!(f, "CMS: messageDigest attr != hash(eContent)"),
            Self::Rsa(e) => write!(f, "CMS: RSA verify: {e}"),
            Self::Ecdsa(e) => write!(f, "CMS: ECDSA verify: {e}"),
        }
    }
}

impl core::error::Error for CmsError {}

/// Parsed subset of a CMS `SignedData` value sufficient for
/// one-signer verification.
#[derive(Debug, Clone)]
pub struct SignedData<'a> {
    /// Inner `EncapsulatedContentInfo.eContentType` OID.
    /// Typed via [`crate::oid::Oid`] -- the BER parser validates
    /// the OID structure at the trust boundary, so consumers
    /// never compare against arbitrary `&[u8]`.
    econtent_type_oid: crate::oid::Oid<'a>,
    /// The complete `eContentType` TLV as encoded, the first octets an
    /// archive-time-stamp-v3 imprints (ETSI EN 319 122-1 clause 5.5.3).
    econtent_type_der: EncodedTlv<'a>,
    /// Inner `eContent` OCTET STRING value bytes, `None` for a
    /// detached `SignedData` (RFC 5652 sec.5.2: `eContent` is
    /// OPTIONAL).
    econtent_der: Option<&'a [u8]>,
    /// Embedded certificates (typically the signer certificate
    /// and its issuers). Each entry is the raw DER of one cert
    /// SEQUENCE.
    certificates_der: Vec<&'a [u8]>,
    /// The `crls` field's `RevocationInfoChoice` entries, in
    /// encoded order (RFC 5652 sec.10.2.1). Empty when absent.
    revocation_info: Vec<RevocationInfo<'a>>,
    /// The sole signerInfo's fields.
    signer: SignerInfo<'a>,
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
pub struct EncodedTlv<'a>(&'a [u8]);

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
pub struct SignerInfoFields<'a>(&'a [u8]);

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
    choice: RevocationInfoChoice<'a>,
    /// The `RevocationInfoChoice` TLV.
    encoded: EncodedTlv<'a>,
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
    signer_identifier: SignerIdentifier<'a>,
    /// `digestAlgorithm`, a SHA-2 algorithm with NULL or absent
    /// parameters.
    digest_algorithm: HashAlgorithm,
    /// `signatureAlgorithm`, whose hash is [`Self::digest_algorithm`].
    signature_scheme: SignatureScheme,
    /// Signature value bytes (raw, no OCTET STRING wrapper).
    signature: &'a [u8],
    /// The fields `version` through `signature`, as encoded.
    archive_fields: SignerInfoFields<'a>,
    /// What the signature covers.
    signed: SignedOver<'a>,
    /// Unsigned attributes, in their encoded order. Empty when the
    /// signerInfo has no `unsignedAttrs`.
    unsigned_attributes: Vec<CmsAttribute<'a>>,
}

/// What a `SignerInfo` signature covers (RFC 5652 sec.5.4).
#[derive(Debug, Clone)]
enum SignedOver<'a> {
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
    /// Parse a CMS `SignedData` from raw DER (RFC 5652 §5.1).
    /// Accepts:
    ///   1. Bare `SignedData` SEQUENCE,
    ///   2. `ContentInfo` wrapping `SignedData` (RFC 5652 §3).
    ///
    /// The detection is by the outer tag byte; the function never
    /// touches the inner certificate / signature material beyond
    /// borrowing slices from `input` (lifetime-tied output).
    ///
    /// # Errors
    /// [`CmsError`] for any structural, algorithm or attribute
    /// invariant the input breaks.
    pub fn parse(input: &'a [u8]) -> Result<Self, CmsError> {
        // `split_first` fuses the empty-input check and the first-byte
        // peek into one pattern, leaving no bare indexing on `input[0]`.
        let Some((&first, _rest)) = input.split_first() else {
            return Err(CmsError::UnexpectedStructure("empty input"));
        };
        let signed_data_body = match u16::from(first) {
            // SEQUENCE -- either ContentInfo or a bare SignedData.
            <Sequence as BerTag>::TAG => {
                let outer =
                    CmsHelpers::parse_exact::<Sequence>(input, "trailing bytes after CMS value")?;
                let mut it = BerTlvIter::new(outer.value());
                let first_any = it.next().ok_or(CmsError::UnexpectedStructure("empty"))??;
                if first_any.tag() == <Oid as BerTag>::TAG {
                    CmsHelpers::decode_content_info(&ContentInfoDer { input })?
                } else {
                    // A bare SignedData starts with its INTEGER version;
                    // ContentInfo starts with an OID.
                    outer.value()
                }
            }
            _ => return Err(CmsError::UnexpectedStructure("unknown wrapper tag")),
        };
        CmsHelpers::parse_signed_data_body(&SignedDataBody {
            body: signed_data_body,
        })
    }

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
struct CmsHelpers;

/// `ContentInfo` DER wrapper for CMS parser helpers.
struct ContentInfoDer<'a> {
    /// `ContentInfo` DER bytes.
    input: &'a [u8],
}

/// `SignedData` body bytes.
struct SignedDataBody<'a> {
    /// Inner `SignedData` `SEQUENCE` value bytes.
    body: &'a [u8],
}

/// `SignerInfo` body bytes.
struct SignerInfoBody<'a> {
    /// Inner `SignerInfo` `SEQUENCE` value bytes.
    body: &'a [u8],
}

/// Parsed mandatory fields from a signed-attribute set.
struct ParsedSignedAttributes<'a> {
    /// All attributes, retained for profile-specific validation.
    attributes: Vec<CmsAttribute<'a>>,
    /// Unique `contentType` value.
    content_type: Option<crate::oid::Oid<'a>>,
    /// Unique `messageDigest` value.
    message_digest: Option<&'a [u8]>,
}

/// An `AlgorithmIdentifier` split into its OID and its optional
/// parameters TLV.
struct AlgorithmIdentifierParts<'a> {
    /// `algorithm`.
    oid: crate::oid::Oid<'a>,
    /// `parameters`, when present.
    parameters: Option<BerTlvAny<'a>>,
}

impl CmsHelpers {
    /// Parse one typed TLV and reject any bytes after it.
    fn parse_exact<'a, T: BerTag>(
        input: &'a [u8],
        trailing: &'static str,
    ) -> Result<BerTlv<'a, T>, CmsError> {
        let tlv = BerTlv::<T>::parse(input)?;
        if tlv.size() != input.len() {
            return Err(CmsError::UnexpectedStructure(trailing));
        }
        Ok(tlv)
    }

    /// `decode_content_info` associated function.
    fn decode_content_info<'a>(content_info: &ContentInfoDer<'a>) -> Result<&'a [u8], CmsError> {
        // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT ANY }
        let outer =
            Self::parse_exact::<Sequence>(content_info.input, "trailing bytes after ContentInfo")?;
        let mut it = BerTlvIter::new(outer.value());
        let oid = it
            .next()
            .ok_or(CmsError::UnexpectedStructure("ContentInfo missing OID"))??
            .expect::<Oid>()
            .or(Err(CmsError::UnexpectedStructure(
                "ContentInfo OID malformed",
            )))?;
        crate::oid::Oid::new(oid.value()).or(Err(CmsError::UnexpectedStructure(
            "ContentInfo OID malformed",
        )))?;
        if oid.value() != known::SIGNED_DATA.as_bytes() {
            return Err(CmsError::UnexpectedStructure("ContentInfo not SignedData"));
        }
        let explicit = it
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "ContentInfo missing [0] EXPLICIT",
            ))??
            .expect::<Asn1ContentExplicit0>()
            .or(Err(CmsError::UnexpectedStructure(
                "ContentInfo content tag not [0] EXPLICIT",
            )))?;
        if it.next().is_some() {
            return Err(CmsError::UnexpectedStructure(
                "ContentInfo has trailing fields",
            ));
        }
        let inner_sd = Self::parse_exact::<Sequence>(
            explicit.value(),
            "trailing bytes in ContentInfo content",
        )?;
        Ok(inner_sd.value())
    }

    /// `parse_signed_data_body` associated function.
    ///
    /// Deliberately one long function: the `SignedData` grammar is
    /// kept in field order so the ordering and one-signer invariants
    /// remain auditable top to bottom.
    fn parse_signed_data_body<'a>(
        signed_data: &SignedDataBody<'a>,
    ) -> Result<SignedData<'a>, CmsError> {
        let mut it = BerTlvIter::new(signed_data.body);
        let version = it
            .next()
            .ok_or(CmsError::UnexpectedStructure("SignedData missing version"))??
            .expect::<Integer>()
            .or(Err(CmsError::UnexpectedStructure(
                "SignedData version not INTEGER",
            )))?;
        if version.value().is_empty() {
            return Err(CmsError::UnexpectedStructure("SignedData version is empty"));
        }

        let digest_algorithms = it
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "SignedData missing digestAlgorithms",
            ))??
            .expect::<Set>()
            .or(Err(CmsError::UnexpectedStructure(
                "SignedData digestAlgorithms not SET",
            )))?;
        let digest_algorithm_oids = Self::parse_digest_algorithms(digest_algorithms.value())?;

        let encap = it
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "SignedData missing encapContentInfo",
            ))??
            .expect::<Sequence>()
            .or(Err(CmsError::UnexpectedStructure(
                "encapContentInfo not SEQUENCE",
            )))?;
        let mut e_it = BerTlvIter::new(encap.value());
        let econtent_type = e_it
            .next()
            .ok_or(CmsError::UnexpectedStructure("encap missing eContentType"))??
            .expect::<Oid>()
            .or(Err(CmsError::UnexpectedStructure("eContentType not OID")))?;
        let econtent_type_oid = crate::oid::Oid::new(econtent_type.value()).or(Err(
            CmsError::UnexpectedStructure("eContentType OID malformed"),
        ))?;
        let econtent_type_der = EncodedTlv(
            encap
                .value()
                .get(..econtent_type.size())
                .ok_or(CmsError::UnexpectedStructure("eContentType truncated"))?,
        );
        // `eContent [0] EXPLICIT` is optional: absent means the
        // detached form (RFC 5652 sec.5.2).
        let econtent_der = match e_it.next() {
            None => None,
            Some(field) => {
                let explicit = field?.expect::<Asn1ContentExplicit0>().or(Err(
                    CmsError::UnexpectedStructure("eContent is not [0] EXPLICIT"),
                ))?;
                if e_it.next().is_some() {
                    return Err(CmsError::UnexpectedStructure(
                        "encapContentInfo has trailing fields",
                    ));
                }
                let econtent_octet = Self::parse_exact::<OctetString>(
                    explicit.value(),
                    "trailing bytes in eContent",
                )?;
                Some(econtent_octet.value())
            }
        };

        let mut remaining = Vec::new();
        for tlv in it {
            remaining.push(tlv?);
        }

        let mut field_index = 0_usize;
        let mut certificates_der = Vec::new();
        if remaining
            .get(field_index)
            .is_some_and(|field| field.tag() == <Asn1ContentExplicit0 as BerTag>::TAG)
        {
            let certificates = remaining
                .get(field_index)
                .ok_or(CmsError::UnexpectedStructure("certificates missing"))?;
            certificates_der = Self::parse_certificates(certificates.value())?;
            field_index = field_index.saturating_add(1);
        }
        let mut revocation_info = Vec::new();
        if remaining
            .get(field_index)
            .is_some_and(|field| field.tag() == <Asn1ContentImplicit1 as BerTag>::TAG)
        {
            let crls = remaining
                .get(field_index)
                .ok_or(CmsError::UnexpectedStructure("crls missing"))?;
            revocation_info = Self::parse_revocation_info(crls.value())?;
            field_index = field_index.saturating_add(1);
        }

        let signer_infos = remaining
            .get(field_index)
            .ok_or(CmsError::UnexpectedStructure(
                "SignedData missing signerInfos",
            ))?
            .expect::<Set>()
            .or(Err(CmsError::UnexpectedStructure(
                "SignedData signerInfos not SET",
            )))?;
        field_index = field_index.saturating_add(1);
        if field_index != remaining.len() {
            return Err(CmsError::UnexpectedStructure(
                "SignedData has trailing or out-of-order fields",
            ));
        }

        let mut signers = BerTlvIter::new(signer_infos.value());
        let signer_tlv = signers
            .next()
            .ok_or(CmsError::UnexpectedStructure("signerInfos is empty"))??
            .expect::<Sequence>()
            .or(Err(CmsError::UnexpectedStructure(
                "signerInfo not SEQUENCE",
            )))?;
        match signers.next() {
            None => {}
            Some(Ok(_extra)) => {
                return Err(CmsError::UnexpectedStructure(
                    "SignedData must contain exactly one signerInfo",
                ));
            }
            Some(Err(error)) => return Err(error.into()),
        }
        let signer = Self::parse_signer_info(
            &SignerInfoBody {
                body: signer_tlv.value(),
            },
            econtent_type_oid,
        )?;
        if !digest_algorithm_oids.contains(&signer.digest_algorithm.oid()) {
            return Err(CmsError::UnexpectedStructure(
                "signer digestAlgorithm absent from SignedData set",
            ));
        }

        Ok(SignedData {
            econtent_type_oid,
            econtent_type_der,
            econtent_der,
            certificates_der,
            revocation_info,
            signer,
        })
    }

    /// Parse every `AlgorithmIdentifier` in the digest set; each
    /// carries NULL or absent parameters (RFC 5754 sec.2).
    fn parse_digest_algorithms(
        digest_algorithms: &[u8],
    ) -> Result<Vec<crate::oid::Oid<'_>>, CmsError> {
        let mut algorithms = Vec::new();
        for algorithm in BerTlvIter::new(digest_algorithms) {
            let algorithm =
                algorithm?
                    .expect::<Sequence>()
                    .or(Err(CmsError::UnexpectedStructure(
                        "digestAlgorithms entry not SEQUENCE",
                    )))?;
            let parts = Self::parse_algorithm_identifier(algorithm)?;
            Self::check_parameters(&parts, ParameterRule::NullOrAbsent)?;
            algorithms.push(parts.oid);
        }
        if algorithms.is_empty() {
            return Err(CmsError::UnexpectedStructure("digestAlgorithms is empty"));
        }
        Ok(algorithms)
    }

    /// Split an `AlgorithmIdentifier` into its OID and optional
    /// parameters, rejecting extra children.
    fn parse_algorithm_identifier(
        algorithm: BerTlv<'_, Sequence>,
    ) -> Result<AlgorithmIdentifierParts<'_>, CmsError> {
        let mut it = algorithm.iter_children();
        let oid = it
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "AlgorithmIdentifier missing OID",
            ))??
            .expect::<Oid>()
            .or(Err(CmsError::UnexpectedStructure(
                "AlgorithmIdentifier algorithm not OID",
            )))?;
        let oid = crate::oid::Oid::new(oid.value()).or(Err(CmsError::UnexpectedStructure(
            "AlgorithmIdentifier OID malformed",
        )))?;
        let parameters = it.next().transpose()?;
        if it.next().is_some() {
            return Err(CmsError::UnexpectedStructure(
                "AlgorithmIdentifier has trailing fields",
            ));
        }
        Ok(AlgorithmIdentifierParts { oid, parameters })
    }

    /// Enforce the parameter form `rule` fixes.
    fn check_parameters(
        parts: &AlgorithmIdentifierParts<'_>,
        rule: ParameterRule,
    ) -> Result<(), CmsError> {
        match (parts.parameters, rule) {
            (None, _) => Ok(()),
            (Some(parameters), ParameterRule::NullOrAbsent)
                if parameters.tag() == <Asn1Null as BerTag>::TAG
                    && parameters.value().is_empty() =>
            {
                Ok(())
            }
            (Some(_), ParameterRule::NullOrAbsent | ParameterRule::Absent) => {
                Err(CmsError::AlgorithmParameters)
            }
        }
    }

    /// Classify `signatureAlgorithm` against `digest`, enforcing its
    /// parameter form and that its hash is `digest`.
    fn signature_scheme(
        parts: &AlgorithmIdentifierParts<'_>,
        digest: HashAlgorithm,
    ) -> Result<SignatureScheme, CmsError> {
        let (scheme, named_hash, rule) = match parts.oid {
            oid if oid == known::SHA256_WITH_RSA => (
                SignatureScheme::RsaPkcs1,
                Some(HashAlgorithm::Sha256),
                ParameterRule::NullOrAbsent,
            ),
            oid if oid == known::SHA384_WITH_RSA => (
                SignatureScheme::RsaPkcs1,
                Some(HashAlgorithm::Sha384),
                ParameterRule::NullOrAbsent,
            ),
            oid if oid == known::SHA512_WITH_RSA => (
                SignatureScheme::RsaPkcs1,
                Some(HashAlgorithm::Sha512),
                ParameterRule::NullOrAbsent,
            ),
            oid if oid == known::RSA_ENCRYPTION => {
                (SignatureScheme::RsaPkcs1, None, ParameterRule::NullOrAbsent)
            }
            oid if oid == known::ECDSA_WITH_SHA256 => (
                SignatureScheme::Ecdsa,
                Some(HashAlgorithm::Sha256),
                ParameterRule::Absent,
            ),
            oid if oid == known::ECDSA_WITH_SHA384 => (
                SignatureScheme::Ecdsa,
                Some(HashAlgorithm::Sha384),
                ParameterRule::Absent,
            ),
            oid if oid == known::ECDSA_WITH_SHA512 => (
                SignatureScheme::Ecdsa,
                Some(HashAlgorithm::Sha512),
                ParameterRule::Absent,
            ),
            oid if oid == known::EC_PUBLIC_KEY => {
                (SignatureScheme::Ecdsa, None, ParameterRule::Absent)
            }
            _ => return Err(CmsError::UnsupportedSignatureAlgorithm),
        };
        Self::check_parameters(parts, rule)?;
        if named_hash.is_some_and(|named| named != digest) {
            return Err(CmsError::AlgorithmMismatch);
        }
        Ok(scheme)
    }

    /// Collect direct X.509 `Certificate` choices and reject every other
    /// `CertificateChoices` alternative rather than silently truncating.
    fn parse_certificates(certificates: &[u8]) -> Result<Vec<&[u8]>, CmsError> {
        if certificates.is_empty() {
            return Err(CmsError::UnexpectedStructure("empty certificates field"));
        }
        let mut result = Vec::new();
        let mut cursor = 0_usize;
        while cursor < certificates.len() {
            let tail = certificates
                .get(cursor..)
                .ok_or(CmsError::UnexpectedStructure("certificate cursor invalid"))?;
            let certificate = BerTlvAny::parse(tail)?;
            if certificate.tag() != <Sequence as BerTag>::TAG {
                return Err(CmsError::UnexpectedStructure(
                    "unsupported CMS CertificateChoices entry",
                ));
            }
            let end = cursor.saturating_add(certificate.size());
            let certificate_der = certificates
                .get(cursor..end)
                .ok_or(CmsError::UnexpectedStructure("certificate truncated"))?;
            result.push(certificate_der);
            cursor = end;
        }
        Ok(result)
    }

    /// Collect the `RevocationInfoChoice` entries, each with its
    /// complete TLV, and reject any alternative RFC 5652 sec.10.2.1
    /// does not define, and an empty set.
    fn parse_revocation_info(crls: &[u8]) -> Result<Vec<RevocationInfo<'_>>, CmsError> {
        let mut result = Vec::new();
        let mut cursor = 0_usize;
        while cursor < crls.len() {
            let tail = crls
                .get(cursor..)
                .ok_or(CmsError::UnexpectedStructure("crls cursor invalid"))?;
            let choice = BerTlvAny::parse(tail)?;
            let end = cursor.saturating_add(choice.size());
            let choice_der = crls
                .get(cursor..end)
                .ok_or(CmsError::UnexpectedStructure("crls entry truncated"))?;
            let encoded = EncodedTlv(choice_der);
            let entry = |choice| RevocationInfo { choice, encoded };
            if choice.tag() == <Sequence as BerTag>::TAG {
                result.push(entry(RevocationInfoChoice::Crl(choice_der)));
            } else if choice.tag() == <Asn1ContentImplicit1 as BerTag>::TAG {
                let value = choice.value();
                let format_tlv = BerTlvAny::parse(value)
                    .or(Err(CmsError::UnexpectedStructure(
                        "otherRevInfoFormat missing",
                    )))?
                    .expect::<Oid>()
                    .or(Err(CmsError::UnexpectedStructure(
                        "otherRevInfoFormat not OID",
                    )))?;
                let format = crate::oid::Oid::new(format_tlv.value()).or(Err(
                    CmsError::UnexpectedStructure("otherRevInfoFormat OID malformed"),
                ))?;
                let info_der = value
                    .get(format_tlv.size()..)
                    .filter(|rest| !rest.is_empty())
                    .ok_or(CmsError::UnexpectedStructure("otherRevInfo missing"))?;
                let info = BerTlvAny::parse(info_der)?;
                if info.size() != info_der.len() {
                    return Err(CmsError::UnexpectedStructure(
                        "OtherRevocationInfoFormat has trailing fields",
                    ));
                }
                if format == known::OCSP_RESPONSE_REVOCATION_INFO {
                    // RFC 5940 sec.4.1: the value is an `OCSPResponse`.
                    if info.tag() != <Sequence as BerTag>::TAG {
                        return Err(CmsError::UnexpectedStructure(
                            "id-ri-ocsp-response value is not an OCSPResponse",
                        ));
                    }
                    result.push(entry(RevocationInfoChoice::OcspResponse(info_der)));
                } else {
                    result.push(entry(RevocationInfoChoice::Other { format, info_der }));
                }
            } else {
                return Err(CmsError::UnexpectedStructure(
                    "unsupported CMS RevocationInfoChoice entry",
                ));
            }
            cursor = end;
        }
        if result.is_empty() {
            return Err(CmsError::UnexpectedStructure("empty crls field"));
        }
        Ok(result)
    }

    /// Require a constructed IMPLICIT field to contain complete TLVs.
    fn validate_nonempty_tlv_stream(values: &[u8], empty: &'static str) -> Result<(), CmsError> {
        let mut count = 0_usize;
        for value in BerTlvIter::new(values) {
            value?;
            count = count.saturating_add(1);
        }
        if count == 0 {
            return Err(CmsError::UnexpectedStructure(empty));
        }
        Ok(())
    }

    /// `parse_signer_info` associated function.
    fn parse_signer_info<'a>(
        signer_info: &SignerInfoBody<'a>,
        expected_content_type: crate::oid::Oid<'a>,
    ) -> Result<SignerInfo<'a>, CmsError> {
        let mut children = BerTlvIter::new(signer_info.body);
        let version = children
            .next()
            .ok_or(CmsError::UnexpectedStructure("signerInfo missing version"))??
            .expect::<Integer>()
            .or(Err(CmsError::UnexpectedStructure(
                "signerInfo version not INTEGER",
            )))?;
        let sid = children
            .next()
            .ok_or(CmsError::UnexpectedStructure("signerInfo missing sid"))??;
        let mut fields_end = version.size().saturating_add(sid.size());
        let signer_identifier = Self::parse_signer_identifier(sid, version.value())?;

        let digest_alg_seq = children
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "signerInfo missing digestAlgorithm",
            ))??
            .expect::<Sequence>()
            .or(Err(CmsError::UnexpectedStructure(
                "digestAlgorithm not SEQUENCE",
            )))?;
        fields_end = fields_end.saturating_add(digest_alg_seq.size());
        let digest_parts = Self::parse_algorithm_identifier(digest_alg_seq)?;
        let digest_algorithm = HashAlgorithm::from_oid(digest_parts.oid)
            .ok_or(CmsError::UnsupportedDigestAlgorithm)?;
        Self::check_parameters(&digest_parts, ParameterRule::NullOrAbsent)?;

        let after_digest = children.next().ok_or(CmsError::UnexpectedStructure(
            "signerInfo missing signature material",
        ))??;
        fields_end = fields_end.saturating_add(after_digest.size());
        let (signed_attrs_value, signature_algorithm) =
            if after_digest.tag() == <Asn1ContentExplicit0 as BerTag>::TAG {
                let signature_algorithm = children.next().ok_or(
                    CmsError::UnexpectedStructure("signerInfo missing signatureAlgorithm"),
                )??;
                fields_end = fields_end.saturating_add(signature_algorithm.size());
                (Some(after_digest.value()), signature_algorithm)
            } else {
                (None, after_digest)
            };
        let sig_alg_seq =
            signature_algorithm
                .expect::<Sequence>()
                .or(Err(CmsError::UnexpectedStructure(
                    "signatureAlgorithm not SEQUENCE",
                )))?;
        let signature_scheme = Self::signature_scheme(
            &Self::parse_algorithm_identifier(sig_alg_seq)?,
            digest_algorithm,
        )?;
        let sig_octet = children
            .next()
            .ok_or(CmsError::UnexpectedStructure(
                "signerInfo missing signature material",
            ))??
            .expect::<OctetString>()
            .or(Err(CmsError::UnexpectedStructure(
                "signature not OCTET STRING",
            )))?;
        let signature = sig_octet.value();
        fields_end = fields_end.saturating_add(sig_octet.size());
        let archive_fields = SignerInfoFields(
            signer_info
                .body
                .get(..fields_end)
                .ok_or(CmsError::UnexpectedStructure("signerInfo fields truncated"))?,
        );

        let mut unsigned_attributes = Vec::new();
        if let Some(unsigned_attrs) = children.next() {
            let unsigned_attrs = unsigned_attrs?;
            if unsigned_attrs.tag() != <Asn1ContentImplicit1 as BerTag>::TAG {
                return Err(CmsError::UnexpectedStructure(
                    "signerInfo trailing field is not unsignedAttrs",
                ));
            }
            unsigned_attributes = Self::parse_attributes(unsigned_attrs.value(), false)?.attributes;
            if unsigned_attributes.is_empty() {
                return Err(CmsError::UnexpectedStructure("unsignedAttrs is empty"));
            }
        }
        if children.next().is_some() {
            return Err(CmsError::UnexpectedStructure(
                "signerInfo has trailing fields",
            ));
        }

        // signedAttrs handling: per RFC 5652 sec.5.4, when present the
        // signature is over DER(SET OF signed_attrs). The [0] IMPLICIT
        // tag is re-encoded as a SET (the universal SET tag) for
        // digest purposes.
        let signed = if let Some(attrs_value) = signed_attrs_value {
            // Re-encode as SET: tag + length + value, with the
            // tag byte drawn from `Set::TAG` (the named universal
            // SET tag constant); `to_be_bytes()` lets us grab the
            // low byte directly without a fallible
            // `u8::try_from(u16)`.
            let [_high, set_tag_lo] = <Set as BerTag>::TAG.to_be_bytes();
            let rebuilt = refineid_ber::tlv(set_tag_lo, attrs_value).or(Err(
                CmsError::UnexpectedStructure("signedAttrs exceed the DER length bound"),
            ))?;
            let parsed = Self::parse_attributes(attrs_value, true)?;
            if parsed.content_type != Some(expected_content_type) {
                return Err(CmsError::UnexpectedStructure(
                    "signed contentType does not match eContentType",
                ));
            }
            let message_digest = parsed.message_digest.ok_or(CmsError::UnexpectedStructure(
                "signedAttrs missing messageDigest",
            ))?;
            if message_digest.len() != digest_algorithm.digest_len() {
                return Err(CmsError::MessageDigestLength);
            }
            SignedOver::Attributes {
                der: rebuilt,
                attributes: parsed.attributes,
                message_digest,
            }
        } else {
            SignedOver::Content
        };
        Ok(SignerInfo {
            signer_identifier,
            digest_algorithm,
            signature_scheme,
            signature,
            archive_fields,
            signed,
            unsigned_attributes,
        })
    }

    /// Parse a CMS `SignerIdentifier` and enforce its version coupling.
    fn parse_signer_identifier<'a>(
        sid: BerTlvAny<'a>,
        version: &[u8],
    ) -> Result<SignerIdentifier<'a>, CmsError> {
        const VERSION_ISSUER_AND_SERIAL: u8 = 1;
        const VERSION_SUBJECT_KEY_IDENTIFIER: u8 = 3;

        if sid.tag() == <Sequence as BerTag>::TAG {
            if version != [VERSION_ISSUER_AND_SERIAL] {
                return Err(CmsError::UnexpectedStructure(
                    "issuerAndSerialNumber signerInfo version is not 1",
                ));
            }
            let sid = sid.expect::<Sequence>()?;
            let mut it = sid.iter_children();
            let issuer = it
                .next()
                .ok_or(CmsError::UnexpectedStructure("sid missing issuer"))??
                .expect::<Sequence>()
                .or(Err(CmsError::UnexpectedStructure(
                    "sid issuer is not Name SEQUENCE",
                )))?;
            let serial = it
                .next()
                .ok_or(CmsError::UnexpectedStructure("sid missing serialNumber"))??
                .expect::<Integer>()
                .or(Err(CmsError::UnexpectedStructure(
                    "sid serialNumber not INTEGER",
                )))?;
            if serial.value().is_empty() || it.next().is_some() {
                return Err(CmsError::UnexpectedStructure(
                    "issuerAndSerialNumber malformed",
                ));
            }
            let issuer_der = sid
                .value()
                .get(..issuer.size())
                .ok_or(CmsError::UnexpectedStructure("sid issuer truncated"))?;
            Ok(SignerIdentifier::IssuerAndSerialNumber {
                issuer_der,
                serial_number: serial.value(),
            })
        } else if sid.tag() == <SignerSubjectKeyIdentifier as BerTag>::TAG {
            if version != [VERSION_SUBJECT_KEY_IDENTIFIER] {
                return Err(CmsError::UnexpectedStructure(
                    "subjectKeyIdentifier signerInfo version is not 3",
                ));
            }
            let sid = sid.expect::<SignerSubjectKeyIdentifier>()?;
            if sid.value().is_empty() {
                return Err(CmsError::UnexpectedStructure(
                    "subjectKeyIdentifier is empty",
                ));
            }
            Ok(SignerIdentifier::SubjectKeyIdentifier(sid.value()))
        } else {
            Err(CmsError::UnexpectedStructure(
                "unsupported SignerIdentifier choice",
            ))
        }
    }

    /// Parse an Attribute set. Signed attributes require exactly one
    /// `contentType` and one `messageDigest`, each with one typed value.
    fn parse_attributes(
        attrs_value: &[u8],
        require_mandatory_signed: bool,
    ) -> Result<ParsedSignedAttributes<'_>, CmsError> {
        let mut attributes = Vec::new();
        let mut content_type = None;
        let mut message_digest = None;
        let mut offset: usize = 0;
        let mut prev_attr_der: Option<&[u8]> = None;

        for attr in BerTlvIter::new(attrs_value) {
            let attr = attr?
                .expect::<Sequence>()
                .or(Err(CmsError::UnexpectedStructure("attribute not SEQUENCE")))?;
            let attr_end = offset
                .checked_add(attr.size())
                .ok_or(CmsError::UnexpectedStructure("attribute slice overflow"))?;
            let attr_der = attrs_value
                .get(offset..attr_end)
                .ok_or(CmsError::UnexpectedStructure("attribute slice truncated"))?;
            offset = attr_end;
            if require_mandatory_signed {
                if let Some(prev) = prev_attr_der
                    && attr_der <= prev
                {
                    return Err(CmsError::UnexpectedStructure(
                        "signedAttrs SET OF is not in DER order",
                    ));
                }
                prev_attr_der = Some(attr_der);
            }
            let mut it = attr.iter_children();
            let oid = it
                .next()
                .ok_or(CmsError::UnexpectedStructure("attribute missing OID"))??
                .expect::<Oid>()
                .or(Err(CmsError::UnexpectedStructure("attribute type not OID")))?;
            let type_der = EncodedTlv(
                attr.value()
                    .get(..oid.size())
                    .ok_or(CmsError::UnexpectedStructure("attribute OID truncated"))?,
            );
            let oid = crate::oid::Oid::new(oid.value()).or(Err(CmsError::UnexpectedStructure(
                "attribute OID malformed",
            )))?;
            let values = it
                .next()
                .ok_or(CmsError::UnexpectedStructure("attribute missing values"))??
                .expect::<Set>()
                .or(Err(CmsError::UnexpectedStructure(
                    "attribute values not SET",
                )))?;
            if it.next().is_some() {
                return Err(CmsError::UnexpectedStructure(
                    "attribute has trailing fields",
                ));
            }
            Self::validate_nonempty_tlv_stream(values.value(), "attribute value set is empty")?;

            if require_mandatory_signed && oid == known::CONTENT_TYPE {
                if content_type.is_some() {
                    return Err(CmsError::UnexpectedStructure(
                        "duplicate signed contentType attribute",
                    ));
                }
                let value = Self::parse_exact::<Oid>(
                    values.value(),
                    "contentType attribute has multiple values",
                )?;
                content_type = Some(crate::oid::Oid::new(value.value()).or(Err(
                    CmsError::UnexpectedStructure("contentType attribute OID malformed"),
                ))?);
            } else if require_mandatory_signed && oid == known::MESSAGE_DIGEST {
                if message_digest.is_some() {
                    return Err(CmsError::UnexpectedStructure(
                        "duplicate signed messageDigest attribute",
                    ));
                }
                let value = Self::parse_exact::<OctetString>(
                    values.value(),
                    "messageDigest attribute has multiple values",
                )?;
                message_digest = Some(value.value());
            }
            attributes.push(CmsAttribute {
                oid,
                type_der,
                values_der: values.value(),
            });
        }

        if require_mandatory_signed && content_type.is_none() {
            return Err(CmsError::UnexpectedStructure(
                "signedAttrs missing contentType",
            ));
        }
        if require_mandatory_signed && message_digest.is_none() {
            return Err(CmsError::UnexpectedStructure(
                "signedAttrs missing messageDigest",
            ));
        }
        Ok(ParsedSignedAttributes {
            attributes,
            content_type,
            message_digest,
        })
    }
}

/// The independent facts [`SignedData::judge`] establishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerJudgement {
    /// The content digests to the `messageDigest` the signature covers.
    pub content_intact: bool,
    /// Whether the signature verifies, and why not.
    pub signature: Result<(), CmsError>,
}

impl SignedData<'_> {
    /// Verify the signerInfo against `signer_spki`, the signer
    /// certificate's key, over the attached `eContent`: with signed
    /// attributes, `messageDigest` must equal the digest of the
    /// content and the signature must cover the attributes (RFC 5652
    /// sec.5.4); without them, the signature covers the content.
    ///
    /// # Errors
    /// [`CmsError::DetachedContent`] when no `eContent` is attached;
    /// [`CmsError::SignerHashMismatch`] when `messageDigest` binds
    /// other content; [`CmsError::BadSignerKey`],
    /// [`CmsError::SignatureKeyMismatch`] or [`CmsError::SignatureShape`]
    /// when the key or the value does not fit the scheme;
    /// [`CmsError::Rsa`] / [`CmsError::Ecdsa`] when the signature does
    /// not verify.
    pub fn verify(&self, signer_spki: SpkiDer<'_>) -> Result<(), CmsError> {
        let econtent = self.econtent_der.ok_or(CmsError::DetachedContent)?;
        self.verify_content(signer_spki, econtent)
    }

    /// Verify a detached `SignedData` against `content`, the data the
    /// caller holds outside the structure (RFC 5652 sec.5.2). The
    /// checks are those of [`Self::verify`].
    ///
    /// # Errors
    /// [`CmsError::AttachedContent`] when the structure carries its
    /// own `eContent`; otherwise as for [`Self::verify`].
    pub fn verify_detached(
        &self,
        signer_spki: SpkiDer<'_>,
        content: &[u8],
    ) -> Result<(), CmsError> {
        if self.econtent_der.is_some() {
            return Err(CmsError::AttachedContent);
        }
        self.verify_content(signer_spki, content)
    }

    /// The two independent facts of the signerInfo against `content`,
    /// the detached content, or the attached `eContent` when `None`:
    /// whether the content is the one signed, and whether the
    /// signature verifies under `signer_spki`.
    ///
    /// The content is the one signed when `messageDigest` equals its
    /// digest under the digest algorithm (RFC 5652 sec.11.2); without
    /// signed attributes the signature covers the content itself, so
    /// the two facts coincide. Content supplied for a structure that
    /// carries its own, or none for one that does not, is not the one
    /// signed.
    #[must_use]
    pub fn judge(&self, signer_spki: SpkiDer<'_>, content: Option<&[u8]>) -> SignerJudgement {
        let content = match (content, self.econtent_der) {
            (Some(detached), None) => Some(detached),
            (None, Some(attached)) => Some(attached),
            (Some(_), Some(_)) | (None, None) => None,
        };
        match &self.signer.signed {
            SignedOver::Attributes {
                der,
                message_digest,
                ..
            } => SignerJudgement {
                content_intact: content.is_some_and(|content| {
                    self.signer.digest_algorithm.digest(content).as_slice() == *message_digest
                }),
                signature: self.signer.verify_over(signer_spki, der),
            },
            SignedOver::Content => {
                let signature = content.map_or(Err(CmsError::DetachedContent), |content| {
                    self.signer.verify_over(signer_spki, content)
                });
                SignerJudgement {
                    content_intact: signature.is_ok(),
                    signature,
                }
            }
        }
    }

    /// The `messageDigest` binding of `content`, then the signature
    /// over the attributes or, without them, over `content`.
    fn verify_content(&self, signer_spki: SpkiDer<'_>, content: &[u8]) -> Result<(), CmsError> {
        match &self.signer.signed {
            SignedOver::Attributes {
                der,
                message_digest,
                ..
            } => {
                if self.signer.digest_algorithm.digest(content).as_slice() != *message_digest {
                    return Err(CmsError::SignerHashMismatch);
                }
                self.signer.verify_over(signer_spki, der)
            }
            SignedOver::Content => self.signer.verify_over(signer_spki, content),
        }
    }
}

impl SignerInfo<'_> {
    /// Verify the signature value over `payload` under the signer's
    /// scheme, after checking that the key fits the scheme and the
    /// value fits the key.
    fn verify_over(&self, signer_spki: SpkiDer<'_>, payload: &[u8]) -> Result<(), CmsError> {
        match (self.signature_scheme, signer_spki.algorithm()) {
            (SignatureScheme::RsaPkcs1, PublicKeyAlgorithm::Rsa { .. }) => {
                let key =
                    extract_rsa_public_key(signer_spki.as_der()).ok_or(CmsError::BadSignerKey)?;
                // RFC 8017 sec.8.2.2 step 1: the signature is exactly
                // the modulus length.
                if self.signature.len() != key.modulus.byte_len() {
                    return Err(CmsError::SignatureShape);
                }
                rsa_verify_with_hash(&RsaVerifyInput {
                    key: &key,
                    hash: self.digest_algorithm,
                    payload,
                    signature: self.signature,
                })
            }
            (
                SignatureScheme::Ecdsa,
                PublicKeyAlgorithm::Ec(EcCurve::Secp256r1 | EcCurve::Secp384r1),
            ) => {
                let (curve, pubkey) =
                    ecdsa::extract_ec_pubkey(signer_spki.as_der()).ok_or(CmsError::BadSignerKey)?;
                let digest = self.digest_algorithm.digest(payload);
                let sig = Signature::<EcdsaDer>::new(self.signature.to_vec());
                ecdsa::verify_prehashed(curve, &pubkey, &sig, &digest).map_err(
                    |error| match error {
                        EcdsaError::BadSignature | EcdsaError::SigOutOfRange => {
                            CmsError::SignatureShape
                        }
                        EcdsaError::BadModulus
                        | EcdsaError::BadPublicKey
                        | EcdsaError::NotInvertible
                        | EcdsaError::VerifyFailed => CmsError::Ecdsa(error),
                    },
                )
            }
            (SignatureScheme::RsaPkcs1, PublicKeyAlgorithm::Ec(_))
            | (SignatureScheme::Ecdsa, PublicKeyAlgorithm::Rsa { .. }) => {
                Err(CmsError::SignatureKeyMismatch)
            }
            (_, PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other) => {
                Err(CmsError::BadSignerKey)
            }
        }
    }
}

/// RSA signature verification input.
struct RsaVerifyInput<'a> {
    /// RSA public key.
    key: &'a RsaPublicKey,
    /// Hash algorithm selected by CMS.
    hash: HashAlgorithm,
    /// Payload covered by the signature.
    payload: &'a [u8],
    /// Signature bytes.
    signature: &'a [u8],
}

/// Verify an RSASSA-PKCS1-v1_5 signature with a runtime-chosen
/// hash algorithm.
///
/// RFC 8017 §8.2.2 (RSASSA-PKCS1-V1_5-VERIFY). The
/// hash-algorithm-id step uses `HashAlgorithm` as a typed proxy
/// so the verify path cannot mismatch SHA-256 emsa with SHA-384
/// modulus padding etc.
fn rsa_verify_with_hash(input: &RsaVerifyInput<'_>) -> Result<(), CmsError> {
    // The hash-algorithm marker comes from the BER
    // `signatureAlgorithm` OID -- known only at runtime, so the
    // typed wrapper is built here. One allocation per signature
    // is well-amortised against a CMS verify's other cost
    // (modular exponentiation).
    let res = match input.hash {
        HashAlgorithm::Sha256 => {
            let sig = Signature::<RsaPkcs1Sha256>::new(input.signature.to_vec());
            input.key.verify_pkcs1v15_sha256(input.payload, &sig)
        }
        HashAlgorithm::Sha384 => {
            let sig = Signature::<RsaPkcs1Sha384>::new(input.signature.to_vec());
            verify_pkcs1v15_sha384(input.key, input.payload, &sig)
        }
        HashAlgorithm::Sha512 => {
            let sig = Signature::<RsaPkcs1Sha512>::new(input.signature.to_vec());
            verify_pkcs1v15_sha512(input.key, input.payload, &sig)
        }
    };
    res.map_err(CmsError::Rsa)
}

#[cfg(test)]
mod tests;
