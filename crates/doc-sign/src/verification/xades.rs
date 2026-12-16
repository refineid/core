// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Reading the `XAdES` signatures an `ASiC-E` or `BDOC` container
//! carries in `META-INF/*signatures*.xml`.
//!
//! Each `ds:Signature` is read once into the facts verification needs:
//! the canonical `ds:SignedInfo`, every `ds:Reference` with the octets
//! it digests, the signature value, the signer certificate and the
//! `SigningCertificate` digest that binds it, the signature timestamps
//! with the canonical `ds:SignatureValue` they imprint, and the
//! validation material in the unsigned properties.
//! [`XadesSignature::verify`] then judges the references and the
//! signature value against the container. Timestamp tokens are handed
//! out with their imprint input for the caller's timestamp verifier.
//!
//! Canonicalisation is [`crate::verification::xml`]'s: Canonical XML
//! 1.0 and 1.1 and Exclusive XML Canonicalization 1.0, each with or
//! without comments. [`crate::xades`] writes its signed subtrees already
//! in exclusive canonical form; other producers do not, and are
//! canonicalised here before digesting. A signature whose
//! `ds:SignedInfo` names another canonicalisation, or a reference whose
//! transform is another, is reported unsupported.
//!
//! A `xades:CounterSignature` in the unsigned properties holds a
//! complete `ds:Signature` over this signature's `ds:SignatureValue`;
//! it is read as a signature of its own, with a reference that must
//! resolve to that element, and handed out beside the signature it
//! counter-signs.
//!
//! # Conformance
//!
//! - W3C XML Signature Syntax and Processing 1.1
//!   <https://www.w3.org/TR/xmldsig-core1/>: sec.3.2 core validation,
//!   sec.4.4 `SignedInfo`, sec.4.4.3 `Reference` and same-document
//!   URIs (a bare-name reference drops comment nodes, sec.4.4.3.3),
//!   sec.6.4 the `RSAwithSHA*` and `ECDSAwithSHA*` signature value
//!   forms.
//! - RFC 6931: the `xmldsig-more` digest and signature identifiers,
//!   among them sec.2.3.10 `sha256-rsa-MGF1`.
//! - `ETSI EN 319 132-1` V1.3.1: sec.4.3 the `SignedProperties`
//!   reference and its `Type`, sec.5.2.2 `SigningCertificateV2`,
//!   sec.5.3 `SignatureTimeStamp` over the canonicalised
//!   `ds:SignatureValue` element, sec.5.4 `CertificateValues` and
//!   `RevocationValues`, sec.5.5.1 `TimeStampValidationData`, sec.5.5.2
//!   `ArchiveTimeStamp` and, in sec.5.5.2.3, the input of its imprint
//!   when its time-stamped properties share its parent, sec.5.2.7 the
//!   `CountersignedSignature` reference type and the enveloped
//!   `CounterSignature`, whose reference digests the canonicalised
//!   `ds:SignatureValue` of the signature it is embedded in, sec.4.5
//!   the canonicalisation of a node set.
//! - W3C Canonical XML 1.0, Canonical XML 1.1 and Exclusive XML
//!   Canonicalization 1.0: the algorithm identifiers.
//! - `ETSI EN 319 162-1` V1.1.1 clause A.4: reference URIs resolve
//!   against the container root.

use crate::asic::NAMESPACE_ASIC;
use crate::base64;
use crate::validation::ValidationMaterial;
use crate::verification::asic::{AsicContainer, Entry, uri_names};
use crate::verification::xml::{
    ATTRIBUTE_ID, Algorithm, Canonicalization, Comments, ElementRef, InclusivePrefixes,
    XmlDocument, XmlError,
};
use crate::xades::{
    CANONICALIZATION_EXCLUSIVE, DIGEST_METHOD_SHA256, DIGEST_METHOD_SHA384, DIGEST_METHOD_SHA512,
    NAMESPACE_DSIG, NAMESPACE_XADES, NAMESPACE_XADES_141, SIGNATURE_METHOD_ECDSA_SHA256,
    SIGNATURE_METHOD_ECDSA_SHA384, SIGNATURE_METHOD_RSA_SHA256, SIGNATURE_METHOD_RSA_SHA384,
    TYPE_SIGNED_PROPERTIES,
};
use refineid_cms::x509::{DateTime, MessageSignatureAlgorithm, OwnedCert};
use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha256, Sha384, Sha512};

/// Exclusive canonicalisation with comments (W3C xml-exc-c14n sec.4).
const CANONICALIZATION_EXCLUSIVE_COMMENTS: &str =
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

/// Canonical XML 1.0, without comments (W3C xml-c14n sec.1), the
/// default for a node set (XML Signature 1.1 sec.4.4.3.2).
pub(crate) const CANONICALIZATION_INCLUSIVE_10: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

/// Canonical XML 1.0 with comments.
const CANONICALIZATION_INCLUSIVE_10_COMMENTS: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

/// Canonical XML 1.1, without comments (W3C xml-c14n11 sec.1).
pub(crate) const CANONICALIZATION_INCLUSIVE_11: &str = "http://www.w3.org/2006/12/xml-c14n11";

/// Canonical XML 1.1 with comments.
const CANONICALIZATION_INCLUSIVE_11_COMMENTS: &str =
    "http://www.w3.org/2006/12/xml-c14n11#WithComments";

/// `Type` of the reference by which a counter-signature signs the
/// `ds:SignatureValue` it counter-signs (EN 319 132-1 sec.5.2.7.1).
pub(crate) const TYPE_COUNTERSIGNED_SIGNATURE: &str =
    "http://uri.etsi.org/01903#CountersignedSignature";

/// `xades:CounterSignature` (EN 319 132-1 sec.5.2.7.2).
const ELEMENT_COUNTER_SIGNATURE: &str = "CounterSignature";

/// RSA PKCS#1 v1.5 with SHA-512 (RFC 6931 sec.2.3.2).
const SIGNATURE_METHOD_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

/// ECDSA with SHA-512 (RFC 6931 sec.2.3.6).
const SIGNATURE_METHOD_ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";

/// RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a salt of the
/// digest's length (RFC 6931 sec.2.3.10, RFC 8017 sec.8.1).
const SIGNATURE_METHOD_RSA_PSS_SHA256: &str =
    "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";

/// `asic:XAdESSignatures`, the root of a signature file (EN 319 162-1
/// annex A.5).
const ELEMENT_XADES_SIGNATURES: &str = "XAdESSignatures";

/// `ds:Signature`.
pub(crate) const ELEMENT_SIGNATURE: &str = "Signature";

/// `ds:SignedInfo`.
pub(crate) const ELEMENT_SIGNED_INFO: &str = "SignedInfo";

/// `ds:SignatureValue`.
pub(crate) const ELEMENT_SIGNATURE_VALUE: &str = "SignatureValue";

/// `ds:CanonicalizationMethod`.
pub(crate) const ELEMENT_CANONICALIZATION_METHOD: &str = "CanonicalizationMethod";

/// `ds:SignatureMethod`.
pub(crate) const ELEMENT_SIGNATURE_METHOD: &str = "SignatureMethod";

/// `ds:Reference`.
pub(crate) const ELEMENT_REFERENCE: &str = "Reference";

/// `ds:Transforms`.
pub(crate) const ELEMENT_TRANSFORMS: &str = "Transforms";

/// `ds:Transform`.
pub(crate) const ELEMENT_TRANSFORM: &str = "Transform";

/// `ds:DigestMethod`.
const ELEMENT_DIGEST_METHOD: &str = "DigestMethod";

/// `ds:DigestValue`.
const ELEMENT_DIGEST_VALUE: &str = "DigestValue";

/// `ds:KeyInfo`.
pub(crate) const ELEMENT_KEY_INFO: &str = "KeyInfo";

/// `ds:X509Data`.
pub(crate) const ELEMENT_X509_DATA: &str = "X509Data";

/// `ds:X509Certificate`.
pub(crate) const ELEMENT_X509_CERTIFICATE: &str = "X509Certificate";

/// `ds:Object`.
pub(crate) const ELEMENT_OBJECT: &str = "Object";

/// `xades:QualifyingProperties`.
pub(crate) const ELEMENT_QUALIFYING_PROPERTIES: &str = "QualifyingProperties";

/// `xades:SignedProperties`.
pub(crate) const ELEMENT_SIGNED_PROPERTIES: &str = "SignedProperties";

/// `xades:SignedSignatureProperties`.
pub(crate) const ELEMENT_SIGNED_SIGNATURE_PROPERTIES: &str = "SignedSignatureProperties";

/// `xades:SigningTime`.
const ELEMENT_SIGNING_TIME: &str = "SigningTime";

/// `xades:SigningCertificateV2`.
pub(crate) const ELEMENT_SIGNING_CERTIFICATE_V2: &str = "SigningCertificateV2";

/// `xades:SigningCertificate`.
pub(crate) const ELEMENT_SIGNING_CERTIFICATE: &str = "SigningCertificate";

/// `xades:Cert`.
const ELEMENT_CERT: &str = "Cert";

/// `xades:CertDigest`.
const ELEMENT_CERT_DIGEST: &str = "CertDigest";

/// `xades:UnsignedProperties`.
const ELEMENT_UNSIGNED_PROPERTIES: &str = "UnsignedProperties";

/// `xades:UnsignedSignatureProperties`.
const ELEMENT_UNSIGNED_SIGNATURE_PROPERTIES: &str = "UnsignedSignatureProperties";

/// `xades:SignatureTimeStamp`.
const ELEMENT_SIGNATURE_TIMESTAMP: &str = "SignatureTimeStamp";

/// `xades:EncapsulatedTimeStamp`.
const ELEMENT_ENCAPSULATED_TIMESTAMP: &str = "EncapsulatedTimeStamp";

/// `xades:ArchiveTimeStamp`, in the 1.4.1 namespace or the 1.3.2 one.
const ELEMENT_ARCHIVE_TIMESTAMP: &str = "ArchiveTimeStamp";

/// `xades141:TimeStampValidationData` (EN 319 132-1 sec.5.5.1).
const ELEMENT_TIMESTAMP_VALIDATION_DATA: &str = "TimeStampValidationData";

/// `xades:Include`, which marks an `ArchiveTimeStamp` whose
/// time-stamped properties do not share its parent (EN 319 132-1
/// sec.5.5.2.4).
const ELEMENT_INCLUDE: &str = "Include";

/// `xades:CertificateValues`.
const ELEMENT_CERTIFICATE_VALUES: &str = "CertificateValues";

/// `xades:EncapsulatedX509Certificate`.
const ELEMENT_ENCAPSULATED_CERTIFICATE: &str = "EncapsulatedX509Certificate";

/// `xades:RevocationValues`.
const ELEMENT_REVOCATION_VALUES: &str = "RevocationValues";

/// `xades:CRLValues`.
const ELEMENT_CRL_VALUES: &str = "CRLValues";

/// `xades:EncapsulatedCRLValue`.
const ELEMENT_ENCAPSULATED_CRL: &str = "EncapsulatedCRLValue";

/// `xades:OCSPValues`.
const ELEMENT_OCSP_VALUES: &str = "OCSPValues";

/// `xades:EncapsulatedOCSPValue`.
const ELEMENT_ENCAPSULATED_OCSP: &str = "EncapsulatedOCSPValue";

/// `ec:InclusiveNamespaces`, in the exclusive canonicalisation
/// namespace (xml-exc-c14n sec.4).
const ELEMENT_INCLUSIVE_NAMESPACES: &str = "InclusiveNamespaces";

/// The attribute of `ec:InclusiveNamespaces` listing its prefixes.
const ATTRIBUTE_PREFIX_LIST: &str = "PrefixList";

/// The attribute every algorithm-naming element carries.
pub(crate) const ATTRIBUTE_ALGORITHM: &str = "Algorithm";

/// A reference's target.
pub(crate) const ATTRIBUTE_URI: &str = "URI";

/// A reference's declared type.
pub(crate) const ATTRIBUTE_TYPE: &str = "Type";

/// Marks a same-document reference (XML Signature 1.1 sec.4.4.3.3).
pub(crate) const FRAGMENT_MARK: char = '#';

/// Why a signature file yielded no signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesReadError {
    /// The file is not XML this reader accepts.
    Xml(XmlError),
    /// A signature file holds no `ds:Signature`.
    NoSignature,
    /// A `ds:Signature` lacks a part every signature has, or carries
    /// one that does not decode.
    Malformed(&'static str),
}

impl core::fmt::Display for XadesReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Xml(error) => write!(f, "signature file: {error}"),
            Self::NoSignature => f.write_str("the signature file holds no signature"),
            Self::Malformed(what) => write!(f, "malformed XAdES signature: {what}"),
        }
    }
}

impl core::error::Error for XadesReadError {}

/// The digest algorithms a reference may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DigestMethod {
    /// `SHA-256`.
    Sha256,
    /// `SHA-384`.
    Sha384,
    /// `SHA-512`.
    Sha512,
}

impl DigestMethod {
    /// The method a `DigestMethod` `Algorithm` names; `None` for
    /// `SHA-1` and anything unknown.
    pub(crate) fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            DIGEST_METHOD_SHA256 => Some(Self::Sha256),
            DIGEST_METHOD_SHA384 => Some(Self::Sha384),
            DIGEST_METHOD_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The digest of `input`.
    pub(crate) fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::of(input).as_bytes().to_vec(),
            Self::Sha384 => Sha384::of(input).as_bytes().to_vec(),
            Self::Sha512 => Sha512::of(input).as_bytes().to_vec(),
        }
    }

    /// The length of a digest under this method.
    const fn len(self) -> usize {
        match self {
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
            Self::Sha512 => SHA512_LEN,
        }
    }
}

/// A `ds:DigestValue` under a known `ds:DigestMethod`, its length the
/// method's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DigestValue {
    /// The method.
    method: DigestMethod,
    /// The value, [`DigestMethod::len`] octets.
    value: Vec<u8>,
}

impl DigestValue {
    /// Read the `ds:DigestMethod` and `ds:DigestValue` children of
    /// `parent`. `Ok(None)` when the method is unknown, so the digest
    /// cannot be recomputed.
    pub(crate) fn read(
        parent: ElementRef<'_>,
        what: &'static str,
    ) -> Result<Option<Self>, XadesReadError> {
        let text = parent
            .unique_child(NAMESPACE_DSIG, ELEMENT_DIGEST_VALUE)
            .map_err(|_dup| XadesReadError::Malformed(what))?
            .ok_or(XadesReadError::Malformed(what))?
            .text();
        let value =
            base64::decode_wrapped(&text).map_err(|_ignored| XadesReadError::Malformed(what))?;
        let Some(method) = parent
            .unique_child(NAMESPACE_DSIG, ELEMENT_DIGEST_METHOD)
            .map_err(|_dup| XadesReadError::Malformed(what))?
            .and_then(|method| method.attribute(ATTRIBUTE_ALGORITHM))
            .and_then(DigestMethod::from_uri)
        else {
            return Ok(None);
        };
        if value.len() != method.len() {
            return Err(XadesReadError::Malformed(what));
        }
        Ok(Some(Self { method, value }))
    }

    /// Whether `input` digests to this value.
    pub(crate) fn matches(&self, input: &[u8]) -> bool {
        self.method.digest(input) == self.value
    }
}

/// The signature algorithm a `SignatureMethod` `Algorithm` names.
pub(crate) fn signature_method(uri: &str) -> Option<MessageSignatureAlgorithm> {
    match uri {
        SIGNATURE_METHOD_RSA_SHA256 => Some(MessageSignatureAlgorithm::RsaPkcs1Sha256),
        SIGNATURE_METHOD_RSA_SHA384 => Some(MessageSignatureAlgorithm::RsaPkcs1Sha384),
        SIGNATURE_METHOD_RSA_SHA512 => Some(MessageSignatureAlgorithm::RsaPkcs1Sha512),
        SIGNATURE_METHOD_RSA_PSS_SHA256 => Some(MessageSignatureAlgorithm::RsaPssSha256),
        SIGNATURE_METHOD_ECDSA_SHA256 => Some(MessageSignatureAlgorithm::EcdsaSha256Raw),
        SIGNATURE_METHOD_ECDSA_SHA384 => Some(MessageSignatureAlgorithm::EcdsaSha384Raw),
        SIGNATURE_METHOD_ECDSA_SHA512 => Some(MessageSignatureAlgorithm::EcdsaSha512Raw),
        _ => None,
    }
}

/// The algorithm and comment mode a canonicalisation identifier names;
/// `None` for every canonicalisation this verifier does not compute.
fn canonicalization_named(uri: &str) -> Option<(Algorithm, Comments)> {
    let exclusive = || Algorithm::Exclusive(InclusivePrefixes::default());
    match uri {
        CANONICALIZATION_EXCLUSIVE => Some((exclusive(), Comments::Omitted)),
        CANONICALIZATION_EXCLUSIVE_COMMENTS => Some((exclusive(), Comments::Retained)),
        CANONICALIZATION_INCLUSIVE_10 => Some((Algorithm::Canonical10, Comments::Omitted)),
        CANONICALIZATION_INCLUSIVE_10_COMMENTS => {
            Some((Algorithm::Canonical10, Comments::Retained))
        }
        CANONICALIZATION_INCLUSIVE_11 => Some((Algorithm::Canonical11, Comments::Omitted)),
        CANONICALIZATION_INCLUSIVE_11_COMMENTS => {
            Some((Algorithm::Canonical11, Comments::Retained))
        }
        _ => None,
    }
}

/// The canonicalisation `method` names, read from its `Algorithm` and,
/// for exclusive canonicalisation, the one `ec:InclusiveNamespaces`
/// child it may carry (xml-exc-c14n sec.4). The inclusive algorithms
/// take no parameter. `None` for another canonicalisation, any other
/// child, or a `PrefixList` that does not parse.
pub(crate) fn canonicalization_method(method: ElementRef<'_>) -> Option<Canonicalization> {
    let (algorithm, comments) = method
        .attribute(ATTRIBUTE_ALGORITHM)
        .and_then(canonicalization_named)?;
    let mut children = method.children();
    let algorithm = match (algorithm, children.next(), children.next()) {
        (algorithm, None, _) => algorithm,
        (Algorithm::Exclusive(_), Some(child), None)
            if child.is(CANONICALIZATION_EXCLUSIVE, ELEMENT_INCLUSIVE_NAMESPACES) =>
        {
            Algorithm::Exclusive(InclusivePrefixes::parse(
                child.attribute(ATTRIBUTE_PREFIX_LIST)?,
            )?)
        }
        _ => return None,
    };
    Some(Canonicalization {
        algorithm,
        comments,
    })
}

/// Canonical XML 1.0 without comments: the canonicalisation of a node
/// set no transform names (XML Signature 1.1 sec.4.4.3.2), and of a
/// `SignatureTimeStamp` that names none (EN 319 132-1 sec.4.5).
pub(crate) const fn default_canonicalization() -> Canonicalization {
    Canonicalization {
        algorithm: Algorithm::Canonical10,
        comments: Comments::Omitted,
    }
}

/// What a reference digests.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// A container entry, by the URI that names it.
    DataFile(String),
    /// This signature's own `xades:SignedProperties`, named by a
    /// reference of the `SignedProperties` type, canonicalised.
    SignedProperties(Vec<u8>),
    /// The `ds:SignatureValue` of the signature this one is embedded in
    /// as a counter-signature, named by a reference of the
    /// `CountersignedSignature` type (EN 319 132-1 sec.5.2.7.1),
    /// canonicalised.
    Countersigned(Vec<u8>),
    /// Another same-document element, canonicalised.
    SameDocument(Vec<u8>),
    /// Nothing this verifier can recompute, or a typed reference that
    /// does not resolve to what its type claims.
    Unresolvable,
}

/// One `ds:Reference`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reference {
    /// What it digests.
    target: Target,
    /// The digest, under a method this verifier accepts.
    digest: DigestValue,
}

/// What the signed properties say about the signer certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignerBinding {
    /// Neither `SigningCertificateV2` nor `SigningCertificate`.
    Absent,
    /// The property names its certificate under a digest method this
    /// verifier does not accept.
    Unverifiable,
    /// The digest of the signer certificate.
    Digest(DigestValue),
}

/// One `EncapsulatedTimeStamp` of a `SignatureTimeStamp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureTimestamp {
    /// The RFC 3161 token.
    token: Vec<u8>,
    /// The canonicalised `ds:SignatureValue` it must imprint.
    imprint_input: Option<Vec<u8>>,
}

impl SignatureTimestamp {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The octets the token's message imprint must digest: the
    /// `ds:SignatureValue` element under the canonicalisation the
    /// timestamp names, Canonical XML 1.0 when it names none (EN 319
    /// 132-1 sec.5.3 and sec.4.5). `None` when it names one this
    /// verifier does not compute.
    #[must_use]
    pub fn imprint_input(&self) -> Option<&[u8]> {
        self.imprint_input.as_deref()
    }
}

/// Why the imprint input of an `ArchiveTimeStamp` is not computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveUncomputable {
    /// The element is in the 1.3.2 namespace, whose computation this
    /// verifier does not implement.
    Namespace132,
    /// It carries `xades:Include` children: its time-stamped
    /// properties do not share its parent (EN 319 132-1 sec.5.5.2.4).
    Distributed,
    /// It names a canonicalisation this verifier does not compute.
    Canonicalization,
    /// A reference's octets do not resolve.
    Reference,
}

/// The octets an `ArchiveTimeStamp` token must imprint, or why they are
/// not computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveInput {
    /// The octets of EN 319 132-1 sec.5.5.2.3: those every
    /// `ds:Reference` digests, in order, after its transform; then
    /// `ds:SignedInfo`, `ds:SignatureValue`, `ds:KeyInfo` when present,
    /// every unsigned signature property before the `ArchiveTimeStamp`
    /// and every `ds:Object` but the one holding `QualifyingProperties`,
    /// each under the timestamp's canonicalisation, Canonical XML 1.0
    /// when it names none.
    Computed(Vec<u8>),
    /// Not computed, for this reason.
    Uncomputable(ArchiveUncomputable),
}

/// One `EncapsulatedTimeStamp` of an `ArchiveTimeStamp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimestamp {
    /// The RFC 3161 token.
    token: Vec<u8>,
    /// What it must imprint.
    imprint_input: ArchiveInput,
    /// The validation material it covers.
    covered: ValidationMaterial,
    /// The `TimeStampValidationData` placed after it for it.
    authority_material: ValidationMaterial,
}

impl ArchiveTimestamp {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The octets the token's message imprint must digest, or why they
    /// are not computed.
    #[must_use]
    pub const fn imprint_input(&self) -> &ArchiveInput {
        &self.imprint_input
    }

    /// The validation material the token covers: the `ds:KeyInfo`
    /// certificates and the `CertificateValues`, `RevocationValues` and
    /// `TimeStampValidationData` that precede the `ArchiveTimeStamp`.
    /// Material that follows it did not exist when it was made.
    #[must_use]
    pub const fn covered(&self) -> &ValidationMaterial {
        &self.covered
    }

    /// The material of the `TimeStampValidationData` that follow the
    /// `ArchiveTimeStamp` for it (EN 319 132-1 sec.5.5.1): those naming
    /// it by `URI`, and those without a `URI` whose nearest preceding
    /// `ArchiveTimeStamp` it is. It serves the token's own authority
    /// path and revocation only, never the signer's chain or an earlier
    /// timestamp.
    #[must_use]
    pub const fn authority_material(&self) -> &ValidationMaterial {
        &self.authority_material
    }
}

/// One `ArchiveTimeStamp` as read: its tokens, the canonical octets its
/// imprint digests after the references' octets, and the material it
/// covers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArchivePlan {
    /// Every `EncapsulatedTimeStamp` token.
    tokens: Vec<Vec<u8>>,
    /// Steps 4 to 6 of EN 319 132-1 sec.5.5.2.3, or why not computed.
    after_references: ArchiveInput,
    /// The material before it.
    covered: ValidationMaterial,
    /// The `TimeStampValidationData` after it for it.
    authority_material: ValidationMaterial,
}

/// A signature feature this verifier does not implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesUnsupported {
    /// `ds:SignedInfo` names a canonicalisation other than Canonical
    /// XML 1.0 or 1.1 or Exclusive XML Canonicalization 1.0, or one
    /// with children other than an exclusive `InclusiveNamespaces`
    /// prefix list.
    SignedInfoCanonicalization,
    /// `ds:SignatureMethod` names an algorithm this verifier does not
    /// verify: SHA-1, MD5, DSA or any other.
    SignatureAlgorithm,
    /// A `ds:DigestMethod` of a reference or of the signing-certificate
    /// binding names an algorithm this verifier does not compute.
    DigestAlgorithm,
    /// A reference carries more than one transform, a transform other
    /// than one of the canonicalisations, or a transform over a data
    /// file: a chain of octet streams (XML Signature 1.1 sec.4.4.3.3)
    /// this verifier does not model.
    TransformChain,
}

/// The judgement on a signature this verifier supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XadesJudgement {
    /// Every reference recomputed and matched.
    document_intact: bool,
    /// The value verifies and the signer is bound.
    signature_valid: bool,
    /// `SignatureTimeStamp` tokens present.
    signature_timestamps_present: usize,
}

impl XadesJudgement {
    /// Every reference recomputed and matched, the `SignedProperties`
    /// reference among them, and every data file in the container
    /// covered by a reference.
    #[must_use]
    pub const fn document_intact(&self) -> bool {
        self.document_intact
    }

    /// The signature value verifies over the canonical `ds:SignedInfo`
    /// under the signer certificate, and the signed properties carry a
    /// `SigningCertificateV2` or `SigningCertificate` whose digest
    /// matches that certificate. The property is mandatory at every
    /// baseline level (`ETSI EN 319 132-1` sec.5.2.2), so a signature
    /// without it is not valid.
    #[must_use]
    pub const fn signature_valid(&self) -> bool {
        self.signature_valid
    }

    /// How many `SignatureTimeStamp` tokens the signature carries; see
    /// [`XadesSignature::signature_timestamps`].
    #[must_use]
    pub const fn signature_timestamps_present(&self) -> usize {
        self.signature_timestamps_present
    }
}

/// The verdict on one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesVerdict {
    /// The signature uses a feature this verifier does not implement
    /// and is not judged.
    Unsupported(XadesUnsupported),
    /// The signature was judged.
    Judged(XadesJudgement),
}

/// One `ds:Signature`, read into the facts verification needs.
#[derive(Debug, Clone)]
pub struct XadesSignature {
    /// The signer certificate.
    signer: Option<OwnedCert>,
    /// Every `X509Certificate` and `EncapsulatedX509Certificate`.
    embedded_certificates: Vec<Vec<u8>>,
    /// `CertificateValues` and `RevocationValues`.
    material: ValidationMaterial,
    /// Why the signature cannot be judged, when it cannot.
    unsupported: Option<XadesUnsupported>,
    /// The canonical `ds:SignedInfo`; empty when unsupported.
    signed_info: Vec<u8>,
    /// The signature algorithm, when one this verifier accepts.
    signature_method: Option<MessageSignatureAlgorithm>,
    /// The decoded `SignatureValue`.
    signature_value: Vec<u8>,
    /// Every `ds:Reference`, in order.
    references: Vec<Reference>,
    /// The `SigningCertificate` binding.
    binding: SignerBinding,
    /// The `SigningTime` property, when present and readable.
    signing_time: Option<DateTime>,
    /// Every `SignatureTimeStamp` token.
    signature_timestamps: Vec<SignatureTimestamp>,
    /// Every `ArchiveTimeStamp`, in document order.
    archive_timestamps: Vec<ArchivePlan>,
    /// Whether this is a counter-signature, whose references must cover
    /// the `ds:SignatureValue` it counter-signs rather than the
    /// container's data files.
    counter_signature: bool,
    /// The signatures each `xades:CounterSignature` holds, in document
    /// order, each read on its own.
    counter_signatures: Vec<Result<XadesSignature, XadesReadError>>,
}

/// Read every `ds:Signature` in the container's signature files: in
/// each file, the root itself, or the children of an
/// `asic:XAdESSignatures` root. Each signature is its own result: one
/// that lacks `ds:SignedInfo`, a decodable `ds:SignatureValue`, a
/// readable digest or a parseable signer certificate is an `Err` beside
/// the others.
///
/// # Errors
/// [`XadesReadError`] when a file is not accepted XML or holds no
/// signature.
pub fn signatures(
    container: &AsicContainer,
) -> Result<Vec<Result<XadesSignature, XadesReadError>>, XadesReadError> {
    let mut all = Vec::new();
    for file in container.xades_signature_files() {
        all.extend(file_signatures(file)?);
    }
    Ok(all)
}

/// Every `ds:Signature` in one signature file, each read on its own so
/// one malformed signature leaves the others readable.
fn file_signatures(
    file: &Entry,
) -> Result<Vec<Result<XadesSignature, XadesReadError>>, XadesReadError> {
    let document = XmlDocument::parse(file.content().to_vec()).map_err(XadesReadError::Xml)?;
    let root = document.root();
    let elements: Vec<ElementRef<'_>> = if root.is(NAMESPACE_DSIG, ELEMENT_SIGNATURE) {
        vec![root]
    } else if root.is(NAMESPACE_ASIC, ELEMENT_XADES_SIGNATURES) {
        root.children_named(NAMESPACE_DSIG, ELEMENT_SIGNATURE)
            .collect()
    } else {
        Vec::new()
    };
    if elements.is_empty() {
        return Err(XadesReadError::NoSignature);
    }
    Ok(elements
        .into_iter()
        .map(|element| XadesSignature::read(&document, element, None, &[]))
        .collect())
}

impl XadesSignature {
    /// Read one `ds:Signature`. `countersigned` is the
    /// `ds:SignatureValue` it counter-signs when it sits in a
    /// `xades:CounterSignature`, and `outer_certificates` the
    /// `CertificateValues` of every signature it is nested in, which
    /// may carry a counter-signer's certificate (EN 319 132-1 sec.5.4.2
    /// item 6).
    fn read(
        document: &XmlDocument,
        signature: ElementRef<'_>,
        countersigned: Option<ElementRef<'_>>,
        outer_certificates: &[Vec<u8>],
    ) -> Result<Self, XadesReadError> {
        let signed_info = signature
            .unique_child(NAMESPACE_DSIG, ELEMENT_SIGNED_INFO)
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignedInfo"))?
            .ok_or(XadesReadError::Malformed("no SignedInfo"))?;
        let signature_value_element = signature
            .unique_child(NAMESPACE_DSIG, ELEMENT_SIGNATURE_VALUE)
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignatureValue"))?
            .ok_or(XadesReadError::Malformed("no SignatureValue"))?;
        let signature_value = base64::decode_wrapped(&signature_value_element.text())
            .map_err(|_ignored| XadesReadError::Malformed("SignatureValue is not base64"))?;

        let mut qualifying_matches = signature
            .children_named(NAMESPACE_DSIG, ELEMENT_OBJECT)
            .flat_map(|object| {
                object.children_named(NAMESPACE_XADES, ELEMENT_QUALIFYING_PROPERTIES)
            });
        let qualifying = qualifying_matches.next();
        if qualifying_matches.next().is_some() {
            return Err(XadesReadError::Malformed("duplicate QualifyingProperties"));
        }
        let signed_properties = qualifying
            .map(|properties| properties.unique_child(NAMESPACE_XADES, ELEMENT_SIGNED_PROPERTIES))
            .transpose()
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignedProperties"))?
            .flatten();
        let unsigned = qualifying
            .map(|properties| properties.unique_child(NAMESPACE_XADES, ELEMENT_UNSIGNED_PROPERTIES))
            .transpose()
            .map_err(|_dup| XadesReadError::Malformed("duplicate UnsignedProperties"))?
            .flatten()
            .map(|properties| {
                properties.unique_child(NAMESPACE_XADES, ELEMENT_UNSIGNED_SIGNATURE_PROPERTIES)
            })
            .transpose()
            .map_err(|_dup| XadesReadError::Malformed("duplicate UnsignedSignatureProperties"))?
            .flatten();

        let mut material = ValidationMaterial::default();
        let mut signature_timestamps = Vec::new();
        let mut archive_timestamps = Vec::new();
        if let Some(unsigned) = unsigned {
            read_unsigned(
                unsigned,
                signature_value_element,
                &mut material,
                &mut signature_timestamps,
            )?;
            archive_timestamps =
                read_archive_timestamps(signature, signed_info, signature_value_element, unsigned)?;
        }

        let signed_signature_properties = signed_properties
            .map(|properties| {
                properties.unique_child(NAMESPACE_XADES, ELEMENT_SIGNED_SIGNATURE_PROPERTIES)
            })
            .transpose()
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignedSignatureProperties"))?
            .flatten();
        let signing_time = signed_signature_properties.and_then(single_signing_time);
        let binding = match signed_signature_properties.and_then(|properties| {
            properties
                .child(NAMESPACE_XADES, ELEMENT_SIGNING_CERTIFICATE_V2)
                .or_else(|| properties.child(NAMESPACE_XADES, ELEMENT_SIGNING_CERTIFICATE))
        }) {
            None => SignerBinding::Absent,
            Some(property) => read_cert_digest(property)?
                .map_or(SignerBinding::Unverifiable, SignerBinding::Digest),
        };

        let key_info_certificates: Vec<Vec<u8>> = signature
            .unique_child(NAMESPACE_DSIG, ELEMENT_KEY_INFO)
            .map_err(|_dup| XadesReadError::Malformed("duplicate KeyInfo"))?
            .into_iter()
            .flat_map(|key_info| key_info.children_named(NAMESPACE_DSIG, ELEMENT_X509_DATA))
            .flat_map(|data| data.children_named(NAMESPACE_DSIG, ELEMENT_X509_CERTIFICATE))
            .map(|certificate| base64::decode_wrapped(&certificate.text()))
            .collect::<Result<_, _>>()
            .map_err(|_ignored| XadesReadError::Malformed("X509Certificate is not base64"))?;
        let candidates: Vec<Vec<u8>> = material
            .certificates
            .iter()
            .chain(outer_certificates)
            .cloned()
            .collect();
        let signer = select_signer(&key_info_certificates, &candidates, &binding)?;
        let mut unsupported = None;
        if binding == SignerBinding::Unverifiable {
            unsupported = Some(XadesUnsupported::DigestAlgorithm);
        }
        let mut embedded_certificates = key_info_certificates;
        embedded_certificates.extend(material.certificates.iter().cloned());

        let canonicalization = signed_info
            .unique_child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD)
            .map_err(|_dup| XadesReadError::Malformed("duplicate CanonicalizationMethod"))?
            .ok_or(XadesReadError::Malformed("no CanonicalizationMethod"))?;
        if canonicalization.attribute(ATTRIBUTE_ALGORITHM).is_none() {
            return Err(XadesReadError::Malformed(
                "CanonicalizationMethod without an Algorithm",
            ));
        }
        let signature_method = signed_info
            .unique_child(NAMESPACE_DSIG, ELEMENT_SIGNATURE_METHOD)
            .map_err(|_dup| XadesReadError::Malformed("duplicate SignatureMethod"))?
            .and_then(|method| method.attribute(ATTRIBUTE_ALGORITHM))
            .and_then(signature_method);
        let signed_info_bytes = match canonicalization_method(canonicalization) {
            Some(method) => signed_info.canonicalize(&method),
            None => {
                unsupported = Some(XadesUnsupported::SignedInfoCanonicalization);
                Vec::new()
            }
        };
        if signature_method.is_none() {
            unsupported.get_or_insert(XadesUnsupported::SignatureAlgorithm);
        }

        let mut references = Vec::new();
        for reference in signed_info.children_named(NAMESPACE_DSIG, ELEMENT_REFERENCE) {
            match read_reference(document, reference, signed_properties, countersigned)? {
                Ok(reference) => references.push(reference),
                Err(feature) => {
                    unsupported.get_or_insert(feature);
                }
            }
        }

        // A counter-signer's certificate may sit in the CertificateValues
        // of any signature it is nested in.
        let enclosing_certificates: Vec<Vec<u8>> = material
            .certificates
            .iter()
            .chain(outer_certificates)
            .cloned()
            .collect();
        let mut counter_signatures = Vec::new();
        for holder in unsigned.into_iter().flat_map(|unsigned| {
            unsigned.children_named(NAMESPACE_XADES, ELEMENT_COUNTER_SIGNATURE)
        }) {
            let mut inner = holder.children();
            counter_signatures.push(match (inner.next(), inner.next()) {
                (Some(inner), None) if inner.is(NAMESPACE_DSIG, ELEMENT_SIGNATURE) => Self::read(
                    document,
                    inner,
                    Some(signature_value_element),
                    &enclosing_certificates,
                ),
                _ => Err(XadesReadError::Malformed(
                    "CounterSignature does not hold exactly one Signature",
                )),
            });
        }

        Ok(Self {
            signer,
            embedded_certificates,
            material,
            unsupported,
            signed_info: signed_info_bytes,
            signature_method,
            signature_value,
            references,
            binding,
            signing_time,
            signature_timestamps,
            archive_timestamps,
            counter_signature: countersigned.is_some(),
            counter_signatures,
        })
    }

    /// The signatures this one's `xades:CounterSignature` properties
    /// hold, in document order: each counter-signs this signature's
    /// `ds:SignatureValue`, and each that does not read is an `Err`
    /// beside the others.
    #[must_use]
    pub fn counter_signatures(&self) -> &[Result<Self, XadesReadError>] {
        &self.counter_signatures
    }

    /// The time the `SigningTime` property claims (`ETSI EN 319 132-1`
    /// clause 5.2.1), as UTC; `None` when absent or not an
    /// `xsd:dateTime` with a time zone. A claim of the signer's clock,
    /// proving nothing.
    #[must_use]
    pub const fn signing_time(&self) -> Option<DateTime> {
        self.signing_time
    }

    /// The signer certificate: the certificate the
    /// `SigningCertificate` digest names, among the `ds:KeyInfo` and
    /// `CertificateValues` certificates; without a binding, the first
    /// `ds:KeyInfo` certificate. `None` when the binding names a
    /// certificate the signature does not carry.
    #[must_use]
    pub const fn signer_certificate(&self) -> Option<&OwnedCert> {
        self.signer.as_ref()
    }

    /// Every `ds:X509Certificate`, then every `CertificateValues`
    /// certificate, as DER, for the caller's path builder.
    #[must_use]
    pub fn embedded_certificates(&self) -> &[Vec<u8>] {
        &self.embedded_certificates
    }

    /// The `CertificateValues` certificates and the `RevocationValues`
    /// CRLs and OCSP responses.
    #[must_use]
    pub const fn embedded_material(&self) -> &ValidationMaterial {
        &self.material
    }

    /// The profile feature this verifier does not implement, when the
    /// signature uses one.
    #[must_use]
    pub const fn unsupported(&self) -> Option<XadesUnsupported> {
        self.unsupported
    }

    /// Every `SignatureTimeStamp` token, with the octets its imprint
    /// must digest.
    #[must_use]
    pub fn signature_timestamps(&self) -> &[SignatureTimestamp] {
        &self.signature_timestamps
    }

    /// Judge the signature against `container`.
    #[must_use]
    pub fn verify(&self, container: &AsicContainer) -> XadesVerdict {
        if let Some(unsupported) = self.unsupported {
            return XadesVerdict::Unsupported(unsupported);
        }
        XadesVerdict::Judged(XadesJudgement {
            document_intact: self.document_intact(container),
            signature_valid: self.signature_valid(),
            signature_timestamps_present: self.signature_timestamps.len(),
        })
    }

    /// Every `ArchiveTimeStamp` token, in document order, with the
    /// octets its imprint must digest over the data files of
    /// `container`.
    #[must_use]
    pub fn archive_timestamps(&self, container: &AsicContainer) -> Vec<ArchiveTimestamp> {
        let references = self.reference_octets(container);
        self.archive_timestamps
            .iter()
            .flat_map(|plan| {
                let input = match (&references, &plan.after_references) {
                    (_, ArchiveInput::Uncomputable(reason)) => ArchiveInput::Uncomputable(*reason),
                    (None, ArchiveInput::Computed(_)) => {
                        ArchiveInput::Uncomputable(ArchiveUncomputable::Reference)
                    }
                    (Some(references), ArchiveInput::Computed(after)) => {
                        ArchiveInput::Computed([references.as_slice(), after].concat())
                    }
                };
                plan.tokens.iter().map(move |token| ArchiveTimestamp {
                    token: token.clone(),
                    imprint_input: input.clone(),
                    covered: plan.covered.clone(),
                    authority_material: plan.authority_material.clone(),
                })
            })
            .collect()
    }

    /// The octets every `ds:Reference` digests, in order, as reference
    /// verification computes them (EN 319 132-1 sec.5.5.2.3 step 3): a
    /// same-document element after its canonicalisation transform, or a
    /// data file's content. A data file is only ever a target without a
    /// transform; a reference with a transform over one makes the whole
    /// signature unsupported. `None` when one does not resolve.
    fn reference_octets(&self, container: &AsicContainer) -> Option<Vec<u8>> {
        let mut octets = Vec::new();
        for reference in &self.references {
            match &reference.target {
                Target::DataFile(uri) => octets.extend_from_slice(
                    container
                        .data_files()
                        .iter()
                        .find(|entry| uri_names(uri, entry.name()))?
                        .content(),
                ),
                Target::SignedProperties(element)
                | Target::Countersigned(element)
                | Target::SameDocument(element) => octets.extend_from_slice(element),
                Target::Unresolvable => return None,
            }
        }
        Some(octets)
    }

    /// Every reference matches, one covers the signed properties, and
    /// every data file is covered; for a counter-signature, one covers
    /// the `ds:SignatureValue` it counter-signs instead of the data
    /// files (EN 319 132-1 sec.5.2.7.2).
    fn document_intact(&self, container: &AsicContainer) -> bool {
        let every_reference_matches = !self.references.is_empty()
            && self.references.iter().all(|reference| {
                let digest = &reference.digest;
                match &reference.target {
                    Target::DataFile(uri) => container
                        .data_files()
                        .iter()
                        .find(|entry| uri_names(uri, entry.name()))
                        .is_some_and(|entry| digest.matches(entry.content())),
                    Target::SignedProperties(octets)
                    | Target::Countersigned(octets)
                    | Target::SameDocument(octets) => digest.matches(octets),
                    Target::Unresolvable => false,
                }
            });
        let properties_covered = self
            .references
            .iter()
            .any(|reference| matches!(reference.target, Target::SignedProperties(_)));
        let covered = if self.counter_signature {
            self.references
                .iter()
                .any(|reference| matches!(reference.target, Target::Countersigned(_)))
        } else {
            container.data_files().iter().all(|entry| {
                self.references.iter().any(|reference| {
                    matches!(&reference.target, Target::DataFile(uri) if uri_names(uri, entry.name()))
                })
            })
        };
        every_reference_matches && properties_covered && covered
    }

    /// The signature verifies and the mandatory signer binding is
    /// present and holds (EN 319 132-1 sec.5.2.2).
    fn signature_valid(&self) -> bool {
        let (Some(algorithm), Some(signer)) = (self.signature_method, &self.signer) else {
            return false;
        };
        let verifies = signer
            .view()
            .spki
            .verify_message_signature(algorithm, &self.signed_info, &self.signature_value)
            .is_ok();
        let bound = match &self.binding {
            SignerBinding::Digest(digest) => digest.matches(signer.as_der()),
            SignerBinding::Absent | SignerBinding::Unverifiable => false,
        };
        verifies && bound
    }
}

/// Decode every child `name` of `parent` as base64.
fn encapsulated(
    parent: ElementRef<'_>,
    name: &'static str,
) -> Result<Vec<Vec<u8>>, XadesReadError> {
    parent
        .children_named(NAMESPACE_XADES, name)
        .map(|value| base64::decode_wrapped(&value.text()))
        .collect::<Result<_, _>>()
        .map_err(|_ignored| XadesReadError::Malformed("encapsulated value is not base64"))
}

/// Add the validation material of one unsigned signature property to
/// `material`: a `CertificateValues`, a `RevocationValues`, or a
/// `TimeStampValidationData` holding them (EN 319 132-1 sec.5.4 and
/// sec.5.5.1). Any other property adds nothing.
fn property_material(
    property: ElementRef<'_>,
    material: &mut ValidationMaterial,
) -> Result<(), XadesReadError> {
    if property.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
        for inner in property.children() {
            if !inner.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
                property_material(inner, material)?;
            }
        }
    } else if property.is(NAMESPACE_XADES, ELEMENT_CERTIFICATE_VALUES) {
        material
            .certificates
            .extend(encapsulated(property, ELEMENT_ENCAPSULATED_CERTIFICATE)?);
    } else if property.is(NAMESPACE_XADES, ELEMENT_REVOCATION_VALUES) {
        for crls in property.children_named(NAMESPACE_XADES, ELEMENT_CRL_VALUES) {
            material
                .crls
                .extend(encapsulated(crls, ELEMENT_ENCAPSULATED_CRL)?);
        }
        for responses in property.children_named(NAMESPACE_XADES, ELEMENT_OCSP_VALUES) {
            material
                .ocsp_responses
                .extend(encapsulated(responses, ELEMENT_ENCAPSULATED_OCSP)?);
        }
    }
    Ok(())
}

/// Read every `ArchiveTimeStamp` of `unsigned`, in either namespace,
/// with steps 4 to 6 of its imprint input (EN 319 132-1 sec.5.5.2.3)
/// when it is in the 1.4.1 namespace, carries no `xades:Include` in
/// either namespace and names a canonicalisation this verifier
/// computes, and with the material it covers: the `ds:KeyInfo`
/// certificates and the material of the properties before it.
fn read_archive_timestamps(
    signature: ElementRef<'_>,
    signed_info: ElementRef<'_>,
    signature_value: ElementRef<'_>,
    unsigned: ElementRef<'_>,
) -> Result<Vec<ArchivePlan>, XadesReadError> {
    let key_info = signature.child(NAMESPACE_DSIG, ELEMENT_KEY_INFO);
    let mut covered = ValidationMaterial::default();
    for certificate in key_info
        .into_iter()
        .flat_map(|key_info| key_info.children_named(NAMESPACE_DSIG, ELEMENT_X509_DATA))
        .flat_map(|data| data.children_named(NAMESPACE_DSIG, ELEMENT_X509_CERTIFICATE))
    {
        covered.certificates.push(
            base64::decode_wrapped(&certificate.text())
                .map_err(|_ignored| XadesReadError::Malformed("X509Certificate is not base64"))?,
        );
    }
    let mut plans: Vec<ArchivePlan> = Vec::new();
    let mut stamps: Vec<ElementRef<'_>> = Vec::new();
    let mut preceding: Vec<ElementRef<'_>> = Vec::new();
    for property in unsigned.children() {
        let current = property.is(NAMESPACE_XADES_141, ELEMENT_ARCHIVE_TIMESTAMP);
        if current || property.is(NAMESPACE_XADES, ELEMENT_ARCHIVE_TIMESTAMP) {
            let method = match property.child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD) {
                None => Some(default_canonicalization()),
                Some(method) => canonicalization_method(method),
            };
            let distributed = property.children().any(|child| {
                child.is(NAMESPACE_XADES, ELEMENT_INCLUDE)
                    || child.is(NAMESPACE_XADES_141, ELEMENT_INCLUDE)
            });
            let after_references = match method {
                _ if !current => ArchiveInput::Uncomputable(ArchiveUncomputable::Namespace132),
                _ if distributed => ArchiveInput::Uncomputable(ArchiveUncomputable::Distributed),
                None => ArchiveInput::Uncomputable(ArchiveUncomputable::Canonicalization),
                Some(method) => {
                    let mut octets = signed_info.canonicalize(&method);
                    octets.extend_from_slice(&signature_value.canonicalize(&method));
                    if let Some(key_info) = key_info {
                        octets.extend_from_slice(&key_info.canonicalize(&method));
                    }
                    for earlier in &preceding {
                        octets.extend_from_slice(&earlier.canonicalize(&method));
                    }
                    for object in signature.children_named(NAMESPACE_DSIG, ELEMENT_OBJECT) {
                        if object
                            .child(NAMESPACE_XADES, ELEMENT_QUALIFYING_PROPERTIES)
                            .is_none()
                        {
                            octets.extend_from_slice(&object.canonicalize(&method));
                        }
                    }
                    ArchiveInput::Computed(octets)
                }
            };
            plans.push(ArchivePlan {
                tokens: encapsulated(property, ELEMENT_ENCAPSULATED_TIMESTAMP)?,
                after_references,
                covered: covered.clone(),
                authority_material: ValidationMaterial::default(),
            });
            stamps.push(property);
        } else if property.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
            let named = property.attribute(ATTRIBUTE_URI).map(|uri| {
                stamps.iter().position(|stamp| {
                    uri.strip_prefix(FRAGMENT_MARK).is_some_and(|id| {
                        stamp.attribute(ATTRIBUTE_ID) == Some(id)
                            || stamp
                                .children()
                                .any(|token| token.attribute(ATTRIBUTE_ID) == Some(id))
                    })
                })
            });
            let target = match named {
                Some(position) => position,
                None => stamps.len().checked_sub(1),
            };
            if let Some(plan) = target.and_then(|position| plans.get_mut(position)) {
                property_material(property, &mut plan.authority_material)?;
            }
        }
        property_material(property, &mut covered)?;
        preceding.push(property);
    }
    Ok(plans)
}

/// Read `xades:UnsignedSignatureProperties`: the signature timestamps
/// and the validation material, that of `TimeStampValidationData`
/// included.
fn read_unsigned(
    unsigned: ElementRef<'_>,
    signature_value: ElementRef<'_>,
    material: &mut ValidationMaterial,
    timestamps: &mut Vec<SignatureTimestamp>,
) -> Result<(), XadesReadError> {
    for timestamp in unsigned.children_named(NAMESPACE_XADES, ELEMENT_SIGNATURE_TIMESTAMP) {
        // Without a CanonicalizationMethod the XML Signature default,
        // Canonical XML 1.0, applies (EN 319 132-1 sec.4.5).
        let method = match timestamp.child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD) {
            None => Some(default_canonicalization()),
            Some(method) => canonicalization_method(method),
        };
        let imprint_input = method.map(|method| signature_value.canonicalize(&method));
        for token in encapsulated(timestamp, ELEMENT_ENCAPSULATED_TIMESTAMP)? {
            timestamps.push(SignatureTimestamp {
                token,
                imprint_input: imprint_input.clone(),
            });
        }
    }
    for property in unsigned.children() {
        property_material(property, material)?;
    }
    Ok(())
}

/// Read the first `xades:Cert/xades:CertDigest` of a signing
/// certificate property: in `SigningCertificateV2` and
/// `SigningCertificate` alike the first `Cert` names the signer.
pub(crate) fn read_cert_digest(
    property: ElementRef<'_>,
) -> Result<Option<DigestValue>, XadesReadError> {
    const MALFORMED: &str = "SigningCertificate without a readable CertDigest";
    let digest = property
        .child(NAMESPACE_XADES, ELEMENT_CERT)
        .and_then(|cert| cert.child(NAMESPACE_XADES, ELEMENT_CERT_DIGEST))
        .ok_or(XadesReadError::Malformed(MALFORMED))?;
    DigestValue::read(digest, MALFORMED)
}

/// Pick the signer: the candidate the binding digest names, else the
/// first `ds:KeyInfo` certificate.
fn select_signer(
    key_info: &[Vec<u8>],
    certificate_values: &[Vec<u8>],
    binding: &SignerBinding,
) -> Result<Option<OwnedCert>, XadesReadError> {
    let der = match binding {
        SignerBinding::Digest(digest) => key_info
            .iter()
            .chain(certificate_values)
            .find(|der| digest.matches(der)),
        SignerBinding::Absent | SignerBinding::Unverifiable => Some(key_info.first().ok_or(
            XadesReadError::Malformed("no signer certificate in KeyInfo"),
        )?),
    };
    der.map(|der| {
        OwnedCert::from_der(der)
            .map_err(|_ignored| XadesReadError::Malformed("signer certificate does not parse"))
    })
    .transpose()
}

/// Read one `ds:Reference` into what it digests; `Ok(Err(feature))`
/// when it uses a feature this verifier does not implement.
fn read_reference(
    document: &XmlDocument,
    reference: ElementRef<'_>,
    signed_properties: Option<ElementRef<'_>>,
    countersigned: Option<ElementRef<'_>>,
) -> Result<Result<Reference, XadesUnsupported>, XadesReadError> {
    let Some(digest) = DigestValue::read(reference, "Reference without a readable DigestValue")?
    else {
        return Ok(Err(XadesUnsupported::DigestAlgorithm));
    };
    let uri = reference.attribute(ATTRIBUTE_URI).unwrap_or_default();
    let claims_properties = reference.attribute(ATTRIBUTE_TYPE) == Some(TYPE_SIGNED_PROPERTIES);
    let claims_countersigned =
        reference.attribute(ATTRIBUTE_TYPE) == Some(TYPE_COUNTERSIGNED_SIGNATURE);

    // At most one transform, and that one a canonicalisation: anything
    // else chains octet streams this verifier does not model.
    let transforms: Vec<ElementRef<'_>> = reference
        .child(NAMESPACE_DSIG, ELEMENT_TRANSFORMS)
        .into_iter()
        .flat_map(ElementRef::children)
        .collect();
    let canonicalization = match transforms.as_slice() {
        [] => None,
        [transform] if transform.is(NAMESPACE_DSIG, ELEMENT_TRANSFORM) => {
            match canonicalization_method(*transform) {
                Some(method) => Some(method),
                None => return Ok(Err(XadesUnsupported::TransformChain)),
            }
        }
        _ => return Ok(Err(XadesUnsupported::TransformChain)),
    };

    let target = if let Some(id) = uri.strip_prefix(FRAGMENT_MARK) {
        // A bare-name reference `#id` yields the element's subtree with
        // every comment node deleted (XML Signature 1.1 sec.4.4.3.3),
        // so a `WithComments` transform after it has no comment to
        // keep; only `#xpointer(id('id'))` retains them, and that form
        // does not resolve here. Without a transform the node set is
        // serialised by Canonical XML 1.0 (sec.4.4.3.2). The reader
        // refuses a repeated `Id`, so at most one element matches.
        match document
            .elements()
            .find(|element| element.attribute(ATTRIBUTE_ID) == Some(id))
        {
            Some(element) => {
                let algorithm =
                    canonicalization.map_or(Algorithm::Canonical10, |method| method.algorithm);
                let octets = element.canonicalize(&Canonicalization {
                    algorithm,
                    comments: Comments::Omitted,
                });
                // A typed reference counts only when it names what its
                // type claims: this signature's own properties, or the
                // value of the signature it is embedded in.
                match (claims_properties, claims_countersigned) {
                    (true, _) if signed_properties == Some(element) => {
                        Target::SignedProperties(octets)
                    }
                    (_, true) if countersigned == Some(element) => Target::Countersigned(octets),
                    (false, false) => Target::SameDocument(octets),
                    _ => Target::Unresolvable,
                }
            }
            None => Target::Unresolvable,
        }
    } else if canonicalization.is_some() {
        return Ok(Err(XadesUnsupported::TransformChain));
    } else if uri.is_empty() || claims_properties || claims_countersigned {
        // `URI=""` names the whole document, which needs the prolog and
        // epilog rules of a document node set; it is not computed.
        Target::Unresolvable
    } else {
        Target::DataFile(uri.to_owned())
    };
    Ok(Ok(Reference { target, digest }))
}

/// An `xsd:dateTime` (XML Schema Part 2 sec.3.2.7) with a time zone,
/// as UTC: `YYYY-MM-DDThh:mm:ss`, optional fractional seconds, then
/// `Z` or an offset `+hh:mm` / `-hh:mm`. Fractional seconds, one or
/// more digits, are dropped. A value without a time zone names no instant, an offset
/// beyond `14:00` or with minutes of sixty or more is malformed, and an
/// instant before 1970 is not representable; each yields `None`.
/// The instant the one `SigningTime` of `properties` names; `None`
/// without one, with more than one (`ETSI EN 319 132-1` clause 5.2.1
/// allows at most one), or with one that does not read.
fn single_signing_time(properties: ElementRef<'_>) -> Option<DateTime> {
    let mut times = properties.children_named(NAMESPACE_XADES, ELEMENT_SIGNING_TIME);
    let only = times.next()?;
    if times.next().is_some() {
        return None;
    }
    xml_date_time(&only.text())
}

pub(crate) fn xml_date_time(text: &str) -> Option<DateTime> {
    /// Separator of date and time.
    const DATE_TIME_SEPARATOR: char = 'T';
    /// Separator of the date fields.
    const DATE_SEPARATOR: char = '-';
    /// Separator of the clock fields and of the offset's.
    const CLOCK_SEPARATOR: char = ':';
    /// Start of fractional seconds.
    const FRACTION_SEPARATOR: char = '.';
    /// The UTC time zone designator.
    const UTC_DESIGNATOR: char = 'Z';
    /// Sign of an offset east of UTC.
    const EAST: char = '+';
    /// Sign of an offset west of UTC.
    const WEST: char = '-';
    /// Seconds in a minute.
    const SECONDS_PER_MINUTE: u64 = 60;
    /// Minutes in an hour.
    const MINUTES_PER_HOUR: u64 = 60;
    /// The largest offset's hours (XML Schema Part 2 sec.3.2.7.3:
    /// `14:00`).
    const MAX_OFFSET_HOURS: u64 = 14;
    /// The largest offset, in minutes.
    const MAX_OFFSET_MINUTES: u64 = MAX_OFFSET_HOURS * MINUTES_PER_HOUR;

    /// One or more ASCII digits.
    fn digits(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
    }

    /// One field of ASCII digits.
    fn field<T: core::str::FromStr>(text: &str) -> Option<T> {
        digits(text).then(|| text.parse().ok()).flatten()
    }

    /// Exactly three digit fields separated by `separator`.
    fn three<T: core::str::FromStr>(text: &str, separator: char) -> Option<(T, T, T)> {
        let mut fields = text.split(separator);
        let first = field(fields.next()?)?;
        let second = field(fields.next()?)?;
        let third = field(fields.next()?)?;
        fields.next().is_none().then_some((first, second, third))
    }

    let text = text.trim();
    let (date, time) = text.split_once(DATE_TIME_SEPARATOR)?;
    let (year, month, day): (u16, u16, u16) = three(date, DATE_SEPARATOR)?;
    let (month, day) = (u8::try_from(month).ok()?, u8::try_from(day).ok()?);
    let (clock, east_of_utc, offset) = if let Some(clock) = time.strip_suffix(UTC_DESIGNATOR) {
        (clock, true, None)
    } else {
        let at = time.rfind([EAST, WEST])?;
        let (clock, zone) = time.split_at(at);
        let mut zone_chars = zone.chars();
        let east = zone_chars.next() == Some(EAST);
        let (hours, minutes) = zone_chars.as_str().split_once(CLOCK_SEPARATOR)?;
        let hours: u64 = field(hours)?;
        let minutes: u64 = field(minutes)?;
        if minutes >= MINUTES_PER_HOUR {
            return None;
        }
        let offset_minutes = hours.checked_mul(MINUTES_PER_HOUR)?.checked_add(minutes)?;
        if offset_minutes > MAX_OFFSET_MINUTES {
            return None;
        }
        let seconds = offset_minutes.checked_mul(SECONDS_PER_MINUTE)?;
        (clock, east, Some(core::time::Duration::from_secs(seconds)))
    };
    let whole = match clock.split_once(FRACTION_SEPARATOR) {
        None => clock,
        Some((whole, fraction)) if digits(fraction) => whole,
        Some(_) => return None,
    };
    let (hour, minute, second): (u8, u8, u8) = three(whole, CLOCK_SEPARATOR)?;
    let local = DateTime::new(year, month, day, hour, minute, second).ok()?;
    let Some(offset) = offset else {
        return Some(local);
    };
    let local = local.unix_duration();
    let utc = if east_of_utc {
        local.checked_sub(offset)?
    } else {
        local.checked_add(offset)?
    };
    DateTime::from_unix_duration(utc).ok()
}

#[cfg(test)]
mod tests;
