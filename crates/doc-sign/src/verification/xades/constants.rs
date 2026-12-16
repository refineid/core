// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! XML namespace, algorithm URI, element name, and attribute name
//! constants for `XAdES` verification.

/// Exclusive canonicalisation with comments (W3C xml-exc-c14n sec.4).
pub(super) const CANONICALIZATION_EXCLUSIVE_COMMENTS: &str =
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

/// Canonical XML 1.0, without comments (W3C xml-c14n sec.1), the
/// default for a node set (XML Signature 1.1 sec.4.4.3.2).
pub(crate) const CANONICALIZATION_INCLUSIVE_10: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

/// Canonical XML 1.0 with comments.
pub(super) const CANONICALIZATION_INCLUSIVE_10_COMMENTS: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

/// Canonical XML 1.1, without comments (W3C xml-c14n11 sec.1).
pub(crate) const CANONICALIZATION_INCLUSIVE_11: &str = "http://www.w3.org/2006/12/xml-c14n11";

/// Canonical XML 1.1 with comments.
pub(super) const CANONICALIZATION_INCLUSIVE_11_COMMENTS: &str =
    "http://www.w3.org/2006/12/xml-c14n11#WithComments";

/// `Type` of the reference by which a counter-signature signs the
/// `ds:SignatureValue` it counter-signs (EN 319 132-1 sec.5.2.7.1).
pub(crate) const TYPE_COUNTERSIGNED_SIGNATURE: &str =
    "http://uri.etsi.org/01903#CountersignedSignature";

/// `xades:CounterSignature` (EN 319 132-1 sec.5.2.7.2).
pub(super) const ELEMENT_COUNTER_SIGNATURE: &str = "CounterSignature";

/// RSA PKCS#1 v1.5 with SHA-512 (RFC 6931 sec.2.3.2).
pub(super) const SIGNATURE_METHOD_RSA_SHA512: &str =
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

/// ECDSA with SHA-512 (RFC 6931 sec.2.3.6).
pub(super) const SIGNATURE_METHOD_ECDSA_SHA512: &str =
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";

/// RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a salt of the
/// digest's length (RFC 6931 sec.2.3.10, RFC 8017 sec.8.1).
pub(super) const SIGNATURE_METHOD_RSA_PSS_SHA256: &str =
    "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";

/// `asic:XAdESSignatures`, the root of a signature file (EN 319 162-1
/// annex A.5).
pub(super) const ELEMENT_XADES_SIGNATURES: &str = "XAdESSignatures";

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
pub(super) const ELEMENT_DIGEST_METHOD: &str = "DigestMethod";

/// `ds:DigestValue`.
pub(super) const ELEMENT_DIGEST_VALUE: &str = "DigestValue";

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
pub(super) const ELEMENT_SIGNING_TIME: &str = "SigningTime";

/// `xades:SigningCertificateV2`.
pub(crate) const ELEMENT_SIGNING_CERTIFICATE_V2: &str = "SigningCertificateV2";

/// `xades:SigningCertificate`.
pub(crate) const ELEMENT_SIGNING_CERTIFICATE: &str = "SigningCertificate";

/// `xades:Cert`.
pub(super) const ELEMENT_CERT: &str = "Cert";

/// `xades:CertDigest`.
pub(super) const ELEMENT_CERT_DIGEST: &str = "CertDigest";

/// `xades:UnsignedProperties`.
pub(super) const ELEMENT_UNSIGNED_PROPERTIES: &str = "UnsignedProperties";

/// `xades:UnsignedSignatureProperties`.
pub(super) const ELEMENT_UNSIGNED_SIGNATURE_PROPERTIES: &str = "UnsignedSignatureProperties";

/// `xades:SignatureTimeStamp`.
pub(super) const ELEMENT_SIGNATURE_TIMESTAMP: &str = "SignatureTimeStamp";

/// `xades:EncapsulatedTimeStamp`.
pub(super) const ELEMENT_ENCAPSULATED_TIMESTAMP: &str = "EncapsulatedTimeStamp";

/// `xades:ArchiveTimeStamp`, in the 1.4.1 namespace or the 1.3.2 one.
pub(super) const ELEMENT_ARCHIVE_TIMESTAMP: &str = "ArchiveTimeStamp";

/// `xades141:TimeStampValidationData` (EN 319 132-1 sec.5.5.1).
pub(super) const ELEMENT_TIMESTAMP_VALIDATION_DATA: &str = "TimeStampValidationData";

/// `xades:Include`, which marks an `ArchiveTimeStamp` whose
/// time-stamped properties do not share its parent (EN 319 132-1
/// sec.5.5.2.4).
pub(super) const ELEMENT_INCLUDE: &str = "Include";

/// `xades:CertificateValues`.
pub(super) const ELEMENT_CERTIFICATE_VALUES: &str = "CertificateValues";

/// `xades:EncapsulatedX509Certificate`.
pub(super) const ELEMENT_ENCAPSULATED_CERTIFICATE: &str = "EncapsulatedX509Certificate";

/// `xades:RevocationValues`.
pub(super) const ELEMENT_REVOCATION_VALUES: &str = "RevocationValues";

/// `xades:CRLValues`.
pub(super) const ELEMENT_CRL_VALUES: &str = "CRLValues";

/// `xades:EncapsulatedCRLValue`.
pub(super) const ELEMENT_ENCAPSULATED_CRL: &str = "EncapsulatedCRLValue";

/// `xades:OCSPValues`.
pub(super) const ELEMENT_OCSP_VALUES: &str = "OCSPValues";

/// `xades:EncapsulatedOCSPValue`.
pub(super) const ELEMENT_ENCAPSULATED_OCSP: &str = "EncapsulatedOCSPValue";

/// `ec:InclusiveNamespaces`, in the exclusive canonicalisation
/// namespace (xml-exc-c14n sec.4).
pub(super) const ELEMENT_INCLUSIVE_NAMESPACES: &str = "InclusiveNamespaces";

/// The attribute of `ec:InclusiveNamespaces` listing its prefixes.
pub(super) const ATTRIBUTE_PREFIX_LIST: &str = "PrefixList";

/// The attribute every algorithm-naming element carries.
pub(crate) const ATTRIBUTE_ALGORITHM: &str = "Algorithm";

/// A reference's target.
pub(crate) const ATTRIBUTE_URI: &str = "URI";

/// A reference's declared type.
pub(crate) const ATTRIBUTE_TYPE: &str = "Type";

/// Marks a same-document reference (XML Signature 1.1 sec.4.4.3.3).
pub(crate) const FRAGMENT_MARK: char = '#';
