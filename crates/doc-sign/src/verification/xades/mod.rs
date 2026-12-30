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

mod algorithms;
mod constants;
mod properties;
mod read;
mod signature;
mod timestamps;

#[cfg(test)]
mod tests;

pub use read::signatures;
pub use signature::{
    XadesJudgement, XadesReadError, XadesSignature, XadesUnsupported, XadesVerdict,
};
pub use timestamps::{
    ArchiveDigests, ArchiveInput, ArchiveTimestamp, ArchiveUncomputable, SignatureTimestamp,
};

pub(crate) use algorithms::{
    DigestMethod, DigestValue, canonicalization_method, default_canonicalization, signature_method,
};
pub(crate) use constants::{
    ATTRIBUTE_ALGORITHM, ATTRIBUTE_TYPE, ATTRIBUTE_URI, ELEMENT_CANONICALIZATION_METHOD,
    ELEMENT_KEY_INFO, ELEMENT_OBJECT, ELEMENT_QUALIFYING_PROPERTIES, ELEMENT_REFERENCE,
    ELEMENT_SIGNATURE, ELEMENT_SIGNATURE_METHOD, ELEMENT_SIGNATURE_VALUE, ELEMENT_SIGNED_INFO,
    ELEMENT_SIGNED_PROPERTIES, ELEMENT_SIGNED_SIGNATURE_PROPERTIES, ELEMENT_SIGNING_CERTIFICATE,
    ELEMENT_SIGNING_CERTIFICATE_V2, ELEMENT_TRANSFORM, ELEMENT_TRANSFORMS,
    ELEMENT_X509_CERTIFICATE, ELEMENT_X509_DATA, FRAGMENT_MARK,
};
pub(crate) use properties::{read_cert_digest, xml_date_time};

#[cfg(test)]
pub(crate) use constants::{
    CANONICALIZATION_INCLUSIVE_10, CANONICALIZATION_INCLUSIVE_11, TYPE_COUNTERSIGNED_SIGNATURE,
};

#[cfg(test)]
use crate::xades::{
    CANONICALIZATION_EXCLUSIVE, DIGEST_METHOD_SHA512, NAMESPACE_DSIG, NAMESPACE_XADES,
    NAMESPACE_XADES_141,
};
#[cfg(test)]
use constants::{
    CANONICALIZATION_EXCLUSIVE_COMMENTS, CANONICALIZATION_INCLUSIVE_10_COMMENTS,
    CANONICALIZATION_INCLUSIVE_11_COMMENTS, SIGNATURE_METHOD_RSA_PSS_SHA256,
};
#[cfg(test)]
use properties::single_signing_time;
