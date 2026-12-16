// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! XML namespaces, algorithm URIs, and fixed identifiers for `XAdES`.

use crate::cades::{DigestAlgorithm, SignatureAlgorithm};

/// XML digital signature namespace (RFC 3275).
pub(crate) const NAMESPACE_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

/// `XAdES` 1.3.2 namespace, the version `ASiC-E` and `BDOC` both name.
pub(crate) const NAMESPACE_XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";

/// `XAdES` 1.4.1 namespace, home of `ArchiveTimeStamp` (`ETSI EN 319
/// 132-1` V1.3.1 clause 4.2).
pub(crate) const NAMESPACE_XADES_141: &str = "http://uri.etsi.org/01903/v1.4.1#";

/// `SHA-256` digest method identifier (RFC 4051 sec.2.1).
pub(crate) const DIGEST_METHOD_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// `SHA-384` digest method identifier (RFC 4051 sec.2.1).
pub(crate) const DIGEST_METHOD_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";

/// `SHA-512` digest identifier (XML Signature 1.1 sec.6.2.4).
pub(crate) const DIGEST_METHOD_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

/// RSA PKCS#1 v1.5 with SHA-256 (RFC 6931 sec.2.3.2).
pub(crate) const SIGNATURE_METHOD_RSA_SHA256: &str =
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

/// RSA PKCS#1 v1.5 with SHA-384 (RFC 6931 sec.2.3.2).
pub(crate) const SIGNATURE_METHOD_RSA_SHA384: &str =
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";

/// ECDSA with SHA-256 (RFC 6931 sec.2.3.6).
pub(crate) const SIGNATURE_METHOD_ECDSA_SHA256: &str =
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

/// ECDSA with SHA-384 (RFC 6931 sec.2.3.6).
pub(crate) const SIGNATURE_METHOD_ECDSA_SHA384: &str =
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

/// Exclusive canonicalisation, without comments.
pub(crate) const CANONICALIZATION_EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// `Type` marking the reference that covers the signed properties.
///
/// Note the namespace has no minor version: `01903#SignedProperties`,
/// not `01903/v1.3.2#`. It is a fixed string in `EN 319 132-1`, and
/// verifiers match it literally.
pub(crate) const TYPE_SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";

/// Identifier of the one signature this module writes.
pub(super) const SIGNATURE_ID: &str = "SIG-1";

/// Identifier of its `SignedProperties`, the target of the second
/// reference.
pub(super) const SIGNED_PROPERTIES_ID: &str = "SIG-1-SIGNEDPROPS";

/// Identifier of the `SignatureValue`, which `XAdES` timestamps refer to
/// when a signature is later raised to a long-term level.
pub(super) const SIGNATURE_VALUE_ID: &str = "SIG-1-SIGVAL";

/// Identifier of the one `ArchiveTimeStamp` this module writes.
pub(super) const ARCHIVE_TIMESTAMP_ID: &str = "SIG-1-ATS-0";

/// The `DigestMethod` identifier for a digest.
pub(super) const fn digest_method_uri(algorithm: DigestAlgorithm) -> &'static str {
    match algorithm {
        DigestAlgorithm::Sha256 => DIGEST_METHOD_SHA256,
        DigestAlgorithm::Sha384 => DIGEST_METHOD_SHA384,
        DigestAlgorithm::Sha512 => DIGEST_METHOD_SHA512,
    }
}

/// The `SignatureMethod` identifier for a signature (RFC 4051 sec.2.3).
pub(super) const fn signature_method_uri(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1Sha256 => SIGNATURE_METHOD_RSA_SHA256,
        SignatureAlgorithm::RsaPkcs1Sha384 => SIGNATURE_METHOD_RSA_SHA384,
        SignatureAlgorithm::EcdsaSha256 => SIGNATURE_METHOD_ECDSA_SHA256,
        SignatureAlgorithm::EcdsaSha384 => SIGNATURE_METHOD_ECDSA_SHA384,
    }
}
