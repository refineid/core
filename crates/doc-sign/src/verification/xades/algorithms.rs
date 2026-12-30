// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Digest, signature, and canonicalisation algorithms for `XAdES`
//! signatures.

use super::constants::{
    ATTRIBUTE_ALGORITHM, ATTRIBUTE_PREFIX_LIST, CANONICALIZATION_EXCLUSIVE_COMMENTS,
    CANONICALIZATION_INCLUSIVE_10, CANONICALIZATION_INCLUSIVE_10_COMMENTS,
    CANONICALIZATION_INCLUSIVE_11, CANONICALIZATION_INCLUSIVE_11_COMMENTS, ELEMENT_DIGEST_METHOD,
    ELEMENT_DIGEST_VALUE, ELEMENT_INCLUSIVE_NAMESPACES, SIGNATURE_METHOD_ECDSA_SHA512,
    SIGNATURE_METHOD_RSA_PSS_SHA256, SIGNATURE_METHOD_RSA_SHA512,
};
use super::signature::XadesReadError;
use crate::base64;
use crate::verification::asic::DataFile;
use crate::verification::xml::{
    Algorithm, Canonicalization, Comments, ElementRef, InclusivePrefixes,
};
use crate::xades::{
    CANONICALIZATION_EXCLUSIVE, DIGEST_METHOD_SHA256, DIGEST_METHOD_SHA384, DIGEST_METHOD_SHA512,
    NAMESPACE_DSIG, SIGNATURE_METHOD_ECDSA_SHA256, SIGNATURE_METHOD_ECDSA_SHA384,
    SIGNATURE_METHOD_RSA_SHA256, SIGNATURE_METHOD_RSA_SHA384,
};
use refineid_cms::x509::MessageSignatureAlgorithm;
use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha256, Sha384, Sha512};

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

    /// Whether `file`'s content digests to this value, from the
    /// digests computed as the file inflated.
    pub(crate) fn matches_data_file(&self, file: &DataFile) -> bool {
        file.digest_matches(self.method, &self.value)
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
