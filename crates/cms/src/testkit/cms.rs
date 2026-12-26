// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic CMS `SignedData` attributes and builders.

use super::der::{
    CONTEXT_0, CONTEXT_1, INTEGER, OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE, SET,
    SIGNED_DATA_VERSION, SIGNER_INFO_VERSION, digest_algorithm_identifier, tlv,
};
use super::keys::TestKey;
use crate::oid::{Oid, known};
use crate::signed_data::HashAlgorithm;
use crate::x509::Certificate;

/// One `Attribute` with one already-encoded value.
#[must_use]
pub fn attribute(oid: Oid<'_>, value: &[u8]) -> Vec<u8> {
    let mut body = tlv(OBJECT_IDENTIFIER, oid.as_bytes());
    body.extend_from_slice(&tlv(SET, value));
    tlv(SEQUENCE, &body)
}

/// The DER `SET OF Attribute` that is signed, in DER set order.
#[must_use]
pub fn attribute_set(attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted = attributes.to_vec();
    sorted.sort_unstable();
    tlv(SET, &sorted.concat())
}

/// The `contentType` and `messageDigest` attributes binding `content`
/// of type `content_type` under `hash`.
#[must_use]
pub fn content_attributes(
    content_type: Oid<'_>,
    hash: HashAlgorithm,
    content: &[u8],
) -> Vec<Vec<u8>> {
    vec![
        attribute(
            known::CONTENT_TYPE,
            &tlv(OBJECT_IDENTIFIER, content_type.as_bytes()),
        ),
        attribute(
            known::MESSAGE_DIGEST,
            &tlv(OCTET_STRING, &hash.digest(content)),
        ),
    ]
}

/// The parts of a hand-assembled `SignedData` with one `SignerInfo`.
#[derive(Debug, Clone)]
pub struct CmsParts<'a> {
    /// `eContentType`.
    pub econtent_type: Oid<'a>,
    /// `eContent`, when attached.
    pub econtent: Option<Vec<u8>>,
    /// `digestAlgorithm` `AlgorithmIdentifier`, used in the
    /// `SignedData` set and the `SignerInfo`.
    pub digest_algorithm: Vec<u8>,
    /// Signed attributes in their signed `SET` form; `None` signs the
    /// attached content directly.
    pub signed_attributes: Option<Vec<u8>>,
    /// The signing key.
    pub key: &'a TestKey,
    /// The signer certificate.
    pub signer: &'a [u8],
    /// `SignedData.certificates`.
    pub certificates: Vec<Vec<u8>>,
    /// Encoded `RevocationInfoChoice` entries of `SignedData.crls`.
    pub revocation_info: Vec<Vec<u8>>,
    /// Encoded unsigned `Attribute`s.
    pub unsigned_attributes: Vec<Vec<u8>>,
    /// `signatureAlgorithm`; `None` takes the key's own.
    pub signature_algorithm: Option<Vec<u8>>,
    /// The signature value; `None` signs with the key under the
    /// key's hash.
    pub signature: Option<Vec<u8>>,
}

impl<'a> CmsParts<'a> {
    /// An attached `id-data` signature over `content` by `key` with the
    /// certificate `signer`, its hash the key's, carrying the
    /// `contentType` and `messageDigest` attributes and the signer
    /// certificate.
    #[must_use]
    pub fn attached(key: &'a TestKey, signer: &'a [u8], content: &[u8]) -> Self {
        let mut parts = Self::detached(key, signer, content);
        parts.econtent = Some(content.to_vec());
        parts
    }

    /// As [`Self::attached`], with the content left out.
    #[must_use]
    pub fn detached(key: &'a TestKey, signer: &'a [u8], content: &[u8]) -> Self {
        Self {
            econtent_type: known::DATA,
            econtent: None,
            digest_algorithm: digest_algorithm_identifier(key.hash()),
            signed_attributes: Some(attribute_set(&content_attributes(
                known::DATA,
                key.hash(),
                content,
            ))),
            key,
            signer,
            certificates: vec![signer.to_vec()],
            revocation_info: Vec::new(),
            unsigned_attributes: Vec::new(),
            signature_algorithm: None,
            signature: None,
        }
    }
}

/// A `ContentInfo`-wrapped `SignedData` assembled from `parts`.
///
/// # Panics
/// When `parts.signer` is not a certificate.
#[must_use]
pub fn cms(parts: &CmsParts<'_>) -> Vec<u8> {
    let signer = Certificate::from_der(parts.signer).expect("signer parses");
    let mut sid = signer.issuer.to_der().to_vec();
    sid.extend_from_slice(&tlv(INTEGER, signer.serial_der.as_bytes()));
    let covered = parts
        .signed_attributes
        .clone()
        .or_else(|| parts.econtent.clone())
        .unwrap_or_default();
    let signature = parts
        .signature
        .clone()
        .unwrap_or_else(|| parts.key.sign(&covered));
    let mut signer_info = tlv(INTEGER, &[SIGNER_INFO_VERSION]);
    signer_info.extend_from_slice(&tlv(SEQUENCE, &sid));
    signer_info.extend_from_slice(&parts.digest_algorithm);
    if let Some(attributes) = &parts.signed_attributes {
        let mut tagged = attributes.clone();
        if let Some(first) = tagged.first_mut() {
            *first = CONTEXT_0;
        }
        signer_info.extend_from_slice(&tagged);
    }
    signer_info.extend_from_slice(
        &parts
            .signature_algorithm
            .clone()
            .unwrap_or_else(|| parts.key.algorithm_identifier()),
    );
    signer_info.extend_from_slice(&tlv(OCTET_STRING, &signature));
    if !parts.unsigned_attributes.is_empty() {
        signer_info.extend_from_slice(&tlv(CONTEXT_1, &parts.unsigned_attributes.concat()));
    }

    let mut encapsulated = tlv(OBJECT_IDENTIFIER, parts.econtent_type.as_bytes());
    if let Some(econtent) = &parts.econtent {
        encapsulated.extend_from_slice(&tlv(CONTEXT_0, &tlv(OCTET_STRING, econtent)));
    }
    let mut body = tlv(INTEGER, &[SIGNED_DATA_VERSION]);
    body.extend_from_slice(&tlv(SET, &parts.digest_algorithm));
    body.extend_from_slice(&tlv(SEQUENCE, &encapsulated));
    if !parts.certificates.is_empty() {
        body.extend_from_slice(&tlv(CONTEXT_0, &parts.certificates.concat()));
    }
    if !parts.revocation_info.is_empty() {
        body.extend_from_slice(&tlv(CONTEXT_1, &parts.revocation_info.concat()));
    }
    body.extend_from_slice(&tlv(SET, &tlv(SEQUENCE, &signer_info)));
    let mut content_info = tlv(OBJECT_IDENTIFIER, known::SIGNED_DATA.as_bytes());
    content_info.extend_from_slice(&tlv(CONTEXT_0, &tlv(SEQUENCE, &body)));
    tlv(SEQUENCE, &content_info)
}
