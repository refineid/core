// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Evidence provider abstraction, validation-store accumulation, and
//! bounded address selection.

use super::revocation::collect_status;
use super::types::{MAX_CERTIFICATE_ADDRESSES, MAX_FETCH_BYTES, MaterialError, NoncePolicy};
use crate::http;
use crate::uri::Uri;
use crate::validation::ValidationMaterial;
use refineid_cms::x509::{Certificate, DateTime};

/// Evidence from nothing: records that a link would have been fetched
/// from a CA Issuers address, and fetches nothing.
#[derive(Debug, Default)]
pub(super) struct OfflineEvidence {
    pub(super) deferred: core::cell::Cell<bool>,
}

impl EvidenceProvider for OfflineEvidence {
    fn fetch_issuer(&self, _url: &Uri) -> Result<Vec<u8>, String> {
        self.deferred.set(true);
        Err("left to the collection after signing".to_owned())
    }

    fn status(
        &self,
        _nonce_policy: NoncePolicy,
        _subject: &Certificate<'_>,
        _issuer: &Certificate<'_>,
        _evidence_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError> {
        Err(MaterialError::Revocation(
            "status is not asked before signing".to_owned(),
        ))
    }
}

/// Material plus every certificate available for later path starts.
/// Candidate retention is separate from output retention: a card signer
/// already carried by the signature may still issue another supplied
/// path, without being duplicated into the DSS.
#[derive(Debug, Default)]
pub(super) struct Collection {
    pub(super) material: ValidationMaterial,
    pub(super) candidates: Vec<Vec<u8>>,
}

/// Authenticated revocation bytes returned by the production evidence
/// provider. The enum prevents OCSP and CRL encodings from being put in
/// the wrong output collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StatusEvidence {
    Ocsp(Vec<u8>),
    Crl(Vec<u8>),
}

/// Private seam around network evidence. The public collector always
/// uses [`HttpEvidenceProvider`]; tests substitute deterministic results
/// to exercise path policy without network I/O.
pub(super) trait EvidenceProvider {
    fn fetch_issuer(&self, url: &Uri) -> Result<Vec<u8>, String>;

    fn status(
        &self,
        nonce_policy: NoncePolicy,
        subject: &Certificate<'_>,
        issuer: &Certificate<'_>,
        evidence_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError>;
}

#[derive(Debug, Clone, Copy)]
pub(super) struct HttpEvidenceProvider;

impl EvidenceProvider for HttpEvidenceProvider {
    fn fetch_issuer(&self, url: &Uri) -> Result<Vec<u8>, String> {
        let fetched = http::get(url, MAX_FETCH_BYTES).map_err(|e| e.to_string())?;
        // A `.crt` served as PEM is ordinary, whatever the content
        // type says. The validation store carries the canonical DER.
        crate::text::decode_cert_pem_or_der(&fetched)
            .ok_or_else(|| "response is neither one DER nor one PEM certificate".to_owned())
    }

    fn status(
        &self,
        nonce_policy: NoncePolicy,
        subject: &Certificate<'_>,
        issuer: &Certificate<'_>,
        evidence_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError> {
        collect_status(nonce_policy, subject, issuer, evidence_time)
    }
}

pub(super) fn push_candidate(collection: &mut Collection, der: &[u8]) {
    if !collection
        .candidates
        .iter()
        .any(|candidate| candidate.as_slice() == der)
    {
        collection.candidates.push(der.to_vec());
    }
}

pub(super) fn push_status(material: &mut ValidationMaterial, evidence: StatusEvidence) {
    let target = match evidence {
        StatusEvidence::Ocsp(der) => (&mut material.ocsp_responses, der),
        StatusEvidence::Crl(der) => (&mut material.crls, der),
    };
    if !target.0.iter().any(|held| held == &target.1) {
        target.0.push(target.1);
    }
}

/// Add `der` to the store unless it is already there.
///
/// Returns whether it was new. The store goes into a CMS
/// `CertificateSet` or a `PDF` `/DSS`, and a certificate repeated in
/// either is bytes a verifier reads twice to learn the same thing.
pub(super) fn push_certificate(material: &mut ValidationMaterial, der: &[u8]) -> bool {
    if material.certificates.iter().any(|held| held == der) {
        return false;
    }
    material.certificates.push(der.to_vec());
    true
}

/// Keep certificate-advertised endpoints distinct and bounded in their
/// original order.
pub(super) fn bounded_certificate_addresses(addresses: Vec<Uri>) -> Vec<Uri> {
    let mut selected = Vec::new();
    for address in addresses {
        if selected.contains(&address) {
            continue;
        }
        selected.push(address);
        if selected.len() == MAX_CERTIFICATE_ADDRESSES {
            break;
        }
    }
    selected
}
