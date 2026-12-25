// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CA certificate objects, NSS trust records, and the invariant-preserving trust store.

use refineid_cms::x509::OwnedCert;
use refineid_digest::{Md5, Sha1};

use crate::ck::{CKT_NSS_MUST_VERIFY_TRUST, CKT_NSS_TRUSTED_DELEGATOR, CkTrust};

use super::der::extract_common_name;
use super::handles::MAX_CA_OBJECTS;

/// An NSS trust level this token asserts for one purpose; the two of
/// NSS's levels this module ever answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NssTrustLevel {
    /// [`CKT_NSS_TRUSTED_DELEGATOR`]: an anchor; certificates the CA
    /// issued are trusted for the purpose.
    TrustedDelegator,
    /// [`CKT_NSS_MUST_VERIFY_TRUST`]: nothing asserted; a chain must
    /// reach some other anchor. Not a distrust (that would be
    /// [`crate::ck::CKT_NSS_NOT_TRUSTED`]).
    MustVerifyTrust,
}

impl NssTrustLevel {
    /// The `CK_TRUST` value NSS reads.
    pub(super) const fn ck_trust(self) -> CkTrust {
        match self {
            Self::TrustedDelegator => CKT_NSS_TRUSTED_DELEGATOR,
            Self::MustVerifyTrust => CKT_NSS_MUST_VERIFY_TRUST,
        }
    }
}

/// What a token asserts about a CA certificate, per NSS purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NssTrustRecord {
    /// [`crate::ck::CKA_NSS_TRUST_SERVER_AUTH`].
    pub(super) server_auth: NssTrustLevel,
    /// [`crate::ck::CKA_NSS_TRUST_CLIENT_AUTH`].
    pub(super) client_auth: NssTrustLevel,
    /// [`crate::ck::CKA_NSS_TRUST_CODE_SIGNING`].
    pub(super) code_signing: NssTrustLevel,
    /// [`crate::ck::CKA_NSS_TRUST_EMAIL_PROTECTION`].
    pub(super) email_protection: NssTrustLevel,
}

/// Trust record for any CA certificate not backed by an active,
/// unexpired `CA/QC` entry in the verified EU Trusted List cache:
/// exposed strictly for TLS chain building, asserting no delegator
/// trust on any NSS purpose (`,,,`).
pub(super) const UNVERIFIED_CA_TRUST: NssTrustRecord = NssTrustRecord {
    server_auth: NssTrustLevel::MustVerifyTrust,
    client_auth: NssTrustLevel::MustVerifyTrust,
    code_signing: NssTrustLevel::MustVerifyTrust,
    email_protection: NssTrustLevel::MustVerifyTrust,
};

/// Trust record for a CA certificate that cryptographically matches an
/// active, unexpired `CA/QC` entry in the verified EU Trusted List
/// cache (anchored to the pinned EU Official Journal LOTL signers and
/// ETSI TS 119 612 pivot chains): trusted delegator for TLS client
/// authentication and email protection (`T,C,`), and no assertion for
/// TLS server authentication or code signing.
pub(super) const EU_TRUSTED_LIST_CA_TRUST: NssTrustRecord = NssTrustRecord {
    server_auth: NssTrustLevel::MustVerifyTrust,
    client_auth: NssTrustLevel::TrustedDelegator,
    code_signing: NssTrustLevel::MustVerifyTrust,
    email_protection: NssTrustLevel::TrustedDelegator,
};

/// A parsed CA certificate object on the token, with its NSS trust
/// record and the digests of its DER that NSS keys trust records on.
#[derive(Debug, Clone)]
pub struct CaObject {
    cert: OwnedCert,
    /// [`crate::ck::CKA_ID`]: SHA-1 of the SPKI DER.
    id: Sha1,
    label: String,
    /// [`crate::ck::CKA_NSS_CERT_SHA1_HASH`]: SHA-1 of the whole certificate DER.
    der_sha1: Sha1,
    /// [`crate::ck::CKA_NSS_CERT_MD5_HASH`]: MD5 of the whole certificate DER, a
    /// lookup key NSS carries on every trust record and nothing more.
    der_md5: Md5,
    /// Per-purpose NSS trust levels asserted for this certificate.
    trust: NssTrustRecord,
}

impl CaObject {
    /// Construct a CA object exposed strictly for chain building,
    /// asserting no delegator trust on any NSS purpose.
    pub(crate) fn new(cert: OwnedCert) -> Self {
        Self::with_trust(cert, UNVERIFIED_CA_TRUST)
    }

    /// Construct a CA object that matched an active, unexpired `CA/QC`
    /// entry in the cryptographically verified EU Trusted List cache.
    pub(crate) fn eu_trusted_list_anchor(cert: OwnedCert) -> Self {
        Self::with_trust(cert, EU_TRUSTED_LIST_CA_TRUST)
    }

    fn with_trust(cert: OwnedCert, trust: NssTrustRecord) -> Self {
        let view = cert.view();
        let label =
            extract_common_name(&view.subject).unwrap_or_else(|| "CA Certificate".to_owned());
        let id = Sha1::of(&view.spki.to_der());
        let der = cert.to_der();
        let der_sha1 = Sha1::of(&der);
        let der_md5 = Md5::of(&der);
        Self {
            cert,
            id,
            label,
            der_sha1,
            der_md5,
            trust,
        }
    }

    #[must_use]
    pub(super) const fn cert(&self) -> &OwnedCert {
        &self.cert
    }

    #[must_use]
    pub(super) const fn trust(&self) -> NssTrustRecord {
        self.trust
    }

    #[must_use]
    pub(crate) fn id_bytes(&self) -> &[u8] {
        self.id.as_bytes()
    }

    #[must_use]
    pub(crate) fn label_bytes(&self) -> &[u8] {
        self.label.as_bytes()
    }

    #[must_use]
    pub(crate) fn der_sha1_bytes(&self) -> &[u8] {
        self.der_sha1.as_bytes()
    }

    #[must_use]
    pub(crate) fn der_md5_bytes(&self) -> &[u8] {
        self.der_md5.as_bytes()
    }
}

/// An invariant-preserving trust store that guarantees:
/// 1. Zero duplicate certificates (enforced at insertion by certificate equality).
/// 2. Stable discovery order and sequential handle indexing (`OBJ_CA_BASE + index`).
/// 3. Total operations — no indexing panics, no out-of-bounds states.
/// 4. At most [`MAX_CA_OBJECTS`] certificates, so every index has a
///    certificate handle and a trust handle in their ranges; a
///    certificate offered to a full store is not admitted.
#[derive(Debug, Default, Clone)]
pub struct RefinedTrustStore {
    distinct_anchors: Vec<CaObject>,
}

impl super::objects::TokenObjects {
    #[cfg(test)]
    pub(crate) fn delegates_trust(&self, index: usize) -> bool {
        self.ca_store
            .get(index)
            .is_some_and(|ca| ca.trust() == EU_TRUSTED_LIST_CA_TRUST)
    }

    pub(crate) fn refresh_grants(&mut self, grants: &[OwnedCert]) {
        for object in &mut self.ca_store.distinct_anchors {
            object.trust = if grants.contains(object.cert()) {
                EU_TRUSTED_LIST_CA_TRUST
            } else {
                UNVERIFIED_CA_TRUST
            };
        }
    }
}

impl RefinedTrustStore {
    /// Construct a store from an initial set of distinct CA objects.
    #[expect(
        dead_code,
        reason = "constructor for distinct CA sets used in tests and custom initialization"
    )]
    #[must_use]
    pub fn new(initial: impl IntoIterator<Item = CaObject>) -> Self {
        let mut store = Self {
            distinct_anchors: Vec::new(),
        };
        for obj in initial {
            store.push_anchor(obj);
        }
        store
    }

    /// Total, infallible prepending that preserves uniqueness by construction.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "prepends anchors for tests and dynamic updates")
    )]
    pub fn prepend_anchor(&mut self, anchor: CaObject) {
        if self.contains(&anchor.cert) || self.is_full() {
            return;
        }
        let mut updated = Vec::with_capacity(self.distinct_anchors.len().saturating_add(1));
        updated.push(anchor);
        updated.extend(core::mem::take(&mut self.distinct_anchors));
        self.distinct_anchors = updated;
    }

    /// Append an anchor if not already present and the store has room.
    pub fn push_anchor(&mut self, anchor: CaObject) {
        if self.contains(&anchor.cert) || self.is_full() {
            return;
        }
        self.distinct_anchors.push(anchor);
    }

    /// Whether the store holds [`MAX_CA_OBJECTS`] certificates.
    #[must_use]
    fn is_full(&self) -> bool {
        self.distinct_anchors.len() >= MAX_CA_OBJECTS
    }

    /// Check if a certificate is present in the store.
    #[must_use]
    pub fn contains(&self, cert: &OwnedCert) -> bool {
        self.distinct_anchors
            .iter()
            .any(|existing| &existing.cert == cert)
    }

    /// Number of distinct CA certificates in the store.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn len(&self) -> usize {
        self.distinct_anchors.len()
    }

    /// Whether the store is empty.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.distinct_anchors.is_empty()
    }

    /// Safe, total lookup by index.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&CaObject> {
        self.distinct_anchors.get(index)
    }

    /// Iterate over distinct CA certificates.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn iter(&self) -> core::slice::Iter<'_, CaObject> {
        self.distinct_anchors.iter()
    }
}
