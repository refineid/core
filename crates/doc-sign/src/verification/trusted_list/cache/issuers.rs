// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A module's offline issuer registry. Only authenticated public list data survives a lookup.

use super::super::lotl_signers;
use super::{CacheLoad, ListCache, TrustAnchors, TrustedLists};
use crate::digest::Sha256;
use refineid_cms::x509::{DateTime, OwnedCert};

#[derive(Debug)]
struct VerifiedGeneration {
    manifest: Sha256,
    lists: TrustedLists,
}

/// Reuse verified list signatures across document insertions. Every lookup
/// rechecks the committed files and evaluates validity at the requested time.
#[derive(Debug, Default)]
pub struct IssuerRegistry {
    verified: Option<VerifiedGeneration>,
}

impl IssuerRegistry {
    /// Resolve active certificate-issuing authorities offline under the
    /// Commission signers. A damaged or missing cache supplies no issuers.
    pub fn issuers(&mut self, cache: &ListCache, now: DateTime) -> Vec<OwnedCert> {
        self.resolve(cache, now, lotl_signers)
    }

    pub(super) fn resolve(
        &mut self,
        cache: &ListCache,
        now: DateTime,
        signers: impl FnOnce() -> Vec<OwnedCert>,
    ) -> Vec<OwnedCert> {
        let CacheLoad::Ready {
            manifest_digest,
            lotl_sequence,
            records,
            ..
        } = cache.load_state()
        else {
            self.verified = None;
            return Vec::new();
        };
        // A manifest covers its sequence floor and the ordered digests of
        // all records. A generation counter alone is not a cache identity.
        if self
            .verified
            .as_ref()
            .is_none_or(|old| old.manifest != manifest_digest)
        {
            self.verified = None;
            let Ok(lists) = super::authenticated_snapshot(&records, &signers(), lotl_sequence)
            else {
                return Vec::new();
            };
            self.verified = Some(VerifiedGeneration {
                manifest: manifest_digest,
                lists,
            });
        }
        let Some(generation) = &self.verified else {
            return Vec::new();
        };
        let anchors = TrustAnchors::from_trusted_lists_at(&generation.lists, now);
        anchors.certificate_issuers(now).cloned().collect()
    }
}
