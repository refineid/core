// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Offline EU Trusted List cache loading and cryptographic CA chain selection.

use refineid_cms::x509::{DateTime, OwnedCert};
use refineid_doc_sign::verification::trusted_list::cache::{IssuerRegistry, ListCache};

use super::objects::{TokenLeaf, TokenObjects};

pub(super) use refineid_card_ops::document::MAX_CA_CERTS;

/// Resolve the per-user EU Trusted List cache directory maintained by
/// the RefineID desktop/CLI applications, returning `None` when running
/// privileged or when no cache directory is configured.
///
/// Even when pointed at an arbitrary directory via
/// `REFINEID_TRUSTED_LISTS_DIR`, every list inside is cryptographically
/// verified offline from the pinned EU Official Journal LOTL signers
/// (and valid ETSI TS 119 612 pivot chains) with `NextUpdate` freshness
/// enforcement, so an untrusted directory can never inject an anchor.
fn trusted_lists_dir() -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    if crate::privilege::current_process_is_privileged() {
        return None;
    }
    if let Ok(dir) = std::env::var("REFINEID_TRUSTED_LISTS_DIR")
        && !dir.is_empty()
    {
        return Some(std::path::PathBuf::from(dir));
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            return Some(
                std::path::PathBuf::from(local_app_data)
                    .join("RefineID")
                    .join("trusted-lists"),
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Some(
                std::path::PathBuf::from(home).join("Library/Caches/fi.refineid/trusted-lists"),
            );
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg_cache) = std::env::var("XDG_CACHE_HOME")
            && !xdg_cache.is_empty()
        {
            return Some(
                std::path::PathBuf::from(xdg_cache)
                    .join("refineid")
                    .join("trusted-lists"),
            );
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Some(std::path::PathBuf::from(home).join(".cache/refineid/trusted-lists"));
        }
    }
    None
}

/// Check if an X.509 certificate's validity window includes `now` (fail closed).
///
/// Citing RFC 5280 §4.1.2.5: "The validity period for a certificate is the period
/// of time from notBefore through notAfter, inclusive."
pub(super) fn is_cert_valid_at(cert: &OwnedCert, now: std::time::Duration) -> bool {
    let view = cert.view();
    view.not_before.unix_duration() <= now && now <= view.not_after.unix_duration()
}

/// Check if an X.509 certificate's validity window is currently valid (fail closed).
#[cfg(test)]
pub(super) fn is_cert_valid(cert: &OwnedCert) -> bool {
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    is_cert_valid_at(cert, now)
}

/// Load active, unexpired `CA/QC` certificates offline from the user's
/// verified EU Trusted List cache under the pinned Official Journal
/// Commission signers.
pub(super) fn load_eu_trusted_list_cas() -> Vec<OwnedCert> {
    registered_issuers(&mut IssuerRegistry::default())
}

pub(crate) fn registered_issuers(registry: &mut IssuerRegistry) -> Vec<OwnedCert> {
    let Some(dir) = trusted_lists_dir() else {
        return Vec::new();
    };
    let Ok(now_duration) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
    else {
        return Vec::new();
    };
    let Ok(now) = DateTime::from_unix_duration(now_duration) else {
        return Vec::new();
    };
    load_eu_trusted_list_cas_from(registry, &ListCache::at(dir), now)
}

pub(super) fn load_eu_trusted_list_cas_from(
    registry: &mut IssuerRegistry,
    cache: &ListCache,
    now: DateTime,
) -> Vec<OwnedCert> {
    let now_duration = now.unix_duration();
    registry
        .issuers(cache, now)
        .into_iter()
        .filter(|cert| cert.declares_ca() && is_cert_valid_at(cert, now_duration))
        .collect()
}

/// Populate `objects`'s CA store from `selected_chain`, granting
/// [`super::ca::EU_TRUSTED_LIST_CA_TRUST`] only to certificates that match an
/// entry in `eu_trusted_cas` and [`super::ca::UNVERIFIED_CA_TRUST`] to every other
/// certificate in the chain.
pub(super) fn attach_ca_chain(
    objects: &mut TokenObjects,
    selected_chain: Vec<OwnedCert>,
    eu_trusted_cas: &[OwnedCert],
) {
    for ca in selected_chain {
        if eu_trusted_cas.iter().any(|trusted| trusted == &ca) {
            objects.push_eu_trusted_ca_cert(ca);
        } else {
            objects.push_ca_cert(ca);
        }
    }
}

/// Select linked issuers for a non-FINEID or remote leaf.
pub(super) fn ca_chain_for_leaf(leaf: &OwnedCert, candidates: &[OwnedCert]) -> Vec<OwnedCert> {
    refineid_card_ops::document::IssuerPath::select(leaf, candidates).into_certificates()
}

impl TokenObjects {
    /// Phone and directory leaves have no on-card issuer lookup.
    pub(crate) fn resolve_offline(&mut self, issuers: &[OwnedCert]) {
        let (leaf, supplied) = match &self.leaf {
            TokenLeaf::Directory(admission) => (admission.leaf(), &[][..]),
            TokenLeaf::Phone(session) => (session.leaf(), session.bundle().path().certificates()),
            _ => return,
        };
        // A host directory can supply missing intermediates. Prefer links
        // through verified list entries. Only those entries confer grants.
        let (chain, complete) = if supplied.is_empty() {
            (ca_chain_for_leaf(leaf.certificate(), issuers), true)
        } else {
            let path = refineid_card_ops::document::IssuerPath::prefer(
                leaf.certificate(),
                &[issuers, supplied].concat(),
                issuers,
            );
            let complete = path.complete().is_some()
                || path.certificates().iter().any(|ca| issuers.contains(ca));
            (path.into_certificates(), complete)
        };
        // Present partial links now but keep the observation for a later
        // grant refresh. The trust store preserves existing object handles.
        if !chain.is_empty() {
            if complete {
                self.leaf = TokenLeaf::Resolved(leaf.clone());
            }
            attach_ca_chain(self, chain, issuers);
        }
    }
}
