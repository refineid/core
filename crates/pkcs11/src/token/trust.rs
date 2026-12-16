// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Offline EU Trusted List cache loading and cryptographic CA chain selection.

use refineid_cms::x509::{Certificate, DateTime, OwnedCert};
use refineid_doc_sign::verification::trusted_list::{
    cache::{ListCache, Refresh, certificate_issuing_ders, run_anchors},
    lotl_signers,
};

use super::objects::TokenObjects;

/// Maximum CA chain depth / store capacity admitted into a token's CA
/// store.
pub(super) const MAX_CA_CERTS: usize = 16;

/// Bound on DFS exploration states when building a CA chain from
/// cached and on-card candidates, preventing exponential blowup on
/// adversarial cross-signed graphs.
const MAX_CA_CHAIN_SEARCH_STEPS: usize = 64;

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
pub(super) fn is_cert_valid(cert: &OwnedCert) -> bool {
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    is_cert_valid_at(cert, now)
}

/// Check if an X.509 certificate asserts certificate authority status via `BasicConstraints` CA:TRUE.
///
/// Citing RFC 5280 §4.2.1.9: "The cA boolean indicates whether the certified public key
/// may be used to verify certificate signatures. ... If the basic constraints extension
/// is not present in a version 3 certificate, or the extension is present but the cA
/// boolean is not asserted, then the certified public key MUST NOT be used to verify
/// certificate signatures."
pub(super) fn is_ca_cert(cert: &OwnedCert) -> bool {
    let view = cert.view();
    view.extensions
        .is_some_and(|exts| refineid_cms::x509::extract_basic_constraints(exts).ca)
}

/// Load active, unexpired `CA/QC` certificates offline from the EU
/// Trusted List cache at `dir`, verified under `signers` at `now`.
///
/// Performs zero network I/O (`Refresh::CacheOnly`). Lists past their
/// `NextUpdate` yield no anchors, and any unreadable or forged cache
/// fails closed to an empty list.
pub(super) fn load_eu_trusted_list_cas_from(
    dir: &std::path::Path,
    signers: &[OwnedCert],
    now: DateTime,
) -> Vec<OwnedCert> {
    let cache = ListCache::at(dir.to_path_buf());
    let run = run_anchors(
        Some(&cache),
        now,
        Refresh::CacheOnly,
        signers,
        |_| None,
        &mut |_| {},
    );
    let now_duration = now.unix_duration();
    certificate_issuing_ders(&run.anchors, now)
        .into_iter()
        .filter_map(|der| OwnedCert::from_der(&der).ok())
        .filter(|cert| is_ca_cert(cert) && is_cert_valid_at(cert, now_duration))
        .collect()
}

/// Load active, unexpired `CA/QC` certificates offline from the user's
/// verified EU Trusted List cache under the pinned Official Journal
/// Commission signers.
pub(super) fn load_eu_trusted_list_cas() -> Vec<OwnedCert> {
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
    load_eu_trusted_list_cas_from(&dir, &lotl_signers(), now)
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
        if eu_trusted_cas
            .iter()
            .any(|trusted| trusted.as_der() == ca.as_der())
        {
            objects.push_eu_trusted_ca_cert(ca);
        } else {
            objects.push_ca_cert(ca);
        }
    }
}

/// Check whether `candidate` is a verified CA issuer of `child`:
///
/// 1. `child.issuer` semantically matches `candidate.subject` (RFC 5280 §7.1);
/// 2. `candidate` asserts `BasicConstraints` `cA:TRUE` (RFC 5280 §4.2.1.9);
/// 3. when both `child`'s `AuthorityKeyIdentifier.keyIdentifier` and
///    `candidate`'s `SubjectKeyIdentifier` are present, they match
///    (RFC 5280 §4.2.1.1 / §4.2.1.2);
/// 4. `child`'s signature verifies under `candidate`'s public key.
fn is_verified_issuer(child: Certificate<'_>, candidate: Certificate<'_>) -> bool {
    if !child.issuer.semantically_eq(candidate.subject) {
        return false;
    }
    if !candidate
        .extensions
        .is_some_and(|exts| refineid_cms::x509::extract_basic_constraints(exts).ca)
    {
        return false;
    }
    if let (Some(aki), Some(ski)) = (
        child.authority_key_identifier_key_id(),
        candidate.subject_key_identifier(),
    ) && aki != ski
    {
        return false;
    }
    child.verify_signed_by(candidate).is_ok()
}

/// Check whether `cert` is a self-signed CA certificate.
fn is_self_signed_ca(cert: Certificate<'_>) -> bool {
    is_verified_issuer(cert, cert)
}

/// Select the CA certificates that cryptographically link `leaf` toward a
/// root, in chain order.
///
/// Links are established by semantic DN match (RFC 5280 §7.1),
/// `BasicConstraints cA:TRUE`, matching `AKI.keyIdentifier` / `SKI` when
/// both are present, and cryptographic signature verification. When
/// multiple cross-signed paths exist, a path terminating in a self-signed
/// root is preferred over an incomplete path, breaking ties by longest
/// chain and then earlier candidate order. Cached CAs belong to the user
/// profile rather than to one card, so a card never receives certificates
/// from another card's chain or from a superseded CA key with the same DN.
pub(super) fn ca_chain_for_leaf(leaf: &OwnedCert, candidates: &[OwnedCert]) -> Vec<OwnedCert> {
    struct SearchState {
        best_indices: Vec<usize>,
        best_reaches_root: bool,
        steps: usize,
    }

    fn dfs(
        leaf_der: &[u8],
        current: Certificate<'_>,
        candidates: &[OwnedCert],
        path: &mut Vec<usize>,
        state: &mut SearchState,
    ) {
        if state.steps >= MAX_CA_CHAIN_SEARCH_STEPS {
            return;
        }
        state.steps = state.steps.saturating_add(1);

        let reached_root = !path.is_empty() && is_self_signed_ca(current);
        let better = if reached_root != state.best_reaches_root {
            reached_root
        } else {
            path.len() > state.best_indices.len()
        };
        if better {
            state.best_indices.clone_from(path);
            state.best_reaches_root = reached_root;
        }
        if reached_root || path.len() >= MAX_CA_CERTS {
            return;
        }

        for (index, candidate) in candidates.iter().enumerate() {
            if candidate.as_der() == leaf_der
                || path.iter().any(|&chosen| {
                    chosen == index
                        || candidates
                            .get(chosen)
                            .is_some_and(|cert| cert.as_der() == candidate.as_der())
                })
            {
                continue;
            }
            let cand_view = candidate.view();
            if is_verified_issuer(current, cand_view) {
                path.push(index);
                dfs(leaf_der, cand_view, candidates, path, state);
                path.pop();
            }
        }
    }

    let mut path = Vec::new();
    let mut state = SearchState {
        best_indices: Vec::new(),
        best_reaches_root: false,
        steps: 0,
    };
    dfs(
        leaf.as_der(),
        leaf.view(),
        candidates,
        &mut path,
        &mut state,
    );
    state
        .best_indices
        .into_iter()
        .filter_map(|index| candidates.get(index).cloned())
        .collect()
}
