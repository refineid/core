// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public authentication material for one ready FINEID insertion.
//! A directory entry locates a candidate. It never grants trust.

use super::{AuthenticationCertificate, AuthenticationLeaf};
use refineid_apdu::{Aid, CardTransport};
use refineid_cms::x509::{Certificate, OwnedCert};
use refineid_pkcs15::{CertSlot, ObjectClass, PKCS15_AID, Pkcs15Ops as _};

/// Maximum number of CA certificates in a presentation path.
pub const MAX_CA_CERTS: usize = 16;
/// Cap exploration of cross-signed graphs independently of depth.
const MAX_CA_CHAIN_SEARCH_STEPS: usize = 64;
/// Limit public directory reads on untrusted cards, including duplicate entries.
const DIRECTORY_LIMIT: usize = 4;
/// Limit certificate reads across both CA classes.
const CERTIFICATE_LIMIT: usize = 12;

/// The offered leaf and the path selected for it, never a trust decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertBundle {
    leaf: AuthenticationLeaf,
    path: IssuerPath,
}

impl CertBundle {
    /// Public authentication identity.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        self.leaf.certificate()
    }

    /// The same profiled leaf that supplied the readiness evidence.
    #[must_use]
    pub const fn leaf(&self) -> &AuthenticationLeaf {
        &self.leaf
    }

    /// The leaf's linked public issuers, nearest first.
    #[must_use]
    pub const fn path(&self) -> &IssuerPath {
        &self.path
    }
}

impl AuthenticationCertificate {
    /// Resolve public FINEID issuers in the same read session as this offer.
    /// Additional candidates remain the caller's responsibility for trust.
    pub fn into_bundle<T: CardTransport>(
        self,
        card: &mut T,
        additional: &[OwnedCert],
    ) -> CertBundle {
        // The issuer directory is untrusted. A relative, absolute or
        // sliced reference back to the admitted leaf is never an issuer.
        let leaf_file = self.file.slot().fid();
        let leaf = self.certificate();
        let mut candidates = additional.to_vec();
        let mut files = Vec::new();
        if let Ok(aid) = Aid::from_slice(PKCS15_AID)
            && let Ok(odf) = card.read_object_directory(&aid)
        {
            let paths = [
                ObjectClass::TrustedCertificates,
                ObjectClass::UsefulCertificates,
            ]
            .into_iter()
            .flat_map(|class| odf.plain_file_paths(class).unwrap_or_default())
            .filter(|path| path.file() != leaf_file)
            .take(DIRECTORY_LIMIT);
            for path in paths {
                if card.select_pkcs15_application().is_err() {
                    break;
                }
                let Ok(directory) = card.read_certificate_directory_at(path) else {
                    continue;
                };
                for file in directory
                    .entries()
                    .iter()
                    .filter(|entry| entry.is_x509())
                    .filter_map(|entry| entry.path())
                    .filter(|file| file.file() != leaf_file)
                {
                    if files.len() == CERTIFICATE_LIMIT {
                        break;
                    }
                    if !files.contains(file) {
                        files.push(file.clone());
                    }
                }
            }
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok();
        for file in files {
            if card.select_pkcs15_application().is_err() {
                break;
            }
            if let Ok(raw) = card.read_certificate_at(&file) {
                admit(&mut candidates, raw.as_bytes(), now);
            }
        }
        let mut path = IssuerPath::prefer(leaf, &candidates, additional);
        if !path.reaches_root
            || (!additional.is_empty()
                && !path.certificates.iter().any(|ca| additional.contains(ca)))
        {
            // Some older cards lack a readable ODF or omit one of the CAs.
            let mut fixed = Vec::new();
            for slot in [CertSlot::IssuingCaEcc, CertSlot::RootCa] {
                if let Ok(raw) = card.read_certificate(slot) {
                    admit(&mut fixed, raw.as_bytes(), now);
                }
            }
            if !fixed.is_empty() {
                // Reserve a fresh search for the fallback branch. A dense
                // directory graph may have consumed the entire first budget.
                let mut reordered = additional.to_vec();
                reordered.extend(fixed);
                reordered.extend(candidates);
                let fallback = IssuerPath::prefer(leaf, &reordered, additional);
                path = path.better_of(fallback, additional);
            }
        }
        CertBundle {
            leaf: self.certificate,
            path,
        }
    }
}

fn admit(candidates: &mut Vec<OwnedCert>, der: &[u8], now: Option<std::time::Duration>) {
    if let Some(now) = now
        && let Ok(cert) = OwnedCert::from_der(der)
        && cert.view().not_before.unix_duration() <= now
        && now <= cert.view().not_after.unix_duration()
        && cert.issuer_constraints().is_some()
        && !candidates.contains(&cert)
    {
        candidates.push(cert);
    }
}

/// A signature-linked path. It can stop at an intermediate, and even a
/// complete path is untrusted until a relying party applies its own policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerPath {
    certificates: Vec<OwnedCert>,
    reaches_root: bool,
}

impl IssuerPath {
    /// Borrow the linked certificates in leaf-to-root order, excluding the leaf.
    #[must_use]
    pub fn certificates(&self) -> &[OwnedCert] {
        &self.certificates
    }

    /// Separate the last self-signed CA from its intermediates.
    #[must_use]
    pub fn complete(&self) -> Option<(&OwnedCert, &[OwnedCert])> {
        if self.reaches_root {
            self.certificates.split_last()
        } else {
            None
        }
    }

    /// Consume the path for presentation as independent PKCS#11 objects.
    #[must_use]
    pub fn into_certificates(self) -> Vec<OwnedCert> {
        self.certificates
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
    // A mismatched AKI must never let a self-signed certificate appear
    // below another root and be published as an intermediate.
    cert.subject.semantically_eq(cert.issuer) && cert.verify_signed_by(cert).is_ok()
}

impl IssuerPath {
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
    #[must_use]
    pub fn select(leaf: &OwnedCert, candidates: &[OwnedCert]) -> Self {
        Self::prefer(leaf, candidates, &[])
    }

    // A second bounded search can run out of steps before rediscovering
    // the original chain. Keep the higher-ranked result across both searches.
    fn better_of(self, fallback: Self, preferred: &[OwnedCert]) -> Self {
        let rank = |path: &Self| {
            (
                path.certificates.iter().any(|ca| preferred.contains(ca)),
                path.reaches_root,
                path.certificates.len(),
            )
        };
        if rank(&fallback) > rank(&self) {
            fallback
        } else {
            self
        }
    }

    // Preference is separate from proof. Only the publisher can grant
    // trust, and only for an exact match to its authenticated list.
    fn prefer(leaf: &OwnedCert, candidates: &[OwnedCert], preferred: &[OwnedCert]) -> Self {
        struct SearchState<'a> {
            preferred: &'a [OwnedCert],
            best_preferred: bool,
            best_indices: Vec<usize>,
            best_reaches_root: bool,
            steps: usize,
        }

        fn dfs(
            leaf: &OwnedCert,
            current: Certificate<'_>,
            candidates: &[OwnedCert],
            path: &mut Vec<usize>,
            subordinate_cas: u32,
            state: &mut SearchState<'_>,
        ) {
            if state.steps >= MAX_CA_CHAIN_SEARCH_STEPS {
                return;
            }
            state.steps = state.steps.saturating_add(1);

            let reached_root = !path.is_empty() && is_self_signed_ca(current);
            let preferred = path.iter().any(|&index| {
                candidates
                    .get(index)
                    .is_some_and(|cert| state.preferred.contains(cert))
            });
            let better = if preferred != state.best_preferred {
                preferred
            } else if reached_root != state.best_reaches_root {
                reached_root
            } else {
                path.len() > state.best_indices.len()
            };
            if better {
                state.best_indices.clone_from(path);
                state.best_preferred = preferred;
                state.best_reaches_root = reached_root;
            }
            if reached_root || path.len() >= MAX_CA_CERTS {
                return;
            }

            for (index, candidate) in candidates.iter().enumerate() {
                if candidate == leaf || path.contains(&index) {
                    continue;
                }
                let Some(constraints) = candidate.issuer_constraints() else {
                    continue;
                };
                if constraints
                    .path_len
                    .is_some_and(|limit| subordinate_cas > limit)
                {
                    continue;
                }
                let cand_view = candidate.view();
                if is_verified_issuer(current, cand_view) {
                    path.push(index);
                    // RFC 5280 section 6.1.4 excludes self-issued rollover CAs.
                    let below = subordinate_cas.saturating_add(u32::from(
                        !cand_view.subject.semantically_eq(cand_view.issuer),
                    ));
                    dfs(leaf, cand_view, candidates, path, below, state);
                    path.pop();
                }
            }
        }

        // Preserve the first occurrence. Duplicate sibling branches must
        // not spend the finite search budget before a cross-signed path.
        let mut unique = Vec::new();
        for candidate in candidates {
            if !unique.contains(candidate) {
                unique.push(candidate.clone());
            }
        }
        let candidates = unique.as_slice();
        let mut path = Vec::new();
        let mut state = SearchState {
            preferred,
            best_preferred: false,
            best_indices: Vec::new(),
            best_reaches_root: false,
            steps: 0,
        };
        dfs(leaf, leaf.view(), candidates, &mut path, 0, &mut state);
        let certificates = state
            .best_indices
            .into_iter()
            .filter_map(|index| candidates.get(index).cloned())
            .collect();
        Self {
            certificates,
            reaches_root: state.best_reaches_root,
        }
    }
}

#[cfg(test)]
mod tests;
