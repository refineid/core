// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public authentication material and on-card issuer discovery for one FINEID
//! insertion. A directory entry locates a candidate. It never grants trust.

#[cfg(feature = "pcsc")]
use super::{AuthenticationCertificate, AuthenticationFile, AuthenticationLeaf};
use refineid_apdu::{Aid, CardTransport, FileId};
use refineid_cms::x509::{Certificate, OwnedCert};
use refineid_pkcs15::{CertSlot, ObjectClass, PKCS15_AID, Pkcs15Error, Pkcs15Ops as _};

#[cfg(feature = "pcsc")]
mod remote;

/// Maximum number of CA certificates in a presentation path.
pub const MAX_CA_CERTS: usize = 16;
/// Cap exploration of cross-signed graphs independently of depth.
const MAX_CA_CHAIN_SEARCH_STEPS: usize = 64;
/// Limit public directory reads on untrusted cards, including duplicate entries.
const DIRECTORY_LIMIT: usize = 4;
/// Limit certificate reads across both CA classes.
const CERTIFICATE_LIMIT: usize = 12;

/// FINEID certificate slot that holds an end-entity leaf certificate.
///
/// Distinguishes leaf slots from on-card CA files (`CertSlot::RootCa`,
/// `CertSlot::IssuingCaEcc`) so [`IssuerPath::discover`] skips only the leaf
/// EF when scanning untrusted PKCS#15 certificate directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafSlot {
    /// Primary authentication certificate (`EF.4331`).
    Authentication,
    /// Alternate authentication certificate (`EF.4333`).
    AuthenticationAlt,
    /// Primary qualified-signature certificate (`EF.4332`).
    Signature,
    /// Alternate qualified-signature certificate (`EF.4335`).
    SignatureAlt,
}

/// Distinguish a file lookup failure from a malformed certificate.
/// Failure to validate a returned certificate must never select another key.
#[derive(Debug)]
pub enum LeafReadError<E> {
    /// The file could not be read.
    File(Pkcs15Error<E>),
    /// The returned object is not a supported X.509 certificate.
    InvalidCertificate,
}

impl LeafSlot {
    /// Read and refine exactly this certificate on an existing transaction.
    /// No role fallback, credential probe or second connection.
    ///
    /// # Errors
    /// Returns the file failure or rejects a malformed certificate.
    pub fn read<T: CardTransport>(
        self,
        card: &mut T,
    ) -> Result<OwnedCert, LeafReadError<T::Error>> {
        let file = card
            .read_certificate(self.cert_slot())
            .map_err(LeafReadError::File)?;
        OwnedCert::from_der(file.as_bytes()).map_err(|_| LeafReadError::InvalidCertificate)
    }

    /// Underlying PKCS#15 certificate slot for this leaf file.
    #[must_use]
    pub const fn cert_slot(self) -> CertSlot {
        match self {
            Self::Authentication => CertSlot::Authentication,
            Self::AuthenticationAlt => CertSlot::AuthenticationAlt,
            Self::Signature => CertSlot::Signature,
            Self::SignatureAlt => CertSlot::SignatureAlt,
        }
    }

    const fn fid(self) -> FileId {
        self.cert_slot().fid()
    }
}

/// The offered leaf and the path selected for it, never a trust decision.
#[cfg(feature = "pcsc")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertBundle {
    leaf: AuthenticationLeaf,
    path: IssuerPath,
}

#[cfg(feature = "pcsc")]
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

#[cfg(feature = "pcsc")]
impl AuthenticationCertificate {
    /// Resolve public FINEID issuers in the same read session as this offer.
    /// Additional candidates remain the caller's responsibility for trust.
    ///
    /// # Errors
    /// Returns `Err` when on-card discovery encounters a fatal transport or
    /// outcome error (`Pkcs15Error::Outcome` or `Pkcs15Error::Transport`).
    pub fn into_bundle<T: CardTransport>(
        self,
        card: &mut T,
        additional: &[OwnedCert],
    ) -> Result<CertBundle, Pkcs15Error<T::Error>> {
        let leaf_slot = match self.file {
            AuthenticationFile::Primary => LeafSlot::Authentication,
            AuthenticationFile::Alternate => LeafSlot::AuthenticationAlt,
        };
        let path = IssuerPath::discover(card, self.certificate(), leaf_slot, additional)?;
        Ok(CertBundle {
            leaf: self.certificate,
            path,
        })
    }
}

const fn is_fatal_transport_error<E>(error: &Pkcs15Error<E>) -> bool {
    matches!(error, Pkcs15Error::Outcome(_) | Pkcs15Error::Transport(_))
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
    /// Discover public FINEID issuers on `card` for `leaf` (read from
    /// `leaf_slot`) via `EF.ODF` / `EF.CDF` discovery, falling back to the
    /// fixed on-card CA files (`CertSlot::IssuingCaEcc`, `CertSlot::RootCa`)
    /// when directory discovery does not yield a complete preferred chain.
    ///
    /// Additional candidates (such as cached EU Trusted List CAs) remain the
    /// caller's responsibility for trust. Card-level status refusals and
    /// malformed optional files are skipped; fatal transport or outcome errors
    /// stop discovery immediately so callers never transmit further APDUs on a
    /// removed, timed-out, or desynchronized channel.
    ///
    /// Note: reading the fallback CA files selects the MF. Callers that keep
    /// sending PKCS#15 commands on `card` must re-select the PKCS#15
    /// application afterward.
    ///
    /// # Errors
    /// Returns `Err` on a fatal transport or outcome error from `card`.
    pub fn discover<T: CardTransport>(
        card: &mut T,
        leaf: &OwnedCert,
        leaf_slot: LeafSlot,
        additional: &[OwnedCert],
    ) -> Result<Self, Pkcs15Error<T::Error>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok();
        Self::discover_at(card, leaf, leaf_slot, additional, now)
    }

    pub(super) fn discover_at<T: CardTransport>(
        card: &mut T,
        leaf: &OwnedCert,
        leaf_slot: LeafSlot,
        additional: &[OwnedCert],
        now: Option<std::time::Duration>,
    ) -> Result<Self, Pkcs15Error<T::Error>> {
        // The issuer directory is untrusted. A relative, absolute or
        // sliced reference back to the admitted leaf is never an issuer.
        let leaf_file = leaf_slot.fid();
        let mut candidates = additional.to_vec();
        let mut files = Vec::new();
        if let Ok(aid) = Aid::from_slice(PKCS15_AID) {
            match card.read_object_directory(&aid) {
                Ok(odf) => {
                    let paths = [
                        ObjectClass::TrustedCertificates,
                        ObjectClass::UsefulCertificates,
                    ]
                    .into_iter()
                    .flat_map(|class| odf.plain_file_paths(class).unwrap_or_default())
                    .filter(|path| path.file() != leaf_file)
                    .take(DIRECTORY_LIMIT);
                    for path in paths {
                        if let Err(err) = card.select_pkcs15_application() {
                            if is_fatal_transport_error(&err) {
                                return Err(err);
                            }
                            break;
                        }
                        let directory = match card.read_certificate_directory_at(path) {
                            Ok(directory) => directory,
                            Err(err) if is_fatal_transport_error(&err) => return Err(err),
                            Err(_) => continue,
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
                Err(err) if is_fatal_transport_error(&err) => return Err(err),
                Err(_) => {}
            }
        }
        for file in files {
            if let Err(err) = card.select_pkcs15_application() {
                if is_fatal_transport_error(&err) {
                    return Err(err);
                }
                break;
            }
            match card.read_certificate_at(&file) {
                Ok(raw) => admit(&mut candidates, raw.as_bytes(), now),
                Err(err) if is_fatal_transport_error(&err) => return Err(err),
                Err(_) => {}
            }
        }
        let mut path = Self::prefer(leaf, &candidates, additional);
        if !path.reaches_root
            || (!additional.is_empty()
                && !path.certificates.iter().any(|ca| additional.contains(ca)))
        {
            // Some older cards lack a readable ODF or omit one of the CAs.
            let mut fixed = Vec::new();
            for slot in [CertSlot::IssuingCaEcc, CertSlot::RootCa] {
                match card.read_certificate(slot) {
                    Ok(raw) => admit(&mut fixed, raw.as_bytes(), now),
                    Err(err) if is_fatal_transport_error(&err) => return Err(err),
                    Err(_) => {}
                }
            }
            if !fixed.is_empty() {
                // Reserve a fresh search for the fallback branch. A dense
                // directory graph may have consumed the entire first budget.
                let mut reordered = additional.to_vec();
                reordered.extend(fixed);
                reordered.extend(candidates);
                let fallback = Self::prefer(leaf, &reordered, additional);
                path = path.better_of(fallback, additional);
            }
        }
        Ok(path)
    }

    /// Borrow the linked certificates in leaf-to-root order, excluding the leaf.
    #[must_use]
    pub fn certificates(&self) -> &[OwnedCert] {
        &self.certificates
    }

    /// Non-root intermediate CA certificates in leaf-to-root order.
    ///
    /// Excludes both the leaf and any terminating self-signed root so TLS
    /// presenters can send intermediates without sending a root anchor
    /// (RFC 8446 section 4.4.2; RFC 5246 section 7.4.2).
    #[must_use]
    pub fn intermediates(&self) -> &[OwnedCert] {
        match self.complete() {
            Some((_, intermediates)) => intermediates,
            None => &self.certificates,
        }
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

    /// Prefer a verified path through an independently approved issuer.
    /// Preference alone never grants trust. The caller must match the
    /// individual certificates against its current grants.
    #[must_use]
    pub fn prefer(leaf: &OwnedCert, candidates: &[OwnedCert], preferred: &[OwnedCert]) -> Self {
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
