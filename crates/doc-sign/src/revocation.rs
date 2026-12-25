// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Revocation orchestration: tie a parsed [`crate::x509::Certificate`]
//! to a parsed [`crate::crl::Crl`] or [`crate::ocsp::OcspResponse`]
//! and surface a single [`RevocationStatus`].
//!
//! Scope is deliberately narrow:
//!
//! - **Signature verification is not done here.** Callers must
//!   verify the CRL / OCSP response signature against a trusted
//!   issuer cert *before* calling in. A bare-bones "look up the
//!   serial" path with no signature check is exactly how MITM
//!   attacks succeed; this module makes that contract explicit
//!   instead of pretending it doesn't exist.
//! - **Time-validity is checked relative to an
//!   [`crate::x509::DateTime`] supplied by the caller**, not via
//!   any system clock. lib-core stays I/O-free; the binding to
//!   `SystemTime` (or whatever clock the use case needs) lives
//!   one layer up.
//!
//! The module ships in full; the card-status subcommand that
//! consumes it is queued.

use crate::crl::VerifiedCrl;
use crate::ocsp::{CertStatus, VerifiedOcspResponse};
use crate::x509_ext::CertificateExt;
use refineid_cms::x509::{Certificate, DateTime};

/// Result of a single revocation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationStatus {
    /// Cert is on neither the CRL nor an OCSP `revoked` reply.
    Good,
    /// The supplied revocation source doesn't apply to this
    /// cert:
    ///
    /// - CRL: the CRL's issuer DN doesn't match `cert.issuer`.
    /// - OCSP: top-level status was not `successful`, the response
    ///   body wasn't a basic OCSP response, or no
    ///   `SingleResponse` for the target serial was present.
    ///
    /// The typed [`InapplicableReason`] surfaces which case fired.
    Inapplicable(InapplicableReason),
    /// Cert is revoked. `at` and `reason` come straight from the
    /// CRL entry or OCSP `RevokedInfo`.
    Revoked {
        /// `revocationDate` from the CRL entry per RFC 5280
        /// §5.3.1, or OCSP `revocationTime` per RFC 6960
        /// §4.2.2.2.
        at: DateTime,
        /// `CRLReason`, when supplied. `None` means the issuer
        /// didn't include a reason.
        reason: Option<crate::crl::CrlReason>,
    },
    /// The supplied revocation source is stale: `now > nextUpdate`.
    Stale,
    /// The supplied revocation source is not yet valid: its
    /// `thisUpdate` is after `now`, so it is no evidence about `now`
    /// (RFC 5280 sec.5.1.2.4, RFC 6960 sec.4.2.2.1).
    NotYetValid,
    /// CRL or OCSP responder reported the cert as unknown.
    /// (For CRL this is impossible -- only OCSP has a "not on
    /// our books" status.)
    Unknown,
}

/// Why a supplied revocation source did not apply to the cert under
/// check.
///
/// The closed set of [`RevocationStatus::Inapplicable`] cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InapplicableReason {
    /// CRL path: the CRL's `issuer` DN does not match the cert's
    /// `issuer`, so this CRL says nothing about this cert.
    CrlIssuerMismatch,
    /// OCSP path: the verified response carried no `SingleResponse`
    /// for the target serial.
    OcspNoEntryForSerial,
}

impl core::fmt::Display for InapplicableReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match *self {
            Self::CrlIssuerMismatch => "CRL issuer DN mismatch",
            Self::OcspNoEntryForSerial => "OCSP response had no entry for serial",
        };
        f.write_str(text)
    }
}

/// Check a cert against a **verified** CRL.
///
/// Takes a [`VerifiedCrl`], not a raw parsed CRL: the type makes it
/// impossible to consult a revocation list without having verified
/// the CRL signature first (trust by construction).
///
/// Returns [`RevocationStatus::Inapplicable`] when the CRL was
/// issued by a different issuer than the cert,
/// [`RevocationStatus::NotYetValid`] when `now < crl.thisUpdate`,
/// [`RevocationStatus::Stale`] when `now > crl.nextUpdate`, and
/// otherwise `Good` / `Revoked`. A [`crate::crl::Crl`] is a complete
/// list, so absence from it is `Good`.
#[inline]
#[must_use]
pub fn check_against_crl(
    cert: Certificate<'_>,
    crl: &VerifiedCrl<'_>,
    now: DateTime,
) -> RevocationStatus {
    let crl = crl.as_crl();
    if crl.issuer != cert.issuer {
        return RevocationStatus::Inapplicable(InapplicableReason::CrlIssuerMismatch);
    }
    if now < crl.this_update {
        return RevocationStatus::NotYetValid;
    }
    if let Some(next) = crl.next_update
        && now > next
    {
        return RevocationStatus::Stale;
    }
    crl.find_serial(&cert.serial())
        .map_or(RevocationStatus::Good, |entry| RevocationStatus::Revoked {
            at: entry.revocation_date,
            reason: entry.reason,
        })
}

/// Check a cert against a **verified** basic OCSP response.
///
/// Takes a [`VerifiedOcspResponse`], not a raw parsed response: the
/// type makes it impossible to read a revocation status without
/// having verified the responder signature first (trust by
/// construction). The top-level `successful` / basic-OCSP checks
/// happen earlier, where the response is verified -- a
/// `VerifiedOcspResponse` only exists for a successful, basic reply.
///
/// Returns [`RevocationStatus::Inapplicable`] when no
/// `SingleResponse` matches the target serial,
/// [`RevocationStatus::NotYetValid`] when `now` is before the
/// matching `SingleResponse`'s `thisUpdate`, and
/// [`RevocationStatus::Stale`] when `now > nextUpdate` of the
/// matching `SingleResponse` (if `nextUpdate` is present).
#[inline]
#[must_use]
pub fn check_against_ocsp_response(
    cert: Certificate<'_>,
    response: &VerifiedOcspResponse<'_>,
    now: DateTime,
) -> RevocationStatus {
    let Some(single) = response.response_for(cert) else {
        return RevocationStatus::Inapplicable(InapplicableReason::OcspNoEntryForSerial);
    };
    if now < single.this_update {
        return RevocationStatus::NotYetValid;
    }
    if let Some(next) = single.next_update
        && now > next
    {
        return RevocationStatus::Stale;
    }
    match single.status {
        CertStatus::Good => RevocationStatus::Good,
        CertStatus::Revoked { revoked_at, reason } => RevocationStatus::Revoked {
            at: revoked_at,
            reason,
        },
        CertStatus::Unknown => RevocationStatus::Unknown,
    }
}

/// Which source produced a revocation verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationSource {
    /// An OCSP responder reply (RFC 6960).
    Ocsp,
    /// A certificate revocation list (RFC 5280).
    Crl,
}

/// A signature-verified, timestamped revocation verdict for one
/// certificate.
///
/// Trust by construction: built only from a [`VerifiedOcspResponse`]
/// / [`VerifiedCrl`], so the verdict is signature-checked, never a
/// forgeable read. Carries when it was obtained (`checked_at`) and
/// the source's `nextUpdate` (`valid_until`) so a consumer can tell
/// fresh from stale. The inner value of the card object's
/// `Option<RevocationEvidence>` slot. See
/// `doc/security/revocation-cache.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationEvidence {
    /// The verified verdict.
    status: RevocationStatus,
    /// Which source produced it.
    source: RevocationSource,
    /// Time the check was performed.
    checked_at: DateTime,
    /// Source `nextUpdate`, when present -- the freshness window.
    valid_until: Option<DateTime>,
}

impl RevocationEvidence {
    /// Build evidence from a verified OCSP response: the verdict plus
    /// the matching `SingleResponse`'s `nextUpdate`. `now` is the
    /// time of the check.
    #[must_use]
    pub fn from_ocsp(
        cert: Certificate<'_>,
        verified: &VerifiedOcspResponse<'_>,
        now: DateTime,
    ) -> Self {
        let status = check_against_ocsp_response(cert, verified, now);
        let valid_until = verified
            .response_for(cert)
            .and_then(|response| response.next_update);
        Self {
            status,
            source: RevocationSource::Ocsp,
            checked_at: now,
            valid_until,
        }
    }

    /// Build evidence from a verified CRL: the verdict plus the CRL's
    /// `nextUpdate`.
    #[must_use]
    pub fn from_crl(cert: Certificate<'_>, verified: &VerifiedCrl<'_>, now: DateTime) -> Self {
        Self {
            status: check_against_crl(cert, verified, now),
            source: RevocationSource::Crl,
            checked_at: now,
            valid_until: verified.as_crl().next_update,
        }
    }

    /// The verified revocation verdict.
    #[must_use]
    pub const fn status(&self) -> RevocationStatus {
        self.status
    }

    /// Which source produced the verdict.
    #[must_use]
    pub const fn source(&self) -> RevocationSource {
        self.source
    }

    /// When the check was performed.
    #[must_use]
    pub const fn checked_at(&self) -> DateTime {
        self.checked_at
    }

    /// `true` while still inside the validity window
    /// (`now <= nextUpdate`). Evidence with no `nextUpdate` is never
    /// considered fresh beyond the check itself -- a non-revoked
    /// verdict without a window must be re-obtained.
    #[must_use]
    pub fn is_fresh(&self, now: DateTime) -> bool {
        self.valid_until
            .is_some_and(|valid_until| now <= valid_until)
    }
}

/// In-memory revocation-evidence cache, keyed by `(issuer DN, serial)`.
///
/// **In-memory only -- never persisted.** An on-disk cache would
/// create the persistent trace `doc/observability.md` forbids ("a
/// successful Suomi.fi login leaves no persistent trace") and a
/// poisoning surface. It is a *passive* store: it performs no network
/// I/O and is populated only by an explicit [`insert`](Self::insert),
/// so it can never become a per-use beacon. Lookup is asymmetric: a
/// cached `Revoked` is sticky (a cert never un-revokes); every other
/// verdict is served only inside its validity window. See
/// `doc/security/revocation-cache.md`.
#[derive(Debug, Default)]
pub struct RevocationCache {
    /// Evidence keyed by the cert's owned (issuer, serial) identity.
    /// A plain `Vec` linear-scanned by [`CachedCertId`] equality
    /// rather than a `HashMap`: the key's halves are ASN.1 domain
    /// types (`x509_cert::name::Name` has no `Hash`), and a
    /// revocation cache only ever holds the few certs of one
    /// verification chain, so linear scan is not a cost.
    entries: Vec<CacheEntry>,
}

/// One cached (cert identity -> revocation evidence) association.
/// Named rather than a bare `(CachedCertId, RevocationEvidence)`
/// tuple because the cache hand-rolls its own scan, so the halves
/// are read by name here instead of by tuple position.
#[derive(Debug, Clone)]
struct CacheEntry {
    /// Identity of the cert this evidence is about.
    id: CachedCertId,
    /// The verified revocation verdict for that cert.
    evidence: RevocationEvidence,
}

/// Owned (issuer, serial) identity of a certificate -- the standard
/// RFC 5652 "issuer and serial number" pairing -- used as the
/// revocation-cache key. Owned (not the borrowed `Name<'a>` / serial
/// views) because the cache outlives any single [`Certificate`]
/// borrow, and built from ecosystem ASN.1 types so the key carries
/// its meaning rather than riding as anonymous bytes. Equality is
/// the structural DN/serial match used for chain building.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedCertId {
    /// Issuer Distinguished Name (owned, structurally parsed).
    issuer: x509_cert::name::Name,
    /// Certificate serial number.
    serial: crate::identity::CertSerial,
}

impl CachedCertId {
    /// Build the owned identity from `cert`'s borrowed issuer DN and
    /// serial. Fallible because materialising the borrowed issuer DN
    /// into an owned [`x509_cert::name::Name`] is a strict DER
    /// reparse; `None` when that reparse rejects the DN (a cert our
    /// lenient cert-parse accepted but x509-cert's strict `RDNSequence`
    /// decode does not). A `None` key simply means "do not cache this
    /// cert" -- the caller re-checks, so correctness never depends on
    /// the cache succeeding.
    fn for_cert(cert: Certificate<'_>) -> Option<Self> {
        use x509_cert::der::Decode as _;
        let issuer = x509_cert::name::Name::from_der(&cert.issuer.to_der()).ok()?;
        Some(Self {
            issuer,
            serial: cert.serial(),
        })
    }
}

impl RevocationCache {
    /// Store evidence for `cert`. A cached [`RevocationStatus::Revoked`]
    /// verdict is sticky: a subsequent non-revoked verdict never replaces
    /// it, and a second revocation replaces it only when earlier.
    /// Population is always explicit -- the cache never fetches anything
    /// itself. A cert whose issuer DN fails the strict key reparse is
    /// silently not cached (the cache key cannot be built, so the caller
    /// re-checks).
    pub fn insert(&mut self, cert: Certificate<'_>, evidence: RevocationEvidence) {
        let Some(id) = CachedCertId::for_cert(cert) else {
            return;
        };
        if let Some(slot) = self.entries.iter_mut().find(|entry| entry.id == id) {
            match (&slot.evidence.status, &evidence.status) {
                (
                    RevocationStatus::Revoked {
                        at: existing_at, ..
                    },
                    RevocationStatus::Revoked {
                        at: incoming_at, ..
                    },
                ) => {
                    if incoming_at < existing_at {
                        slot.evidence = evidence;
                    }
                }
                (RevocationStatus::Revoked { .. }, _) => {}
                _ => {
                    slot.evidence = evidence;
                }
            }
        } else {
            self.entries.push(CacheEntry { id, evidence });
        }
    }

    /// Look up usable evidence for `cert` at `now`. A cached `Revoked`
    /// is returned regardless of age (sticky); any other verdict only
    /// while still fresh. Returns `None` on a miss or a stale
    /// non-revoked entry, so the caller re-checks rather than trusting
    /// a stale `good`.
    #[must_use]
    pub fn get(&self, cert: Certificate<'_>, now: DateTime) -> Option<&RevocationEvidence> {
        let id = CachedCertId::for_cert(cert)?;
        let evidence = self
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| &entry.evidence)?;
        let usable =
            matches!(evidence.status, RevocationStatus::Revoked { .. }) || evidence.is_fresh(now);
        usable.then_some(evidence)
    }
}

#[cfg(test)]
mod tests;
