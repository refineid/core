// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public configuration, error types, and bounded operational constants
//! for LT validation-material collection.

use crate::crl::CrlReason;
use refineid_cms::x509::DateTime;

/// Current time as a lib-core `DateTime`, via the Unix epoch.
///
/// Ported from the sibling client's `card_check::now_date_time`.
/// A clock before the epoch (or a conversion failure) yields
/// `INFINITY` rather than a wrong signing time.
#[must_use]
pub fn now_date_time() -> DateTime {
    use core::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    DateTime::from_unix_duration(Duration::from_secs(secs)).unwrap_or(DateTime::INFINITY)
}

/// Cap on a fetched certificate or OCSP response.
pub(super) const MAX_FETCH_BYTES: usize = 64 * 1024;

/// Maximum age of an OCSP answer whose responder omitted `nextUpdate`.
///
/// RFC 6960 leaves that bound to the relying party. Seven days keeps
/// pre-produced responses usable without turning an unbounded answer
/// into permanent archival evidence.
pub(super) const MAX_OCSP_AGE_WITHOUT_NEXT_UPDATE: core::time::Duration =
    core::time::Duration::from_hours(168);

/// Cap on a fetched revocation list.
///
/// Larger than the certificate cap because a list is not one answer but
/// every answer the issuer has ever had to give. The timestamp
/// authorities' lists run to a few hundred bytes; a public CA's can run
/// to megabytes, and a signature is not improved by carrying one.
pub(super) const MAX_CRL_BYTES: usize = 1024 * 1024;

/// How far up the chain to walk before giving up.
///
/// A real chain is three or four links. A longer one is a loop or a
/// misconfiguration, and following it forever helps nobody.
pub(super) const MAX_DEPTH: usize = 8;

/// Maximum distinct endpoints accepted from one certificate extension.
///
/// AIA and CRL locations are certificate-controlled input. Three leaves
/// room for redundant responders without allowing one certificate to turn
/// a signing operation into an unbounded sequence of network timeouts.
pub(super) const MAX_CERTIFICATE_ADDRESSES: usize = 3;

/// What went wrong while collecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaterialError {
    /// No certificate chain was supplied, so no LT material could be
    /// authenticated.
    NoChain,
    /// A chain supplied no explicit policy-approved trust anchor.
    NoTrustAnchor,
    /// A certificate in the path was malformed, expired, premature,
    /// or otherwise unusable in its path role.
    Certificate(String),
    /// A child-to-issuer link did not satisfy X.509 name, signature,
    /// CA, key-usage, or time requirements.
    InvalidIssuer(String),
    /// Nothing above the signer could be fetched, so there is no chain
    /// to embed and no issuer to ask about revocation.
    NoIssuer(String),
    /// A certificate appeared twice in one path before an approved
    /// anchor was reached.
    ChainCycle,
    /// The bounded path length was exhausted before an approved anchor
    /// was reached.
    ChainTooDeep,
    /// The OS random source failed, so no nonce could be drawn.
    ///
    /// Fail closed rather than send a nonce-less request: a responder's
    /// answer to that is replayable, and an old "good" replayed into a
    /// long-term signature is exactly the thing LT exists to prevent.
    Rng(String),
    /// A responder was unreachable, or its answer did not hold up.
    Revocation(String),
    /// A verified answer says a certificate on the path is revoked.
    ///
    /// Not a failure of the machinery: the answer arrived, was checked,
    /// and says the key should no longer be used. Embedding it would
    /// build a long-term signature whose own evidence refutes it. Of
    /// several revoked certificates on a path the gravest is reported:
    /// a compromise before any other reason, then the earliest
    /// (the same rule as [`crate::verification::Revocation`]).
    Revoked {
        /// The revocation time the answer states.
        revoked_at: DateTime,
        /// The `CRLReason` the answer states, when it states one
        /// (RFC 5280 sec.5.3.1).
        reason: Option<CrlReason>,
        /// Where the answer came from and what it said.
        detail: String,
    },
}

impl core::fmt::Display for MaterialError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoChain => f.write_str("no certificate chain supplied"),
            Self::NoTrustAnchor => f.write_str("no approved trust anchor supplied"),
            Self::Certificate(detail) => write!(f, "certificate: {detail}"),
            Self::InvalidIssuer(detail) => write!(f, "invalid issuer: {detail}"),
            Self::NoIssuer(detail) => write!(f, "no issuer certificate: {detail}"),
            Self::ChainCycle => f.write_str("certificate chain contains a cycle"),
            Self::ChainTooDeep => f.write_str("certificate chain exceeds the depth limit"),
            Self::Rng(detail) => write!(f, "no random nonce: {detail}"),
            Self::Revocation(detail) => write!(f, "revocation: {detail}"),
            Self::Revoked { detail, .. } => write!(f, "certificate revoked: {detail}"),
        }
    }
}

impl core::error::Error for MaterialError {}

/// Whether an OCSP responder must echo the request nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoncePolicy {
    /// Require an exact nonce echo. Appropriate for the live card
    /// signer's certificate.
    RequireEcho,
    /// Accept a signed, current pre-produced answer that omits the
    /// nonce. Appropriate only when a caller's policy permits it.
    AllowMissingEcho,
}

/// Where a certificate path may stop.
#[derive(Debug, Clone, Copy)]
pub enum ChainAnchor<'a> {
    /// At one of these exact DER certificates, approved by policy for
    /// the path's role.
    Approved(&'a [&'a [u8]]),
}

impl<'a> ChainAnchor<'a> {
    /// The exact certificates a path may stop at.
    pub(super) const fn anchor_ders(self) -> &'a [&'a [u8]] {
        match self {
            Self::Approved(anchors) => anchors,
        }
    }
}

/// One independently authenticated certificate path to preserve.
///
/// A signer path and every timestamp path get separate starts so each
/// can carry the policy anchors that authorize that exact role. In
/// particular, a public `WebPKI` root is not evidence that a timestamp
/// service is qualified.
#[derive(Debug, Clone)]
pub struct ChainStart<'a> {
    /// Certificate at which path construction begins.
    pub leaf: refineid_cms::x509::OwnedCert,
    /// Authenticated instant at which the path must be valid: signing
    /// time for the card signer, timestamp `genTime` for a TSA.
    pub reference_time: DateTime,
    /// Where this path is allowed to stop.
    pub anchor: ChainAnchor<'a>,
    /// Freshness rule for the path's OCSP requests.
    pub nonce_policy: NoncePolicy,
    /// Whether the leaf itself belongs in the output store. The card
    /// signer is already carried by the primary signature; a TSA leaf
    /// may need to be copied into a format-specific validation store.
    pub include_leaf: bool,
    /// Whether the exact approved terminal certificate belongs in the
    /// output store. A card root can be omitted because it is already a
    /// local trust decision; a TSA path's anchor must travel with the
    /// path so an offline validator can reconstruct it.
    pub include_anchor: bool,
}
