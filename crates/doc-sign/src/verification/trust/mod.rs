// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Trust anchors, the validation evidence a document carries, and the
//! offline judgement of a certificate against both.
//!
//! [`TrustAnchors`] holds the certificates a relying party trusts, each
//! for one [`AnchorRole`] during the [`GrantedPeriod`]s its status was
//! granted. [`MaterialPool`] holds the certificates, OCSP responses and
//! CRLs gathered from a document and the anchors, each parsed once.
//! [`judge`] builds a path upward from a certificate through the pool
//! to an anchor of the requested role granted at the validation time,
//! and reads the revocation status of every certificate on that path
//! below the anchor from the pool's verified answers.
//!
//! # Conformance
//!
//! - `ETSI EN 319 102-1` V1.3.1 clause 5.2.6: a certificate is validated
//!   by a path to a trust anchor at the validation time, with the
//!   revocation status of every certificate on it.
//! - RFC 5280 sec.6.1: each step's issuer name equals the subject name
//!   above it, the signature verifies under the issuer key, every
//!   certificate below the anchor is valid at the validation time, and
//!   each issuer below the anchor is a CA (basicConstraints `cA`,
//!   `keyCertSign` when Key Usage is present, `pathLenConstraint`
//!   honoured). Name Constraints are not enforced, so an issuer
//!   carrying them is not used. A trust anchor is the anchor's subject
//!   name and public key (sec.6.1.1 (d)); its own validity and
//!   extensions are not consulted, its granted periods are.
//! - `ETSI EN 319 102-1` V1.3.1 clauses 5.2.5 and 5.6.2: a good answer
//!   counts when its window contains the validation time, or when it
//!   was issued at or after that time while the certificate was still
//!   valid. A verified revoked answer counts whatever its window, and
//!   carries its revocation time so the caller can weigh it against
//!   the proof of existence.
//! - RFC 5280 sec.5.3.1 and `ETSI EN 319 102-1` clause 5.6.2: a
//!   revocation for key, CA or attribute authority compromise says the
//!   key is compromised, not one certificate carrying it. [`judge`]
//!   therefore revokes every anchored path through a certificate
//!   carrying the same subject public key, cross-certificates under
//!   other issuers included, before ranking the paths
//!   ([`CompromisedKey`]).
//! - RFC 6960 sec.4.2.2.2: an OCSP answer counts only when its signer
//!   is the issuer or a responder the issuer delegated
//!   ([`VerifiedOcspResponse::verify`]).
//! - RFC 5280 sec.5: a CRL counts only when the issuer signed it
//!   ([`VerifiedCrl::verify`]).

mod anchors;
mod path;
mod pool;
mod revocation;
mod verdict;

pub use anchors::{AnchorError, AnchorRole, GrantedPeriod, TrustAnchor, TrustAnchors};
pub use pool::{MaterialPool, judge};
pub use verdict::{CertificationPath, ChainVerdict, CompromisedKey, Revocation, When};

pub(crate) use revocation::MAX_CLOCK_SKEW;
pub(crate) use verdict::graver;

#[cfg(doc)]
use crate::crl::VerifiedCrl;
#[cfg(doc)]
use crate::ocsp::VerifiedOcspResponse;

#[cfg(test)]
use path::{MAX_PATH_DEPTH, MAX_PATH_SEARCH_VERIFICATIONS, SearchBudget};
#[cfg(test)]
use pool::ResponderIndex;
#[cfg(test)]
use revocation::{MAX_REVOCATION_VERIFICATIONS, RevocationBudget};

#[cfg(test)]
mod tests;
