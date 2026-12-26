// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Gather the certificates and revocation answers a level-LT signature
//! carries.
//!
//! [`crate::validation::ValidationMaterial`] defines the shape; this
//! fills it. Doing so means going to the network -- following the
//! authority information access extension up the chain, and asking each
//! issuer's responder whether the certificate below it is still good --
//! which is why it lives here and not in the core.
//!
//! # Why it is worth the round trips
//!
//! Everything collected here is available to a verifier today, over the
//! same URLs. The point is that it will not always be. A FINEID
//! certificate is valid for five years and the responder answering for
//! it is a service someone operates; when either goes, a signature
//! without this material becomes uncheckable. Collecting it at signing
//! time freezes the evidence while it is still there to freeze.

mod collect;
mod extensions;
mod path;
mod provider;
mod revocation;
mod types;

pub(crate) use self::collect::check_certificate_path;
pub use self::collect::{
    check_path_reachable, collect_chains, collect_chains_with_candidates, verify_chain_to_anchor,
};
pub use self::types::{ChainAnchor, ChainStart, MaterialError, NoncePolicy, now_date_time};

pub(crate) use self::revocation::{check_crl, check_response};

#[cfg(test)]
use self::collect::{collect_chains_seeded_with, collect_chains_with};
#[cfg(test)]
use self::extensions::{enforce_non_anchor_extension_policy, path_extension_profile};
#[cfg(test)]
use self::path::{
    WalkGuard, enforce_path_length, validate_direct_issuer_for_path, validate_issuing_certificate,
    validate_non_anchor_extensions, verify_chain_with,
};
#[cfg(test)]
use self::provider::{Collection, EvidenceProvider, StatusEvidence, bounded_certificate_addresses};
#[cfg(test)]
use self::revocation::{check_crl_times, check_ocsp_times};
#[cfg(test)]
use self::types::MAX_DEPTH;
#[cfg(test)]
use crate::crl::CrlReason;
#[cfg(test)]
use crate::ocsp;
#[cfg(test)]
use crate::validation::ValidationMaterial;

#[cfg(test)]
mod tests;
