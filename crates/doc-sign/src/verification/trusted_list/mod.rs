// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Reading the EU trusted lists (`ETSI TS 119 612`): the List of
//! Trusted Lists the European Commission publishes and the national
//! lists it points at, into the trust anchors a relying party takes
//! from them.
//!
//! [`TrustedList::read`] is the border for one list: its enveloped
//! `XAdES` signature must verify under a certificate the caller names
//! as entitled to sign it, and every field this crate consults is read
//! once into typed facts. [`TrustedLists::read`] applies it twice: to
//! the list of the lists under the Commission certificates the core
//! pins ([`crate::trust::LOTL_SIGNER_DER`]), then to each national list
//! under the certificates the list of the lists carries in its pointer.
//! Pointers are followed one level: a national list's own pointers are
//! read but never fetched. [`TrustAnchors::from_trusted_lists_at`] turns
//! the qualified certificate-issuing and time-stamping services of the
//! national lists into anchors granted for the periods their status
//! history grants.
//!
//! Fetching and caching are the shell's: [`TrustedLists::fetch`] reads
//! over the crate's HTTP transport ([`fetch_over_http`]), and returns
//! beside the lists one [`CachedList`] per list for the shell to store;
//! [`TrustedLists::from_cache`] reads the stored records back, verifying
//! every signature again. Nothing here writes a file.
//!
//! # Conformance
//!
//! - `ETSI TS 119 612` V2.3.1 clause 5.3.3: the list types
//!   `EUlistofthelists` and `EUgeneric`; clause 5.3.13: a pointer
//!   carries the location of another list, the digital identities of
//!   its signer and its type, territory and media type; clause 5.3.14
//!   and 5.3.15: issue time and next update, a list past its next
//!   update being expired; clause 5.5.1.1: the service types `CA/QC`
//!   and `TSA/QTST`; clause 5.5.3: a service's digital identity is its
//!   public key, represented by one or more certificates whose subject
//!   name and key are the trust anchor; clauses 5.5.4, 5.5.5, 5.5.10
//!   and 5.6: the current status with its starting time and the
//!   previous statuses with theirs; annex D.5.6: the status
//!   identifiers; annex J: the statuses a qualified certificate service
//!   held before Regulation (EU) No 910/2014 applied that became
//!   `granted` on 1 July 2016, and the time-stamping statuses that
//!   became `withdrawn`.
//! - `ETSI TS 119 612` V2.3.1 clause 5.7.1, annex A.1 and annex B.1: a
//!   list is signed `XAdES-B-B` with an enveloped signature whose
//!   reference to the list carries the enveloped-signature transform
//!   and a canonicalisation; the signer is authenticated by comparing
//!   its certificate with the ones published for the list, the
//!   Commission's in the Official Journal and a national operator's in
//!   the list of the lists.
//! - W3C XML Signature 1.1 sec.6.6.4: the enveloped-signature
//!   transform removes the `ds:Signature` holding the reference.

pub mod cache;
mod collection;
mod constants;
mod error;
mod list;
mod parse;
mod pivots;
mod service;
mod signature;

#[cfg(any(test, doc))]
use super::trust::TrustAnchors;

pub use collection::{CachedList, NationalList, TrustedLists, fetch_over_http, lotl_signers};
pub use constants::{
    LOTL_LOCATION, MAX_HISTORY, MAX_IDENTITY_CERTIFICATES, MAX_LIST_BYTES, MAX_PIVOTS,
    MAX_POINTER_SIGNERS, MAX_POINTERS, MAX_SERVICES,
};
pub use error::{ListBound, ListFailure, ListFormat, ListType, TrustedListError};
pub use list::{ListPointer, TrustedList, TslVersion};
pub use service::{ServiceStatus, ServiceType, StatusEntry, TrustService};

pub(crate) use pivots::read_lotl_with_pivots;

#[cfg(test)]
use constants::{
    SERVICE_TYPE_CA_QC, SERVICE_TYPE_TSA_QTST, STATUS_PREFIX, TRANSFORM_ENVELOPED_SIGNATURE,
    TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LIST_OF_THE_LISTS,
};
#[cfg(test)]
use service::directive_regime_end;

#[cfg(test)]
mod tests;
