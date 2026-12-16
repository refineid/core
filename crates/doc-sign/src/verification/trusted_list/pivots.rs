// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Pivot LOTL chain verification for rotating Commission signing keys
//! (`ETSI TS 119 612`).

use super::super::xml::XmlDocument;
use super::constants::{
    ELEMENT_SCHEME_INFORMATION, ELEMENT_SCHEME_INFORMATION_URI, ELEMENT_TRUST_SERVICE_STATUS_LIST,
    ELEMENT_URI, MAX_LIST_BYTES, MAX_PIVOTS, NAMESPACE_TSL, PIVOT_XML_SUFFIX,
};
use super::error::{ListType, TrustedListError};
use super::list::TrustedList;
use crate::uri::{Scheme, Uri};
use refineid_cms::x509::{DateTime, OwnedCert};

/// Candidate pivot LOTL URLs listed in `SchemeInformationURI` of an
/// unverified LOTL document. Only HTTPS XML URLs on the exact same
/// origin (host and port) as `lotl_location` are accepted, bounded by
/// [`MAX_PIVOTS`] and deduplicated in document order (newest first in
/// the Commission's LOTL).
fn candidate_pivot_locations(bytes: &[u8], lotl_location: &Uri) -> Vec<Uri> {
    if bytes.len() > MAX_LIST_BYTES {
        return Vec::new();
    }
    let Ok(document) = XmlDocument::parse(bytes.to_vec()) else {
        return Vec::new();
    };
    let root = document.root();
    if !root.is(NAMESPACE_TSL, ELEMENT_TRUST_SERVICE_STATUS_LIST) {
        return Vec::new();
    }
    let Some(scheme) = root.child(NAMESPACE_TSL, ELEMENT_SCHEME_INFORMATION) else {
        return Vec::new();
    };
    let mut pivots = Vec::new();
    for entry in scheme
        .child(NAMESPACE_TSL, ELEMENT_SCHEME_INFORMATION_URI)
        .into_iter()
        .flat_map(|uris| uris.children_named(NAMESPACE_TSL, ELEMENT_URI))
    {
        if pivots.len() >= MAX_PIVOTS {
            break;
        }
        let Ok(uri) = Uri::parse(entry.text().trim().to_owned()) else {
            continue;
        };
        if uri.scheme() != Scheme::Https
            || uri.host() != lotl_location.host()
            || uri.port() != lotl_location.port()
            || !uri.path().to_string().ends_with(PIVOT_XML_SUFFIX)
            || uri == *lotl_location
            || pivots.contains(&uri)
        {
            continue;
        }
        pivots.push(uri);
    }
    pivots
}

/// One cryptographically verified pivot LOTL walked while advancing
/// LOTL signers from the pinned Commission certificates.
pub(crate) struct VerifiedPivot {
    /// Where the pivot was fetched from.
    pub(crate) location: Uri,
    /// The pivot's `NextUpdate` field, carried into cache metadata.
    pub(crate) next_update: Option<DateTime>,
    /// The signed XML bytes of the pivot for offline re-verification.
    pub(crate) bytes: Vec<u8>,
}

/// Verify a list of the lists directly under `lotl_signers`, or walk
/// the ETSI TS 119 612 pivot LOTL chain forward from `lotl_signers`
/// when the LOTL signer has rotated.
///
/// Every pivot in the chain must verify cryptographically under the
/// previous step's self-pointer signers and carry a strictly increasing
/// `TSLSequenceNumber`. Historical pivots are not checked for
/// `NextUpdate`, because archived pivots are expected to be past their
/// original schedule.
pub(crate) fn read_lotl_with_pivots(
    lotl: Vec<u8>,
    lotl_signers: &[OwnedCert],
    lotl_location: &Uri,
    mut fetch: impl FnMut(&Uri) -> Option<Vec<u8>>,
) -> Result<(TrustedList, Vec<VerifiedPivot>), TrustedListError> {
    match TrustedList::read(lotl.clone(), lotl_signers) {
        Ok(list) => {
            if list.list_type() != ListType::EuListOfTheLists {
                return Err(TrustedListError::NotListOfTheLists);
            }
            return Ok((list, Vec::new()));
        }
        Err(TrustedListError::SignerNotEntitled) => {}
        Err(error) => return Err(error),
    }

    let candidates = candidate_pivot_locations(&lotl, lotl_location);
    if candidates.is_empty() {
        return Err(TrustedListError::SignerNotEntitled);
    }

    // Walk newest-to-oldest until one pivot verifies directly under
    // `lotl_signers`, stacking newer pivots to verify on the way back.
    let mut pending_newer: Vec<(Uri, Vec<u8>)> = Vec::new();
    let mut anchor: Option<(Uri, Vec<u8>, TrustedList)> = None;
    for location in candidates {
        let Some(bytes) = fetch(&location) else {
            continue;
        };
        match TrustedList::read(bytes.clone(), lotl_signers) {
            Ok(pivot) if pivot.list_type() == ListType::EuListOfTheLists => {
                anchor = Some((location, bytes, pivot));
                break;
            }
            Err(TrustedListError::SignerNotEntitled) => {
                pending_newer.push((location, bytes));
            }
            _ => {}
        }
    }

    let Some((anchor_location, anchor_bytes, anchor_pivot)) = anchor else {
        return Err(TrustedListError::SignerNotEntitled);
    };
    let mut current_signers = anchor_pivot.self_pointer_signers();
    if current_signers.is_empty() {
        return Err(TrustedListError::SignerNotEntitled);
    }
    let mut prev_sequence = anchor_pivot.sequence_number();
    let mut used_pivots = vec![VerifiedPivot {
        location: anchor_location,
        next_update: anchor_pivot.next_update(),
        bytes: anchor_bytes,
    }];

    while let Some((location, bytes)) = pending_newer.pop() {
        let Ok(pivot) = TrustedList::read(bytes.clone(), &current_signers) else {
            continue;
        };
        if pivot.list_type() != ListType::EuListOfTheLists
            || pivot.sequence_number() <= prev_sequence
        {
            continue;
        }
        let next_signers = pivot.self_pointer_signers();
        if next_signers.is_empty() {
            continue;
        }
        current_signers = next_signers;
        prev_sequence = pivot.sequence_number();
        used_pivots.push(VerifiedPivot {
            location,
            next_update: pivot.next_update(),
            bytes,
        });
    }

    let list = TrustedList::read(lotl, &current_signers)?;
    if list.list_type() != ListType::EuListOfTheLists {
        return Err(TrustedListError::NotListOfTheLists);
    }
    if list.sequence_number() <= prev_sequence {
        return Err(TrustedListError::Rollback);
    }
    Ok((list, used_pivots))
}
