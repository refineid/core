// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Verified LOTL and national trusted list collections, HTTP fetching,
//! cached-record reconstruction, and trust-anchor derivation.

use super::super::trust::TrustAnchors;
use super::constants::{LOTL_LOCATION, MAX_LIST_BYTES};
use super::error::{ListFailure, ListType, TrustedListError};
use super::list::TrustedList;
use super::pivots::read_lotl_with_pivots;
use crate::http;
use crate::trust::LOTL_SIGNER_DER;
use crate::uri::Uri;
use refineid_cms::x509::{DateTime, OwnedCert};

/// One national list the list of the lists points at, read or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NationalList {
    /// The pointer's territory.
    territory: String,
    /// The pointer's location.
    location: Option<Uri>,
    /// The list, or why there is none.
    outcome: Result<TrustedList, ListFailure>,
}

impl NationalList {
    /// The pointer's territory.
    #[must_use]
    pub fn territory(&self) -> &str {
        &self.territory
    }

    /// The pointer's location.
    #[must_use]
    pub const fn location(&self) -> Option<&Uri> {
        self.location.as_ref()
    }

    /// The list, or why there is none.
    pub const fn outcome(&self) -> Result<&TrustedList, ListFailure> {
        match &self.outcome {
            Ok(list) => Ok(list),
            Err(failure) => Err(*failure),
        }
    }
}

/// One fetched list as the shell stores it: the bytes, when they were
/// fetched and when the list says it will be superseded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedList {
    /// Where the bytes were fetched from.
    location: Uri,
    /// When they were fetched.
    fetched_at: DateTime,
    /// The list's next update; `None` for a closed list.
    next_update: Option<DateTime>,
    /// The bytes, as fetched, for [`TrustedLists::from_cache`] to read
    /// and verify again.
    bytes: Vec<u8>,
}

impl CachedList {
    /// A record the shell reconstructs from its store.
    #[must_use]
    pub const fn new(
        location: Uri,
        fetched_at: DateTime,
        next_update: Option<DateTime>,
        bytes: Vec<u8>,
    ) -> Self {
        Self {
            location,
            fetched_at,
            next_update,
            bytes,
        }
    }

    /// Where the bytes were fetched from.
    #[must_use]
    pub const fn location(&self) -> &Uri {
        &self.location
    }

    /// When they were fetched.
    #[must_use]
    pub const fn fetched_at(&self) -> DateTime {
        self.fetched_at
    }

    /// The list's next update; `None` for a closed list.
    #[must_use]
    pub const fn next_update(&self) -> Option<DateTime> {
        self.next_update
    }

    /// The bytes, as fetched.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The list of the lists and the national lists it points at, each
/// verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedLists {
    /// The list of the lists.
    list_of_the_lists: TrustedList,
    /// Locations of any pivot LOTLs walked from the pinned Commission
    /// certificates to authenticate `list_of_the_lists`.
    pivot_locations: Vec<Uri>,
    /// One entry per pointer to a machine-processable national list,
    /// in the order the list of the lists carries them.
    national: Vec<NationalList>,
    /// When the lists were fetched.
    fetched_at: DateTime,
}

impl TrustedLists {
    /// Read the list of the lists from `lotl` under `lotl_signers`
    /// (walking ETSI TS 119 612 pivot LOTLs through `fetch` if the
    /// LOTL's signing key rotated beyond `lotl_signers`), then each
    /// national list it points at from the bytes `fetch` returns for
    /// the pointer's location, under the pointer's signers. Pointers to
    /// a human-readable form, to the list of the lists itself or to a
    /// list type this crate does not read are not followed for anchors;
    /// a national list's own pointers are never followed. Beside the
    /// lists, one [`CachedList`] per list that read (including any
    /// pivot LOTLs walked), for the shell to store.
    ///
    /// # Errors
    /// [`TrustedListError`] when the list of the lists does not read,
    /// or is not of the list-of-the-lists type. A national list that
    /// does not read is an entry with its [`ListFailure`], not an
    /// error.
    pub fn read(
        lotl: Vec<u8>,
        lotl_signers: &[OwnedCert],
        mut fetch: impl FnMut(&Uri) -> Option<Vec<u8>>,
        fetched_at: DateTime,
    ) -> Result<(Self, Vec<CachedList>), TrustedListError> {
        let lotl_location = lotl_location();
        let (list_of_the_lists, used_pivots) =
            read_lotl_with_pivots(lotl.clone(), lotl_signers, &lotl_location, &mut fetch)?;
        let pivot_locations: Vec<Uri> = used_pivots
            .iter()
            .map(|pivot| pivot.location.clone())
            .collect();
        let mut cache = Vec::new();
        cache.push(CachedList::new(
            lotl_location,
            fetched_at,
            list_of_the_lists.next_update(),
            lotl,
        ));
        for pivot in used_pivots {
            cache.push(CachedList::new(
                pivot.location,
                fetched_at,
                pivot.next_update,
                pivot.bytes,
            ));
        }
        let mut lists = Vec::new();
        for pointer in list_of_the_lists
            .pointers()
            .iter()
            .filter(|pointer| pointer.names_national_list())
        {
            let outcome = match pointer.location() {
                None => Err(ListFailure::NoLocation),
                Some(location) => match fetch(location) {
                    None => Err(ListFailure::NotFetched),
                    Some(bytes) => match TrustedList::read(bytes.clone(), pointer.signers()) {
                        Err(error) => Err(ListFailure::Unreadable(error)),
                        Ok(list) if list.list_type() != ListType::EuGeneric => {
                            Err(ListFailure::NotNational)
                        }
                        Ok(list) => {
                            cache.push(CachedList::new(
                                location.clone(),
                                fetched_at,
                                list.next_update(),
                                bytes,
                            ));
                            Ok(list)
                        }
                    },
                },
            };
            lists.push(NationalList {
                territory: pointer.territory().to_owned(),
                location: pointer.location().cloned(),
                outcome,
            });
        }
        Ok((
            Self {
                list_of_the_lists,
                pivot_locations,
                national: lists,
                fetched_at,
            },
            cache,
        ))
    }

    /// Fetch the list of the lists from [`LOTL_LOCATION`] and the
    /// national lists it points at over the crate's HTTP transport
    /// ([`fetch_over_http`]), and read them under the Commission
    /// certificates the core pins ([`lotl_signers`]).
    ///
    /// # Errors
    /// [`TrustedListError::NotFetched`] when the list of the lists does
    /// not arrive; otherwise as [`Self::read`].
    pub fn fetch(now: DateTime) -> Result<(Self, Vec<CachedList>), TrustedListError> {
        let lotl = fetch_over_http(&lotl_location()).ok_or(TrustedListError::NotFetched)?;
        Self::read(lotl, &lotl_signers(), fetch_over_http, now)
    }

    /// Read the lists back from the records a shell stored: the record
    /// at [`LOTL_LOCATION`] is the list of the lists, read under
    /// `lotl_signers` ([`lotl_signers`] for the Commission's), the
    /// others serve its pointers by location. Every signature is
    /// verified again; the lists count as fetched at the oldest
    /// record's time.
    ///
    /// # Errors
    /// [`TrustedListError::NotFetched`] without a record for the list
    /// of the lists; otherwise as [`Self::read`].
    pub fn from_cache(
        records: &[CachedList],
        lotl_signers: &[OwnedCert],
    ) -> Result<Self, TrustedListError> {
        let lotl_location = lotl_location();
        // If duplicate records for a location exist, prefer the newest
        // `fetched_at` so a stale duplicate cannot shadow a newer list.
        let latest_for = |location: &Uri| {
            records
                .iter()
                .filter(|record| record.location == *location)
                .max_by_key(|record| record.fetched_at)
        };
        let lotl = latest_for(&lotl_location).ok_or(TrustedListError::NotFetched)?;
        let fetched_at = records
            .iter()
            .map(|record| record.fetched_at)
            .min()
            .unwrap_or(lotl.fetched_at);
        let (lists, _records) = Self::read(
            lotl.bytes.clone(),
            lotl_signers,
            |location| latest_for(location).map(|record| record.bytes.clone()),
            fetched_at,
        )?;
        Ok(lists)
    }

    /// The list of the lists.
    #[must_use]
    pub const fn list_of_the_lists(&self) -> &TrustedList {
        &self.list_of_the_lists
    }

    /// Locations of the pivot LOTLs walked to authenticate the list of
    /// the lists; empty when `lotl_signers` authenticated it directly.
    #[must_use]
    pub fn pivot_locations(&self) -> &[Uri] {
        &self.pivot_locations
    }

    /// The national lists, read or not.
    #[must_use]
    pub fn national(&self) -> &[NationalList] {
        &self.national
    }

    /// Replace a national list's outcome when a cache refresh rejects
    /// it (for example as expired or rolled back) without a fallback.
    pub(crate) fn record_national_failure(&mut self, location: &Uri, failure: ListFailure) {
        for entry in &mut self.national {
            if entry.location.as_ref() == Some(location) {
                entry.outcome = Err(failure);
            }
        }
    }

    /// When the lists were fetched.
    #[must_use]
    pub const fn fetched_at(&self) -> DateTime {
        self.fetched_at
    }

    /// The earliest next update among the list of the lists and the
    /// national lists that read: the instant from which the anchors
    /// taken from them come from a stale list. `None` when every list
    /// is closed.
    #[must_use]
    pub fn valid_until(&self) -> Option<DateTime> {
        self.readable().filter_map(TrustedList::next_update).min()
    }

    /// Whether any list the anchors come from is past its next update
    /// at `now`.
    #[must_use]
    pub fn is_stale(&self, now: DateTime) -> bool {
        self.readable().any(|list| list.is_stale(now))
    }

    /// The list of the lists and every national list that read.
    fn readable(&self) -> impl Iterator<Item = &TrustedList> {
        core::iter::once(&self.list_of_the_lists).chain(
            self.national
                .iter()
                .filter_map(|list| list.outcome.as_ref().ok()),
        )
    }
}

impl TrustAnchors {
    /// The anchors a relying party takes from `lists`: one anchor per
    /// certificate of every qualified certificate-issuing and
    /// time-stamping service the national lists carry, granted for the
    /// periods its status history grants
    /// ([`super::TrustService::granted_periods`]), and nothing else: the core
    /// ships no root beside the list-signing certificates
    /// ([`crate::trust`]). The anchors are fetched at the lists' fetch
    /// time and valid until the earliest next update
    /// ([`TrustedLists::valid_until`]).
    #[must_use]
    pub fn from_trusted_lists(lists: &TrustedLists) -> Self {
        let mut anchors = Vec::new();
        for list in lists
            .national
            .iter()
            .filter_map(|list| list.outcome.as_ref().ok())
        {
            for service in list.services() {
                anchors.extend(service.anchors());
            }
        }
        let anchors = Self::new(anchors).fetched(lists.fetched_at);
        match lists.valid_until() {
            Some(until) => anchors.valid_until(until),
            None => anchors,
        }
    }

    /// The anchors a relying party takes from `lists` at `now`,
    /// omitting anchors from any list past its `NextUpdate` at `now`.
    /// When the list of the lists itself is past its `NextUpdate` at
    /// `now`, no anchors are returned and `lists_valid_until` carries
    /// the expired next-update instant.
    #[must_use]
    pub fn from_trusted_lists_at(lists: &TrustedLists, now: DateTime) -> Self {
        if lists.list_of_the_lists.is_stale(now) {
            let anchors = Self::default().fetched(lists.fetched_at);
            return match lists.list_of_the_lists.next_update() {
                Some(until) => anchors.valid_until(until),
                None => anchors,
            };
        }
        let mut anchors = Vec::new();
        let mut valid_until = lists.list_of_the_lists.next_update();
        for list in lists
            .national
            .iter()
            .filter_map(|list| list.outcome.as_ref().ok())
            .filter(|list| !list.is_stale(now))
        {
            if let Some(due) = list.next_update() {
                valid_until = Some(valid_until.map_or(due, |current| current.min(due)));
            }
            for service in list.services() {
                anchors.extend(service.anchors());
            }
        }
        let anchors = Self::new(anchors).fetched(lists.fetched_at);
        match valid_until {
            Some(until) => anchors.valid_until(until),
            None => anchors,
        }
    }
}

/// The certificates entitled to sign the list of the lists, from
/// [`LOTL_SIGNER_DER`].
#[must_use]
pub fn lotl_signers() -> Vec<OwnedCert> {
    LOTL_SIGNER_DER
        .iter()
        .filter_map(|(_label, der)| OwnedCert::from_der(der).ok())
        .collect()
}

/// [`LOTL_LOCATION`] as a URL.
///
/// # Panics
/// Never: the constant is a well-formed HTTPS URL.
fn lotl_location() -> Uri {
    #[expect(
        clippy::expect_used,
        reason = "LOTL_LOCATION is a static well-formed HTTPS URL constant"
    )]
    Uri::parse(LOTL_LOCATION.to_owned()).expect("the LOTL location is a URL")
}

/// The bytes at `url` over the crate's HTTP transport, at most
/// [`MAX_LIST_BYTES`]; `None` when they do not arrive.
#[must_use]
pub fn fetch_over_http(url: &Uri) -> Option<Vec<u8>> {
    http::get(url, MAX_LIST_BYTES).ok()
}
