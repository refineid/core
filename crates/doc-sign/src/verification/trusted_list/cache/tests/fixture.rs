// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic trusted-list test world, scripted transports, and time helpers.

use core::cell::Cell;

use super::super::{
    CacheEvent, CachedList, DateTime, Duration, FINNISH_TERRITORY, LOTL_LOCATION, OwnedCert,
    TrustedListError, TrustedLists, Uri, without_lists,
};
use super::xml::{
    TSL_TYPE_LOTL, document, lotl_xml_at, national_xml_at, scheme_information_at, sign_list,
};
use crate::testkit::{CertificateSpec, TestCurve, TestKey, ca_extensions, certificate, day};

pub(super) const NATIONAL_LOCATION: &str = "https://trusted-list.example/national.xml";

/// The territory of the list of the lists.
pub(super) const EU: &str = "EU";
/// The territory of the national list: Finland's, the list a FINEID
/// chain needs.
pub(super) const TERRITORY: &str = FINNISH_TERRITORY;
/// The scheme operator of the list of the lists.
pub(super) const LOTL_OPERATOR: &str = "Synthetic Commission";
/// The scheme operator of the national list.
pub(super) const NATIONAL_OPERATOR: &str = "Synthetic Supervisory Body";
/// The listed provider.
pub(super) const PROVIDER: &str = "Synthetic Trust Service Provider";
/// The listed certificate service.
pub(super) const CA: &str = "Synthetic Listed Qualified CA";

/// Serial of the list-of-the-lists signer.
const LOTL_SERIAL: u8 = 1;
/// Serial of the national signer.
const NATIONAL_SERIAL: u8 = 2;
/// Serial of the listed CA.
const CA_SERIAL: u8 = 3;

/// Day every certificate starts and every list is issued.
pub(super) const ISSUED: u8 = 1;
/// Day the CA was granted from.
pub(super) const GRANTED: u8 = 3;
/// Day the lists are first fetched.
pub(super) const FETCHED: u8 = 20;
/// A day after the first fetch, before the next update.
pub(super) const LATER: u8 = 22;
/// The lists' next update.
pub(super) const NEXT_UPDATE: u8 = 25;
/// A day after the next update.
pub(super) const OVERDUE: u8 = 27;
/// Day every certificate ends.
pub(super) const ENDS: u8 = 28;
/// The year of a fetch long before the fixture month.
const LONG_AGO_YEAR: u16 = 2026;
/// The month of that fetch, two before the fixture month.
const LONG_AGO_MONTH: u8 = 4;
/// Its day.
const LONG_AGO_DAY: u8 = 1;
/// Its hour.
const LONG_AGO_HOUR: u8 = 12;

/// First sequence number in the fixture.
pub(super) const INITIAL_SEQUENCE: u64 = 1;

/// The calls of a fetch that was not asked.
pub(super) const NOT_FETCHED: usize = 0;
/// The calls of a fetch asked once.
pub(super) const FETCHED_ONCE: usize = 1;
/// The anchors the synthetic national list adds: its one service's one
/// certificate.
pub(super) const LISTED_ANCHORS: usize = 1;
/// The cache subdirectory the tests store into; the shells resolve
/// the real one from the platform's variables.
pub(super) const LISTS_DIRECTORY: &str = "trusted-lists";
/// Files a stored set holds: the list of the lists and the national
/// list.
pub(super) const STORED_FILES: usize = 2;

/// Minutes within retry backoff of a fetch.
pub(super) const WITHIN_RETRY: u64 = 30;
/// Minutes past retry backoff after a fetch.
pub(super) const PAST_RETRY: u64 = 90;

pub(super) fn discard(_: CacheEvent) {}

/// Keys and certificates of one test world.
pub(super) struct World {
    /// The list-of-the-lists signer.
    pub(super) lotl_key: TestKey,
    /// Its certificate.
    pub(super) lotl: Vec<u8>,
    /// The national list signer.
    pub(super) national_key: TestKey,
    /// Its certificate.
    pub(super) national: Vec<u8>,
    /// The listed CA.
    ca: Vec<u8>,
}

/// A certificate valid from [`ISSUED`] to [`ENDS`].
pub(super) fn spec(serial: u8, subject: &str, extensions: Vec<Vec<u8>>) -> CertificateSpec<'_> {
    CertificateSpec {
        serial,
        subject,
        issuer: subject,
        not_before: day(ISSUED),
        not_after: day(ENDS),
        extensions,
    }
}

impl World {
    pub(super) fn new() -> Self {
        let lotl_key = TestKey::derive(TestCurve::P256, b"list of the lists");
        let national_key = TestKey::derive(TestCurve::P256, b"national operator");
        let ca_key = TestKey::derive(TestCurve::P256, b"listed ca");
        Self {
            lotl: certificate(
                &spec(LOTL_SERIAL, LOTL_OPERATOR, Vec::new()),
                &lotl_key,
                &lotl_key,
            ),
            national: certificate(
                &spec(NATIONAL_SERIAL, NATIONAL_OPERATOR, Vec::new()),
                &national_key,
                &national_key,
            ),
            ca: certificate(&spec(CA_SERIAL, CA, ca_extensions()), &ca_key, &ca_key),
            lotl_key,
            national_key,
        }
    }

    /// The certificates entitled to sign the list of the lists.
    pub(super) fn signers(&self) -> Result<Vec<OwnedCert>, Box<dyn core::error::Error>> {
        Ok(vec![OwnedCert::from_der(&self.lotl)?])
    }

    /// The signed list of the lists, with custom sequence number, issue
    /// day and next-update day.
    pub(super) fn lotl_bytes_at(
        &self,
        sequence: u64,
        issued_day: u8,
        next_update_day: u8,
    ) -> Vec<u8> {
        sign_list(
            &lotl_xml_at(
                &self.national,
                sequence,
                issued_day,
                next_update_day,
                "",
                "",
            ),
            &self.lotl_key,
            &self.lotl,
        )
    }

    /// The signed list of the lists.
    pub(super) fn lotl_bytes(&self) -> Vec<u8> {
        self.lotl_bytes_at(INITIAL_SEQUENCE, ISSUED, NEXT_UPDATE)
    }

    /// The signed list of the lists, pointing at no list.
    pub(super) fn lotl_without_pointers(&self) -> Vec<u8> {
        self.lotl_without_pointers_at(INITIAL_SEQUENCE, ISSUED, NEXT_UPDATE)
    }

    /// The signed list of the lists pointing at no list, with custom
    /// sequence number and schedule.
    pub(super) fn lotl_without_pointers_at(
        &self,
        sequence: u64,
        issued_day: u8,
        next_update_day: u8,
    ) -> Vec<u8> {
        sign_list(
            &document(&scheme_information_at(
                sequence,
                TSL_TYPE_LOTL,
                EU,
                LOTL_OPERATOR,
                "",
                "",
                issued_day,
                next_update_day,
            )),
            &self.lotl_key,
            &self.lotl,
        )
    }

    /// The signed national list with custom sequence number and schedule.
    pub(super) fn national_bytes_at(
        &self,
        sequence: u64,
        issued_day: u8,
        next_update_day: u8,
    ) -> Vec<u8> {
        sign_list(
            &national_xml_at(&self.ca, TERRITORY, sequence, issued_day, next_update_day),
            &self.national_key,
            &self.national,
        )
    }

    /// The signed national list.
    pub(super) fn national_bytes(&self) -> Vec<u8> {
        self.national_bytes_at(INITIAL_SEQUENCE, ISSUED, NEXT_UPDATE)
    }

    /// The lists as the network serves them, read at `now`.
    pub(super) fn serve(
        &self,
        now: DateTime,
    ) -> Result<(TrustedLists, Vec<CachedList>), TrustedListError> {
        let national = self.national_bytes();
        let signers = self.signers().map_err(|_| TrustedListError::NotFetched)?;
        TrustedLists::read(
            self.lotl_bytes(),
            &signers,
            |location| (location.to_string() == NATIONAL_LOCATION).then(|| national.clone()),
            now,
        )
    }
}

/// A scripted transport serving `served`, location and bytes, and
/// nothing else, counting the requests for the list of the lists in
/// `calls`.
pub(super) fn transport<'a>(
    served: Vec<(&'static str, Vec<u8>)>,
    calls: &'a Cell<usize>,
) -> impl FnMut(&Uri) -> Option<Vec<u8>> + 'a {
    move |location| {
        let location = location.to_string();
        if location == LOTL_LOCATION {
            calls.set(calls.get() + FETCHED_ONCE);
        }
        served
            .iter()
            .find(|(at, _)| *at == location)
            .map(|(_, bytes)| bytes.clone())
    }
}

/// A network that does not answer.
pub(super) fn offline(calls: &Cell<usize>) -> impl FnMut(&Uri) -> Option<Vec<u8>> + '_ {
    transport(Vec::new(), calls)
}

/// A network serving `world`'s lists.
pub(super) fn online<'a>(
    world: &World,
    calls: &'a Cell<usize>,
) -> impl FnMut(&Uri) -> Option<Vec<u8>> + 'a {
    transport(
        vec![
            (LOTL_LOCATION, world.lotl_bytes()),
            (NATIONAL_LOCATION, world.national_bytes()),
        ],
        calls,
    )
}

/// How many anchors a run without lists has: none.
pub(super) fn unlisted_count() -> usize {
    without_lists().anchors().len()
}

/// A fetch time more than the refresh bound before [`LATER`], in a
/// month before the fixture month.
pub(super) fn long_ago() -> Result<DateTime, Box<dyn core::error::Error>> {
    Ok(DateTime::new(
        LONG_AGO_YEAR,
        LONG_AGO_MONTH,
        LONG_AGO_DAY,
        LONG_AGO_HOUR,
        0,
        0,
    )?)
}

/// `records` with every `from` in their bytes replaced by `to`, which
/// breaks the signature of each list that carries it.
pub(super) fn tampered(records: &[CachedList], from: &str, to: &str) -> Vec<CachedList> {
    records
        .iter()
        .map(|record| {
            CachedList::new(
                record.location().clone(),
                record.fetched_at(),
                record.next_update(),
                String::from_utf8_lossy(record.bytes())
                    .replace(from, to)
                    .into_bytes(),
            )
        })
        .collect()
}

/// `minutes` after `time`.
pub(super) fn after(time: DateTime, minutes: u64) -> Result<DateTime, Box<dyn core::error::Error>> {
    const SECONDS_PER_MINUTE: u64 = 60;
    Ok(DateTime::from_unix_duration(
        time.unix_duration() + Duration::from_secs(minutes * SECONDS_PER_MINUTE),
    )?)
}
