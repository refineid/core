// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DocumentKind, LocalTravelCache, eligible};
#[test]
fn travel_requires_a_citizen_card_not_just_a_can_or_an_eid() {
    use DocumentKind as Kind;
    for kind in [Kind::FinnishCitizenV31, Kind::FinnishCitizenV40] {
        assert!(eligible(kind));
    }
    for kind in [
        Kind::FinnishOrganizationV50,
        Kind::EstonianId2018,
        Kind::EstonianId2025,
        Kind::FinnishPassport,
        Kind::IcaoPassport,
        Kind::Unrecognized,
    ] {
        assert!(!eligible(kind));
    }
}

#[test]
fn revocation_and_replacement_expire_in_flight_work() {
    let cache = LocalTravelCache::default();
    let first = cache.0.lock().expect("lock").generation.clone();
    cache.clear();
    let mut state = cache.0.lock().expect("lock");
    assert!(!state.accepts(&first));
    let next = state.generation.clone();
    state.invalidate();
    assert!(!state.accepts(&first) && !state.accepts(&next));
}
