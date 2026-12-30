// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ChipSerial, DocumentKind, Failure, LocalTravel, LocalTravelCache, Selection, State, eligible,
};
use refineid_pcsc::{ReaderId, ReaderInfo, SmartCardAdapter};

#[test]
fn a_new_selection_retires_the_prompt_even_if_the_counter_repeats() {
    let mut state = State::default();
    let mut slots = SmartCardAdapter::default();
    let card = ReaderInfo {
        id: ReaderId::new("Contact".into()),
        card_present: true,
        card_mute: false,
        card_events: 1,
    };
    let select = |adapter: &SmartCardAdapter| Selection {
        slot: LocalTravel(adapter.insertion(&card.id).expect("present").clone()),
        serial: ChipSerial::new("same chip".into()),
    };
    slots.observe(core::slice::from_ref(&card));
    let before = select(&slots);
    state.begin(&before, false).expect("select");
    let active = state.begin(&before, true).expect("CAN");
    slots.observe(&[]);
    slots.observe(core::slice::from_ref(&card));
    let after = select(&slots);
    assert_eq!(state.begin(&after, true), Err(Failure::Changed));
    state.begin(&after, false).expect("new selection");
    assert!(!state.accepts(&active));
    assert_eq!(state.begin(&before, true), Err(Failure::Changed));
    let first = state.begin(&after, true).expect("first");
    let latest = state.begin(&after, true).expect("most recent");
    assert!(!state.accepts(&first) && state.accepts(&latest));
}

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
fn lost_continuity_revokes_only_the_observed_generation() {
    let cache = LocalTravelCache::default();
    let first = cache.0.lock().expect("lock").generation.clone();
    assert!(cache.check_current(&first, true));
    assert!(!cache.check_current(&first, false));
    assert!(!cache.check_current(&first, true));
    let next = cache.0.lock().expect("lock").generation.clone();
    assert!(!cache.check_current(&first, false));
    assert!(cache.check_current(&next, true));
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
