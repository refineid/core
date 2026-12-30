// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::SmartCardAdapter;
use crate::{ReaderId, ReaderInfo};

const FIRST: u32 = 4;
const REPLACED: u32 = 6;

fn occupied(name: &str) -> ReaderInfo {
    ReaderInfo {
        id: ReaderId::new(name.to_owned()),
        card_present: true,
        card_mute: false,
        card_events: FIRST,
    }
}

#[test]
fn a_reader_can_check_retirement_without_reentering_the_inventory() {
    let mut adapter = SmartCardAdapter::default();
    let card = occupied("Contact");
    adapter.observe(core::slice::from_ref(&card));
    let selected = adapter.insertion(&card.id).expect("present").clone();
    adapter.observe(core::slice::from_ref(&card));
    assert!(selected.is_observed());
    adapter.retire_slot(&card.id);
    assert!(!selected.is_observed());
    adapter.observe(core::slice::from_ref(&card));
    let again = adapter.insertion(&card.id).expect("present").clone();
    adapter.observe(&[]);
    assert!(!again.is_observed());
    adapter.observe(core::slice::from_ref(&card));
    let last = adapter.insertion(&card.id).expect("present").clone();
    drop(adapter);
    assert!(!last.is_observed());
}

#[test]
fn ambiguous_slot_names_cannot_keep_or_admit_an_insertion() {
    let mut adapter = SmartCardAdapter::default();
    let card = occupied("Contact");
    adapter.observe(core::slice::from_ref(&card));
    let old = adapter.insertion(&card.id).expect("occupied").clone();
    let duplicate = [card.clone(), card.clone(), card.clone()];
    assert_eq!(adapter.observe(&duplicate), vec![old]);
    assert!(adapter.insertion(&card.id).is_none());
    assert!(adapter.observe(&duplicate).is_empty());
    assert!(adapter.insertion(&card.id).is_none());
}

#[test]
fn a_swap_retires_just_that_insertion_before_a_card_answers() {
    let mut adapter = SmartCardAdapter::default();
    let mut contact = occupied("Contact");
    let other = occupied("Second");
    adapter.observe(&[contact.clone(), other.clone()]);
    let old = adapter
        .insertion(&contact.id)
        .expect("slot is occupied")
        .clone();
    let stable = adapter
        .insertion(&other.id)
        .expect("slot is occupied")
        .clone();
    contact.card_mute = true;
    assert!(
        adapter
            .observe(&[other.clone(), contact.clone()])
            .is_empty()
    );
    assert!(adapter.is_current(&old));
    contact.card_events = REPLACED;
    let ended = adapter.observe(&[contact.clone(), other]);
    assert_eq!(ended, core::slice::from_ref(&old));
    assert!(!adapter.is_current(&old));
    assert!(adapter.is_current(&stable));
    assert!(adapter.insertion(&contact.id).is_some());
}

#[test]
fn neither_an_empty_slot_nor_unplug_can_revive_a_source_with_the_same_count() {
    let mut adapter = SmartCardAdapter::default();
    let card = occupied("Contact");
    let empty = ReaderInfo {
        card_present: false,
        ..card.clone()
    };
    for inventory in [vec![empty], Vec::new()] {
        adapter.observe(core::slice::from_ref(&card));
        let insertion = adapter
            .insertion(&card.id)
            .expect("slot is occupied")
            .clone();
        assert_eq!(
            adapter.observe(&inventory),
            core::slice::from_ref(&insertion)
        );
        assert!(adapter.insertion(&card.id).is_none());
        adapter.observe(core::slice::from_ref(&card));
        assert!(!adapter.is_current(&insertion));
    }
}
