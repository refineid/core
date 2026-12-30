// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::ReaderInventory;
#[test]
fn empty_readers_suppress_remote_suggestions_without_offering_a_card() {
    use refineid_pcsc::{ReaderId, ReaderInfo};
    let slot = |present| ReaderInfo {
        id: ReaderId::new("contact".into()),
        card_present: present,
        card_mute: false,
        card_events: 0,
    };
    assert!(ReaderInventory::from_slots(vec![]).suggest_remote_reader());
    let empty = ReaderInventory::from_slots(vec![slot(false)]);
    assert!(!empty.suggest_remote_reader());
    assert!(empty.into_occupied().is_empty());
    let occupied = ReaderInventory::from_slots(vec![slot(true)]);
    assert!(!occupied.suggest_remote_reader());
    assert_eq!(occupied.into_occupied(), ["contact"]);
}
