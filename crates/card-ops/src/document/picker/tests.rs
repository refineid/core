// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Atr, LocalDocumentReader, PcscBackend, ReaderInfo};
use refineid_atr::{MINIMAL_DIRECT_ATR, fineid::CitizenNfc};
use refineid_pcsc::ReaderId;

fn present(name: &str, atr: Atr) -> (ReaderInfo, Option<Atr>) {
    (
        ReaderInfo {
            id: ReaderId::new(name.into()),
            card_present: true,
            card_mute: false,
            card_events: 1,
        },
        Some(atr),
    )
}

fn contact() -> (ReaderInfo, Option<Atr>) {
    present("contact", Atr::new(MINIMAL_DIRECT_ATR).expect("contact"))
}

fn proximity() -> (ReaderInfo, Option<Atr>) {
    // ISO 14443 interface groups, no historical bytes, valid TCK.
    const GENERIC_PICC: &[u8] = &[0x3B, 0x80, 0x80, 0x01, 0x01];
    present("pad", Atr::new(GENERIC_PICC.to_owned()).expect("proximity"))
}

#[test]
fn secondary_radio_sighting_cannot_move_the_selection_or_hide_physical_presence() {
    let mut reader = LocalDocumentReader::new(PcscBackend);
    let [first] = &reader.present_slots(vec![contact()])[..] else {
        panic!("contact")
    };
    let original = reader
        .registry()
        .insertion(&first.id)
        .expect("selected")
        .clone();
    let (pad, atr) = proximity();
    let slots = reader.present_slots(vec![(pad.clone(), atr), contact()]);
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].id, first.id);
    assert!(reader.registry().is_current(&original));
    assert!(reader.registry().insertion(&pad.id).is_some());
    assert_eq!(reader.present_slots(vec![proximity()]).len(), 1);
    assert!(!reader.registry().is_current(&original));
}

#[test]
fn concurrent_recognized_cards_remain_selectable() {
    let mut reader = LocalDocumentReader::new(PcscBackend);
    for profile in CitizenNfc::ALL {
        let pad = present("pad", Atr::new(profile.pcsc_atr()).expect("recognized"));
        let both = vec![contact(), pad];
        let count = both.len();
        assert_eq!(reader.present_slots(both).len(), count);
    }
}
