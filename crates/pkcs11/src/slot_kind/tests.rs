// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PAIR_ID_SIZE, RemoteSlotId, RemoteSlotIdError, SlotKind};
use alloc::string::ToString;
use refineid_pcsc::ReaderId;
use refineid_remote::DisplayText;

/// Repeated byte filling sample RAPP pair identifiers in tests.
const SAMPLE_PAIR_ID_BYTE: u8 = 0xA5;

/// A valid pair identifier as the hex a pairing record carries.
fn valid_hex() -> String {
    hex::encode([SAMPLE_PAIR_ID_BYTE; PAIR_ID_SIZE])
}

#[test]
fn valid_pair_id_round_trips() {
    let hex = valid_hex();
    let id = RemoteSlotId::parse(&hex).expect("valid pair id");
    assert_eq!(id.to_hex(), hex);
    assert_eq!(id.as_bytes().len(), PAIR_ID_SIZE);
}

#[test]
fn wrong_length_is_refused() {
    let short = hex::encode([SAMPLE_PAIR_ID_BYTE; PAIR_ID_SIZE - 1]);
    assert_eq!(
        RemoteSlotId::parse(&short),
        Err(RemoteSlotIdError::WrongLength)
    );
    let long = hex::encode([SAMPLE_PAIR_ID_BYTE; PAIR_ID_SIZE + 1]);
    assert_eq!(
        RemoteSlotId::parse(&long),
        Err(RemoteSlotIdError::WrongLength)
    );
}

#[test]
fn non_hex_is_refused() {
    let mut hex = valid_hex();
    hex.replace_range(0..1, "z");
    assert_eq!(RemoteSlotId::parse(&hex), Err(RemoteSlotIdError::NotHex));
}

#[test]
fn a_local_reader_claiming_a_remote_name_stays_local() {
    // A USB device chooses the string its driver reports, so a
    // reader naming itself after a pairing proves nothing about
    // how its credential is verified.
    let kind = SlotKind::Local {
        reader: ReaderId::new("rapp:0123456789abcdef".to_string()),
    };
    assert!(!kind.is_remote());
    assert!(kind.remote_pair_id().is_none());
    assert!(kind.local_reader().is_some());
}

#[test]
fn only_a_local_slot_can_name_a_pin_cache() {
    let pair_id = RemoteSlotId::parse(&valid_hex()).expect("valid pair id");
    let local = SlotKind::Local {
        reader: ReaderId::new("Generic USB Reader".to_string()),
    };
    let remote = SlotKind::Remote {
        pair_id,
        label: "Alpha Phone".to_string(),
        context: DisplayText::new("alpha-desk".to_string()).expect("bounded text"),
    };
    assert!(local.local_reader().is_some());
    assert!(remote.local_reader().is_none());
    assert!(local.display_name() != remote.display_name());
}

#[test]
fn remote_display_name_carries_the_label() {
    let kind = SlotKind::Remote {
        pair_id: RemoteSlotId::parse(&valid_hex()).expect("valid pair id"),
        label: "Alpha Phone".to_string(),
        context: DisplayText::new("alpha-desk".to_string()).expect("bounded text"),
    };
    assert_eq!(kind.display_name(), "RefineID Remote Alpha Phone");
}

#[test]
fn the_token_serial_names_the_pairing_by_its_leading_hex() {
    let id = RemoteSlotId::parse(&valid_hex()).expect("valid pair id");
    assert_eq!(id.token_serial(), "REMOTE-a5a5a5a5");
}

#[test]
fn error_display_names_the_fault() {
    assert_eq!(
        RemoteSlotIdError::NotHex.to_string(),
        "pair identifier is not hex"
    );
    assert_eq!(
        RemoteSlotIdError::WrongLength.to_string(),
        "pair identifier is not a RAPP pair id length"
    );
}

#[test]
fn parse_accepts_only_the_specified_shape() {
    assert!(RemoteSlotId::parse("").is_err());
    // Either hex case may arrive from a pairing record; the value
    // renders back as lower-case, so the two spellings cannot
    // become two different pairings.
    let upper = RemoteSlotId::parse(&"A5".repeat(PAIR_ID_SIZE)).expect("upper-case hex");
    let lower = RemoteSlotId::parse(&"a5".repeat(PAIR_ID_SIZE)).expect("lower-case hex");
    assert_eq!(upper, lower);
    assert_eq!(upper.to_hex(), "a5".repeat(PAIR_ID_SIZE));
    assert!(RemoteSlotId::parse(&"a5".repeat(PAIR_ID_SIZE)).is_ok());
    assert!(RemoteSlotId::parse("zz").is_err());
}
