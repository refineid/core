// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    InstanceName, MAX_INSTANCE_NAME_SIZE, WITHDRAWAL_COUNTER_SECONDS, WITHDRAWAL_HINT_SIZE,
    WITHDRAWN_RECORD_ENTRIES, WithdrawalError, WithdrawalKey, WithdrawnRecord,
    WithdrawnRecordError, withdrawal_counter,
};
use crate::{
    PAIR_ID_SIZE, PairId, X25519_KEY_SIZE, noise::x25519_public_key, txt::AnnouncementCandidate,
};

/// Synthetic static private keys and pair identifier bytes.
const CUSTODIAN_PRIVATE_BYTE: u8 = 0x11;
const REQUESTER_PRIVATE_BYTE: u8 = 0x22;
const PAIR_ID_BYTE: u8 = 0x33;
const FILLER_BYTE: u8 = 0x44;
const INSTANCE: &str = "refineid-7f2a1c84";
const OTHER_INSTANCE: &str = "refineid-b3d90e15";
const COUNTER: u64 = 29_858_400;
const OUT_OF_WINDOW_COUNTER_OFFSET: u64 = 2;
const LAST_USED_MS: u64 = 1;

fn keys() -> (WithdrawalKey, WithdrawalKey) {
    let custodian = [CUSTODIAN_PRIVATE_BYTE; X25519_KEY_SIZE];
    let requester = [REQUESTER_PRIVATE_BYTE; X25519_KEY_SIZE];
    let pair_id = PairId::reconstruct(&[PAIR_ID_BYTE; PAIR_ID_SIZE]).expect("pair id");
    (
        WithdrawalKey::from_parts(pair_id, &custodian, &x25519_public_key(&requester))
            .expect("custodian key"),
        WithdrawalKey::from_parts(pair_id, &requester, &x25519_public_key(&custodian))
            .expect("requester key"),
    )
}

fn instance(name: &str) -> InstanceName {
    InstanceName::new(name).expect("instance")
}

fn record_with(hint: [u8; WITHDRAWAL_HINT_SIZE]) -> WithdrawnRecord {
    let candidate = AnnouncementCandidate {
        hint,
        last_used_ms: LAST_USED_MS,
    };
    WithdrawnRecord::assemble(&[candidate], |bytes| {
        bytes.fill(FILLER_BYTE);
        Ok(())
    })
    .expect("record")
}

#[test]
fn both_endpoints_derive_one_key() {
    let (custodian, requester) = keys();
    let name = instance(INSTANCE);
    assert_eq!(
        custodian.hint(&name, COUNTER),
        requester.hint(&name, COUNTER)
    );
}

#[test]
fn a_hint_matches_its_counter_and_both_neighbours_only() {
    let (custodian, requester) = keys();
    let name = instance(INSTANCE);
    let record = record_with(custodian.hint(&name, COUNTER));
    for counter in [COUNTER - 1, COUNTER, COUNTER + 1] {
        assert!(requester.matches(&record, &name, counter));
    }
    assert!(!requester.matches(&record, &name, COUNTER + OUT_OF_WINDOW_COUNTER_OFFSET));
    assert!(!requester.matches(&record, &name, COUNTER - OUT_OF_WINDOW_COUNTER_OFFSET));
}

#[test]
fn a_hint_is_bound_to_its_instance() {
    let (custodian, requester) = keys();
    let record = record_with(custodian.hint(&instance(INSTANCE), COUNTER));
    assert!(!requester.matches(&record, &instance(OTHER_INSTANCE), COUNTER));
}

#[test]
fn a_record_round_trips_through_txt() {
    let (custodian, requester) = keys();
    let name = instance(INSTANCE);
    let record = record_with(custodian.hint(&name, COUNTER));
    let entries = record.txt_entries();
    let pairs: Vec<(&str, &str)> = entries
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    let parsed = WithdrawnRecord::parse(&pairs).expect("parse");
    assert_eq!(parsed, record);
    assert!(requester.matches(&parsed, &name, COUNTER));
}

#[test]
fn malformed_records_are_refused() {
    let entry = "0123456789abcdef";
    let eight = [entry; WITHDRAWN_RECORD_ENTRIES].join(",");
    let seven = [entry; WITHDRAWN_RECORD_ENTRIES - 1].join(",");
    let nine = [entry; WITHDRAWN_RECORD_ENTRIES + 1].join(",");
    let upper = eight.to_uppercase();
    let header = [("v", crate::WIRE_VERSION_TEXT), ("mode", "withdrawn")];
    let with = |list: &str| {
        let mut pairs = header.to_vec();
        pairs.push(("withdrawn", list));
        WithdrawnRecord::parse(&pairs)
    };
    assert!(with(&eight).is_ok());
    assert_eq!(with(&seven), Err(WithdrawnRecordError::MalformedEntries));
    assert_eq!(with(&nine), Err(WithdrawnRecordError::MalformedEntries));
    assert_eq!(with(&upper), Err(WithdrawnRecordError::MalformedEntries));
    assert_eq!(with(""), Err(WithdrawnRecordError::MalformedEntries));
    let mut hinted = header.to_vec();
    hinted.push(("withdrawn", &eight));
    hinted.push(("hints", entry));
    assert_eq!(
        WithdrawnRecord::parse(&hinted),
        Err(WithdrawnRecordError::UnexpectedKey)
    );
    assert_eq!(
        WithdrawnRecord::parse(&[
            ("v", crate::WIRE_VERSION_TEXT),
            ("mode", "session"),
            ("withdrawn", &eight)
        ]),
        Err(WithdrawnRecordError::WrongHeader)
    );
}

#[test]
fn pairings_beyond_the_eighth_are_not_announced() {
    let candidates = (0..=WITHDRAWN_RECORD_ENTRIES)
        .map(|index| AnnouncementCandidate {
            hint: [u8::try_from(index).expect("small"); WITHDRAWAL_HINT_SIZE],
            last_used_ms: u64::try_from(index).expect("small"),
        })
        .collect::<Vec<_>>();
    let record = WithdrawnRecord::assemble(&candidates, |bytes| {
        bytes.fill(FILLER_BYTE);
        Ok(())
    })
    .expect("record");
    let least_recent = [0_u8; WITHDRAWAL_HINT_SIZE];
    assert!(!record.entries().contains(&least_recent));
    for candidate in &candidates[1..] {
        assert!(record.entries().contains(&candidate.hint));
    }
}

#[test]
fn keys_are_case_insensitive_but_values_are_not() {
    let eight = ["0123456789abcdef"; WITHDRAWN_RECORD_ENTRIES].join(",");
    assert!(
        WithdrawnRecord::parse(&[
            ("V", crate::WIRE_VERSION_TEXT),
            ("MODE", "withdrawn"),
            ("Withdrawn", &eight)
        ])
        .is_ok()
    );
    assert_eq!(
        WithdrawnRecord::parse(&[
            ("v", crate::WIRE_VERSION_TEXT),
            ("mode", "WITHDRAWN"),
            ("withdrawn", &eight)
        ]),
        Err(WithdrawnRecordError::WrongHeader)
    );
    assert_eq!(
        WithdrawnRecord::parse(&[
            ("v", crate::WIRE_VERSION_TEXT),
            ("mode", "withdrawn"),
            ("withdrawn", &eight),
            ("WITHDRAWN", &eight)
        ]),
        Err(WithdrawnRecordError::UnexpectedKey)
    );
}

#[test]
fn instance_names_are_the_instance_portion() {
    assert_eq!(
        InstanceName::new(""),
        Err(WithdrawalError::InvalidInstanceName)
    );
    assert!(InstanceName::new(&"a".repeat(MAX_INSTANCE_NAME_SIZE)).is_ok());
    assert!(InstanceName::new("Office Mac (2)").is_ok());
    assert!(InstanceName::new("refineid.7f2a").is_ok());
    for misuse in [
        "refineid-7f2a1c84._refineid-stream._tcp",
        "refineid-7f2a1c84._refineid-stream._tcp.local",
        "refineid-7f2a1c84._refineid-stream._tcp.local.",
    ] {
        assert_eq!(
            InstanceName::new(misuse),
            Err(WithdrawalError::InvalidInstanceName)
        );
    }
    assert_eq!(
        InstanceName::new(&"a".repeat(MAX_INSTANCE_NAME_SIZE + 1)),
        Err(WithdrawalError::InvalidInstanceName)
    );
}

#[test]
fn the_counter_steps_each_minute() {
    assert_eq!(withdrawal_counter(WITHDRAWAL_COUNTER_SECONDS - 1), 0);
    assert_eq!(withdrawal_counter(WITHDRAWAL_COUNTER_SECONDS), 1);
}
