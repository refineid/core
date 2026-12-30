// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{State, decode_status};

#[test]
fn a_zero_counter_cannot_confirm_a_departed_card() {
    let card = decode_status(true, State::PRESENT, 0).expect("present");
    assert_eq!(card.occupied_events().expect("occupied"), 0);
    let empty = decode_status(true, State::EMPTY, 0).expect("empty");
    assert!(!empty.card_present);
    assert!(empty.occupied_events().is_err());
}

#[test]
fn no_answer_or_ambiguous_status_is_not_an_empty_reader() {
    assert!(decode_status(false, State::UNAWARE, 0).is_err());
    for state in [
        State::IGNORE | State::PRESENT,
        State::UNKNOWN,
        State::UNAVAILABLE,
        State::CHANGED,
        State::PRESENT | State::EMPTY,
    ] {
        assert!(decode_status(true, state, 0).is_err());
    }
}

#[test]
fn unsupported_controls_fall_through_to_the_pcsc_lite_vendor_exchange() {
    let reply = super::try_escape_codes(|code| {
        if code == super::VENDOR_IFD_EXCHANGE_CONTROL_CODE {
            Ok(Vec::new())
        } else {
            Err(pcsc::Error::UnsupportedFeature)
        }
    });
    assert_eq!(reply, Ok(Some(Vec::new())));
}

#[test]
fn only_control_rejection_allows_another_route() {
    for rejection in [
        pcsc::Error::InvalidValue,
        pcsc::Error::InvalidParameter,
        pcsc::Error::UnsupportedFeature,
    ] {
        assert_eq!(super::try_escape_codes(|_| Err(rejection)), Ok(None));
    }

    let result = super::try_escape_codes(|code| {
        assert_eq!(code, super::CCID_ESCAPE_CONTROL_CODE_PCSC_LITE);
        Err(pcsc::Error::NotTransacted)
    });
    assert_eq!(result, Err(pcsc::Error::NotTransacted));
}

#[test]
fn the_internal_sam_is_not_an_identity_document_slot() {
    assert!(super::internal_sam("ACS ACR1581 1S Dual Reader SAM 0"));
    assert!(super::internal_sam("ACS ACR1581 1S Dual Reader SAM 11"));
    for slot in [
        "ACS ACR1581 1S Dual Reader PICC 0",
        "ACS ACR1581 1S Dual Reader ICC 0",
        "ACS ACR1581 1S Dual Reader SAM ",
        "ACS ACR1581 1S Dual Reader SAM 1 extra",
        "Other reader SAM 0",
    ] {
        assert!(!super::internal_sam(slot));
    }
}

#[test]
fn only_the_known_windows_hello_credential_is_virtual() {
    use super::{HELLO_ATR, hello_credential};
    let reader = "Windows Hello for Business 1";
    let card = decode_status(true, State::PRESENT | State::UNPOWERED, 0).expect("present");
    let muted = decode_status(true, State::PRESENT | State::MUTE, 0).expect("muted");
    assert!(hello_credential(reader, &card, HELLO_ATR));
    assert!(!hello_credential("Contact", &card, HELLO_ATR));
    assert!(!hello_credential(
        "Windows Hello for Business USB",
        &card,
        HELLO_ATR
    ));
    assert!(!hello_credential(reader, &card, &[]));
    assert!(!hello_credential(reader, &muted, HELLO_ATR));
    assert!(muted.card_present());
    assert_eq!(muted.card_events(), 0);
    for other in [
        "Windows Hello for Business ",
        "Windows Hello for Business 1a",
    ] {
        assert!(!hello_credential(other, &card, HELLO_ATR));
    }
    let empty = decode_status(true, State::EMPTY, 0).expect("empty");
    assert!(!hello_credential(reader, &empty, HELLO_ATR));
}

#[test]
fn reader_attributes_are_validated_independently() {
    const VERSION: u32 = 0x0203_0001;
    const EXPECTED_MAJOR: u8 = 2;
    const EXPECTED_MINOR: u8 = 3;
    const PADDED: &[u8] = b" Vendor \0\0";
    const EMBEDDED: &[u8] = b"A\0B";
    const INVALID: &[u8] = b"Bad\xFF";
    for (vendor, version) in [
        (PADDED, b"abc".as_slice()),
        (b"Vendor".as_slice(), b"abcde".as_slice()),
    ] {
        let identity = super::UnvalidatedReaderIdentity {
            vendor: Some(vendor),
            version: Some(version),
        }
        .validated();
        assert_eq!(identity.vendor_name.as_deref(), Some("Vendor"));
        assert!(identity.ifd_version.is_none());
    }
    for vendor in [EMBEDDED, INVALID, b"A\nB", b"Vendor\n", b"\tVendor", b"  "] {
        let identity = super::UnvalidatedReaderIdentity {
            vendor: Some(vendor),
            version: Some(&VERSION.to_ne_bytes()),
        }
        .validated();
        assert!(identity.vendor_name.is_none());
        assert_eq!(
            identity.ifd_version,
            Some(super::IfdVersion {
                major: EXPECTED_MAJOR,
                minor: EXPECTED_MINOR,
            })
        );
    }
}

#[test]
fn shared_power_up_needs_the_same_idle_mute_insertion() {
    let mut observation = super::ReaderInfo {
        id: super::ReaderId::new("Synthetic Card Reader".into()),
        card_present: true,
        card_mute: true,
        card_events: 1,
    };
    let mute = State::PRESENT | State::MUTE;
    let current = decode_status(true, mute, observation.card_events).expect("mute");
    assert!(current.eligible_for_wake(&observation));
    for status in [
        State::EMPTY,
        State::PRESENT,
        mute | State::INUSE,
        mute | State::EXCLUSIVE,
    ] {
        assert!(
            !decode_status(true, status, observation.card_events)
                .expect("status")
                .eligible_for_wake(&observation)
        );
    }
    let replacement = decode_status(true, mute, observation.card_events + 1).expect("replacement");
    assert!(!replacement.eligible_for_wake(&observation));
    assert!(!replacement.same_insertion(&observation));
    let awake = decode_status(true, State::PRESENT, observation.card_events).expect("ready");
    assert!(awake.same_insertion(&observation));
    observation.card_mute = false;
    assert!(!current.eligible_for_wake(&observation));
    observation.card_mute = true;
    observation.card_events = 0;
    assert!(
        !decode_status(true, mute, 0)
            .expect("no counter")
            .eligible_for_wake(&observation)
    );
}

#[test]
fn shared_power_up_never_chooses_between_occupied_slots() {
    let first = super::ReaderInfo {
        id: super::ReaderId::new("Synthetic Card Reader A".into()),
        card_present: true,
        card_mute: true,
        card_events: 1,
    };
    let mut other = super::ReaderInfo {
        id: super::ReaderId::new("Synthetic Card Reader B".into()),
        ..first.clone()
    };
    assert!(!super::sole_mute_insertion(&[], &first));
    assert!(!super::sole_mute_insertion(
        std::slice::from_ref(&other),
        &first
    ));
    for mute in [true, false] {
        other.card_mute = mute;
        assert!(!super::sole_mute_insertion(
            &[first.clone(), other.clone()],
            &first
        ));
    }
    other.card_present = false;
    assert!(super::sole_mute_insertion(&[other, first.clone()], &first));
    let mut replaced = first.clone();
    replaced.card_events += 1;
    assert!(!super::sole_mute_insertion(&[replaced], &first));
}
