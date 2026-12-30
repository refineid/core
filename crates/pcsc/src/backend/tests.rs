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
