// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_ber::{BerEncoder, BerError, BerTag, Integer, OctetString, Sequence, Utf8String, tlv};

use super::TokenInfo;
use crate::chip_serial::{derive_printed_serial, render_chip_serial};

/// Synthetic chip serial stored in the fixture token info.
const FIXTURE_SERIAL_TEXT: &str = "DEMO0001AB1234567";
/// Printed tail of the fixture serial.
const FIXTURE_PRINTED_TAIL: &str = "AB1234567";
/// Manufacturer string in the fixture.
const FIXTURE_MANUFACTURER: &str = "Demo Manufacturer";
/// Label string in the fixture.
const FIXTURE_LABEL: &str = "Demo Card";
/// Version integer in the fixture.
const FIXTURE_VERSION: u32 = 1;
/// A leading content octet that widens a version INTEGER past four
/// octets without setting its sign bit.
const FIXTURE_VERSION_OCTET: u8 = 1;

fn universal_tag(tag: u16) -> u8 {
    u8::try_from(tag).expect("universal tags fit one byte")
}

fn fixture_token_info_der() -> Vec<u8> {
    let mut inner = BerEncoder::default();
    inner
        .push_tlv(
            universal_tag(<Integer as BerTag>::TAG),
            &[u8::try_from(FIXTURE_VERSION).expect("fixture version fits one byte")],
        )
        .expect("fixture encodes");
    inner
        .push_tlv(
            universal_tag(<OctetString as BerTag>::TAG),
            FIXTURE_SERIAL_TEXT.as_bytes(),
        )
        .expect("fixture encodes");
    inner
        .push_tlv(
            universal_tag(<Utf8String as BerTag>::TAG),
            FIXTURE_MANUFACTURER.as_bytes(),
        )
        .expect("fixture encodes");
    inner
        .push_tlv(
            universal_tag(<Utf8String as BerTag>::TAG),
            FIXTURE_LABEL.as_bytes(),
        )
        .expect("fixture encodes");
    tlv(universal_tag(<Sequence as BerTag>::TAG), &inner.finish()).expect("fixture encodes")
}

/// Encode a TokenInfo SEQUENCE carrying only its mandatory version.
fn version_only_der() -> Vec<u8> {
    let mut inner = BerEncoder::default();
    inner
        .push_tlv(
            universal_tag(<Integer as BerTag>::TAG),
            &[u8::try_from(FIXTURE_VERSION).expect("fixture version fits one byte")],
        )
        .expect("fixture encodes");
    tlv(universal_tag(<Sequence as BerTag>::TAG), &inner.finish()).expect("fixture encodes")
}

#[test]
fn parses_the_populated_fields() {
    let info = TokenInfo::parse(&fixture_token_info_der()).expect("fixture parses");
    assert_eq!(info.version(), FIXTURE_VERSION);
    assert_eq!(info.manufacturer_id(), Some(FIXTURE_MANUFACTURER));
    assert_eq!(info.label(), Some(FIXTURE_LABEL));

    let serial_hex = info
        .serial_number_hex()
        .cloned()
        .expect("fixture carries a serial");
    let rendered = render_chip_serial(serial_hex);
    assert_eq!(rendered, FIXTURE_SERIAL_TEXT);
    let printed = derive_printed_serial(&rendered).expect("fixture shape derives");
    assert_eq!(printed.as_str(), FIXTURE_PRINTED_TAIL);
}

#[test]
fn optional_fields_read_as_absent() {
    let info = TokenInfo::parse(&version_only_der()).expect("version-only sequence parses");
    assert_eq!(info.version(), FIXTURE_VERSION);
    assert!(info.serial_number_hex().is_none());
    assert!(info.manufacturer_id().is_none());
    assert!(info.label().is_none());
}

#[test]
fn malformed_outer_structure_is_a_hard_error() {
    let not_a_sequence =
        tlv(universal_tag(<Integer as BerTag>::TAG), &[1_u8]).expect("fixture encodes");
    assert!(TokenInfo::parse(&not_a_sequence).is_err());
    assert!(TokenInfo::parse(&[]).is_err());
}

/// A TokenInfo SEQUENCE whose version INTEGER carries `content`.
fn version_der(content: &[u8]) -> Vec<u8> {
    let version = tlv(universal_tag(<Integer as BerTag>::TAG), content).expect("encodes");
    tlv(universal_tag(<Sequence as BerTag>::TAG), &version).expect("fixture encodes")
}

#[test]
fn the_widest_unsigned_version_is_accepted() {
    let info = TokenInfo::parse(&version_der(&i32::MAX.to_be_bytes()))
        .expect("a four-octet positive version parses");
    assert_eq!(i32::try_from(info.version()), Ok(i32::MAX));
}

#[test]
fn a_version_wider_than_its_field_is_refused() {
    let mut five_octets = vec![FIXTURE_VERSION_OCTET];
    five_octets.extend_from_slice(&FIXTURE_VERSION.to_be_bytes());
    assert_eq!(
        TokenInfo::parse(&version_der(&five_octets)).map(|info| info.version()),
        Err(BerError::IntegerOutOfRange)
    );
}

#[test]
fn a_version_without_content_octets_is_refused() {
    assert_eq!(
        TokenInfo::parse(&version_der(&[])).map(|info| info.version()),
        Err(BerError::IntegerOutOfRange)
    );
}

#[test]
fn a_negative_version_is_refused() {
    assert_eq!(
        TokenInfo::parse(&version_der(&i8::MIN.to_be_bytes())).map(|info| info.version()),
        Err(BerError::IntegerOutOfRange)
    );
}

#[test]
fn a_missing_mandatory_version_is_a_hard_error() {
    let empty = tlv(universal_tag(<Sequence as BerTag>::TAG), &[]).expect("fixture encodes");
    assert!(TokenInfo::parse(&empty).is_err());
}
