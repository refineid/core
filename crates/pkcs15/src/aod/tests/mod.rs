// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use refineid_ber::{
    BerEncoder, BerTag, BitString, Integer, OctetString, Sequence, Utf8String,
};

pub(super) use super::{
    AuthenticationObjects, AuthenticationObjectsError, AuthenticationObjectsRead,
    END_OF_CONTENTS_OCTET, ENUMERATED_TAG, PASSWORD_TYPE_ASCII_NUMERIC, PWD_REFERENCE_DEFAULT,
    PWD_REFERENCE_TAG, PasswordLengthRange, TYPE_ATTRIBUTES_TAG,
};

pub(super) use crate::directory::{FileContent, FileEnd, ObjectIdentifier};

mod part_1;

/// FINEID S4-1 v4.2 section 8.1.5: PIN 1's reference, minimum and
/// stored length on a citizen card.
const CITIZEN_PIN1_REFERENCE: u8 = 17;

const CITIZEN_PIN1_MIN: u8 = 4;

/// PIN 2's reference and minimum length on a citizen card.
const CITIZEN_PIN2_REFERENCE: u8 = 130;

const CITIZEN_PIN2_MIN: u8 = 6;

/// The PUK's reference and minimum length on a citizen card.
const CITIZEN_PUK_REFERENCE: u8 = 131;

const CITIZEN_PUK_MIN: u8 = 8;

/// The stored length every citizen password object lists.
const CITIZEN_STORED_LENGTH: u8 = 12;

/// An organization card's PIN 1 object: reference, minimum, stored
/// and maximum length.
const ORGANIZATION_PIN1_REFERENCE: u8 = 3;

const ORGANIZATION_PIN1_MIN: u8 = 4;

const ORGANIZATION_PIN1_STORED: u8 = 12;

const ORGANIZATION_PIN1_MAX: u8 = 8;

/// `pwdType` `bcd(0)`: lengths do not count digits one per byte.
const PASSWORD_TYPE_BCD: u8 = 0;

/// Default `pwdFlags` content for legacy-shape fixtures: no flags.
const FLAGS_UNUSED_BITS: u8 = 0;

const FLAGS_OCTET: u8 = 0;

/// Estonian PIN1 `pwdFlags` observed on card: 4 unused bits,
/// case-sensitive + local + initialized + needs-padding +
/// exchangeRefData.
const ESTONIAN_PIN1_FLAGS: &[u8] = &[0x04, 0xCC, 0x10];

/// Estonian PUK `pwdFlags` observed on card: 1 unused bit,
/// unblockingPassword + needs-padding set.
const ESTONIAN_PUK_FLAGS: &[u8] = &[0x01, 0xFE];

/// Common authId of PIN1 and protecting PUK in fixtures.
const AUTH_ID_PIN1: u8 = 1;

const AUTH_ID_PUK: u8 = 3;

/// Default `padChar` in fixtures.
const PAD_CHAR_ZERO: u8 = 0x00;

/// Alternate `padChar` (e.g. IDEMIA / IAS-ECC style).
const PAD_CHAR_FF: u8 = 0xFF;

/// Context tag for an authentication object of another kind.
const OTHER_AUTHENTICATION_KIND_TAG: u8 = 0xA1;

/// Zero padding after the objects.
const PADDING_LENGTH: usize = 16;

/// A magnitude above one octet.
const TWO_OCTET_LENGTH: u16 = 300;

/// Malformed BIT STRING unused-bit count above 7.
const INVALID_UNUSED_BITS: u8 = 8;

/// Two-octet padChar, prohibited by PKCS#15 SIZE(1).
const TWO_OCTET_PAD_CHAR: &[u8] = &[0x00, 0xFF];

fn tag(value: u16) -> u8 {
    u8::try_from(value).expect("one-octet tag")
}

fn integer(value: u8) -> Vec<u8> {
    if value.leading_zeros() == 0 {
        vec![END_OF_CONTENTS_OCTET, value]
    } else {
        vec![value]
    }
}

#[derive(Clone, Copy)]
struct Fixture {
    auth_id: u8,
    protecting_auth_id: Option<u8>,
    flags: &'static [u8],
    password_type: u8,
    min: u8,
    stored: u8,
    max: Option<u8>,
    reference: Option<u8>,
    pad_char: Option<&'static [u8]>,
}

const EMPTY_FLAGS: &[u8] = &[FLAGS_UNUSED_BITS, FLAGS_OCTET];

const ZERO_PAD_SLICE: &[u8] = &[PAD_CHAR_ZERO];

const FF_PAD_SLICE: &[u8] = &[PAD_CHAR_FF];

impl Fixture {
    const fn citizen(reference: u8, min: u8) -> Self {
        Self {
            auth_id: AUTH_ID_PIN1,
            protecting_auth_id: None,
            flags: EMPTY_FLAGS,
            password_type: PASSWORD_TYPE_ASCII_NUMERIC,
            min,
            stored: CITIZEN_STORED_LENGTH,
            max: None,
            reference: Some(reference),
            pad_char: Some(ZERO_PAD_SLICE),
        }
    }
}

fn attributes(fixture: Fixture) -> Vec<u8> {
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(tag(<BitString as BerTag>::TAG), fixture.flags)
        .expect("encodes");
    fields
        .push_tlv(tag(ENUMERATED_TAG), &[fixture.password_type])
        .expect("encodes");
    fields
        .push_tlv(tag(<Integer as BerTag>::TAG), &integer(fixture.min))
        .expect("encodes");
    fields
        .push_tlv(tag(<Integer as BerTag>::TAG), &integer(fixture.stored))
        .expect("encodes");
    if let Some(max) = fixture.max {
        fields
            .push_tlv(tag(<Integer as BerTag>::TAG), &integer(max))
            .expect("encodes");
    }
    if let Some(reference) = fixture.reference {
        fields
            .push_tlv(tag(PWD_REFERENCE_TAG), &integer(reference))
            .expect("encodes");
    }
    if let Some(pad) = fixture.pad_char {
        fields
            .push_tlv(tag(<OctetString as BerTag>::TAG), pad)
            .expect("encodes");
    }
    fields.finish()
}

fn object_around(auth_id: u8, protecting_auth_id: Option<u8>, attributes: &[u8]) -> Vec<u8> {
    let mut common = BerEncoder::default();
    common
        .push_tlv(tag(<Utf8String as BerTag>::TAG), b"perustunnusluku")
        .expect("encodes");
    if let Some(protecting) = protecting_auth_id {
        common
            .push_tlv(tag(<OctetString as BerTag>::TAG), &[protecting])
            .expect("encodes");
    }
    let mut class = BerEncoder::default();
    class
        .push_tlv(tag(<OctetString as BerTag>::TAG), &[auth_id])
        .expect("encodes");
    let mut typed = BerEncoder::default();
    typed
        .push_tlv(tag(<Sequence as BerTag>::TAG), attributes)
        .expect("encodes");
    let mut object = BerEncoder::default();
    object
        .push_tlv(tag(<Sequence as BerTag>::TAG), &common.finish())
        .expect("encodes");
    object
        .push_tlv(tag(<Sequence as BerTag>::TAG), &class.finish())
        .expect("encodes");
    object
        .push_tlv(tag(TYPE_ATTRIBUTES_TAG), &typed.finish())
        .expect("encodes");
    let mut outer = BerEncoder::default();
    outer
        .push_tlv(tag(<Sequence as BerTag>::TAG), &object.finish())
        .expect("encodes");
    outer.finish()
}

fn file(fixtures: &[Fixture]) -> Vec<u8> {
    fixtures
        .iter()
        .flat_map(|fixture| {
            object_around(
                fixture.auth_id,
                fixture.protecting_auth_id,
                &attributes(*fixture),
            )
        })
        .collect()
}

fn range(min: u8, max: u8) -> PasswordLengthRange {
    PasswordLengthRange::new(min, max).expect("valid range")
}
