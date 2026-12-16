// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PIN management on channels PACE opened with the PUK, PIN 1 and PIN 2,
//! and the PIN 2 presentation on a channel PACE opened with PIN 2,
//! over the real handshake and secure-messaging layer against the
//! synthetic organizational card. The card side recovers every protected
//! command, so the tests pin the plain wire the card received, assembled
//! from the serializer's own named constants.

mod pin2;
mod puk_and_pin1;

use refineid_apdu::{ApduClass, PinRetries, ResponseApdu, StatusWord};
use refineid_auth::manage::{RESET_P1_NEW_ONLY, RESET_RETRY_COUNTER_INS};
use refineid_auth::{
    CardPinLengths, Pin1, Pin2, PinReferenceScheme, PinSlot, Puk, UnvalidatedSecret,
};

/// A synthetic PUK, eight ASCII digits.
// codeql[rust/hard-coded-cryptographic-value]: Synthetic test-only PUK fixture.
pub(super) const SYNTHETIC_PUK: &[u8] = b"31415926";
/// A synthetic PIN 1, the one PACE opened the PIN 1 channel with.
// codeql[rust/hard-coded-cryptographic-value]: Synthetic test-only PIN 1 fixture.
pub(super) const SYNTHETIC_PIN1: &[u8] = b"2718";
/// A synthetic new PIN 1.
pub(super) const NEW_PIN1: &[u8] = b"161803";
/// A synthetic new PIN 2.
pub(super) const NEW_PIN2: &[u8] = b"141421";
/// A synthetic PIN 2, the one PACE opened the PIN 2 channel with.
// codeql[rust/hard-coded-cryptographic-value]: Synthetic test-only PIN 2 fixture.
pub(super) const SYNTHETIC_PIN2: &[u8] = b"173205";
/// A PIN 2 the role type carries but shorter than the FINEID PIN 2
/// minimum a card that lists no length is held to (FINEID S4-1 v4.2
/// section 4.1).
pub(super) const SHORT_PIN2: &[u8] = b"1234";
/// The lowest count the floor serves.
pub(super) const TRIES_AT_FLOOR: u8 = 2;
/// Just below the floor (the last try).
pub(super) const TRIES_BELOW_FLOOR: u8 = 1;

fn digits(text: &[u8]) -> UnvalidatedSecret {
    UnvalidatedSecret::from_owned_bytes(text.to_vec())
}

pub(super) fn puk() -> Puk {
    Puk::reconstruct(digits(SYNTHETIC_PUK)).expect("valid PUK fixture")
}

pub(super) fn pin1(text: &[u8]) -> Pin1 {
    Pin1::reconstruct(digits(text)).expect("valid PIN 1 fixture")
}

pub(super) fn pin2(text: &[u8]) -> Pin2 {
    Pin2::reconstruct(digits(text)).expect("valid PIN 2 fixture")
}

pub(super) fn lengths() -> CardPinLengths {
    CardPinLengths::not_listed(PinReferenceScheme::Organizational)
}

pub(super) fn answer(status: StatusWord) -> ResponseApdu {
    let [sw1, sw2] = status.as_u16().to_be_bytes();
    ResponseApdu {
        body: Vec::new(),
        sw1,
        sw2,
    }
}

pub(super) fn tries(count: u8) -> PinRetries {
    PinRetries::from_nibble(count).expect("a nibble")
}

pub(super) fn counter(count: u8) -> StatusWord {
    StatusWord::PinIncorrect {
        retries: tries(count),
    }
}

/// A plain credential command as the card recovers it: header, Lc, data.
pub(super) fn plain(instruction: u8, p1: u8, p2: u8, data: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = data.concat();
    let mut wire = vec![
        ApduClass::Plain.as_byte(),
        instruction,
        p1,
        p2,
        u8::try_from(body.len()).expect("short"),
    ];
    wire.extend_from_slice(&body);
    wire
}

pub(super) fn reset_wire(slot: PinSlot, new: &[u8]) -> Vec<u8> {
    plain(
        RESET_RETRY_COUNTER_INS,
        RESET_P1_NEW_ONLY,
        PinReferenceScheme::Organizational.reference(slot),
        &[new],
    )
}
