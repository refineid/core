// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
    TransportOutcome,
};

pub(super) use refineid_pkcs15::PasswordLengthRange;

pub(super) use super::{
    CHANNEL_NUMBERING, ChannelProof, Pin1PaceChannel, Pin2ChangeError, Pin2PaceChannel,
    PukPaceChannel, counter_after_unanswered, counter_after_verify, lowered_counter,
};

pub(super) use crate::credentials::{Pin1, Pin2, Puk, UnvalidatedSecret};

pub(super) use crate::manage::ManageOutcome;

pub(super) use crate::pin_lengths::CardPinLengths;

pub(super) use crate::verify::AuthError;

pub(super) use crate::verify::PinStatus;

pub(super) use crate::verify::VerifyOutcome;

mod part_1;

/// Tries of a pristine credential.
const PRISTINE: u8 = 5;

/// The lowest count the floor serves.
const AT_FLOOR: u8 = 3;

/// Just below the floor.
const BELOW_FLOOR: u8 = 2;

/// A status word outside the modeled set. ISO/IEC 7816-4 response status bytes SW1 and SW2.
const UNMODELED_SW: u16 = 0x6F00;

/// The PUK length a synthetic card lists, eight digits.
const LISTED_PUK_LENGTH: u8 = 8;

/// The PIN length a synthetic card lists, six digits.
const LISTED_PIN_LENGTH: u8 = 6;

/// A PUK longer than the listed length, within the role type.
const LONG_PUK: &[u8] = b"3141592653";

/// An eight-digit PUK matching [`LISTED_PUK_LENGTH`].
const LISTED_PUK: &[u8] = b"27182818";

/// A six-digit current PIN matching [`LISTED_PIN_LENGTH`].
const CURRENT_PIN: &[u8] = b"141421";

/// A new PIN 1.
const NEW_PIN1: &[u8] = b"161803";

/// A new PIN 2.
const NEW_PIN2: &[u8] = b"173205";

/// A PUK channel that records whether anything was sent.
struct SilentChannel {
    sent: usize,
}

impl CardTransport for SilentChannel {
    type Error = String;

    fn transmit(&mut self, _command: &CommandApdu) -> Result<TransportOutcome, String> {
        self.sent += 1;
        Err("nothing may be sent".to_owned())
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, String> {
        self.sent += 1;
        Err("nothing may be sent".to_owned())
    }
}

impl super::sealed::Sealed for SilentChannel {}

impl PukPaceChannel for SilentChannel {
    fn puk_counter(&self) -> PinStatus {
        remaining(PRISTINE)
    }

    fn lower_puk_counter(&mut self, _answer: ManageOutcome) {}

    fn mark_puk_counter_unanswered(&mut self) {}
}

fn tries(count: u8) -> PinRetries {
    PinRetries::from_nibble(count).expect("a nibble")
}

fn remaining(count: u8) -> PinStatus {
    PinStatus::Remaining(tries(count))
}

fn wrong(count: u8) -> ManageOutcome {
    ManageOutcome::WrongCredential {
        retries_left: tries(count),
    }
}

/// How a synthetic channel fails a credential command.
#[derive(Clone, Copy)]
enum CredentialFault {
    /// `transmit_credential` fails with a transport error.
    TransportError,
    /// `transmit_credential` reports a card-loss state transition.
    StateTransition,
}

/// A PACE channel whose plain commands succeed (unless `fail_plain`
/// is set) and whose credential commands fail with `fault`.
struct UnansweredChannel {
    counter: PinStatus,
    fail_plain: bool,
    fault: CredentialFault,
    credentials_sent: usize,
}

impl UnansweredChannel {
    const fn new(counter: PinStatus, fault: CredentialFault) -> Self {
        Self {
            counter,
            fail_plain: false,
            fault,
            credentials_sent: 0,
        }
    }
}

impl CardTransport for UnansweredChannel {
    type Error = String;

    fn transmit(&mut self, _command: &CommandApdu) -> Result<TransportOutcome, String> {
        if self.fail_plain {
            return Err("directory select failed".to_owned());
        }
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        Ok(TransportOutcome::Response(ResponseApdu {
            body: Vec::new(),
            sw1,
            sw2,
        }))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, String> {
        self.credentials_sent += 1;
        match self.fault {
            CredentialFault::TransportError => Err("secure messaging lost".to_owned()),
            CredentialFault::StateTransition => Ok(TransportOutcome::NoCard),
        }
    }
}

impl super::sealed::Sealed for UnansweredChannel {}

impl PukPaceChannel for UnansweredChannel {
    fn puk_counter(&self) -> PinStatus {
        self.counter
    }

    fn lower_puk_counter(&mut self, answer: ManageOutcome) {
        self.counter = lowered_counter(self.counter, answer);
    }

    fn mark_puk_counter_unanswered(&mut self) {
        self.counter = counter_after_unanswered(self.counter);
    }
}

impl Pin1PaceChannel for UnansweredChannel {
    fn pin1_counter(&self) -> PinStatus {
        self.counter
    }

    fn lower_pin1_counter(&mut self, answer: ManageOutcome) {
        self.counter = lowered_counter(self.counter, answer);
    }

    fn mark_pin1_counter_unanswered(&mut self) {
        self.counter = counter_after_unanswered(self.counter);
    }
}

impl Pin2PaceChannel for UnansweredChannel {
    fn pin2_counter(&self) -> PinStatus {
        self.counter
    }

    fn settle_pin2_counter(
        &mut self,
        answer: VerifyOutcome,
        _witness: crate::pace_channel::Pin2VerifyWitness,
    ) {
        self.counter = counter_after_verify(self.counter, answer);
    }

    fn lower_pin2_counter(&mut self, answer: ManageOutcome) {
        self.counter = lowered_counter(self.counter, answer);
    }

    fn mark_pin2_counter_unanswered(&mut self) {
        self.counter = counter_after_unanswered(self.counter);
    }
}

fn listed_lengths() -> CardPinLengths {
    let pin_range =
        PasswordLengthRange::new(LISTED_PIN_LENGTH, LISTED_PIN_LENGTH).expect("PIN range");
    let puk_range =
        PasswordLengthRange::new(LISTED_PUK_LENGTH, LISTED_PUK_LENGTH).expect("PUK range");
    CardPinLengths::from_card(CHANNEL_NUMBERING, None, |reference| {
        if reference == CHANNEL_NUMBERING.puk_reference() {
            Some(puk_range)
        } else {
            Some(pin_range)
        }
    })
}

fn pin1(bytes: &[u8]) -> Pin1 {
    Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(bytes.to_vec())).expect("valid PIN 1")
}

fn pin2(bytes: &[u8]) -> Pin2 {
    Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(bytes.to_vec())).expect("valid PIN 2")
}

fn puk(bytes: &[u8]) -> Puk {
    Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(bytes.to_vec())).expect("valid PUK")
}
