// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    ActivationCode, ActivationScheme, CardActivationNeeds, DVV_PRESET_PIN_CUTOVER_EPOCH_SECONDS,
    PIN_ATTRIBUTES_LEN, PIN_ATTRIBUTES_TAG_HIGH, PIN_ATTRIBUTES_TAG_LOW, PIN_CHANGED_FLAG_CHANGED,
    PIN_CHANGED_FLAG_UNCHANGED, PIN_CHANGED_LEN, PIN_CHANGED_TAG_HIGH, PIN_CHANGED_TAG_LOW,
    PinChangeRecord, pin_awaits_activation, read_pin_change_record, read_puk_status_from_container,
};

pub(super) use crate::credentials::UnvalidatedSecret;

pub(super) use crate::verify::{AuthError, PinReferenceScheme, PinSlot, PinStatus};

pub(super) use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
    TransportOutcome,
};

mod part_1;

mod part_2;

const CUTOVER_BEFORE: i64 = 1_700_000_000;

const CUTOVER_AFTER: i64 = 1_800_000_000;

const EXACT_7_DIGITS: &[u8] = b"1234567";

const EXACT_8_DIGITS: &[u8] = b"12345678";

const SIX_DIGITS: &[u8] = b"123456";

fn input(bytes: &[u8]) -> UnvalidatedSecret {
    UnvalidatedSecret::from_owned_bytes(bytes.to_vec())
}

fn decide(numbering: PinReferenceScheme, validity_start: Option<i64>) -> Option<ActivationScheme> {
    ActivationScheme::from_numbering_and_validity_start(numbering, validity_start)
}

/// Retry count of a credential nobody has tried yet.
const RETRIES_PRISTINE: u8 = 5;

/// Retry count of a credential with no tries left.
const RETRIES_EXHAUSTED: u8 = 0;

fn remaining(count: u8) -> PinStatus {
    PinStatus::Remaining(PinRetries::from_nibble(count).expect("fits a nibble"))
}

fn pristine() -> PinStatus {
    remaining(RETRIES_PRISTINE)
}

fn exhausted() -> PinStatus {
    remaining(RETRIES_EXHAUSTED)
}

struct MockTransport {
    response: Result<ResponseApdu, String>,
    last_command: Option<Vec<u8>>,
}

impl MockTransport {
    fn success(body: Vec<u8>) -> Self {
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        Self {
            response: Ok(ResponseApdu { body, sw1, sw2 }),
            last_command: None,
        }
    }

    fn sw(sw: StatusWord) -> Self {
        let [sw1, sw2] = sw.as_u16().to_be_bytes();
        Self {
            response: Ok(ResponseApdu {
                body: vec![],
                sw1,
                sw2,
            }),
            last_command: None,
        }
    }

    fn error(err: &str) -> Self {
        Self {
            response: Err(err.to_owned()),
            last_command: None,
        }
    }
}

impl CardTransport for MockTransport {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.last_command = Some(command.as_bytes().to_vec());
        match &self.response {
            Ok(resp) => Ok(TransportOutcome::Response(resp.clone())),
            Err(e) => Err(e.clone()),
        }
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("credential transmit unused in activation tests".to_owned())
    }
}
