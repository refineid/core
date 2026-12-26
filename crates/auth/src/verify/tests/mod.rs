// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    AuthError, CREDENTIAL_BODY_MAX, CREDENTIAL_BODY_SCRATCH, PIN_STORED_LENGTH, PIN1_REFERENCE,
    PIN1_REFERENCE_ORGANIZATIONAL, PIN2_REFERENCE, PIN2_REFERENCE_ORGANIZATIONAL, PinOps,
    PinPadByte, PinReferenceScheme, PinSlot, PinStatus, VERIFY_INS, VERIFY_P1, VerifyOutcome,
    classify_pin_status_sw, classify_verify_sw, write_credential_blocks,
};

pub(super) use crate::credentials::{PIN_MAX_LENGTH, Pin1, Pin2, UnvalidatedSecret};

pub(super) use crate::retry_risk::{FlooredCredential, RetryFloorRefusal};

pub(super) use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
    TransportOutcome,
};

mod part_1;

mod part_2;

/// A retry count for the classifier tests.
const THREE_RETRIES: u8 = 3;

/// Lowest retry count served by the retry floor.
const RETRIES_FLOOR: u8 = 2;

/// Retry count one wrong try from lockout (refused by the floor).
const RETRIES_LOCKDOWN_IMMINENT: u8 = 1;

/// Retry count of an exhausted PIN.
const RETRIES_EXHAUSTED: u8 = 0;

/// Length of the PIN fixture used in the block tests.
const PIN_FIXTURE_LEN: usize = 4;

/// Digits shared by the exact-wire tests.
const WIRE_DIGITS: &[u8] = b"1234";

/// A PIN at the longest length either role accepts.
const LONGEST_DIGITS: &[u8] = b"135792468024";

/// Length of a VERIFY header: class, instruction, P1, P2.
const HEADER_LENGTH: usize = 4;

/// A VERIFY header for `reference`, built from named constants so the
/// wire tests carry no bare byte values.
fn verify_header(reference: u8) -> [u8; HEADER_LENGTH] {
    [ApduClass::Plain.as_byte(), VERIFY_INS, VERIFY_P1, reference]
}

fn scripted_response(sw: StatusWord) -> ResponseApdu {
    let [sw1, sw2] = sw.as_u16().to_be_bytes();
    ResponseApdu {
        body: vec![],
        sw1,
        sw2,
    }
}

fn pin1(digits: &[u8]) -> Pin1 {
    Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec()))
        .expect("valid PIN1 fixture")
}

fn pin2(digits: &[u8]) -> Pin2 {
    Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec()))
        .expect("valid PIN2 fixture")
}

/// Records the last plain and credential wire the trait produced,
/// answering every plain exchange (the counter-safe probe) with
/// `probe_sw` and every credential exchange with `credential_sw`.
struct WireRecorder {
    plain: Option<Vec<u8>>,
    plain_all: Vec<Vec<u8>>,
    credential: Option<Vec<u8>>,
    probe_sw: StatusWord,
    credential_sw: StatusWord,
}

impl WireRecorder {
    /// A card answering every exchange with `sw`.
    fn new(sw: StatusWord) -> Self {
        Self::answering(sw, sw)
    }

    /// A card answering the probe with `probe_sw` and the credential
    /// command with `credential_sw`.
    fn answering(probe_sw: StatusWord, credential_sw: StatusWord) -> Self {
        Self {
            plain: None,
            plain_all: Vec::new(),
            credential: None,
            probe_sw,
            credential_sw,
        }
    }
}

impl CardTransport for WireRecorder {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.plain_all.push(command.as_bytes().to_vec());
        if let Some(response) = crate::activation::configured_response(command) {
            return Ok(response);
        }
        let wire = command.as_bytes().to_vec();
        self.plain = Some(wire);
        Ok(TransportOutcome::Response(scripted_response(self.probe_sw)))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.credential = Some(command.expose_wire(<[u8]>::to_vec));
        Ok(TransportOutcome::Response(scripted_response(
            self.credential_sw,
        )))
    }
}

/// A counter-safe probe answer at `count` tries left.
fn counter(count: u8) -> StatusWord {
    StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(count).expect("fits a nibble"),
    }
}

/// VERIFY `slot`'s PIN under `scheme` against `transport`.
fn verify_slot(
    transport: &mut WireRecorder,
    scheme: PinReferenceScheme,
    slot: PinSlot,
) -> Result<VerifyOutcome, AuthError<String>> {
    match slot {
        PinSlot::Pin1 => transport.verify_pin1_with_scheme(scheme, pin1(WIRE_DIGITS)),
        PinSlot::Pin2 => transport.verify_pin2_with_scheme(scheme, pin2(WIRE_DIGITS)),
    }
}

struct ScriptedProbes {
    steps: Vec<([u8; HEADER_LENGTH], StatusWord)>,
    cursor: usize,
}

impl ScriptedProbes {
    fn new(steps: Vec<([u8; HEADER_LENGTH], StatusWord)>) -> Self {
        Self { steps, cursor: 0 }
    }

    fn assert_drained(&self) {
        assert_eq!(self.cursor, self.steps.len());
    }
}

impl CardTransport for ScriptedProbes {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let (expected, sw) = self
            .steps
            .get(self.cursor)
            .ok_or_else(|| format!("unexpected probe at step {}", self.cursor))?;
        assert_eq!(command.as_bytes(), expected.as_slice());
        self.cursor += 1;
        Ok(TransportOutcome::Response(scripted_response(*sw)))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("no credential expected during probe test".to_owned())
    }
}
