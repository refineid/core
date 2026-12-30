// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    CHANGE_P1_CURRENT_THEN_NEW, CHANGE_REFERENCE_DATA_INS, CardPinLengths, ManageOutcome,
    PinManageOps, RESET_P1_CODE_THEN_NEW, RESET_P1_NEW_ONLY, RESET_RETRY_COUNTER_INS,
    classify_manage_sw,
};

pub(super) use crate::activation::{
    ActivationCode, ActivationReport, ActivationScheme, GET_DATA_INS, PIN_CHANGED_FLAG_UNCHANGED,
    PIN_CHANGED_LEN, PIN_CHANGED_TAG_HIGH, PIN_CHANGED_TAG_LOW,
};

pub(super) use crate::credentials::{
    PIN_MAX_LENGTH, PIN_MIN_LENGTH, Pin1, Pin2, Puk, UnvalidatedSecret,
};

pub(super) use crate::verify::{CREDENTIAL_BODY_SCRATCH, VERIFY_INS, VERIFY_P1};

pub(super) use crate::{
    AuthError, FlooredCredential, PIN_STORED_LENGTH, PUK_REFERENCE_ORGANIZATIONAL,
    PinReferenceScheme, PinSlot, PinStatus, RetryFloorRefusal, check_retry_floor,
};

pub(super) use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
    TransportOutcome,
};

mod part_1;

mod part_2;

mod part_3;

/// A retry count for the tests.
const TWO_RETRIES: u8 = 2;

/// Retry count of a pristine credential.
const RETRIES_PRISTINE: u8 = 5;

/// Retry count after one wrong try.
const RETRIES_ONE_SPENT: u8 = 4;

/// Retry count after two wrong tries on FINEID (pristine on Estonian).
const RETRIES_THREE: u8 = 3;

/// Lowest retry count the floor serves.
const RETRIES_FLOOR: u8 = 2;

/// Commands a refused counter probe leaves on the wire: the probe.
const PROBE_ONLY_COMMAND_COUNT: usize = 1;

/// Commands a refusal after the citizen container read leaves on the
/// wire: the probe, then GET DATA.
const CONTAINER_READ_COMMAND_COUNT: usize = 2;

/// Commands the citizen unblock sends: the PUK probe, then the reset.
const CITIZEN_UNBLOCK_COMMAND_COUNT: usize = 2;

/// Commands a change sends: the PIN's counter probe, then the CHANGE
/// REFERENCE DATA.
const CHANGE_COMMAND_COUNT: usize = 2;

/// Wire index of the CHANGE REFERENCE DATA in a change: after the
/// counter probe.
const CHANGE_INDEX: usize = 1;

/// Retry count one wrong try from lockout (below the floor).
const RETRIES_LOCKDOWN_IMMINENT: u8 = 1;

/// Retry count of an exhausted PIN.
const RETRIES_EXHAUSTED: u8 = 0;

/// A valid new-PIN2 fixture, six digits.
const NEW_PIN2_DIGITS: &[u8] = b"567890";

/// Commands the organizational unblock sends: the PUK probe, a VERIFY
/// then a RESET.
const ORG_UNBLOCK_COMMAND_COUNT: usize = 3;

/// Wire index of the class byte. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const CLA_INDEX: usize = 0;

/// Wire index of the instruction byte. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const INS_INDEX: usize = 1;

/// Wire index of the P1 byte. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P1_INDEX: usize = 2;

/// Wire index of the P2 reference byte. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P2_INDEX: usize = 3;

/// Wire index of the Lc byte.
const LC_INDEX: usize = 4;

/// Wire offset of the data field: past the header and the Lc byte.
const DATA_OFFSET: usize = 5;

/// A valid PUK fixture, eight digits.
const PUK_DIGITS: &[u8] = b"12345678";

/// A valid current-PIN fixture.
const CURRENT_DIGITS: &[u8] = b"1234";

/// A valid new-PIN fixture.
const NEW_DIGITS: &[u8] = b"5678";

/// A current PIN at the longest length either role accepts.
const LONGEST_CURRENT_DIGITS: &[u8] = b"135792468024";

/// A new PIN at the longest length either role accepts.
const LONGEST_NEW_DIGITS: &[u8] = b"975318642086";

fn response(sw: StatusWord) -> ResponseApdu {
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

/// The counter-safe PUK probe's answer at `count` tries left.
fn puk_counter(count: u8) -> StatusWord {
    StatusWord::PinIncorrect {
        retries: PinRetries::from_nibble(count).expect("fits a nibble"),
    }
}

/// A PIN's counter-safe probe answer at `count` tries left, the same
/// status word the PUK probe answers.
fn pin_counter(count: u8) -> StatusWord {
    puk_counter(count)
}

/// A PUK probe answer the floor serves.
fn puk_counter_served() -> StatusWord {
    puk_counter(RETRIES_PRISTINE)
}

fn puk(digits: &[u8]) -> Puk {
    Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec()))
        .expect("valid PUK fixture")
}

/// Records each credential command's wire and answers with the next
/// scripted status word.
struct Recorder {
    commands: Vec<Vec<u8>>,
    responses: Vec<StatusWord>,
    cursor: usize,
}

impl Recorder {
    fn new(responses: Vec<StatusWord>) -> Self {
        Self {
            commands: vec![],
            responses,
            cursor: 0,
        }
    }
}

impl CardTransport for Recorder {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        if let Some(response) = crate::activation::configured_response(command) {
            return Ok(response);
        }
        // The extra counter-safe probe of the other organizational PIN.
        if self.cursor > 0
            && command.as_bytes()[INS_INDEX] == VERIFY_INS
            && [PinSlot::Pin1, PinSlot::Pin2].into_iter().any(|slot| {
                command.as_bytes()[P2_INDEX] == PinReferenceScheme::Organizational.reference(slot)
            })
        {
            return Ok(TransportOutcome::Response(response(pin_counter(
                RETRIES_PRISTINE,
            ))));
        }
        self.commands.push(command.as_bytes().to_vec());
        let sw = *self
            .responses
            .get(self.cursor)
            .ok_or_else(|| format!("script exhausted at command {}", self.cursor))?;
        self.cursor += 1;
        Ok(TransportOutcome::Response(response(sw)))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.commands.push(command.expose_wire(<[u8]>::to_vec));
        let sw = *self
            .responses
            .get(self.cursor)
            .ok_or_else(|| format!("script exhausted at command {}", self.cursor))?;
        self.cursor += 1;
        Ok(TransportOutcome::Response(response(sw)))
    }
}

/// Unblock `slot` under `scheme` against a card whose PUK probe
/// answers `probe` and every later command succeeds.
fn unblock_against(
    scheme: PinReferenceScheme,
    slot: PinSlot,
    probe: StatusWord,
) -> (Result<ManageOutcome, AuthError<String>>, Recorder) {
    let mut transport = Recorder::new(vec![probe, StatusWord::Success, StatusWord::Success]);
    let result = match slot {
        PinSlot::Pin1 => transport.unblock_pin1(
            &CardPinLengths::not_listed(scheme),
            puk(PUK_DIGITS),
            pin1(NEW_DIGITS),
        ),
        PinSlot::Pin2 => transport.unblock_pin2(
            &CardPinLengths::not_listed(scheme),
            puk(PUK_DIGITS),
            pin2(NEW_PIN2_DIGITS),
        ),
    };
    (result, transport)
}

/// Both credential numberings.
const SCHEMES: &[PinReferenceScheme] = &[
    PinReferenceScheme::Citizen,
    PinReferenceScheme::Organizational,
];

/// The current and new PIN, back to back at their typed lengths, as
/// the organizational CHANGE REFERENCE DATA carries them.
fn back_to_back(current: &[u8], new: &[u8]) -> Vec<u8> {
    let mut both = current.to_vec();
    both.extend_from_slice(new);
    both
}

/// Change `slot` under `scheme` against a card whose counter probe
/// answers `probe` and whose change, if sent, answers `change`.
fn change_against(
    scheme: PinReferenceScheme,
    slot: PinSlot,
    probe: StatusWord,
    change: StatusWord,
) -> (Result<ManageOutcome, AuthError<String>>, Recorder) {
    let mut transport = Recorder::new(vec![probe, change]);
    let lengths = CardPinLengths::not_listed(scheme);
    let result = match slot {
        PinSlot::Pin1 => transport.change_pin1(&lengths, pin1(CURRENT_DIGITS), pin1(NEW_DIGITS)),
        PinSlot::Pin2 => {
            transport.change_pin2(&lengths, pin2(NEW_PIN2_DIGITS), pin2(NEW_PIN2_DIGITS))
        }
    };
    (result, transport)
}

/// A preset activation PIN fixture, seven digits.
const ACTIVATION_PIN_DIGITS: &[u8] = b"7654321";

/// Commands a preset activation of both PINs sends: the PIN 1
/// container read and counter probe, the same for PIN 2, then one
/// CHANGE REFERENCE DATA per PIN, refreshing evidence between writes.
const PRESET_ACTIVATION_INSTRUCTIONS: &[u8] = &[
    GET_DATA_INS,
    VERIFY_INS,
    GET_DATA_INS,
    VERIFY_INS,
    CHANGE_REFERENCE_DATA_INS,
    GET_DATA_INS,
    VERIFY_INS,
    GET_DATA_INS,
    VERIFY_INS,
    CHANGE_REFERENCE_DATA_INS,
];

/// Wire index of the first CHANGE REFERENCE DATA in a preset
/// activation of both PINs.
const PRESET_PIN1_CHANGE_INDEX: usize = 4;

/// Wire index of the second CHANGE REFERENCE DATA in a preset
/// activation of both PINs.
const PRESET_PIN2_CHANGE_INDEX: usize = PRESET_ACTIVATION_INSTRUCTIONS.len() - 1;

/// A citizen card under the preset activation PIN scheme: its PIN
/// container reports each PIN unchanged since manufacture, its
/// counter-safe probes answer the scripted status of each PIN, and
/// every credential command succeeds. Records every command's wire in
/// order.
struct PresetCard {
    pin1_probe: StatusWord,
    pin2_probe: StatusWord,
    commands: Vec<Vec<u8>>,
}

impl PresetCard {
    fn new(pin1_probe: StatusWord, pin2_probe: StatusWord) -> Self {
        Self {
            pin1_probe,
            pin2_probe,
            commands: vec![],
        }
    }

    /// Activate under the preset scheme with the citizen numbering.
    fn activate(
        &mut self,
        new_pin1: Option<Pin1>,
        new_pin2: Option<Pin2>,
    ) -> Result<ActivationReport, AuthError<String>> {
        let code = ActivationCode::reconstruct(
            UnvalidatedSecret::from_owned_bytes(ACTIVATION_PIN_DIGITS.to_vec()),
            ActivationScheme::PresetActivationPin,
        )
        .expect("valid preset activation PIN fixture");
        self.activate_bound(
            &CardPinLengths::not_listed(PinReferenceScheme::Citizen),
            code,
            new_pin1,
            new_pin2,
            |_| Ok::<(), AuthError<String>>(()),
        )
    }

    fn sent_a_change(&self) -> bool {
        self.commands
            .iter()
            .any(|wire| wire[INS_INDEX] == CHANGE_REFERENCE_DATA_INS)
    }
}

impl CardTransport for PresetCard {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let wire = command.as_bytes().to_vec();
        let pin1_reference = PinReferenceScheme::Citizen.reference(PinSlot::Pin1);
        let pin2_reference = PinReferenceScheme::Citizen.reference(PinSlot::Pin2);
        let answer = match (wire[INS_INDEX], wire[P2_INDEX]) {
            (GET_DATA_INS, _) => ResponseApdu {
                body: vec![
                    PIN_CHANGED_TAG_HIGH,
                    PIN_CHANGED_TAG_LOW,
                    PIN_CHANGED_LEN,
                    PIN_CHANGED_FLAG_UNCHANGED,
                ],
                ..response(StatusWord::Success)
            },
            (VERIFY_INS, reference) if reference == pin1_reference => response(self.pin1_probe),
            (VERIFY_INS, reference) if reference == pin2_reference => response(self.pin2_probe),
            _ => response(StatusWord::ReferenceDataNotFound),
        };
        self.commands.push(wire);
        Ok(TransportOutcome::Response(answer))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.commands.push(command.expose_wire(<[u8]>::to_vec));
        Ok(TransportOutcome::Response(response(StatusWord::Success)))
    }
}

/// The card's probes with `slot` answering `probe` and the other PIN
/// pristine.
fn preset_card_with(slot: PinSlot, probe: StatusWord) -> PresetCard {
    let pristine = pin_counter(RETRIES_PRISTINE);
    match slot {
        PinSlot::Pin1 => PresetCard::new(probe, pristine),
        PinSlot::Pin2 => PresetCard::new(pristine, probe),
    }
}
