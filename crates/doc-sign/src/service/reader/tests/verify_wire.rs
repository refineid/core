// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_auth::credentials::{FINEID_PIN2_MIN_LENGTH, PIN_MAX_LENGTH, PIN_MIN_LENGTH};
use refineid_auth::verify::VERIFY_INS;
use refineid_auth::{PinReferenceScheme, PinSlot};

use refineid_apdu::iso7816::SelectFile;

use super::super::{SignSlot, unlock_slot_key};
use crate::pin::{CardPin, PinRole};
use crate::test_util::{TestResult, check, check_true};
use refineid_auth::UnvalidatedSecret;

/// Offset of P2 in a command APDU (ISO 7816-4 s5.1).
const P2_INDEX: usize = 3;
/// Offset of `Lc` in a short command APDU (ISO 7816-4 s5.1).
const LC_INDEX: usize = 4;
/// Offset of a short command's data field: the header and `Lc`.
const DATA_INDEX: usize = LC_INDEX + 1;
/// A PIN at the longest length either role accepts.
const LONGEST_PIN: &[u8] = b"135792468024";

/// Offset of INS in a command APDU (ISO 7816-4 s5.1).
const INS_INDEX: usize = 1;
/// Number of SELECT commands before PIN 2 VERIFY (MF + DF.ESIGN).
const QUALIFIED_SELECT_COUNT: usize = 2;

/// Records every command's wire, plain and credential apart, and
/// accepts it.
#[derive(Default)]
struct Recorder {
    plain: Vec<Vec<u8>>,
    commands: Vec<Vec<u8>>,
}

impl Recorder {
    /// The INS byte of every plain command, in order.
    fn plain_instructions(&self) -> Vec<Option<u8>> {
        self.plain
            .iter()
            .map(|wire| wire.get(INS_INDEX).copied())
            .collect()
    }
}

impl CardTransport for Recorder {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        if let Some(response) = refineid_auth::activation::configured_response(command) {
            return Ok(response);
        }
        self.plain.push(command.as_bytes().to_vec());
        Ok(TransportOutcome::Response(success()))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.commands.push(command.expose_wire(<[u8]>::to_vec));
        Ok(TransportOutcome::Response(success()))
    }
}

fn success() -> ResponseApdu {
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    ResponseApdu {
        body: Vec::new(),
        sw1,
        sw2,
    }
}

#[test]
fn organization_signing_verify_sends_a_twelve_digit_pin_unpadded() -> TestResult {
    check(&LONGEST_PIN.len(), &PIN_MAX_LENGTH, "fixture length")?;
    for (slot, pin_slot) in [
        (SignSlot::Qualified, PinSlot::Pin2),
        (SignSlot::Authentication, PinSlot::Pin1),
    ] {
        let mut card = Recorder::default();
        let pin = CardPin::reconstruct(
            slot.pin_role(),
            UnvalidatedSecret::from_owned_bytes(LONGEST_PIN.to_vec()),
        )?;
        let scheme = PinReferenceScheme::Organizational;
        drop(unlock_slot_key(&mut card, slot, scheme, None, pin)?);
        let [wire] = card.commands.as_slice() else {
            return Err("one VERIFY".into());
        };
        check(
            &wire.get(P2_INDEX).copied(),
            &Some(scheme.reference(pin_slot)),
            "organization reference",
        )?;
        check(
            &wire.get(LC_INDEX).copied().map(usize::from),
            &Some(LONGEST_PIN.len()),
            "Lc is the typed length",
        )?;
        check(&wire.get(DATA_INDEX..), &Some(LONGEST_PIN), "bare digits")?;
        // PIN 2 is sent only once SELECT MF and SELECT DF.ESIGN
        // made the qualified key's directory current; PIN 1 is
        // sent where the caller selected. Either VERIFY probes
        // the counter first.
        let mut plain = match slot {
            SignSlot::Qualified => vec![Some(SelectFile::INS); QUALIFIED_SELECT_COUNT],
            SignSlot::Authentication => Vec::new(),
        };
        // Each organizational PIN reports its state separately.
        plain.extend([Some(VERIFY_INS), Some(VERIFY_INS)]);
        check(
            &card.plain_instructions(),
            &plain,
            "SELECTs and the counter probe before VERIFY",
        )?;
    }
    Ok(())
}

#[test]
fn a_pin2_below_the_fineid_minimum_reaches_the_card() -> TestResult {
    // Signing does not read the card's PIN lengths, so every PIN 2
    // the role type carries goes to the card, which decides.
    let short_length = FINEID_PIN2_MIN_LENGTH - 1;
    for scheme in [
        PinReferenceScheme::Citizen,
        PinReferenceScheme::Organizational,
    ] {
        let mut card = Recorder::default();
        let short = CardPin::reconstruct(
            PinRole::Pin2,
            UnvalidatedSecret::from_owned_bytes(LONGEST_PIN[..short_length].to_vec()),
        )?;
        drop(unlock_slot_key(
            &mut card,
            SignSlot::Qualified,
            scheme,
            None,
            short,
        )?);
        let [wire] = card.commands.as_slice() else {
            return Err("one VERIFY".into());
        };
        check(
            &wire.get(P2_INDEX).copied(),
            &Some(scheme.reference(PinSlot::Pin2)),
            "PIN 2 reference",
        )?;
    }
    Ok(())
}

#[test]
fn a_pin_below_the_role_minimum_never_becomes_a_pin() -> TestResult {
    let shorter = LONGEST_PIN[..PIN_MIN_LENGTH - 1].to_vec();
    check_true(
        CardPin::reconstruct(PinRole::Pin2, UnvalidatedSecret::from_owned_bytes(shorter)).is_err(),
        "refused at entry",
    )
}

#[test]
fn a_thirteen_digit_pin_never_becomes_a_pin() -> TestResult {
    let mut longer = LONGEST_PIN.to_vec();
    longer.extend_from_slice(&LONGEST_PIN[..1]);
    check(&longer.len(), &(PIN_MAX_LENGTH + 1), "fixture length")?;
    check_true(
        CardPin::reconstruct(PinRole::Pin2, UnvalidatedSecret::from_owned_bytes(longer)).is_err(),
        "refused at entry",
    )
}
