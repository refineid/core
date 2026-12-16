// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    CertSlot, ChipSerial, EcCurve, KeyRef, ReaderSignError, SignError, SignSlot, StatusWord,
    VerifyOutcome, ensure_expected_serial, sign_err_to_kind,
};

pub(super) use crate::test_util::{TestResult, check, check_true};

pub(super) use refineid_apdu::PinRetries;

mod part_1;

// ---- ReaderSignError Display: each arm renders an
// operator-facing line; the PIN arms also pivot on the slot
// label and the VerifyOutcome shape. ----

fn pin_retries(n: u8) -> Result<PinRetries, Box<dyn core::error::Error>> {
    PinRetries::from_nibble(n).ok_or_else(|| "bad nibble".into())
}

// ---- The flow on a synthetic card: the PIN is asked for only once
// the card is found and its counter served, the card is bound
// across the prompt, and a refused PIN is forgotten. ----

mod synthetic_card;
mod verify_wire;
