// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Scheme-aware PIN and PUK preflight preparation for card operations.
//!
//! Resolves the card's [`PinReferenceScheme`] (citizen, organizational, or
//! Estonian eID) before probing retry counters so organizational cards
//! (FINEID S4-2) are probed under their own references (and inside
//! `DF.ESIGN` for Signature PIN 2) and Estonian eID cards are probed under
//! their shared eID CIA applet PIN 1, PIN 2, and PUK references.

use super::session::{QualifiedApplication, locate_qualified_application};
use refineid_apdu::CardTransport;
use refineid_auth::{CardPinLengths, PinManageOps, PinOps, PinReferenceScheme, PinSlot, PinStatus};
use refineid_pkcs15::Pkcs15Ops;

/// Select the application holding Signature PIN 2 for `scheme`:
/// `DF.ESIGN` on organizational cards, or the discovered Estonian
/// qualified-signature application AID when an Estonian eID card publishes a
/// distinct qualified application via `EF.DIR`.
fn select_pin2_application<T: CardTransport>(
    tx: &mut T,
    scheme: PinReferenceScheme,
) -> Result<(), PinPrepareFailure> {
    match scheme {
        PinReferenceScheme::Organizational => tx
            .select_esign_directory()
            .map_err(|_error| PinPrepareFailure::Session),
        PinReferenceScheme::Estonian => select_estonian_pin2_application(tx),
        PinReferenceScheme::Citizen => Ok(()),
    }
}

/// Select the Estonian qualified-signature application when a split-application
/// card publishes a distinct AID via `EF.DIR`; otherwise stay in `PKCS15_AID`.
fn select_estonian_pin2_application<T: CardTransport>(tx: &mut T) -> Result<(), PinPrepareFailure> {
    let selected = locate_qualified_application(tx).map_err(|_| PinPrepareFailure::Session)?;
    match selected {
        QualifiedApplication::Distinct(aid) => tx.select_application(&aid),
        // The shared CIA application holds PIN objects even on a card
        // without a separate qualified key directory.
        QualifiedApplication::Standard | QualifiedApplication::Absent => {
            tx.select_pkcs15_application()
        }
    }
    .map_err(|_| PinPrepareFailure::Session)
}

/// Which step of scheme-aware PIN/PUK preparation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinPrepareFailure {
    /// Selecting the PKCS#15 application or resolving the card's numbering failed.
    Session,
    /// Reading the card's accepted PIN/PUK lengths (`EF.AOD` / PIN containers) failed.
    PinLengths,
}

/// Select the PKCS#15 application, resolve the card's credential numbering,
/// and read `slot`'s counter-safe retry status under that numbering.
///
/// For Signature PIN 2 on an organizational card, selects `DF.ESIGN` before
/// probing so the local PIN SIG security-data object is in scope.
///
/// # Errors
/// Reports a failed application, counter or length probe without presenting a credential.
pub fn prepare_pin_verify<T: CardTransport>(
    tx: &mut T,
    slot: PinSlot,
) -> Result<(PinReferenceScheme, PinStatus), PinPrepareFailure> {
    tx.select_pkcs15_application()
        .map_err(|_error| PinPrepareFailure::Session)?;
    let (scheme, pin1_status) = tx
        .pin1_status_and_scheme()
        .map_err(|_error| PinPrepareFailure::Session)?;
    if slot == PinSlot::Pin1 {
        return Ok((scheme, pin1_status));
    }
    select_pin2_application(tx, scheme)?;
    let status = tx
        .pin_status_with_scheme(scheme, PinSlot::Pin2)
        .map_err(|_error| PinPrepareFailure::Session)?;
    Ok((scheme, status))
}

/// Select the PKCS#15 application, read the card's accepted PIN lengths
/// (which resolves the card's credential numbering), and probe `slot`'s
/// counter-safe retry status under that resolved numbering.
///
/// For Signature PIN 2 on an organizational card, selects `DF.ESIGN` before
/// probing; for an Estonian split-application card, selects its discovered
/// qualified-signature application AID so both the counter probe and the
/// subsequent `CHANGE REFERENCE DATA` command run in the right scope.
///
/// # Errors
/// Reports a failed application, counter or length probe without presenting a credential.
pub fn prepare_pin_change<T: CardTransport>(
    tx: &mut T,
    slot: PinSlot,
) -> Result<(CardPinLengths, PinStatus), PinPrepareFailure> {
    tx.select_pkcs15_application()
        .map_err(|_error| PinPrepareFailure::Session)?;
    let lengths = tx
        .read_card_pin_lengths()
        .map_err(|_error| PinPrepareFailure::PinLengths)?;
    if slot == PinSlot::Pin2 {
        select_pin2_application(tx, lengths.numbering())?;
    }
    let status = tx
        .pin_status_with_scheme(lengths.numbering(), slot)
        .map_err(|_error| PinPrepareFailure::Session)?;
    Ok((lengths, status))
}

/// Select the PKCS#15 application, read the card's accepted PIN/PUK lengths
/// (which resolves the card's credential numbering), and probe the PUK's
/// counter-safe retry status under that resolved numbering.
///
/// # Errors
/// Reports a failed application, counter or length probe without presenting a credential.
pub fn prepare_pin_unblock<T: CardTransport>(
    tx: &mut T,
) -> Result<(CardPinLengths, PinStatus), PinPrepareFailure> {
    tx.select_pkcs15_application()
        .map_err(|_error| PinPrepareFailure::Session)?;
    let lengths = tx
        .read_card_pin_lengths()
        .map_err(|_error| PinPrepareFailure::PinLengths)?;
    let status = tx
        .probe_puk_status_with_scheme(lengths.numbering())
        .map_err(|_error| PinPrepareFailure::Session)?;
    Ok((lengths, status))
}

#[cfg(test)]
mod tests;
