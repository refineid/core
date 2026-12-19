// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! FINEID factory activation pre-flight gate and transactional activation flow.

use refineid_apdu::CardTransport;
use refineid_auth::{
    ActivationScheme, CardPinLengths, FlooredCredential, ManageOutcome, Pin1, Pin2,
    PinManageOps as _, PinReferenceScheme, PinSlot, PinStatus, check_retry_floor_with_scheme,
};
use refineid_pcsc::ReaderAccessCap;
use refineid_pkcs15::Pkcs15Ops as _;

use crate::backend::CardOpsBackend;

use super::activate_types::{
    ActivateOptions, ActivatePreflightOutcome, ActivateReport, ActivationMode, ActivationTarget,
    ValidatedActivationCode, activation_continues_after_pin1,
};
use super::error::{CardPinError, auth_to_card_pin};
use super::manage::UnblockPinTarget;
use super::session::{ActivationCardContext, re_verify_session};
use super::types::{PinActivation, PinManageSlot, probe_pin_activation};

/// Ensures the card supports FINEID factory activation and extracts its
/// [`ActivationScheme`].
fn require_activation_scheme(
    ctx: &ActivationCardContext,
) -> Result<ActivationScheme, CardPinError> {
    ctx.scheme
        .filter(|_| ctx.numbering != PinReferenceScheme::Estonian)
        .ok_or(CardPinError::ActivationUnsupported)
}

/// Classifies per-PIN activation probes under `mode` and `target`.
const fn classify_preflight(
    mode: ActivationMode,
    target: ActivationTarget,
    pin1: PinActivation,
    pin2: PinActivation,
) -> ActivatePreflightOutcome {
    let awaits = match mode {
        ActivationMode::AllAwaiting => {
            matches!(pin1, PinActivation::AwaitsActivation)
                || matches!(pin2, PinActivation::AwaitsActivation)
        }
        ActivationMode::SelectedSlots => match target {
            ActivationTarget::Both => {
                matches!(pin1, PinActivation::AwaitsActivation)
                    && matches!(pin2, PinActivation::AwaitsActivation)
            }
            ActivationTarget::One(PinManageSlot::Pin1) => {
                matches!(pin1, PinActivation::AwaitsActivation)
            }
            ActivationTarget::One(PinManageSlot::Pin2) => {
                matches!(pin2, PinActivation::AwaitsActivation)
            }
        },
    };
    if awaits {
        ActivatePreflightOutcome::AwaitsActivation { pin1, pin2 }
    } else {
        ActivatePreflightOutcome::NothingAwaits { pin1, pin2 }
    }
}

/// Checks that the entered new PINs match the chosen [`ActivationMode`].
const fn validate_activation_entries(
    mode: ActivationMode,
    pin1: PinActivation,
    pin2: PinActivation,
    pin1_entered: bool,
    pin2_entered: bool,
    allow_reactivate: bool,
) -> Result<ActivationTarget, CardPinError> {
    let pin1_awaits = matches!(pin1, PinActivation::AwaitsActivation);
    let pin2_awaits = matches!(pin2, PinActivation::AwaitsActivation);
    let target = match (pin1_entered, pin2_entered) {
        (true, true) => ActivationTarget::Both,
        (true, false) => ActivationTarget::One(PinManageSlot::Pin1),
        (false, true) => ActivationTarget::One(PinManageSlot::Pin2),
        (false, false) => {
            return Err(CardPinError::ActivationEntriesMismatch {
                pin1_awaits,
                pin2_awaits,
            });
        }
    };
    match mode {
        ActivationMode::AllAwaiting => {
            let matches_card = pin1_entered == pin1_awaits && pin2_entered == pin2_awaits;
            if allow_reactivate || matches_card {
                Ok(target)
            } else {
                Err(CardPinError::ActivationEntriesMismatch {
                    pin1_awaits,
                    pin2_awaits,
                })
            }
        }
        ActivationMode::SelectedSlots => Ok(target),
    }
}

/// Checks every activation entry's digit length against the card's
/// [`CardPinLengths`] before any APDU goes out.
fn check_activation_lengths(
    lengths: &CardPinLengths,
    activation_code: &ValidatedActivationCode,
    new_pin1: Option<&Pin1>,
    new_pin2: Option<&Pin2>,
) -> Result<(), CardPinError> {
    if let Some(pin1) = new_pin1 {
        match activation_code.scheme {
            ActivationScheme::PresetActivationPin => {
                let current = activation_code.as_pin1()?;
                lengths
                    .check_pin1(&current)
                    .map_err(CardPinError::PinLength)?;
            }
            ActivationScheme::ActivationCodeIsPuk => {
                let puk = activation_code.as_puk()?;
                lengths.check_puk(&puk).map_err(CardPinError::PinLength)?;
            }
        }
        lengths.check_pin1(pin1).map_err(CardPinError::PinLength)?;
    }
    if let Some(pin2) = new_pin2 {
        match activation_code.scheme {
            ActivationScheme::PresetActivationPin => {
                let current = activation_code.as_pin2()?;
                lengths
                    .check_pin2(&current)
                    .map_err(CardPinError::PinLength)?;
            }
            ActivationScheme::ActivationCodeIsPuk => {
                let puk = activation_code.as_puk()?;
                lengths.check_puk(&puk).map_err(CardPinError::PinLength)?;
            }
        }
        lengths.check_pin2(pin2).map_err(CardPinError::PinLength)?;
    }
    Ok(())
}

/// Applies the retry floor to every counter that activation will present the
/// activation code against, BEFORE sending any modifying APDU.
fn check_activation_retry_floors<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    scheme: ActivationScheme,
    target: ActivationTarget,
    pin1_status: Option<PinStatus>,
    pin2_status: Option<PinStatus>,
) -> Result<(), CardPinError> {
    match scheme {
        ActivationScheme::PresetActivationPin => {
            if matches!(
                target,
                ActivationTarget::Both | ActivationTarget::One(PinManageSlot::Pin1)
            ) {
                check_retry_floor_with_scheme(
                    FlooredCredential::Pin1,
                    pin1_status.unwrap_or(PinStatus::NoInfo),
                    numbering,
                )
                .map_err(CardPinError::RetryFloor)?;
            }
            if matches!(
                target,
                ActivationTarget::Both | ActivationTarget::One(PinManageSlot::Pin2)
            ) {
                check_retry_floor_with_scheme(
                    FlooredCredential::Pin2,
                    pin2_status.unwrap_or(PinStatus::NoInfo),
                    numbering,
                )
                .map_err(CardPinError::RetryFloor)?;
            }
            Ok(())
        }
        ActivationScheme::ActivationCodeIsPuk => {
            let puk_status = transport
                .probe_puk_status_with_scheme(numbering)
                .unwrap_or(PinStatus::NoInfo);
            check_retry_floor_with_scheme(FlooredCredential::Puk, puk_status, numbering)
                .map_err(CardPinError::RetryFloor)
        }
    }
}

fn activate_slot_setup<T: CardTransport>(
    transport: &mut T,
    lengths: &CardPinLengths,
    activation_code: &ValidatedActivationCode,
    target: UnblockPinTarget,
) -> Result<ManageOutcome, CardPinError> {
    match (activation_code.scheme, target) {
        (ActivationScheme::PresetActivationPin, UnblockPinTarget::Pin1(new)) => transport
            .change_pin1(lengths, activation_code.as_pin1()?, new)
            .map_err(auth_to_card_pin),
        (ActivationScheme::PresetActivationPin, UnblockPinTarget::Pin2(new)) => transport
            .change_pin2(lengths, activation_code.as_pin2()?, new)
            .map_err(auth_to_card_pin),
        (ActivationScheme::ActivationCodeIsPuk, UnblockPinTarget::Pin1(new)) => transport
            .unblock_pin1(lengths, activation_code.as_puk()?, new)
            .map_err(auth_to_card_pin),
        (ActivationScheme::ActivationCodeIsPuk, UnblockPinTarget::Pin2(new)) => transport
            .unblock_pin2(lengths, activation_code.as_puk()?, new)
            .map_err(auth_to_card_pin),
    }
}

/// Runs the counter-safe activation pre-flight gate on a read-only session so
/// CLI/UI callers can refuse before prompting for the activation PIN and new
/// PINs.
///
/// Returns `Ok(Some(report))` when the card looks activated and
/// `allow_reactivate` is `false`, or `Ok(None)` when activation may proceed.
///
/// # Errors
/// Returns [`CardPinError::ActivationUnsupported`],
/// [`CardPinError::CardSessionRevoked`], [`CardPinError::RetryFloor`], or
/// reader/transport failures.
pub fn probe_activation_gate<B: CardOpsBackend>(
    backend: &B,
    ctx: &ActivationCardContext,
    target: ActivationTarget,
    mode: ActivationMode,
    allow_reactivate: bool,
) -> Result<Option<ActivateReport>, CardPinError> {
    let scheme = require_activation_scheme(ctx)?;
    let mut transport = backend
        .open_exclusive(&ctx.reader_id, ReaderAccessCap::Read)
        .map_err(B::map_error)?;
    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    re_verify_session(&mut transport, &ctx.bound_serial)?;

    let (pin1_status, pin1_verdict) =
        probe_pin_activation(&mut transport, ctx.numbering, Some(scheme), PinSlot::Pin1);
    let (pin2_status, pin2_verdict) =
        probe_pin_activation(&mut transport, ctx.numbering, Some(scheme), PinSlot::Pin2);
    let preflight = classify_preflight(mode, target, pin1_verdict, pin2_verdict);
    let other_looks_unactivated = match target {
        ActivationTarget::Both => false,
        ActivationTarget::One(PinManageSlot::Pin1) => {
            matches!(pin2_verdict, PinActivation::AwaitsActivation)
        }
        ActivationTarget::One(PinManageSlot::Pin2) => {
            matches!(pin1_verdict, PinActivation::AwaitsActivation)
        }
    };

    if !allow_reactivate && preflight.looks_activated() {
        return Ok(Some(ActivateReport {
            reader: ctx.reader_id.as_str().to_owned(),
            target,
            other_looks_unactivated,
            preflight,
            pin1_outcome: None,
            pin2_outcome: None,
        }));
    }

    check_activation_retry_floors(
        &mut transport,
        ctx.numbering,
        scheme,
        target,
        pin1_status,
        pin2_status,
    )?;
    Ok(None)
}

/// Runs the FINEID factory activation flow inside a single transactional PIN
/// sequence that resets the card on exit.
///
/// Validates activation code length, card lengths, and every targeted retry
/// floor before issuing the first credential-bearing APDU. If PIN 1 fails,
/// PIN 2 is not attempted so no second try is spent on a wrong activation
/// code.
///
/// # Errors
/// Returns [`CardPinError::ActivationUnsupported`],
/// [`CardPinError::ActivationLengthMismatch`],
/// [`CardPinError::ActivationEntriesMismatch`],
/// [`CardPinError::CardSessionRevoked`], [`CardPinError::RetryFloor`],
/// [`CardPinError::PinLength`], or reader/transport failures.
pub fn activate<B: CardOpsBackend>(
    backend: &B,
    ctx: ActivationCardContext,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    let ActivateOptions {
        activation_code: raw_code,
        new_pin1,
        new_pin2,
        allow_reactivate,
        mode,
    } = options;
    let reader_label = ctx.reader_id.as_str().to_owned();
    let scheme = require_activation_scheme(&ctx)?;
    let activation_code = ValidatedActivationCode::for_scheme(scheme, raw_code)?;

    let report = backend
        .run_pin_sequence(
            &ctx.reader_id,
            |tx| -> Result<ActivateReport, CardPinError> {
                tx.select_pkcs15_application()
                    .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;

                re_verify_session(tx, &ctx.bound_serial)?;
                let lengths = tx
                    .read_card_pin_lengths_with_scheme(ctx.numbering)
                    .map_err(auth_to_card_pin)?;

                let (pin1_status, pin1_verdict) =
                    probe_pin_activation(tx, ctx.numbering, Some(scheme), PinSlot::Pin1);
                let (pin2_status, pin2_verdict) =
                    probe_pin_activation(tx, ctx.numbering, Some(scheme), PinSlot::Pin2);

                let requested_target = match (new_pin1.is_some(), new_pin2.is_some()) {
                    (true, true) => ActivationTarget::Both,
                    (true, false) => ActivationTarget::One(PinManageSlot::Pin1),
                    (false, true) => ActivationTarget::One(PinManageSlot::Pin2),
                    (false, false) => {
                        return Err(CardPinError::ActivationEntriesMismatch {
                            pin1_awaits: matches!(pin1_verdict, PinActivation::AwaitsActivation),
                            pin2_awaits: matches!(pin2_verdict, PinActivation::AwaitsActivation),
                        });
                    }
                };
                let preflight =
                    classify_preflight(mode, requested_target, pin1_verdict, pin2_verdict);
                let other_looks_unactivated = match requested_target {
                    ActivationTarget::Both => false,
                    ActivationTarget::One(PinManageSlot::Pin1) => {
                        matches!(pin2_verdict, PinActivation::AwaitsActivation)
                    }
                    ActivationTarget::One(PinManageSlot::Pin2) => {
                        matches!(pin1_verdict, PinActivation::AwaitsActivation)
                    }
                };

                if !allow_reactivate && preflight.looks_activated() {
                    return Ok(ActivateReport {
                        reader: reader_label,
                        target: requested_target,
                        other_looks_unactivated,
                        preflight,
                        pin1_outcome: None,
                        pin2_outcome: None,
                    });
                }

                let target = validate_activation_entries(
                    mode,
                    pin1_verdict,
                    pin2_verdict,
                    new_pin1.is_some(),
                    new_pin2.is_some(),
                    allow_reactivate,
                )?;
                check_activation_lengths(
                    &lengths,
                    &activation_code,
                    new_pin1.as_ref(),
                    new_pin2.as_ref(),
                )?;
                check_activation_retry_floors(
                    tx,
                    ctx.numbering,
                    scheme,
                    target,
                    pin1_status,
                    pin2_status,
                )?;

                let mut pin1_outcome = None;
                if let Some(new_pin1) = new_pin1 {
                    re_verify_session(tx, &ctx.bound_serial)?;
                    let outcome = activate_slot_setup(
                        tx,
                        &lengths,
                        &activation_code,
                        UnblockPinTarget::Pin1(new_pin1),
                    )?;
                    pin1_outcome = Some(outcome);
                    if !activation_continues_after_pin1(outcome) {
                        return Ok(ActivateReport {
                            reader: reader_label,
                            target,
                            other_looks_unactivated,
                            preflight,
                            pin1_outcome,
                            pin2_outcome: None,
                        });
                    }
                }

                let pin2_outcome = if let Some(new_pin2) = new_pin2 {
                    re_verify_session(tx, &ctx.bound_serial)?;
                    Some(activate_slot_setup(
                        tx,
                        &lengths,
                        &activation_code,
                        UnblockPinTarget::Pin2(new_pin2),
                    )?)
                } else {
                    None
                };

                Ok(ActivateReport {
                    reader: reader_label,
                    target,
                    other_looks_unactivated,
                    preflight,
                    pin1_outcome,
                    pin2_outcome,
                })
            },
        )
        .map_err(B::map_error)??;

    drop(activation_code);
    Ok(report)
}
