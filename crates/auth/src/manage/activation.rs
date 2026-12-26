// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card activation and credential health probing helpers.

use refineid_apdu::{CardTransport, StatusWord};

use crate::activation::{
    ActivationCode, ActivationReport, ActivationScheme, CardActivationNeeds,
    CredentialHealthReport, checked_record, pin_awaits_activation,
};
use crate::credentials::{Pin1, Pin2};
use crate::pin_lengths::CardPinLengths;
use crate::retry_risk::check_retry_floor_with_scheme;
use crate::verify::{AuthError, PinOps, PinReferenceScheme, PinSlot, PinStatus};

use super::PinManageOps;
use super::commands::{ManageOutcome, change, unblock};

/// What one activation reading found for each PIN: whether it awaits
/// activation, and the counter-safe status that reading took.
pub(super) struct ActivationReading {
    /// Which PINs await activation.
    pub(super) needs: CardActivationNeeds,
    /// PIN 1's status, read under the reading's numbering.
    pin1: PinStatus,
    /// PIN 2's status, read under the reading's numbering.
    pin2: PinStatus,
}

impl ActivationReading {
    /// The status this reading took for `slot`.
    const fn status(&self, slot: PinSlot) -> PinStatus {
        match slot {
            PinSlot::Pin1 => self.pin1,
            PinSlot::Pin2 => self.pin2,
        }
    }
}

/// Read each PIN's changed flag and its counter-safe status under
/// `numbering`, PIN 1 then PIN 2, and judge under `scheme` whether it
/// awaits activation (see [`crate::activation::pin_awaits_activation`]).
/// Every command here is a read and touches no retry counter.
pub(super) fn read_activation<T: CardTransport>(
    transport: &mut T,
    scheme: ActivationScheme,
    numbering: PinReferenceScheme,
) -> Result<ActivationReading, AuthError<T::Error>> {
    let mut read = |slot: PinSlot| -> Result<(bool, PinStatus), AuthError<T::Error>> {
        let record = checked_record(transport, numbering, slot)?;
        let status = transport.pin_status_with_scheme(numbering, slot)?;
        // A change record cannot establish that the current security
        // channel permits credential use. Refusal ends the whole reading,
        // even if the PUK has an independent, readable retry counter.
        if matches!(
            status,
            PinStatus::Other(StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect)
        ) {
            return Err(AuthError::ActivationChannelRefused);
        }
        Ok((pin_awaits_activation(scheme, record, status), status))
    };
    let (pin1_awaits, pin1) = read(PinSlot::Pin1)?;
    let (pin2_awaits, pin2) = read(PinSlot::Pin2)?;
    Ok(ActivationReading {
        needs: CardActivationNeeds {
            pin1: pin1_awaits,
            pin2: pin2_awaits,
        },
        pin1,
        pin2,
    })
}

/// Check every supplied entry before the first write.
fn check_entries(
    lengths: &CardPinLengths,
    code: &ActivationCode,
    new_pin1: Option<&Pin1>,
    new_pin2: Option<&Pin2>,
) -> Result<(), crate::PinLengthRefusal> {
    let code_length = code.scheme().activation_entry_digit_count();
    let presented_as = |slot: PinSlot| match code.scheme() {
        ActivationScheme::PresetActivationPin => Some(slot),
        ActivationScheme::ActivationCodeIsPuk => None,
    };
    if let Some(pin) = new_pin1 {
        lengths.check_activation_entry(presented_as(PinSlot::Pin1), code_length)?;
        lengths.check_pin1(pin)?;
    }
    if let Some(pin) = new_pin2 {
        lengths.check_activation_entry(presented_as(PinSlot::Pin2), code_length)?;
        lengths.check_pin2(pin)?;
    }
    Ok(())
}

fn check_targets<T: CardTransport>(
    transport: &mut T,
    scheme: ActivationScheme,
    ref_scheme: PinReferenceScheme,
    first: bool,
    second: bool,
) -> Result<(), AuthError<T::Error>> {
    let reading = read_activation(transport, scheme, ref_scheme)?;
    let needs = reading.needs;
    if first && !needs.pin1 {
        return Err(AuthError::PinNotAwaitingActivation(PinSlot::Pin1));
    }
    if second && !needs.pin2 {
        return Err(AuthError::PinNotAwaitingActivation(PinSlot::Pin2));
    }
    match scheme {
        ActivationScheme::PresetActivationPin => {
            let changes = [
                (PinSlot::Pin1, needs.pin1 && first),
                (PinSlot::Pin2, needs.pin2 && second),
            ];
            // The activation reading already holds each PIN's
            // counter-safe status, so the one rule is applied to it
            // here and the changes below go out without a second
            // probe.
            for (slot, changed) in changes {
                if changed {
                    check_retry_floor_with_scheme(slot.into(), reading.status(slot), ref_scheme)
                        .map_err(AuthError::RetryFloor)?;
                }
            }
        }
        ActivationScheme::ActivationCodeIsPuk => {}
    }
    Ok(())
}

pub(super) fn activate_card<T: CardTransport, E: From<AuthError<T::Error>>>(
    transport: &mut T,
    lengths: &CardPinLengths,
    code: ActivationCode,
    new_pin1: Option<Pin1>,
    new_pin2: Option<Pin2>,
    confirm_second: Option<impl FnOnce(&mut T) -> Result<(), E>>,
) -> Result<ActivationReport, E> {
    let ref_scheme = lengths.numbering();
    if ref_scheme == PinReferenceScheme::Estonian {
        return Err(AuthError::UnsupportedSlot {
            scheme: ref_scheme,
            slot: if new_pin2.is_some() {
                PinSlot::Pin2
            } else {
                PinSlot::Pin1
            },
        }
        .into());
    }
    let scheme = code.scheme();
    check_entries(lengths, &code, new_pin1.as_ref(), new_pin2.as_ref())
        .map_err(AuthError::PinLength)?;
    check_targets(
        transport,
        scheme,
        ref_scheme,
        new_pin1.is_some(),
        new_pin2.is_some(),
    )?;
    let mut report = ActivationReport {
        scheme,
        pin1: None,
        pin2: None,
    };

    if let Some(fresh_pin1) = new_pin1 {
        let outcome = match scheme {
            ActivationScheme::PresetActivationPin => change(
                transport,
                ref_scheme,
                PinSlot::Pin1,
                code.digits(),
                fresh_pin1.digits(),
            )?,
            ActivationScheme::ActivationCodeIsPuk => unblock(
                super::commands::ResetPurpose::Activation,
                transport,
                ref_scheme,
                PinSlot::Pin1,
                code.digits(),
                fresh_pin1.digits(),
            )?,
        };
        report.pin1 = Some(outcome);
        if outcome != ManageOutcome::Ok {
            return Ok(report);
        }
    }

    if let Some(fresh_pin2) = new_pin2 {
        if report.pin1.is_some()
            && let Some(confirm) = confirm_second
        {
            confirm(transport)?;
            check_targets(transport, scheme, ref_scheme, false, true)?;
        }
        let outcome = match scheme {
            ActivationScheme::PresetActivationPin => change(
                transport,
                ref_scheme,
                PinSlot::Pin2,
                code.digits(),
                fresh_pin2.digits(),
            )?,
            ActivationScheme::ActivationCodeIsPuk => unblock(
                super::commands::ResetPurpose::Activation,
                transport,
                ref_scheme,
                PinSlot::Pin2,
                code.digits(),
                fresh_pin2.digits(),
            )?,
        };
        report.pin2 = Some(outcome);
    }

    Ok(report)
}

/// Probe overall credential status and health summary for UI display.
pub(super) fn probe_credential_health<T: CardTransport>(
    transport: &mut T,
    auth_certificate_validity_start: Option<i64>,
) -> Result<CredentialHealthReport, AuthError<T::Error>> {
    let ref_scheme = transport.resolve_pin_reference_scheme()?;
    let pin1_status = transport.pin_status_with_scheme(ref_scheme, PinSlot::Pin1)?;
    let pin2_status = transport.pin_status_with_scheme(ref_scheme, PinSlot::Pin2)?;
    let puk_status = transport.probe_puk_status_with_scheme(ref_scheme)?;
    let activation_scheme = ActivationScheme::from_numbering_and_validity_start(
        ref_scheme,
        auth_certificate_validity_start,
    );
    let activation_needs = match activation_scheme {
        Some(scheme) => Some(transport.activation_needs(scheme)?),
        None => None,
    };
    let pin2_is_blocked = matches!(pin2_status, PinStatus::Locked)
        || matches!(pin2_status, PinStatus::Remaining(retries) if retries.is_exhausted());
    let pin2_requires_change_before_signing = if pin2_is_blocked {
        false
    } else {
        transport.pin2_requires_change_before_signing_with_scheme(ref_scheme)?
    };
    Ok(CredentialHealthReport {
        pin1_status,
        pin2_status,
        puk_status,
        pin_reference_scheme: ref_scheme,
        activation_scheme,
        activation_needs,
        pin2_requires_change_before_signing,
    })
}
