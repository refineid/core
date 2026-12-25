// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Counter-safe FINEID admission before normal use of either PIN.

use refineid_apdu::{CardTransport, StatusWord};
use refineid_cms::x509::OwnedCert;
use refineid_pkcs15::{CertSlot, Pkcs15Error, Pkcs15Ops as _};

use super::{
    ActivationScheme, PinChangeProbe, PinChangeRecord, probe_pin_change_record_with_scheme,
};
use crate::retry_risk::PinRetryRisk;
use crate::verify::{AuthError, PinOps as _, PinReferenceScheme, PinSlot, PinStatus};

/// Read the issuance date only when a citizen card lacks a changed flag.
/// Never guess the older scheme from a reduced counter.
fn legacy_issuance<T: CardTransport>(card: &mut T) -> Option<ActivationScheme> {
    let raw = match card.read_certificate(CertSlot::Authentication) {
        Ok(primary) => primary,
        Err(Pkcs15Error::Status(StatusWord::FileNotFound)) => {
            card.read_certificate(CertSlot::AuthenticationAlt).ok()?
        }
        Err(_) => return None,
    };
    let cert = OwnedCert::from_der(raw.as_bytes()).ok()?;
    let start = i64::try_from(cert.view().not_before.unix_duration().as_secs()).ok()?;
    ActivationScheme::from_numbering_and_validity_start(PinReferenceScheme::Citizen, Some(start))
}

pub(crate) fn checked_record<T: CardTransport>(
    card: &mut T,
    numbering: PinReferenceScheme,
    slot: PinSlot,
) -> Result<PinChangeRecord, AuthError<T::Error>> {
    match probe_pin_change_record_with_scheme(card, numbering, slot)? {
        PinChangeProbe::Record(record) => Ok(record),
        PinChangeProbe::Refused(
            StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
        ) => Err(AuthError::ActivationChannelRefused),
        PinChangeProbe::Refused(_) => Ok(PinChangeRecord::Unreadable),
    }
}

/// Confirm a PIN on the current insertion, reusing a counter already read
/// in this exchange. EstEID has a separate first-use rule for signing.
///
/// # Errors
/// Returns an activation error if the PIN is still at issuance or the
/// available evidence is inconclusive, or a transport error on probe failure.
fn require_configured_pin<T: CardTransport>(
    card: &mut T,
    numbering: PinReferenceScheme,
    slot: PinSlot,
    status: Option<PinStatus>,
    issuance: &mut Option<ActivationScheme>,
) -> Result<(), AuthError<T::Error>> {
    match checked_record(card, numbering, slot)? {
        PinChangeRecord::Changed => return Ok(()),
        PinChangeRecord::Unchanged => return Err(AuthError::ActivationRequired(slot)),
        PinChangeRecord::Unreadable => {}
    }
    if issuance.is_none() {
        *issuance = match numbering {
            PinReferenceScheme::Citizen => legacy_issuance(card),
            PinReferenceScheme::Organizational => Some(ActivationScheme::ActivationCodeIsPuk),
            PinReferenceScheme::Estonian => None,
        };
    }
    if *issuance != Some(ActivationScheme::ActivationCodeIsPuk) {
        return Err(AuthError::ActivationUnconfirmed);
    }
    let status = match status {
        Some(observed) => observed,
        None => card.pin_status_with_scheme(numbering, slot)?,
    };
    match status {
        PinStatus::Verified => Ok(()),
        PinStatus::Remaining(count) if count.is_exhausted() => {
            Err(AuthError::ActivationRequired(slot))
        }
        PinStatus::Remaining(count) if PinRetryRisk::from_retries(count, numbering).is_some() => {
            Ok(())
        }
        PinStatus::Locked => Err(AuthError::ActivationRequired(slot)),
        PinStatus::Other(StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect) => {
            Err(AuthError::ActivationChannelRefused)
        }
        PinStatus::Remaining(_) | PinStatus::NoInfo | PinStatus::Other(_) => {
            Err(AuthError::ActivationUnconfirmed)
        }
    }
}

/// On blocked-at-issuance cards without flags the PUK reset is itself
/// the activation operation. Preserve that recovery path, but never let
/// an explicit unchanged flag or an unknown citizen profile through.
///
/// # Errors
/// Returns an activation error on a factory flag or an unconfirmed
/// profile, or the error of a failed card exchange.
pub fn require_recovery<T: CardTransport>(
    card: &mut T,
    numbering: PinReferenceScheme,
) -> Result<(), AuthError<T::Error>> {
    require_recovery_for_slot(card, numbering, None)
}

/// Only a blocked legacy PIN can be recovered while the other PIN is at issuance.
/// A slotless preflight checks the profile; the command always supplies its target.
///
/// # Errors
/// Returns an activation error if the requested recovery is unsafe.
pub fn require_recovery_for_slot<T: CardTransport>(
    card: &mut T,
    numbering: PinReferenceScheme,
    target: Option<PinSlot>,
) -> Result<(), AuthError<T::Error>> {
    if numbering == PinReferenceScheme::Estonian {
        return Ok(());
    }
    let mut issuance = (numbering == PinReferenceScheme::Organizational)
        .then_some(ActivationScheme::ActivationCodeIsPuk);
    let mut ambiguous = false;
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        match checked_record(card, numbering, slot)? {
            PinChangeRecord::Changed => {}
            PinChangeRecord::Unchanged => return Err(AuthError::ActivationRequired(slot)),
            PinChangeRecord::Unreadable => {
                if issuance.is_none() {
                    issuance = legacy_issuance(card);
                }
                if issuance != Some(ActivationScheme::ActivationCodeIsPuk) {
                    return Err(AuthError::ActivationUnconfirmed);
                }
                ambiguous = true;
            }
        }
    }
    if ambiguous && let Some(slot) = target {
        let status = card.pin_status_with_scheme(numbering, slot)?;
        if status != PinStatus::Locked
            && !matches!(status, PinStatus::Remaining(count) if count.is_exhausted())
        {
            require_activated(card, numbering, issuance, Some((slot, status)))?;
        }
    }
    Ok(())
}

/// A half-configured FINEID is still awaiting activation, whichever PIN
/// the caller intends to present. The retry floor remains independent.
///
/// Reuse only issuance and status observations made on this insertion.
/// The credential operations independently enforce the same check.
///
/// # Errors
/// Returns an activation error for an unconfigured or unknown PIN, or
/// a transport error when the channel fails.
pub fn require_activated<T: CardTransport>(
    card: &mut T,
    numbering: PinReferenceScheme,
    mut issuance: Option<ActivationScheme>,
    observed: Option<(PinSlot, PinStatus)>,
) -> Result<(), AuthError<T::Error>> {
    if numbering == PinReferenceScheme::Estonian {
        return Ok(());
    }
    if matches!(
        observed,
        Some((
            _,
            PinStatus::Other(StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect)
        ))
    ) {
        return Err(AuthError::ActivationChannelRefused);
    }
    for slot in [PinSlot::Pin1, PinSlot::Pin2] {
        let status = observed
            .filter(|(read, _)| *read == slot)
            .map(|(_, value)| value);
        require_configured_pin(card, numbering, slot, status, &mut issuance)?;
    }
    Ok(())
}
