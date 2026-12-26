// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Counter-safe, secret-free `MSE:Set AT` probes on the contactless border.
//!
//! Before PACE starts, every FINEID contactless card answers `EF.CardAccess`,
//! and `MSE:Set AT` naming a password reference reports that password's state
//! without spending a try (BSI TR-03110-3 section B.14.1). These probes
//! classify whether a contactless card opens with a printed Card Access
//! Number ([`CanCardType::Personal`]) or with an organizational PIN/PUK
//! ([`CanCardType::Organisation`]), and read an organizational credential's
//! retry state without opening a handshake.

use refineid_apdu::{CardTransport, PinRetries, StatusWord};
use refineid_auth::PinStatus;

use super::password::PasswordReference;
use super::protocol::template_response;
use super::{
    ORGANIZATIONAL_PIN_INITIAL_TRIES, ORGANIZATIONAL_PUK_INITIAL_TRIES, PaceError,
    SW_PASSWORD_DEACTIVATED,
};
use crate::can::CanCardType;
use crate::card_access::{CardAccess, PaceDomain, PaceInfo};

/// Organizational PACE password slot whose state `MSE:Set AT` reports without
/// starting a handshake or spending a try (BSI TR-03110-3 section B.14.1;
/// FINEID S4-2 v4.0 sections 4.2, 4.3 and 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganizationalPasswordSlot {
    /// Organizational Basic PIN 1 (`PIN AUTH`, FINEID S4-2 v4.0 section 4.2).
    Pin1,
    /// Organizational Signature PIN 2 (`PIN SIG`, FINEID S4-2 v4.0 section 4.2).
    Pin2,
    /// Organizational PUK (`PIN PUK`, FINEID S4-2 v4.0 section 4.3).
    Puk,
}

impl OrganizationalPasswordSlot {
    const fn password_reference(self) -> PasswordReference {
        match self {
            Self::Pin1 => PasswordReference::OrgPin1,
            Self::Pin2 => PasswordReference::OrgPin2,
            Self::Puk => PasswordReference::OrgPuk,
        }
    }

    const fn initial_tries(self) -> u8 {
        match self {
            Self::Pin1 | Self::Pin2 => ORGANIZATIONAL_PIN_INITIAL_TRIES,
            Self::Puk => ORGANIZATIONAL_PUK_INITIAL_TRIES,
        }
    }
}

/// Send one secret-free, counter-safe `MSE:Set AT` and demand an empty
/// response body (BSI TR-03110-3 section B.14.1).
fn mse_set_at_status<T: CardTransport>(
    transport: &mut T,
    suite: PaceInfo,
    reference: PasswordReference,
) -> Result<StatusWord, PaceError<T::Error>> {
    let response = template_response(transport, suite, reference)?;
    if !response.body.is_empty() {
        return Err(PaceError::UnexpectedResponse("MSE:Set AT"));
    }
    Ok(response.status_word())
}

/// Recognized `MSE:Set AT` answers for FINEID S4-2 organizational PIN 1:
/// initial tries (`9000`), bounded retry counts (`63C0`..=`63C5`),
/// deactivated (`6283`), blocked (`6983`), or invalidated (`6984`)
/// (BSI TR-03110-3 section B.14.1; FINEID S4-2 v4.0 section 4.3.1).
const fn is_recognized_org_pin_mse_status(status: StatusWord) -> bool {
    match status {
        StatusWord::Success
        | StatusWord::AuthenticationBlocked
        | StatusWord::ReferenceDataInvalidated
        | StatusWord::Other(SW_PASSWORD_DEACTIVATED) => true,
        StatusWord::PinIncorrect { retries } => retries.get() <= ORGANIZATIONAL_PIN_INITIAL_TRIES,
        _ => false,
    }
}

/// Recognized `MSE:Set AT` answers for the FINEID S4-2 organizational PUK:
/// initial tries (`9000`), bounded retry counts (`63C0`..=`63C5`), or
/// blocked (`6983`) (FINEID S4-2 v4.0 section 4.3.2). `6984`
/// (`ReferenceDataInvalidated`) and `6283` (`SW_PASSWORD_DEACTIVATED`) are
/// excluded so an unrelated card returning "data unusable" is never
/// classified as a FINEID organization card.
const fn is_recognized_org_puk_mse_status(status: StatusWord) -> bool {
    match status {
        StatusWord::Success | StatusWord::AuthenticationBlocked => true,
        StatusWord::PinIncorrect { retries } => retries.get() <= ORGANIZATIONAL_PUK_INITIAL_TRIES,
        _ => false,
    }
}

/// Classify whether the contactless card on `transport` opens with a printed
/// Card Access Number ([`CanCardType::Personal`]) or with an organizational
/// PIN/PUK ([`CanCardType::Organisation`]).
///
/// Requires at least one generic-mapping AES-256 suite in `card_access`.
///
/// - A card listing `brainpoolP384r1` alone (FINEID citizen cards, FINEID
///   S4-1 v4.2 section 3.2; observed on `EstEID` 2025) classifies as
///   [`CanCardType::Personal`] with no extra command.
/// - Any card listing NIST P-256 or P-384 (alone or alongside Brainpool,
///   such as the Idemia Cosmo X FINEID organization card, FINEID S4-2 v4.0
///   section 6) is probed first with counter-safe, secret-free `MSE:Set AT`
///   commands naming organizational PIN 1 and the FINEID S4-2 organizational
///   PUK. Observed Cosmo X hardware also answers `9000` to `MSE:Set AT`
///   naming the CAN reference, so probing the FINEID S4-2 organizational
///   references first prevents misclassifying an organization card as
///   personal while still excluding generic TR-03110-3 PIN-based eID cards
///   whose PUK reference is not FINEID's.
/// - An exact `6A88` (`ReferenceDataNotFound`) refusal on PIN 1, or on the
///   FINEID PUK after PIN 1, falls through to one secret-free `MSE:Set AT`
///   naming the CAN reference: `9000` identifies [`CanCardType::Personal`].
///   Any other refusal (including out-of-range retry counts) stops
///   immediately with `Ok(None)`.
///
/// # Errors
///
/// Returns [`PaceError::Transport`], [`PaceError::Outcome`],
/// [`PaceError::Encoding`], or [`PaceError::UnexpectedResponse`] if a probe
/// exchange fails or carries an unexpected response body.
pub fn classify_contactless_card<T: CardTransport>(
    transport: &mut T,
    card_access: &CardAccess,
) -> Result<Option<CanCardType>, PaceError<T::Error>> {
    let Some(suite) = card_access.generic_mapping_suite() else {
        return Ok(None);
    };
    let mut lists_brainpool = false;
    let mut lists_nist = false;
    for info in card_access.pace_infos() {
        match info.domain() {
            PaceDomain::BrainpoolP384r1 => lists_brainpool = true,
            PaceDomain::NistP256 | PaceDomain::NistP384 => lists_nist = true,
        }
    }
    if lists_brainpool && !lists_nist {
        return Ok(Some(CanCardType::Personal));
    }
    if !lists_nist {
        return Ok(None);
    }
    let pin1_status = mse_set_at_status(transport, suite, PasswordReference::OrgPin1)?;
    if is_recognized_org_pin_mse_status(pin1_status) {
        let puk_status = mse_set_at_status(transport, suite, PasswordReference::OrgPuk)?;
        if is_recognized_org_puk_mse_status(puk_status) {
            return Ok(Some(CanCardType::Organisation));
        }
        if puk_status != StatusWord::ReferenceDataNotFound {
            return Ok(None);
        }
    } else if pin1_status != StatusWord::ReferenceDataNotFound {
        return Ok(None);
    }
    let can_status = mse_set_at_status(transport, suite, PasswordReference::Can)?;
    if can_status == StatusWord::Success {
        Ok(Some(CanCardType::Personal))
    } else {
        Ok(None)
    }
}

/// Read an organizational PACE credential's retry state via one secret-free,
/// counter-safe `MSE:Set AT` without starting a handshake (BSI TR-03110-3
/// section B.14.1; FINEID S4-2 v4.0 section 4.3).
///
/// The card must be at master-file level. Callers should confirm the card is
/// an organization card (via [`classify_contactless_card`]) before acting on
/// the returned state.
///
/// # Errors
///
/// Returns [`PaceError::NoSupportedSuite`] when `card_access` lists no
/// generic-mapping AES-256 suite, [`PaceError::UnexpectedResponse`] if the
/// response carries a non-empty body or a retry count exceeding the slot's
/// FINEID S4-2 initial allowance, or a transport/encoding [`PaceError`].
pub fn probe_organizational_password_status<T: CardTransport>(
    transport: &mut T,
    card_access: &CardAccess,
    slot: OrganizationalPasswordSlot,
) -> Result<PinStatus, PaceError<T::Error>> {
    let suite = card_access
        .generic_mapping_suite()
        .ok_or(PaceError::NoSupportedSuite)?;
    let status = mse_set_at_status(transport, suite, slot.password_reference())?;
    match status {
        StatusWord::Success => Ok(PinRetries::from_nibble(slot.initial_tries())
            .map_or(PinStatus::NoInfo, PinStatus::Remaining)),
        StatusWord::PinIncorrect { retries } if retries.get() > slot.initial_tries() => {
            Err(PaceError::UnexpectedResponse("MSE:Set AT"))
        }
        StatusWord::PinIncorrect { retries } if retries.is_exhausted() => Ok(PinStatus::Locked),
        StatusWord::PinIncorrect { retries } => Ok(PinStatus::Remaining(retries)),
        StatusWord::AuthenticationBlocked | StatusWord::ReferenceDataInvalidated => {
            Ok(PinStatus::Locked)
        }
        other => Ok(PinStatus::Other(other)),
    }
}
