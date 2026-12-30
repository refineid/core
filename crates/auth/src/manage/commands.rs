// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Low-level credential management APDU primitives and PIN length/parameter
//! operations.

use refineid_apdu::{ApduClass, CardTransport, CommandHeader, PinRetries, StatusWord};
use refineid_pkcs15::{Pkcs15Error, Pkcs15Ops};

use crate::credentials::{CredentialRole, Pin1, Puk};
use crate::pin_lengths::CardPinLengths;
use crate::retry_risk::{
    FlooredCredential, check_last_tries_with_scheme, check_retry_floor_with_scheme,
};
use crate::verify::{
    AuthError, CardPinParameters, Pin1Role, PinOps, PinReferenceScheme, PinSlot, PinStatus,
    PukRole, VERIFY_INS, VERIFY_P1, credential_exchange, credential_exchange_groups,
};

/// CHANGE REFERENCE DATA instruction (ISO 7816-8; FINEID S1 v4.2
/// section 3.11).
pub const CHANGE_REFERENCE_DATA_INS: u8 = 0x24;
/// CHANGE REFERENCE DATA P1: the data field carries the current
/// reference data followed by the new. The organizational card accepts
/// no other P1 and splits the field at its stored length (IAS ECC v1.0.1
/// section 9.4.2). ISO/IEC 7816-4 CHANGE REFERENCE DATA.
pub const CHANGE_P1_CURRENT_THEN_NEW: u8 = 0x00;

/// RESET RETRY COUNTER instruction (ISO 7816-8; FINEID S1 v4.2
/// section 3.12).
pub const RESET_RETRY_COUNTER_INS: u8 = 0x2C;
/// RESET RETRY COUNTER P1: the data field carries the unblocking code
/// followed by the new reference data. This is the citizen card's
/// single-command form. ISO/IEC 7816-4 RESET RETRY COUNTER.
pub const RESET_P1_CODE_THEN_NEW: u8 = 0x00;
/// RESET RETRY COUNTER P1: the data field carries only the new reference
/// data. The organizational card's reset after the PUK is verified as its
/// own object (FINEID S4-2 v4.0 section 4.3.2), and the reset BSI
/// TR-03110-3 section B.7.1 sends on a channel PACE opened with the PUK
/// or the PIN (section B.14.11). ISO/IEC 7816-4 RESET RETRY COUNTER.
pub const RESET_P1_NEW_ONLY: u8 = 0x02;

/// Outcome of a credential-update round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManageOutcome {
    /// The credential was updated: the new value is set and the retry
    /// counter is at its maximum, but the credential is not presented.
    Ok,
    /// The presented credential was wrong -- the current PIN for a change,
    /// or the PUK for an unblock. `retries_left` attempts remain on that
    /// credential's own counter before it locks. One means the next
    /// failure locks it (which for a PUK is terminal for the card); zero
    /// means no attempts remain.
    WrongCredential {
        /// Attempts remaining on the presented credential's counter.
        retries_left: PinRetries,
    },
    /// The method is blocked or its reference data is invalidated; the
    /// update cannot proceed.
    Locked,
    /// Any other status word, surfaced as-is for the caller to map.
    Other(StatusWord),
}

/// Decode a credential-update response status word into an outcome.
#[must_use]
pub const fn classify_manage_sw(sw: StatusWord) -> ManageOutcome {
    match sw {
        StatusWord::Success => ManageOutcome::Ok,
        StatusWord::PinIncorrect { retries } => ManageOutcome::WrongCredential {
            retries_left: retries,
        },
        StatusWord::AuthenticationBlocked | StatusWord::ReferenceDataInvalidated => {
            ManageOutcome::Locked
        }
        other => ManageOutcome::Other(other),
    }
}

/// Send one CHANGE REFERENCE DATA for `slot`: the current credential
/// block, then the new.
///
/// Both numberings take the single-command form under P1
/// [`CHANGE_P1_CURRENT_THEN_NEW`]; no separate VERIFY precedes it. How
/// each card delimits the two blocks is handled by
/// [`crate::verify::write_credential_groups`].
pub(crate) fn change<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
    current: &[u8],
    new: &[u8],
) -> Result<ManageOutcome, AuthError<T::Error>> {
    let header = CommandHeader {
        class: ApduClass::Plain,
        instruction: CHANGE_REFERENCE_DATA_INS,
        p1: CHANGE_P1_CURRENT_THEN_NEW,
        p2: scheme.reference(slot),
    };
    let status = credential_exchange(transport, scheme, scheme.pad(), header, &[current, new])?;
    Ok(classify_manage_sw(status))
}

/// Read `slot`'s counter under `scheme` without spending a try, apply
/// the retry floor to it, then send one CHANGE REFERENCE DATA
/// ([`change`]) presenting `current` and setting `new`.
///
/// # Errors
///
/// [`AuthError::RetryFloor`] at one try left or an unreadable counter;
/// nothing carrying the current PIN is sent. [`AuthError`] on a
/// transport failure or state transition.
pub(super) fn change_under_floor<T: CardTransport>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
    current: &[u8],
    new: &[u8],
) -> Result<ManageOutcome, AuthError<T::Error>> {
    let status = transport.pin_status_with_scheme(scheme, slot)?;
    check_last_tries_with_scheme(slot.into(), status, scheme).map_err(AuthError::RetryFloor)?;
    crate::activation::require_activated(transport, scheme, None, Some((slot, status)))?;
    change(transport, scheme, slot, current, new)
}

/// Read the PUK's retry status under `scheme` without spending a try.
///
/// Every numbering answers a Case 1 VERIFY (header only, no Lc, no data)
/// under the PUK reference with the comparison status (ISO 7816-4
/// section 7.5.6). When a citizen or EstEID 2025 card answers that probe
/// with neither a counter nor a blocked state, the PIN container is read
/// with GET DATA instead (FINEID S1 v4.2 section 3.15.2; EstEID 2025
/// `GED24035_015` section 7.13).
fn puk_status_for_reference<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    reference: u8,
) -> Result<PinStatus, AuthError<T::Error>> {
    let command = refineid_apdu::CommandApdu::case_1(CommandHeader {
        class: ApduClass::Plain,
        instruction: VERIFY_INS,
        p1: VERIFY_P1,
        p2: reference,
    });
    let outcome = transport.transmit(&command).map_err(AuthError::Transport)?;
    let response = outcome.into_response().map_err(AuthError::Outcome)?;
    let status = crate::verify::classify_pin_status_sw(response.status_word());
    match scheme {
        PinReferenceScheme::Citizen | PinReferenceScheme::Estonian
            if !matches!(status, PinStatus::Remaining(_) | PinStatus::Locked) =>
        {
            crate::activation::read_puk_status_from_container_with_scheme(transport, scheme)
        }
        PinReferenceScheme::Citizen
        | PinReferenceScheme::Organizational
        | PinReferenceScheme::Estonian => Ok(status),
    }
}

pub(super) fn puk_status<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
) -> Result<PinStatus, AuthError<T::Error>> {
    puk_status_for_reference(transport, scheme, scheme.puk_reference())
}

pub(super) enum ResetPurpose {
    Activation,
    Maintenance,
}

/// Unblock `slot`, resetting its retry counter and setting `new`.
///
/// The PUK's counter is read first and the one retry floor applied to
/// it, the same rule every credential follows: at one try left, or no
/// readable counter (a PUK reported verified among them), nothing that
/// carries the PUK is sent; at no tries left or a blocked PUK the card
/// is let answer for itself, as which code the holder has in hand is
/// never known. Citizen and EstEID 2025 cards then unblock in one RESET
/// RETRY COUNTER carrying the PUK and the new PIN. The organizational
/// card verifies the PUK as its own object first, and only an accepted
/// PUK lets the reset -- carrying only the new PIN -- go out; a refused
/// PUK ends the flow with its own outcome and the reset is never sent.
pub(super) fn unblock<T: CardTransport>(
    purpose: ResetPurpose,
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
    puk: &[u8],
    new: &[u8],
) -> Result<ManageOutcome, AuthError<T::Error>> {
    let puk_counter = puk_status(transport, scheme)?;
    check_retry_floor_with_scheme(FlooredCredential::Puk, puk_counter, scheme)
        .map_err(AuthError::RetryFloor)?;
    if matches!(purpose, ResetPurpose::Maintenance) {
        crate::activation::require_recovery_for_slot(transport, scheme, Some(slot))?;
    }
    match scheme {
        PinReferenceScheme::Citizen | PinReferenceScheme::Estonian => {
            let header = CommandHeader {
                class: ApduClass::Plain,
                instruction: RESET_RETRY_COUNTER_INS,
                p1: RESET_P1_CODE_THEN_NEW,
                p2: scheme.reference(slot),
            };
            let status = credential_exchange(transport, scheme, scheme.pad(), header, &[puk, new])?;
            Ok(classify_manage_sw(status))
        }
        PinReferenceScheme::Organizational => {
            let verified = verify_puk(transport, scheme, puk)?;
            if !matches!(verified, ManageOutcome::Ok) {
                return Ok(verified);
            }
            reset_new_only(transport, scheme, slot, new)
        }
    }
}

/// VERIFY the PUK as its own object under `scheme`'s PUK reference, the
/// organizational card's first unblock command (FINEID S4-2 v4.0 section
/// 4.3.2). The caller has applied the retry floor to the PUK's counter.
pub(crate) fn verify_puk<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    puk: &[u8],
) -> Result<ManageOutcome, AuthError<T::Error>> {
    let header = CommandHeader {
        class: ApduClass::Plain,
        instruction: VERIFY_INS,
        p1: VERIFY_P1,
        p2: scheme.puk_reference(),
    };
    let status = credential_exchange(transport, scheme, scheme.pad(), header, &[puk])?;
    Ok(classify_manage_sw(status))
}

/// RESET RETRY COUNTER for `slot` carrying only the new PIN, under P1
/// [`RESET_P1_NEW_ONLY`]. It presents no credential, so it spends no
/// try; the card accepts it only when its security state already
/// authorises the reset.
pub(crate) fn reset_new_only<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
    new: &[u8],
) -> Result<ManageOutcome, AuthError<T::Error>> {
    let header = CommandHeader {
        class: ApduClass::Plain,
        instruction: RESET_RETRY_COUNTER_INS,
        p1: RESET_P1_NEW_ONLY,
        p2: scheme.reference(slot),
    };
    let status = credential_exchange(transport, scheme, scheme.pad(), header, &[new])?;
    Ok(classify_manage_sw(status))
}

/// Read the PIN 1, PIN 2 and PUK lengths the card accepts under `scheme`.
pub(super) fn read_card_pin_lengths_with_scheme<T: CardTransport>(
    transport: &mut T,
    scheme: PinReferenceScheme,
) -> Result<CardPinLengths, AuthError<T::Error>> {
    let objects = match transport.read_authentication_objects() {
        Ok(objects) => Some(objects),
        Err(Pkcs15Error::Transport(error)) => return Err(AuthError::Transport(error)),
        Err(Pkcs15Error::Outcome(outcome)) => return Err(AuthError::Outcome(outcome)),
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => None,
    };
    let mut failure = None;
    let supports_pin_container = matches!(
        scheme,
        PinReferenceScheme::Citizen | PinReferenceScheme::Estonian
    );
    let lengths = CardPinLengths::from_card(scheme, objects.as_ref(), |reference| {
        if failure.is_some() || !supports_pin_container {
            return None;
        }
        match crate::activation::read_pin_policy_lengths(transport, reference) {
            Ok(range) => range,
            Err(error) => {
                failure = Some(error);
                None
            }
        }
    });
    match failure {
        Some(error) => Err(error),
        None => Ok(lengths),
    }
}

/// Change PIN1 using validated card parameters derived from EF.AOD.
pub(super) fn change_pin1_with_parameters<T: CardTransport>(
    transport: &mut T,
    parameters: &CardPinParameters<Pin1Role>,
    current: Pin1,
    new: Pin1,
) -> Result<ManageOutcome, AuthError<T::Error>> {
    parameters
        .check_length(CredentialRole::Pin1, current.digit_count())
        .map_err(AuthError::PinLength)?;
    parameters
        .check_length(CredentialRole::Pin1, new.digit_count())
        .map_err(AuthError::PinLength)?;
    let status = transport.pin_status_for_parameters(parameters)?;
    check_last_tries_with_scheme(FlooredCredential::Pin1, status, parameters.scheme())
        .map_err(AuthError::RetryFloor)?;
    crate::activation::require_activated(
        transport,
        parameters.scheme(),
        None,
        (parameters.reference() == parameters.scheme().reference(PinSlot::Pin1))
            .then_some((PinSlot::Pin1, status)),
    )?;
    let header = CommandHeader {
        class: ApduClass::Plain,
        instruction: CHANGE_REFERENCE_DATA_INS,
        p1: CHANGE_P1_CURRENT_THEN_NEW,
        p2: parameters.reference(),
    };
    let sw = credential_exchange_groups(
        transport,
        header,
        &[
            (current.digits(), parameters.encoding()),
            (new.digits(), parameters.encoding()),
        ],
    )?;
    Ok(classify_manage_sw(sw))
}

/// Unblock PIN1 with the PUK using validated card parameters derived from EF.AOD.
pub(super) fn unblock_pin1_with_parameters<T: CardTransport>(
    transport: &mut T,
    pin_parameters: &CardPinParameters<Pin1Role>,
    puk_parameters: &CardPinParameters<PukRole>,
    puk: Puk,
    new: Pin1,
) -> Result<ManageOutcome, AuthError<T::Error>> {
    if pin_parameters.scheme() != puk_parameters.scheme() {
        return Err(AuthError::UnsupportedSlot {
            scheme: pin_parameters.scheme(),
            slot: PinSlot::Pin1,
        });
    }
    puk_parameters
        .check_length(CredentialRole::Puk, puk.digit_count())
        .map_err(AuthError::PinLength)?;
    pin_parameters
        .check_length(CredentialRole::Pin1, new.digit_count())
        .map_err(AuthError::PinLength)?;
    let scheme = puk_parameters.scheme();
    let puk_counter = puk_status_for_reference(transport, scheme, puk_parameters.reference())?;
    check_retry_floor_with_scheme(FlooredCredential::Puk, puk_counter, scheme)
        .map_err(AuthError::RetryFloor)?;
    crate::activation::require_recovery_for_slot(transport, scheme, Some(PinSlot::Pin1))?;
    match scheme {
        PinReferenceScheme::Citizen | PinReferenceScheme::Estonian => {
            let header = CommandHeader {
                class: ApduClass::Plain,
                instruction: RESET_RETRY_COUNTER_INS,
                p1: RESET_P1_CODE_THEN_NEW,
                p2: pin_parameters.reference(),
            };
            let sw = credential_exchange_groups(
                transport,
                header,
                &[
                    (puk.digits(), puk_parameters.encoding()),
                    (new.digits(), pin_parameters.encoding()),
                ],
            )?;
            Ok(classify_manage_sw(sw))
        }
        PinReferenceScheme::Organizational => {
            let verify_header = CommandHeader {
                class: ApduClass::Plain,
                instruction: VERIFY_INS,
                p1: VERIFY_P1,
                p2: puk_parameters.reference(),
            };
            let verified = classify_manage_sw(credential_exchange_groups(
                transport,
                verify_header,
                &[(puk.digits(), puk_parameters.encoding())],
            )?);
            if !matches!(verified, ManageOutcome::Ok) {
                return Ok(verified);
            }
            let reset_header = CommandHeader {
                class: ApduClass::Plain,
                instruction: RESET_RETRY_COUNTER_INS,
                p1: RESET_P1_NEW_ONLY,
                p2: pin_parameters.reference(),
            };
            let sw = credential_exchange_groups(
                transport,
                reset_header,
                &[(new.digits(), pin_parameters.encoding())],
            )?;
            Ok(classify_manage_sw(sw))
        }
    }
}
