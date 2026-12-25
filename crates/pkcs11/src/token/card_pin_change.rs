// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local card PIN1 change (`C_SetPIN`, enabled under feature `pin-change`).

use refineid_apdu::CardTransport;
use refineid_auth::{AuthError, CredentialRole, PinManageOps as _, PinOps as _};
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId};
use refineid_pkcs15::Pkcs15Ops as _;

use crate::ck::{
    CKR_DEVICE_ERROR, CKR_PIN_EXPIRED, CKR_PIN_INCORRECT, CKR_PIN_LEN_RANGE, CKR_PIN_LOCKED, CkRv,
};
use crate::pin::PinBytes;

use super::card_session::{
    CardSessionProfile, card_lane, confirm_live_directory_pin1, retry_floor_rv,
};

/// Change PIN1 on the card at `reader` under `profile`.
///
/// Only compiled into the `pin-change` build; the default
/// (login-only) beta stubs `C_SetPIN`, so this has no caller there.
///
/// # Errors
/// [`CKR_PIN_INCORRECT`] when the current PIN is wrong,
/// [`CKR_PIN_LOCKED`] when the slot is blocked or the retry floor
/// refuses the change at one try left,
/// [`CKR_PIN_LEN_RANGE`] when the new PIN's length is outside the
/// card's accepted bounds,
/// [`CKR_DEVICE_ERROR`] on any card / transport failure, an unreadable
/// counter, or a directory EF.AOD confirmation failure.
pub(crate) fn card_change_pin1_with_profile(
    reader: &ReaderId,
    current_pin1: PinBytes,
    new_pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    let lane = card_lane(reader)?;
    let _lane_guard = lane.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    let backend = PcscBackend;
    // SELECT -> probe -> length read -> CHANGE REFERENCE DATA is one
    // held transaction, ended with a card reset; both PINs arrived
    // with the call.
    let card = backend
        .open_session(reader, ReaderAccessCap::PinSequence)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    card.pin_sequence(|mut card| {
        run_card_change_pin1_with_profile(&mut card, current_pin1, new_pin1, profile)
    })
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

pub(super) fn run_card_change_pin1_with_profile<T: CardTransport>(
    card: &mut T,
    current_pin1: PinBytes,
    new_pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    let curr_secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(current_pin1.as_bytes().to_vec());
    let Ok(curr_pin) = refineid_auth::Pin1::reconstruct(curr_secret) else {
        return Err(CKR_PIN_INCORRECT);
    };
    let new_secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(new_pin1.as_bytes().to_vec());
    let Ok(new_pin) = refineid_auth::Pin1::reconstruct(new_secret) else {
        return Err(CKR_PIN_LEN_RANGE);
    };
    let outcome = match profile {
        CardSessionProfile::Fineid => {
            card.select_pkcs15_application()
                .map_err(|_select_err| CKR_DEVICE_ERROR)?;
            // The empty-body VERIFY probe consumes no retry and resolves the
            // numbering the length read and the change address. The change
            // itself probes PIN 1's counter again and applies the retry
            // floor before CHANGE REFERENCE DATA.
            let scheme = card
                .resolve_pin_reference_scheme()
                .map_err(|_probe_err| CKR_DEVICE_ERROR)?;
            // Reads only; no retry counter is touched.
            let lengths = card
                .read_card_pin_lengths_with_scheme(scheme)
                .map_err(|_lengths_err| CKR_DEVICE_ERROR)?;
            // A current PIN of a length the card does not accept cannot be
            // the card's PIN1, so it is refused as incorrect, as above;
            // the length refusal left for `change_pin1` is the new PIN's.
            if lengths.check_pin1(&curr_pin).is_err() {
                return Err(CKR_PIN_INCORRECT);
            }
            card.change_pin1(&lengths, curr_pin, new_pin)
        }
        CardSessionProfile::Directory(directory) => {
            let live = confirm_live_directory_pin1(card, directory)?;
            if live
                .check_length(CredentialRole::Pin1, curr_pin.digit_count())
                .is_err()
            {
                return Err(CKR_PIN_INCORRECT);
            }
            if live
                .check_length(CredentialRole::Pin1, new_pin.digit_count())
                .is_err()
            {
                return Err(CKR_PIN_LEN_RANGE);
            }
            card.change_pin1_with_parameters(&live, curr_pin, new_pin)
        }
    }
    .map_err(|change_err| match change_err {
        AuthError::PinLength(_) => CKR_PIN_LEN_RANGE,
        AuthError::RetryFloor(refusal) => retry_floor_rv(refusal),
        AuthError::Pin2ChangeRequired => CKR_PIN_EXPIRED,
        AuthError::Transport(_)
        | AuthError::Outcome(_)
        | AuthError::Command(_)
        | AuthError::UnsupportedSlot { .. }
        | AuthError::ActivationRequired(_)
        | AuthError::ActivationChannelRefused
        | AuthError::ActivationUnconfirmed
        | AuthError::PinNotAwaitingActivation(_) => CKR_DEVICE_ERROR,
    })?;
    match outcome {
        refineid_auth::ManageOutcome::Ok => Ok(()),
        refineid_auth::ManageOutcome::WrongCredential { .. } => Err(CKR_PIN_INCORRECT),
        refineid_auth::ManageOutcome::Locked => Err(CKR_PIN_LOCKED),
        refineid_auth::ManageOutcome::Other(_sw) => Err(CKR_DEVICE_ERROR),
    }
}
