// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local card `C_Login` PIN1 verification and cache settlement.

use std::sync::{Arc, Mutex};

use refineid_apdu::CardTransport;
use refineid_auth::{
    AuthError, CardPinParameters, CredentialRole, PinOps as _, PinReferenceScheme, VerifyOutcome,
    pin1_status_permits_reusable_cache,
};
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _};
use refineid_pkcs15::{ChipSerial, Pkcs15Ops as _};

use crate::ck::{
    CKR_DEVICE_ERROR, CKR_PIN_EXPIRED, CKR_PIN_INCORRECT, CKR_PIN_LEN_RANGE, CKR_PIN_LOCKED, CkRv,
};
use crate::pin::PinBytes;
use crate::pin_cache::PinSafetyCache;
use crate::slot_kind::SlotKind;

use super::card_session::{
    CardSessionProfile, card_lane, clear_positive, confirm_live_directory_pin1,
    live_token_serial_in_application, pin1_verify_guard, retry_floor_rv,
};

/// Verify a `C_Login` PIN on the live card and hold it once the card
/// accepts it ([`PinSafetyCache::store_pin1`]): an accepted VERIFY
/// restores PIN1's retry counter to its five-try limit (FINEID S1 v4.2
/// section 3.5), while the retry floor refuses one try left or
/// an unreadable counter before any VERIFY is sent.
///
/// The held value is bound to the card's token serial and the reader's
/// card insertion and removal count, both read in the same card session
/// before the VERIFY; a failed pre-VERIFY read destroys any held PIN1
/// and refuses the login before any credential command is sent.
///
/// The VERIFY runs inside one PC/SC transaction that ends with a card
/// reset (`PcscCard::pin_sequence`): the login proves the PIN to this
/// module and leaves no verified state on the card for another PC/SC
/// client to use. Each signature presents PIN1 again.
#[cfg(test)]
pub(super) fn card_login(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
) -> Result<(), CkRv> {
    card_login_with_profile(kind, pin_cache, pin1, &CardSessionProfile::Fineid)
}

/// Log in under `profile`.
pub(crate) fn card_login_with_profile(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    // Protected authentication path: the paired device verifies PIN1 in
    // its own protected storage, so there is no secret for this
    // computer to accept or check. Reaching this arm requires a
    // host-admitted pairing, not a reader name.
    if kind.is_remote() {
        return Ok(());
    }
    let backend = PcscBackend;
    let Some(reader) = kind.local_reader() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    // The reader to open is this one; a remote slot has no local
    // reader and never reaches here. The lane keeps this process's
    // other PIN-bearing operations on this reader waiting until the
    // VERIFY is settled; the PIN arrived with the call, so nothing
    // non-card happens while the card is open.
    let lane = card_lane(reader).inspect_err(|_lane_err| clear_positive(pin_cache))?;
    let _turn = lane
        .lock()
        .inspect_err(|_poisoned| clear_positive(pin_cache))
        .map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    let Ok(card) = backend.open_session(reader, ReaderAccessCap::PinSequence) else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    card.pin_sequence(|mut card| {
        run_card_login_with_profile(
            &mut card,
            || {
                backend
                    .card_events(reader)
                    .map_err(|_status_err| CKR_DEVICE_ERROR)
            },
            pin_cache,
            pin1,
            profile,
        )
    })
    .inspect_err(|_transaction_err| clear_positive(pin_cache))
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

/// Run the card-session steps of [`card_login`] against `card` and
/// `read_card_events`, destroying any held PIN1 when a pre-VERIFY read,
/// the retry floor, or the VERIFY itself fails.
#[cfg(test)]
pub(super) fn run_card_login<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
) -> Result<(), CkRv>
where
    T: CardTransport,
    F: FnOnce() -> Result<u32, CkRv>,
{
    run_card_login_with_profile(
        card,
        read_card_events,
        pin_cache,
        pin1,
        &CardSessionProfile::Fineid,
    )
}

pub(super) fn run_card_login_with_profile<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv>
where
    T: CardTransport,
    F: FnOnce() -> Result<u32, CkRv>,
{
    let (live_directory, resolved_scheme, pin1_status) = match profile {
        CardSessionProfile::Fineid
        | CardSessionProfile::FineidCitizen
        | CardSessionProfile::FineidOrganizational
        | CardSessionProfile::FineidPresetCitizen => {
            if card.select_pkcs15_application().is_err() {
                clear_positive(pin_cache);
                return Err(CKR_DEVICE_ERROR);
            }
            let (scheme, status) = match card.pin1_status_and_scheme() {
                Ok(resolved) => resolved,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (None, scheme, status)
        }
        CardSessionProfile::Directory(directory) => {
            let live = match confirm_live_directory_pin1(card, directory) {
                Ok(live) => live,
                Err(error) => {
                    clear_positive(pin_cache);
                    return Err(error);
                }
            };
            let status = match card.pin_status_for_parameters(&live) {
                Ok(status) => status,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (Some((directory, live)), live.scheme(), status)
        }
    };
    if !pin1_status_permits_reusable_cache(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
    }
    if let Err(error) = pin1_verify_guard(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
        return Err(error);
    }
    let serial = match live_token_serial_in_application(
        card,
        live_directory.map(|(dir, _)| dir.application_aid()),
        resolved_scheme,
    ) {
        Ok(serial) => serial,
        Err(error) => {
            clear_positive(pin_cache);
            return Err(error);
        }
    };
    let card_events = match read_card_events() {
        Ok(events) => events,
        Err(error) => {
            clear_positive(pin_cache);
            return Err(error);
        }
    };
    // The cache mutex is bookkeeping and is never held across a card
    // exchange: rejection memory is consulted and released before
    // the VERIFY, and the answer is settled under a second lock. The
    // reader's lane, held by `card_login`, serialises PIN-bearing
    // operations.
    {
        let mut cache = pin_cache.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
        if cache.is_rejected(&serial, &pin1) {
            cache.clear_positive();
            return Err(CKR_PIN_INCORRECT);
        }
    }
    let secret = refineid_auth::UnvalidatedSecret::from_owned_bytes(pin1.as_bytes().to_vec());
    let Ok(pin1_val) = refineid_auth::Pin1::reconstruct(secret) else {
        clear_positive(pin_cache);
        return Err(CKR_PIN_INCORRECT);
    };
    if let Some((_, live)) = live_directory
        && live
            .check_length(CredentialRole::Pin1, pin1_val.digit_count())
            .is_err()
    {
        clear_positive(pin_cache);
        return Err(CKR_PIN_LEN_RANGE);
    }
    let outcome = match live_directory {
        Some((_, live)) => card.verify_pin1_with_parameters(&live, pin1_val),
        None => card.verify_pin1_with_scheme(resolved_scheme, pin1_val),
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(AuthError::RetryFloor(refusal)) => {
            clear_positive(pin_cache);
            return Err(retry_floor_rv(refusal));
        }
        Err(AuthError::PinLength(_)) => {
            clear_positive(pin_cache);
            return Err(CKR_PIN_LEN_RANGE);
        }
        Err(AuthError::Pin2ChangeRequired) => {
            clear_positive(pin_cache);
            return Err(CKR_PIN_EXPIRED);
        }
        Err(
            AuthError::Transport(_)
            | AuthError::Outcome(_)
            | AuthError::Command(_)
            | AuthError::UnsupportedSlot { .. }
            | AuthError::ActivationRequired(_)
            | AuthError::ActivationChannelRefused
            | AuthError::ActivationUnconfirmed
            | AuthError::PinNotAwaitingActivation(_),
        ) => {
            clear_positive(pin_cache);
            return Err(CKR_DEVICE_ERROR);
        }
    };
    let mut cache = pin_cache.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    match live_directory {
        Some((_, live)) => {
            settle_directory_login(&mut cache, serial, card_events, live, pin1, outcome)
        }
        None => settle_login(
            &mut cache,
            serial,
            card_events,
            resolved_scheme,
            pin1,
            outcome,
        ),
    }
}

/// Settle a `C_Login` VERIFY by the card's answer: hold an accepted
/// value under `scheme` (whose counter the card has restored to its
/// profile's retry limit); remember a refused value as rejected;
/// clear any held value for a blocked PIN or any other status word.
pub(super) fn settle_login(
    cache: &mut PinSafetyCache,
    serial: ChipSerial,
    card_events: u32,
    scheme: PinReferenceScheme,
    pin1: PinBytes,
    outcome: VerifyOutcome,
) -> Result<(), CkRv> {
    match outcome {
        VerifyOutcome::Ok => cache
            .store_pin1(serial, card_events, scheme, pin1)
            .inspect_err(|_rejected| cache.clear_positive())
            .map_err(|_rejected| CKR_PIN_INCORRECT),
        VerifyOutcome::WrongPin { .. } => {
            cache.record_rejected(&serial, &pin1);
            Err(CKR_PIN_INCORRECT)
        }
        VerifyOutcome::Locked => {
            cache.clear_positive();
            Err(CKR_PIN_LOCKED)
        }
        VerifyOutcome::Other(_sw) => {
            cache.clear_positive();
            Err(CKR_DEVICE_ERROR)
        }
    }
}

/// Settle a `C_Login` VERIFY for an ISO/IEC 7816-15 directory-discovered
/// card, binding the held PIN1 to the exact live [`CardPinParameters`].
fn settle_directory_login(
    cache: &mut PinSafetyCache,
    serial: ChipSerial,
    card_events: u32,
    parameters: CardPinParameters,
    pin1: PinBytes,
    outcome: VerifyOutcome,
) -> Result<(), CkRv> {
    match outcome {
        VerifyOutcome::Ok => cache
            .store_pin1_with_parameters(serial, card_events, parameters, pin1)
            .inspect_err(|_rejected| cache.clear_positive())
            .map_err(|_rejected| CKR_PIN_INCORRECT),
        VerifyOutcome::WrongPin { .. } => {
            cache.record_rejected(&serial, &pin1);
            Err(CKR_PIN_INCORRECT)
        }
        VerifyOutcome::Locked => {
            cache.clear_positive();
            Err(CKR_PIN_LOCKED)
        }
        VerifyOutcome::Other(_sw) => {
            cache.clear_positive();
            Err(CKR_DEVICE_ERROR)
        }
    }
}
