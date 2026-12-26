// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local card signature execution with per-signature PIN1 presentation.

use std::sync::{Arc, Mutex, MutexGuard, Weak};

use refineid_apdu::CardTransport;
use refineid_auth::{
    AuthError, PinOps as _, PinStatus, VerifyOutcome, pin1_status_permits_reusable_cache,
};
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _};
use refineid_pkcs15::Pkcs15Ops as _;

use crate::ck::{
    CKR_DEVICE_ERROR, CKR_PIN_INCORRECT, CKR_PIN_LOCKED, CKR_USER_NOT_LOGGED_IN, CkRv,
};
use crate::pin_cache::{LoginGeneration, PinSafetyCache};
use crate::state::SessionOrigin;

/// One reader login selected while the caller still owns the module lock.
/// Nothing here keeps the session alive or copies a credential.
pub(crate) struct SelectedLogin {
    cache: Arc<Mutex<PinSafetyCache>>,
    generation: LoginGeneration,
    session: Weak<SessionOrigin>,
}

impl SelectedLogin {
    pub(crate) fn capture(
        cache: Arc<Mutex<PinSafetyCache>>,
        session: Weak<SessionOrigin>,
    ) -> Result<Self, CkRv> {
        let generation = cache
            .lock()
            .map_err(|_| CKR_DEVICE_ERROR)?
            .login_generation();
        Ok(Self {
            cache,
            generation,
            session,
        })
    }

    /// Check the generation under the same lock used for checkout.
    /// No path takes the module lock from inside a reader transaction.
    fn current(&self) -> Result<MutexGuard<'_, PinSafetyCache>, CkRv> {
        let cache = self.cache.lock().map_err(|_| CKR_DEVICE_ERROR)?;
        if self.session.strong_count() == 0 {
            return Err(crate::ck::CKR_SESSION_CLOSED);
        }
        if self.generation != cache.login_generation() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        Ok(cache)
    }
}
use crate::sign::{AuthenticationSignature, CardSignInput, sign_with_card};
#[cfg(test)]
use crate::slot_kind::SlotKind;

use super::card_session::{
    CardSessionProfile, card_lane, clear_positive, confirm_live_directory_pin1,
    live_token_serial_in_application, pin1_verify_guard, retry_floor_rv,
};

/// Run a signature on the card of a local reader.
///
/// Mirrors the proven FINEID chain: open the card, select the
/// PKCS#15 application, VERIFY PIN1 in that application context (the
/// card refuses VERIFY from MF context with `SW=6985`), then run the
/// pre-hashed PSO chain via [`sign_with_card`]. The whole sequence
/// runs inside one PC/SC transaction (`PcscCard::pin_sequence`)
/// that ends with a card reset, so no other PC/SC client can slip a
/// command between the VERIFY and the signature or use the verified
/// state afterwards.
///
/// PIN1 is presented for every signature: the card drops its PIN1
/// verification after each signature with the authentication key
/// (FINEID S4-1 v4.2 section 8.1.7). The held PIN1 is checked out for
/// the card's token serial and the reader's card insertion and removal
/// count, under the retry state the card reports, all read in the same
/// card session, settled by the card's answer to the VERIFY
/// ([`crate::pin_cache::CheckedOutPin1::settle_verify`]), and an
/// accepted value settled again by what became of the card in the
/// signature ([`crate::pin_cache::AcceptedPin1::settle_operation`]).
/// The reader's card lane is held from before the checkout until the
/// value is settled.
///
/// # Errors
/// [`crate::ck::CKR_DATA_INVALID`] / [`crate::ck::CKR_DATA_LEN_RANGE`] on bad input, before
/// the card is opened; [`CKR_USER_NOT_LOGGED_IN`] when no usable PIN1
/// is held; [`CKR_PIN_INCORRECT`] / [`CKR_PIN_LOCKED`] on PIN failure;
/// [`CKR_DEVICE_ERROR`] on any other card / transport failure.
#[cfg(test)]
pub(super) fn card_sign(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    input: crate::sign::UnvalidatedPkcs11Input<'_>,
) -> Result<AuthenticationSignature, CkRv> {
    let request = CardSignInput::parse(input)?;
    let Some(reader) = kind.local_reader() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    let session = crate::state::Session::default();
    let login = SelectedLogin::capture(Arc::clone(pin_cache), session.origin())?;
    card_sign_with_profile(reader, &login, request, &CardSessionProfile::Fineid)
}

/// Run a signature under `profile`.
pub(crate) fn card_sign_with_profile(
    reader: &refineid_pcsc::ReaderId,
    login: &SelectedLogin,
    request: CardSignInput,
    profile: &CardSessionProfile,
) -> Result<AuthenticationSignature, CkRv> {
    let pin_cache = &login.cache;
    let backend = PcscBackend;
    // The lane keeps this process's other PIN-bearing operations on
    // this reader waiting until the held PIN1 is settled. The PIN is
    // already in the cache -- no prompt or non-card wait happens while
    // the card is open.
    let lane = card_lane(reader).inspect_err(|_lane_err| clear_positive(pin_cache))?;
    let _turn = lane
        .lock()
        .inspect_err(|_poisoned| clear_positive(pin_cache))
        .map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    // A login may have changed while we waited for the reader lane.
    drop(login.current()?);
    let Ok(card) = backend.open_session(reader, ReaderAccessCap::PinSequence) else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    card.pin_sequence(|mut card| {
        sign_for_login(
            &mut card,
            || {
                backend
                    .card_events(reader)
                    .map_err(|_status_err| CKR_DEVICE_ERROR)
            },
            login,
            profile,
            request,
        )
    })
    .inspect_err(|_transaction_err| clear_positive(pin_cache))
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

#[cfg(test)]
pub(super) fn run_card_sign<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    request: CardSignInput,
) -> Result<AuthenticationSignature, CkRv>
where
    T: CardTransport,
    T::Error: refineid_apdu::TransportErrorExt,
    F: FnOnce() -> Result<u32, CkRv>,
{
    run_card_sign_with_profile(
        card,
        read_card_events,
        pin_cache,
        &CardSessionProfile::Fineid,
        request,
    )
}

#[cfg(test)]
pub(super) fn run_card_sign_with_profile<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    profile: &CardSessionProfile,
    request: CardSignInput,
) -> Result<AuthenticationSignature, CkRv>
where
    T: CardTransport,
    T::Error: refineid_apdu::TransportErrorExt,
    F: FnOnce() -> Result<u32, CkRv>,
{
    let session = crate::state::Session::default();
    let login = SelectedLogin::capture(Arc::clone(pin_cache), session.origin())?;
    sign_for_login(card, read_card_events, &login, profile, request)
}

fn sign_for_login<T, F>(
    card: &mut T,
    read_card_events: F,
    login: &SelectedLogin,
    profile: &CardSessionProfile,
    request: CardSignInput,
) -> Result<AuthenticationSignature, CkRv>
where
    T: CardTransport,
    T::Error: refineid_apdu::TransportErrorExt,
    F: FnOnce() -> Result<u32, CkRv>,
{
    let pin_cache = &login.cache;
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
    let reusable = pin1_status_permits_reusable_cache(pin1_status, resolved_scheme);
    if !reusable {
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
    // The count is read while the transaction holds the card: a
    // card that leaves now ends this handle, so an unmoved count
    // proves no card left the reader since the card accepted the
    // held value.
    let Ok(card_events) = read_card_events() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    // A blocked PIN 1 is the card's to answer, but a held value is
    // never handed out for one; the lock is reported as the reason.
    let no_pin_to_present = match pin1_status {
        PinStatus::Locked => CKR_PIN_LOCKED,
        PinStatus::Verified | PinStatus::Remaining(_) | PinStatus::NoInfo | PinStatus::Other(_) => {
            CKR_USER_NOT_LOGGED_IN
        }
    };
    // A disqualifying status already retired this login. Preserve the
    // card's lock indication without attempting a checkout from it.
    if !reusable {
        return Err(no_pin_to_present);
    }
    let checkout = {
        let mut cache = login.current()?;
        match live_directory {
            Some((_, live)) => {
                cache.checkout_pin1_with_parameters(&serial, card_events, live, pin1_status)
            }
            None => cache.checkout_pin1(&serial, card_events, resolved_scheme, pin1_status),
        }
    }
    .ok_or(no_pin_to_present)?;
    let secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(checkout.pin().as_bytes().to_vec());
    let Ok(pin1) = refineid_auth::Pin1::reconstruct(secret) else {
        return Err(CKR_DEVICE_ERROR);
    };
    let answer = match live_directory {
        Some((_, live)) => card.verify_pin1_with_parameters(&live, pin1),
        None => card.verify_pin1_with_scheme(resolved_scheme, pin1),
    };
    let accepted = checkout.settle_verify(
        &mut pin_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        &answer,
    );
    let accepted = match (answer, accepted) {
        (Ok(VerifyOutcome::Ok), Some(accepted)) => accepted,
        (Ok(VerifyOutcome::WrongPin { .. }), _) => return Err(CKR_PIN_INCORRECT),
        (Ok(VerifyOutcome::Locked), _) => return Err(CKR_PIN_LOCKED),
        (Err(AuthError::RetryFloor(refusal)), _) => return Err(retry_floor_rv(refusal)),
        _ => return Err(CKR_DEVICE_ERROR),
    };
    let signed = sign_with_card(
        card,
        refineid_sign::SignScheme::from(resolved_scheme),
        live_directory.map(|(dir, _)| dir.auth_key_reference()),
        request,
    );
    accepted.settle_operation(
        &mut pin_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        signed.as_ref().err(),
    );
    signed.map_err(|_card_err| CKR_DEVICE_ERROR)
}
