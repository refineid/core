// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local card PIN1 change (`C_SetPIN`).

use refineid_apdu::CardTransport;
use refineid_auth::{AuthError, CredentialRole, PinManageOps as _, PinOps as _};
use refineid_pcsc::{CardInsertion, PcscBackend, ReaderAccessCap, ReaderBackend as _};
use refineid_pkcs15::Pkcs15Ops as _;

use crate::ck::{
    CKR_DEVICE_ERROR, CKR_PIN_EXPIRED, CKR_PIN_INCORRECT, CKR_PIN_LEN_RANGE, CKR_PIN_LOCKED, CkRv,
};
use refineid_auth::{Pin1, PinReferenceScheme};
use refineid_card_ops::document::DocumentReader;
use refineid_pkcs15::ChipSerial;

use super::card_session::{
    CardSessionProfile, card_lane, confirm_live_directory_pin1, retry_floor_rv,
};

/// Only hardware-accepted local profiles are writable by default.
/// Phone slots always require the separate device gate.
pub(crate) const fn supports_pin_change(profile: &CardSessionProfile) -> bool {
    cfg!(feature = "pin-change")
        || match profile {
            CardSessionProfile::Accepted(_) => true,
            CardSessionProfile::Directory(directory) => directory.accepted_for_change(),
            CardSessionProfile::Fineid | CardSessionProfile::FineidCitizen => false,
        }
}

pub(crate) struct ChangeReader {
    pub(crate) cache: std::sync::Arc<std::sync::Mutex<crate::pin_cache::PinSafetyCache>>,
    pub(crate) insertion: CardInsertion,
    pub(crate) profile: CardSessionProfile,
    pub(crate) chip: Option<refineid_pkcs15::TokenSerial>,
    pub(crate) leaf: refineid_cms::x509::OwnedCert,
}

pub(crate) struct PinChange {
    pub(crate) current: Pin1,
    pub(crate) new: Pin1,
}

/// Resolve unknown numbering before choosing an identity, even when
/// EF.TokenInfo supplied a chip serial during discovery.
pub(super) fn change_identity<T: CardTransport>(
    card: &mut T,
    profile: &CardSessionProfile,
    chip: Option<&ChipSerial>,
) -> Result<(PinReferenceScheme, ChipSerial), CkRv> {
    let scheme = if let Some(scheme) = profile.pin_scheme() {
        scheme
    } else {
        card.select_pkcs15_application()
            .map_err(|_| CKR_DEVICE_ERROR)?;
        card.resolve_pin_reference_scheme()
            .map_err(|_| CKR_DEVICE_ERROR)?
    };
    if scheme != PinReferenceScheme::Estonian
        && let Some(chip) = chip
    {
        return Ok((scheme, chip.clone()));
    }
    let directory = match profile {
        CardSessionProfile::Directory(directory) => Some(directory),
        _ => None,
    };
    let serial = super::card_session::live_token_serial_in_application(card, directory, scheme)?;
    Ok((scheme, serial))
}

impl ChangeReader {
    fn prepare_replacement(
        &self,
        serial: &ChipSerial,
        change: &PinChange,
    ) -> Result<refineid_auth::pin_cache::PendingPin1Change, CkRv> {
        let mut cache = self.cache.lock().map_err(|_| CKR_DEVICE_ERROR)?;
        cache
            .rejections()
            .prepare_pin1_change(serial, &change.current, &change.new)
            .ok_or(CKR_PIN_INCORRECT)
    }
}

impl DocumentReader for ChangeReader {
    type Request = PinChange;
    type Output = ();
    type Error = CkRv;

    fn execute(&mut self, change: PinChange) -> Result<(), CkRv> {
        let reader = self.insertion.reader();
        let lane = card_lane(reader)?;
        let _lane_guard = lane.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
        // A login queued ahead of this lane may have cached the previous
        // PIN after the initial logout. No login can race this second clear.
        super::card_session::clear_positive(&self.cache);
        let backend = PcscBackend;
        // SELECT -> probe -> length read -> CHANGE REFERENCE DATA is one
        // held transaction, ended with a card reset; both PINs arrived
        // with the call.
        let card = backend
            .open_session(reader, ReaderAccessCap::PinSequence)
            .map_err(|_open_err| CKR_DEVICE_ERROR)?;
        card.pin_sequence(|mut card| {
            // The card lane may have blocked behind a different operation.
            // Confirm the token's original insertion inside the transaction.
            if !self
                .insertion
                .events_unchanged(&backend)
                .map_err(|_| CKR_DEVICE_ERROR)?
            {
                return Err(crate::ck::CKR_DEVICE_REMOVED);
            }
            // A reconnected reader can reuse its event count. Check chip
            // identity, or rediscover the selected leaf on serial-less cards.
            if let Some(chip) = &self.chip {
                super::card_build::check_chip(&mut card, chip)?;
            } else {
                let live = super::card_build::build_token_objects_from_card(
                    None,
                    &mut card,
                    Vec::new,
                    &mut None,
                )?;
                confirm_rediscovery(&self.profile, &self.leaf, &live)?;
            }
            let (scheme, serial) = change_identity(
                &mut card,
                &self.profile,
                self.chip
                    .as_ref()
                    .map(refineid_pkcs15::TokenSerial::rendered)
                    .as_ref(),
            )?;
            let pending = self.prepare_replacement(&serial, &change)?;
            let outcome = dispatch_change(
                &mut card,
                change.current,
                change.new,
                &self.profile,
                Some(scheme),
            )?;
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pending.settle(cache.rejections(), outcome);
            change_result(outcome)
        })
        .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
    }
}

/// The same certificate can be referenced by a different application or
/// authentication object. Compare the complete directory binding, including
/// the hardware acceptance decision, before selecting any cached path.
/// FINEID issuance comes from the insertion and its numbering is probed below.
pub(super) fn confirm_rediscovery(
    selected: &CardSessionProfile,
    leaf: &refineid_cms::x509::OwnedCert,
    live: &super::TokenObjects,
) -> Result<(), CkRv> {
    let current = live.session_profile();
    let directory = matches!(selected, CardSessionProfile::Directory(_))
        || matches!(current, CardSessionProfile::Directory(_));
    if leaf != live.auth_cert() || (directory && selected != current) {
        return Err(crate::ck::CKR_DEVICE_REMOVED);
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn run_card_change_pin1_with_profile<T: CardTransport>(
    card: &mut T,
    curr_pin: Pin1,
    new_pin: Pin1,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    dispatch_change(card, curr_pin, new_pin, profile, profile.pin_scheme()).and_then(change_result)
}

fn dispatch_change<T: CardTransport>(
    card: &mut T,
    curr_pin: Pin1,
    new_pin: Pin1,
    profile: &CardSessionProfile,
    expected: Option<PinReferenceScheme>,
) -> Result<refineid_auth::ManageOutcome, CkRv> {
    if !supports_pin_change(profile) {
        return Err(crate::ck::CKR_FUNCTION_NOT_SUPPORTED);
    }
    match profile {
        CardSessionProfile::Fineid
        | CardSessionProfile::FineidCitizen
        | CardSessionProfile::Accepted(_) => {
            card.select_pkcs15_application()
                .map_err(|_select_err| CKR_DEVICE_ERROR)?;
            // The empty-body VERIFY probe consumes no retry and resolves the
            // numbering the length read and the change address. The change
            // itself probes PIN 1's counter again and applies the retry
            // floor before CHANGE REFERENCE DATA.
            let scheme = card
                .resolve_pin_reference_scheme()
                .map_err(|_probe_err| CKR_DEVICE_ERROR)?;
            if expected.is_some_and(|bound| bound != scheme) {
                return Err(crate::ck::CKR_FUNCTION_NOT_SUPPORTED);
            }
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
    })
}

fn change_result(outcome: refineid_auth::ManageOutcome) -> Result<(), CkRv> {
    match outcome {
        refineid_auth::ManageOutcome::Ok => Ok(()),
        refineid_auth::ManageOutcome::WrongCredential { .. } => Err(CKR_PIN_INCORRECT),
        refineid_auth::ManageOutcome::Locked => Err(CKR_PIN_LOCKED),
        refineid_auth::ManageOutcome::Other(_sw) => Err(CKR_DEVICE_ERROR),
    }
}
