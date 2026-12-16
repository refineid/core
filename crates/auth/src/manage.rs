// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CHANGE REFERENCE DATA and RESET RETRY COUNTER.
//!
//! These operations mutate the card. CHANGE REFERENCE DATA replaces a
//! PIN's value once the current value is presented; RESET RETRY COUNTER
//! (the unblock) clears a blocked PIN's retry counter and sets a new
//! value, presenting the PUK. Each consumes its validated credentials
//! through the crate-private path and ships them only as credential
//! commands, consumed exactly once.
//!
//! A card-management session first reads the card's PIN lengths with
//! [`PinManageOps::read_card_pin_lengths`], which resolves the card's
//! reference numbering with the counter-safe probe on [`PinOps`] and reads
//! the lengths the card lists. Every flow takes that
//! [`CardPinLengths`], addresses the card under its numbering, and refuses
//! an entry whose length the card does not accept before any command, so
//! neither a resolution probe nor a length the card would refuse can cost
//! a typed entry. The citizen card
//! unblocks in one RESET RETRY COUNTER carrying the PUK and the new PIN;
//! the organizational card takes two commands, verifying the PUK as its
//! own object before a reset that carries only the new PIN (FINEID S4-2
//! v4.0 section 4.3.2).
//!
//! Every flow here that presents a credential -- the current PIN of a
//! change, the PUK of an unblock, the activation code -- reads that
//! credential's counter without spending a try and applies the one
//! retry floor ([`crate::retry_risk::check_retry_floor`]) to it before
//! the first command that carries the credential: refused at one try
//! left or an unreadable counter; sent otherwise, the card answering
//! for itself at zero or blocked. The primitives enforce the rule
//! themselves, so no caller can spend a try by mistake. A wrong PUK
//! spends the PUK's own counter, and exhausting it is terminal for the
//! card; the target PIN's counter does not gate the unblock.

use refineid_apdu::{ApduClass, CardTransport, CommandHeader, PinRetries, StatusWord};

use refineid_pkcs15::{Pkcs15Error, Pkcs15Ops};

use crate::credentials::{CredentialRole, Pin1, Pin2, Puk};
use crate::pin_lengths::CardPinLengths;
use crate::retry_risk::{
    FlooredCredential, check_last_tries_with_scheme, check_retry_floor_with_scheme,
};
use crate::verify::{
    AuthError, CardPinParameters, PinOps, PinReferenceScheme, PinSlot, PinStatus, VERIFY_INS,
    VERIFY_P1, credential_exchange, credential_exchange_groups,
};

/// CHANGE REFERENCE DATA instruction (ISO 7816-8; FINEID S1 v4.2
/// section 3.11).
pub const CHANGE_REFERENCE_DATA_INS: u8 = 0x24;
/// CHANGE REFERENCE DATA P1: the data field carries the current
/// reference data followed by the new. The organizational card accepts
/// no other P1 and splits the field at its stored length (IAS ECC v1.0.1
/// section 9.4.2).
pub const CHANGE_P1_CURRENT_THEN_NEW: u8 = 0x00;

/// RESET RETRY COUNTER instruction (ISO 7816-8; FINEID S1 v4.2
/// section 3.12).
pub const RESET_RETRY_COUNTER_INS: u8 = 0x2C;
/// RESET RETRY COUNTER P1: the data field carries the unblocking code
/// followed by the new reference data. This is the citizen card's
/// single-command form.
pub const RESET_P1_CODE_THEN_NEW: u8 = 0x00;
/// RESET RETRY COUNTER P1: the data field carries only the new reference
/// data. The organizational card's reset after the PUK is verified as its
/// own object (FINEID S4-2 v4.0 section 4.3.2), and the reset BSI
/// TR-03110-3 section B.7.1 sends on a channel PACE opened with the PUK
/// or the PIN (section B.14.11).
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
fn change_under_floor<T: CardTransport>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
    current: &[u8],
    new: &[u8],
) -> Result<ManageOutcome, AuthError<T::Error>> {
    let status = transport.pin_status_with_scheme(scheme, slot)?;
    check_last_tries_with_scheme(slot.into(), status, scheme).map_err(AuthError::RetryFloor)?;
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

fn puk_status<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
) -> Result<PinStatus, AuthError<T::Error>> {
    puk_status_for_reference(transport, scheme, scheme.puk_reference())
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
pub(crate) fn unblock<T: CardTransport + ?Sized>(
    transport: &mut T,
    scheme: PinReferenceScheme,
    slot: PinSlot,
    puk: &[u8],
    new: &[u8],
) -> Result<ManageOutcome, AuthError<T::Error>> {
    let puk_counter = puk_status(transport, scheme)?;
    check_retry_floor_with_scheme(FlooredCredential::Puk, puk_counter, scheme)
        .map_err(AuthError::RetryFloor)?;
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

/// What one activation reading found for each PIN: whether it awaits
/// activation, and the counter-safe status that reading took.
struct ActivationReading {
    /// Which PINs await activation.
    needs: crate::activation::CardActivationNeeds,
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
fn read_activation<T: CardTransport>(
    transport: &mut T,
    scheme: crate::activation::ActivationScheme,
    numbering: PinReferenceScheme,
) -> Result<ActivationReading, AuthError<T::Error>> {
    let mut read = |slot: PinSlot| -> Result<(bool, PinStatus), AuthError<T::Error>> {
        let record = crate::activation::read_pin_change_record(transport, slot)?;
        let status = transport.pin_status_with_scheme(numbering, slot)?;
        Ok((
            crate::activation::pin_awaits_activation(scheme, record, status),
            status,
        ))
    };
    let (pin1_awaits, pin1) = read(PinSlot::Pin1)?;
    let (pin2_awaits, pin2) = read(PinSlot::Pin2)?;
    Ok(ActivationReading {
        needs: crate::activation::CardActivationNeeds {
            pin1: pin1_awaits,
            pin2: pin2_awaits,
        },
        pin1,
        pin2,
    })
}

/// PIN change and unblock operations, layered as default methods on every
/// [`CardTransport`].
///
/// Bring the trait into scope to use the methods; the blanket
/// implementation applies to every transport. The change, unblock and
/// activation operations take the [`CardPinLengths`] the session read
/// with [`PinManageOps::read_card_pin_lengths`], and act under the
/// numbering it was read by.
///
/// These operations mutate the card and are not idempotent. A wrong
/// current PIN or PUK spends a retry, and for the PUK exhaustion is
/// terminal. Every operation reads the counter of the credential it
/// presents without spending a try and applies the retry floor to it
/// itself: a change to the current PIN's counter, the unblock and
/// activation by PUK to the PUK's, and activation by the preset
/// activation PIN to the counter of each PIN it changes. No caller can
/// spend a try by mistake.
pub trait PinManageOps: PinOps {
    /// Read the PIN 1, PIN 2 and PUK lengths the card accepts, resolving
    /// the card's numbering first.
    ///
    /// Read once per card session where PINs are set -- activation,
    /// change, reset -- and pass the result to those operations; the
    /// signing and login paths never read it.
    ///
    /// # Errors
    ///
    /// As [`PinManageOps::read_card_pin_lengths_with_scheme`].
    fn read_card_pin_lengths(&mut self) -> Result<CardPinLengths, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let scheme = self.resolve_pin_reference_scheme()?;
        self.read_card_pin_lengths_with_scheme(scheme)
    }

    /// Read the PIN 1, PIN 2 and PUK lengths the card accepts under an
    /// explicit numbering.
    ///
    /// EF.AOD is read under the PKCS#15 application, which leaves that
    /// application selected. A citizen card whose EF.AOD does not list a
    /// credential is asked for that credential's PIN container, whose PIN
    /// policy is the second source; the organization card supports no PIN
    /// container and is not asked. An EF.AOD that cannot be selected, read
    /// or decoded lists nothing, and a credential no source lists takes
    /// its role type's FINEID bounds. Every command here is a read and
    /// touches no retry counter.
    ///
    /// # Errors
    ///
    /// [`AuthError::Transport`] or [`AuthError::Outcome`] when the card
    /// session fails during a read.
    fn read_card_pin_lengths_with_scheme(
        &mut self,
        scheme: PinReferenceScheme,
    ) -> Result<CardPinLengths, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let objects = match self.read_authentication_objects() {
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
            match crate::activation::read_pin_policy_lengths(self, reference) {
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

    /// Change PIN1 using validated card parameters derived from EF.AOD
    /// ([`CardPinParameters::from_aod`]).
    ///
    /// Checks both `current` and `new` against `parameters.lengths()`,
    /// probes PIN1's counter under `parameters.reference()`, enforces
    /// the retry floor on `parameters.scheme()`, and sends CHANGE
    /// REFERENCE DATA encoded with `parameters.encoding()`.
    ///
    /// # Errors
    ///
    /// [`AuthError::PinLength`], [`AuthError::RetryFloor`], or
    /// transport / command assembly errors.
    fn change_pin1_with_parameters(
        &mut self,
        parameters: &CardPinParameters<crate::verify::Pin1Role>,
        current: Pin1,
        new: Pin1,
    ) -> Result<ManageOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        parameters
            .check_length(CredentialRole::Pin1, current.digit_count())
            .map_err(AuthError::PinLength)?;
        parameters
            .check_length(CredentialRole::Pin1, new.digit_count())
            .map_err(AuthError::PinLength)?;
        let status = self.pin_status_for_parameters(parameters)?;
        check_last_tries_with_scheme(FlooredCredential::Pin1, status, parameters.scheme())
            .map_err(AuthError::RetryFloor)?;
        let header = CommandHeader {
            class: ApduClass::Plain,
            instruction: CHANGE_REFERENCE_DATA_INS,
            p1: CHANGE_P1_CURRENT_THEN_NEW,
            p2: parameters.reference(),
        };
        let sw = credential_exchange_groups(
            self,
            header,
            &[
                (current.digits(), parameters.encoding()),
                (new.digits(), parameters.encoding()),
            ],
        )?;
        Ok(classify_manage_sw(sw))
    }

    /// Unblock PIN1 with the PUK using validated card parameters
    /// derived from EF.AOD ([`CardPinParameters::from_aod`]).
    ///
    /// Probes the PUK's counter under `puk_parameters.reference()`,
    /// enforces the retry floor on `puk_parameters.scheme()`, and
    /// encodes each credential block with its own EF.AOD encoding.
    ///
    /// # Errors
    ///
    /// [`AuthError::UnsupportedSlot`] if the PIN and PUK parameters do
    /// not share a scheme, [`AuthError::PinLength`],
    /// [`AuthError::RetryFloor`], or transport / command errors.
    fn unblock_pin1_with_parameters(
        &mut self,
        pin_parameters: &CardPinParameters<crate::verify::Pin1Role>,
        puk_parameters: &CardPinParameters<crate::verify::PukRole>,
        puk: Puk,
        new: Pin1,
    ) -> Result<ManageOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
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
        let puk_counter = puk_status_for_reference(self, scheme, puk_parameters.reference())?;
        check_retry_floor_with_scheme(FlooredCredential::Puk, puk_counter, scheme)
            .map_err(AuthError::RetryFloor)?;
        match scheme {
            PinReferenceScheme::Citizen | PinReferenceScheme::Estonian => {
                let header = CommandHeader {
                    class: ApduClass::Plain,
                    instruction: RESET_RETRY_COUNTER_INS,
                    p1: RESET_P1_CODE_THEN_NEW,
                    p2: pin_parameters.reference(),
                };
                let sw = credential_exchange_groups(
                    self,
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
                    self,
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
                    self,
                    reset_header,
                    &[(new.digits(), pin_parameters.encoding())],
                )?;
                Ok(classify_manage_sw(sw))
            }
        }
    }

    /// Change PIN1, presenting the current value and setting the new one,
    /// under the numbering `lengths` was read by. PIN 1's counter is read
    /// first without spending a try and the retry floor applied to it.
    ///
    /// # Errors
    ///
    /// [`AuthError::PinLength`] when the card does not accept the length
    /// of either PIN; nothing is sent. [`AuthError::RetryFloor`] when the
    /// card reports one try left or no readable counter; nothing carrying
    /// the current PIN is sent. [`AuthError`] on a transport failure or
    /// state transition. A wrong current PIN is not an error; it is
    /// [`ManageOutcome::WrongCredential`], and a blocked PIN is
    /// [`ManageOutcome::Locked`], the card's own answer.
    fn change_pin1(
        &mut self,
        lengths: &CardPinLengths,
        current: Pin1,
        new: Pin1,
    ) -> Result<ManageOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        lengths.check_pin1(&current).map_err(AuthError::PinLength)?;
        lengths.check_pin1(&new).map_err(AuthError::PinLength)?;
        change_under_floor(
            self,
            lengths.numbering(),
            PinSlot::Pin1,
            current.digits(),
            new.digits(),
        )
    }

    /// Change PIN2 under the numbering `lengths` was read by. PIN 2's
    /// counter is read first without spending a try and the retry floor
    /// applied to it.
    ///
    /// Supported for citizen, organizational, and EstEID 2025 cards
    /// (`GED24035_015` section 8.3.4, where changing PIN 2 from its
    /// initial value flips `DF 2F` from `00` to `01`).
    ///
    /// # Errors
    ///
    /// As [`PinManageOps::change_pin1`].
    fn change_pin2(
        &mut self,
        lengths: &CardPinLengths,
        current: Pin2,
        new: Pin2,
    ) -> Result<ManageOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        lengths.check_pin2(&current).map_err(AuthError::PinLength)?;
        lengths.check_pin2(&new).map_err(AuthError::PinLength)?;
        change_under_floor(
            self,
            lengths.numbering(),
            PinSlot::Pin2,
            current.digits(),
            new.digits(),
        )
    }

    /// Unblock PIN1 with the PUK, setting a new value, under the
    /// numbering `lengths` was read by.
    ///
    /// # Errors
    ///
    /// [`AuthError::PinLength`] when the card does not accept the length
    /// of the PUK or the new PIN; nothing is sent.
    /// [`AuthError::RetryFloor`] when the PUK's counter reads one try
    /// left or cannot be read; nothing carrying the PUK is sent.
    /// [`AuthError`] on a transport failure or state transition. A
    /// wrong PUK is not an error; it is [`ManageOutcome::WrongCredential`]
    /// carrying the PUK's own remaining attempts.
    fn unblock_pin1(
        &mut self,
        lengths: &CardPinLengths,
        puk: Puk,
        new: Pin1,
    ) -> Result<ManageOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        lengths.check_puk(&puk).map_err(AuthError::PinLength)?;
        lengths.check_pin1(&new).map_err(AuthError::PinLength)?;
        unblock(
            self,
            lengths.numbering(),
            PinSlot::Pin1,
            puk.digits(),
            new.digits(),
        )
    }

    /// Unblock PIN2 with the PUK under the numbering `lengths` was read
    /// by.
    ///
    /// Supported for citizen, organizational, and EstEID 2025 cards.
    ///
    /// # Errors
    ///
    /// As [`PinManageOps::unblock_pin1`].
    fn unblock_pin2(
        &mut self,
        lengths: &CardPinLengths,
        puk: Puk,
        new: Pin2,
    ) -> Result<ManageOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        lengths.check_puk(&puk).map_err(AuthError::PinLength)?;
        lengths.check_pin2(&new).map_err(AuthError::PinLength)?;
        unblock(
            self,
            lengths.numbering(),
            PinSlot::Pin2,
            puk.digits(),
            new.digits(),
        )
    }

    /// Read a PIN's changed-since-manufacture record under `scheme`.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn read_pin_change_record_with_scheme(
        &mut self,
        scheme: PinReferenceScheme,
        slot: PinSlot,
    ) -> Result<crate::activation::PinChangeRecord, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        crate::activation::read_pin_change_record_with_scheme(self, scheme, slot)
    }

    /// Read a PIN's changed-since-manufacture record under the citizen
    /// numbering.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn read_pin_change_record(
        &mut self,
        slot: PinSlot,
    ) -> Result<crate::activation::PinChangeRecord, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        crate::activation::read_pin_change_record(self, slot)
    }

    /// Report factory activation needs under `scheme`, one PIN at a time
    /// (FINEID S4-1 v4.2 section 4.6; see
    /// [`crate::activation::pin_awaits_activation`]).
    ///
    /// Resolves the card's numbering, then reads each PIN's changed flag
    /// and retry status under it; every read leaves every counter
    /// untouched.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn activation_needs(
        &mut self,
        scheme: crate::activation::ActivationScheme,
    ) -> Result<crate::activation::CardActivationNeeds, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let numbering = self.resolve_pin_reference_scheme()?;
        read_activation(self, scheme, numbering).map(|reading| reading.needs)
    }

    /// Probe the PUK retry status without side effects under an explicit `scheme`.
    ///
    /// For citizen cards, sends a Case 1 empty VERIFY APDU (header-only, no Lc,
    /// no data field) under [`crate::verify::PUK_REFERENCE`], querying comparison status
    /// without consuming retries (ISO 7816-4 section 7.5.6). If the card does not
    /// report retry status via the VERIFY status word, it falls back to querying
    /// the PIN container via GET DATA (FINEID S1 v4.2 section 3.15.2).
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn probe_puk_status_with_scheme(
        &mut self,
        scheme: PinReferenceScheme,
    ) -> Result<PinStatus, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        puk_status(self, scheme)
    }

    /// Probe the PUK retry status without side effects, resolving the numbering first.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn probe_puk_status(&mut self) -> Result<PinStatus, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let scheme = self.resolve_pin_reference_scheme()?;
        self.probe_puk_status_with_scheme(scheme)
    }

    /// Activate a card awaiting activation under the scheme `code` was
    /// validated for (see
    /// [`crate::activation::ActivationScheme::from_numbering_and_validity_start`]),
    /// addressing the card under the numbering `lengths` was read by.
    ///
    /// Each supplied new PIN, and the activation entry presented with it
    /// -- in place of the PUK, or of that PIN under the preset activation
    /// PIN scheme -- is checked against `lengths` before any command.
    ///
    /// Under [`crate::activation::ActivationScheme::ActivationCodeIsPuk`]
    /// the activation PIN is presented as the PUK, so each unblock
    /// applies the retry floor to the PUK's counter first.
    ///
    /// Under [`crate::activation::ActivationScheme::PresetActivationPin`]
    /// the activation PIN is presented as the current value of each PIN
    /// it activates, and a wrong one spends that PIN's own try. Each
    /// PIN's changed flag and counter-safe status are read first, under
    /// the numbering of `lengths`, PIN 1 then PIN 2; the retry floor is
    /// applied to the status of every PIN about to be changed before the
    /// first CHANGE REFERENCE DATA. A refusal for either PIN sends no
    /// CHANGE REFERENCE DATA at all, so the card is left as it was; a
    /// caller that wants PIN 1 activated alone passes no new PIN 2.
    ///
    /// # Errors
    ///
    /// [`AuthError::PinLength`] when the card does not accept the length
    /// of an entry; nothing is sent.
    /// [`AuthError::RetryFloor`] under either scheme when the counter of
    /// the credential the activation PIN is presented as -- the PUK, or
    /// the PIN 1 or PIN 2 it activates -- reads one try left or
    /// cannot be read; nothing carrying the activation PIN is sent to
    /// that credential. [`AuthError`] on a transport failure or state
    /// transition.
    fn activate_card(
        &mut self,
        lengths: &CardPinLengths,
        code: crate::activation::ActivationCode,
        new_pin1: Option<Pin1>,
        new_pin2: Option<Pin2>,
    ) -> Result<crate::activation::ActivationReport, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let ref_scheme = lengths.numbering();
        if ref_scheme == PinReferenceScheme::Estonian {
            return Err(AuthError::UnsupportedSlot {
                scheme: ref_scheme,
                slot: if new_pin2.is_some() {
                    PinSlot::Pin2
                } else {
                    PinSlot::Pin1
                },
            });
        }
        let scheme = code.scheme();
        let code_length = code.digits().len();
        let presented_as = |slot: PinSlot| match scheme {
            crate::activation::ActivationScheme::PresetActivationPin => Some(slot),
            crate::activation::ActivationScheme::ActivationCodeIsPuk => None,
        };
        if let Some(pin) = &new_pin1 {
            lengths
                .check_activation_entry(presented_as(PinSlot::Pin1), code_length)
                .map_err(AuthError::PinLength)?;
            lengths.check_pin1(pin).map_err(AuthError::PinLength)?;
        }
        if let Some(pin) = &new_pin2 {
            lengths
                .check_activation_entry(presented_as(PinSlot::Pin2), code_length)
                .map_err(AuthError::PinLength)?;
            lengths.check_pin2(pin).map_err(AuthError::PinLength)?;
        }
        let reading = read_activation(self, scheme, ref_scheme)?;
        let needs = reading.needs;
        if new_pin1.is_some() && !needs.pin1 {
            return Err(AuthError::PinNotAwaitingActivation(PinSlot::Pin1));
        }
        if new_pin2.is_some() && !needs.pin2 {
            return Err(AuthError::PinNotAwaitingActivation(PinSlot::Pin2));
        }
        match scheme {
            crate::activation::ActivationScheme::PresetActivationPin => {
                let changes = [
                    (PinSlot::Pin1, needs.pin1 && new_pin1.is_some()),
                    (PinSlot::Pin2, needs.pin2 && new_pin2.is_some()),
                ];
                // The activation reading already holds each PIN's
                // counter-safe status, so the one rule is applied to it
                // here and the changes below go out without a second
                // probe.
                for (slot, changed) in changes {
                    if changed {
                        check_last_tries_with_scheme(slot.into(), reading.status(slot), ref_scheme)
                            .map_err(AuthError::RetryFloor)?;
                    }
                }
            }
            crate::activation::ActivationScheme::ActivationCodeIsPuk => {}
        }
        let mut report = crate::activation::ActivationReport {
            scheme,
            pin1: None,
            pin2: None,
        };

        if needs.pin1
            && let Some(fresh_pin1) = new_pin1
        {
            let outcome = match scheme {
                crate::activation::ActivationScheme::PresetActivationPin => change(
                    self,
                    ref_scheme,
                    PinSlot::Pin1,
                    code.digits(),
                    fresh_pin1.digits(),
                )?,
                crate::activation::ActivationScheme::ActivationCodeIsPuk => unblock(
                    self,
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

        if needs.pin2
            && let Some(fresh_pin2) = new_pin2
        {
            let outcome = match scheme {
                crate::activation::ActivationScheme::PresetActivationPin => change(
                    self,
                    ref_scheme,
                    PinSlot::Pin2,
                    code.digits(),
                    fresh_pin2.digits(),
                )?,
                crate::activation::ActivationScheme::ActivationCodeIsPuk => unblock(
                    self,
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
    ///
    /// The activation scheme is decided from the resolved numbering and
    /// `auth_certificate_validity_start`, the authentication
    /// certificate's notBefore in epoch seconds, `None` when it was not
    /// read (see
    /// [`crate::activation::ActivationScheme::from_numbering_and_validity_start`]).
    /// Activation needs are read only when a scheme is decided.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn probe_credential_health(
        &mut self,
        auth_certificate_validity_start: Option<i64>,
    ) -> Result<crate::activation::CredentialHealthReport, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let ref_scheme = self.resolve_pin_reference_scheme()?;
        let pin1_status = self.pin_status_with_scheme(ref_scheme, PinSlot::Pin1)?;
        let pin2_status = self.pin_status_with_scheme(ref_scheme, PinSlot::Pin2)?;
        let puk_status = self.probe_puk_status_with_scheme(ref_scheme)?;
        let activation_scheme =
            crate::activation::ActivationScheme::from_numbering_and_validity_start(
                ref_scheme,
                auth_certificate_validity_start,
            );
        let activation_needs = match activation_scheme {
            Some(scheme) => Some(self.activation_needs(scheme)?),
            None => None,
        };
        let pin2_is_blocked = matches!(pin2_status, PinStatus::Locked)
            || matches!(pin2_status, PinStatus::Remaining(retries) if retries.is_exhausted());
        let pin2_requires_change_before_signing = if pin2_is_blocked {
            false
        } else {
            self.pin2_requires_change_before_signing_with_scheme(ref_scheme)?
        };
        Ok(crate::activation::CredentialHealthReport {
            pin1_status,
            pin2_status,
            puk_status,
            pin_reference_scheme: ref_scheme,
            activation_scheme,
            activation_needs,
            pin2_requires_change_before_signing,
        })
    }
}

impl<T: CardTransport + ?Sized> PinManageOps for T {}

#[cfg(test)]
mod tests;
