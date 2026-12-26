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
//! For ordinary FINEID changes both PINs must have been configured.
//! A factory flag requires explicit activation, including for a PUK reset.
//! On older cards with no flag PUK recovery and initial setup coincide.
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

mod activation;
mod commands;

#[cfg(test)]
mod tests;

use commands::unblock;
pub use commands::{
    CHANGE_P1_CURRENT_THEN_NEW, CHANGE_REFERENCE_DATA_INS, ManageOutcome, RESET_P1_CODE_THEN_NEW,
    RESET_P1_NEW_ONLY, RESET_RETRY_COUNTER_INS, classify_manage_sw,
};
pub(crate) use commands::{change, reset_new_only, verify_puk};

use refineid_apdu::CardTransport;

use crate::credentials::{Pin1, Pin2, Puk};
use crate::pin_lengths::CardPinLengths;
use crate::verify::{
    AuthError, CardPinParameters, Pin1Role, PinOps, PinReferenceScheme, PinSlot, PinStatus, PukRole,
};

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
        commands::read_card_pin_lengths_with_scheme(self, scheme)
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
        parameters: &CardPinParameters<Pin1Role>,
        current: Pin1,
        new: Pin1,
    ) -> Result<ManageOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        commands::change_pin1_with_parameters(self, parameters, current, new)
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
        pin_parameters: &CardPinParameters<Pin1Role>,
        puk_parameters: &CardPinParameters<PukRole>,
        puk: Puk,
        new: Pin1,
    ) -> Result<ManageOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        commands::unblock_pin1_with_parameters(self, pin_parameters, puk_parameters, puk, new)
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
        commands::change_under_floor(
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
        commands::change_under_floor(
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
            commands::ResetPurpose::Maintenance,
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
            commands::ResetPurpose::Maintenance,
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
        activation::read_activation(self, scheme, numbering).map(|reading| reading.needs)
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
        commands::puk_status(self, scheme)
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
        activation::activate_card(
            self,
            lengths,
            code,
            new_pin1,
            new_pin2,
            None::<fn(&mut Self) -> Result<(), AuthError<Self::Error>>>,
        )
    }

    /// Keep a single activation entry inside this transaction. Check both
    /// new PINs before any write and confirm the selected card before each
    /// slot. Each slot reads fresh activation evidence and retry counters.
    ///
    /// # Errors
    /// Refuse a stale selection or invalid entry. Stop on the first failure.
    fn activate_bound<E: From<AuthError<Self::Error>>>(
        &mut self,
        lengths: &CardPinLengths,
        code: crate::ActivationCode,
        new_pin1: Option<Pin1>,
        new_pin2: Option<Pin2>,
        mut confirm: impl FnMut(&mut Self) -> Result<(), E>,
    ) -> Result<crate::ActivationReport, E>
    where
        Self: Sized,
    {
        confirm(self)?;
        activation::activate_card(self, lengths, code, new_pin1, new_pin2, Some(confirm))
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
        activation::probe_credential_health(self, auth_certificate_validity_start)
    }
}

impl<T: CardTransport + ?Sized> PinManageOps for T {}
