// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! [`PinOps`] trait and blanket implementation for card transports.

use refineid_apdu::{ApduClass, CardTransport, CommandHeader, StatusWord};

use crate::credentials::{CredentialRole, Pin1, Pin2};
use crate::retry_risk::{
    FlooredCredential, check_retry_floor_with_scheme, pin1_status_permits_reusable_cache,
};

use super::exchange::{
    AuthError, PinStatus, VerifyOutcome, classify_pin_status_sw, classify_verify_sw,
    credential_exchange_groups, probe_status_word_for_reference, verify_under_floor,
};
use super::parameters::{CardPinParameters, Pin1Role, PinParameterRole};
use super::scheme::{PinReferenceScheme, PinSlot, VERIFY_INS, VERIFY_P1};

/// Final live decision for PIN 1 already accepted on this insertion (RAPP section 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldPin1Use {
    /// The counter no longer permits reuse. Discard the hold without sending the PIN.
    Discard,
    /// The card still has PIN 1 verified. No credential command was sent.
    AlreadyVerified,
    /// The card received the held PIN once.
    Presented(VerifyOutcome),
}

/// PIN management operations, layered as default methods on every
/// [`CardTransport`].
///
/// Bring the trait into scope to use the methods; the blanket
/// implementation applies to every transport, so a plain contact
/// transport and a PACE secure-messaging transport both gain the same
/// PIN operations. FINEID verification requires both slots to have left
/// issuance, independently of the retry floor. An unconfigured or ambiguous
/// slot returns an activation error before presenting either PIN.
/// The scheme-free entry points resolve the card's
/// credential numbering first; a caller that will issue several
/// operations resolves once with [`PinOps::resolve_pin_reference_scheme`]
/// and passes the result to the `_with_scheme` forms.
pub trait PinOps: CardTransport {
    /// VERIFY PIN1 (the authentication PIN), resolving the card's
    /// credential numbering first so an organizational card is not sent
    /// a citizen block. The one counter-safe probe that resolves the
    /// numbering also reads PIN 1's counter, to which the retry floor is
    /// applied before the PIN is sent. The PIN is consumed and its
    /// digits are zeroized.
    ///
    /// # Errors
    ///
    /// [`AuthError::RetryFloor`] when the card reports one try left or
    /// no readable counter; nothing carrying the PIN is sent.
    /// [`AuthError`] on a transport failure or state transition. A wrong
    /// PIN is not an error; it is [`VerifyOutcome::WrongPin`], and a
    /// blocked PIN is [`VerifyOutcome::Locked`], the card's own answer.
    fn verify_pin1(&mut self, pin: Pin1) -> Result<VerifyOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let (scheme, status) = self.pin1_status_and_scheme()?;
        verify_under_floor(self, scheme, PinSlot::Pin1, status, pin.digits())
    }

    /// VERIFY PIN2 (the qualified-signature PIN), resolving the numbering
    /// first.
    ///
    /// # Errors
    ///
    /// As [`PinOps::verify_pin1`].
    fn verify_pin2(&mut self, pin: Pin2) -> Result<VerifyOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let scheme = self.resolve_pin_reference_scheme()?;
        self.verify_pin2_with_scheme(scheme, pin)
    }

    /// VERIFY PIN1 under an explicit numbering: the counter-safe probe of
    /// PIN 1 under `scheme`, the retry floor on its answer, then the
    /// VERIFY carrying the PIN.
    ///
    /// # Errors
    ///
    /// As [`PinOps::verify_pin1`].
    fn verify_pin1_with_scheme(
        &mut self,
        scheme: PinReferenceScheme,
        pin: Pin1,
    ) -> Result<VerifyOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let status = self.pin_status_with_scheme(scheme, PinSlot::Pin1)?;
        verify_under_floor(self, scheme, PinSlot::Pin1, status, pin.digits())
    }

    /// Use a previously accepted authentication PIN on the same live card.
    /// The caller guards the insertion and requester through transmission.
    /// A reduced counter can allow manual entry but never automatic reuse.
    /// A verified status does not establish that newly entered digits are correct.
    ///
    /// # Errors
    ///
    /// Transport, activation and credential errors as for [`PinOps::verify_pin1`].
    /// Discard the hold on error. Never retry a failed presentation.
    fn use_held_pin1_with_scheme(
        &mut self,
        scheme: PinReferenceScheme,
        pin: Pin1,
    ) -> Result<HeldPin1Use, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let slot = PinSlot::Pin1;
        let status = self.pin_status_with_scheme(scheme, slot)?;
        if !pin1_status_permits_reusable_cache(status, scheme) {
            return Ok(HeldPin1Use::Discard);
        }
        if status == PinStatus::Verified {
            crate::activation::require_activated(self, scheme, None, Some((slot, status)))?;
            return Ok(HeldPin1Use::AlreadyVerified);
        }
        verify_under_floor(self, scheme, slot, status, pin.digits()).map(HeldPin1Use::Presented)
    }

    /// VERIFY PIN2 under an explicit numbering: the counter-safe probe of
    /// PIN 2 under `scheme`, the retry floor on its answer, then the
    /// VERIFY carrying the PIN.
    ///
    /// On [`PinReferenceScheme::Estonian`] (EstEID 2025, `GED24035_015`
    /// sections 3.1, 7.8.1 and 8.3.4), PIN 2 lives in the shared PKCS#15
    /// eID application and is verified on a zero-padded block of stored
    /// length. When PIN 2 is neither blocked nor exhausted and passes the
    /// retry floor, the primitive reads PIN 2's counter-safe `DF 2F`
    /// changed flag before sending VERIFY and returns
    /// [`AuthError::Pin2ChangeRequired`] without spending a retry if the
    /// initial PIN 2 has not yet been changed.
    ///
    /// # Errors
    ///
    /// [`AuthError::Pin2ChangeRequired`] on EstEID 2025 when initial
    /// PIN 2 is unchanged; otherwise as [`PinOps::verify_pin1_with_scheme`].
    fn verify_pin2_with_scheme(
        &mut self,
        scheme: PinReferenceScheme,
        pin: Pin2,
    ) -> Result<VerifyOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let status = self.pin_status_with_scheme(scheme, PinSlot::Pin2)?;
        verify_under_floor(self, scheme, PinSlot::Pin2, status, pin.digits())
    }

    /// Whether the card enforces changing its initial PIN 2 before
    /// qualified signing is allowed (EstEID 2025, `GED24035_015`
    /// sections 3.1, 7.8.1 and 8.3.4).
    ///
    /// Sends no APDU for FINEID citizen or organizational cards,
    /// answering `Ok(false)`. On [`PinReferenceScheme::Estonian`],
    /// queries PIN 2's counter-safe PIN container and returns `Ok(true)`
    /// only when the changed-state object (`DF 2F`) explicitly reports
    /// unchanged ([`crate::activation::PinChangeRecord::Unchanged`]).
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn pin2_requires_change_before_signing_with_scheme(
        &mut self,
        scheme: PinReferenceScheme,
    ) -> Result<bool, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        if scheme != PinReferenceScheme::Estonian {
            return Ok(false);
        }
        let record =
            crate::activation::read_pin_change_record_with_scheme(self, scheme, PinSlot::Pin2)?;
        Ok(record == crate::activation::PinChangeRecord::Unchanged)
    }

    /// Whether the card enforces changing its initial PIN 2 before
    /// qualified signing is allowed, resolving the credential numbering
    /// first.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn pin2_requires_change_before_signing(&mut self) -> Result<bool, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        let scheme = self.resolve_pin_reference_scheme()?;
        self.pin2_requires_change_before_signing_with_scheme(scheme)
    }

    /// Probe PIN1 retry state and resolve the card's credential numbering
    /// with counter-safe probes.
    ///
    /// Probes Citizen, then Organizational, then Estonian eID. A recognized
    /// PIN status settles the numbering immediately without spending a retry.
    /// A security-channel refusal (`SecurityNotSatisfied` or
    /// `SmDataObjectsIncorrect`, e.g. a contactless card before PACE) stops
    /// probing immediately rather than sending further probes. Any other
    /// unrecognized status word advances to the next profile, falling back
    /// to Citizen with the citizen probe's status when all three miss.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn pin1_status_and_scheme(
        &mut self,
    ) -> Result<(PinReferenceScheme, PinStatus), AuthError<Self::Error>>
    where
        Self: Sized,
    {
        const fn stops_scheme_probe(sw: StatusWord) -> bool {
            matches!(
                sw,
                StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect
            )
        }

        let citizen = self.probe_status_word(PinReferenceScheme::Citizen, PinSlot::Pin1)?;
        let citizen_status = classify_pin_status_sw(citizen);
        if !matches!(citizen_status, PinStatus::Other(_)) || stops_scheme_probe(citizen) {
            return Ok((PinReferenceScheme::Citizen, citizen_status));
        }
        for scheme in [
            PinReferenceScheme::Organizational,
            PinReferenceScheme::Estonian,
        ] {
            let sw = self.probe_status_word(scheme, PinSlot::Pin1)?;
            let status = classify_pin_status_sw(sw);
            if !matches!(status, PinStatus::Other(_)) {
                return Ok((scheme, status));
            }
            if stops_scheme_probe(sw) {
                return Ok((PinReferenceScheme::Citizen, status));
            }
        }
        Ok((PinReferenceScheme::Citizen, citizen_status))
    }

    /// Resolve the card's credential numbering with a counter-safe
    /// probe. The citizen numbering is tried first; a
    /// reference-not-found answer re-probes under the organizational
    /// numbering, then the Estonian eID numbering, and a recognized
    /// state there settles it. Nothing but the card is trusted, and no
    /// counter is touched.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn resolve_pin_reference_scheme(&mut self) -> Result<PinReferenceScheme, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        self.pin1_status_and_scheme().map(|(scheme, _)| scheme)
    }

    /// Probe the retry state of a slot without decrementing any counter,
    /// resolving the numbering first.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn pin_status(&mut self, slot: PinSlot) -> Result<PinStatus, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        if slot == PinSlot::Pin1 {
            self.pin1_status_and_scheme().map(|(_, status)| status)
        } else {
            let scheme = self.resolve_pin_reference_scheme()?;
            self.pin_status_with_scheme(scheme, slot)
        }
    }

    /// Probe the retry state of a slot under an explicit numbering.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn pin_status_with_scheme(
        &mut self,
        scheme: PinReferenceScheme,
        slot: PinSlot,
    ) -> Result<PinStatus, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        Ok(classify_pin_status_sw(
            self.probe_status_word(scheme, slot)?,
        ))
    }

    /// VERIFY PIN1 using validated card parameters derived from the
    /// card's parsed EF.AOD ([`CardPinParameters::from_aod`]).
    ///
    /// Checks `pin` against `parameters.lengths()`, probes the card's
    /// counter under `parameters.reference()`, enforces the retry floor
    /// on `parameters.scheme()`, and encodes the credential block using
    /// `parameters.encoding()` (`storedLength` + `padChar`, or bare
    /// typed digits).
    ///
    /// # Errors
    ///
    /// [`AuthError::PinLength`] when `pin` falls outside the card's
    /// EF.AOD length range, [`AuthError::RetryFloor`] when the retry
    /// floor refuses the attempt, or transport / command failures.
    fn verify_pin1_with_parameters(
        &mut self,
        parameters: &CardPinParameters<Pin1Role>,
        pin: Pin1,
    ) -> Result<VerifyOutcome, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        parameters
            .check_length(CredentialRole::Pin1, pin.digit_count())
            .map_err(AuthError::PinLength)?;
        let status = self.pin_status_for_parameters(parameters)?;
        check_retry_floor_with_scheme(FlooredCredential::Pin1, status, parameters.scheme())
            .map_err(AuthError::RetryFloor)?;
        crate::activation::require_activated(
            self,
            parameters.scheme(),
            None,
            (parameters.reference() == parameters.scheme().reference(PinSlot::Pin1))
                .then_some((PinSlot::Pin1, status)),
        )?;
        let header = CommandHeader {
            class: ApduClass::Plain,
            instruction: VERIFY_INS,
            p1: VERIFY_P1,
            p2: parameters.reference(),
        };
        let sw =
            credential_exchange_groups(self, header, &[(pin.digits(), parameters.encoding())])?;
        Ok(classify_verify_sw(sw))
    }

    /// Probe the retry state of the credential described by
    /// `parameters` without decrementing any counter.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn pin_status_for_parameters<R: PinParameterRole>(
        &mut self,
        parameters: &CardPinParameters<R>,
    ) -> Result<PinStatus, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        Ok(classify_pin_status_sw(probe_status_word_for_reference(
            self,
            parameters.reference(),
        )?))
    }

    /// Send the counter-safe VERIFY status probe and return the raw
    /// status word.
    ///
    /// # Errors
    ///
    /// [`AuthError`] on a transport failure or state transition.
    fn probe_status_word(
        &mut self,
        scheme: PinReferenceScheme,
        slot: PinSlot,
    ) -> Result<StatusWord, AuthError<Self::Error>>
    where
        Self: Sized,
    {
        probe_status_word_for_reference(self, scheme.reference(slot))
    }
}

impl<T: CardTransport + ?Sized> PinOps for T {}
